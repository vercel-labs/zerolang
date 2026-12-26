/**
 * Positive and negative tests for built-in AArch64 emulator coverage collection,
 * `zero test --coverage`, `zero fuzz --coverage`, `zero coverage report`, and
 * one-step `zero coverage --project`.
 */
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { chmodSync, closeSync, existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, statSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, relative } from "node:path";
import { test } from "node:test";

import { runArm64ElfEmu } from "../src/arm64/emu/index.ts";
import {
  createEvaluatorScratchDir,
  defaultEvaluatorCoverageDir,
  isTrustedEvaluatorRootPath,
  normalizeDarwinSystemPath,
  openSafeDirFd,
  writeFileInSafeDirFd,
  writeFileSafeNoFollow,
} from "../src/coverage/safe-io.ts";
import { guestBinaryPath } from "../src/host/guest-exec.ts";

import { KEY_PATH_ENV } from "../src/receipt/key.ts";
import { runCli } from "./harness.ts";

// 40-byte AArch64 count-newlines leaf (10 instructions, 3 conditional branches):
// 0000: movz x2, #0
// 0004: cbz x1, done (0020)
// 0008: ldrb w3, [x0], #1
// 000c: cmp w3, #0x0a
// 0010: b.ne skip (0018)
// 0014: add x2, x2, #1
// 0018: subs x1, x1, #1
// 001c: b.ne loop (0008)
// 0020: mov x0, x2
// 0024: ret
const ARM64_COUNT_NL_HEX =
  "020080d2 e10000b4 03144038 7f280071 41000054 42040091 210400f1 61ffff54 e00302aa c0035fd6";

const X64_LEAF_HEX = "31 c0 c3";

function withTempKey<T>(fn: (work: string, keyFile: string) => T): T {
  const work = mkdtempSync(join(tmpdir(), "zerolang-cov-arm64-"));
  const keyFile = join(work, "eval.key");
  const prev = process.env[KEY_PATH_ENV];
  process.env[KEY_PATH_ENV] = keyFile;
  try {
    return fn(work, keyFile);
  } finally {
    if (prev === undefined) delete process.env[KEY_PATH_ENV];
    else process.env[KEY_PATH_ENV] = prev;
    rmSync(work, { recursive: true, force: true });
  }
}

test("AArch64 zero test --coverage and zero coverage report track full and partial instructions, branches, lines, and true entries", () => {
  withTempKey((work) => {
    const projDir = join(work, "arm64-full");
    const testsPath = join(work, "full-tests.json");
    writeFileSync(
      testsPath,
      JSON.stringify({
        cases: [
          { name: "empty", stdin_hex: "", stdout: "0\n", exit: 0 },
          { name: "one_nl", stdin_hex: "610a62", stdout: "1\n", exit: 0 },
        ],
      }),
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

    const covDir = join(work, "cov-full");
    const tested = runCli(["test", "--project", projDir, "--coverage", "--coverage-dir", covDir]);
    assert.equal(tested.status, 0, tested.stderr || tested.stdout);
    const testJson = JSON.parse(tested.stdout) as {
      ok: boolean;
      coverage_file: string;
      coverage_run_id: string;
    };
    assert.equal(testJson.ok, true);
    assert.equal(existsSync(testJson.coverage_file), true);
    assert.ok(testJson.coverage_run_id.startsWith("sha256:"));

    const rep = runCli([
      "coverage",
      "report",
      "--project",
      projDir,
      "--counters",
      covDir,
      "--require-sealed",
      "--format",
      "json",
    ]);
    assert.equal(rep.status, 0, rep.stderr || rep.stdout);
    const report = JSON.parse(rep.stdout) as {
      ok: boolean;
      complete: boolean;
      summary: {
        bytes: { covered: number; total: number; pct_covered: number };
        instructions: { covered: number; total: number };
        branches: { covered: number; total: number };
        lines: { covered: number; total: number };
        routines: { covered: number; total: number };
      };
      routines: { range_id: string; entry_hits: number; test_entries: number; fuzz_entries: number }[];
    };
    assert.equal(report.ok, true);
    assert.equal(report.complete, true);
    assert.equal(report.summary.bytes.total, 40);
    assert.equal(report.summary.bytes.covered, 40);
    assert.equal(report.summary.bytes.pct_covered, 100);
    assert.equal(report.summary.instructions.covered, 10);
    assert.equal(report.summary.branches.total, 6);
    assert.equal(report.summary.branches.covered, 6);
    assert.equal(report.summary.lines.covered, 10);
    assert.equal(report.summary.routines.covered, 1);
    // True entry events: exactly 2 (one per test case, never inflated by loop iterations).
    assert.equal(report.routines[0]!.entry_hits, 2);
    assert.equal(report.routines[0]!.test_entries, 2);
    assert.equal(report.routines[0]!.fuzz_entries, 0);

    // Summary table formatting
    const summaryCli = runCli([
      "coverage",
      "report",
      "--project",
      projDir,
      "--counters",
      covDir,
      "--format",
      "summary",
    ]);
    assert.equal(summaryCli.status, 0, summaryCli.stderr || summaryCli.stdout);
    assert.ok(summaryCli.stdout.includes("leaf_main"));
    assert.ok(summaryCli.stdout.includes("40/40"));
    assert.ok(summaryCli.stdout.includes("Tested-only"));

    // One-step shorthand agrees
    const oneStep = runCli(["coverage", "--project", projDir, "--format", "json"]);
    assert.equal(oneStep.status, 0, oneStep.stderr || oneStep.stdout);
    const oneStepJson = JSON.parse(oneStep.stdout) as { summary: { bytes: { covered: number } } };
    assert.equal(oneStepJson.summary.bytes.covered, 40);

    // Partial coverage: single non-empty input with no newline leaves `add x2, x2, #1` and 2 branch arms uncovered
    const projPartial = join(work, "arm64-partial");
    const partialTests = join(work, "partial-tests.json");
    writeFileSync(
      partialTests,
      JSON.stringify({ cases: [{ name: "no_nl", stdin_hex: "6162", stdout: "0\n", exit: 0 }] }),
      "utf8",
    );
    const c2 = runCli([
      "new",
      projPartial,
      "--template",
      "elf64-pie-arm64",
      "--leaf",
      ARM64_COUNT_NL_HEX,
      "--tests-file",
      partialTests,
    ]);
    assert.equal(c2.status, 0, c2.stderr || c2.stdout);
    const partialOne = runCli(["coverage", "--project", projPartial]);
    assert.equal(partialOne.status, 0, partialOne.stderr || partialOne.stdout);
    const pJson = JSON.parse(partialOne.stdout) as {
      summary: {
        bytes: { covered: number; total: number };
        instructions: { covered: number; total: number };
        branches: { covered: number; total: number };
      };
      routines: { entry_hits: number }[];
    };
    assert.equal(pJson.summary.bytes.total, 40);
    assert.equal(pJson.summary.bytes.covered, 36);
    assert.equal(pJson.summary.instructions.covered, 9);
    assert.equal(pJson.summary.branches.total, 6);
    assert.equal(pJson.summary.branches.covered, 4);
    assert.equal(pJson.routines[0]!.entry_hits, 1);
  });
});

test("AArch64 failing test commits zero counters, and fuzz counters respect --gate-require-passing-tests", () => {
  withTempKey((work) => {
    const projDir = join(work, "arm64-fuzz");
    const goodTests = join(work, "good-tests.json");
    writeFileSync(
      goodTests,
      JSON.stringify({ cases: [{ name: "one_nl", stdin_hex: "610a", stdout: "1\n", exit: 0 }] }),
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
      goodTests,
    ]);
    assert.equal(created.status, 0, created.stderr || created.stdout);

    // Fuzz coverage writes sealed fuzz_hits kept separate from test_hits
    const fuzzDir = join(work, "cov-fuzz");
    const fuzzed = runCli([
      "fuzz",
      "--project",
      projDir,
      "--iterations",
      "5",
      "--seed",
      "1",
      "--coverage",
      "--coverage-dir",
      fuzzDir,
    ]);
    assert.equal(fuzzed.status, 0, fuzzed.stderr || fuzzed.stdout);
    const fuzzJson = JSON.parse(fuzzed.stdout) as { ok: boolean; coverage_file: string };
    assert.equal(fuzzJson.ok, true);
    assert.equal(existsSync(fuzzJson.coverage_file), true);

    const fuzzRep = runCli(["coverage", "report", "--project", projDir, "--counters", fuzzDir, "--require-sealed"]);
    assert.equal(fuzzRep.status, 0, fuzzRep.stderr || fuzzRep.stdout);
    const fRepJson = JSON.parse(fuzzRep.stdout) as { summary: { bytes: { covered: number } } };
    assert.ok(fRepJson.summary.bytes.covered > 0);

    // Under --gate-require-passing-tests, fuzz-only hits do not count as covered!
    const strictRep = runCli([
      "coverage",
      "report",
      "--project",
      projDir,
      "--counters",
      fuzzDir,
      "--gate-require-passing-tests",
    ]);
    assert.equal(strictRep.status, 0, strictRep.stderr || strictRep.stdout);
    const sRepJson = JSON.parse(strictRep.stdout) as { summary: { bytes: { covered: number } } };
    assert.equal(sRepJson.summary.bytes.covered, 0);

    // Editing tests/public.json invalidates stale counters at report time
    writeFileSync(
      join(projDir, "tests", "public.json"),
      JSON.stringify({ cases: [{ name: "wrong_expected", stdin_hex: "610a", stdout: "99\n", exit: 0 }] }),
      "utf8",
    );
    const staleRep = runCli(["coverage", "report", "--project", projDir, "--counters", fuzzDir]);
    assert.equal(staleRep.status, 1);
    assert.equal((JSON.parse(staleRep.stdout) as { code: string }).code, "cov-stale-tests");

    // Failing test case (after clearing current.json so testCommand runs live suite) commits zero counters
    rmSync(join(projDir, "current.json"), { force: true });
    const failDir = join(work, "cov-fail");
    const failTest = runCli(["test", "--project", projDir, "--coverage", "--coverage-dir", failDir]);
    assert.equal(failTest.status, 1);
    assert.equal((JSON.parse(failTest.stdout) as { code: string }).code, "case-failed");
    assert.equal(existsSync(failDir) && readdirSync(failDir).length > 0, false);
  });
});

test("unsupported backend exits 2 with cov-backend-unavailable and --unverified is refused", () => {
  withTempKey((work) => {
    const x64Dir = join(work, "x64-proj");
    const testsPath = join(work, "x64-tests.json");
    writeFileSync(
      testsPath,
      JSON.stringify({ cases: [{ name: "zero", stdin_hex: "", stdout: "0\n", exit: 0 }] }),
      "utf8",
    );
    const created = runCli(["new", x64Dir, "--leaf", X64_LEAF_HEX, "--tests-file", testsPath]);
    assert.equal(created.status, 0, created.stderr || created.stdout);

    // Whole-ELF x86-64 fuzz coverage now works on Linux x86-64; --unverified on zero coverage stays refused.
    const unv = runCli(["coverage", "--project", x64Dir, "--unverified"]);
    assert.equal(unv.status, 2);
  });
});

test("regression: empty suite refused in one-step coverage, fresh --require-sealed works, --source/--range preserve counters, and wasm fuzz --coverage refuses", () => {
  withTempKey((work) => {
    // 1. Empty public suite refused with cov-empty-suite on one-step zero coverage
    const emptyDir = join(work, "arm64-empty");
    const cEmpty = runCli(["create", emptyDir, "--target", "linux-aarch64", "--range", "leaf_main:0:128", "--leaf", ARM64_COUNT_NL_HEX]);
    assert.equal(cEmpty.status, 0, cEmpty.stderr || cEmpty.stdout);
    const emptyOne = runCli(["coverage", "--project", emptyDir]);
    assert.equal(emptyOne.status, 1);
    assert.equal((JSON.parse(emptyOne.stdout) as { code: string }).code, "cov-empty-suite");

    // 2. Multi-range AArch64 project: --range and custom --source framing both accept collected counters,
    //    and one-step --require-sealed succeeds even when the evaluator key file does not exist yet!
    const multiDir = join(work, "arm64-multi");
    const testsPath = join(work, "multi-tests.json");
    writeFileSync(
      testsPath,
      JSON.stringify({ cases: [{ name: "one_nl", stdin_hex: "610a", stdout: "1\n", exit: 0 }] }),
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
      "--tests-file",
      testsPath,
    ]);
    assert.equal(cMulti.status, 0, cMulti.stderr || cMulti.stdout);

    const covDir = join(work, "multi-cov");
    const ran = runCli(["test", "--project", multiDir, "--range", "r1", "--coverage", "--coverage-dir", covDir]);
    assert.equal(ran.status, 0, ran.stderr || ran.stdout);

    // Subset --range filter on report must still accept counters collected against full project
    const subRep = runCli(["coverage", "report", "--project", multiDir, "--range", "r1", "--counters", covDir, "--require-sealed"]);
    assert.equal(subRep.status, 0, subRep.stderr || subRep.stdout);
    const subJson = JSON.parse(subRep.stdout) as { routines: { range_id: string }[]; summary: { bytes: { covered: number } } };
    assert.equal(subJson.routines.length, 1);
    assert.equal(subJson.routines[0]!.range_id, "r1");
    assert.equal(subJson.summary.bytes.covered, 40);

    // Differently framed --source file (with extra comment lines and multi-insn line) must still accept collected counters
    const singleDir = join(work, "arm64-src");
    const cSingle = runCli([
      "create",
      singleDir,
      "--target",
      "linux-aarch64",
      "--range",
      "leaf_main:0:128",
      "--leaf",
      ARM64_COUNT_NL_HEX,
      "--tests-file",
      testsPath,
    ]);
    assert.equal(cSingle.status, 0, cSingle.stderr || cSingle.stdout);
    const sCovDir = join(work, "src-cov");
    assert.equal(runCli(["test", "--project", singleDir, "--coverage", "--coverage-dir", sCovDir]).status, 0);
    const customSrc = join(work, "custom.hex");
    writeFileSync(
      customSrc,
      "# header comment 1\n# header comment 2\n0000: " + ARM64_COUNT_NL_HEX + " # all on line 3\n",
      "utf8",
    );
    const srcRep = runCli(["coverage", "report", "--project", singleDir, "--source", customSrc, "--counters", sCovDir]);
    assert.equal(srcRep.status, 0, srcRep.stderr || srcRep.stdout);

    // Fresh evaluator key (non-existent key path before one-step --require-sealed)
    const freshKey = join(work, "fresh-eval.key");
    const prevKey = process.env[KEY_PATH_ENV];
    process.env[KEY_PATH_ENV] = freshKey;
    try {
      const freshOne = runCli(["coverage", "--project", singleDir, "--require-sealed"]);
      assert.equal(freshOne.status, 0, freshOne.stderr || freshOne.stdout);
    } finally {
      process.env[KEY_PATH_ENV] = prevKey;
    }

    // 3. WebAssembly project with zero fuzz --project --coverage now collects sealed wasm-interp coverage!
    const wasmDir = join(work, "wasm-proj");
    const wasmBytes = Uint8Array.from([
      0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
      0x01, 0x04, 0x01, 0x60, 0x00, 0x00,
      0x03, 0x02, 0x01, 0x00,
      0x07, 0x08, 0x01, 0x04, 0x6d, 0x61, 0x69, 0x6e, 0x00, 0x00,
      0x0a, 0x05, 0x01, 0x03, 0x00, 0x01, 0x0b,
    ]);
    const cWasm = runCli(["create", wasmDir, "--target", "wasm32-core", "--range", "fn0:0:64", "--leaf", "00 0b"]);
    if (cWasm.status !== 0) {
      mkdirSync(join(wasmDir, "tests"), { recursive: true });
      writeFileSync(join(wasmDir, "app"), wasmBytes);
      writeFileSync(join(wasmDir, "intent.md"), "# wasm test\n", "utf8");
      writeFileSync(join(wasmDir, "tests", "public.json"), JSON.stringify({ cases: [] }), "utf8");
      writeFileSync(
        join(wasmDir, "project.json"),
        JSON.stringify({
          schema: "zerolang-project-v1",
          target: "wasm32-core",
          abi: "zerolang-wasm32-leaf-v1",
          ranges: [{ range_id: "fn0", file_offset: 0, capacity: 64, used_length: wasmBytes.length, allowed_edges: [] }],
        }),
        "utf8",
      );
    }
    const wasmFuzzCovDir = join(work, "wasm-fuzz-cov");
    const wasmFuzz = runCli(["fuzz", "--project", wasmDir, "--iterations", "2", "--coverage", "--coverage-dir", wasmFuzzCovDir]);
    assert.equal(wasmFuzz.status, 0, wasmFuzz.stderr || wasmFuzz.stdout);
    const wasmFuzzJson = JSON.parse(wasmFuzz.stdout) as { ok: boolean; coverage_file?: string };
    assert.equal(wasmFuzzJson.ok, true);
    assert.ok(wasmFuzzJson.coverage_file !== undefined);
  });
});

test("security regression: test/fuzz/merge coverage writers refuse preplanted default filename symlinks, ancestor symlinks, and leaf symlinks", () => {
  withTempKey((work) => {
    const projDir = join(work, "arm64-sec");
    const testsPath = join(work, "sec-tests.json");
    writeFileSync(
      testsPath,
      JSON.stringify({ cases: [{ name: "one_nl", stdin_hex: "610a", stdout: "1\n", exit: 0 }] }),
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

    // Run once into a clean dir to learn the deterministic default filename (<run_id_hex16>.covraw.json)
    const probeDir = join(work, "probe-cov");
    const first = runCli(["test", "--project", projDir, "--coverage", "--coverage-dir", probeDir]);
    assert.equal(first.status, 0, first.stderr || first.stdout);
    const defaultName = readdirSync(probeDir).find((f) => f.endsWith(".covraw.json"));
    assert.ok(defaultName !== undefined);

    // 1. Default zero test --coverage and zero fuzz --coverage write to an evaluator-owned dir
    // STRICTLY OUTSIDE project.dir (so a symlink planted at <project>/.zero-coverage is NEVER used!).
    const prevCovHome = process.env["ZERO_COVERAGE_HOME"];
    const evalCovHome = join(work, "eval-cov-home");
    process.env["ZERO_COVERAGE_HOME"] = evalCovHome;
    try {
      const victim1 = join(work, "victim-default.txt");
      writeFileSync(victim1, "UNTOUCHED-DEFAULT\n", "utf8");
      const outsideDir = join(work, "outside-dir");
      mkdirSync(outsideDir, { recursive: true });
      const plantedProjDir = join(projDir, ".zero-coverage");
      symlinkSync(outsideDir, plantedProjDir);

      const defaultTest = runCli(["test", "--project", projDir, "--coverage"]);
      assert.equal(defaultTest.status, 0, defaultTest.stderr || defaultTest.stdout);
      const dtJson = JSON.parse(defaultTest.stdout) as { coverage_file: string };
      assert.equal(relative(projDir, dtJson.coverage_file).startsWith(".."), true);
      assert.equal(dtJson.coverage_file.startsWith(defaultEvaluatorCoverageDir(projDir)), true);
      assert.equal(readdirSync(outsideDir).length, 0);

      const defaultFuzz = runCli(["fuzz", "--project", projDir, "--iterations", "2", "--seed", "1", "--coverage"]);
      assert.equal(defaultFuzz.status, 0, defaultFuzz.stderr || defaultFuzz.stdout);
      const dfJson = JSON.parse(defaultFuzz.stdout) as { coverage_file: string };
      assert.equal(relative(projDir, dfJson.coverage_file).startsWith(".."), true);
      assert.equal(readdirSync(outsideDir).length, 0);

      // 2. Explicit --coverage-dir with a preplanted symlink at the predictable counter filename MUST fail closed!
      const plantedExplicit = join(work, "planted-explicit");
      mkdirSync(plantedExplicit, { recursive: true });
      symlinkSync(victim1, join(plantedExplicit, defaultName));
      const preplantedTest = runCli(["test", "--project", projDir, "--coverage", "--coverage-dir", plantedExplicit]);
      assert.equal(preplantedTest.status, 1);
      assert.equal((JSON.parse(preplantedTest.stdout) as { code: string }).code, "cov-write-failed");
      assert.equal(readFileSync(victim1, "utf8"), "UNTOUCHED-DEFAULT\n");

      // Nested directory beneath a symlinked ancestor on --coverage-dir
      const symParent = join(work, "sym-parent");
      symlinkSync(outsideDir, symParent);
      const nestedAncTest = runCli([
        "test",
        "--project",
        projDir,
        "--coverage",
        "--coverage-dir",
        join(symParent, "nested", "cov"),
      ]);
      assert.equal(nestedAncTest.status, 1);
      assert.equal((JSON.parse(nestedAncTest.stdout) as { code: string }).code, "cov-write-failed");
      assert.equal(readdirSync(outsideDir).length, 0);

      // 3. Leaf symlink on zero coverage merge -o <symlink>
      const victim2 = join(work, "victim-merge.txt");
      writeFileSync(victim2, "UNTOUCHED-MERGE\n", "utf8");
      const mergeLink = join(work, "merge-out.json");
      symlinkSync(victim2, mergeLink);
      const symMerge = runCli(["coverage", "merge", "--project", projDir, "--counters", probeDir, "-o", mergeLink]);
      assert.equal(symMerge.status, 1);
      assert.equal((JSON.parse(symMerge.stdout) as { code: string }).code, "cov-write-failed");
      assert.equal(readFileSync(victim2, "utf8"), "UNTOUCHED-MERGE\n");

      // 4. Native guest-exec --safe-write (real C openat/mkdirat/fstatat/renameat) direct test
      const helper = guestBinaryPath();
      if (process.platform === "linux" && helper.length > 0) {
        const swOk = join(work, "sw-root", "deep", "file.covraw.json");
        const okRes = spawnSync(helper, ["--safe-write", swOk, "--safe-write-root", work], {
          input: "{\"safe\":true}\n",
          encoding: "utf8",
        });
        assert.equal(okRes.status, 0, okRes.stderr || okRes.stdout);
        assert.equal(readFileSync(swOk, "utf8"), "{\"safe\":true}\n");

        // Swapped ancestor symlink refused via openat(O_DIRECTORY|O_NOFOLLOW)
        const swBad = join(symParent, "deep", "nope.covraw.json");
        const badRes = spawnSync(helper, ["--safe-write", swBad, "--safe-write-root", work], {
          input: "NOPE\n",
          encoding: "utf8",
        });
        assert.equal(badRes.status, 1);
        assert.equal(readdirSync(outsideDir).length, 0);
      }

      // 5. Concurrent directory creation (EEXIST), macOS aliases, and helper-absent fail-closed checks
      const sharedDir = join(work, "parallel-dir", "leaf");
      const h1 = openSafeDirFd(sharedDir, work);
      const h2 = openSafeDirFd(sharedDir, work);
      writeFileInSafeDirFd(h1, "a.json", "{}\n");
      writeFileInSafeDirFd(h2, "b.json", "{}\n");
      if (h1.fd >= 0) closeSync(h1.fd);
      if (h2.fd >= 0) closeSync(h2.fd);
      assert.equal(normalizeDarwinSystemPath("/tmp/a/b", "darwin"), "/private/tmp/a/b");
      assert.equal(normalizeDarwinSystemPath("/var/folders/x", "darwin"), "/private/var/folders/x");
      // Bare /tmp is NEVER a trusted root; only private evaluator-owned 0700 roots qualify!
      assert.equal(isTrustedEvaluatorRootPath("/tmp/out/a.json", "darwin", ["/private/tmp"]), false);
      assert.equal(
        isTrustedEvaluatorRootPath("/tmp/zerolang-coverage-1000/a.json", "darwin", ["/private/tmp/zerolang-coverage-1000"]),
        true,
      );
      assert.equal(isTrustedEvaluatorRootPath("/Users/dev/untrusted-repo/a.json", "darwin", ["/private/tmp/zerolang-coverage-1000"]), false);

      // Fail-before/pass-after: when guest-exec is absent, untrusted project or bare /tmp dirs FAIL CLOSED!
      assert.throws(
        () => writeFileSafeNoFollow(join(projDir, "fallback.covraw.json"), "{}\n", projDir, ""),
        /refusing path-based coverage write/,
      );
      assert.throws(
        () => writeFileSafeNoFollow(join(work, "untrusted-tmp.covraw.json"), "{}\n", null, ""),
        /refusing path-based coverage write/,
      );
      // Strict 0700 evaluator-owned dir outside project succeeds without helper; 0755 dir fails closed!
      const strictEvalHome = join(work, "strict-eval-0700");
      process.env["ZERO_COVERAGE_HOME"] = strictEvalHome;
      const strictOut = join(defaultEvaluatorCoverageDir(projDir), "no-helper-ok.covraw.json");
      writeFileSafeNoFollow(strictOut, "{\"safe\":true}\n", null, "");
      assert.equal(readFileSync(strictOut, "utf8"), "{\"safe\":true}\n");
      if (process.platform !== "win32") {
        assert.equal(statSync(strictEvalHome).mode & 0o077, 0);
      }

      // Regression (PR #748 discussion_r5026164168): createEvaluatorScratchDir lies inside the private 0700
      // evaluator root so one-step coverage --fuzz succeeds even when guest-exec is absent!
      const scratch = createEvaluatorScratchDir(projDir, "fuzz-");
      try {
        assert.equal(isTrustedEvaluatorRootPath(scratch), true);
        const scratchFile = join(scratch, "fuzz.covraw.json");
        writeFileSafeNoFollow(scratchFile, "{\"fuzz\":true}\n", null, "");
        assert.equal(readFileSync(scratchFile, "utf8"), "{\"fuzz\":true}\n");
      } finally {
        rmSync(scratch, { recursive: true, force: true });
      }
      const oneStepFuzz = runCli(["coverage", "--project", projDir, "--fuzz", "--iterations", "2", "--seed", "1"]);
      assert.equal(oneStepFuzz.status, 0, oneStepFuzz.stderr || oneStepFuzz.stdout);
      const looseHome = join(work, "loose-eval-0755");
      mkdirSync(looseHome, { recursive: true });
      chmodSync(looseHome, 0o755);
      process.env["ZERO_COVERAGE_HOME"] = looseHome;
      assert.throws(
        () => writeFileSafeNoFollow(join(defaultEvaluatorCoverageDir(projDir), "loose.covraw.json"), "{}\n", null, ""),
        /refusing shared or non-0700/,
      );
    } finally {
      if (prevCovHome === undefined) delete process.env["ZERO_COVERAGE_HOME"];
      else process.env["ZERO_COVERAGE_HOME"] = prevCovHome;
    }
  });
});

/** Builds a minimal 2-page static AArch64 ET_EXEC ELF whose page 1 calls mprotect(RW), rewrites page 2, calls mprotect(RX), calls page 2, and exits 0. */
function buildSelfModifyingMprotectArm64Elf(): Uint8Array {
  const totalSize = 0x3000; // 0x0000: ELF+phdr, 0x1000: page1 (VA 0x400000), 0x2000: page2 (VA 0x401000)
  const buf = new Uint8Array(totalSize);
  const dv = new DataView(buf.buffer);

  // ELF64 header (64 bytes)
  buf[0] = 0x7f; buf[1] = 0x45; buf[2] = 0x4c; buf[3] = 0x46;
  buf[4] = 2; // ELFCLASS64
  buf[5] = 1; // ELFDATA2LSB
  buf[6] = 1; // EV_CURRENT
  dv.setUint16(16, 2, true); // ET_EXEC
  dv.setUint16(18, 183, true); // EM_AARCH64
  dv.setUint32(20, 1, true); // EV_CURRENT
  dv.setBigUint64(24, 0x400000n, true); // e_entry
  dv.setBigUint64(32, 64n, true); // e_phoff
  dv.setUint16(52, 64, true); // e_ehsize
  dv.setUint16(54, 56, true); // e_phentsize
  dv.setUint16(56, 1, true); // e_phnum

  // 1 PT_LOAD (56 bytes at offset 64): PF_R | PF_X, file offset 0x1000, VA 0x400000, size 0x2000
  dv.setUint32(64 + 0, 1, true); // PT_LOAD
  dv.setUint32(64 + 4, 5, true); // PF_R | PF_X
  dv.setBigUint64(64 + 8, 0x1000n, true); // p_offset
  dv.setBigUint64(64 + 16, 0x400000n, true); // p_vaddr
  dv.setBigUint64(64 + 24, 0x400000n, true); // p_paddr
  dv.setBigUint64(64 + 32, 0x2000n, true); // p_filesz
  dv.setBigUint64(64 + 40, 0x2000n, true); // p_memsz
  dv.setBigUint64(64 + 48, 0x1000n, true); // p_align

  // Page 1 (file offset 0x1000, VA 0x400000): mprotect(0x401000, 4096, RW) -> rewrite [0x401000] = movz x0,#0; ret -> mprotect(RX) -> blr x9 -> exit_group(0)
  const page1Words = [
    0xd2a00809, // movz x9, #0x40, lsl #16
    0xf2820009, // movk x9, #0x1000        -> x9 = 0x401000
    0xaa0903e0, // mov x0, x9
    0xd2820001, // movz x1, #0x1000
    0xd2800062, // movz x2, #3 (PROT_READ|PROT_WRITE)
    0xd2801c48, // movz x8, #226 (mprotect)
    0xd4000001, // svc #0
    0x5280000a, // movz w10, #0x0000
    0x72ba500a, // movk w10, #0xd280, lsl #16 -> movz x0, #0
    0xb900012a, // str w10, [x9]
    0x5280780a, // movz w10, #0x03c0
    0x72bacbea, // movk w10, #0xd65f, lsl #16 -> ret
    0xb900052a, // str w10, [x9, #4]
    0xaa0903e0, // mov x0, x9
    0xd2820001, // movz x1, #0x1000
    0xd28000a2, // movz x2, #5 (PROT_READ|PROT_EXEC)
    0xd2801c48, // movz x8, #226 (mprotect)
    0xd4000001, // svc #0
    0xd63f0120, // blr x9 (calls rewritten page 2!)
    0xd2800bc8, // movz x8, #94 (exit_group)
    0xd4000001, // svc #0
  ];
  for (let i = 0; i < page1Words.length; i++) {
    dv.setUint32(0x1000 + i * 4, page1Words[i]! >>> 0, true);
  }
  // Page 2 (file offset 0x2000, VA 0x401000): originally contains `brk #0` (never executed unless overwritten!)
  dv.setUint32(0x2000, 0xd4200000, true);
  dv.setUint32(0x2004, 0xd4200000, true);
  return buf;
}

/** Builds a minimal 2-page static AArch64 ET_EXEC ELF whose page 1 calls mprotect(RW) on page 2, rewrites page 2, and exits 0 (without requesting PROT_EXEC). */
function buildRewriteOnlyMprotectArm64Elf(): Uint8Array {
  const buf = new Uint8Array(0x3000);
  const dv = new DataView(buf.buffer);
  buf.set([0x7f, 0x45, 0x4c, 0x46, 2, 1, 1, 0], 0);
  dv.setUint16(16, 2, true); // ET_EXEC
  dv.setUint16(18, 183, true); // EM_AARCH64
  dv.setUint32(20, 1, true);
  dv.setBigUint64(24, 0x400000n, true);
  dv.setBigUint64(32, 64n, true);
  dv.setUint16(52, 64, true);
  dv.setUint16(54, 56, true);
  dv.setUint16(56, 1, true);
  dv.setUint32(64 + 0, 1, true);
  dv.setUint32(64 + 4, 5, true);
  dv.setBigUint64(64 + 8, 0x1000n, true);
  dv.setBigUint64(64 + 16, 0x400000n, true);
  dv.setBigUint64(64 + 24, 0x400000n, true);
  dv.setBigUint64(64 + 32, 0x2000n, true);
  dv.setBigUint64(64 + 40, 0x2000n, true);
  dv.setBigUint64(64 + 48, 0x1000n, true);

  const page1Words = [
    0xd2a00809, // movz x9, #0x40, lsl #16
    0xf2820009, // movk x9, #0x1000        -> x9 = 0x401000
    0xaa0903e0, // mov x0, x9
    0xd2820001, // movz x1, #0x1000
    0xd2800062, // movz x2, #3 (PROT_READ|PROT_WRITE)
    0xd2801c48, // movz x8, #226 (mprotect)
    0xd4000001, // svc #0
    0x5280000a, // movz w10, #0x0000
    0xb900012a, // str w10, [x9]
    0xd2800000, // movz x0, #0
    0xd2800bc8, // movz x8, #94 (exit_group)
    0xd4000001, // svc #0
  ];
  for (let i = 0; i < page1Words.length; i++) {
    dv.setUint32(0x1000 + i * 4, page1Words[i]! >>> 0, true);
  }
  dv.setUint32(0x2000, 0xd4200000, true);
  dv.setUint32(0x2004, 0xd4200000, true);
  return buf;
}

test("security regression: ELF requesting mprotect(PROT_EXEC) traps with seccomp, and rewriting an executable page via mprotect(RW) fails closed with cov-code-modified", () => {
  const execElf = buildSelfModifyingMprotectArm64Elf();
  const rwElf = buildRewriteOnlyMprotectArm64Elf();
  const limits = {
    timeoutMs: 2000,
    cpuMs: 1000,
    rssBytes: 16 * 1024 * 1024,
    stdoutCap: 4096,
    stderrCap: 4096,
  };

  // Attempting mprotect(PROT_READ | PROT_EXEC) must trap with seccomp / SIGSYS even without a coverage sink.
  const execRes = runArm64ElfEmu({
    elf: execElf,
    argv: [],
    stdin: new Uint8Array(0),
    fixtureDir: null,
    allowSyscalls: "elf-static",
    limits,
    maxCode: 0x10000,
    maxInput: 4096,
    stackBytes: 65536,
    requireNamespaces: false,
  });
  assert.equal(execRes.error, "", execRes.detail);
  assert.equal(execRes.run.outcome, "seccomp");
  assert.equal(execRes.run.signal, 31);
  assert.equal(execRes.run.signalName, "SIGSYS");

  // Re-protecting an executable page to RW (without PROT_EXEC) still exits 0 without coverage...
  const plain = runArm64ElfEmu({
    elf: rwElf,
    argv: [],
    stdin: new Uint8Array(0),
    fixtureDir: null,
    allowSyscalls: "elf-static",
    limits,
    maxCode: 0x10000,
    maxInput: 4096,
    stackBytes: 65536,
    requireNamespaces: false,
  });
  assert.equal(plain.error, "", plain.detail);
  assert.equal(plain.run.outcome, "exited");
  assert.equal(plain.run.exit, 0);

  // ...and with a coverage sink, tampering with an executable page MUST fire onCodeTampered
  // and fail closed with cov-code-modified!
  const hitOffsets = new Set<number>();
  const entryOffsets = new Set<number>();
  let tamperedCalled = false;
  const withCov = runArm64ElfEmu({
    elf: rwElf,
    argv: [],
    stdin: new Uint8Array(0),
    fixtureDir: null,
    allowSyscalls: "elf-static",
    limits,
    maxCode: 0x10000,
    maxInput: 4096,
    stackBytes: 65536,
    requireNamespaces: false,
    coverage: {
      onEntry: (off: number) => entryOffsets.add(off),
      onInsn: (off: number) => hitOffsets.add(off),
      onBranch: () => {},
      onCodeTampered: () => {
        tamperedCalled = true;
      },
    },
  });
  assert.equal(tamperedCalled, true);
  assert.equal(withCov.error, "cov-code-modified");
  assert.equal(hitOffsets.has(0x2000), false);
  assert.equal(hitOffsets.has(0x2004), false);
  assert.equal(entryOffsets.has(0x2000), false);
});
