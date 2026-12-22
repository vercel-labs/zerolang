/**
 * Positive and negative tests for built-in AArch64 emulator coverage collection,
 * `zero test --coverage`, `zero fuzz --coverage`, `zero coverage report`, and
 * one-step `zero coverage --project`.
 */
import assert from "node:assert/strict";
import { existsSync, mkdtempSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";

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

    const x64Cov = runCli(["test", "--project", x64Dir, "--coverage"]);
    assert.equal(x64Cov.status, 2);
    assert.equal((JSON.parse(x64Cov.stderr) as { code: string }).code, "cov-backend-unavailable");

    const unv = runCli(["coverage", "--project", x64Dir, "--unverified"]);
    assert.equal(unv.status, 2);
  });
});
