/**
 * Positive and negative tests for CI `--min*` coverage gates, exact basis-point math,
 * hardened byte- and CFG-pinned `coverage-exclusions.json`, external `--exclusions-policy`,
 * `cov-exclusion-executed`, `cov-exclusion-drift`, `cov-exclusion-budget-exceeded`, and
 * `zero audit` integration.
 */
import assert from "node:assert/strict";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";

import {
  COVERAGE_EXCLUSIONS_POLICY_SCHEMA,
  COVERAGE_EXCLUSIONS_SCHEMA,
  computeExclusionDigests,
  computeExclusionsDigest,
} from "../src/coverage/exclusions.ts";
import { parseThresholdBp } from "../src/coverage/gate.ts";
import { buildProjectCoverageMap } from "../src/coverage/map.ts";
import { loadProject } from "../src/project/project.ts";
import { KEY_PATH_ENV } from "../src/receipt/key.ts";
import { runCli } from "./harness.ts";

// AArch64 count-newlines (10 insns, 40 bytes, 3 branches / 6 arms).
// On stdin "ab" (6162, no newline): 9/10 insns (36/40 bytes = 90.0%), 4/6 branches (66.666...%),
// with insn at offset 0x14 (42 04 00 91, add x2, x2, #1, 4 bytes) uncovered!
const ARM64_COUNT_NL_HEX =
  "020080d2 e10000b4 03144038 7f280071 41000054 42040091 210400f1 61ffff54 e00302aa c0035fd6";

// Simple branchless AArch64 leaf: mov x0, x1; ret (2 insns, 8 bytes, 0 branches -> branches = N/A!)
const ARM64_RET_LEN_HEX = "e00301aa c0035fd6";

function withTempKey<T>(fn: (work: string) => T): T {
  const work = mkdtempSync(join(tmpdir(), "zerolang-cov-gates-"));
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

test("parseThresholdBp enforces exact 0..100 decimal basis-point parsing", () => {
  assert.equal(parseThresholdBp("0"), 0);
  assert.equal(parseThresholdBp("80"), 8000);
  assert.equal(parseThresholdBp("66.66"), 6666);
  assert.equal(parseThresholdBp("66.67"), 6667);
  assert.equal(parseThresholdBp("100"), 10000);
  assert.equal(parseThresholdBp("100.00"), 10000);
  assert.equal(parseThresholdBp("100.01"), null);
  assert.equal(parseThresholdBp("-1"), null);
  assert.equal(parseThresholdBp("80.123"), null);
  assert.equal(parseThresholdBp("abc"), null);
});

test("CI --min* gates enforce exact integer basis-point boundaries, emit full reports on failure, and fail empty metrics", () => {
  withTempKey((work) => {
    const projDir = join(work, "arm64-gate");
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
    const covDir = join(work, "cov");
    assert.equal(runCli(["test", "--project", projDir, "--coverage", "--coverage-dir", covDir]).status, 0);

    // 36/40 bytes = 90.00%, 9/10 insns = 90.00%, 4/6 branches = 66.6666...%, 1/1 routines = 100%, 9/10 lines = 90.00%
    const passExact = runCli([
      "coverage",
      "report",
      "--project",
      projDir,
      "--counters",
      covDir,
      "--min",
      "90",
      "--min-insns",
      "90",
      "--min-branches",
      "66.66",
      "--min-routines",
      "100",
      "--min-lines",
      "90",
    ]);
    assert.equal(passExact.status, 0, passExact.stderr || passExact.stdout);
    const passJson = JSON.parse(passExact.stdout) as { ok: boolean; code: string; gate: { passed: boolean } };
    assert.equal(passJson.ok, true);
    assert.equal(passJson.code, "ok");
    assert.equal(passJson.gate.passed, true);

    // 4/6 = 66.6666...% is STRICTLY BELOW 66.67% (40000 < 6667 * 6 = 40002)!
    const failBp = runCli([
      "coverage",
      "report",
      "--project",
      projDir,
      "--counters",
      covDir,
      "--min-branches",
      "66.67",
    ]);
    assert.equal(failBp.status, 1);
    const failJson = JSON.parse(failBp.stdout) as {
      ok: boolean;
      code: string;
      summary: { branches: { covered: number; total: number } };
      gate: { passed: boolean; failures: { metric: string; code: string }[] };
    };
    assert.equal(failJson.ok, false);
    assert.equal(failJson.code, "cov-below-min");
    assert.equal(failJson.summary.branches.covered, 4);
    assert.equal(failJson.summary.branches.total, 6);
    assert.equal(failJson.gate.passed, false);
    assert.equal(failJson.gate.failures[0]!.metric, "branches");

    // Branchless routine: requesting --min-branches on 0/0 branches fails closed with cov-empty-metric.
    const emptyBrDir = join(work, "arm64-nobr");
    const brTests = join(work, "br-tests.json");
    writeFileSync(
      brTests,
      JSON.stringify({ cases: [{ name: "len2", stdin_hex: "6162", stdout: "2\n", exit: 0 }] }),
      "utf8",
    );
    assert.equal(
      runCli([
        "new",
        emptyBrDir,
        "--template",
        "elf64-pie-arm64",
        "--leaf",
        ARM64_RET_LEN_HEX,
        "--tests-file",
        brTests,
      ]).status,
      0,
    );
    const emptyBrRes = runCli(["coverage", "--project", emptyBrDir, "--min-branches", "50"]);
    assert.equal(emptyBrRes.status, 1);
    const emptyBrJson = JSON.parse(emptyBrRes.stdout) as { ok: boolean; code: string };
    assert.equal(emptyBrJson.ok, false);
    assert.equal(emptyBrJson.code, "cov-empty-metric");

    // Invalid threshold syntax exits 2
    assert.equal(runCli(["coverage", "report", "--project", projDir, "--counters", covDir, "--min", "105"]).status, 2);
  });
});

test("hardened byte- and CFG-pinned coverage-exclusions.json supports gross+adjusted reporting, policy pins, audit, and fails on drift/execution/budget", () => {
  withTempKey((work) => {
    const projDir = join(work, "arm64-excl");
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

    const loaded = loadProject(projDir);
    assert.equal(loaded.ok, true);
    if (!loaded.ok) return;
    const built = buildProjectCoverageMap(loaded.project);
    assert.equal(built.ok, true);
    if (!built.ok) return;
    const routine = built.map.routines[0]!;

    // Exclude the uncovered instruction at offset 0x14 (42 04 00 91, 4 bytes = 10% of 40 gross bytes).
    const digests = computeExclusionDigests(routine, 0x14, 4);
    assert.ok(digests !== null);
    const validEntry = {
      range_id: routine.range_id,
      offset: 0x14,
      length: 4,
      bytes_sha256: digests.bytes_sha256,
      block_context_sha256: digests.block_context_sha256,
      reason: "newline increment path intentionally excluded for test fixture",
      reviewer: "auditor@example",
    };
    const exclPath = join(projDir, "coverage-exclusions.json");
    writeFileSync(
      exclPath,
      JSON.stringify({ schema: COVERAGE_EXCLUSIONS_SCHEMA, max_exclusions: 4, entries: [validEntry] }, null, 2),
      "utf8",
    );

    // 1. zero audit passes with valid coverage-exclusions.json
    const auditOk = runCli(["audit", "--project", projDir]);
    assert.equal(auditOk.status, 0, auditOk.stderr || auditOk.stdout);

    // 2. Collect sealed counters (binding exclusions_digest into subject)
    const covDir = join(work, "cov");
    assert.equal(runCli(["test", "--project", projDir, "--coverage", "--coverage-dir", covDir]).status, 0);

    // 3. Default --max-excluded on a CI gate is 0 -> 10% excluded bytes MUST FAIL with cov-exclusion-budget-exceeded!
    const failBudget = runCli(["coverage", "report", "--project", projDir, "--counters", covDir, "--min", "100"]);
    assert.equal(failBudget.status, 1);
    const failBudgetJson = JSON.parse(failBudget.stdout) as { ok: boolean; code: string };
    assert.equal(failBudgetJson.ok, false);
    assert.equal(failBudgetJson.code, "cov-exclusion-budget-exceeded");

    // 4. Raising --max-excluded 10 + external --exclusions-policy pinning exact digest passes --min 100 on adjusted totals!
    const expectedDigest = computeExclusionsDigest([validEntry]);
    const policyPath = join(work, "policy.json");
    writeFileSync(
      policyPath,
      JSON.stringify({
        schema: COVERAGE_EXCLUSIONS_POLICY_SCHEMA,
        exclusions_digest: expectedDigest,
        max_exclusions: 4,
        max_excluded_pct: 10,
      }),
      "utf8",
    );
    const passAdj = runCli([
      "coverage",
      "report",
      "--project",
      projDir,
      "--counters",
      covDir,
      "--exclusions-policy",
      policyPath,
      "--min",
      "100",
      "--min-insns",
      "100",
      "--min-lines",
      "100",
      "--max-excluded",
      "10",
    ]);
    assert.equal(passAdj.status, 0, passAdj.stderr || passAdj.stdout);
    const passAdjJson = JSON.parse(passAdj.stdout) as {
      ok: boolean;
      exclusions_digest: string;
      excluded: { bytes: number; instructions: number; lines: number };
      gross: { bytes: { covered: number; total: number } };
      summary: { bytes: { covered: number; total: number } };
    };
    assert.equal(passAdjJson.ok, true);
    assert.equal(passAdjJson.exclusions_digest, expectedDigest);
    assert.equal(passAdjJson.excluded.bytes, 4);
    assert.equal(passAdjJson.excluded.instructions, 1);
    assert.equal(passAdjJson.excluded.lines, 1);
    assert.equal(passAdjJson.gross.bytes.total, 40);
    assert.equal(passAdjJson.gross.bytes.covered, 36);
    assert.equal(passAdjJson.summary.bytes.total, 36);
    assert.equal(passAdjJson.summary.bytes.covered, 36);

    // Hex view marks excluded line with X and prints Excluded: 4
    const shown = runCli(["coverage", "show", "--project", projDir, "--counters", covDir]);
    assert.equal(shown.status, 0);
    assert.ok(shown.stdout.includes("Excluded: 4"));
    assert.ok(shown.stdout.includes("     X      - |"));

    // 5. Wrong --exclusions-policy digest fails closed with cov-exclusion-policy-mismatch
    const badPolicy = join(work, "bad-policy.json");
    writeFileSync(
      badPolicy,
      JSON.stringify({
        schema: COVERAGE_EXCLUSIONS_POLICY_SCHEMA,
        exclusions_digest: "sha256:" + "0".repeat(64),
      }),
      "utf8",
    );
    const polFail = runCli([
      "coverage",
      "report",
      "--project",
      projDir,
      "--counters",
      covDir,
      "--exclusions-policy",
      badPolicy,
    ]);
    assert.equal(polFail.status, 1);
    assert.equal((JSON.parse(polFail.stdout) as { code: string }).code, "cov-exclusion-policy-mismatch");

    // 6. Excluding an instruction that ACTUALLY EXECUTED (offset 0x00) fails closed with cov-exclusion-executed!
    const execDigests = computeExclusionDigests(routine, 0x00, 4);
    assert.ok(execDigests !== null);
    const execExclPath = join(work, "exec-excl.json");
    writeFileSync(
      execExclPath,
      JSON.stringify({
        schema: COVERAGE_EXCLUSIONS_SCHEMA,
        entries: [
          {
            range_id: routine.range_id,
            offset: 0x00,
            length: 4,
            bytes_sha256: execDigests.bytes_sha256,
            block_context_sha256: execDigests.block_context_sha256,
            reason: "bad exclusion on executed entry",
            reviewer: "auditor@example",
          },
        ],
      }),
      "utf8",
    );
    // Collect fresh counters without project exclusions so subject.exclusions_digest is null, then pass --exclusions execExclPath
    rmSync(exclPath);
    const covDir2 = join(work, "cov2");
    assert.equal(runCli(["test", "--project", projDir, "--coverage", "--coverage-dir", covDir2]).status, 0);
    const execFail = runCli([
      "coverage",
      "report",
      "--project",
      projDir,
      "--counters",
      covDir2,
      "--exclusions",
      execExclPath,
    ]);
    assert.equal(execFail.status, 1);
    assert.equal((JSON.parse(execFail.stdout) as { code: string }).code, "cov-exclusion-executed");

    // 7. Tampered bytes_sha256 or partial-instruction span fails closed with cov-exclusion-drift in BOTH report and zero audit!
    writeFileSync(
      exclPath,
      JSON.stringify({
        schema: COVERAGE_EXCLUSIONS_SCHEMA,
        entries: [{ ...validEntry, bytes_sha256: "sha256:" + "f".repeat(64) }],
      }),
      "utf8",
    );
    const driftRep = runCli(["coverage", "report", "--project", projDir, "--counters", covDir2]);
    assert.equal(driftRep.status, 1);
    assert.equal((JSON.parse(driftRep.stdout) as { code: string }).code, "cov-exclusion-drift");

    const driftAudit = runCli(["audit", "--project", projDir]);
    assert.equal(driftAudit.status, 1);
    assert.equal((JSON.parse(driftAudit.stdout) as { code: string }).code, "cov-exclusion-drift");

    // Partial-instruction span (length 2 on 4-byte AArch64 insn) -> cov-exclusion-drift
    const partialPath = join(work, "partial-excl.json");
    writeFileSync(
      partialPath,
      JSON.stringify({
        schema: COVERAGE_EXCLUSIONS_SCHEMA,
        entries: [{ ...validEntry, length: 2 }],
      }),
      "utf8",
    );
    const partialRes = runCli([
      "coverage",
      "report",
      "--project",
      projDir,
      "--counters",
      covDir2,
      "--exclusions",
      partialPath,
    ]);
    assert.equal(partialRes.status, 1);
    assert.equal((JSON.parse(partialRes.stdout) as { code: string }).code, "cov-exclusion-drift");
  });
});
