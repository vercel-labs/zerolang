/**
 * Positive and negative tests for CI `--min*` coverage gates, exact basis-point math,
 * hardened byte- and CFG-pinned `coverage-exclusions.json`, external `--exclusions-policy`,
 * `cov-exclusion-executed`, `cov-exclusion-drift`, `cov-exclusion-budget-exceeded`, and
 * `zero audit` integration.
 */
import assert from "node:assert/strict";
import { closeSync, existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, renameSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";

import {
  isAbsoluteOrDriveQualified,
  isTrustedEvaluatorRootPath,
  isWithinRoot,
  normalizeDarwinSystemPath,
  openSafeDirFd,
  writeFileInSafeDirFd,
} from "../src/coverage/safe-io.ts";

import {
  COVERAGE_EXCLUSIONS_POLICY_SCHEMA,
  COVERAGE_EXCLUSIONS_SCHEMA,
  computeExclusionDigests,
  computeExclusionsDigest,
} from "../src/coverage/exclusions.ts";
import { computeCovRawRunId, parseCovRawJson, serializeCovRawFile } from "../src/coverage/covraw.ts";
import { evaluateCoverageGate, parseThresholdBp } from "../src/coverage/gate.ts";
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

  // Incomplete or truncated reports must fail any active gate closed.
  const emptyBucket = {
    total: 10,
    proved: 0,
    tested_only: 10,
    covered: 10,
    uncovered: 0,
    excluded: 0,
    pct_covered: 100,
    pct_proved: 0,
  };
  const baseSummary = {
    scope: "authored" as const,
    require_passing_tests_only: false,
    bytes: emptyBucket,
    instructions: emptyBucket,
    branches: emptyBucket,
    routines: emptyBucket,
    lines: emptyBucket,
  };
  const baseReport = {
    schema: "zerolang-coverage-v1",
    ok: true,
    code: "ok",
    target: "linux-aarch64",
    project: "/tmp/p",
    image_sha256: "sha256:" + "0".repeat(64),
    map_digest: "sha256:" + "0".repeat(64),
    selector_mode: "distinct-arcs" as const,
    scope: "authored" as const,
    complete: true,
    truncated: false,
    saturated: false,
    exclusions_digest: null,
    excluded: { entries: 0, bytes: 0, instructions: 0, branches: 0, lines: 0, routines: 0, pct_of_gross_bytes: 0 },
    gross: baseSummary,
    summary: baseSummary,
    routines: [],
  };
  const gateThresholds = {
    minBytesBp: 8000,
    minInsnsBp: null,
    minBranchesBp: null,
    minRoutinesBp: null,
    minLinesBp: null,
    maxExcludedBp: 0,
  };
  assert.equal(evaluateCoverageGate({ ...baseReport, complete: false }, gateThresholds, false).code, "cov-incomplete");
  assert.equal(evaluateCoverageGate({ ...baseReport, truncated: true }, gateThresholds, false).code, "cov-truncated");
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

    // Security regression: an unsealed counter artifact (or script-tier artifact) that would
    // otherwise pass --min 80 (90% covered!) MUST be refused with cov-untrusted-evidence
    // whenever any gate flag (--min* or --max-excluded) is active, even without --require-sealed!
    const sealedFile = readdirSync(covDir).find((f) => f.endsWith(".covraw.json"));
    assert.ok(sealedFile !== undefined);
    const parsedRes = parseCovRawJson(readFileSync(join(covDir, sealedFile), "utf8"));
    assert.equal(parsedRes.ok, true);
    if (!parsedRes.ok) throw new Error("unreachable");
    const unsealedPath = join(work, "unsealed.covraw.json");
    writeFileSync(unsealedPath, serializeCovRawFile({ ...parsedRes.file, seal: null }) + "\n", "utf8");
    const scriptBase = {
      ...parsedRes.file,
      provenance: "script" as const,
      seal: null,
    };
    const scriptRunId = computeCovRawRunId(scriptBase);
    const scriptPath = join(work, "script.covraw.json");
    writeFileSync(
      scriptPath,
      serializeCovRawFile({ ...scriptBase, run_id: scriptRunId, constituent_run_ids: [scriptRunId] }) + "\n",
      "utf8",
    );

    // Informational report (no gate flags) still accepts unsealed counters for local inspection
    const infoOk = runCli(["coverage", "report", "--project", projDir, "--counters", unsealedPath]);
    assert.equal(infoOk.status, 0, infoOk.stderr || infoOk.stdout);

    // Active --min gate MUST refuse both unsealed direct and unsealed script counters!
    const unsealedMin = runCli(["coverage", "report", "--project", projDir, "--counters", unsealedPath, "--min", "80"]);
    assert.equal(unsealedMin.status, 1);
    assert.equal((JSON.parse(unsealedMin.stdout) as { code: string }).code, "cov-untrusted-evidence");

    const scriptMin = runCli(["coverage", "report", "--project", projDir, "--counters", scriptPath, "--min", "80"]);
    assert.equal(scriptMin.status, 1);
    assert.equal((JSON.parse(scriptMin.stdout) as { code: string }).code, "cov-untrusted-evidence");

    // Active --max-excluded gate MUST also refuse unsealed counters!
    const unsealedBudget = runCli(["coverage", "report", "--project", projDir, "--counters", unsealedPath, "--max-excluded", "5"]);
    assert.equal(unsealedBudget.status, 1);
    assert.equal((JSON.parse(unsealedBudget.stdout) as { code: string }).code, "cov-untrusted-evidence");

    // Forged non-null HMAC seal MUST fail full cryptographic verification under --min and --gate-require-passing-tests!
    const forgedPath = join(work, "forged.covraw.json");
    assert.ok(parsedRes.file.seal !== null);
    writeFileSync(
      forgedPath,
      serializeCovRawFile({ ...parsedRes.file, seal: { ...parsedRes.file.seal, mac: "0".repeat(64) } }) + "\n",
      "utf8",
    );
    const forgedMin = runCli(["coverage", "report", "--project", projDir, "--counters", forgedPath, "--min", "80"]);
    assert.equal(forgedMin.status, 1);
    assert.equal((JSON.parse(forgedMin.stdout) as { code: string }).code, "cov-untrusted-evidence");

    const passOnlyUnsealed = runCli([
      "coverage",
      "report",
      "--project",
      projDir,
      "--counters",
      unsealedPath,
      "--gate-require-passing-tests",
    ]);
    assert.equal(passOnlyUnsealed.status, 1);
    assert.equal((JSON.parse(passOnlyUnsealed.stdout) as { code: string }).code, "cov-untrusted-evidence");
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

    // 4b. Standalone --exclusions-policy with max_excluded_pct (no --min* / --max-excluded) MUST BOTH
    // enforce the policy budget AND cryptographically verify HMAC seals (refusing forged non-null seals)!
    const tightPolPath = join(work, "tight-policy.json");
    writeFileSync(
      tightPolPath,
      JSON.stringify({
        schema: COVERAGE_EXCLUSIONS_POLICY_SCHEMA,
        exclusions_digest: expectedDigest,
        max_exclusions: 4,
        max_excluded_pct: 5,
      }),
      "utf8",
    );
    const tightPolRes = runCli([
      "coverage",
      "report",
      "--project",
      projDir,
      "--counters",
      covDir,
      "--exclusions-policy",
      tightPolPath,
    ]);
    assert.equal(tightPolRes.status, 1);
    assert.equal((JSON.parse(tightPolRes.stdout) as { code: string }).code, "cov-exclusion-budget-exceeded");

    const sealedCovFile = readdirSync(covDir).find((f) => f.endsWith(".covraw.json"));
    assert.ok(sealedCovFile !== undefined);
    const pCov = parseCovRawJson(readFileSync(join(covDir, sealedCovFile), "utf8"));
    assert.equal(pCov.ok, true);
    if (!pCov.ok) throw new Error("unreachable");
    const forgedPolCov = join(work, "forged-pol.covraw.json");
    assert.ok(pCov.file.seal !== null);
    writeFileSync(
      forgedPolCov,
      serializeCovRawFile({ ...pCov.file, seal: { ...pCov.file.seal, mac: "f".repeat(64) } }) + "\n",
      "utf8",
    );
    const forgedPolRes = runCli([
      "coverage",
      "report",
      "--project",
      projDir,
      "--counters",
      forgedPolCov,
      "--exclusions-policy",
      policyPath,
    ]);
    assert.equal(forgedPolRes.status, 1);
    assert.equal((JSON.parse(forgedPolRes.stdout) as { code: string }).code, "cov-untrusted-evidence");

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

    // 8. Regression: one-step coverage with --fuzz works when project has coverage-exclusions.json (same exclusions_digest!)
    writeFileSync(
      exclPath,
      JSON.stringify({ schema: COVERAGE_EXCLUSIONS_SCHEMA, max_exclusions: 4, entries: [validEntry] }, null, 2),
      "utf8",
    );
    // Fuzz iterations may hit 0x14 (newline byte) -> use a non-executed exclusion or check merge compatibility directly!
    const fuzzCovDir = join(work, "fuzz-excl-cov");
    const fuzzRun = runCli([
      "fuzz",
      "--project",
      projDir,
      "--iterations",
      "3",
      "--seed",
      "1",
      "--coverage",
      "--coverage-dir",
      fuzzCovDir,
    ]);
    assert.equal(fuzzRun.status, 0, fuzzRun.stderr || fuzzRun.stdout);
    const mergeBoth = runCli([
      "coverage",
      "merge",
      "--project",
      projDir,
      "--counters",
      covDir,
      "--counters",
      fuzzCovDir,
      "--require-sealed",
      "-o",
      join(work, "merged-excl.covraw.json"),
    ]);
    assert.equal(mergeBoth.status, 0, mergeBoth.stderr || mergeBoth.stdout);

    // 9. Regression: deleting coverage-exclusions.json after sealing counters with it fails with cov-exclusion-drift
    rmSync(exclPath);
    const missingExcl = runCli(["coverage", "report", "--project", projDir, "--counters", covDir]);
    assert.equal(missingExcl.status, 1);
    assert.equal((JSON.parse(missingExcl.stdout) as { code: string }).code, "cov-exclusion-drift");

    // 10. Regression: LCOV export omits a fully excluded routine (matching adjusted JSON report)
    const fullExclDir = join(work, "arm64-full-excl");
    const twoTests = join(work, "two-tests.json");
    writeFileSync(
      twoTests,
      JSON.stringify({ cases: [{ name: "len2", stdin_hex: "6162", stdout: "2\n", exit: 0 }] }),
      "utf8",
    );
    assert.equal(
      runCli([
        "create",
        fullExclDir,
        "--target",
        "linux-aarch64",
        "--range",
        "active_fn:0:128",
        "--range",
        "dead_fn:128:128",
        "--leaf",
        ARM64_RET_LEN_HEX,
        "--tests-file",
        twoTests,
      ]).status,
      0,
    );
    // Write dead_fn bytes too so both ranges have valid instructions
    const fullLoaded = loadProject(fullExclDir);
    assert.equal(fullLoaded.ok, true);
    if (!fullLoaded.ok) return;
    const fullMapRes = buildProjectCoverageMap(fullLoaded.project);
    assert.equal(fullMapRes.ok, true);
    if (!fullMapRes.ok) return;
    const deadRoutine = fullMapRes.map.routines.find((r) => r.range_id === "dead_fn");
    if (deadRoutine !== undefined && deadRoutine.insns.length > 0) {
      const deadSpanLen = deadRoutine.insns.reduce((acc, insn) => acc + insn.length, 0);
      const deadDig = computeExclusionDigests(deadRoutine, 0, deadSpanLen);
      assert.ok(deadDig !== null);
      writeFileSync(
        join(fullExclDir, "coverage-exclusions.json"),
        JSON.stringify({
          schema: COVERAGE_EXCLUSIONS_SCHEMA,
          entries: [
            {
              range_id: "dead_fn",
              offset: 0,
              length: deadSpanLen,
              bytes_sha256: deadDig.bytes_sha256,
              block_context_sha256: deadDig.block_context_sha256,
              reason: "entire routine excluded",
              reviewer: "auditor@example",
            },
          ],
        }),
        "utf8",
      );
      const fCov = join(work, "full-excl-cov");
      assert.equal(runCli(["test", "--project", fullExclDir, "--range", "active_fn", "--coverage", "--coverage-dir", fCov]).status, 0);
      const fInfo = join(work, "full-excl.info");
      const fExp = runCli([
        "coverage",
        "export",
        "--project",
        fullExclDir,
        "--counters",
        fCov,
        "--format",
        "lcov",
        "-o",
        fInfo,
      ]);
      assert.equal(fExp.status, 0, fExp.stderr || fExp.stdout);
      const fExpJson = JSON.parse(fExp.stdout) as { routines: number };
      assert.equal(fExpJson.routines, 1);
    }

    // 11. Security regression: JSON coverage export refuses leaf symlink and symlinked ancestor directory
    const jsonVictim = join(work, "json-victim.txt");
    writeFileSync(jsonVictim, "KEEP-JSON-VICTIM\n", "utf8");
    const jsonLink = join(work, "report-link.json");
    symlinkSync(jsonVictim, jsonLink);
    const jsonLeafRes = runCli([
      "coverage",
      "export",
      "--project",
      projDir,
      "--counters",
      covDir2,
      "--format",
      "json",
      "-o",
      jsonLink,
    ]);
    assert.equal(jsonLeafRes.status, 1);
    assert.equal((JSON.parse(jsonLeafRes.stdout) as { code: string }).code, "cov-write-failed");
    assert.equal(readFileSync(jsonVictim, "utf8"), "KEEP-JSON-VICTIM\n");

    const jsonOutside = join(work, "json-outside");
    mkdirSync(jsonOutside, { recursive: true });
    const jsonSymAnc = join(work, "json-sym-anc");
    symlinkSync(jsonOutside, jsonSymAnc);
    const jsonAncRes = runCli([
      "coverage",
      "export",
      "--project",
      projDir,
      "--counters",
      covDir2,
      "--format",
      "json",
      "-o",
      join(jsonSymAnc, "sub", "report.json"),
    ]);
    assert.equal(jsonAncRes.status, 1);
    assert.equal((JSON.parse(jsonAncRes.stdout) as { code: string }).code, "cov-write-failed");
    assert.equal(existsSync(join(jsonOutside, "sub")), false);

    // 12. Swapped-ancestor symlink refusal via real C openat(O_DIRECTORY|O_NOFOLLOW) + macOS /tmp and /var alias normalization
    if (process.platform === "linux") {
      const raceSub = join(work, "gate-race-sub");
      const raceMoved = join(work, "gate-race-moved");
      const raceVictim = join(work, "gate-race-victim");
      mkdirSync(raceSub, { recursive: true });
      mkdirSync(raceVictim, { recursive: true });
      const handle = openSafeDirFd(raceSub, work);
      try {
        renameSync(raceSub, raceMoved);
        symlinkSync(raceVictim, raceSub);
        assert.throws(() => writeFileInSafeDirFd(handle, "anchored.json", "{\"ok\":true}\n"));
      } finally {
        if (handle.fd >= 0) closeSync(handle.fd);
      }
      assert.equal(readdirSync(raceVictim).length, 0);
    }
    assert.equal(normalizeDarwinSystemPath("/tmp/listings", "darwin"), "/private/tmp/listings");
    assert.equal(normalizeDarwinSystemPath("/var/folders/x", "darwin"), "/private/var/folders/x");
    assert.equal(isTrustedEvaluatorRootPath("/tmp/listings", "darwin", ["/private/tmp"]), false);
    assert.equal(
      isTrustedEvaluatorRootPath("/tmp/zerolang-coverage-1000/listings", "darwin", ["/private/tmp/zerolang-coverage-1000"]),
      true,
    );
    assert.equal(
      isTrustedEvaluatorRootPath("/Users/dev/untrusted-repo/listings", "darwin", ["/private/tmp/zerolang-coverage-1000"]),
      false,
    );

    // 13. Windows cross-drive containment regression (D:\... vs C:\... must fail closed)
    assert.equal(isAbsoluteOrDriveQualified("D:\\evil\\out.json"), true);
    assert.equal(isWithinRoot("D:\\evil\\out.json", "C:\\Users\\eval\\cov"), false);
    assert.equal(isWithinRoot("\\\\evil\\share\\out.json", "C:\\Users\\eval\\cov"), false);
    assert.equal(isWithinRoot("C:\\Users\\eval\\cov\\sub\\out.json", "C:\\Users\\eval\\cov"), true);
    assert.equal(isTrustedEvaluatorRootPath("D:\\evil\\out.json", "win32", ["C:\\Users\\eval\\cov"]), false);
    assert.equal(isTrustedEvaluatorRootPath("C:\\Users\\eval\\cov\\out.json", "win32", ["C:\\Users\\eval\\cov"]), true);

    // 14. coverage export AND coverage show MUST enforce --exclusions-policy max_excluded_pct (fail closed!)
    writeFileSync(
      exclPath,
      JSON.stringify({ schema: COVERAGE_EXCLUSIONS_SCHEMA, max_exclusions: 4, entries: [validEntry] }, null, 2),
      "utf8",
    );
    const tightExportOut = join(work, "tight-export.info");
    const tightExpRes = runCli([
      "coverage",
      "export",
      "--project",
      projDir,
      "--counters",
      covDir,
      "--exclusions",
      exclPath,
      "--exclusions-policy",
      tightPolPath,
      "--format",
      "lcov",
      "-o",
      tightExportOut,
    ]);
    assert.equal(tightExpRes.status, 1);
    assert.equal((JSON.parse(tightExpRes.stdout) as { code: string }).code, "cov-exclusion-budget-exceeded");
    assert.equal(existsSync(tightExportOut), false);

    const tightShowRes = runCli([
      "coverage",
      "show",
      "--project",
      projDir,
      "--counters",
      covDir,
      "--exclusions",
      exclPath,
      "--exclusions-policy",
      tightPolPath,
    ]);
    assert.equal(tightShowRes.status, 1);
    assert.equal((JSON.parse(tightShowRes.stdout) as { code: string }).code, "cov-exclusion-budget-exceeded");

    // 15. gross.lines MUST NOT count a source line as covered when it contains both a covered
    // instruction and an excluded (uncovered) instruction (while adjusted lines DOES count it covered)!
    const mixedSrc = join(work, "mixed-line.hex");
    // Put ALL instructions of the routine on a single hex line so line 1 contains both executed and excluded insns!
    const allBytesHex = Array.from(loaded.project.app).map((b) => b.toString(16).padStart(2, "0")).join(" ");
    writeFileSync(mixedSrc, "0000: " + allBytesHex + "\n", "utf8");
    const mixedRep = runCli([
      "coverage",
      "report",
      "--project",
      projDir,
      "--counters",
      covDir,
      "--exclusions",
      exclPath,
      "--source",
      mixedSrc,
      "--json",
    ]);
    assert.equal(mixedRep.status, 0, mixedRep.stderr || mixedRep.stdout);
    const mixedJson = JSON.parse(mixedRep.stdout) as {
      summary: { lines: { total: number; tested_only: number } };
      gross: { lines: { total: number; tested_only: number } };
    };
    assert.equal(mixedJson.summary.lines.total, 1);
    assert.equal(mixedJson.summary.lines.tested_only, 1);
    assert.equal(mixedJson.gross.lines.total, 1);
    assert.equal(mixedJson.gross.lines.tested_only, 0);

    // 16. Live-but-untested exclusion regression (PR #754): if fuzzing executed an excluded
    // instruction while passing tests did NOT, `--gate-require-passing-tests` MUST still refuse
    // the exclusion with `cov-exclusion-executed` ("live-but-untested exclusion") across report,
    // export, and show — never letting a candidate shrink the denominator for --min gates!
    const liveProj = join(work, "arm64-live-fuzz-excl");
    const liveTests = join(work, "live-tests.json");
    // Test suite ONLY passes empty input ("") -> cbz branch taken, skips the loop body (insns 2..7)!
    writeFileSync(
      liveTests,
      JSON.stringify({ cases: [{ name: "empty", stdin_hex: "", stdout: "0\n", exit: 0 }] }),
      "utf8",
    );
    assert.equal(
      runCli([
        "new",
        liveProj,
        "--template",
        "elf64-pie-arm64",
        "--leaf",
        ARM64_COUNT_NL_HEX,
        "--tests-file",
        liveTests,
      ]).status,
      0,
    );
    const liveLoaded = loadProject(liveProj);
    assert.equal(liveLoaded.ok, true);
    if (!liveLoaded.ok) return;
    const liveMapRes = buildProjectCoverageMap(liveLoaded.project);
    assert.equal(liveMapRes.ok, true);
    if (!liveMapRes.ok) return;
    const liveRoutine = liveMapRes.map.routines[0]!;
    // Exclude loop instruction at offset 0x08 (not hit by empty test, WILL be hit by fuzzing non-empty inputs!)
    const loopDig = computeExclusionDigests(liveRoutine, 0x08, 4);
    assert.ok(loopDig !== null);
    if (loopDig === null) return;
    const liveExclEntry = {
      range_id: liveRoutine.range_id,
      offset: 0x08,
      length: 4,
      bytes_sha256: loopDig.bytes_sha256,
      block_context_sha256: loopDig.block_context_sha256,
      reason: "claims loop body is dead even though fuzzing reaches it",
      reviewer: "auditor@example",
    };
    writeFileSync(
      join(liveProj, "coverage-exclusions.json"),
      JSON.stringify({ schema: COVERAGE_EXCLUSIONS_SCHEMA, max_exclusions: 4, entries: [liveExclEntry] }, null, 2),
      "utf8",
    );
    const liveTestCov = join(work, "live-test-cov");
    const liveFuzzCov = join(work, "live-fuzz-cov");
    assert.equal(
      runCli(["test", "--project", liveProj, "--coverage", "--coverage-dir", liveTestCov]).status,
      0,
    );
    const liveFuzzRun = runCli([
      "fuzz",
      "--project",
      liveProj,
      "--iterations",
      "20",
      "--seed",
      "1",
      "--coverage",
      "--coverage-dir",
      liveFuzzCov,
    ]);
    assert.equal(liveFuzzRun.status, 0, liveFuzzRun.stderr || liveFuzzRun.stdout);
    // Report with --gate-require-passing-tests + generous --max-excluded MUST STILL FAIL with cov-exclusion-executed!
    const liveRep = runCli([
      "coverage",
      "report",
      "--project",
      liveProj,
      "--counters",
      liveTestCov,
      "--counters",
      liveFuzzCov,
      "--gate-require-passing-tests",
      "--max-excluded",
      "50",
      "--min",
      "10",
    ]);
    assert.equal(liveRep.status, 1);
    const liveRepJson = JSON.parse(liveRep.stdout) as { code: string; message: string };
    assert.equal(liveRepJson.code, "cov-exclusion-executed");
    assert.ok(liveRepJson.message.includes("live-but-untested"), liveRepJson.message);

    // Export and show with --gate-require-passing-tests MUST also refuse the fuzz-executed exclusion!
    const liveExp = runCli([
      "coverage",
      "export",
      "--project",
      liveProj,
      "--counters",
      liveTestCov,
      "--counters",
      liveFuzzCov,
      "--gate-require-passing-tests",
      "--format",
      "json",
      "-o",
      join(work, "live-should-not-write.json"),
    ]);
    assert.equal(liveExp.status, 1);
    assert.equal((JSON.parse(liveExp.stdout) as { code: string }).code, "cov-exclusion-executed");
    assert.equal(existsSync(join(work, "live-should-not-write.json")), false);

    const liveShow = runCli([
      "coverage",
      "show",
      "--project",
      liveProj,
      "--counters",
      liveTestCov,
      "--counters",
      liveFuzzCov,
      "--gate-require-passing-tests",
    ]);
    assert.equal(liveShow.status, 1);
    assert.equal((JSON.parse(liveShow.stdout) as { code: string }).code, "cov-exclusion-executed");
  });
});
