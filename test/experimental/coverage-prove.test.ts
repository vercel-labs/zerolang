/**
 * Positive and negative tests for opt-in proof coverage (`zero --experimental=prove coverage ...`):
 * - Experimental opt-in guard (refused with exit 2 without `--experimental=prove`)
 * - All 5 gate-grade proof verification rules (trusted solver config, HMAC seal, complete VCs,
 *   explicit `--spec` binding, exact target/subject/func-index match)
 * - Negative tests: forged/unsealed receipt, stand-in `z3` on `PATH` (`solver_trusted: false`),
 *   `smt-only`, `SIDE_CHANNEL_PROVED` metadata-only, two identical wasm bodies with only func 0
 *   proved, `fragment_exits` boundary, interior slice (`slice_offset > file_offset`), and
 *   `routine-only` vs `entry-witness` (never crediting unproved arms)
 * - Separate physical `proved.info` (`TN:proved`) LCOV export with `-` for `infeasible-under-spec`
 *   (kept in denominator), `PT`/`P`/`#####` hex view, and `--min-proved` / `--min-covered` gates.
 */
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";

import { buildCovRawFile, computeCovRawRunId, serializeCovRawFile } from "../../src/coverage/covraw.ts";
import { buildProjectCoverageMap, buildWasmCoverageMap } from "../../src/coverage/map.ts";
import type { CoverageMap, MappedInsn } from "../../src/coverage/types.ts";
import {
  buildEntryWitnessPathCoverage,
  buildProofAssumptionLedger,
  buildProofSubject,
  computeProofReceiptSeal,
  extractElf64RoLayoutForSlice,
  routineOnlyPathCoverage,
  verifyReceiptRodataBinding,
  type ProofAssumptionEntry,
  type ProofPathCoverage,
  type ProofSealPayload,
} from "../../src/experimental/prove/attestation.ts";
import { buildProofCoverageOverlay } from "../../src/experimental/prove/coverage-bridge.ts";
import { evaluateProofReceiptPolicy } from "../../src/experimental/prove/policy-adapter.ts";
import { computeQuerySetDigest, type SolvedQueryRecord } from "../../src/experimental/prove/solver.ts";
import { PROOF_RECEIPT_SCHEMA } from "../../src/experimental/prove/types.ts";
import { loadProject, testsDigest } from "../../src/project/project.ts";
import { KEY_PATH_ENV, openEvaluatorKey } from "../../src/receipt/key.ts";
import { runCli } from "../harness.ts";

const ARM64_COUNT_NL_HEX =
  "020080d2 e10000b4 03144038 7f280071 41000054 42040091 210400f1 61ffff54 e00302aa c0035fd6";

// Wasm32 module with TWO IDENTICAL function bodies (func 0 exported as "dup_a", func 1 as "dup_b")!
const WASM32_TWO_IDENTICAL = Uint8Array.from([
  0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
  0x01, 0x05, 0x01, 0x60, 0x00, 0x01, 0x7f, // () -> i32
  0x03, 0x03, 0x02, 0x00, 0x00, // 2 funcs of type 0
  0x07, 0x11, 0x02,
  0x05, 0x64, 0x75, 0x70, 0x5f, 0x61, 0x00, 0x00, // "dup_a" -> func 0
  0x05, 0x64, 0x75, 0x70, 0x5f, 0x62, 0x00, 0x01, // "dup_b" -> func 1
  0x0a, 0x0b, 0x02,
  0x04, 0x00, 0x41, 0x07, 0x0b, // func 0: i32.const 7
  0x04, 0x00, 0x41, 0x07, 0x0b, // func 1: identical body i32.const 7!
]);

const SHA_SOLVER = "sha256:" + "1".repeat(64);
const SHA_VC = "sha256:" + "2".repeat(64);

function withTempKey<T>(fn: (work: string, key: string) => T): T {
  const work = mkdtempSync(join(tmpdir(), "zerolang-cov-prove-"));
  const keyFile = join(work, "eval.key");
  const prev = process.env[KEY_PATH_ENV];
  process.env[KEY_PATH_ENV] = keyFile;
  try {
    const kRes = openEvaluatorKey();
    assert.equal(kRes.ok, true);
    if (!kRes.ok) throw new Error("unreachable");
    return fn(work, kRes.key);
  } finally {
    if (prev === undefined) delete process.env[KEY_PATH_ENV];
    else process.env[KEY_PATH_ENV] = prev;
    rmSync(work, { recursive: true, force: true });
  }
}

function makeSignedReceipt(opts: {
  target: "linux-x86_64" | "linux-aarch64" | "wasm32" | "wasm64";
  imageSha256: string;
  sliceOffset: number;
  sliceLength: number;
  wasmFuncIndex: number | null;
  fragmentExits?: readonly number[];
  specSha256: string;
  pathCoverage: ProofPathCoverage;
  key: string | null;
  verdict?: string;
  profile?: string;
  solverTrusted?: boolean;
  cacheHit?: boolean;
  assumptionLedger?: readonly ProofAssumptionEntry[];
  codeVa?: number | null;
  rodataVa?: number | null;
  rodataBytes?: number | null;
  rodataPie?: boolean | null;
  rodataSha256?: string | null;
}): string {
  const lowering =
    opts.target === "linux-x86_64"
      ? "x64-ir-v1"
      : opts.target === "linux-aarch64"
        ? "arm64-v1"
        : opts.target === "wasm32"
          ? "wasm32-v1"
          : "wasm64-v1";
  const ir_schema = opts.target === "linux-x86_64" ? "zerolang-ir-x64-v1" : null;
  const verdict = opts.verdict ?? "PROVED";
  const profile = opts.profile ?? "zerolang-leaf-v1";
  const solverTrusted = opts.solverTrusted ?? true;
  const subject = buildProofSubject({
    codeSha256: opts.imageSha256,
    linkedImageSha256: opts.imageSha256,
    sliceOffset: opts.sliceOffset,
    sliceLength: opts.sliceLength,
    wasmFuncIndex: opts.wasmFuncIndex,
    fragmentExits: opts.fragmentExits ?? [],
  });
  const sideChannel =
    verdict === "SIDE_CHANNEL_PROVED"
      ? {
          checked: true,
          ok: true,
          model: (opts.target === "linux-aarch64"
            ? "aarch64-dit-v1"
            : opts.target === "wasm32"
              ? "wasm32-ct-v1"
              : opts.target === "wasm64"
                ? "wasm64-ct-v1"
                : "x86_64-doitm-v1") as "x86_64-doitm-v1" | "aarch64-dit-v1" | "wasm32-ct-v1" | "wasm64-ct-v1",
          assumed_cpu_feature: opts.target === "linux-aarch64" ? "DIT" : "DOITM",
          cpu_timing_mode_attested: false as const,
          latency_table_sha256: SHA_VC,
          transfer_tables_sha256: SHA_SOLVER,
          constant_time: true,
          secret_erasure: "proved" as const,
          declassified: [],
          erased_regs_checked: 1,
          erased_stack_bytes: 0,
          erased_memory_spans: 0,
        }
      : { checked: false, skipped_by_mode: true };
  const proofMode = verdict === "SIDE_CHANNEL_PROVED" ? "side-channel" : "functional";
  const contractSha256 =
    verdict === "SIDE_CHANNEL_PROVED" && (opts.target === "linux-x86_64" || opts.target === "linux-aarch64")
      ? SHA_VC
      : null;
  const payload: ProofSealPayload = {
    schema: PROOF_RECEIPT_SCHEMA,
    lowering,
    ir_schema,
    ok: true,
    verdict,
    target: opts.target,
    proof_mode: proofMode,
    profile,
    code_sha256: opts.imageSha256,
    code_va: opts.codeVa ?? null,
    rodata_va: opts.rodataVa ?? null,
    rodata_bytes: opts.rodataBytes ?? null,
    ...(opts.rodataPie !== undefined ? { rodata_pie: opts.rodataPie } : {}),
    rodata_sha256: opts.rodataSha256 ?? null,
    contract_sha256: contractSha256,
    spec_sha256: opts.specSha256,
    hints_sha256: null,
    vc_set_sha256: SHA_VC,
    solved_query_set_sha256: SHA_VC,
    solver: "z3",
    solver_version: "4.13.0",
    solver_mode: "single",
    solver_binary_sha256: SHA_SOLVER,
    solver_trusted: solverTrusted,
    rlimit: 5000000,
    side_channel: sideChannel,
    subject,
    path_coverage: opts.pathCoverage,
    ...(opts.assumptionLedger !== undefined ? { assumption_ledger: opts.assumptionLedger } : {}),
  };
  const seal = opts.key !== null ? computeProofReceiptSeal(payload, opts.key) : null;
  return JSON.stringify({
    schema: PROOF_RECEIPT_SCHEMA,
    lowering,
    ir_schema,
    ok: true,
    verdict,
    target: opts.target,
    code: "ok",
    proof_mode: proofMode,
    profile,
    code_bytes: opts.sliceLength,
    insn_count: 1,
    code_sha256: opts.imageSha256,
    code_va: opts.codeVa ?? null,
    rodata_va: opts.rodataVa ?? null,
    rodata_offset: null,
    rodata_bytes: opts.rodataBytes ?? null,
    ...(opts.rodataPie !== undefined ? { rodata_pie: opts.rodataPie } : {}),
    rodata_sha256: opts.rodataSha256 ?? null,
    elf_segment_align: null,
    contract_sha256: contractSha256,
    spec_sha256: opts.specSha256,
    hints_sha256: null,
    vc_set_sha256: SHA_VC,
    solved_query_set_sha256: SHA_VC,
    solver: "z3",
    solver_version: "4.13.0",
    solver_mode: "single",
    solver_binary_sha256: SHA_SOLVER,
    solver_trusted: solverTrusted,
    secondary_solver: null,
    secondary_solver_version: null,
    crosscheck: { enabled: false, agreed: 0, disagreed: 0, ineligible: 0 },
    rlimit: 5000000,
    cache: { enabled: opts.cacheHit === true, hit: opts.cacheHit === true, key: null },
    counterexample: null,
    vcs: [
      {
        name: "non_vacuity",
        kind: "non_vacuity",
        status: "sat",
        ms: 1,
        sha256: SHA_VC,
        reduction_checked: false,
        reduction_status: "none",
        solved_query_digests: [SHA_VC],
      },
      {
        name: "post",
        kind: "proof",
        status: "unsat",
        ms: 2,
        sha256: SHA_VC,
        reduction_checked: false,
        reduction_status: "none",
        solved_query_digests: [SHA_VC],
      },
    ],
    solved_queries: [
      {
        vc_name: "post",
        role: "original",
        part_index: null,
        query_sha256: SHA_VC,
        solver: "z3",
        status: "unsat",
        ms: 2,
        reduction_checked: false,
        callee_target: null,
      },
    ],
    side_channel: sideChannel,
    subject,
    path_coverage: opts.pathCoverage,
    ...(opts.assumptionLedger !== undefined ? { assumption_ledger: opts.assumptionLedger } : {}),
    seal,
  });
}

test("proof coverage requires --experimental=prove, enforces all 5 trust rules, exports proved.info, and renders PT/P/#####", () => {
  withTempKey((work, key) => {
    const projDir = join(work, "arm64-proj");
    const testsPath = join(work, "tests.json");
    writeFileSync(
      testsPath,
      JSON.stringify({ cases: [{ name: "no_nl", stdin_hex: "6162", stdout: "0\n", exit: 0 }] }),
      "utf8",
    );
    assert.equal(
      runCli(["new", projDir, "--template", "elf64-pie-arm64", "--leaf", ARM64_COUNT_NL_HEX, "--tests-file", testsPath]).status,
      0,
    );
    const covDir = join(work, "cov");
    assert.equal(runCli(["test", "--project", projDir, "--coverage", "--coverage-dir", covDir]).status, 0);
    const covFile = join(covDir, readdirSync(covDir).find((f) => f.endsWith(".covraw.json"))!);

    const loaded = loadProject(projDir);
    assert.equal(loaded.ok, true);
    if (!loaded.ok) throw new Error("unreachable");
    const built = buildProjectCoverageMap(loaded.project);
    assert.equal(built.ok, true);
    if (!built.ok) throw new Error("unreachable");
    const routine = built.map.routines[0]!;
    const specPath = join(work, "spec.json");
    const specText = JSON.stringify({ schema: "zerolang-spec-v1", spec: "count-newlines" });
    writeFileSync(specPath, specText, "utf8");
    const specSha = "sha256:" + createHash("sha256").update(specText, "utf8").digest("hex");

    // 1. Main-CLI `zero coverage --with-proofs` / `--proof` runs without `--experimental=prove`
    //    (an unsealed/non-receipt file is audited as rejected with 0 proved routines and no experimental stamp).
    const mainCov = runCli(["coverage", "report", "--project", projDir, "--with-proofs", "--proof", specPath]);
    assert.equal(mainCov.status, 0, mainCov.stdout + mainCov.stderr);
    const mainCovJson = JSON.parse(mainCov.stdout) as {
      experimental?: string;
      proved: { routines: { covered: number } };
      audits: Array<{ status: string }>;
    };
    assert.equal("experimental" in mainCovJson, false);
    assert.equal(mainCovJson.proved.routines.covered, 0);
    assert.equal(mainCovJson.audits.some((a) => a.status === "rejected"), true);

    // 2. Valid entry-witness receipt covering 9/10 insns + 4 feasible arms + 1 infeasible-under-spec arm
    const allOffsets = routine.insns.map((x) => x.image_offset);
    const provedOffsets = allOffsets.slice(0, 9); // leave 10th insn unproved to verify P/PT/##### + partial proved
    const br0 = routine.branches[0]!;
    const br1 = routine.branches[1]!;
    const entryWitnessPc = buildEntryWitnessPathCoverage({
      feasibleInsns: provedOffsets,
      feasibleArms: [
        { image_offset: br0.image_offset, arm: 0 },
        { image_offset: br0.image_offset, arm: 1 },
        { image_offset: br1.image_offset, arm: 0 },
      ],
      infeasibleArms: [{ image_offset: br1.image_offset, arm: 1 }],
      unknownArms: [],
    });
    const goodProof = join(work, "good.proof.json");
    writeFileSync(
      goodProof,
      makeSignedReceipt({
        target: "linux-aarch64",
        imageSha256: built.map.image_sha256,
        sliceOffset: routine.file_offset,
        sliceLength: routine.used_length,
        wasmFuncIndex: null,
        specSha256: specSha,
        pathCoverage: entryWitnessPc,
        key,
      }),
      "utf8",
    );

    const goodRep = runCli([
      "--experimental=prove",
      "coverage",
      "report",
      "--project",
      projDir,
      "--counters",
      covFile,
      "--proof",
      goodProof,
      "--spec",
      specPath,
      "--min-proved",
      "90",
      "--min-covered",
      "100",
    ]);
    assert.equal(goodRep.status, 0, goodRep.stderr || goodRep.stdout);
    const gj = JSON.parse(goodRep.stdout) as {
      ok: boolean;
      proved: { bytes: { covered: number; total: number }; branches: { covered: number; infeasible_under_spec: number; total: number } };
      covered: { bytes: { covered: number; total: number } };
      routines: { routine_spec_proved: boolean; all_instructions_proved: boolean }[];
    };
    assert.equal(gj.ok, true);
    assert.equal(gj.proved.bytes.covered, 36);
    assert.equal(gj.proved.bytes.total, 40);
    // Infeasible arm stays in denominator (total=6, covered=3, infeasible_under_spec=1)!
    assert.equal(gj.proved.branches.total, 6);
    assert.equal(gj.proved.branches.covered, 3);
    assert.equal(gj.proved.branches.infeasible_under_spec, 1);
    // Tested (insns 0..4, 6..9) OR Proved (insns 0..8) covers ALL 10/10 instructions = 40/40 bytes!
    assert.equal(gj.covered.bytes.covered, 40);
    assert.equal(gj.routines[0]!.routine_spec_proved, true);
    assert.equal(gj.routines[0]!.all_instructions_proved, false);

    // 3. Separate physical proved.info (TN:proved) emits `-` for infeasible-under-spec arm!
    const provedInfo = join(work, "proved.info");
    const expRes = runCli([
      "--experimental=prove",
      "coverage",
      "export",
      "--project",
      projDir,
      "--proof",
      goodProof,
      "--spec",
      specPath,
      "--proved-out",
      provedInfo,
    ]);
    assert.equal(expRes.status, 0, expRes.stderr || expRes.stdout);
    const pLcov = readFileSync(provedInfo, "utf8");
    assert.ok(pLcov.includes("TN:proved\n"));
    assert.ok(pLcov.includes(",-")); // infeasible-under-spec BRDA marker!
    assert.ok(pLcov.includes("BRF:6\n"));
    assert.ok(pLcov.includes("BRH:3\n"));

    // 4. Annotated hex view renders PT (proved+tested), P (proved-only on uncovered add x2), and hit count (tested-only on ret)!
    const showRes = runCli([
      "--experimental=prove",
      "coverage",
      "show",
      "--project",
      projDir,
      "--counters",
      covFile,
      "--proof",
      goodProof,
      "--spec",
      specPath,
    ]);
    assert.equal(showRes.status, 0, showRes.stderr || showRes.stdout);
    assert.ok(showRes.stdout.includes("    PT"));
    assert.ok(showRes.stdout.includes("     P"));

    // 5. NEGATIVE TESTS:
    // 5a. Forged/unsealed receipt -> claimed only, fails --min-proved 1
    const unsealedProof = join(work, "unsealed.proof.json");
    writeFileSync(
      unsealedProof,
      makeSignedReceipt({
        target: "linux-aarch64",
        imageSha256: built.map.image_sha256,
        sliceOffset: routine.file_offset,
        sliceLength: routine.used_length,
        wasmFuncIndex: null,
        specSha256: specSha,
        pathCoverage: entryWitnessPc,
        key: null,
      }),
      "utf8",
    );
    const unsealedRes = runCli([
      "--experimental=prove", "coverage", "report", "--project", projDir,
      "--proof", unsealedProof, "--spec", specPath, "--min-proved", "1",
    ]);
    assert.equal(unsealedRes.status, 1);
    assert.equal((JSON.parse(unsealedRes.stdout) as { audits: { status: string }[] }).audits[0]!.status, "claimed");

    // 5b. Stand-in z3 on PATH (solver_trusted: false) -> claimed only, fails --min-proved 1
    const pathSolverProof = join(work, "path-solver.proof.json");
    writeFileSync(
      pathSolverProof,
      makeSignedReceipt({
        target: "linux-aarch64",
        imageSha256: built.map.image_sha256,
        sliceOffset: routine.file_offset,
        sliceLength: routine.used_length,
        wasmFuncIndex: null,
        specSha256: specSha,
        pathCoverage: entryWitnessPc,
        key,
        solverTrusted: false,
      }),
      "utf8",
    );
    const pathSolverRes = runCli([
      "--experimental=prove", "coverage", "report", "--project", projDir,
      "--proof", pathSolverProof, "--spec", specPath, "--min-proved", "1",
    ]);
    assert.equal(pathSolverRes.status, 1);
    assert.equal((JSON.parse(pathSolverRes.stdout) as { audits: { reason: string }[] }).audits[0]!.reason, "untrusted-solver-path");

    // 5c. smt-only profile -> rejected
    const smtOnlyProof = join(work, "smt-only.proof.json");
    writeFileSync(
      smtOnlyProof,
      makeSignedReceipt({
        target: "linux-aarch64",
        imageSha256: built.map.image_sha256,
        sliceOffset: routine.file_offset,
        sliceLength: routine.used_length,
        wasmFuncIndex: null,
        specSha256: specSha,
        pathCoverage: entryWitnessPc,
        key,
        profile: "smt-only",
      }),
      "utf8",
    );
    const smtRes = runCli([
      "--experimental=prove", "coverage", "report", "--project", projDir,
      "--proof", smtOnlyProof, "--spec", specPath, "--min-proved", "1",
    ]);
    assert.equal(smtRes.status, 1);
    assert.equal((JSON.parse(smtRes.stdout) as { audits: { reason: string }[] }).audits[0]!.reason, "smt-only-refused");

    // 5d. SIDE_CHANNEL_PROVED sets side_channel_proved metadata only (0 functional proved credit!)
    const scProof = join(work, "sc.proof.json");
    writeFileSync(
      scProof,
      makeSignedReceipt({
        target: "linux-aarch64",
        imageSha256: built.map.image_sha256,
        sliceOffset: routine.file_offset,
        sliceLength: routine.used_length,
        wasmFuncIndex: null,
        specSha256: specSha,
        pathCoverage: entryWitnessPc,
        key,
        verdict: "SIDE_CHANNEL_PROVED",
      }),
      "utf8",
    );
    const scRes = runCli([
      "--experimental=prove", "coverage", "report", "--project", projDir,
      "--proof", scProof, "--spec", specPath,
    ]);
    assert.equal(scRes.status, 0);
    const scJson = JSON.parse(scRes.stdout) as { routines: { routine_spec_proved: boolean; side_channel_proved: boolean }[] };
    assert.equal(scJson.routines[0]!.routine_spec_proved, false);
    assert.equal(scJson.routines[0]!.side_channel_proved, true);

    // 5d-neg (regression): unsealed SIDE_CHANNEL_PROVED MUST NOT set side_channel_proved!
    const unsealedScProof = join(work, "unsealed-sc.proof.json");
    writeFileSync(
      unsealedScProof,
      makeSignedReceipt({
        target: "linux-aarch64",
        imageSha256: built.map.image_sha256,
        sliceOffset: routine.file_offset,
        sliceLength: routine.used_length,
        wasmFuncIndex: null,
        specSha256: specSha,
        pathCoverage: entryWitnessPc,
        key: null,
        verdict: "SIDE_CHANNEL_PROVED",
      }),
      "utf8",
    );
    const unsealedScRes = runCli([
      "--experimental=prove", "coverage", "report", "--project", projDir,
      "--proof", unsealedScProof, "--spec", specPath,
    ]);
    assert.equal(unsealedScRes.status, 0);
    const unsealedScJson = JSON.parse(unsealedScRes.stdout) as {
      routines: { routine_spec_proved: boolean; side_channel_proved: boolean; claimed_only: boolean }[];
      audits: { reason: string; side_channel_proved: boolean }[];
    };
    assert.equal(unsealedScJson.routines[0]!.routine_spec_proved, false);
    assert.equal(unsealedScJson.routines[0]!.side_channel_proved, false);
    assert.equal(unsealedScJson.routines[0]!.claimed_only, true);
    assert.equal(unsealedScJson.audits[0]!.reason, "unsealed-or-invalid-seal");

    // 5d-dir (regression): --counters accepts a directory of .covraw.json files!
    const dirCountersRes = runCli([
      "--experimental=prove", "coverage", "report", "--project", projDir,
      "--counters", covDir, "--proof", goodProof, "--spec", specPath, "--min-covered", "100",
    ]);
    assert.equal(dirCountersRes.status, 0, dirCountersRes.stdout || dirCountersRes.stderr);

    // 5d-fmt (regression): export rejects unsupported --format cobertura (exit 2) and supports --format json!
    const badFmtOut = join(work, "bad-cobertura.xml");
    const badFmtRes = runCli([
      "--experimental=prove", "coverage", "export", "--project", projDir,
      "--proof", goodProof, "--spec", specPath, "--format", "cobertura", "-o", badFmtOut,
    ]);
    assert.equal(badFmtRes.status, 2);
    const jsonFmtOut = join(work, "proved-report.json");
    const jsonFmtRes = runCli([
      "--experimental=prove", "coverage", "export", "--project", projDir,
      "--proof", goodProof, "--spec", specPath, "--format", "json", "-o", jsonFmtOut,
    ]);
    assert.equal(jsonFmtRes.status, 0, jsonFmtRes.stdout || jsonFmtRes.stderr);
    const exportedReport = JSON.parse(readFileSync(jsonFmtOut, "utf8")) as { experimental?: string; proved: { routines: { covered: number } } };
    assert.equal("experimental" in exportedReport, false);
    assert.equal(exportedReport.proved.routines.covered, 1);

    // 5e. Interior slice (slice_offset > routine.file_offset) NEVER credits enclosing routine!
    const interiorProof = join(work, "interior.proof.json");
    writeFileSync(
      interiorProof,
      makeSignedReceipt({
        target: "linux-aarch64",
        imageSha256: built.map.image_sha256,
        sliceOffset: routine.file_offset + 4,
        sliceLength: routine.used_length - 4,
        wasmFuncIndex: null,
        specSha256: specSha,
        pathCoverage: entryWitnessPc,
        key,
      }),
      "utf8",
    );
    const intRes = runCli([
      "--experimental=prove", "coverage", "report", "--project", projDir,
      "--proof", interiorProof, "--spec", specPath, "--min-proved", "1",
    ]);
    assert.equal(intRes.status, 1);
    assert.equal((JSON.parse(intRes.stdout) as { audits: { reason: string }[] }).audits[0]!.reason, "subject-mismatch-or-interior-slice");

    // 5f. fragment_exits stops instruction credit strictly before the exit offset!
    const fragProof = join(work, "frag.proof.json");
    writeFileSync(
      fragProof,
      makeSignedReceipt({
        target: "linux-aarch64",
        imageSha256: built.map.image_sha256,
        sliceOffset: routine.file_offset,
        sliceLength: routine.used_length,
        wasmFuncIndex: null,
        fragmentExits: [8], // only offsets +0 and +4 (2 insns = 8 bytes) before exit boundary!
        specSha256: specSha,
        pathCoverage: entryWitnessPc,
        key,
      }),
      "utf8",
    );
    const fragRes = runCli([
      "--experimental=prove", "coverage", "report", "--project", projDir,
      "--proof", fragProof, "--spec", specPath,
    ]);
    assert.equal(fragRes.status, 0);
    assert.equal((JSON.parse(fragRes.stdout) as { proved: { bytes: { covered: number } } }).proved.bytes.covered, 8);

    // 5g. routine-only mode sets routine_spec_proved=true, all_instructions_proved=false, and 0 per-insn/arm credit!
    const roProof = join(work, "ro.proof.json");
    writeFileSync(
      roProof,
      makeSignedReceipt({
        target: "linux-aarch64",
        imageSha256: built.map.image_sha256,
        sliceOffset: routine.file_offset,
        sliceLength: routine.used_length,
        wasmFuncIndex: null,
        specSha256: specSha,
        pathCoverage: routineOnlyPathCoverage(),
        key,
      }),
      "utf8",
    );
    const roRes = runCli([
      "--experimental=prove", "coverage", "report", "--project", projDir,
      "--proof", roProof, "--spec", specPath,
    ]);
    assert.equal(roRes.status, 0);
    const roJson = JSON.parse(roRes.stdout) as {
      proved: { bytes: { covered: number }; routines: { covered: number } };
      routines: { routine_spec_proved: boolean; all_instructions_proved: boolean }[];
    };
    assert.equal(roJson.proved.routines.covered, 1);
    assert.equal(roJson.proved.bytes.covered, 0);
    assert.equal(roJson.routines[0]!.routine_spec_proved, true);
    assert.equal(roJson.routines[0]!.all_instructions_proved, false);
  });
});

test("negative: two identical wasm bodies with only func 0 proved never credit func 1", () => {
  withTempKey((work, key) => {
    const wasmPath = join(work, "dup.wasm");
    writeFileSync(wasmPath, WASM32_TWO_IDENTICAL);
    const built = buildWasmCoverageMap(WASM32_TWO_IDENTICAL, "wasm32-core", wasmPath);
    assert.equal(built.ok, true);
    if (!built.ok) throw new Error("unreachable");
    const r0 = built.map.routines[0]!;
    assert.equal(r0.wasm_func_index, 0);

    const specPath = join(work, "dup-spec.json");
    const specText = JSON.stringify({ schema: "zerolang-spec-v1", fn: "dup_a" });
    writeFileSync(specPath, specText, "utf8");
    const specSha = "sha256:" + createHash("sha256").update(specText, "utf8").digest("hex");

    const fn0Proof = join(work, "fn0.proof.json");
    writeFileSync(
      fn0Proof,
      makeSignedReceipt({
        target: "wasm32",
        imageSha256: built.map.image_sha256,
        sliceOffset: r0.file_offset,
        sliceLength: r0.used_length,
        wasmFuncIndex: 0,
        specSha256: specSha,
        pathCoverage: buildEntryWitnessPathCoverage({
          feasibleInsns: r0.insns.map((x) => x.image_offset),
          feasibleArms: [],
          infeasibleArms: [],
          unknownArms: [],
        }),
        key,
      }),
      "utf8",
    );

    const res = runCli([
      "--experimental=prove",
      "coverage",
      "report",
      "--wasm",
      wasmPath,
      "--proof",
      fn0Proof,
      "--spec",
      specPath,
      "--min-proved",
      "100",
    ]);
    assert.equal(res.status, 1, res.stdout);
    const j = JSON.parse(res.stdout) as {
      code: string;
      proved: { routines: { covered: number; total: number } };
      routines: { range_id: string; routine_spec_proved: boolean; all_instructions_proved: boolean }[];
    };
    assert.equal(j.code, "cov-below-min");
    assert.equal(j.proved.routines.total, 2);
    assert.equal(j.proved.routines.covered, 1);
    assert.equal(j.routines[0]!.routine_spec_proved, true);
    assert.equal(j.routines[0]!.all_instructions_proved, true);
    assert.equal(j.routines[1]!.routine_spec_proved, false);
    assert.equal(j.routines[1]!.all_instructions_proved, false);

    // Regression: whole-module Wasm receipt (slice_offset: 0, slice_length: WASM32_TWO_IDENTICAL.length)
    // as emitted by `zero --experimental=prove prove --wasm ...` MUST match func 0 (and NEVER func 1)!
    const wholeModProof = join(work, "fn0-whole-module.proof.json");
    writeFileSync(
      wholeModProof,
      makeSignedReceipt({
        target: "wasm32",
        imageSha256: built.map.image_sha256,
        sliceOffset: 0,
        sliceLength: WASM32_TWO_IDENTICAL.length,
        wasmFuncIndex: 0,
        specSha256: specSha,
        pathCoverage: buildEntryWitnessPathCoverage({
          feasibleInsns: r0.insns.map((x) => x.image_offset),
          feasibleArms: [],
          infeasibleArms: [],
          unknownArms: [],
        }),
        key,
      }),
      "utf8",
    );
    const wholeModRes = runCli([
      "--experimental=prove",
      "coverage",
      "report",
      "--wasm",
      wasmPath,
      "--proof",
      wholeModProof,
      "--spec",
      specPath,
    ]);
    assert.equal(wholeModRes.status, 0, wholeModRes.stdout || wholeModRes.stderr);
    const wholeModJson = JSON.parse(wholeModRes.stdout) as {
      proved: { routines: { covered: number; total: number } };
      routines: { routine_spec_proved: boolean; all_instructions_proved: boolean }[];
    };
    assert.equal(wholeModJson.proved.routines.total, 2);
    assert.equal(wholeModJson.proved.routines.covered, 1);
    assert.equal(wholeModJson.routines[0]!.routine_spec_proved, true);
    assert.equal(wholeModJson.routines[0]!.all_instructions_proved, true);
    assert.equal(wholeModJson.routines[1]!.routine_spec_proved, false);

    // Security regression: tampering side_channel on a schema-valid sealed receipt MUST downgrade
    // to claimed (`unsealed-or-invalid-seal`) and NEVER grant proof or side-channel credit!
    const parsedFn0 = JSON.parse(readFileSync(fn0Proof, "utf8")) as Record<string, unknown>;
    parsedFn0["side_channel"] = {
      checked: true,
      ok: true,
      model: "wasm32-ct-v1",
      assumed_cpu_feature: "DOITM",
      cpu_timing_mode_attested: false,
      latency_table_sha256: SHA_VC,
      transfer_tables_sha256: SHA_SOLVER,
      constant_time: true,
      secret_erasure: "proved",
      declassified: [{ target: "ret0", reason: "forged declassification" }],
      erased_regs_checked: 1,
      erased_stack_bytes: 0,
      erased_memory_spans: 0,
    };
    const tamperedScProof = join(work, "fn0-tampered-sc.json");
    writeFileSync(tamperedScProof, JSON.stringify(parsedFn0), "utf8");
    const tamperedRes = runCli([
      "--experimental=prove",
      "coverage",
      "report",
      "--wasm",
      wasmPath,
      "--proof",
      tamperedScProof,
      "--spec",
      specPath,
    ]);
    assert.equal(tamperedRes.status, 0, tamperedRes.stdout || tamperedRes.stderr);
    const tamperedJson = JSON.parse(tamperedRes.stdout) as {
      routines: { routine_spec_proved: boolean; side_channel_proved: boolean; claimed_only: boolean }[];
      audits: { status: string; reason: string }[];
    };
    assert.equal(tamperedJson.audits[0]!.status, "claimed");
    assert.equal(tamperedJson.audits[0]!.reason, "unsealed-or-invalid-seal");
    assert.equal(tamperedJson.routines[0]!.routine_spec_proved, false);
    assert.equal(tamperedJson.routines[0]!.side_channel_proved, false);
    assert.equal(tamperedJson.routines[0]!.claimed_only, true);
  });
});

test("security regression: proof-aware --min-covered gate refuses truncated, crashed, or incomplete sealed counters", () => {
  withTempKey((work, key) => {
    const projDir = join(work, "arm64-complete-gate");
    const testsPath = join(work, "tests.json");
    writeFileSync(
      testsPath,
      JSON.stringify({ cases: [{ name: "no_nl", stdin_hex: "6162", stdout: "0\n", exit: 0 }] }),
      "utf8",
    );
    assert.equal(
      runCli(["new", projDir, "--template", "elf64-pie-arm64", "--leaf", ARM64_COUNT_NL_HEX, "--tests-file", testsPath]).status,
      0,
    );
    const loaded = loadProject(projDir);
    assert.equal(loaded.ok, true);
    if (!loaded.ok) throw new Error("unreachable");
    const mapRes = buildProjectCoverageMap(loaded.project);
    assert.equal(mapRes.ok, true);
    if (!mapRes.ok) throw new Error("unreachable");
    const map = mapRes.map;
    const routine = map.routines[0]!;
    const tDigest = testsDigest(loaded.project);

    const makeSealedFuzzCounters = (overrides: {
      expected_cases: number;
      completed_cases: number;
      all_cases_passed: boolean;
      complete: boolean;
      truncated: boolean;
    }): string => {
      const cov = buildCovRawFile({
        provenance: "direct",
        subject: {
          target: map.target,
          image_sha256: map.image_sha256,
          slice_offset: routine.file_offset,
          slice_length: routine.used_length,
          wasm_func_index: null,
          map_digest: map.map_digest,
          selector_mode: map.selector_mode,
          exclusions_digest: null,
        },
        manifest: {
          tests_digest: tDigest,
          expected_cases: overrides.expected_cases,
          completed_cases: overrides.completed_cases,
          expected_shards: 1,
          completed_shards: 1,
          all_cases_passed: overrides.all_cases_passed,
          complete: overrides.complete,
          truncated: overrides.truncated,
          saturated: false,
          tool_version: "0.18.2",
          backend: "arm64-emu-fuzz",
        },
        entries: [{ range_id: routine.range_id, test_entries: 0, fuzz_entries: 5 }],
        insns: routine.insns.map((ins) => ({ image_offset: ins.image_offset, test_hits: 0, fuzz_hits: 5 })),
        branches: [],
        evaluatorKey: key,
      });
      return serializeCovRawFile(cov);
    };

    // 1. Sealed truncated fuzz run covering 100% of bytes MUST be refused by --min-covered!
    const truncPath = join(work, "truncated.covraw.json");
    writeFileSync(
      truncPath,
      makeSealedFuzzCounters({
        expected_cases: 20,
        completed_cases: 5,
        all_cases_passed: false,
        complete: false,
        truncated: true,
      }),
      "utf8",
    );
    const truncGate = runCli([
      "--experimental=prove",
      "coverage",
      "report",
      "--project",
      projDir,
      "--counters",
      truncPath,
      "--min-covered",
      "50",
    ]);
    assert.equal(truncGate.status, 1, truncGate.stdout || truncGate.stderr);
    const truncJson = JSON.parse(truncGate.stdout) as {
      ok: boolean;
      code: string;
      gate_failures: { metric: string; message: string }[];
    };
    assert.equal(truncJson.ok, false);
    assert.equal(truncJson.code, "cov-truncated");
    assert.equal(truncJson.gate_failures[0]!.metric, "completeness");

    // 2. Sealed crashed/short fuzz run (all_cases_passed: false, 5/20 cases) MUST be refused by --min-covered!
    const failedPath = join(work, "failed-fuzz.covraw.json");
    const failedText = makeSealedFuzzCounters({
      expected_cases: 20,
      completed_cases: 5,
      all_cases_passed: false,
      complete: false,
      truncated: false,
    });
    writeFileSync(failedPath, failedText, "utf8");
    const failedGate = runCli([
      "--experimental=prove",
      "coverage",
      "report",
      "--project",
      projDir,
      "--counters",
      failedPath,
      "--min-covered",
      "50",
    ]);
    assert.equal(failedGate.status, 1, failedGate.stdout || failedGate.stderr);
    const failedJson = JSON.parse(failedGate.stdout) as {
      ok: boolean;
      code: string;
      gate_failures: { metric: string; message: string }[];
    };
    assert.equal(failedJson.ok, false);
    assert.equal(failedJson.code, "cov-incomplete");
    assert.equal(failedJson.gate_failures[0]!.metric, "completeness");

    // 3. Tampering manifest completion fields on a sealed artifact MUST fail (even if run_id is recomputed)!
    const tamperedObj = JSON.parse(failedText) as {
      schema: string;
      provenance: "direct" | "script";
      subject: Parameters<typeof computeCovRawRunId>[0]["subject"];
      manifest: Parameters<typeof computeCovRawRunId>[0]["manifest"];
      entries: Parameters<typeof computeCovRawRunId>[0]["entries"];
      insns: Parameters<typeof computeCovRawRunId>[0]["insns"];
      branches: Parameters<typeof computeCovRawRunId>[0]["branches"];
      checked_sums: Parameters<typeof computeCovRawRunId>[0]["checked_sums"];
      run_id: string;
      constituent_run_ids: string[];
    };
    tamperedObj.manifest.all_cases_passed = true;
    tamperedObj.manifest.complete = true;
    tamperedObj.manifest.completed_cases = 20;
    const forgedRunId = computeCovRawRunId({
      schema: tamperedObj.schema,
      provenance: tamperedObj.provenance,
      subject: tamperedObj.subject,
      manifest: tamperedObj.manifest,
      entries: tamperedObj.entries,
      insns: tamperedObj.insns,
      branches: tamperedObj.branches,
      checked_sums: tamperedObj.checked_sums,
    });
    tamperedObj.run_id = forgedRunId;
    tamperedObj.constituent_run_ids = [forgedRunId];
    const tamperedPath = join(work, "tampered-complete.covraw.json");
    writeFileSync(tamperedPath, JSON.stringify(tamperedObj), "utf8");
    const tamperedGate = runCli([
      "--experimental=prove",
      "coverage",
      "report",
      "--project",
      projDir,
      "--counters",
      tamperedPath,
      "--min-covered",
      "50",
    ]);
    assert.equal(tamperedGate.status, 1, tamperedGate.stdout || tamperedGate.stderr);
    const tamperedGateJson = JSON.parse(tamperedGate.stdout) as { ok: boolean; code: string };
    assert.equal(tamperedGateJson.ok, false);
    assert.equal(tamperedGateJson.code, "cov-untrusted-evidence");

    // 4. Positive control: complete, untruncated, all-passed sealed fuzz run passes --min-covered!
    const okPath = join(work, "complete-ok.covraw.json");
    writeFileSync(
      okPath,
      makeSealedFuzzCounters({
        expected_cases: 20,
        completed_cases: 20,
        all_cases_passed: true,
        complete: true,
        truncated: false,
      }),
      "utf8",
    );
    const okGate = runCli([
      "--experimental=prove",
      "coverage",
      "report",
      "--project",
      projDir,
      "--counters",
      okPath,
      "--min-covered",
      "50",
    ]);
    assert.equal(okGate.status, 0, okGate.stdout || okGate.stderr);
    const okGateJson = JSON.parse(okGate.stdout) as { ok: boolean; code: string };
    assert.equal(okGateJson.ok, true);
    assert.equal(okGateJson.code, "ok");
  });
});

test("regression: coverage bridge accepts sealed receipts carrying assumption_ledger and rejects tampered assumption_ledger", () => {
  withTempKey((work, key) => {
    const wasmPath = join(work, "dup.wasm");
    writeFileSync(wasmPath, WASM32_TWO_IDENTICAL);
    const mapRes = buildWasmCoverageMap(WASM32_TWO_IDENTICAL, "wasm32-core", wasmPath);
    assert.equal(mapRes.ok, true);
    if (!mapRes.ok) throw new Error("unreachable");
    const r0 = mapRes.map.routines[0]!;
    const specPath = join(work, "spec.json");
    const specText = JSON.stringify({ schema: "zerolang-spec-v1", spec: "ledger-cov" });
    writeFileSync(specPath, specText, "utf8");
    const specSha = "sha256:" + createHash("sha256").update(specText, "utf8").digest("hex");

    const ledger = buildProofAssumptionLedger({
      target: "wasm32",
      sideChannelChecked: false,
      fpModel: null,
    });
    const goodPath = join(work, "good-ledger.receipt.json");
    const goodJson = makeSignedReceipt({
      target: "wasm32",
      imageSha256: mapRes.map.image_sha256,
      sliceOffset: r0.file_offset,
      sliceLength: r0.used_length,
      wasmFuncIndex: 0,
      specSha256: specSha,
      pathCoverage: buildEntryWitnessPathCoverage({
        feasibleInsns: r0.insns.map((x) => x.image_offset),
        feasibleArms: [],
        infeasibleArms: [],
        unknownArms: [],
      }),
      key,
      assumptionLedger: ledger,
    });
    writeFileSync(goodPath, goodJson, "utf8");

    const okMerged = buildProofCoverageOverlay(mapRes.map, {
      proofPaths: [goodPath],
      specPath,
      evaluatorKey: key,
    });
    assert.equal(okMerged.ok, true);
    if (!okMerged.ok) throw new Error("unreachable");
    assert.equal(okMerged.overlay.audits[0]?.status, "proved", `expected proved, got ${JSON.stringify(okMerged.overlay.audits[0])}`);
    assert.equal(okMerged.overlay.routines.get(r0.range_id)?.routine_spec_proved, true);

    // Negative: tampering `assumption_ledger` without resealing MUST lose gate-grade credit.
    const tampered = JSON.parse(goodJson) as Record<string, unknown>;
    tampered.assumption_ledger = ledger.map((e) => ({ ...e, attested: true }));
    const badPath = join(work, "bad-ledger.receipt.json");
    writeFileSync(badPath, JSON.stringify(tampered), "utf8");

    const badMerged = buildProofCoverageOverlay(mapRes.map, {
      proofPaths: [badPath],
      specPath,
      evaluatorKey: key,
    });
    assert.equal(badMerged.ok, true);
    if (!badMerged.ok) throw new Error("unreachable");
    assert.equal(badMerged.overlay.audits[0]?.status, "claimed");
    assert.equal(badMerged.overlay.audits[0]?.reason, "unsealed-or-invalid-seal");
    assert.equal(badMerged.overlay.routines.get(r0.range_id)?.routine_spec_proved, false);
  });
});

function buildMinimalElf64WithRodata(
  codeBytes: readonly number[],
  rodataBytes: readonly number[],
  eType: 2 | 3 = 2,
  codeFlags: number = 5,
): Uint8Array {
  // Minimal ELF64 LE x86-64 image (`eType = 2` ET_EXEC, `eType = 3` ET_DYN/PIE) with 2 PT_LOAD segments:
  //   seg 0 (R-X): file offset 0x1000, vaddr 0x401000, filesz = codeBytes.length
  //   seg 1 (R--): file offset 0x2000, vaddr 0x402000, filesz = rodataBytes.length
  const totalSize = 0x2000 + Math.max(rodataBytes.length, 16);
  const buf = new Uint8Array(totalSize);
  const dv = new DataView(buf.buffer);
  // e_ident: \x7fELF, ELFCLASS64, ELFDATA2LSB, EV_CURRENT
  buf[0] = 0x7f; buf[1] = 0x45; buf[2] = 0x4c; buf[3] = 0x46;
  buf[4] = 2; buf[5] = 1; buf[6] = 1;
  dv.setUint16(16, eType, true); // ET_EXEC (2) or ET_DYN (3)
  dv.setUint16(18, 62, true); // EM_X86_64
  dv.setUint32(20, 1, true); // EV_CURRENT
  dv.setBigUint64(24, 0x401000n, true); // e_entry
  dv.setBigUint64(32, 64n, true); // e_phoff
  dv.setUint16(52, 64, true); // e_ehsize
  dv.setUint16(54, 56, true); // e_phentsize
  dv.setUint16(56, 3, true); // e_phnum

  const writePhdr = (idx: number, type: number, flags: number, off: bigint, va: bigint, sz: bigint, align: bigint): void => {
    const base = 64 + idx * 56;
    dv.setUint32(base + 0, type, true);
    dv.setUint32(base + 4, flags, true);
    dv.setBigUint64(base + 8, off, true);
    dv.setBigUint64(base + 16, va, true);
    dv.setBigUint64(base + 24, va, true);
    dv.setBigUint64(base + 32, sz, true);
    dv.setBigUint64(base + 40, sz, true);
    dv.setBigUint64(base + 48, align, true);
  };
  writePhdr(0, 1, codeFlags, 0x1000n, 0x401000n, BigInt(codeBytes.length), 0x1000n); // PT_LOAD exec (R-X or --X)
  writePhdr(1, 1, 4, 0x2000n, 0x402000n, BigInt(rodataBytes.length), 0x1000n); // PT_LOAD PF_R only
  writePhdr(2, 0x6474e551, 6, 0n, 0n, 0n, 16n); // PT_GNU_STACK PF_R | PF_W (NX)
  for (let i = 0; i < codeBytes.length; i++) buf[0x1000 + i] = codeBytes[i] as number;
  for (let i = 0; i < rodataBytes.length; i++) buf[0x2000 + i] = rodataBytes[i] as number;
  return buf;
}

test("Security regression: proof coverage and policy adapter verify standalone rodata bytes and layout fail-closed", () => {
  withTempKey((work, key) => {
    const codeBytes = [0x0f, 0xb6, 0x05, 0xf9, 0x0f, 0x00, 0x00, 0xc3]; // movzx eax, byte ptr [rip+0xff9]; ret
    const goodRo = [0x2a, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00];
    const modifiedRo = [0x2b, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00];
    const goodRoSha = "sha256:" + createHash("sha256").update(Uint8Array.from(goodRo)).digest("hex");

    const elfGood = buildMinimalElf64WithRodata(codeBytes, goodRo);
    const elfModified = buildMinimalElf64WithRodata(codeBytes, modifiedRo);
    const goodImgSha = "sha256:" + createHash("sha256").update(elfGood).digest("hex");
    const modImgSha = "sha256:" + createHash("sha256").update(elfModified).digest("hex");

    const makeProjMap = (elfBytes: Uint8Array): CoverageMap => {
      const imgSha = "sha256:" + createHash("sha256").update(elfBytes).digest("hex");
      const insns: MappedInsn[] = [
        {
          image_offset: 0x1000,
          range_id: "r_const",
          offset: 0,
          length: 7,
          bytes_hex: "0fb605f90f0000",
          mnemonic: "movzx",
          block_id: 0,
          line: 1,
          split_lines: [],
        },
        {
          image_offset: 0x1007,
          range_id: "r_const",
          offset: 7,
          length: 1,
          bytes_hex: "c3",
          mnemonic: "ret",
          block_id: 0,
          line: 2,
          split_lines: [],
        },
      ];
      const insnByOff = new Map<number, MappedInsn>();
      for (const ins of insns) insnByOff.set(ins.image_offset, ins);
      return {
        schema: "zerolang-covmap-v1",
        target: "linux-x86_64",
        project: work,
        image_sha256: imgSha,
        map_digest: imgSha,
        selector_mode: "distinct-arcs",
        routines: [
          {
            range_id: "r_const",
            scope: "authored",
            file_offset: 0x1000,
            used_length: codeBytes.length,
            capacity: 16,
            entry_image_offset: 0x1000,
            wasm_func_index: null,
            start_line: 1,
            end_line: 2,
            catalog_pin: null,
            insns,
            branches: [],
            lines: [
              { file: "const.hex", line: 1, range_id: "r_const", executable: true, insn_offsets: [0x1000], text: "movzx" },
              { file: "const.hex", line: 2, range_id: "r_const", executable: true, insn_offsets: [0x1007], text: "ret" },
            ],
          },
        ],
        insn_by_offset: insnByOff,
        branch_by_offset: new Map(),
      };
    };

    const mapGood = makeProjMap(elfGood);
    const mapMod = makeProjMap(elfModified);
    const r0 = mapGood.routines[0]!;

    const specPath = join(work, "ro.spec.json");
    writeFileSync(specPath, JSON.stringify({ schema: "zerolang-spec-v1", params: [], returns: [{ name: "out", sort: "u64" }], requires: [], ensures: [] }));
    const specSha = "sha256:" + createHash("sha256").update(readFileSync(specPath)).digest("hex");

    const pathCov = buildEntryWitnessPathCoverage({
      feasibleInsns: r0.insns.map((x) => x.image_offset),
      feasibleArms: [],
      infeasibleArms: [],
      unknownArms: [],
    });

    // Receipt sealed for goodImgSha + standalone rodata at VA 0x402000 (code_va 0x401000)
    const rcptGoodPath = join(work, "ro-good.receipt.json");
    const rcptGoodJson = makeSignedReceipt({
      target: "linux-x86_64",
      imageSha256: goodImgSha,
      sliceOffset: 0x1000,
      sliceLength: codeBytes.length,
      wasmFuncIndex: null,
      specSha256: specSha,
      pathCoverage: pathCov,
      key,
      codeVa: 0x401000,
      rodataVa: 0x402000,
      rodataBytes: goodRo.length,
      rodataSha256: goodRoSha,
    });
    writeFileSync(rcptGoodPath, rcptGoodJson, "utf8");

    // 1. Missing project image / standalone rodata MUST NOT earn coverage credit!
    const noImageRes = buildProofCoverageOverlay(mapGood, {
      proofPaths: [rcptGoodPath],
      specPath,
      evaluatorKey: key,
    });
    assert.equal(noImageRes.ok, true);
    if (!noImageRes.ok) throw new Error("unreachable");
    assert.equal(noImageRes.overlay.routines.get(r0.range_id)?.routine_spec_proved, false, "omitted image/rodata must not earn coverage credit");
    assert.equal(noImageRes.overlay.audits[0]?.status, "claimed");

    // 2. Modified rodata in project ELF (even if receipt image_sha256 matched the modified image, e.g. stale standalone rodata)
    //    MUST NOT earn coverage credit!
    const rcptStaleRoPath = join(work, "ro-stale.receipt.json");
    const rcptStaleRoJson = makeSignedReceipt({
      target: "linux-x86_64",
      imageSha256: modImgSha,
      sliceOffset: 0x1000,
      sliceLength: codeBytes.length,
      wasmFuncIndex: null,
      specSha256: specSha,
      pathCoverage: pathCov,
      key,
      codeVa: 0x401000,
      rodataVa: 0x402000,
      rodataBytes: goodRo.length,
      rodataSha256: goodRoSha, // does NOT match modifiedRo in elfModified!
    });
    writeFileSync(rcptStaleRoPath, rcptStaleRoJson, "utf8");

    const modRes = buildProofCoverageOverlay(mapMod, {
      proofPaths: [rcptStaleRoPath],
      specPath,
      evaluatorKey: key,
      imageBytes: elfModified,
    });
    assert.equal(modRes.ok, true);
    if (!modRes.ok) throw new Error("unreachable");
    assert.equal(modRes.overlay.routines.get(r0.range_id)?.routine_spec_proved, false, "modified project rodata must not earn coverage credit");
    assert.equal(modRes.overlay.audits[0]?.status, "claimed");
    assert.equal(modRes.overlay.audits[0]?.reason, "verify-receipt-rodata-mismatch");

    // 3. Matching project ELF rodata at exact code_va + rodata_va + length + sha256 EARNS gate-grade coverage credit!
    const matchRes = buildProofCoverageOverlay(mapGood, {
      proofPaths: [rcptGoodPath],
      specPath,
      evaluatorKey: key,
      imageBytes: elfGood,
    });
    assert.equal(matchRes.ok, true);
    if (!matchRes.ok) throw new Error("unreachable");
    assert.equal(matchRes.overlay.audits[0]?.status, "proved", `expected proved, got ${JSON.stringify(matchRes.overlay.audits[0])}`);
    assert.equal(matchRes.overlay.routines.get(r0.range_id)?.routine_spec_proved, true);

    // 4. Direct policy adapter call without verified standalone rodata MUST fail closed; with matching standalone rodata MUST pass!
    const polQueries: SolvedQueryRecord[] = [
      {
        vc_name: "vc_non_vacuity",
        role: "non_vacuity",
        part_index: null,
        query_sha256: SHA_VC,
        solver: "z3",
        status: "sat",
        ms: 1,
        reduction_checked: false,
        callee_target: null,
      },
      {
        vc_name: "vc_entry_0_ret",
        role: "original",
        part_index: null,
        query_sha256: SHA_VC,
        solver: "z3",
        status: "unsat",
        ms: 2,
        reduction_checked: false,
        callee_target: null,
      },
    ];
    const polQuerySetSha = computeQuerySetDigest(polQueries);
    const polRcptObj = JSON.parse(rcptGoodJson) as Record<string, unknown>;
    polRcptObj["solved_queries"] = polQueries;
    polRcptObj["solved_query_set_sha256"] = polQuerySetSha;
    polRcptObj["vcs"] = [
      {
        name: "vc_non_vacuity",
        kind: "non_vacuity",
        status: "sat",
        ms: 1,
        sha256: SHA_VC,
        reduction_checked: false,
        reduction_status: "none",
        solved_query_digests: [SHA_VC],
      },
      {
        name: "vc_entry_0_ret",
        kind: "proof",
        status: "unsat",
        ms: 2,
        sha256: SHA_VC,
        reduction_checked: false,
        reduction_status: "none",
        solved_query_digests: [SHA_VC],
      },
    ];
    polRcptObj["seal"] = computeProofReceiptSeal(
      {
        schema: PROOF_RECEIPT_SCHEMA,
        lowering: "x64-ir-v1",
        ir_schema: "zerolang-ir-x64-v1",
        ok: true,
        verdict: "PROVED",
        target: "linux-x86_64",
        proof_mode: "functional",
        profile: "zerolang-leaf-v1",
        code_sha256: goodImgSha,
        code_va: 0x401000,
        rodata_va: 0x402000,
        rodata_bytes: goodRo.length,
        rodata_sha256: goodRoSha,
        contract_sha256: null,
        spec_sha256: specSha,
        hints_sha256: null,
        vc_set_sha256: SHA_VC,
        solved_query_set_sha256: polQuerySetSha,
        solver: "z3",
        solver_version: "4.13.0",
        solver_mode: "single",
        solver_binary_sha256: SHA_SOLVER,
        solver_trusted: true,
        rlimit: 5000000,
        side_channel: { checked: false, skipped_by_mode: true },
        subject: buildProofSubject({
          codeSha256: goodImgSha,
          linkedImageSha256: goodImgSha,
          sliceOffset: 0x1000,
          sliceLength: codeBytes.length,
          wasmFuncIndex: null,
          fragmentExits: [],
        }),
        path_coverage: pathCov,
      },
      key,
    );
    const polRcptJson = JSON.stringify(polRcptObj);

    const polMissing = evaluateProofReceiptPolicy("local-replay", polRcptJson, {
      evaluatorKey: key,
      requireFunctional: true,
    });
    assert.equal(polMissing.ok, false, "policy adapter must reject standalone-rodata receipt when rodata is not verified");
    const polModified = evaluateProofReceiptPolicy("local-replay", polRcptJson, {
      evaluatorKey: key,
      requireFunctional: true,
      standaloneRodata: { bytes: modifiedRo, rodataVa: 0x402000, codeVa: 0x401000 },
    });
    assert.equal(polModified.ok, false, "policy adapter must reject modified standalone rodata");
    const polGood = evaluateProofReceiptPolicy("local-replay", polRcptJson, {
      evaluatorKey: key,
      requireFunctional: true,
      standaloneRodata: { bytes: goodRo, rodataVa: 0x402000, codeVa: 0x401000 },
    });
    assert.equal(polGood.ok, true, `policy adapter should accept matching standalone rodata: ${JSON.stringify(polGood)}`);

    // 5. PIE (ET_DYN) vs fixed-base binding: fixed-base receipt MUST NOT earn coverage or policy credit on an ET_DYN image!
    const elfPie = buildMinimalElf64WithRodata(codeBytes, goodRo, 3); // ET_DYN (PIE)
    const pieImgSha = "sha256:" + createHash("sha256").update(elfPie).digest("hex");
    const mapPie = makeProjMap(elfPie);
    const rcptFixedOnPiePath = join(work, "ro-fixed-on-pie.receipt.json");
    const rcptFixedOnPieJson = makeSignedReceipt({
      target: "linux-x86_64",
      imageSha256: pieImgSha,
      sliceOffset: 0x1000,
      sliceLength: codeBytes.length,
      wasmFuncIndex: null,
      specSha256: specSha,
      pathCoverage: pathCov,
      key,
      codeVa: 0x401000,
      rodataVa: 0x402000,
      rodataBytes: goodRo.length,
      rodataSha256: goodRoSha,
    });
    writeFileSync(rcptFixedOnPiePath, rcptFixedOnPieJson, "utf8");

    const fixedOnPieRes = buildProofCoverageOverlay(mapPie, {
      proofPaths: [rcptFixedOnPiePath],
      specPath,
      evaluatorKey: key,
      imageBytes: elfPie,
    });
    assert.equal(fixedOnPieRes.ok, true);
    if (!fixedOnPieRes.ok) throw new Error("unreachable");
    assert.equal(
      fixedOnPieRes.overlay.routines.get(r0.range_id)?.routine_spec_proved,
      false,
      "fixed-base receipt must not earn coverage credit on ET_DYN/PIE ELF image",
    );
    assert.equal(fixedOnPieRes.overlay.audits[0]?.status, "claimed");
    assert.equal(fixedOnPieRes.overlay.audits[0]?.reason, "verify-receipt-rodata-pie-mismatch");

    // Tampering `rodata_pie: false -> true` without re-sealing MUST break HMAC seal!
    const tamperedPieObj = JSON.parse(rcptFixedOnPieJson) as Record<string, unknown>;
    tamperedPieObj["rodata_pie"] = true;
    const tamperedPiePath = join(work, "ro-tampered-pie.receipt.json");
    writeFileSync(tamperedPiePath, JSON.stringify(tamperedPieObj), "utf8");
    const tamperedPieRes = buildProofCoverageOverlay(mapPie, {
      proofPaths: [tamperedPiePath],
      specPath,
      evaluatorKey: key,
      imageBytes: elfPie,
    });
    assert.equal(tamperedPieRes.ok, true);
    if (!tamperedPieRes.ok) throw new Error("unreachable");
    assert.equal(tamperedPieRes.overlay.routines.get(r0.range_id)?.routine_spec_proved, false);
    assert.equal(tamperedPieRes.overlay.audits[0]?.reason, "unsealed-or-invalid-seal");

    // Matching PIE receipt (`rodata_pie: true`, properly sealed) + ET_DYN/PIE ELF image EARNS gate-grade coverage credit!
    const rcptPieOnPiePath = join(work, "ro-pie-on-pie.receipt.json");
    const rcptPieOnPieJson = makeSignedReceipt({
      target: "linux-x86_64",
      imageSha256: pieImgSha,
      sliceOffset: 0x1000,
      sliceLength: codeBytes.length,
      wasmFuncIndex: null,
      specSha256: specSha,
      pathCoverage: pathCov,
      key,
      codeVa: 0x401000,
      rodataVa: 0x402000,
      rodataBytes: goodRo.length,
      rodataPie: true,
      rodataSha256: goodRoSha,
    });
    writeFileSync(rcptPieOnPiePath, rcptPieOnPieJson, "utf8");
    const pieOnPieRes = buildProofCoverageOverlay(mapPie, {
      proofPaths: [rcptPieOnPiePath],
      specPath,
      evaluatorKey: key,
      imageBytes: elfPie,
    });
    assert.equal(pieOnPieRes.ok, true);
    if (!pieOnPieRes.ok) throw new Error("unreachable");
    assert.equal(pieOnPieRes.overlay.audits[0]?.status, "proved", `expected proved, got ${JSON.stringify(pieOnPieRes.overlay.audits[0])}`);
    assert.equal(pieOnPieRes.overlay.routines.get(r0.range_id)?.routine_spec_proved, true);

    // Policy adapter also rejects fixed-base receipt on ET_DYN/PIE image and accepts matching PIE mode!
    const polFixedOnPie = evaluateProofReceiptPolicy("local-replay", polRcptJson, {
      evaluatorKey: key,
      requireFunctional: true,
      standaloneRodata: { bytes: goodRo, rodataVa: 0x402000, codeVa: 0x401000 },
      imageIsPie: true,
    });
    assert.equal(polFixedOnPie.ok, false, "policy adapter must reject fixed-base receipt against ET_DYN/PIE image");
    const polFixedOnExec = evaluateProofReceiptPolicy("local-replay", polRcptJson, {
      evaluatorKey: key,
      requireFunctional: true,
      imageBytes: elfGood,
    });
    assert.equal(polFixedOnExec.ok, true, `policy adapter should accept fixed-base receipt against ET_EXEC image: ${JSON.stringify(polFixedOnExec)}`);

    // 6. Execute-only (`PF_X` = 1, no `PF_R`) ELF segment with mismatched `code_va` MUST fail closed!
    const elfExecOnly = buildMinimalElf64WithRodata(codeBytes, goodRo, 2, 1); // ET_EXEC, execute-only text at 0x401000
    const execOnlyImgSha = "sha256:" + createHash("sha256").update(elfExecOnly).digest("hex");
    const mapExecOnly = makeProjMap(elfExecOnly);
    const rcptWrongCodeVaPath = join(work, "ro-wrong-code-va.receipt.json");
    const rcptWrongCodeVaJson = makeSignedReceipt({
      target: "linux-x86_64",
      imageSha256: execOnlyImgSha,
      sliceOffset: 0x1000,
      sliceLength: codeBytes.length,
      wasmFuncIndex: null,
      specSha256: specSha,
      pathCoverage: pathCov,
      key,
      codeVa: 0x400800, // disagrees with execute-only segment VA 0x401000!
      rodataVa: 0x402000,
      rodataBytes: goodRo.length,
      rodataSha256: goodRoSha,
    });
    writeFileSync(rcptWrongCodeVaPath, rcptWrongCodeVaJson, "utf8");
    const execOnlyBadRes = buildProofCoverageOverlay(mapExecOnly, {
      proofPaths: [rcptWrongCodeVaPath],
      specPath,
      evaluatorKey: key,
      imageBytes: elfExecOnly,
    });
    assert.equal(execOnlyBadRes.ok, true);
    if (!execOnlyBadRes.ok) throw new Error("unreachable");
    assert.equal(
      execOnlyBadRes.overlay.routines.get(r0.range_id)?.routine_spec_proved,
      false,
      "execute-only ELF segment with mismatched receipt code_va must not earn coverage credit",
    );
    assert.equal(execOnlyBadRes.overlay.audits[0]?.reason, "verify-receipt-rodata-mismatch");

    // 7. Supplying matching standalone rodata alongside an ELF image whose actual rodata disagrees MUST fail closed!
    const staleCallerPlusElfRes = buildProofCoverageOverlay(mapMod, {
      proofPaths: [rcptStaleRoPath],
      specPath,
      evaluatorKey: key,
      imageBytes: elfModified,
      rodataHex: goodRo.map((b) => b.toString(16).padStart(2, "0")).join(" "),
      rodataVa: 0x402000,
      codeVa: 0x401000,
    });
    assert.equal(staleCallerPlusElfRes.ok, true);
    if (!staleCallerPlusElfRes.ok) throw new Error("unreachable");
    assert.equal(
      staleCallerPlusElfRes.overlay.routines.get(r0.range_id)?.routine_spec_proved,
      false,
      "callerStandalone matching stale receipt must not bypass ELF image rodata verification",
    );
    assert.equal(staleCallerPlusElfRes.overlay.audits[0]?.reason, "verify-receipt-rodata-mismatch");

    // 8. Missing `imageCodeVa: null` on ELF fallback MUST NEVER be treated as a match!
    const nullCodeVaCheck = verifyReceiptRodataBinding({
      codeVa: 0x401000,
      rodataVa: 0x402000,
      rodataBytes: goodRo.length,
      rodataSha256: goodRoSha,
      codeSliceLength: codeBytes.length,
      receiptIsPie: false,
      imageRoRegions: [{ va: 0x402000, bytes: Uint8Array.from(goodRo) }],
      imageCodeVa: null,
      imageIsPie: false,
    });
    assert.equal(nullCodeVaCheck.ok, false, "imageCodeVa: null must never be treated as a match");
    if (!nullCodeVaCheck.ok) {
      assert.equal(nullCodeVaCheck.code, "verify-receipt-rodata-mismatch");
    }
  });
});

test("Security regression: ELF rodata binding rejects page-rounded PT_LOAD overlaps with rodata segment", () => {
  const codeBytes = [0x0f, 0xb6, 0x05, 0xf9, 0x0f, 0x00, 0x00, 0xc3];
  const goodRo = [0x2a, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00];
  const evilRo = [0x99, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00];
  const goodRoSha = "sha256:" + createHash("sha256").update(Uint8Array.from(goodRo)).digest("hex");

  type SegSpec = {
    flags: number;
    off: number;
    va: number;
    filesz: number;
    memsz: number;
    data?: readonly number[];
  };

  const buildCustomElf = (segs: readonly SegSpec[], totalSize: number = 0x4000): Uint8Array => {
    const buf = new Uint8Array(totalSize);
    const dv = new DataView(buf.buffer);
    buf[0] = 0x7f; buf[1] = 0x45; buf[2] = 0x4c; buf[3] = 0x46;
    buf[4] = 2; buf[5] = 1; buf[6] = 1;
    dv.setUint16(16, 2, true); // ET_EXEC
    dv.setUint16(18, 62, true); // EM_X86_64
    dv.setUint32(20, 1, true);
    dv.setBigUint64(24, 0x401000n, true);
    dv.setBigUint64(32, 64n, true);
    dv.setUint16(52, 64, true);
    dv.setUint16(54, 56, true);
    dv.setUint16(56, segs.length, true);
    for (let i = 0; i < segs.length; i++) {
      const s = segs[i]!;
      const base = 64 + i * 56;
      dv.setUint32(base + 0, 1, true); // PT_LOAD
      dv.setUint32(base + 4, s.flags, true);
      dv.setBigUint64(base + 8, BigInt(s.off), true);
      dv.setBigUint64(base + 16, BigInt(s.va), true);
      dv.setBigUint64(base + 24, BigInt(s.va), true);
      dv.setBigUint64(base + 32, BigInt(s.filesz), true);
      dv.setBigUint64(base + 40, BigInt(s.memsz), true);
      dv.setBigUint64(base + 48, 0x1000n, true);
      if (s.data !== undefined) {
        for (let k = 0; k < s.data.length; k++) buf[s.off + k] = s.data[k] as number;
      }
    }
    return buf;
  };

  const checkElf = (elf: Uint8Array) => {
    const layout = extractElf64RoLayoutForSlice(elf, 0x1000, codeBytes.length);
    assert.ok(layout !== null, "valid ELF64 header must produce non-null layout");
    return verifyReceiptRodataBinding({
      codeVa: 0x401000,
      rodataVa: 0x402000,
      rodataBytes: goodRo.length,
      rodataSha256: goodRoSha,
      codeSliceLength: codeBytes.length,
      receiptIsPie: false,
      imageRoRegions: layout.roRegions,
      imageCodeVa: layout.codeVa,
      imageIsPie: layout.isPie,
    });
  };

  // Positive: non-overlapping 4 KiB pages (RX @ 0x401000, PF_R @ 0x402000, RW @ 0x403000) -> ACCEPTED.
  const cleanElf = buildCustomElf([
    { flags: 5, off: 0x1000, va: 0x401000, filesz: codeBytes.length, memsz: codeBytes.length, data: codeBytes },
    { flags: 4, off: 0x2000, va: 0x402000, filesz: goodRo.length, memsz: goodRo.length, data: goodRo },
    { flags: 6, off: 0x3000, va: 0x403000, filesz: 8, memsz: 8, data: evilRo },
  ]);
  const rClean = checkElf(cleanElf);
  assert.equal(rClean.ok, true, rClean.ok ? "" : `${rClean.code}: ${rClean.message}`);

  // Negative 1: later PF_R PT_LOAD replacing the same VA 0x402000 with different bytes -> REJECTED.
  const replacedRoElf = buildCustomElf([
    { flags: 5, off: 0x1000, va: 0x401000, filesz: codeBytes.length, memsz: codeBytes.length, data: codeBytes },
    { flags: 4, off: 0x2000, va: 0x402000, filesz: goodRo.length, memsz: goodRo.length, data: goodRo },
    { flags: 4, off: 0x3000, va: 0x402000, filesz: evilRo.length, memsz: evilRo.length, data: evilRo },
  ]);
  const rReplaced = checkElf(replacedRoElf);
  assert.equal(rReplaced.ok, false, "later PF_R PT_LOAD replacing rodata VA must be rejected");
  if (!rReplaced.ok) assert.equal(rReplaced.code, "verify-receipt-rodata-mismatch");

  // Negative 2: later PF_R|PF_W PT_LOAD at disjoint byte range 0x402800 on the SAME 4 KiB page [0x402000, 0x403000) -> REJECTED.
  const samePageRwElf = buildCustomElf([
    { flags: 5, off: 0x1000, va: 0x401000, filesz: codeBytes.length, memsz: codeBytes.length, data: codeBytes },
    { flags: 4, off: 0x2000, va: 0x402000, filesz: goodRo.length, memsz: goodRo.length, data: goodRo },
    { flags: 6, off: 0x3800, va: 0x402800, filesz: 8, memsz: 8, data: evilRo },
  ]);
  const rSamePageRw = checkElf(samePageRwElf);
  assert.equal(rSamePageRw.ok, false, "later RW PT_LOAD sharing rodata 4 KiB page must be rejected");
  if (!rSamePageRw.ok) assert.equal(rSamePageRw.code, "verify-receipt-rodata-mismatch");

  // Negative 3: later anonymous BSS PT_LOAD (filesz=0, memsz=0x100) on the SAME 4 KiB page 0x402800 -> REJECTED.
  const samePageBssElf = buildCustomElf([
    { flags: 5, off: 0x1000, va: 0x401000, filesz: codeBytes.length, memsz: codeBytes.length, data: codeBytes },
    { flags: 4, off: 0x2000, va: 0x402000, filesz: goodRo.length, memsz: goodRo.length, data: goodRo },
    { flags: 6, off: 0x3800, va: 0x402800, filesz: 0, memsz: 0x100 },
  ]);
  const rSamePageBss = checkElf(samePageBssElf);
  assert.equal(rSamePageBss.ok, false, "later BSS PT_LOAD sharing rodata 4 KiB page must be rejected");
  if (!rSamePageBss.ok) assert.equal(rSamePageBss.code, "verify-receipt-rodata-mismatch");

  // Negative 4: earlier PT_LOAD whose memsz spills onto rodata page 0x402000 -> REJECTED.
  const spillPrevElf = buildCustomElf([
    { flags: 5, off: 0x1000, va: 0x401000, filesz: codeBytes.length, memsz: 0x1001, data: codeBytes },
    { flags: 4, off: 0x2000, va: 0x402000, filesz: goodRo.length, memsz: goodRo.length, data: goodRo },
  ]);
  const rSpillPrev = checkElf(spillPrevElf);
  assert.equal(rSpillPrev.ok, false, "earlier PT_LOAD spilling onto rodata page must be rejected");
  if (!rSpillPrev.ok) assert.equal(rSpillPrev.code, "verify-receipt-rodata-mismatch");

  // Negative 5: even if callerStandalone is ALSO passed alongside an overlapping ELF, it must STILL fail closed!
  const overlapLayout = extractElf64RoLayoutForSlice(samePageRwElf, 0x1000, codeBytes.length)!;
  const rWithCaller = verifyReceiptRodataBinding({
    codeVa: 0x401000,
    rodataVa: 0x402000,
    rodataBytes: goodRo.length,
    rodataSha256: goodRoSha,
    codeSliceLength: codeBytes.length,
    receiptIsPie: false,
    callerStandalone: { bytes: Uint8Array.from(goodRo), rodataVa: 0x402000, codeVa: 0x401000 },
    imageRoRegions: overlapLayout.roRegions,
    imageCodeVa: overlapLayout.codeVa,
    imageIsPie: overlapLayout.isPie,
  });
  assert.equal(rWithCaller.ok, false, "matching callerStandalone must not bypass ELF page-overlap rejection");
  if (!rWithCaller.ok) assert.equal(rWithCaller.code, "verify-receipt-rodata-mismatch");
});
