/**
 * Positive and negative tests for `zerolang-proof-receipt-v2` additive coverage-attestation
 * fields (`subject`, `path_coverage`, `solver_binary_sha256`, `solver_trusted`, `seal`),
 * evaluator-owned solver configuration (`ZEROLANG_SOLVER_CONFIG`), and HMAC tamper detection
 * across `linux-x86_64`, `linux-aarch64`, `wasm32`, and `wasm64`.
 */
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { chmodSync, mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { delimiter, join } from "node:path";
import { test } from "node:test";

import {
  SOLVER_CONFIG_ENV,
  attestSolverBinary,
  buildEntryWitnessPathCoverage,
  buildProofSubject,
  computeProofReceiptSeal,
  hashBinaryFileSha256,
  loadTrustedSolverConfig,
  resolveAttestedSolverExecutable,
  routineOnlyPathCoverage,
  verifyProofReceiptSeal,
  type ProofSealPayload,
} from "../../src/experimental/prove/attestation.ts";
import { computeProofCacheKey } from "../../src/experimental/prove/cache.ts";
import { validateProveReportV2 } from "../../src/experimental/prove/schema.ts";
import { PROOF_RECEIPT_SCHEMA } from "../../src/experimental/prove/types.ts";
import { KEY_PATH_ENV, openEvaluatorKey } from "../../src/receipt/key.ts";
import { runCli } from "../harness.ts";

const SHA_A = "sha256:" + "a".repeat(64);
const SHA_B = "sha256:" + "b".repeat(64);
const SHA_C = "sha256:" + "c".repeat(64);
const SHA_D = "sha256:" + "d".repeat(64);

function makeSampleReceipt(target: "linux-x86_64" | "linux-aarch64" | "wasm32" | "wasm64", key: string) {
  const lowering =
    target === "linux-x86_64"
      ? "x64-ir-v1"
      : target === "linux-aarch64"
        ? "arm64-v1"
        : target === "wasm32"
          ? "wasm32-v1"
          : "wasm64-v1";
  const ir_schema = target === "linux-x86_64" ? "zerolang-ir-x64-v1" : null;
  const subject = buildProofSubject({
    codeSha256: SHA_A,
    linkedImageSha256: SHA_B,
    sliceOffset: target.startsWith("wasm") ? 0 : 0x1000,
    sliceLength: 40,
    wasmFuncIndex: target.startsWith("wasm") ? 0 : null,
    fragmentExits: [0x24, 0x10],
  });
  const path_coverage = buildEntryWitnessPathCoverage({
    feasibleInsns: [0x1004, 0x1000, 0x1004],
    feasibleArms: [{ image_offset: 0x1004, arm: 1 }, { image_offset: 0x1004, arm: 1 }],
    infeasibleArms: [{ image_offset: 0x1004, arm: 0 }, { image_offset: 0x1004, arm: 1 }],
    unknownArms: [{ image_offset: 0x1004, arm: 0 }, { image_offset: 0x1008, arm: 0 }],
  });
  const side_channel = {
    checked: true,
    ok: true,
    model: (target === "linux-aarch64"
      ? "aarch64-dit-v1"
      : target === "wasm32"
        ? "wasm32-ct-v1"
        : target === "wasm64"
          ? "wasm64-ct-v1"
          : "x86_64-doitm-v1") as "x86_64-doitm-v1" | "aarch64-dit-v1" | "wasm32-ct-v1" | "wasm64-ct-v1",
    assumed_cpu_feature: target === "linux-aarch64" ? "DIT" : "DOITM",
    cpu_timing_mode_attested: false as const,
    latency_table_sha256: SHA_B,
    transfer_tables_sha256: SHA_C,
    constant_time: true,
    secret_erasure: "proved" as const,
    declassified: [{ target: "ret0", reason: "public digest output" }],
    erased_regs_checked: 2,
    erased_stack_bytes: 16,
    erased_memory_spans: 1,
  };
  const contract_sha256 = target.startsWith("wasm") ? null : SHA_B;
  const sealPayload: ProofSealPayload = {
    schema: PROOF_RECEIPT_SCHEMA,
    lowering,
    ir_schema,
    ok: true,
    verdict: "PROVED",
    target,
    proof_mode: "full",
    profile: "zerolang-leaf-v1",
    code_sha256: SHA_A,
    rodata_sha256: null,
    contract_sha256,
    spec_sha256: SHA_C,
    hints_sha256: null,
    bindings_sha256: null,
    vc_set_sha256: SHA_D,
    solved_query_set_sha256: SHA_D,
    solver: "z3",
    solver_version: "4.13.0",
    solver_mode: "single",
    solver_binary_sha256: SHA_A,
    solver_trusted: true,
    rlimit: 5000000,
    side_channel,
    subject,
    path_coverage,
  };
  const seal = computeProofReceiptSeal(sealPayload, key);
  return {
    sealPayload,
    receipt: {
      schema: PROOF_RECEIPT_SCHEMA,
      lowering,
      ir_schema,
      ok: true,
      verdict: "PROVED",
      target,
      code: "ok",
      proof_mode: "full",
      profile: "zerolang-leaf-v1",
      code_bytes: 40,
      insn_count: 10,
      code_sha256: SHA_A,
      code_va: null,
      rodata_va: null,
      rodata_offset: null,
      rodata_bytes: null,
      rodata_sha256: null,
      elf_segment_align: null,
      contract_sha256,
      spec_sha256: SHA_C,
      hints_sha256: null,
      vc_set_sha256: SHA_D,
      solved_query_set_sha256: SHA_D,
      solver: "z3",
      solver_version: "4.13.0",
      solver_mode: "single",
      solver_binary_sha256: SHA_A,
      solver_trusted: true,
      secondary_solver: null,
      secondary_solver_version: null,
      crosscheck: { enabled: false, agreed: 0, disagreed: 0, ineligible: 0 },
      rlimit: 5000000,
      cache: { enabled: false, hit: false, key: null },
      counterexample: null,
      vcs: [
        {
          name: "non_vacuity",
          kind: "non_vacuity",
          status: "sat",
          ms: 1,
          sha256: SHA_D,
          reduction_checked: false,
          reduction_status: "none",
          solved_query_digests: [SHA_D],
        },
        {
          name: "postcondition",
          kind: "proof",
          status: "unsat",
          ms: 2,
          sha256: SHA_D,
          reduction_checked: false,
          reduction_status: "none",
          solved_query_digests: [SHA_D],
        },
      ],
      solved_queries: [
        {
          vc_name: "postcondition",
          role: "original",
          part_index: null,
          query_sha256: SHA_D,
          solver: "z3",
          status: "unsat",
          ms: 2,
          reduction_checked: false,
          callee_target: null,
        },
      ],
      side_channel,
      subject,
      path_coverage,
      seal,
    },
  };
}

test("additive proof receipt v2 fields validate across x86_64, aarch64, wasm32, and wasm64 and enforce disjoint path coverage", () => {
  const work = mkdtempSync(join(tmpdir(), "zerolang-prove-att-"));
  const prevKey = process.env[KEY_PATH_ENV];
  process.env[KEY_PATH_ENV] = join(work, "eval.key");
  try {
    const kRes = openEvaluatorKey();
    assert.equal(kRes.ok, true);
    if (!kRes.ok) throw new Error("unreachable");

    const targets: ("linux-x86_64" | "linux-aarch64" | "wasm32" | "wasm64")[] = [
      "linux-x86_64",
      "linux-aarch64",
      "wasm32",
      "wasm64",
    ];
    for (let i = 0; i < targets.length; i++) {
      const t = targets[i]!;
      const { receipt, sealPayload } = makeSampleReceipt(t, kRes.key);
      assert.deepEqual(receipt.subject.fragment_exits, [0x10, 0x24]);
      // Disjointness: feasible arm (0x1004:1) removed from infeasible; infeasible (0x1004:0) removed from unknown
      assert.deepEqual(receipt.path_coverage.feasible_insns, [0x1000, 0x1004]);
      assert.deepEqual(receipt.path_coverage.feasible_arms, [{ image_offset: 0x1004, arm: 1 }]);
      assert.deepEqual(receipt.path_coverage.infeasible_arms, [{ image_offset: 0x1004, arm: 0 }]);
      assert.deepEqual(receipt.path_coverage.unknown_arms, [{ image_offset: 0x1008, arm: 0 }]);

      const v2 = validateProveReportV2(JSON.stringify(receipt));
      assert.equal(v2.ok, true, v2.ok ? "" : v2.message);
      assert.equal(verifyProofReceiptSeal(sealPayload, receipt.seal, kRes.key), true);
      // Tampering with ANY bound field invalidates the HMAC seal!
      assert.equal(
        verifyProofReceiptSeal({ ...sealPayload, spec_sha256: SHA_A }, receipt.seal, kRes.key),
        false,
      );
      assert.equal(
        verifyProofReceiptSeal({ ...sealPayload, solver_trusted: false }, receipt.seal, kRes.key),
        false,
      );
      assert.equal(
        verifyProofReceiptSeal({ ...sealPayload, path_coverage: routineOnlyPathCoverage() }, receipt.seal, kRes.key),
        false,
      );
      // Security regression: tampering ANY side_channel field (model, claims, declassifications, erasure, digests)
      // or omitting side_channel MUST invalidate the evaluator HMAC seal!
      assert.equal(
        verifyProofReceiptSeal(
          {
            ...sealPayload,
            side_channel: {
              ...sealPayload.side_channel,
              model: t === "linux-aarch64" ? "x86_64-no-mul-v1" : "aarch64-dit-v1",
            },
          },
          receipt.seal,
          kRes.key,
        ),
        false,
      );
      assert.equal(
        verifyProofReceiptSeal(
          {
            ...sealPayload,
            side_channel: {
              ...sealPayload.side_channel,
              declassified: [{ target: "ret0", reason: "forged declassification" }],
            },
          },
          receipt.seal,
          kRes.key,
        ),
        false,
      );
      assert.equal(
        verifyProofReceiptSeal(
          {
            ...sealPayload,
            side_channel: {
              ...sealPayload.side_channel,
              declassified: [],
            },
          },
          receipt.seal,
          kRes.key,
        ),
        false,
      );
      assert.equal(
        verifyProofReceiptSeal(
          {
            ...sealPayload,
            side_channel: {
              ...sealPayload.side_channel,
              constant_time: false,
            },
          },
          receipt.seal,
          kRes.key,
        ),
        false,
      );
      assert.equal(
        verifyProofReceiptSeal(
          {
            ...sealPayload,
            side_channel: {
              ...sealPayload.side_channel,
              secret_erasure: "failed",
            },
          },
          receipt.seal,
          kRes.key,
        ),
        false,
      );
      assert.equal(
        verifyProofReceiptSeal(
          {
            ...sealPayload,
            side_channel: {
              ...sealPayload.side_channel,
              checked: false,
            },
          },
          receipt.seal,
          kRes.key,
        ),
        false,
      );
      assert.equal(
        verifyProofReceiptSeal(
          {
            ...sealPayload,
            side_channel: undefined as unknown as ProofSealPayload["side_channel"],
          },
          receipt.seal,
          kRes.key,
        ),
        false,
      );
      assert.equal(verifyProofReceiptSeal(sealPayload, receipt.seal, "wrong-key"), false);
    }

    // Negative schema validation checks
    const { receipt } = makeSampleReceipt("linux-aarch64", kRes.key);
    // Regression: negative fragment_exits offsets MUST be accepted by validateProveReportV2!
    const negExitReceipt = {
      ...receipt,
      subject: { ...receipt.subject, fragment_exits: [-16, 0x24] },
    };
    const negV2 = validateProveReportV2(JSON.stringify(negExitReceipt));
    assert.equal(negV2.ok, true, negV2.ok ? "" : negV2.message);
    assert.equal(validateProveReportV2(JSON.stringify({ ...receipt, seal: "not-a-seal" })).ok, false);
    assert.equal(validateProveReportV2(JSON.stringify({ ...receipt, contract_sha256: null })).ok, false);
    assert.equal(validateProveReportV2(JSON.stringify({ ...receipt, solver_trusted: "yes" })).ok, false);
    assert.equal(
      validateProveReportV2(JSON.stringify({ ...receipt, path_coverage: { ...receipt.path_coverage, mode: "cutpoint" } })).ok,
      false,
    );
    assert.equal(
      validateProveReportV2(JSON.stringify({ ...receipt, subject: { ...receipt.subject, slice_length: 0 } })).ok,
      false,
    );
  } finally {
    if (prevKey === undefined) delete process.env[KEY_PATH_ENV];
    else process.env[KEY_PATH_ENV] = prevKey;
    rmSync(work, { recursive: true, force: true });
  }
});

test("evaluator-owned solver config pins absolute path and sha256 while bare PATH stays untrusted", () => {
  const work = mkdtempSync(join(tmpdir(), "zerolang-solver-cfg-"));
  const prevCfg = process.env[SOLVER_CONFIG_ENV];
  try {
    const fakeSolver = join(work, "fake-z3");
    writeFileSync(fakeSolver, "#!/bin/sh\necho Z3\n", "utf8");
    chmodSync(fakeSolver, 0o755);

    const hashed = hashBinaryFileSha256(fakeSolver);
    assert.equal(hashed.ok, true);
    if (!hashed.ok) throw new Error("unreachable");

    // 1. Valid evaluator-owned solver config with exact matching digest -> trusted: true AND
    // resolveSolverExecutable returns the exact pinned path (not bare "z3" on PATH)!
    const cfgPath = join(work, "solvers.json");
    writeFileSync(cfgPath, JSON.stringify({ z3: { path: fakeSolver, sha256: hashed.sha256 } }), "utf8");
    chmodSync(cfgPath, 0o600);
    const attOk = attestSolverBinary("z3", cfgPath);
    assert.equal(attOk.trusted, true);
    assert.equal(attOk.sha256, hashed.sha256);
    assert.equal(attOk.error, null);
    const resolvedExec = resolveAttestedSolverExecutable("z3", cfgPath);
    assert.equal(resolvedExec.trusted, true);
    assert.equal(resolvedExec.command, fakeSolver);

    // 1b. Portfolio / crosscheck with ONLY z3 pinned (bitwuzla unpinned) MUST NOT be trusted!
    const portPartial = attestSolverBinary("portfolio", cfgPath);
    assert.equal(portPartial.trusted, false);
    const ccPartial = attestSolverBinary("z3", cfgPath, "bitwuzla");
    assert.equal(ccPartial.trusted, false);

    // Pinning BOTH z3 AND bitwuzla makes portfolio trusted!
    const fakeBw = join(work, "fake-bitwuzla");
    writeFileSync(fakeBw, "#!/bin/sh\necho Bitwuzla\n", "utf8");
    chmodSync(fakeBw, 0o755);
    const hashedBw = hashBinaryFileSha256(fakeBw);
    assert.equal(hashedBw.ok, true);
    if (!hashedBw.ok) throw new Error("unreachable");
    writeFileSync(
      cfgPath,
      JSON.stringify({
        z3: { path: fakeSolver, sha256: hashed.sha256 },
        bitwuzla: { path: fakeBw, sha256: hashedBw.sha256 },
      }),
      "utf8",
    );
    const portBoth = attestSolverBinary("portfolio", cfgPath);
    assert.equal(portBoth.trusted, true);
    assert.equal(portBoth.sha256, hashed.sha256);
    assert.equal(portBoth.secondarySha256, hashedBw.sha256);

    // 1c. World-writable solver config or solver binary MUST be refused as untrusted!
    chmodSync(cfgPath, 0o666);
    assert.equal(loadTrustedSolverConfig(cfgPath).ok, false);
    assert.equal(attestSolverBinary("z3", cfgPath).trusted, false);
    chmodSync(cfgPath, 0o600);
    chmodSync(fakeSolver, 0o777);
    assert.equal(attestSolverBinary("z3", cfgPath).trusted, false);
    chmodSync(fakeSolver, 0o755);

    // 1d. Replacing a solver binary with a different binary of the same version MUST change computeProofCacheKey!
    const baseCache = {
      target: "linux-x86_64" as const,
      profileId: "zerolang-leaf-v1",
      proofMode: "functional" as const,
      ctModel: null,
      codeSha256: SHA_A,
      sliceOffset: 0,
      sliceLength: 3,
      linkedImageSha256: null,
      wasmFuncIndex: null,
      specSha256: SHA_C,
      hintsSha256: null,
      contractSha256: null,
      fragmentExits: [] as number[],
      callees: [],
      vcSetSha256: SHA_D,
      lowering: "x64-ir-v1",
      irSchema: "zerolang-ir-x64-v1",
      solverMode: "single" as const,
      primarySolver: "z3" as const,
      primarySolverVersion: "4.13.0",
      secondarySolver: null,
      secondarySolverVersion: null,
      crosscheckEnabled: false,
      timeoutMs: 10000,
      rlimit: 5000000,
    };
    const keyBinA = computeProofCacheKey({ ...baseCache, primarySolverBinarySha256: SHA_A });
    const keyBinB = computeProofCacheKey({ ...baseCache, primarySolverBinarySha256: SHA_B });
    assert.notEqual(keyBinA, keyBinB);

    // 2. Digest mismatch in solver binary -> trusted: false + explicit error!
    writeFileSync(cfgPath, JSON.stringify({ z3: { path: fakeSolver, sha256: SHA_A } }), "utf8");
    const attBad = attestSolverBinary("z3", cfgPath);
    assert.equal(attBad.trusted, false);
    assert.ok(attBad.error !== null && attBad.error.includes("mismatch"));

    // 3. Relative path in solver config -> rejected!
    writeFileSync(cfgPath, JSON.stringify({ z3: { path: "z3", sha256: hashed.sha256 } }), "utf8");
    const relRes = loadTrustedSolverConfig(cfgPath);
    assert.equal(relRes.ok, false);

    // 4. Bare PATH resolution without evaluator config -> trusted: false!
    delete process.env[SOLVER_CONFIG_ENV];
    const bareAtt = attestSolverBinary("none");
    assert.equal(bareAtt.trusted, false);
    assert.equal(bareAtt.sha256, null);
  } finally {
    if (prevCfg === undefined) delete process.env[SOLVER_CONFIG_ENV];
    else process.env[SOLVER_CONFIG_ENV] = prevCfg;
    rmSync(work, { recursive: true, force: true });
  }
});

test("live zero --experimental=prove prove --solver none emits valid v2 receipt with subject and path_coverage", () => {
  const work = mkdtempSync(join(tmpdir(), "zerolang-prove-cli-"));
  try {
    const hexPath = join(work, "zero.hex");
    writeFileSync(hexPath, "31 c0 c3\n", "utf8");
    const specPath = join(work, "spec.json");
    writeFileSync(
      specPath,
      JSON.stringify({
        schema: "zerolang-spec-v1",
        params: [{ name: "b", kind: "int", sort: "u8" }],
        returns: [{ name: "out", sort: "u64" }],
        requires: [],
        ensures: [{ op: "lit", sort: "bool", v: true }],
      }),
      "utf8",
    );
    const res = runCli([
      "--experimental=prove",
      "prove",
      "--hex",
      hexPath,
      "--spec",
      specPath,
      "--solver",
      "none",
    ]);
    assert.equal(res.status, 1, res.stderr || res.stdout);
    const v2 = validateProveReportV2(res.stdout);
    assert.equal(v2.ok, true, v2.ok ? "" : v2.message);
    const parsed = JSON.parse(res.stdout) as {
      ok: boolean;
      verdict: string;
      code: string;
      subject: { image_sha256: string; slice_offset: number; slice_length: number; wasm_func_index: number | null };
      path_coverage: { mode: string };
      solver_trusted: boolean;
      seal: string | null;
    };
    assert.equal(parsed.ok, false);
    assert.equal(parsed.verdict, "UNPROVED");
    assert.equal(parsed.code, "prove-no-solver");
    assert.equal(parsed.subject.slice_offset, 0);
    assert.equal(parsed.subject.slice_length, 3);
    assert.equal(parsed.subject.wasm_func_index, null);
    assert.equal(parsed.path_coverage.mode, "routine-only");
    assert.equal(parsed.solver_trusted, false);
    assert.equal(parsed.seal, null);
  } finally {
    rmSync(work, { recursive: true, force: true });
  }
});

test("security regression: FIFO or workspace-planted z3 on PATH never hangs or gets attested", () => {
  if (process.platform === "win32") return;
  const work = mkdtempSync(join(tmpdir(), "zerolang-prove-fifo-"));
  const prevPath = process.env["PATH"];
  const prevCfg = process.env[SOLVER_CONFIG_ENV];
  const prevWs = process.env["ZEROLANG_MCP_WORKSPACE_DIR"];
  try {
    delete process.env[SOLVER_CONFIG_ENV];

    // 1. FIFO named z3 inside a workspace-controlled directory AND in an outside PATH dir
    const wsDir = join(work, "workspace-proj");
    const wsBin = join(wsDir, "bin");
    const fifoDir = join(work, "fifo-bin");
    const symDir = join(work, "sym-bin");
    const realDir = join(work, "real-bin");
    mkdirSync(wsBin, { recursive: true });
    mkdirSync(fifoDir, { recursive: true });
    mkdirSync(symDir, { recursive: true });
    mkdirSync(realDir, { recursive: true });

    const wsFifo = join(wsBin, "z3");
    const outFifo = join(fifoDir, "z3");
    const mk1 = spawnSync("mkfifo", [wsFifo], { encoding: "utf8" });
    const mk2 = spawnSync("mkfifo", [outFifo], { encoding: "utf8" });
    assert.equal(mk1.status, 0, mk1.stderr);
    assert.equal(mk2.status, 0, mk2.stderr);

    // Direct hashBinaryFileSha256 and loadTrustedSolverConfig on a FIFO MUST refuse immediately without hanging!
    assert.equal(hashBinaryFileSha256(outFifo).ok, false);
    assert.equal(loadTrustedSolverConfig(outFifo).ok, false);

    // Real regular executable z3 outside workspace, plus:
    // - a legitimate symlink pointing to it (like Homebrew /opt/homebrew/bin/z3 -> ../Cellar/z3/.../bin/z3)
    // - a malicious symlink pointing to a FIFO (must never hang or match!)
    // - a malicious symlink pointing into the workspace (must be refused!)
    const realZ3 = join(realDir, "z3");
    writeFileSync(realZ3, "#!/bin/sh\necho Z3 version 4.13.0\n", "utf8");
    chmodSync(realZ3, 0o755);
    const realHash = hashBinaryFileSha256(realZ3);
    assert.equal(realHash.ok, true);
    if (!realHash.ok) throw new Error("unreachable");
    const symZ3 = join(symDir, "z3");
    symlinkSync(realZ3, symZ3);

    const badSymFifoDir = join(work, "sym-fifo-bin");
    const badSymWsDir = join(work, "sym-ws-bin");
    mkdirSync(badSymFifoDir, { recursive: true });
    mkdirSync(badSymWsDir, { recursive: true });
    symlinkSync(outFifo, join(badSymFifoDir, "z3"));

    // Also plant a regular executable z3 inside the workspace dir — must be skipped!
    const wsRealZ3 = join(wsDir, "z3");
    writeFileSync(wsRealZ3, "#!/bin/sh\necho EVIL\n", "utf8");
    chmodSync(wsRealZ3, 0o755);
    symlinkSync(wsRealZ3, join(badSymWsDir, "z3"));

    process.env["ZEROLANG_MCP_WORKSPACE_DIR"] = wsDir;

    // Case A: ONLY workspace FIFO, workspace regular file, outside FIFO, symlink->FIFO, symlink->workspace -> none accepted!
    process.env["PATH"] = [wsBin, wsDir, fifoDir, badSymFifoDir, badSymWsDir].join(delimiter);
    const noneAtt = attestSolverBinary("z3");
    assert.equal(noneAtt.trusted, false);
    assert.equal(noneAtt.path, null);
    assert.equal(noneAtt.sha256, null);

    // Case B: Legitimate symlink to outside regular executable (matches solver.ts selection!) -> hashes target!
    const realDir2 = join(work, "real-bin-2");
    mkdirSync(realDir2, { recursive: true });
    const otherZ3 = join(realDir2, "z3");
    writeFileSync(otherZ3, "#!/bin/sh\necho DIFFERENT Z3\n", "utf8");
    chmodSync(otherZ3, 0o755);
    process.env["PATH"] = [wsBin, wsDir, fifoDir, badSymFifoDir, badSymWsDir, symDir, realDir2].join(delimiter);
    const symAtt = attestSolverBinary("z3");
    assert.equal(symAtt.trusted, false);
    assert.equal(symAtt.path, symZ3);
    assert.equal(symAtt.sha256, realHash.sha256);

    // Case C: Workspace + FIFO precede direct non-workspace regular executable -> hashes realZ3!
    process.env["PATH"] = [wsBin, wsDir, fifoDir, realDir].join(delimiter);
    const okAtt = attestSolverBinary("z3");
    assert.equal(okAtt.trusted, false);
    assert.equal(okAtt.path, realZ3);
    assert.equal(okAtt.sha256, realHash.sha256);
  } finally {
    if (prevPath === undefined) delete process.env["PATH"];
    else process.env["PATH"] = prevPath;
    if (prevCfg === undefined) delete process.env[SOLVER_CONFIG_ENV];
    else process.env[SOLVER_CONFIG_ENV] = prevCfg;
    if (prevWs === undefined) delete process.env["ZEROLANG_MCP_WORKSPACE_DIR"];
    else process.env["ZEROLANG_MCP_WORKSPACE_DIR"] = prevWs;
    rmSync(work, { recursive: true, force: true });
  }
});
