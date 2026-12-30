import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";

import {
  computeProofReceiptSeal,
  type ProofAssumptionEntry,
  type ProofPathCoverage,
  type ProofSealPayload,
  type ProofSubject,
  type SolverProvenance,
} from "../../src/experimental/prove/attestation.ts";
import { computeQuerySetDigest, type SolvedQueryRecord } from "../../src/experimental/prove/solver.ts";
import { verifyProofReceiptFile } from "../../src/experimental/prove/verify-receipt.ts";
import { runCli } from "../harness.ts";

const TEST_KEY = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

function buildSealedFunctionalReceipt(
  base: Record<string, unknown>,
  opts: {
    readonly key: string;
    readonly solverProvenance: SolverProvenance;
    readonly solverTrusted: boolean;
    readonly crosscheck: boolean;
  },
): string {
  const smtHash = "sha256:" + "1".repeat(64);
  const queries: SolvedQueryRecord[] = [
    {
      vc_name: "vc_non_vacuity",
      role: "non_vacuity",
      part_index: null,
      query_sha256: smtHash,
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
      query_sha256: smtHash,
      solver: "z3",
      status: "unsat",
      ms: 2,
      reduction_checked: false,
      callee_target: null,
    },
  ];
  if (opts.crosscheck) {
    queries.push({
      vc_name: "vc_entry_0_ret",
      role: "original",
      part_index: null,
      query_sha256: smtHash,
      solver: "bitwuzla",
      status: "unsat",
      ms: 2,
      reduction_checked: false,
      callee_target: null,
    });
  }
  const solvedQuerySetSha = computeQuerySetDigest(queries);
  const solverBinSha = "sha256:" + "3".repeat(64);
  const rec: Record<string, unknown> = {
    ...base,
    lowering: "x64-ir-v1",
    ir_schema: "zerolang-ir-x64-v1",
    ok: true,
    verdict: "FUNCTIONAL_PROVED",
    proof_mode: "functional",
    solver: "z3",
    solver_version: "Z3 5.4.1",
    secondary_solver: opts.crosscheck ? "bitwuzla" : null,
    secondary_solver_version: opts.crosscheck ? "0.11.1" : null,
    solver_mode: "single",
    solver_binary_sha256: solverBinSha,
    solver_trusted: opts.solverTrusted,
    solver_provenance: opts.solverProvenance,
    solved_query_set_sha256: solvedQuerySetSha,
    solved_queries: queries,
    vcs: [
      {
        name: "vc_non_vacuity",
        kind: "non_vacuity",
        status: "sat",
        ms: 1,
        sha256: smtHash,
        reduction_checked: false,
        reduction_status: "none",
        solved_query_digests: [smtHash],
      },
      {
        name: "vc_entry_0_ret",
        kind: "proof",
        status: "unsat",
        ms: 2,
        sha256: smtHash,
        reduction_checked: false,
        reduction_status: "none",
        solved_query_digests: [smtHash],
      },
    ],
    crosscheck: opts.crosscheck
      ? { enabled: true, agreed: 1, disagreed: 0, ineligible: 0 }
      : { enabled: false, agreed: 0, disagreed: 0, ineligible: 0 },
    side_channel: { checked: false },
  };
  const payload: ProofSealPayload = {
    schema: rec.schema as string,
    lowering: rec.lowering as string,
    ir_schema: rec.ir_schema as string | null,
    ok: rec.ok as boolean,
    verdict: rec.verdict as string,
    target: rec.target as string,
    proof_mode: rec.proof_mode as string,
    profile: rec.profile as string,
    code_sha256: rec.code_sha256 as string,
    rodata_sha256: rec.rodata_sha256 as string | null,
    contract_sha256: rec.contract_sha256 as string | null,
    spec_sha256: rec.spec_sha256 as string,
    hints_sha256: rec.hints_sha256 as string | null,
    vc_set_sha256: rec.vc_set_sha256 as string,
    solved_query_set_sha256: rec.solved_query_set_sha256 as string | null,
    solver: rec.solver as string,
    solver_version: rec.solver_version as string | null,
    solver_mode: rec.solver_mode as string,
    solver_binary_sha256: rec.solver_binary_sha256 as string | null,
    solver_trusted: rec.solver_trusted as boolean,
    rlimit: rec.rlimit as number | null,
    side_channel: rec.side_channel as ProofSealPayload["side_channel"],
    subject: rec.subject as ProofSubject,
    path_coverage: rec.path_coverage as ProofPathCoverage,
    threads: null,
    assumed_callees: null,
    assumption_ledger: (rec.assumption_ledger as ProofAssumptionEntry[] | undefined) ?? null,
    solver_provenance: opts.solverProvenance,
  };
  rec.seal = computeProofReceiptSeal(payload, opts.key);
  return JSON.stringify(rec);
}

test("CLI: verify-receipt --policy enforces local-replay, conditional-release, and deployed-execution on live side-channel receipt", () => {
  const work = mkdtempSync(join(tmpdir(), "zerolang-vr-policy-sc-"));
  try {
    const routine = "catalog/crypto/ct_is_zero@0.0.0/x86_64";
    const prove = runCli(["prove", "--dir", routine, "--mode", "side-channel", "--solver", "z3"]);
    assert.equal(prove.status, 0, prove.stdout + prove.stderr);
    const recPath = join(work, "sc.receipt.json");
    writeFileSync(recPath, prove.stdout, "utf8");

    // 1. Positive: local-replay and local-replay --require-ct pass.
    const rLocal = runCli([
      "verify-receipt", "--receipt", recPath, "--dir", routine, "--policy", "local-replay", "--require-ct",
    ]);
    assert.equal(rLocal.status, 0, rLocal.stdout + rLocal.stderr);
    const jLocal = JSON.parse(rLocal.stdout) as { ok: boolean; policy_decision?: { ok: boolean; policy: string } };
    assert.equal(jLocal.ok, true);
    assert.equal(jLocal.policy_decision?.ok, true);
    assert.equal(jLocal.policy_decision?.policy, "local-replay");

    // 2. Negative: local-replay --require-functional fails closed on side-channel-only receipt.
    const rNeedFunc = runCli([
      "verify-receipt", "--receipt", recPath, "--dir", routine, "--policy", "local-replay", "--require-functional",
    ]);
    assert.equal(rNeedFunc.status, 1, rNeedFunc.stdout + rNeedFunc.stderr);
    const jNeedFunc = JSON.parse(rNeedFunc.stdout) as { ok: boolean; code?: string; policy_decision?: { ok: boolean } };
    assert.equal(jNeedFunc.ok, false);
    assert.equal(jNeedFunc.code, "verify-receipt-policy-failed");
    assert.equal(jNeedFunc.policy_decision?.ok, false);

    // 3. Positive: conditional-release allows unattested cpu_timing_mode when disclosed in ledger.
    const rCond = runCli(["verify-receipt", "--receipt", recPath, "--dir", routine, "--policy", "conditional-release"]);
    assert.equal(rCond.status, 0, rCond.stdout + rCond.stderr);

    // 4. Positive: deployed-execution --require-secret-erasure passes on static side-channel receipt (no solver required),
    //    while deployed-execution --require-ct rejects unattested hardware timing mode.
    const rDepErase = runCli([
      "verify-receipt", "--receipt", recPath, "--dir", routine, "--policy", "deployed-execution", "--require-secret-erasure",
    ]);
    assert.equal(rDepErase.status, 0, rDepErase.stdout + rDepErase.stderr);
    const jDepErase = JSON.parse(rDepErase.stdout) as { ok: boolean; policy_decision?: { ok: boolean; policy: string } };
    assert.equal(jDepErase.ok, true);
    assert.equal(jDepErase.policy_decision?.ok, true);
    assert.equal(jDepErase.policy_decision?.policy, "deployed-execution");

    const rDepCt = runCli([
      "verify-receipt", "--receipt", recPath, "--dir", routine, "--policy", "deployed-execution", "--require-ct",
    ]);
    assert.equal(rDepCt.status, 1, rDepCt.stdout + rDepCt.stderr);
    const jDepCt = JSON.parse(rDepCt.stdout) as {
      ok: boolean;
      code?: string;
      policy_decision?: { failures?: Array<{ code: string }> };
    };
    assert.equal(jDepCt.ok, false);
    assert.equal(jDepCt.code, "verify-receipt-policy-failed");
    assert.ok(
      jDepCt.policy_decision?.failures?.some((f) => f.code === "forbidden-premise" || f.code === "missing-axis-fact"),
      "deployed-execution --require-ct must fail on unattested hardware timing mode",
    );

    // 5. Usage errors (exit 2): unknown policy, repeated policy, and --require-* without --policy.
    assert.equal(
      runCli(["verify-receipt", "--receipt", recPath, "--dir", routine, "--policy", "unknown-policy"]).status,
      2,
    );
    assert.equal(
      runCli([
        "verify-receipt", "--receipt", recPath, "--dir", routine, "--policy", "local-replay", "--policy", "conditional-release",
      ]).status,
      2,
    );
    assert.equal(
      runCli(["verify-receipt", "--receipt", recPath, "--dir", routine, "--require-functional"]).status,
      2,
    );
  } finally {
    rmSync(work, { recursive: true, force: true });
  }
});

test("CLI: verify-receipt --policy enforces solver provenance and crosscheck tiers across all 3 policies", () => {
  const work = mkdtempSync(join(tmpdir(), "zerolang-vr-policy-prov-"));
  try {
    const routine = "catalog/crypto/ct_is_zero@0.0.0/x86_64";
    const prove = runCli(["prove", "--dir", routine, "--mode", "side-channel", "--solver", "z3"]);
    assert.equal(prove.status, 0, prove.stdout + prove.stderr);
    const base = JSON.parse(prove.stdout) as Record<string, unknown>;
    const keyPath = join(work, "eval.key");
    writeFileSync(keyPath, TEST_KEY + "\n", "utf8");

    // A. unpinned_path single-solver receipt: passes local-replay, rejected by conditional-release & deployed-execution.
    const recUnpinned = join(work, "unpinned.json");
    writeFileSync(
      recUnpinned,
      buildSealedFunctionalReceipt(base, {
        key: TEST_KEY,
        solverProvenance: "unpinned_path",
        solverTrusted: false,
        crosscheck: false,
      }),
      "utf8",
    );
    const localUnpinned = runCli([
      "verify-receipt", "--receipt", recUnpinned, "--dir", routine, "--key", keyPath,
      "--policy", "local-replay", "--require-functional",
    ]);
    assert.equal(localUnpinned.status, 0, localUnpinned.stdout + localUnpinned.stderr);
    const condUnpinned = runCli([
      "verify-receipt", "--receipt", recUnpinned, "--dir", routine, "--key", keyPath,
      "--policy", "conditional-release", "--require-functional",
    ]);
    assert.equal(condUnpinned.status, 1, condUnpinned.stdout + condUnpinned.stderr);
    assert.equal(JSON.parse(condUnpinned.stdout).code, "verify-receipt-policy-failed");

    // B. local_self_pinned single-solver receipt: passes conditional-release, rejected by deployed-execution.
    const recSelfPinned = join(work, "self-pinned.json");
    writeFileSync(
      recSelfPinned,
      buildSealedFunctionalReceipt(base, {
        key: TEST_KEY,
        solverProvenance: "local_self_pinned",
        solverTrusted: true,
        crosscheck: false,
      }),
      "utf8",
    );
    const condSelfPinned = runCli([
      "verify-receipt", "--receipt", recSelfPinned, "--dir", routine, "--key", keyPath,
      "--policy", "conditional-release", "--require-functional",
    ]);
    assert.equal(condSelfPinned.status, 0, condSelfPinned.stdout + condSelfPinned.stderr);
    const depSelfPinned = runCli([
      "verify-receipt", "--receipt", recSelfPinned, "--dir", routine, "--key", keyPath,
      "--policy", "deployed-execution", "--require-functional",
    ]);
    assert.equal(depSelfPinned.status, 1, depSelfPinned.stdout + depSelfPinned.stderr);
    assert.equal(JSON.parse(depSelfPinned.stdout).code, "verify-receipt-policy-failed");

    // C. Security regression: a sealed receipt claiming `solver_provenance: "compiled_pin"` with an
    //    unverified solver binary digest MUST be refused by deployed-execution (never trusting the
    //    self-reported provenance label without matching a real compiled-in release solver pin).
    const recSpoofedPin = join(work, "spoofed-compiled-pin.json");
    writeFileSync(
      recSpoofedPin,
      buildSealedFunctionalReceipt(base, {
        key: TEST_KEY,
        solverProvenance: "compiled_pin",
        solverTrusted: true,
        crosscheck: true,
      }),
      "utf8",
    );
    const depSpoofed = runCli([
      "verify-receipt", "--receipt", recSpoofedPin, "--dir", routine, "--key", keyPath,
      "--policy", "deployed-execution", "--require-functional",
    ]);
    assert.equal(depSpoofed.status, 1, depSpoofed.stdout + depSpoofed.stderr);
    const jDepSpoofed = JSON.parse(depSpoofed.stdout) as {
      ok: boolean;
      code?: string;
      policy_decision?: { ok: boolean; failures?: Array<{ code: string; detail: string }> };
    };
    assert.equal(jDepSpoofed.ok, false);
    assert.equal(jDepSpoofed.code, "verify-receipt-policy-failed");
    assert.equal(jDepSpoofed.policy_decision?.ok, false);
    assert.ok(
      jDepSpoofed.policy_decision?.failures?.some(
        (f) => f.code === "forbidden-premise" && f.detail.includes("local_self_pinned"),
      ),
      "unverified compiled_pin claim must be downgraded to local_self_pinned and refused by deployed-execution",
    );

    // D. Programmatic API security regression: passing requireFunctional / requireConstantTime /
    //    requireSecretErasure directly to verifyProofReceiptFile without an explicit policy MUST
    //    fail closed with verify-receipt-policy-required instead of silently skipping enforcement.
    const hexPath = join(process.cwd(), routine, "code.hex");
    const specPath = join(process.cwd(), "catalog/crypto/ct_is_zero@0.0.0/spec.json");
    const contractPath = join(process.cwd(), "catalog/crypto/ct_is_zero@0.0.0/manifest.json");
    const hintsPath = join(process.cwd(), routine, "proof.json");
    const axisCases: ReadonlyArray<
      Partial<{ requireFunctional: boolean; requireConstantTime: boolean; requireSecretErasure: boolean }>
    > = [
      { requireFunctional: true },
      { requireConstantTime: true },
      { requireSecretErasure: true },
    ];
    for (let i = 0; i < axisCases.length; i++) {
      const apiRes = verifyProofReceiptFile({
        receiptPath: recSelfPinned,
        hexPath,
        wasmPath: null,
        specPath,
        contractPath,
        hintsPath,
        keyPath,
        requireTrustedSolver: false,
        disallowCacheHit: false,
        ...axisCases[i],
      });
      assert.equal(apiRes.ok, false, "programmatic axis requirement without policy must fail closed");
      if (!apiRes.ok) {
        assert.equal(apiRes.code, "verify-receipt-policy-required");
      }
    }

    // 7. Hardware attestation wiring (`--hw-attestation` + `--require-shstk` / `--require-ibt`):
    const parsedRec = JSON.parse(readFileSync(recSelfPinned, "utf8")) as {
      subject: { image_sha256: string };
    };
    const imgHex = parsedRec.subject.image_sha256.replace(/^sha256:/, "");
    const writeHw = (name: string, obj: Record<string, unknown>): string => {
      const p = join(work, name);
      writeFileSync(p, JSON.stringify(obj, null, 2) + "\n", "utf8");
      return p;
    };
    const goodHwPath = writeHw("hw-good.json", {
      arch: "x86_64",
      loader_profile: "guest_exec",
      verified_image_sha256: imgHex,
      mapped_buffer_sha256: imgHex,
      guard_pages_mapped: true,
      wx_pages_present: false,
      cet_marker_present: true,
      shstk_enforced: true,
      ibt_enforced: true,
      bti_enforced: false,
      dit_enforced: false,
    });
    const rHwOk = runCli([
      "verify-receipt",
      "--receipt", recSelfPinned,
      "--dir", routine,
      "--key", keyPath,
      "--hw-attestation", goodHwPath,
      "--require-shstk",
      "--require-ibt",
    ]);
    assert.equal(rHwOk.status, 0, rHwOk.stdout + rHwOk.stderr);
    const jHwOk = JSON.parse(rHwOk.stdout) as {
      ok: boolean;
      hw_attestation?: { ok: boolean; live_enforcements: { shstk_enforced: boolean; ibt_enforced: boolean } };
    };
    assert.equal(jHwOk.ok, true);
    assert.equal(jHwOk.hw_attestation?.ok, true);
    assert.equal(jHwOk.hw_attestation?.live_enforcements.shstk_enforced, true);
    assert.equal(jHwOk.hw_attestation?.live_enforcements.ibt_enforced, true);

    // Negative A: marker-only CET (cet_marker_present: true, shstk_enforced: false) MUST fail closed.
    const markerOnlyPath = writeHw("hw-marker-only.json", {
      arch: "x86_64",
      loader_profile: "guest_exec",
      verified_image_sha256: imgHex,
      mapped_buffer_sha256: imgHex,
      guard_pages_mapped: true,
      wx_pages_present: false,
      cet_marker_present: true,
      shstk_enforced: false,
      ibt_enforced: true,
      bti_enforced: false,
      dit_enforced: false,
    });
    const rHwMarker = runCli([
      "verify-receipt",
      "--receipt", recSelfPinned,
      "--dir", routine,
      "--key", keyPath,
      "--hw-attestation", markerOnlyPath,
      "--require-shstk",
    ]);
    assert.equal(rHwMarker.status, 1, "marker-only CET must fail closed");
    assert.equal((JSON.parse(rHwMarker.stdout) as { code: string }).code, "verify-receipt-hw-attestation-failed");

    // Negative B: mapped_buffer_sha256 tamper MUST fail closed.
    const tamperedBufPath = writeHw("hw-tampered.json", {
      arch: "x86_64",
      loader_profile: "guest_exec",
      verified_image_sha256: imgHex,
      mapped_buffer_sha256: "f".repeat(64),
      guard_pages_mapped: true,
      wx_pages_present: false,
      cet_marker_present: true,
      shstk_enforced: true,
      ibt_enforced: true,
      bti_enforced: false,
      dit_enforced: false,
    });
    const rHwTamper = runCli([
      "verify-receipt",
      "--receipt", recSelfPinned,
      "--dir", routine,
      "--key", keyPath,
      "--hw-attestation", tamperedBufPath,
    ]);
    assert.equal(rHwTamper.status, 1, "mapped_buffer_sha256 tamper must fail closed");
    assert.equal((JSON.parse(rHwTamper.stdout) as { code: string }).code, "verify-receipt-hw-attestation-failed");

    // Negative C: verified_image_sha256 mismatch against receipt image_sha256 MUST fail closed.
    const wrongImgPath = writeHw("hw-wrong-img.json", {
      arch: "x86_64",
      loader_profile: "guest_exec",
      verified_image_sha256: "a".repeat(64),
      mapped_buffer_sha256: "a".repeat(64),
      guard_pages_mapped: true,
      wx_pages_present: false,
      cet_marker_present: true,
      shstk_enforced: true,
      ibt_enforced: true,
      bti_enforced: false,
      dit_enforced: false,
    });
    const rHwWrongImg = runCli([
      "verify-receipt",
      "--receipt", recSelfPinned,
      "--dir", routine,
      "--key", keyPath,
      "--hw-attestation", wrongImgPath,
    ]);
    assert.equal(rHwWrongImg.status, 1, "attaching hw attestation for a different image must fail closed");
    assert.equal(
      (JSON.parse(rHwWrongImg.stdout) as { code: string }).code,
      "verify-receipt-hw-attestation-image-mismatch",
    );

    // Negative D: cross-arch aarch64 attestation on linux-x86_64 receipt MUST fail closed.
    const crossArchPath = writeHw("hw-arm64.json", {
      arch: "aarch64",
      loader_profile: "native_kernel",
      verified_image_sha256: imgHex,
      mapped_buffer_sha256: imgHex,
      guard_pages_mapped: true,
      wx_pages_present: false,
      cet_marker_present: false,
      shstk_enforced: false,
      ibt_enforced: false,
      bti_enforced: true,
      dit_enforced: true,
    });
    const rHwArch = runCli([
      "verify-receipt",
      "--receipt", recSelfPinned,
      "--dir", routine,
      "--key", keyPath,
      "--hw-attestation", crossArchPath,
    ]);
    assert.equal(rHwArch.status, 1, "cross-arch hw attestation must fail closed");
    assert.equal(
      (JSON.parse(rHwArch.stdout) as { code: string }).code,
      "verify-receipt-hw-attestation-arch-mismatch",
    );

    // Negative E: CLI & programmatic API refuse --require-shstk / requireShstk without --hw-attestation.
    const rHwUsage = runCli([
      "verify-receipt",
      "--receipt", recSelfPinned,
      "--dir", routine,
      "--key", keyPath,
      "--require-shstk",
    ]);
    assert.equal(rHwUsage.status, 2, "--require-shstk without --hw-attestation must exit 2");

    const hwApiCases: readonly Partial<Parameters<typeof verifyProofReceiptFile>[0]>[] = [
      { requireShstk: true },
      { requireIbt: true },
      { requireBti: true },
      { requireDit: true },
    ];
    for (let i = 0; i < hwApiCases.length; i++) {
      const apiRes = verifyProofReceiptFile({
        receiptPath: recSelfPinned,
        hexPath,
        wasmPath: null,
        specPath,
        contractPath,
        hintsPath,
        keyPath,
        requireTrustedSolver: false,
        disallowCacheHit: false,
        ...hwApiCases[i],
      });
      assert.equal(apiRes.ok, false, "programmatic hw requirement without hwAttestationPath must fail closed");
      if (!apiRes.ok) {
        assert.equal(apiRes.code, "verify-receipt-hw-attestation-required");
      }
    }
  } finally {
    rmSync(work, { recursive: true, force: true });
  }
});
