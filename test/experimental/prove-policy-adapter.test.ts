import assert from "node:assert/strict";
import { test } from "node:test";

import {
  computeProofReceiptSeal,
  type ProofAssumptionEntry,
  type ProofPathCoverage,
  type ProofSealPayload,
  type ProofSubject,
} from "../../src/experimental/prove/attestation.ts";
import { evaluateProofReceiptPolicy } from "../../src/experimental/prove/policy-adapter.ts";
import { runCli } from "../harness.ts";

const TEST_KEY = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

function sealFunctionalFixture(base: Record<string, unknown>, overrides: Record<string, unknown>, key: string): string {
  const sha = "sha256:" + "a".repeat(64);
  const rec: Record<string, unknown> = {
    ...base,
    lowering: "x64-ir-v1",
    ir_schema: "zerolang-ir-x64-v1",
    ok: true,
    verdict: "FUNCTIONAL_PROVED",
    proof_mode: "functional",
    solver: "z3",
    solver_version: "Z3 5.4.1",
    solver_mode: "single",
    solver_binary_sha256: sha,
    solver_trusted: true,
    solved_query_set_sha256: sha,
    vcs: [
      {
        name: "vc_non_vacuity",
        kind: "non_vacuity",
        status: "sat",
        ms: 1,
        sha256: sha,
        reduction_checked: false,
        reduction_status: "none",
        solved_query_digests: [sha],
      },
      {
        name: "vc_entry_0_ret",
        kind: "proof",
        status: "unsat",
        ms: 2,
        sha256: sha,
        reduction_checked: false,
        reduction_status: "none",
        solved_query_digests: [sha],
      },
    ],
    solved_queries: [
      {
        vc_name: "vc_non_vacuity",
        role: "non_vacuity",
        part_index: null,
        query_sha256: sha,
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
        query_sha256: sha,
        solver: "z3",
        status: "unsat",
        ms: 2,
        reduction_checked: false,
        callee_target: null,
      },
    ],
    side_channel: { checked: false },
    ...overrides,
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
  };
  rec.seal = computeProofReceiptSeal(payload, key);
  return JSON.stringify(rec);
}

test("live side-channel receipt verifies HMAC seal, passes local-replay/conditional-release, and requires hardware attestation for deployed-execution", () => {
  const prove = runCli([
    "--experimental=prove", "prove",
    "--dir", "catalog/crypto/ct_is_zero@0.0.0",
    "--mode", "side-channel",
    "--solver", "z3",
  ]);
  assert.equal(prove.status, 0, prove.stdout + prove.stderr);

  const lr = evaluateProofReceiptPolicy("local-replay", prove.stdout, {
    requireConstantTime: true,
    requireSecretErasure: true,
  });
  assert.equal(lr.ok, true, JSON.stringify(lr.failures));

  const cr = evaluateProofReceiptPolicy("conditional-release", prove.stdout, {
    requireConstantTime: true,
    requireSecretErasure: true,
  });
  assert.equal(cr.ok, true, JSON.stringify(cr.failures));

  // Negative: deployed-execution forbids cpu_timing_mode_unattested when unattested.
  const de = evaluateProofReceiptPolicy("deployed-execution", prove.stdout, {
    requireConstantTime: true,
    requireSecretErasure: true,
  });
  assert.equal(de.ok, false);
  assert.ok(de.failures.some((f) => f.code === "forbidden-premise" && f.axis === "ct_timing"));

  // Positive: once hardware timing mode is independently attested, deployed-execution accepts the verified receipt.
  const deAttested = evaluateProofReceiptPolicy("deployed-execution", prove.stdout, {
    requireConstantTime: true,
    requireSecretErasure: true,
    hardwareTimingModeAttested: true,
  });
  assert.equal(deAttested.ok, true, JSON.stringify(deAttested.failures));

  // Security negative: tampering 1 field on a live sealed receipt MUST fail closed with contradiction_observed!
  const tampered = JSON.parse(prove.stdout) as Record<string, unknown>;
  tampered.code_sha256 = "sha256:" + "0".repeat(64);
  const tamRes = evaluateProofReceiptPolicy("local-replay", JSON.stringify(tampered), {
    requireConstantTime: true,
  });
  assert.equal(tamRes.ok, false, "tampered live receipt must fail HMAC verification");
  assert.equal(tamRes.contradicted, true);
});

test("policy adapter rejects forged seals, smt-only, unpinned PATH solver, crosscheck disagreement, and malformed JSON", () => {
  const prove = runCli([
    "--experimental=prove", "prove",
    "--dir", "catalog/crypto/ct_is_zero@0.0.0",
    "--mode", "side-channel",
    "--solver", "z3",
  ]);
  assert.equal(prove.status, 0);
  const base = JSON.parse(prove.stdout) as Record<string, unknown>;

  // 1. Forged HMAC seal MUST fail closed under every policy even with valid crosscheck & compiled pin.
  const validCrosschecked = sealFunctionalFixture(
    base,
    { crosscheck: { enabled: true, agreed: 1, disagreed: 0, ineligible: 0 } },
    TEST_KEY,
  );
  const forged = JSON.parse(validCrosschecked) as Record<string, unknown>;
  forged.seal = "hmac-sha256:" + "0".repeat(64);
  for (const pol of ["local-replay", "conditional-release", "deployed-execution"] as const) {
    const r = evaluateProofReceiptPolicy(pol, JSON.stringify(forged), {
      evaluatorKey: TEST_KEY,
      requireFunctional: true,
      compiledSolverPinVerified: true,
    });
    assert.equal(r.ok, false, `${pol} must reject forged HMAC seal`);
    assert.equal(r.contradicted, true);
  }

  // 2. Positive: validly sealed crosschecked + compiled-pin receipt passes deployed-execution.
  const deOk = evaluateProofReceiptPolicy("deployed-execution", validCrosschecked, {
    evaluatorKey: TEST_KEY,
    requireFunctional: true,
    compiledSolverPinVerified: true,
  });
  assert.equal(deOk.ok, true, JSON.stringify(deOk.failures));

  // 3. smt-only profile omits static verifier facts -> fails all 3 policies even when sealed.
  const smtOnly = sealFunctionalFixture(base, { profile: "smt-only" }, TEST_KEY);
  for (const pol of ["local-replay", "conditional-release", "deployed-execution"] as const) {
    const r = evaluateProofReceiptPolicy(pol, smtOnly, { evaluatorKey: TEST_KEY });
    assert.equal(r.ok, false, `${pol} must reject smt-only receipt`);
  }

  // 4. Active solver with solver_trusted=false -> rejected by conditional-release & deployed-execution.
  const unpinned = sealFunctionalFixture(base, { solver_trusted: false }, TEST_KEY);
  const crUnpinned = evaluateProofReceiptPolicy("conditional-release", unpinned, {
    evaluatorKey: TEST_KEY,
    requireFunctional: true,
  });
  assert.equal(crUnpinned.ok, false);
  assert.ok(crUnpinned.failures.some((f) => f.code === "forbidden-premise" && f.detail.includes("unpinned_path")));

  // 5. Crosscheck disagreement -> unconditional contradiction invalidation even with valid seal.
  const disagreed = sealFunctionalFixture(
    base,
    { crosscheck: { enabled: true, agreed: 0, disagreed: 1, ineligible: 0 } },
    TEST_KEY,
  );
  const deDisagreed = evaluateProofReceiptPolicy("deployed-execution", disagreed, {
    evaluatorKey: TEST_KEY,
    requireFunctional: true,
    compiledSolverPinVerified: true,
  });
  assert.equal(deDisagreed.ok, false);
  assert.equal(deDisagreed.contradicted, true);

  // 6. Malformed JSON fails closed.
  const badJson = evaluateProofReceiptPolicy("local-replay", "{not-json");
  assert.equal(badJson.ok, false);
  assert.equal(badJson.contradicted, true);
});
