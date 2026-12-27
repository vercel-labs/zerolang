import assert from "node:assert/strict";
import { test } from "node:test";

import { evaluateProofReceiptPolicy } from "../../src/experimental/prove/policy-adapter.ts";
import { runCli } from "../harness.ts";

test("live side-channel receipt passes local-replay and conditional-release but fails deployed-execution on unattested CPU timing mode", () => {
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

  // Negative: deployed-execution requires hardware_mode_attested and forbids cpu_timing_mode_unattested.
  const de = evaluateProofReceiptPolicy("deployed-execution", prove.stdout, {
    requireConstantTime: true,
    requireSecretErasure: true,
  });
  assert.equal(de.ok, false);
  assert.ok(de.failures.some((f) => f.code === "forbidden-premise" && f.axis === "ct_timing"));

  // Positive: once hardware timing mode is independently attested, deployed-execution accepts the same native receipt.
  const deAttested = evaluateProofReceiptPolicy("deployed-execution", prove.stdout, {
    requireConstantTime: true,
    requireSecretErasure: true,
    hardwareTimingModeAttested: true,
  });
  assert.equal(deAttested.ok, true, JSON.stringify(deAttested.failures));
});

test("policy adapter fails closed on smt-only, unpinned PATH solver, REFUTED contradiction, and malformed JSON", () => {
  const prove = runCli([
    "--experimental=prove", "prove",
    "--dir", "catalog/crypto/ct_is_zero@0.0.0",
    "--mode", "side-channel",
    "--solver", "z3",
  ]);
  assert.equal(prove.status, 0);
  const base = JSON.parse(prove.stdout) as Record<string, unknown>;

  // 1. smt-only profile omits static verifier facts -> fails all 3 policies.
  const smtOnly = { ...base, profile: "smt-only" };
  for (const pol of ["local-replay", "conditional-release", "deployed-execution"] as const) {
    const r = evaluateProofReceiptPolicy(pol, JSON.stringify(smtOnly));
    assert.equal(r.ok, false, `${pol} must reject smt-only receipt`);
  }

  // 2. Active solver with solver_trusted=false -> rejected by conditional-release & deployed-execution.
  const sha = "sha256:" + "a".repeat(64);
  const unpinnedFunctional = {
    ...base,
    lowering: "x64-ir-v1",
    ir_schema: "zerolang-ir-x64-v1",
    verdict: "FUNCTIONAL_PROVED",
    proof_mode: "functional",
    solver: "z3",
    solver_version: "Z3 5.4.1",
    solver_mode: "single",
    solver_binary_sha256: sha,
    solver_trusted: false,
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
  };
  const crUnpinned = evaluateProofReceiptPolicy("conditional-release", JSON.stringify(unpinnedFunctional), {
    requireFunctional: true,
  });
  assert.equal(crUnpinned.ok, false);
  assert.ok(crUnpinned.failures.some((f) => f.code === "forbidden-premise" && f.detail.includes("unpinned_path")));

  // 3. Crosschecked + compiled pin verified -> passes deployed-execution.
  const deployedFunctional = {
    ...unpinnedFunctional,
    solver_trusted: true,
    crosscheck: { enabled: true, agreed: 1, disagreed: 0, ineligible: 0 },
  };
  const deOk = evaluateProofReceiptPolicy("deployed-execution", JSON.stringify(deployedFunctional), {
    requireFunctional: true,
    compiledSolverPinVerified: true,
  });
  assert.equal(deOk.ok, true, JSON.stringify(deOk.failures));

  // 4. Crosscheck disagreement -> unconditional contradiction invalidation across all policies.
  const disagreed = {
    ...deployedFunctional,
    crosscheck: { enabled: true, agreed: 0, disagreed: 1, ineligible: 0 },
  };
  const deDisagreed = evaluateProofReceiptPolicy("deployed-execution", JSON.stringify(disagreed), {
    requireFunctional: true,
    compiledSolverPinVerified: true,
  });
  assert.equal(deDisagreed.ok, false);
  assert.equal(deDisagreed.contradicted, true);

  // 5. Malformed JSON fails closed.
  const badJson = evaluateProofReceiptPolicy("local-replay", "{not-json");
  assert.equal(badJson.ok, false);
  assert.equal(badJson.contradicted, true);
});
