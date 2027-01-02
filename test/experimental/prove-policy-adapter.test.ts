import assert from "node:assert/strict";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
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
import { computeStatementId } from "../../src/experimental/prove/statement.ts";
import { createEvidenceCacheBundle } from "../../src/experimental/prove/evidence-cache.ts";
import {
  createLratBundleReplayer,
  encodeLratCertificatePayload,
} from "../../src/experimental/prove/evidence-cache-store.ts";
import { evaluateProofReceiptPolicy, receiptToAssuranceInput } from "../../src/experimental/prove/policy-adapter.ts";
import { computeQuerySetDigest, type SolvedQueryRecord } from "../../src/experimental/prove/solver.ts";
import {
  CI_ATTESTATION_PROVENANCE,
  CI_ATTESTATION_SCHEMA,
  generateEd25519KeyPairPem,
  signCiAttestation,
} from "../../src/receipt/ed25519.ts";
import { computeDimacsCnfSha256 } from "../../src/verify/dimacs-lrat.ts";
import { runCli } from "../harness.ts";

const TEST_KEY = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

function sealFunctionalFixture(
  base: Record<string, unknown>,
  overrides: Record<string, unknown>,
  key: string,
  dualSolverQueries: boolean = false,
): string {
  const sha = "sha256:" + "a".repeat(64);
  const queries: SolvedQueryRecord[] = [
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
  ];
  if (dualSolverQueries) {
    queries.push({
      vc_name: "vc_entry_0_ret",
      role: "original",
      part_index: null,
      query_sha256: sha,
      solver: "bitwuzla",
      status: "unsat",
      ms: 2,
      reduction_checked: false,
      callee_target: null,
    });
  }
  const querySetSha = computeQuerySetDigest(queries);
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
    solver_provenance: overrides.solver_trusted === false ? "unpinned_path" : "local_self_pinned",
    secondary_solver: dualSolverQueries ? "bitwuzla" : null,
    secondary_solver_version: dualSolverQueries ? "0.11.1" : null,
    solved_query_set_sha256: querySetSha,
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
    solved_queries: queries,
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
    bindings_sha256: (rec.bindings_sha256 as string | null) ?? null,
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
    solver_provenance: (rec.solver_provenance as SolverProvenance | null | undefined) ?? null,
    secondary_solver: (rec.secondary_solver as string | null | undefined) ?? null,
    secondary_solver_version: (rec.secondary_solver_version as string | null | undefined) ?? null,
    crosscheck: (rec.crosscheck as ProofSealPayload["crosscheck"]) ?? null,
  };
  rec.seal = computeProofReceiptSeal(payload, key);
  return JSON.stringify(rec);
}

test("live side-channel receipt verifies HMAC seal, passes local-replay/conditional-release, and requires hardware attestation for deployed-execution", () => {
  const prove = runCli([
    "--experimental=prove", "prove",
    "--dir", "catalog/crypto/ct_is_zero@0.0.0/x86_64",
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

  const de = evaluateProofReceiptPolicy("deployed-execution", prove.stdout, {
    requireConstantTime: true,
    requireSecretErasure: true,
  });
  assert.equal(de.ok, false);
  assert.ok(de.failures.some((f) => f.code === "forbidden-premise" && f.axis === "ct_timing"));

  const deAttested = evaluateProofReceiptPolicy("deployed-execution", prove.stdout, {
    requireConstantTime: true,
    requireSecretErasure: true,
    hardwareTimingModeAttested: true,
  });
  assert.equal(deAttested.ok, true, JSON.stringify(deAttested.failures));

  // Security negative: tampering 1 field on a live sealed receipt MUST fail closed with contradiction_observed.
  const tampered = JSON.parse(prove.stdout) as Record<string, unknown>;
  tampered.code_sha256 = "sha256:" + "0".repeat(64);
  const tamRes = evaluateProofReceiptPolicy("local-replay", JSON.stringify(tampered), {
    requireConstantTime: true,
  });
  assert.equal(tamRes.ok, false, "tampered live receipt must fail HMAC verification");
  assert.equal(tamRes.contradicted, true);
});

test("policy adapter rejects forged seals, spoofed unsealed crosscheck, tampered solved_queries, smt-only, unpinned PATH solver, and malformed JSON", () => {
  const prove = runCli([
    "--experimental=prove", "prove",
    "--dir", "catalog/crypto/ct_is_zero@0.0.0/x86_64",
    "--mode", "side-channel",
    "--solver", "z3",
  ]);
  assert.equal(prove.status, 0);
  const base = JSON.parse(prove.stdout) as Record<string, unknown>;

  // 1. Positive: validly sealed dual-solver crosschecked + compiled-pin receipt passes deployed-execution.
  const validCrosschecked = sealFunctionalFixture(
    base,
    { crosscheck: { enabled: true, agreed: 1, disagreed: 0, ineligible: 0 } },
    TEST_KEY,
    true,
  );
  const deOk = evaluateProofReceiptPolicy("deployed-execution", validCrosschecked, {
    evaluatorKey: TEST_KEY,
    requireFunctional: true,
    compiledSolverPinVerified: true,
  });
  assert.equal(deOk.ok, true, JSON.stringify(deOk.failures));

  // 2. Security negative: editing unsealed `crosscheck` on a validly sealed SINGLE-SOLVER receipt
  //    MUST NOT earn `solver_crosschecked` or pass `deployed-execution`!
  const singleSolver = sealFunctionalFixture(
    base,
    { crosscheck: { enabled: false, agreed: 0, disagreed: 0, ineligible: 0 } },
    TEST_KEY,
    false,
  );
  const spoofedCc = JSON.parse(singleSolver) as Record<string, unknown>;
  spoofedCc.crosscheck = { enabled: true, agreed: 1, disagreed: 0, ineligible: 0 };
  const deSpoofedCc = evaluateProofReceiptPolicy("deployed-execution", JSON.stringify(spoofedCc), {
    evaluatorKey: TEST_KEY,
    requireFunctional: true,
    compiledSolverPinVerified: true,
  });
  assert.equal(deSpoofedCc.ok, false, "spoofing unsealed crosscheck on single-solver receipt must fail deployed-execution");
  assert.equal(deSpoofedCc.effectiveAxes.functional.includes("solver_crosschecked"), false);

  // 3. Security negative: adding a fake bitwuzla entry to `solved_queries` breaks the HMAC-sealed
  //    `solved_query_set_sha256` and triggers unconditional contradiction invalidation!
  const spoofedQueries = JSON.parse(singleSolver) as Record<string, unknown>;
  (spoofedQueries.solved_queries as SolvedQueryRecord[]).push({
    vc_name: "vc_entry_0_ret",
    role: "original",
    part_index: null,
    query_sha256: "sha256:" + "a".repeat(64),
    solver: "bitwuzla",
    status: "unsat",
    ms: 1,
    reduction_checked: false,
    callee_target: null,
  });
  const deSpoofedQ = evaluateProofReceiptPolicy("deployed-execution", JSON.stringify(spoofedQueries), {
    evaluatorKey: TEST_KEY,
    requireFunctional: true,
    compiledSolverPinVerified: true,
  });
  assert.equal(deSpoofedQ.ok, false);
  assert.equal(deSpoofedQ.contradicted, true, "tampered solved_queries must fail solved_query_set_sha256 check");

  // 4. Forged HMAC seal MUST fail closed under every policy.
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

  // 5. Unsealed receipt (`seal: null`) emits empty axes and fails closed.
  const unsealed = JSON.parse(validCrosschecked) as Record<string, unknown>;
  unsealed.seal = null;
  const rUnsealed = evaluateProofReceiptPolicy("local-replay", JSON.stringify(unsealed), {
    evaluatorKey: TEST_KEY,
  });
  assert.equal(rUnsealed.ok, false);
  assert.deepEqual(rUnsealed.effectiveAxes.cf, []);
  assert.deepEqual(rUnsealed.effectiveAxes.functional, []);

  // 6. smt-only profile fails all 3 policies even when sealed.
  const smtOnly = sealFunctionalFixture(base, { profile: "smt-only" }, TEST_KEY, false);
  for (const pol of ["local-replay", "conditional-release", "deployed-execution"] as const) {
    const r = evaluateProofReceiptPolicy(pol, smtOnly, { evaluatorKey: TEST_KEY });
    assert.equal(r.ok, false, `${pol} must reject smt-only receipt`);
  }

  // 7. Active solver with solver_trusted=false -> rejected by conditional-release & deployed-execution.
  const unpinned = sealFunctionalFixture(base, { solver_trusted: false }, TEST_KEY, false);
  const crUnpinned = evaluateProofReceiptPolicy("conditional-release", unpinned, {
    evaluatorKey: TEST_KEY,
    requireFunctional: true,
  });
  assert.equal(crUnpinned.ok, false);
  assert.ok(crUnpinned.failures.some((f) => f.code === "forbidden-premise" && f.detail.includes("unpinned_path")));

  // 8. Crosscheck disagreement -> unconditional contradiction invalidation even with valid seal.
  const disagreed = sealFunctionalFixture(
    base,
    { crosscheck: { enabled: true, agreed: 0, disagreed: 1, ineligible: 0 } },
    TEST_KEY,
    true,
  );
  const deDisagreed = evaluateProofReceiptPolicy("deployed-execution", disagreed, {
    evaluatorKey: TEST_KEY,
    requireFunctional: true,
    compiledSolverPinVerified: true,
  });
  assert.equal(deDisagreed.ok, false);
  assert.equal(deDisagreed.contradicted, true);

  // 9. Malformed JSON fails closed.
  const badJson = evaluateProofReceiptPolicy("local-replay", "{not-json");
  assert.equal(badJson.ok, false);
  assert.equal(badJson.contradicted, true);
});

test("policy adapter fails closed against unsealed vcs stripping, hidden sealed disagreements, split reduced_part, unknown assumptions, and empty keys", () => {
  const prove = runCli([
    "--experimental=prove", "prove",
    "--dir", "catalog/crypto/ct_is_zero@0.0.0/x86_64",
    "--mode", "side-channel",
    "--solver", "z3",
  ]);
  assert.equal(prove.status, 0);
  const base = JSON.parse(prove.stdout) as Record<string, unknown>;
  const sha1 = "sha256:" + "a".repeat(64);
  const sha2 = "sha256:" + "b".repeat(64);

  const sealCustom = (
    queries: SolvedQueryRecord[],
    vcs: Record<string, unknown>[],
    extra: Record<string, unknown> = {},
  ): string => {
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
      solver_binary_sha256: sha1,
      solver_trusted: true,
      solver_provenance: extra.solver_trusted === false ? "unpinned_path" : "local_self_pinned",
      secondary_solver: "bitwuzla",
      secondary_solver_version: "0.11.1",
      solved_query_set_sha256: computeQuerySetDigest(queries),
      vcs,
      solved_queries: queries,
      side_channel: { checked: false },
      crosscheck: { enabled: true, agreed: 1, disagreed: 0, ineligible: 0 },
      ...extra,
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
      bindings_sha256: (rec.bindings_sha256 as string | null) ?? null,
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
      solver_provenance: (rec.solver_provenance as SolverProvenance | null | undefined) ?? null,
      secondary_solver: (rec.secondary_solver as string | null | undefined) ?? null,
      secondary_solver_version: (rec.secondary_solver_version as string | null | undefined) ?? null,
      crosscheck: (rec.crosscheck as ProofSealPayload["crosscheck"]) ?? null,
    };
    rec.seal = computeProofReceiptSeal(payload, TEST_KEY);
    return JSON.stringify(rec);
  };

  const nvVc = {
    name: "vc_non_vacuity",
    kind: "non_vacuity",
    status: "sat",
    ms: 1,
    sha256: sha1,
    reduction_checked: false,
    reduction_status: "none",
    solved_query_digests: [sha1],
  };
  const vc1 = {
    name: "vc_1",
    kind: "proof",
    status: "unsat",
    ms: 1,
    sha256: sha1,
    reduction_checked: false,
    reduction_status: "none",
    solved_query_digests: [sha1],
  };
  const nvQ: SolvedQueryRecord = {
    vc_name: "vc_non_vacuity",
    role: "non_vacuity",
    part_index: null,
    query_sha256: sha1,
    solver: "z3",
    status: "sat",
    ms: 1,
    reduction_checked: false,
    callee_target: null,
  };

  // 1. Deleting an un-crosschecked VC from unsealed `vcs` MUST NOT earn `solver_crosschecked`.
  const strippedVcs = sealCustom(
    [
      nvQ,
      { vc_name: "vc_1", role: "original", part_index: null, query_sha256: sha1, solver: "z3", status: "unsat", ms: 1, reduction_checked: false, callee_target: null },
      { vc_name: "vc_1", role: "original", part_index: null, query_sha256: sha1, solver: "bitwuzla", status: "unsat", ms: 1, reduction_checked: false, callee_target: null },
      { vc_name: "vc_2", role: "original", part_index: null, query_sha256: sha2, solver: "z3", status: "unsat", ms: 1, reduction_checked: false, callee_target: null },
    ],
    [nvVc, vc1],
  );
  const rStripped = evaluateProofReceiptPolicy("deployed-execution", strippedVcs, {
    evaluatorKey: TEST_KEY,
    requireFunctional: true,
    compiledSolverPinVerified: true,
  });
  assert.equal(rStripped.ok, false);
  assert.equal(rStripped.effectiveAxes.functional.includes("solver_crosschecked"), false);

  // 2. Sealed solver disagreement (`z3` unsat vs `bitwuzla` sat) with spoofed unsealed `crosscheck.disagreed=0`
  //    MUST still trigger unconditional contradiction invalidation.
  const hiddenDisagree = sealCustom(
    [
      nvQ,
      { vc_name: "vc_1", role: "original", part_index: null, query_sha256: sha1, solver: "z3", status: "unsat", ms: 1, reduction_checked: false, callee_target: null },
      { vc_name: "vc_1", role: "original", part_index: null, query_sha256: sha1, solver: "bitwuzla", status: "sat", ms: 1, reduction_checked: false, callee_target: null },
    ],
    [nvVc, vc1],
  );
  const rDisagree = evaluateProofReceiptPolicy("conditional-release", hiddenDisagree, {
    evaluatorKey: TEST_KEY,
    requireFunctional: true,
    compiledSolverPinVerified: true,
  });
  assert.equal(rDisagree.ok, false);
  assert.equal(rDisagree.contradicted, true);

  // 3. Split `reduced_part` (z3 only proves part 0, bitwuzla only proves part 1) MUST NOT earn `solver_crosschecked`.
  const splitParts = sealCustom(
    [
      nvQ,
      { vc_name: "vc_1", role: "reduced_part", part_index: 0, query_sha256: sha1, solver: "z3", status: "unsat", ms: 1, reduction_checked: true, callee_target: null },
      { vc_name: "vc_1", role: "reduced_part", part_index: 1, query_sha256: sha2, solver: "bitwuzla", status: "unsat", ms: 1, reduction_checked: true, callee_target: null },
    ],
    [nvVc, { ...vc1, reduction_checked: true, reduction_status: "checked", solved_query_digests: [sha1, sha2] }],
  );
  const rSplit = evaluateProofReceiptPolicy("deployed-execution", splitParts, {
    evaluatorKey: TEST_KEY,
    requireFunctional: true,
    compiledSolverPinVerified: true,
  });
  assert.equal(rSplit.ok, false);
  assert.equal(rSplit.effectiveAxes.functional.includes("solver_crosschecked"), false);

  // 4. Forged `non_vacuity` only in unsealed `vcs` (missing from sealed `solved_queries`) MUST NOT earn `formula_checked`.
  const missingSealedNv = sealCustom(
    [
      { vc_name: "vc_1", role: "original", part_index: null, query_sha256: sha1, solver: "z3", status: "unsat", ms: 1, reduction_checked: false, callee_target: null },
    ],
    [nvVc, vc1],
  );
  const rMissingNv = evaluateProofReceiptPolicy("local-replay", missingSealedNv, {
    evaluatorKey: TEST_KEY,
    requireFunctional: true,
  });
  assert.equal(rMissingNv.ok, false);
  assert.equal(rMissingNv.effectiveAxes.functional.includes("formula_checked"), false);

  // 5. Unknown unattested assumption in `assumption_ledger` MUST fail closed.
  const unknownPremise = sealCustom(
    [
      nvQ,
      { vc_name: "vc_1", role: "original", part_index: null, query_sha256: sha1, solver: "z3", status: "unsat", ms: 1, reduction_checked: false, callee_target: null },
      { vc_name: "vc_1", role: "original", part_index: null, query_sha256: sha1, solver: "bitwuzla", status: "unsat", ms: 1, reduction_checked: false, callee_target: null },
    ],
    [nvVc, vc1],
    {
      assumption_ledger: [
        { id: "unmodeled_future_premise", category: "platform", attested: false, summary: "not yet attested" },
      ],
    },
  );
  const rUnknown = evaluateProofReceiptPolicy("deployed-execution", unknownPremise, {
    evaluatorKey: TEST_KEY,
    requireFunctional: true,
    compiledSolverPinVerified: true,
  });
  assert.equal(rUnknown.ok, false);
  assert.equal(rUnknown.contradicted, true);

  // 6. Empty evaluator key and missing solver_binary_sha256 fail closed.
  const validDual = sealCustom(
    [
      nvQ,
      { vc_name: "vc_1", role: "original", part_index: null, query_sha256: sha1, solver: "z3", status: "unsat", ms: 1, reduction_checked: false, callee_target: null },
      { vc_name: "vc_1", role: "original", part_index: null, query_sha256: sha1, solver: "bitwuzla", status: "unsat", ms: 1, reduction_checked: false, callee_target: null },
    ],
    [nvVc, vc1],
  );
  const rEmptyKey = evaluateProofReceiptPolicy("local-replay", validDual, { evaluatorKey: "" });
  assert.equal(rEmptyKey.ok, false);
  assert.equal(rEmptyKey.contradicted, true);

  const missingBinSha = sealCustom(
    [
      nvQ,
      { vc_name: "vc_1", role: "original", part_index: null, query_sha256: sha1, solver: "z3", status: "unsat", ms: 1, reduction_checked: false, callee_target: null },
    ],
    [nvVc, vc1],
    { solver_binary_sha256: null, solver_trusted: true },
  );
  const rNoBinSha = evaluateProofReceiptPolicy("conditional-release", missingBinSha, {
    evaluatorKey: TEST_KEY,
    requireFunctional: true,
  });
  assert.equal(rNoBinSha.ok, false);
  assert.ok(rNoBinSha.failures.some((f) => f.code === "forbidden-premise" && f.detail.includes("unpinned_path")));

  // 7. Portfolio mode: winning solver's `sat` on non_vacuity alongside losing solver's `cancelled`/`unknown`
  //    MUST preserve functional credit (`#discussion_r5067759591`), while a standalone non-sat non_vacuity
  //    group or any `unsat` non_vacuity MUST still fail closed!
  const portfolioNonVac = sealCustom(
    [
      nvQ,
      { ...nvQ, solver: "bitwuzla", status: "timeout" },
      { vc_name: "vc_1", role: "original", part_index: null, query_sha256: sha1, solver: "z3", status: "unsat", ms: 1, reduction_checked: false, callee_target: null },
      { vc_name: "vc_1", role: "original", part_index: null, query_sha256: sha1, solver: "bitwuzla", status: "unsat", ms: 1, reduction_checked: false, callee_target: null },
    ],
    [nvVc, vc1],
  );
  const rPortfolio = evaluateProofReceiptPolicy("deployed-execution", portfolioNonVac, {
    evaluatorKey: TEST_KEY,
    requireFunctional: true,
    compiledSolverPinVerified: true,
  });
  assert.equal(rPortfolio.ok, true, JSON.stringify(rPortfolio.failures));
  assert.equal(rPortfolio.effectiveAxes.functional.includes("formula_checked"), true);

  // Distinct second top-level non_vacuity query with NO sat solver MUST still lose functional credit.
  const partialNonVac = sealCustom(
    [
      nvQ,
      { ...nvQ, vc_name: "vc_non_vacuity_2", query_sha256: "sha256:" + "9".repeat(64), solver: "z3", status: "unknown" },
      { vc_name: "vc_1", role: "original", part_index: null, query_sha256: sha1, solver: "z3", status: "unsat", ms: 1, reduction_checked: false, callee_target: null },
    ],
    [nvVc, vc1],
  );
  const rPartialNv = evaluateProofReceiptPolicy("local-replay", partialNonVac, {
    evaluatorKey: TEST_KEY,
    requireFunctional: true,
  });
  assert.equal(rPartialNv.ok, false);

  // Real `--crosscheck-solver` receipts emit secondary solver records with `role: "crosscheck"`
  // sharing `(vc_name, part_index, query_sha256)` with the primary query (`#discussion_r5066611172`).
  const crosscheckReceipt = sealCustom(
    [
      nvQ,
      { ...nvQ, role: "crosscheck", solver: "bitwuzla", status: "sat" },
      { vc_name: "vc_1", role: "original", part_index: null, query_sha256: sha1, solver: "z3", status: "unsat", ms: 1, reduction_checked: false, callee_target: null },
      { vc_name: "vc_1", role: "crosscheck", part_index: null, query_sha256: sha1, solver: "bitwuzla", status: "unsat", ms: 1, reduction_checked: false, callee_target: null },
    ],
    [nvVc, vc1],
  );
  const rCrosscheck = evaluateProofReceiptPolicy("deployed-execution", crosscheckReceipt, {
    evaluatorKey: TEST_KEY,
    requireFunctional: true,
    compiledSolverPinVerified: true,
  });
  assert.equal(rCrosscheck.ok, true, JSON.stringify(rCrosscheck.failures));
  assert.equal(rCrosscheck.effectiveAxes.functional.includes("solver_crosschecked"), true);

  // Primary-vs-crosscheck disagreement (`z3=unsat` vs `bitwuzla=sat` with `role: "crosscheck"`) MUST fail closed as contradiction.
  const crosscheckDisagree = sealCustom(
    [
      nvQ,
      { vc_name: "vc_1", role: "original", part_index: null, query_sha256: sha1, solver: "z3", status: "unsat", ms: 1, reduction_checked: false, callee_target: null },
      { vc_name: "vc_1", role: "crosscheck", part_index: null, query_sha256: sha1, solver: "bitwuzla", status: "sat", ms: 1, reduction_checked: false, callee_target: null },
    ],
    [nvVc, vc1],
  );
  const rCcDisagree = evaluateProofReceiptPolicy("local-replay", crosscheckDisagree, {
    evaluatorKey: TEST_KEY,
    requireFunctional: true,
  });
  assert.equal(rCcDisagree.ok, false);
  assert.equal(rCcDisagree.failures.some((f) => f.code === "contradiction-invalidated"), true);

  // `fallback_original` (after a timed-out `reduced_part`) + `crosscheck` MUST succeed and earn `solver_crosschecked`.
  const fallbackReceipt = sealCustom(
    [
      nvQ,
      { vc_name: "vc_1", role: "reduced_part", part_index: 0, query_sha256: sha2, solver: "z3", status: "timeout", ms: 1, reduction_checked: true, callee_target: null },
      { vc_name: "vc_1", role: "fallback_original", part_index: null, query_sha256: sha1, solver: "z3", status: "unsat", ms: 1, reduction_checked: false, callee_target: null },
      { vc_name: "vc_1", role: "crosscheck", part_index: null, query_sha256: sha1, solver: "bitwuzla", status: "unsat", ms: 1, reduction_checked: false, callee_target: null },
    ],
    [nvVc, { ...vc1, reduction_status: "fallback" }],
  );
  const rFallback = evaluateProofReceiptPolicy("deployed-execution", fallbackReceipt, {
    evaluatorKey: TEST_KEY,
    requireFunctional: true,
    compiledSolverPinVerified: true,
  });
  assert.equal(rFallback.ok, true, JSON.stringify(rFallback.failures));
  assert.equal(rFallback.effectiveAxes.functional.includes("solver_crosschecked"), true);

  // Valid callee query roles (`callee_non_vacuity`, `callee_original`, `callee_crosscheck`, `callee_entailment`) MUST NOT become contradictions.
  const calleeSha = "sha256:" + "8".repeat(64);
  const entailSha = "sha256:" + "7".repeat(64);
  const calleeReceipt = sealCustom(
    [
      nvQ,
      { vc_name: "vc_1", role: "original", part_index: null, query_sha256: sha1, solver: "z3", status: "unsat", ms: 1, reduction_checked: false, callee_target: null },
      { vc_name: "vc_1", role: "crosscheck", part_index: null, query_sha256: sha1, solver: "bitwuzla", status: "unsat", ms: 1, reduction_checked: false, callee_target: null },
      { vc_name: "vc_non_vacuity", role: "callee_non_vacuity", part_index: null, query_sha256: calleeSha, solver: "z3", status: "sat", ms: 1, reduction_checked: false, callee_target: "helper@0x200" },
      { vc_name: "vc_callee_1", role: "callee_original", part_index: null, query_sha256: calleeSha, solver: "z3", status: "unsat", ms: 1, reduction_checked: false, callee_target: "helper@0x200" },
      { vc_name: "vc_callee_1", role: "callee_crosscheck", part_index: null, query_sha256: calleeSha, solver: "bitwuzla", status: "unsat", ms: 1, reduction_checked: false, callee_target: "helper@0x200" },
      { vc_name: "vc_callee_entails_ensures", role: "callee_entailment", part_index: null, query_sha256: entailSha, solver: "z3", status: "unsat", ms: 1, reduction_checked: false, callee_target: "helper@0x200" },
      { vc_name: "vc_callee_entails_ensures", role: "callee_crosscheck", part_index: null, query_sha256: entailSha, solver: "bitwuzla", status: "unsat", ms: 1, reduction_checked: false, callee_target: "helper@0x200" },
    ],
    [nvVc, vc1],
  );
  const rCallee = evaluateProofReceiptPolicy("deployed-execution", calleeReceipt, {
    evaluatorKey: TEST_KEY,
    requireFunctional: true,
    compiledSolverPinVerified: true,
  });
  assert.equal(rCallee.ok, true, JSON.stringify(rCallee.failures));
  assert.equal(rCallee.effectiveAxes.functional.includes("solver_crosschecked"), true);

  // Unproved `callee_entailment` MUST fail closed (never grant functional credit).
  const badCalleeReceipt = sealCustom(
    [
      nvQ,
      { vc_name: "vc_1", role: "original", part_index: null, query_sha256: sha1, solver: "z3", status: "unsat", ms: 1, reduction_checked: false, callee_target: null },
      { vc_name: "vc_callee_entails_ensures", role: "callee_entailment", part_index: null, query_sha256: entailSha, solver: "z3", status: "unknown", ms: 1, reduction_checked: false, callee_target: "helper@0x200" },
    ],
    [nvVc, vc1],
  );
  const rBadCallee = evaluateProofReceiptPolicy("local-replay", badCalleeReceipt, {
    evaluatorKey: TEST_KEY,
    requireFunctional: true,
  });
  assert.equal(rBadCallee.ok, false);
});

test("security regression: wasm32-threads / wasm64-threads taint-only side-channel fast-path receipts with public OOB loads never earn base memory-safety facts", () => {
  // Real valid wasm32-threads module with 1-page (65536 B) memory and an exported function `oob(i32) -> i32`
  // that performs a public out-of-bounds `i32.load align=2 offset=65536` (reads bytes 65536..65539 > 65536),
  // drops the loaded value, and returns 0 (constant-time + secret erased).
  const wasmOobMod = Uint8Array.from([
    0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
    // Type section (1): 1 type (i32) -> i32
    0x01, 0x06, 0x01, 0x60, 0x01, 0x7f, 0x01, 0x7f,
    // Function section (3): func 0 -> type 0
    0x03, 0x02, 0x01, 0x00,
    // Memory section (5): 1 unshared memory min=1 max=1 (65536 B)
    0x05, 0x04, 0x01, 0x01, 0x01, 0x01,
    // Export section (7): export "oob" -> func 0
    0x07, 0x07, 0x01, 0x03, 0x6f, 0x6f, 0x62, 0x00, 0x00,
    // Code section (10):
    //   0 locals; i32.const 0; i32.load align=2 offset=65536 (0x80 0x80 0x04); drop;
    //   i32.const 0; local.set 0 (erase secret param); i32.const 0; end
    0x0a, 0x12, 0x01, 0x10, 0x00,
    0x41, 0x00,
    0x28, 0x02, 0x80, 0x80, 0x04,
    0x1a,
    0x41, 0x00, 0x21, 0x00,
    0x41, 0x00,
    0x0b,
  ]);
  const specJson = JSON.stringify({
    schema: "zerolang-spec-v1",
    params: [{ name: "sec", kind: "int", sort: "u32" }],
    returns: [{ name: "r", sort: "u32" }],
    requires: [],
    ensures: [{ op: "eq", a: { op: "result", name: "r" }, b: { op: "result", name: "r" } }],
    secrets: {
      params: [{ name: "sec", scope: "value" }],
      returns: [{ name: "r", classification: "public" }],
      outputs: [],
      erase: { memory: [] },
    },
  });

  const dir = mkdtempSync(join(tmpdir(), "zerolang-1119-threads-oob-"));
  try {
    const wasmPath = join(dir, "oob.wasm");
    const specPath = join(dir, "spec.json");
    writeFileSync(wasmPath, wasmOobMod);
    writeFileSync(specPath, specJson, "utf8");

    const prove = runCli([
      "--experimental=prove", "prove",
      "--target", "wasm32-threads",
      "--mode", "side-channel",
      "--wasm", wasmPath,
      "--func", "oob",
      "--spec", specPath,
      "--solver", "z3",
    ]);
    assert.equal(prove.status, 0, prove.stdout + prove.stderr);
    const parsed = JSON.parse(prove.stdout) as Record<string, unknown>;
    assert.equal(parsed.verdict, "SIDE_CHANNEL_PROVED");
    assert.equal(parsed.lowering, "static-taint-v1");
    assert.equal(typeof parsed.seal, "string");

    // This taint-only fast-path receipt skipped spatial verification and SMT bounds;
    // it MUST NOT earn base memory-safety facts or pass ANY deployable policy (even without requireSecretErasure)!
    for (const pol of ["local-replay", "conditional-release", "deployed-execution"] as const) {
      const dec = evaluateProofReceiptPolicy(pol, prove.stdout, {
        requireConstantTime: true,
      });
      assert.equal(dec.ok, false, `wasm32-threads taint-only OOB receipt must fail ${pol}`);
      assert.deepEqual(dec.effectiveAxes.spatial, [], `spatial must stay empty under ${pol}`);
      assert.deepEqual(dec.effectiveAxes.cf, [], `cf must stay empty under ${pol}`);
      assert.deepEqual(dec.effectiveAxes.temporal, [], `temporal must stay empty under ${pol}`);
      assert.deepEqual(dec.effectiveAxes.syscalls, [], `syscalls must stay empty under ${pol}`);
    }
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("policy adapter wires live Ed25519 CI attestation graduation and LRAT replay into proof_replayed fail-closed", () => {
  const prove = runCli([
    "--experimental=prove", "prove",
    "--dir", "catalog/crypto/ct_is_zero@0.0.0/x86_64",
    "--mode", "side-channel",
    "--solver", "z3",
  ]);
  assert.equal(prove.status, 0);
  const base = JSON.parse(prove.stdout) as Record<string, unknown>;
  const receiptJson = sealFunctionalFixture(
    base,
    { crosscheck: { enabled: true, agreed: 1, disagreed: 0, ineligible: 0 } },
    TEST_KEY,
    true,
  );
  const rec = JSON.parse(receiptJson) as Record<string, unknown>;
  const subj = rec.subject as ProofSubject;
  const sc = rec.side_channel as { checked: boolean; model?: string | null };
  const stmtId = computeStatementId({
    target: rec.target as string,
    profile: rec.profile as string,
    proof_mode: rec.proof_mode as string,
    code_sha256: rec.code_sha256 as string,
    rodata_sha256: (rec.rodata_sha256 as string | null) ?? null,
    contract_sha256: (rec.contract_sha256 as string | null) ?? null,
    spec_sha256: rec.spec_sha256 as string,
    hints_sha256: (rec.hints_sha256 as string | null) ?? null,
    bindings_sha256: (rec.bindings_sha256 as string | null) ?? null,
    wasm_func_index: subj.wasm_func_index,
    fragment_exits: subj.fragment_exits,
    image_sha256: subj.image_sha256,
    slice_offset: subj.slice_offset,
    slice_length: subj.slice_length,
    side_channel_model: sc.checked ? (sc.model ?? null) : null,
    concurrency_model: null,
    blocking_context: null,
    ownership_partition_sha256: null,
    rely_guarantee_sha256: null,
    assumed_callees: null,
  });
  const stmtHex = stmtId.replace(/^sha256:/, "");

  const dimacs = "p cnf 1 2\n1 0\n-1 0\n";
  const goodLrat = "3 0 1 2 0\n";
  const badLrat = "3 0 1 0\n";
  const vcDigest = computeDimacsCnfSha256(dimacs).replace(/^sha256:/, "");
  const buildFp = "b".repeat(64);
  const toolsLock = "c".repeat(64);

  const bundle = createEvidenceCacheBundle({
    statement_id: stmtHex,
    verifier_build_fingerprint: buildFp,
    tools_lock_sha256: toolsLock,
    vc_digests: [vcDigest],
    certificate_kind: "lrat",
    certificate_payload: encodeLratCertificatePayload(new Map([[vcDigest, goodLrat]])),
  });
  const kp = generateEd25519KeyPairPem();
  const att = signCiAttestation(
    {
      schema: CI_ATTESTATION_SCHEMA,
      provenance: CI_ATTESTATION_PROVENANCE,
      signer_key_id: kp.keyId,
      image_sha256: subj.image_sha256,
      evidence_sha256: `sha256:${bundle.bundle_sha256}`,
      statement_id: stmtId,
      signed_at_utc: "2026-12-30T00:00:00Z",
    },
    kp.privateKeyPem,
  );
  const replayer = createLratBundleReplayer(new Map([[vcDigest, dimacs]]));

  // 1. Positive: valid Ed25519 CI attestation + valid LRAT replay graduates and grants `proof_replayed`.
  const translated = receiptToAssuranceInput(receiptJson, {
    evaluatorKey: TEST_KEY,
    requireFunctional: true,
    compiledSolverPinVerified: true,
    ciAttestationReplay: {
      attestation: att,
      publicKeyPem: kp.publicKeyPem,
      bundle,
      expected_verifier_build_fingerprint: buildFp,
      expected_tools_lock_sha256: toolsLock,
      expected_vc_digests: [vcDigest],
      replayer,
    },
  });
  assert.equal(translated.ok, true, translated.ok ? "" : translated.message);
  if (translated.ok) {
    assert.ok(
      translated.input.axes.functional.includes("proof_replayed"),
      "graduated CI attestation + live LRAT replay must award proof_replayed",
    );
  }
  const decision = evaluateProofReceiptPolicy("deployed-execution", receiptJson, {
    evaluatorKey: TEST_KEY,
    requireFunctional: true,
    compiledSolverPinVerified: true,
    ciAttestationReplay: {
      attestation: att,
      publicKeyPem: kp.publicKeyPem,
      bundle,
      expected_verifier_build_fingerprint: buildFp,
      expected_tools_lock_sha256: toolsLock,
      expected_vc_digests: [vcDigest],
      replayer,
    },
  });
  assert.equal(decision.ok, true, JSON.stringify(decision.failures));

  // 2. Negative: tampered LRAT certificate fails closed (never falls back to proofReplayed: true).
  const badBundle = createEvidenceCacheBundle({
    statement_id: stmtHex,
    verifier_build_fingerprint: buildFp,
    tools_lock_sha256: toolsLock,
    vc_digests: [vcDigest],
    certificate_kind: "lrat",
    certificate_payload: encodeLratCertificatePayload(new Map([[vcDigest, badLrat]])),
  });
  const badLratAtt = signCiAttestation(
    {
      schema: CI_ATTESTATION_SCHEMA,
      provenance: CI_ATTESTATION_PROVENANCE,
      signer_key_id: kp.keyId,
      image_sha256: subj.image_sha256,
      evidence_sha256: `sha256:${badBundle.bundle_sha256}`,
      statement_id: stmtId,
      signed_at_utc: "2026-12-30T00:00:00Z",
    },
    kp.privateKeyPem,
  );
  const badReplayRes = receiptToAssuranceInput(receiptJson, {
    evaluatorKey: TEST_KEY,
    requireFunctional: true,
    proofReplayed: true,
    ciAttestationReplay: {
      attestation: badLratAtt,
      publicKeyPem: kp.publicKeyPem,
      bundle: badBundle,
      expected_verifier_build_fingerprint: buildFp,
      expected_tools_lock_sha256: toolsLock,
      expected_vc_digests: [vcDigest],
      replayer,
    },
  });
  assert.equal(badReplayRes.ok, false, "invalid LRAT certificate must fail closed");
  if (!badReplayRes.ok) assert.equal(badReplayRes.code, "receipt-ci-attestation-replay-failed");

  // 3. Negative: untrusted Ed25519 key fails closed.
  const otherKp = generateEd25519KeyPairPem();
  const wrongKeyRes = evaluateProofReceiptPolicy("deployed-execution", receiptJson, {
    evaluatorKey: TEST_KEY,
    requireFunctional: true,
    compiledSolverPinVerified: true,
    ciAttestationReplay: {
      attestation: att,
      publicKeyPem: otherKp.publicKeyPem,
      bundle,
      expected_verifier_build_fingerprint: buildFp,
      expected_tools_lock_sha256: toolsLock,
      expected_vc_digests: [vcDigest],
      replayer,
    },
  });
  assert.equal(wrongKeyRes.ok, false, "untrusted CI Ed25519 key must fail closed");

  // 4. Negative: CI attestation bound to a different image_sha256 fails closed.
  const wrongImgAtt = signCiAttestation(
    {
      schema: CI_ATTESTATION_SCHEMA,
      provenance: CI_ATTESTATION_PROVENANCE,
      signer_key_id: kp.keyId,
      image_sha256: "sha256:" + "f".repeat(64),
      evidence_sha256: `sha256:${bundle.bundle_sha256}`,
      statement_id: stmtId,
      signed_at_utc: "2026-12-30T00:00:00Z",
    },
    kp.privateKeyPem,
  );
  const wrongImgRes = receiptToAssuranceInput(receiptJson, {
    evaluatorKey: TEST_KEY,
    requireFunctional: true,
    ciAttestationReplay: {
      attestation: wrongImgAtt,
      publicKeyPem: kp.publicKeyPem,
      bundle,
      expected_verifier_build_fingerprint: buildFp,
      expected_tools_lock_sha256: toolsLock,
      expected_vc_digests: [vcDigest],
      replayer,
    },
  });
  assert.equal(wrongImgRes.ok, false, "CI attestation for different image_sha256 must fail closed");

  // 5. Explicit non-null `bindings_sha256` receipt: policy-adapter statement_id MUST include
  // `bindings_sha256` (matching `verify-receipt.ts`) so valid CI attestations graduate cleanly
  // and attestations signed without `bindings_sha256` fail closed.
  const syntheticBindingsSha = "sha256:" + "d".repeat(64);
  const boundReceiptJson = sealFunctionalFixture(
    base,
    {
      bindings_sha256: syntheticBindingsSha,
      crosscheck: { enabled: true, agreed: 1, disagreed: 0, ineligible: 0 },
    },
    TEST_KEY,
    true,
  );
  const boundRec = JSON.parse(boundReceiptJson) as Record<string, unknown>;
  const boundSubj = boundRec.subject as ProofSubject;
  const boundSc = boundRec.side_channel as { checked: boolean; model?: string | null };
  const boundStmtId = computeStatementId({
    target: boundRec.target as string,
    profile: boundRec.profile as string,
    proof_mode: boundRec.proof_mode as string,
    code_sha256: boundRec.code_sha256 as string,
    rodata_sha256: (boundRec.rodata_sha256 as string | null) ?? null,
    contract_sha256: (boundRec.contract_sha256 as string | null) ?? null,
    spec_sha256: boundRec.spec_sha256 as string,
    hints_sha256: (boundRec.hints_sha256 as string | null) ?? null,
    bindings_sha256: syntheticBindingsSha,
    wasm_func_index: boundSubj.wasm_func_index,
    fragment_exits: boundSubj.fragment_exits,
    image_sha256: boundSubj.image_sha256,
    slice_offset: boundSubj.slice_offset,
    slice_length: boundSubj.slice_length,
    side_channel_model: boundSc.checked ? (boundSc.model ?? null) : null,
    concurrency_model: null,
    blocking_context: null,
    ownership_partition_sha256: null,
    rely_guarantee_sha256: null,
    assumed_callees: null,
  });
  const boundStmtHex = boundStmtId.replace(/^sha256:/, "");
  const boundBundle = createEvidenceCacheBundle({
    statement_id: boundStmtHex,
    verifier_build_fingerprint: buildFp,
    tools_lock_sha256: toolsLock,
    vc_digests: [vcDigest],
    certificate_kind: "lrat",
    certificate_payload: encodeLratCertificatePayload(new Map([[vcDigest, goodLrat]])),
  });
  const boundAtt = signCiAttestation(
    {
      schema: CI_ATTESTATION_SCHEMA,
      provenance: CI_ATTESTATION_PROVENANCE,
      signer_key_id: kp.keyId,
      image_sha256: boundSubj.image_sha256,
      evidence_sha256: `sha256:${boundBundle.bundle_sha256}`,
      statement_id: boundStmtId,
      signed_at_utc: "2026-12-30T00:00:00Z",
    },
    kp.privateKeyPem,
  );
  const boundGrad = receiptToAssuranceInput(boundReceiptJson, {
    evaluatorKey: TEST_KEY,
    requireFunctional: true,
    compiledSolverPinVerified: true,
    ciAttestationReplay: {
      attestation: boundAtt,
      publicKeyPem: kp.publicKeyPem,
      bundle: boundBundle,
      expected_verifier_build_fingerprint: buildFp,
      expected_tools_lock_sha256: toolsLock,
      expected_vc_digests: [vcDigest],
      replayer,
    },
  });
  assert.equal(boundGrad.ok, true, boundGrad.ok ? "" : boundGrad.message);
  if (boundGrad.ok) {
    assert.ok(boundGrad.input.axes.functional.includes("proof_replayed"));
  }
});
