import assert from "node:assert/strict";
import { test } from "node:test";
import {
  applyCrossAxisCaps,
  areEvidenceSetsIncomparable,
  evaluateAssurancePolicy,
  isEvidenceAtLeastAsStrong,
  type AxisEvidenceMap,
  type EvidenceFact,
} from "../src/verify/assurance-policy.ts";

function fullHealthyAxes(): AxisEvidenceMap {
  return {
    cf: ["static_decoded", "dual_decoder_checked", "cfg_closed"],
    spatial: ["spatial_checked"],
    temporal: ["temporal_checked"],
    syscalls: ["syscall_bounded"],
    functional: ["formula_checked", "solver_crosschecked"],
    ct_timing: ["ct_taint_checked", "hardware_mode_attested"],
    secret_erasure: ["erasure_checked"],
  };
}

test("evidence-fact sets form a strict partial order under set inclusion with incomparable pairs", () => {
  const crossOnly: EvidenceFact[] = ["formula_checked", "solver_crosschecked"];
  const replayOnly: EvidenceFact[] = ["formula_checked", "proof_replayed"];
  const both: EvidenceFact[] = ["formula_checked", "solver_crosschecked", "proof_replayed"];

  assert.equal(areEvidenceSetsIncomparable(crossOnly, replayOnly), true);
  assert.equal(isEvidenceAtLeastAsStrong(crossOnly, replayOnly), false);
  assert.equal(isEvidenceAtLeastAsStrong(replayOnly, crossOnly), false);
  assert.equal(isEvidenceAtLeastAsStrong(both, crossOnly), true);
  assert.equal(isEvidenceAtLeastAsStrong(both, replayOnly), true);
  assert.equal(isEvidenceAtLeastAsStrong(["formula_checked", "contradiction_observed"], ["formula_checked"]), false);
});

test("cross-axis dependency caps strip functional, ct_timing, and secret_erasure when prerequisites are absent", () => {
  const base = fullHealthyAxes();

  // Missing temporal strips functional even when solver_crosschecked is present.
  const noTemporal = applyCrossAxisCaps({ ...base, temporal: [] });
  assert.deepEqual(noTemporal.effective.functional, []);
  assert.ok(noTemporal.strippedAxes.includes("functional"));

  // Missing cf strips BOTH functional and ct_timing.
  const noCf = applyCrossAxisCaps({ ...base, cf: [] });
  assert.deepEqual(noCf.effective.functional, []);
  assert.deepEqual(noCf.effective.ct_timing, []);
  assert.ok(noCf.strippedAxes.includes("functional"));
  assert.ok(noCf.strippedAxes.includes("ct_timing"));

  // Missing spatial strips BOTH functional and secret_erasure.
  const noSpatial = applyCrossAxisCaps({ ...base, spatial: [] });
  assert.deepEqual(noSpatial.effective.functional, []);
  assert.deepEqual(noSpatial.effective.secret_erasure, []);
  assert.ok(noSpatial.strippedAxes.includes("functional"));
  assert.ok(noSpatial.strippedAxes.includes("secret_erasure"));

  // Missing syscalls strips functional.
  const noSyscalls = applyCrossAxisCaps({ ...base, syscalls: [] });
  assert.deepEqual(noSyscalls.effective.functional, []);
  assert.ok(noSyscalls.strippedAxes.includes("functional"));
});

test("unconditional contradiction invalidation clears every axis and fails closed across all 3 policies", () => {
  const poisoned: AxisEvidenceMap = {
    ...fullHealthyAxes(),
    functional: ["formula_checked", "solver_crosschecked", "proof_replayed", "contradiction_observed"],
  };
  for (const policy of ["local-replay", "conditional-release", "deployed-execution"] as const) {
    const res = evaluateAssurancePolicy(policy, {
      axes: poisoned,
      premises: [],
      requireFunctional: true,
    });
    assert.equal(res.ok, false, `${policy} must fail closed on contradiction_observed`);
    assert.equal(res.contradicted, true);
    assert.ok(res.failures.some((f) => f.code === "contradiction-invalidated"));
    assert.deepEqual(res.effectiveAxes.cf, []);
    assert.deepEqual(res.effectiveAxes.functional, []);
  }
});

test("positive and negative fixtures for all 3 deployable policies (local-replay, conditional-release, deployed-execution)", () => {
  const healthy = fullHealthyAxes();

  // 1. local-replay: permits local_self_pinned & unpinned_path, forbids local_self_signed / unverified_execution.
  const lrOk = evaluateAssurancePolicy("local-replay", {
    axes: { ...healthy, temporal: [], functional: ["formula_checked"] },
    premises: ["local_self_pinned", "speculation_unmodeled"],
    requireFunctional: false,
  });
  assert.equal(lrOk.ok, true, JSON.stringify(lrOk.failures));

  const lrBad = evaluateAssurancePolicy("local-replay", {
    axes: healthy,
    premises: ["local_self_signed"],
  });
  assert.equal(lrBad.ok, false);
  assert.ok(lrBad.failures.some((f) => f.code === "forbidden-premise"));

  // 2. conditional-release: allows local_self_pinned, forbids unpinned_path, waived, native_threads_unmodeled.
  const crOk = evaluateAssurancePolicy("conditional-release", {
    axes: { ...healthy, functional: ["formula_checked"], ct_timing: ["ct_taint_checked"] },
    premises: ["local_self_pinned", "cpu_timing_mode_unattested", "speculation_unmodeled"],
    requireFunctional: true,
    requireConstantTime: true,
  });
  assert.equal(crOk.ok, true, JSON.stringify(crOk.failures));

  for (const badPremise of ["unpinned_path", "waived", "native_threads_unmodeled"] as const) {
    const crBad = evaluateAssurancePolicy("conditional-release", {
      axes: healthy,
      premises: [badPremise],
      requireFunctional: true,
    });
    assert.equal(crBad.ok, false, `conditional-release must reject ${badPremise}`);
    assert.ok(crBad.failures.some((f) => f.code === "forbidden-premise"));
  }

  // 3. deployed-execution: accepts solver_crosschecked OR proof_replayed + hardware_mode_attested;
  //    rejects local_self_pinned, single-solver-only formula_checked, and cpu_timing_mode_unattested.
  const deOkCross = evaluateAssurancePolicy("deployed-execution", {
    axes: healthy,
    premises: ["speculation_unmodeled"],
    requireFunctional: true,
    requireConstantTime: true,
    requireSecretErasure: true,
  });
  assert.equal(deOkCross.ok, true, JSON.stringify(deOkCross.failures));

  const deOkReplay = evaluateAssurancePolicy("deployed-execution", {
    axes: { ...healthy, functional: ["formula_checked", "proof_replayed"] },
    premises: ["speculation_unmodeled"],
    requireFunctional: true,
  });
  assert.equal(deOkReplay.ok, true, JSON.stringify(deOkReplay.failures));

  const deBadSelfPin = evaluateAssurancePolicy("deployed-execution", {
    axes: healthy,
    premises: ["local_self_pinned"],
    requireFunctional: true,
  });
  assert.equal(deBadSelfPin.ok, false);

  const deBadSingleSolver = evaluateAssurancePolicy("deployed-execution", {
    axes: { ...healthy, functional: ["formula_checked"] },
    premises: [],
    requireFunctional: true,
  });
  assert.equal(deBadSingleSolver.ok, false);

  const deBadUnattestedCt = evaluateAssurancePolicy("deployed-execution", {
    axes: healthy,
    premises: ["cpu_timing_mode_unattested"],
    requireConstantTime: true,
  });
  assert.equal(deBadUnattestedCt.ok, false);
});
