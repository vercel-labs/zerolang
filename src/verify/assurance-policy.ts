/**
 * Shared typed evidence-fact assurance policy arbiter.
 *
 * Implements:
 * - Typed evidence-fact sets ordered strictly by set inclusion (partial order,
 *   never a collapsed linear scale).
 * - Explicit cross-axis dependency caps:
 *   - `functional` requires non-empty `cf`, `spatial`, `temporal`, and `syscalls`.
 *   - `ct_timing` requires non-empty `cf`.
 *   - `secret_erasure` requires non-empty `spatial`.
 * - Unconditional contradiction invalidation: any `contradiction_observed` fact
 *   invalidates every axis and fails closed under every policy.
 * - Three deployable conjunction policies:
 *   - `local-replay`
 *   - `conditional-release`
 *   - `deployed-execution`
 *
 * Plain erasable TypeScript for `scriptc --strict`.
 */

import {
  verifyMechanizedFragmentBundle,
  type MechanizedCertRequest,
  type MechanizedCertResult,
} from "./mechanized-cert.ts";

export type AssuranceAxis =
  | "cf"
  | "spatial"
  | "temporal"
  | "syscalls"
  | "functional"
  | "ct_timing"
  | "secret_erasure";

export const ALL_ASSURANCE_AXES: readonly AssuranceAxis[] = [
  "cf",
  "spatial",
  "temporal",
  "syscalls",
  "functional",
  "ct_timing",
  "secret_erasure",
];

export type EvidenceFact =
  | "static_decoded"
  | "dual_decoder_checked"
  | "cfg_closed"
  | "spatial_checked"
  | "temporal_checked"
  | "syscall_bounded"
  | "formula_checked"
  | "solver_crosschecked"
  | "proof_replayed"
  | "mechanized_certified"
  | "ct_taint_checked"
  | "erasure_checked"
  | "hardware_mode_attested"
  | "contradiction_observed";

export type AssurancePremiseFlag =
  | "unpinned_path"
  | "local_self_pinned"
  | "local_self_signed"
  | "waived"
  | "native_threads_unmodeled"
  | "unverified_execution"
  | "cpu_timing_mode_unattested"
  | "wasm_host_jit_unverified"
  | "wasm_host_memory_model_unverified"
  | "fp_env_default_rne_unattested"
  | "speculation_unmodeled";

export type DeployablePolicyId =
  | "local-replay"
  | "conditional-release"
  | "deployed-execution";

export type AxisEvidenceMap = {
  readonly cf: readonly EvidenceFact[];
  readonly spatial: readonly EvidenceFact[];
  readonly temporal: readonly EvidenceFact[];
  readonly syscalls: readonly EvidenceFact[];
  readonly functional: readonly EvidenceFact[];
  readonly ct_timing: readonly EvidenceFact[];
  readonly secret_erasure: readonly EvidenceFact[];
};

export type AssuranceEvaluationInput = {
  readonly axes: AxisEvidenceMap;
  readonly premises: readonly AssurancePremiseFlag[];
  readonly requireFunctional?: boolean;
  readonly requireConstantTime?: boolean;
  readonly requireSecretErasure?: boolean;
};

export type PolicyFailureReason = {
  readonly code:
    | "contradiction-invalidated"
    | "forbidden-premise"
    | "missing-axis-fact"
    | "cross-axis-cap-stripped";
  readonly axis: AssuranceAxis | "global";
  readonly detail: string;
};

export type AssurancePolicyDecision = {
  readonly ok: boolean;
  readonly policy: DeployablePolicyId;
  readonly effectiveAxes: AxisEvidenceMap;
  readonly strippedAxes: readonly AssuranceAxis[];
  readonly contradicted: boolean;
  readonly failures: readonly PolicyFailureReason[];
};

function dedupSortedFacts(facts: readonly EvidenceFact[]): EvidenceFact[] {
  const seen = new Set<EvidenceFact>();
  const out: EvidenceFact[] = [];
  for (let i = 0; i < facts.length; i++) {
    const f = facts[i] as EvidenceFact;
    if (!seen.has(f)) {
      seen.add(f);
      out.push(f);
    }
  }
  out.sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
  return out;
}

/**
 * Partial order on evidence-fact sets by set inclusion: returns `true` iff every
 * fact in `required` is present in `candidate` (`required ⊆ candidate`).
 * Any two sets with distinct non-overlapping facts are mutually incomparable.
 */
export function isEvidenceAtLeastAsStrong(
  candidate: readonly EvidenceFact[],
  required: readonly EvidenceFact[],
): boolean {
  const candSet = new Set<EvidenceFact>(candidate);
  if (candSet.has("contradiction_observed")) {
    return false;
  }
  for (let i = 0; i < required.length; i++) {
    if (!candSet.has(required[i] as EvidenceFact)) {
      return false;
    }
  }
  return true;
}

/** Returns true iff `a` and `b` are incomparable under set inclusion (neither `a ⊆ b` nor `b ⊆ a`). */
export function areEvidenceSetsIncomparable(
  a: readonly EvidenceFact[],
  b: readonly EvidenceFact[],
): boolean {
  return !isEvidenceAtLeastAsStrong(a, b) && !isEvidenceAtLeastAsStrong(b, a);
}

function hasAnyContradiction(axes: AxisEvidenceMap): boolean {
  for (let i = 0; i < ALL_ASSURANCE_AXES.length; i++) {
    const axis = ALL_ASSURANCE_AXES[i] as AssuranceAxis;
    const list = axes[axis];
    for (let j = 0; j < list.length; j++) {
      if (list[j] === "contradiction_observed") return true;
    }
  }
  return false;
}

function emptyAxes(): AxisEvidenceMap {
  return {
    cf: [],
    spatial: [],
    temporal: [],
    syscalls: [],
    functional: [],
    ct_timing: [],
    secret_erasure: [],
  };
}

/**
 * Applies unconditional contradiction invalidation and cross-axis dependency caps:
 * - Any `contradiction_observed` anywhere clears all 7 axes.
 * - `functional` requires non-empty `cf`, `spatial`, `temporal`, and `syscalls`.
 * - `ct_timing` requires non-empty `cf`.
 * - `secret_erasure` requires non-empty `spatial`.
 */
export function applyCrossAxisCaps(axes: AxisEvidenceMap): {
  effective: AxisEvidenceMap;
  strippedAxes: AssuranceAxis[];
  contradicted: boolean;
} {
  if (hasAnyContradiction(axes)) {
    const stripped: AssuranceAxis[] = [];
    for (let i = 0; i < ALL_ASSURANCE_AXES.length; i++) {
      const axis = ALL_ASSURANCE_AXES[i] as AssuranceAxis;
      if (axes[axis].length > 0) stripped.push(axis);
    }
    return {
      effective: emptyAxes(),
      strippedAxes: stripped,
      contradicted: true,
    };
  }

  const cf = dedupSortedFacts(axes.cf);
  const spatial = dedupSortedFacts(axes.spatial);
  const temporal = dedupSortedFacts(axes.temporal);
  const syscalls = dedupSortedFacts(axes.syscalls);
  let functional = dedupSortedFacts(axes.functional);
  let ctTiming = dedupSortedFacts(axes.ct_timing);
  let secretErasure = dedupSortedFacts(axes.secret_erasure);

  const strippedAxes: AssuranceAxis[] = [];

  if (
    functional.length > 0 &&
    (cf.length === 0 || spatial.length === 0 || temporal.length === 0 || syscalls.length === 0)
  ) {
    functional = [];
    strippedAxes.push("functional");
  }

  if (ctTiming.length > 0 && cf.length === 0) {
    ctTiming = [];
    strippedAxes.push("ct_timing");
  }

  if (secretErasure.length > 0 && spatial.length === 0) {
    secretErasure = [];
    strippedAxes.push("secret_erasure");
  }

  return {
    effective: {
      cf,
      spatial,
      temporal,
      syscalls,
      functional,
      ct_timing: ctTiming,
      secret_erasure: secretErasure,
    },
    strippedAxes,
    contradicted: false,
  };
}

type PolicySpec = {
  readonly forbiddenPremises: readonly AssurancePremiseFlag[];
  readonly requiredBaseFacts: {
    readonly cf: readonly EvidenceFact[];
    readonly spatial: readonly EvidenceFact[];
    readonly temporal: readonly EvidenceFact[];
    readonly syscalls: readonly EvidenceFact[];
  };
  readonly functionalRequiresAnyOf: readonly (readonly EvidenceFact[])[];
  readonly ctRequiresFacts: readonly EvidenceFact[];
  readonly ctForbidsPremises: readonly AssurancePremiseFlag[];
  readonly erasureRequiresFacts: readonly EvidenceFact[];
};

const POLICY_SPECS: Record<DeployablePolicyId, PolicySpec> = {
  "local-replay": {
    forbiddenPremises: ["local_self_signed", "unverified_execution"],
    requiredBaseFacts: {
      cf: ["static_decoded", "dual_decoder_checked", "cfg_closed"],
      spatial: ["spatial_checked"],
      temporal: [],
      syscalls: ["syscall_bounded"],
    },
    functionalRequiresAnyOf: [["formula_checked"]],
    ctRequiresFacts: ["ct_taint_checked"],
    ctForbidsPremises: [],
    erasureRequiresFacts: ["erasure_checked"],
  },
  "conditional-release": {
    forbiddenPremises: [
      "unpinned_path",
      "local_self_signed",
      "waived",
      "native_threads_unmodeled",
      "unverified_execution",
    ],
    requiredBaseFacts: {
      cf: ["static_decoded", "dual_decoder_checked", "cfg_closed"],
      spatial: ["spatial_checked"],
      temporal: ["temporal_checked"],
      syscalls: ["syscall_bounded"],
    },
    functionalRequiresAnyOf: [["formula_checked"]],
    ctRequiresFacts: ["ct_taint_checked"],
    ctForbidsPremises: [],
    erasureRequiresFacts: ["erasure_checked"],
  },
  "deployed-execution": {
    forbiddenPremises: [
      "unpinned_path",
      "local_self_pinned",
      "local_self_signed",
      "waived",
      "native_threads_unmodeled",
      "unverified_execution",
    ],
    requiredBaseFacts: {
      cf: ["static_decoded", "dual_decoder_checked", "cfg_closed"],
      spatial: ["spatial_checked"],
      temporal: ["temporal_checked"],
      syscalls: ["syscall_bounded"],
    },
    functionalRequiresAnyOf: [
      ["formula_checked", "solver_crosschecked"],
      ["formula_checked", "proof_replayed"],
    ],
    ctRequiresFacts: ["ct_taint_checked", "hardware_mode_attested"],
    ctForbidsPremises: ["cpu_timing_mode_unattested"],
    erasureRequiresFacts: ["erasure_checked"],
  },
};

export function evaluateAssurancePolicy(
  policy: DeployablePolicyId,
  input: AssuranceEvaluationInput,
): AssurancePolicyDecision {
  const capped = applyCrossAxisCaps(input.axes);
  const failures: PolicyFailureReason[] = [];

  if (capped.contradicted) {
    failures.push({
      code: "contradiction-invalidated",
      axis: "global",
      detail: "contradiction_observed invalidates all assurance axes unconditionally",
    });
    return {
      ok: false,
      policy,
      effectiveAxes: capped.effective,
      strippedAxes: capped.strippedAxes,
      contradicted: true,
      failures,
    };
  }

  const spec = POLICY_SPECS[policy];
  const premiseSet = new Set<AssurancePremiseFlag>(input.premises);

  for (let i = 0; i < spec.forbiddenPremises.length; i++) {
    const p = spec.forbiddenPremises[i] as AssurancePremiseFlag;
    if (premiseSet.has(p)) {
      failures.push({
        code: "forbidden-premise",
        axis: "global",
        detail: `policy '${policy}' forbids premise '${p}'`,
      });
    }
  }

  const baseAxes: readonly ("cf" | "spatial" | "temporal" | "syscalls")[] = [
    "cf",
    "spatial",
    "temporal",
    "syscalls",
  ];
  for (let i = 0; i < baseAxes.length; i++) {
    const axis = baseAxes[i]!;
    const req = spec.requiredBaseFacts[axis];
    if (!isEvidenceAtLeastAsStrong(capped.effective[axis], req)) {
      failures.push({
        code: "missing-axis-fact",
        axis,
        detail: `axis '${axis}' missing required facts [${req.join(", ")}]`,
      });
    }
  }

  if (input.requireFunctional === true) {
    if (capped.strippedAxes.indexOf("functional") >= 0) {
      failures.push({
        code: "cross-axis-cap-stripped",
        axis: "functional",
        detail: "functional axis stripped by cross-axis dependency cap (requires cf, spatial, temporal, and syscalls)",
      });
    } else {
      let matched = false;
      for (let i = 0; i < spec.functionalRequiresAnyOf.length; i++) {
        if (isEvidenceAtLeastAsStrong(capped.effective.functional, spec.functionalRequiresAnyOf[i]!)) {
          matched = true;
          break;
        }
      }
      if (!matched) {
        failures.push({
          code: "missing-axis-fact",
          axis: "functional",
          detail: `policy '${policy}' functional evidence requirements not satisfied`,
        });
      }
    }
  }

  if (input.requireConstantTime === true) {
    if (capped.strippedAxes.indexOf("ct_timing") >= 0) {
      failures.push({
        code: "cross-axis-cap-stripped",
        axis: "ct_timing",
        detail: "ct_timing axis stripped by cross-axis dependency cap (requires cf)",
      });
    } else if (!isEvidenceAtLeastAsStrong(capped.effective.ct_timing, spec.ctRequiresFacts)) {
      failures.push({
        code: "missing-axis-fact",
        axis: "ct_timing",
        detail: `axis 'ct_timing' missing required facts [${spec.ctRequiresFacts.join(", ")}]`,
      });
    }
    for (let i = 0; i < spec.ctForbidsPremises.length; i++) {
      const p = spec.ctForbidsPremises[i] as AssurancePremiseFlag;
      if (premiseSet.has(p)) {
        failures.push({
          code: "forbidden-premise",
          axis: "ct_timing",
          detail: `policy '${policy}' forbids premise '${p}' when constant-time is required`,
        });
      }
    }
  }

  if (input.requireSecretErasure === true) {
    if (capped.strippedAxes.indexOf("secret_erasure") >= 0) {
      failures.push({
        code: "cross-axis-cap-stripped",
        axis: "secret_erasure",
        detail: "secret_erasure axis stripped by cross-axis dependency cap (requires spatial)",
      });
    } else if (!isEvidenceAtLeastAsStrong(capped.effective.secret_erasure, spec.erasureRequiresFacts)) {
      failures.push({
        code: "missing-axis-fact",
        axis: "secret_erasure",
        detail: `axis 'secret_erasure' missing required facts [${spec.erasureRequiresFacts.join(", ")}]`,
      });
    }
  }

  return {
    ok: failures.length === 0,
    policy,
    effectiveAxes: capped.effective,
    strippedAxes: capped.strippedAxes,
    contradicted: false,
    failures,
  };
}

export type MechanizedPolicyEvaluationResult = {
  readonly decision: AssurancePolicyDecision;
  readonly mechanized_cert: MechanizedCertResult;
};

/**
 * Evaluates a deployable assurance policy backed by live `verifyMechanizedFragmentBundle`
 * execution (`P1.1` / `A2-05`, `FB2-03`).
 *
 * Honesty invariant:
 * - Only `hol4_cakeml_compiled` bundles (`assuranceLevel === "mechanized_certified"`) earn the
 *   `mechanized_certified` evidence fact alongside `proof_replayed`.
 * - `unproved_native` bundles (`assuranceLevel === "kernel_checked"`) earn `proof_replayed` only
 *   and NEVER earn `mechanized_certified`.
 * - Any failed or rejected certificate bundle fails closed (adding `contradiction_observed` on
 *   `status === "rejected"` so every axis is invalidated unconditionally).
 */
export function evaluateAssurancePolicyWithMechanizedCert(
  policy: DeployablePolicyId,
  input: AssuranceEvaluationInput,
  certRequest: MechanizedCertRequest,
): MechanizedPolicyEvaluationResult {
  const certRes = verifyMechanizedFragmentBundle(certRequest);
  if (!certRes.ok) {
    const failedFunctional: EvidenceFact[] = [...input.axes.functional];
    if (certRes.status === "rejected") {
      failedFunctional.push("contradiction_observed");
    }
    const baseDecision = evaluateAssurancePolicy(policy, {
      ...input,
      axes: {
        ...input.axes,
        functional: failedFunctional,
      },
    });
    const failures: PolicyFailureReason[] = [...baseDecision.failures];
    failures.push({
      code: certRes.status === "rejected" ? "contradiction-invalidated" : "missing-axis-fact",
      axis: "functional",
      detail: `mechanized certificate ${certRes.status} (${certRes.code}): ${certRes.message}`,
    });
    return {
      decision: {
        ok: false,
        policy,
        effectiveAxes: baseDecision.effectiveAxes,
        strippedAxes: baseDecision.strippedAxes,
        contradicted: baseDecision.contradicted || certRes.status === "rejected",
        failures,
      },
      mechanized_cert: certRes,
    };
  }

  const nextFunctional: EvidenceFact[] = [...input.axes.functional];
  if (nextFunctional.indexOf("proof_replayed") < 0) {
    nextFunctional.push("proof_replayed");
  }
  if (
    certRes.assuranceLevel === "mechanized_certified" &&
    nextFunctional.indexOf("mechanized_certified") < 0
  ) {
    nextFunctional.push("mechanized_certified");
  }

  const decision = evaluateAssurancePolicy(policy, {
    ...input,
    axes: {
      ...input.axes,
      functional: nextFunctional,
    },
  });
  return { decision, mechanized_cert: certRes };
}
