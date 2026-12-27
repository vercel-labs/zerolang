/**
 * Adapter translating validated `zerolang-proof-receipt-v2` JSON receipts into
 * typed `AssuranceEvaluationInput` records for the shared assurance policy
 * arbiter (`src/verify/assurance-policy.ts`).
 *
 * Plain erasable TypeScript for `scriptc --strict`.
 */
import { asArr, asBool, asObj, asSafeInt, asString, objGet, parseJson } from "../../catalog/json.ts";
import {
  evaluateAssurancePolicy,
  type AssuranceEvaluationInput,
  type AssurancePolicyDecision,
  type AssurancePremiseFlag,
  type DeployablePolicyId,
  type EvidenceFact,
} from "../../verify/assurance-policy.ts";
import { parseAssumptionLedgerFromReceipt, parseSideChannelFromReceipt } from "./coverage-bridge.ts";
import { validateProveReportV2 } from "./schema.ts";

export type ReceiptPolicyOptions = {
  readonly requireFunctional?: boolean;
  readonly requireConstantTime?: boolean;
  readonly requireSecretErasure?: boolean;
  /** True only when the caller has verified the receipt's solver binary against a compiled release pin. */
  readonly compiledSolverPinVerified?: boolean;
  /** True only when an independent proof checker replayed the proof artifact. */
  readonly proofReplayed?: boolean;
  /** True only when runtime hardware timing mode (DOITM / FEAT_DIT) was independently attested. */
  readonly hardwareTimingModeAttested?: boolean;
};

export type ReceiptTranslationResult =
  | { readonly ok: true; readonly input: AssuranceEvaluationInput }
  | { readonly ok: false; readonly code: string; readonly message: string };

const KNOWN_PREMISES: ReadonlySet<string> = new Set<AssurancePremiseFlag>([
  "unpinned_path",
  "local_self_pinned",
  "local_self_signed",
  "waived",
  "native_threads_unmodeled",
  "unverified_execution",
  "cpu_timing_mode_unattested",
  "wasm_host_jit_unverified",
  "wasm_host_memory_model_unverified",
  "fp_env_default_rne_unattested",
  "speculation_unmodeled",
]);

function addUniquePremise(out: AssurancePremiseFlag[], flag: AssurancePremiseFlag): void {
  if (out.indexOf(flag) < 0) out.push(flag);
}

/**
 * Translates a `zerolang-proof-receipt-v2` JSON string into a typed
 * `AssuranceEvaluationInput`. Fails closed on invalid JSON or schema violations.
 */
export function receiptToAssuranceInput(
  jsonText: string,
  opts: ReceiptPolicyOptions = {},
): ReceiptTranslationResult {
  const schemaCheck = validateProveReportV2(jsonText);
  if (!schemaCheck.ok) {
    return { ok: false, code: schemaCheck.code, message: schemaCheck.message };
  }
  const parsed = parseJson(jsonText);
  if (!parsed.ok) {
    return { ok: false, code: "receipt-invalid-json", message: parsed.message };
  }
  const root = asObj(parsed.value);
  if (root === null) {
    return { ok: false, code: "receipt-invalid", message: "receipt root must be an object" };
  }

  const okVal = asBool(objGet(root, "ok")) === true;
  const verdict = asString(objGet(root, "verdict")) ?? "";
  const profile = asString(objGet(root, "profile")) ?? "";
  const solver = asString(objGet(root, "solver")) ?? "";
  const solverTrusted = asBool(objGet(root, "solver_trusted")) === true;
  const seal = asString(objGet(root, "seal"));

  const cf: EvidenceFact[] = [];
  const spatial: EvidenceFact[] = [];
  const temporal: EvidenceFact[] = [];
  const syscalls: EvidenceFact[] = [];
  const functional: EvidenceFact[] = [];
  const ctTiming: EvidenceFact[] = [];
  const secretErasure: EvidenceFact[] = [];
  const premises: AssurancePremiseFlag[] = [];

  if (profile !== "smt-only" && profile.length > 0) {
    cf.push("static_decoded", "dual_decoder_checked", "cfg_closed");
    spatial.push("spatial_checked");
    temporal.push("temporal_checked");
    syscalls.push("syscall_bounded");
  }

  const ccObj = asObj(objGet(root, "crosscheck"));
  const ccEnabled = ccObj !== null && asBool(objGet(ccObj, "enabled")) === true;
  const ccAgreed = ccObj !== null ? (asSafeInt(objGet(ccObj, "agreed")) ?? 0) : 0;
  const ccDisagreed = ccObj !== null ? (asSafeInt(objGet(ccObj, "disagreed")) ?? 0) : 0;
  const ccIneligible = ccObj !== null ? (asSafeInt(objGet(ccObj, "ineligible")) ?? 0) : 0;

  if (verdict === "REFUTED" || verdict === "VACUOUS" || ccDisagreed > 0) {
    functional.push("contradiction_observed");
  } else if (
    okVal &&
    (verdict === "PROVED" || verdict === "FUNCTIONAL_PROVED") &&
    solver !== "none" &&
    solver !== "not_applicable"
  ) {
    functional.push("formula_checked");
    if (ccEnabled && ccAgreed > 0 && ccDisagreed === 0 && ccIneligible === 0) {
      functional.push("solver_crosschecked");
    }
    if (opts.proofReplayed === true) {
      functional.push("proof_replayed");
    }
  }

  if (solver !== "none" && solver !== "not_applicable" && solver.length > 0) {
    if (!solverTrusted) {
      addUniquePremise(premises, "unpinned_path");
    } else if (opts.compiledSolverPinVerified !== true) {
      addUniquePremise(premises, "local_self_pinned");
    }
  }

  if (seal === null) {
    addUniquePremise(premises, "local_self_signed");
  }

  const sc = parseSideChannelFromReceipt(objGet(root, "side_channel"));
  if (sc !== null && sc.checked === true) {
    if (sc.ok === true && sc.constant_time === true) {
      ctTiming.push("ct_taint_checked");
    } else if (sc.ok === false) {
      ctTiming.push("contradiction_observed");
    }
    if (opts.hardwareTimingModeAttested === true) {
      ctTiming.push("hardware_mode_attested");
    } else {
      addUniquePremise(premises, "cpu_timing_mode_unattested");
    }
    if (sc.secret_erasure === "proved") {
      secretErasure.push("erasure_checked");
    }
  }

  if (asBool(objGet(root, "host_memory_model_unverified")) === true) {
    addUniquePremise(premises, "wasm_host_memory_model_unverified");
  }

  const ledgerRes = parseAssumptionLedgerFromReceipt(root);
  if (!ledgerRes.ok) {
    return { ok: false, code: "receipt-invalid-assumptions", message: ledgerRes.message };
  }
  if (ledgerRes.ledger !== null) {
    for (let i = 0; i < ledgerRes.ledger.length; i++) {
      const entry = ledgerRes.ledger[i]!;
      if (
        entry.id === "cpu_timing_mode_unattested" &&
        opts.hardwareTimingModeAttested === true
      ) {
        continue;
      }
      if (!entry.attested && KNOWN_PREMISES.has(entry.id)) {
        addUniquePremise(premises, entry.id as AssurancePremiseFlag);
      }
    }
  }

  const assumedCallees = asArr(objGet(root, "assumed_callees"));
  if (assumedCallees !== null && assumedCallees.length > 0 && verdict === "CONDITIONAL_PROVED") {
    addUniquePremise(premises, "waived");
  }

  return {
    ok: true,
    input: {
      axes: {
        cf,
        spatial,
        temporal,
        syscalls,
        functional,
        ct_timing: ctTiming,
        secret_erasure: secretErasure,
      },
      premises,
      requireFunctional: opts.requireFunctional,
      requireConstantTime: opts.requireConstantTime,
      requireSecretErasure: opts.requireSecretErasure,
    },
  };
}

/**
 * Evaluates a `zerolang-proof-receipt-v2` JSON string directly against one of the
 * three deployable assurance policies (`local-replay`, `conditional-release`,
 * `deployed-execution`).
 */
export function evaluateProofReceiptPolicy(
  policy: DeployablePolicyId,
  jsonText: string,
  opts: ReceiptPolicyOptions = {},
): AssurancePolicyDecision {
  const translated = receiptToAssuranceInput(jsonText, opts);
  if (!translated.ok) {
    return {
      ok: false,
      policy,
      effectiveAxes: {
        cf: [],
        spatial: [],
        temporal: [],
        syscalls: [],
        functional: [],
        ct_timing: [],
        secret_erasure: [],
      },
      strippedAxes: [],
      contradicted: true,
      failures: [
        {
          code: "contradiction-invalidated",
          axis: "global",
          detail: `${translated.code}: ${translated.message}`,
        },
      ],
    };
  }
  return evaluateAssurancePolicy(policy, translated.input);
}
