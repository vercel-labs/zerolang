/**
 * Adapter translating validated, HMAC-verified `zerolang-proof-receipt-v2` JSON
 * receipts into typed `AssuranceEvaluationInput` records for the shared
 * assurance policy arbiter (`src/verify/assurance-policy.ts`).
 *
 * Security invariants:
 * - Always validates receipt structure via `validateProveReportV2`.
 * - Always verifies the evaluator HMAC-SHA256 seal in constant time via
 *   `verifyProofReceiptSeal` (never trusts a non-null `seal` string alone).
 *   Unsealed or invalid-seal receipts earn ZERO positive evidence facts; a
 *   forged/tampered seal additionally emits `contradiction_observed`.
 * - Recomputes `computeQuerySetDigest(solved_queries)` against the HMAC-sealed
 *   `solved_query_set_sha256` before trusting `solved_queries` or granting
 *   `formula_checked` / `solver_crosschecked` (defeating unsealed `crosscheck`
 *   field spoofing on single-solver receipts).
 * - Requires complete VCs (`checkCompleteVcs`) and at least two distinct active
 *   solvers agreeing `"unsat"` on every proof VC inside the sealed query set
 *   before granting `solver_crosschecked`.
 * - Maps `REFUTED`, `VACUOUS`, failed side-channel checks, and crosscheck
 *   disagreements to `contradiction_observed`.
 *
 * Plain erasable TypeScript for `scriptc --strict`.
 */
import { asArr, asBool, asObj, asSafeInt, asString, objGet, parseJson, type JsonObject } from "../../catalog/json.ts";
import type { SignedCiAttestation } from "../../receipt/ed25519.ts";
import { readEvaluatorKey } from "../../receipt/key.ts";
import {
  evaluateAssurancePolicy,
  type AssuranceEvaluationInput,
  type AssurancePolicyDecision,
  type AssurancePremiseFlag,
  type DeployablePolicyId,
  type EvidenceFact,
} from "../../verify/assurance-policy.ts";
import {
  buildProofSealPayload,
  extractElf64RoLayoutForSlice,
  verifyProofReceiptSeal,
  verifyReceiptRodataBinding,
  type SolverProvenance,
  type StandaloneRodataInput,
} from "./attestation.ts";
import { computeStatementId } from "./statement.ts";
import {
  checkCompleteVcs,
  extractPathCoverage,
  extractProofSubject,
  parseAssumptionLedgerFromReceipt,
  parseAssumedCalleesFromReceipt,
  parseCallerPremisesFromReceipt,
  parseCrosscheckFromReceipt,
  parseNativeAbiAndBindingsFromReceipt,
  parseSideChannelFromReceipt,
  parseThreadsSealFromReceipt,
} from "./coverage-bridge.ts";
import type { CertificateReplayer, EvidenceCacheBundle } from "./evidence-cache.ts";
import { graduateCiAttestationAfterReplay } from "./evidence-cache-store.ts";
import { validateProveReportV2 } from "./schema.ts";
import {
  computeQuerySetDigest,
  type ActiveSolver,
  type SmtCheckStatus,
  type SolvedQueryRecord,
  type SolvedQueryRole,
} from "./solver.ts";
import { isConditionalConcurrencyModel } from "./wasm-threads-rg.ts";

const MAX_RECEIPT_JSON_BYTES = 16 * 1024 * 1024;
const SHA256_RE = /^sha256:[0-9a-f]{64}$/;

export type CiAttestationReplayInput = {
  readonly attestation: SignedCiAttestation;
  readonly publicKeyPem: string;
  readonly bundle: EvidenceCacheBundle;
  readonly expected_verifier_build_fingerprint: string;
  readonly expected_tools_lock_sha256: string;
  readonly expected_vc_digests: readonly string[];
  readonly replayer: CertificateReplayer;
};

export type ReceiptPolicyOptions = {
  readonly requireFunctional?: boolean;
  readonly requireConstantTime?: boolean;
  readonly requireSecretErasure?: boolean;
  /** Evaluator HMAC key used to verify `receipt.seal`. Defaults to `readEvaluatorKey()`. */
  readonly evaluatorKey?: string | null;
  /** True only when the caller has verified the receipt's solver binary against a compiled release pin. */
  readonly compiledSolverPinVerified?: boolean;
  /** True only when an independent proof checker replayed the proof artifact. */
  readonly proofReplayed?: boolean;
  /** Optional Ed25519 CI attestation + evidence bundle replayed live via `graduateCiAttestationAfterReplay`. */
  readonly ciAttestationReplay?: CiAttestationReplayInput | null;
  /** True only when runtime hardware timing mode (DOITM / FEAT_DIT) was independently attested. */
  readonly hardwareTimingModeAttested?: boolean;
  /** True only when the caller (e.g. `verify-receipt`) already verified any receipt rodata binding against live bytes. */
  readonly rodataVerified?: boolean;
  /** Optional explicit standalone rodata bytes + VAs when calling policy evaluation directly on a standalone-rodata receipt. */
  readonly standaloneRodata?: StandaloneRodataInput | null;
  /** Optional target ELF image bytes (used to verify standalone rodata layout and PIE mode when calling policy evaluation directly). */
  readonly imageBytes?: readonly number[] | Uint8Array | null;
  /** Optional target ELF PIE mode (`true` for `ET_DYN`, `false` for `ET_EXEC`) when verifying standalone rodata receipts. */
  readonly imageIsPie?: boolean | null;
  /** Optional verified contract rodata declaration (`{ sha256, bytes }`) for contract-backed rodata receipts. */
  readonly contractRodata?: { readonly sha256: string | null; readonly bytes: number | null } | null;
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

const VALID_SOLVED_QUERY_ROLES: ReadonlySet<SolvedQueryRole> = new Set([
  "non_vacuity",
  "original",
  "reduced_part",
  "lia_fastpath",
  "refute_confirmation",
  "fallback_original",
  "crosscheck",
  "callee_non_vacuity",
  "callee_original",
  "callee_reduced_part",
  "callee_lia_fastpath",
  "callee_refute_confirmation",
  "callee_fallback_original",
  "callee_crosscheck",
  "callee_entailment",
]);

function isSolvedQueryRole(value: string | null): value is SolvedQueryRole {
  return value !== null && VALID_SOLVED_QUERY_ROLES.has(value as SolvedQueryRole);
}

function parseSolvedQueriesFromReceipt(root: JsonObject): SolvedQueryRecord[] | null {
  const arr = asArr(objGet(root, "solved_queries"));
  if (arr === null) return null;
  const out: SolvedQueryRecord[] = [];
  for (let i = 0; i < arr.length; i++) {
    const o = asObj(arr[i] ?? null);
    if (o === null) return null;
    const vcName = asString(objGet(o, "vc_name"));
    const role = asString(objGet(o, "role"));
    const partIdxVal = objGet(o, "part_index");
    const partIdx = partIdxVal === null || partIdxVal.kind === "null" ? null : asSafeInt(partIdxVal);
    const qSha = asString(objGet(o, "query_sha256"));
    const solver = asString(objGet(o, "solver"));
    const status = asString(objGet(o, "status"));
    const ms = asSafeInt(objGet(o, "ms"));
    const redChecked = asBool(objGet(o, "reduction_checked"));
    const calleeTargetVal = objGet(o, "callee_target");
    const calleeTarget =
      calleeTargetVal === null || calleeTargetVal.kind === "null" ? null : asString(calleeTargetVal);
    const detailVal = objGet(o, "detail");
    if (
      vcName === null ||
      vcName.length === 0 ||
      !isSolvedQueryRole(role) ||
      (partIdxVal !== null && partIdxVal.kind !== "null" && (partIdx === null || partIdx < 0)) ||
      qSha === null ||
      !SHA256_RE.test(qSha) ||
      (solver !== "z3" && solver !== "bitwuzla" && solver !== "cvc5") ||
      (status !== "unsat" &&
        status !== "sat" &&
        status !== "unknown" &&
        status !== "timeout" &&
        status !== "error") ||
      ms === null ||
      ms < 0 ||
      redChecked === null ||
      (calleeTargetVal !== null && calleeTargetVal.kind !== "null" && calleeTarget === null) ||
      (detailVal !== null && detailVal.kind !== "str")
    ) {
      return null;
    }
    const detail = detailVal !== null && detailVal.kind === "str" ? detailVal.value : undefined;
    out.push({
      vc_name: vcName,
      role,
      part_index: partIdx,
      query_sha256: qSha,
      solver: solver as ActiveSolver,
      status: status as SmtCheckStatus,
      ms,
      reduction_checked: redChecked,
      callee_target: calleeTarget,
      ...(detail !== undefined ? { detail } : {}),
    });
  }
  return out;
}

function hasRejectedReduction(root: JsonObject): boolean {
  const vcsArr = asArr(objGet(root, "vcs"));
  if (vcsArr === null) return true;
  for (let i = 0; i < vcsArr.length; i++) {
    const vo = asObj(vcsArr[i] ?? null);
    if (vo === null) return true;
    if (asString(objGet(vo, "reduction_status")) === "rejected") {
      return true;
    }
  }
  return false;
}

type SealedQueryAnalysis = {
  readonly contradicted: boolean;
  readonly formulaChecked: boolean;
  readonly dualSolverAgreed: boolean;
};

type QueryRoleCategory = "non_vacuity" | "refute" | "whole_proof" | "reduced_part";

type QueryGroupState = {
  readonly vcKey: string;
  primaryRole: SolvedQueryRole | null;
  category: QueryRoleCategory | null;
  readonly partIndex: number | null;
  readonly unsatSolvers: Set<ActiveSolver>;
  readonly satSolvers: Set<ActiveSolver>;
  readonly otherSolvers: Set<ActiveSolver>;
};

function isCrosscheckRole(role: SolvedQueryRole): boolean {
  return role === "crosscheck" || role === "callee_crosscheck";
}

function roleScopeTag(role: SolvedQueryRole): "main" | "callee" {
  return role.startsWith("callee_") ? "callee" : "main";
}

function classifyPrimaryRole(role: SolvedQueryRole): QueryRoleCategory | null {
  if (role === "non_vacuity" || role === "callee_non_vacuity") return "non_vacuity";
  if (role === "refute_confirmation" || role === "callee_refute_confirmation") return "refute";
  if (role === "reduced_part" || role === "callee_reduced_part") return "reduced_part";
  if (
    role === "original" ||
    role === "lia_fastpath" ||
    role === "fallback_original" ||
    role === "callee_original" ||
    role === "callee_lia_fastpath" ||
    role === "callee_fallback_original" ||
    role === "callee_entailment"
  ) {
    return "whole_proof";
  }
  return null;
}

function isProofCategory(cat: QueryRoleCategory | null): boolean {
  return cat === "whole_proof" || cat === "reduced_part";
}

/**
 * Analyzes HMAC-sealed `solved_queries` (already matched against `solved_query_set_sha256`)
 * cross-checked with `vcs` so tampering unsealed `vcs` or `crosscheck` can never hide a
 * solver disagreement, forge non-vacuity, drop an un-crosschecked VC, or merge split parts.
 *
 * `crosscheck` / `callee_crosscheck` records are merged into the primary query group with
 * the exact same `(scope, callee_target, vc_name, part_index, query_sha256)` so dual-solver
 * agreements and disagreements are evaluated faithfully on the exact SMT-LIB query.
 */
function analyzeSealedQueries(
  root: JsonObject,
  queries: readonly SolvedQueryRecord[],
): SealedQueryAnalysis {
  const groups = new Map<string, QueryGroupState>();
  const allProofVcKeys = new Set<string>();
  let contradicted = false;
  let hasOrphanCrosscheck = false;
  const topLevelNonVacGroups = new Map<string, QueryGroupState>();
  const calleeNonVacGroups = new Map<string, QueryGroupState>();

  const recordStatus = (g: QueryGroupState, q: SolvedQueryRecord): void => {
    if (q.status === "unsat") g.unsatSolvers.add(q.solver);
    else if (q.status === "sat") g.satSolvers.add(q.solver);
    else g.otherSolvers.add(q.solver);
  };

  // Pass 1: register all primary (non-crosscheck) query records.
  for (let i = 0; i < queries.length; i++) {
    const q = queries[i]!;
    if (isCrosscheckRole(q.role)) continue;
    const scope = roleScopeTag(q.role);
    const calleeKey = q.callee_target ?? "";
    const vcKey = `${scope}\0${calleeKey}\0${q.vc_name}`;
    const groupKey = `${vcKey}\0${q.part_index === null ? "" : String(q.part_index)}\0${q.query_sha256}`;
    const cat = classifyPrimaryRole(q.role);
    let g = groups.get(groupKey);
    if (g === undefined) {
      g = {
        vcKey,
        primaryRole: q.role,
        category: cat,
        partIndex: q.part_index,
        unsatSolvers: new Set<ActiveSolver>(),
        satSolvers: new Set<ActiveSolver>(),
        otherSolvers: new Set<ActiveSolver>(),
      };
      groups.set(groupKey, g);
    } else if (g.category !== cat) {
      contradicted = true;
    }
    recordStatus(g, q);

    if (cat === "non_vacuity") {
      if (q.status === "unsat") {
        contradicted = true;
      }
      if (q.role === "non_vacuity" && q.callee_target === null) {
        topLevelNonVacGroups.set(groupKey, g);
      } else {
        calleeNonVacGroups.set(groupKey, g);
      }
    } else if (cat === "refute") {
      if (q.status === "sat") {
        contradicted = true;
      }
    } else if (isProofCategory(cat)) {
      allProofVcKeys.add(vcKey);
    }
  }

  // Pass 2: merge `crosscheck` / `callee_crosscheck` records with their exact primary query group.
  for (let i = 0; i < queries.length; i++) {
    const q = queries[i]!;
    if (!isCrosscheckRole(q.role)) continue;
    const scope = roleScopeTag(q.role);
    const calleeKey = q.callee_target ?? "";
    const vcKey = `${scope}\0${calleeKey}\0${q.vc_name}`;
    const groupKey = `${vcKey}\0${q.part_index === null ? "" : String(q.part_index)}\0${q.query_sha256}`;
    let g = groups.get(groupKey);
    if (g === undefined) {
      hasOrphanCrosscheck = true;
      g = {
        vcKey,
        primaryRole: null,
        category: null,
        partIndex: q.part_index,
        unsatSolvers: new Set<ActiveSolver>(),
        satSolvers: new Set<ActiveSolver>(),
        otherSolvers: new Set<ActiveSolver>(),
      };
      groups.set(groupKey, g);
    }
    recordStatus(g, q);
    if (g.category === "non_vacuity" && q.status === "unsat") {
      contradicted = true;
    } else if (g.category === "refute" && q.status === "sat") {
      contradicted = true;
    }
  }

  // Portfolio / crosscheck mode: a losing solver may record `timeout`/`unknown` alongside the
  // winning solver's `sat` on the exact same `non_vacuity` query group. Require at least one
  // top-level `non_vacuity` group AND every distinct top-level and callee `non_vacuity` group
  // to have at least one `sat` solver (and zero `unsat` solvers).
  let allNonVacSat = topLevelNonVacGroups.size > 0;
  for (const nvGroup of topLevelNonVacGroups.values()) {
    if (nvGroup.satSolvers.size === 0 || nvGroup.unsatSolvers.size > 0) {
      allNonVacSat = false;
      break;
    }
  }
  if (allNonVacSat) {
    for (const nvGroup of calleeNonVacGroups.values()) {
      if (nvGroup.satSolvers.size === 0 || nvGroup.unsatSolvers.size > 0) {
        allNonVacSat = false;
        break;
      }
    }
  }

  let anyProofQueryDisagreedOrPartial = hasOrphanCrosscheck;
  const groupsByVc = new Map<string, QueryGroupState[]>();
  for (const g of groups.values()) {
    if (g.unsatSolvers.size > 0 && g.satSolvers.size > 0) {
      contradicted = true;
    }
    if (isProofCategory(g.category)) {
      if (g.unsatSolvers.size > 0 && (g.satSolvers.size > 0 || g.otherSolvers.size > 0)) {
        anyProofQueryDisagreedOrPartial = true;
      }
      let list = groupsByVc.get(g.vcKey);
      if (list === undefined) {
        list = [];
        groupsByVc.set(g.vcKey, list);
      }
      list.push(g);
    }
  }

  if (contradicted) {
    return { contradicted: true, formulaChecked: false, dualSolverAgreed: false };
  }

  if (!checkCompleteVcs(root).ok || hasRejectedReduction(root) || !allNonVacSat) {
    return { contradicted: false, formulaChecked: false, dualSolverAgreed: false };
  }

  // Union proof VC names declared in `vcs` with every proof VC present in sealed `solved_queries`.
  const vcsArr = asArr(objGet(root, "vcs"));
  if (vcsArr === null || vcsArr.length === 0) {
    return { contradicted: false, formulaChecked: false, dualSolverAgreed: false };
  }
  let topLevelProofVcCount = 0;
  for (let i = 0; i < vcsArr.length; i++) {
    const vo = asObj(vcsArr[i] ?? null);
    if (vo === null) return { contradicted: false, formulaChecked: false, dualSolverAgreed: false };
    const kind = asString(objGet(vo, "kind"));
    const name = asString(objGet(vo, "name"));
    if (name === null || name.length === 0) {
      return { contradicted: false, formulaChecked: false, dualSolverAgreed: false };
    }
    if (kind === "proof") {
      topLevelProofVcCount += 1;
      allProofVcKeys.add(`main\0\0${name}`);
    }
  }
  if (topLevelProofVcCount === 0 || allProofVcKeys.size === 0) {
    return { contradicted: false, formulaChecked: false, dualSolverAgreed: false };
  }

  let allSingleProved = true;
  let allDualAgreed = !anyProofQueryDisagreedOrPartial;

  for (const vcKey of allProofVcKeys) {
    const vcGroups = groupsByVc.get(vcKey);
    if (vcGroups === undefined || vcGroups.length === 0) {
      allSingleProved = false;
      allDualAgreed = false;
      break;
    }

    let wholeSingle = false;
    let wholeDual = false;
    let hasReducedParts = false;
    let allPartsSingle = true;
    let allPartsDual = true;

    for (let i = 0; i < vcGroups.length; i++) {
      const g = vcGroups[i]!;
      if (g.category === "whole_proof") {
        if (g.unsatSolvers.size >= 1) wholeSingle = true;
        if (g.unsatSolvers.size >= 2) wholeDual = true;
      } else if (g.category === "reduced_part") {
        hasReducedParts = true;
        if (g.unsatSolvers.size < 1) allPartsSingle = false;
        if (g.unsatSolvers.size < 2) allPartsDual = false;
      }
    }

    if (!wholeSingle && !(hasReducedParts && allPartsSingle)) {
      allSingleProved = false;
    }
    if (!wholeDual && !(hasReducedParts && allPartsDual)) {
      allDualAgreed = false;
    }
  }

  return {
    contradicted: false,
    formulaChecked: allSingleProved,
    dualSolverAgreed: allSingleProved && allDualAgreed,
  };
}

/**
 * Translates a `zerolang-proof-receipt-v2` JSON string into a typed
 * `AssuranceEvaluationInput`. Fails closed on invalid JSON, schema violations,
 * missing/forged HMAC seals, unsealed query-set tampering, or incomplete VCs.
 */
export function receiptToAssuranceInput(
  jsonText: string,
  opts: ReceiptPolicyOptions = {},
): ReceiptTranslationResult {
  if (Buffer.byteLength(jsonText, "utf8") > MAX_RECEIPT_JSON_BYTES) {
    return {
      ok: false,
      code: "receipt-too-large",
      message: `receipt JSON exceeds ${String(MAX_RECEIPT_JSON_BYTES)} B cap`,
    };
  }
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

  const schema = asString(objGet(root, "schema")) ?? "";
  const lowering = asString(objGet(root, "lowering")) ?? "";
  const okVal = asBool(objGet(root, "ok")) === true;
  const verdict = asString(objGet(root, "verdict")) ?? "";
  const target = asString(objGet(root, "target")) ?? "";
  const proofMode = asString(objGet(root, "proof_mode")) ?? "";
  const profile = asString(objGet(root, "profile")) ?? "";
  const solver = asString(objGet(root, "solver")) ?? "";
  const solverMode = asString(objGet(root, "solver_mode")) ?? "";
  const solverBinarySha = asString(objGet(root, "solver_binary_sha256"));
  const solverTrusted = asBool(objGet(root, "solver_trusted")) === true;
  const rawProv = asString(objGet(root, "solver_provenance"));
  const solverProvenance: SolverProvenance | null =
    rawProv === "compiled_pin" ||
    rawProv === "local_self_pinned" ||
    rawProv === "unpinned_path" ||
    rawProv === "not_applicable"
      ? rawProv
      : null;
  const solvedQuerySetSha = asString(objGet(root, "solved_query_set_sha256"));
  const seal = asString(objGet(root, "seal"));

  const subject = extractProofSubject(root);
  const pathCoverage = extractPathCoverage(root);
  const sc = parseSideChannelFromReceipt(objGet(root, "side_channel"));
  const threadsSeal = parseThreadsSealFromReceipt(root);
  if (objGet(root, "concurrency_model") !== null && threadsSeal === null) {
    return { ok: false, code: "receipt-invalid-threads", message: "malformed concurrency/threads attestation fields" };
  }
  const assumedCalleesRes = parseAssumedCalleesFromReceipt(root);
  if (!assumedCalleesRes.ok) {
    return { ok: false, code: "receipt-invalid-callees", message: assumedCalleesRes.message };
  }
  const callerPremisesRes = parseCallerPremisesFromReceipt(root);
  if (!callerPremisesRes.ok) {
    return { ok: false, code: "receipt-invalid-caller-premises", message: callerPremisesRes.message };
  }
  const ledgerRes = parseAssumptionLedgerFromReceipt(root);
  if (!ledgerRes.ok) {
    return { ok: false, code: "receipt-invalid-assumptions", message: ledgerRes.message };
  }

  const cf: EvidenceFact[] = [];
  const spatial: EvidenceFact[] = [];
  const temporal: EvidenceFact[] = [];
  const syscalls: EvidenceFact[] = [];
  const functional: EvidenceFact[] = [];
  const ctTiming: EvidenceFact[] = [];
  const secretErasure: EvidenceFact[] = [];
  const premises: AssurancePremiseFlag[] = [];

  // Cryptographically verify the evaluator HMAC-SHA256 seal BEFORE granting any positive fact.
  if (seal === null) {
    addUniquePremise(premises, "local_self_signed");
    return {
      ok: true,
      input: {
        axes: { cf, spatial, temporal, syscalls, functional, ct_timing: ctTiming, secret_erasure: secretErasure },
        premises,
        requireFunctional: opts.requireFunctional,
        requireConstantTime: opts.requireConstantTime,
        requireSecretErasure: opts.requireSecretErasure,
      },
    };
  }

  const key = opts.evaluatorKey !== undefined ? opts.evaluatorKey : readEvaluatorKey();
  const parsedCc = parseCrosscheckFromReceipt(root);
  const parsedAbi = parseNativeAbiAndBindingsFromReceipt(root);
  let sealValid = false;
  if (parsedCc.ok && parsedAbi.ok && subject !== null && pathCoverage !== null && sc !== null && key !== null && key.length > 0) {
    const sealPayload = buildProofSealPayload({
      schema,
      lowering,
      ir_schema: asString(objGet(root, "ir_schema")),
      ok: okVal,
      verdict,
      target,
      proof_mode: proofMode,
      profile,
      abi: parsedAbi.abi,
      resolved_bindings: parsedAbi.resolvedBindings,
      fp_env: parsedAbi.fpEnv,
      caller_stack_window: parsedAbi.callerStackWindow,
      code_sha256: asString(objGet(root, "code_sha256")) ?? "",
      code_va: asSafeInt(objGet(root, "code_va")),
      rodata_va: asSafeInt(objGet(root, "rodata_va")),
      rodata_bytes: asSafeInt(objGet(root, "rodata_bytes")),
      rodata_pie: asBool(objGet(root, "rodata_pie")),
      rodata_sha256: asString(objGet(root, "rodata_sha256")),
      contract_sha256: asString(objGet(root, "contract_sha256")),
      spec_sha256: asString(objGet(root, "spec_sha256")) ?? "",
      hints_sha256: asString(objGet(root, "hints_sha256")),
      bindings_sha256: asString(objGet(root, "bindings_sha256")),
      vc_set_sha256: asString(objGet(root, "vc_set_sha256")) ?? "",
      solved_query_set_sha256: solvedQuerySetSha,
      solver,
      solver_version: asString(objGet(root, "solver_version")),
      solver_mode: solverMode,
      solver_binary_sha256: solverBinarySha,
      solver_trusted: solverTrusted,
      rlimit: asSafeInt(objGet(root, "rlimit")),
      side_channel: sc,
      subject,
      path_coverage: pathCoverage,
      threads: threadsSeal,
      assumed_callees: assumedCalleesRes.callees,
      caller_premises: callerPremisesRes.premises,
      assumption_ledger: ledgerRes.ledger,
      solver_provenance: solverProvenance,
      secondary_solver: parsedCc.secondarySolver,
      secondary_solver_version: parsedCc.secondarySolverVersion,
      crosscheck: parsedCc.crosscheck,
    });
    sealValid = verifyProofReceiptSeal(sealPayload, seal, key);
    if (sealValid && opts.rodataVerified !== true) {
      const elfRoLayout = extractElf64RoLayoutForSlice(opts.imageBytes, subject.slice_offset, subject.slice_length);
      const roCheck = verifyReceiptRodataBinding({
        codeVa: sealPayload.code_va ?? null,
        rodataVa: sealPayload.rodata_va ?? null,
        rodataBytes: sealPayload.rodata_bytes ?? null,
        rodataSha256: sealPayload.rodata_sha256,
        codeSliceLength: subject.slice_length,
        receiptIsPie: sealPayload.rodata_pie ?? null,
        callerStandalone: opts.standaloneRodata ?? null,
        imageRoRegions: elfRoLayout !== null ? elfRoLayout.roRegions : null,
        imageCodeVa: elfRoLayout !== null ? elfRoLayout.codeVa : null,
        imageIsPie: opts.imageIsPie !== undefined && opts.imageIsPie !== null
          ? opts.imageIsPie
          : (elfRoLayout !== null ? elfRoLayout.isPie : null),
        contractRodata: opts.contractRodata ?? null,
      });
      if (!roCheck.ok) {
        sealValid = false;
      }
    }
  }
  if (!sealValid) {
    functional.push("contradiction_observed");
    addUniquePremise(premises, "local_self_signed");
    return {
      ok: true,
      input: {
        axes: { cf, spatial, temporal, syscalls, functional, ct_timing: ctTiming, secret_erasure: secretErasure },
        premises,
        requireFunctional: opts.requireFunctional,
        requireConstantTime: opts.requireConstantTime,
        requireSecretErasure: opts.requireSecretErasure,
      },
    };
  }

  // Reject cache hits even if a receipt was somehow sealed with cache.hit=true.
  const cacheObj = asObj(objGet(root, "cache"));
  if (cacheObj !== null && asBool(objGet(cacheObj, "hit")) === true) {
    addUniquePremise(premises, "local_self_signed");
  }

  // When a caller provides a signed CI attestation + evidence bundle, verify its Ed25519 signature
  // against the receipt's exact `image_sha256` and `statement_id` AND replay the certificate live
  // before awarding `proof_replayed` (`P2.2` / `A2-14`, `FB2-09`). Fails closed on any mismatch.
  let ciReplayGraduated = false;
  if (opts.ciAttestationReplay !== undefined && opts.ciAttestationReplay !== null) {
    if (subject === null) {
      return {
        ok: false,
        code: "receipt-ci-attestation-replay-failed",
        message: "receipt is missing subject binding required for CI attestation graduation",
      };
    }
    const receiptStatementId = computeStatementId({
      target,
      profile,
      proof_mode: proofMode,
      code_sha256: asString(objGet(root, "code_sha256")) ?? "",
      code_va: asSafeInt(objGet(root, "code_va")),
      rodata_va: asSafeInt(objGet(root, "rodata_va")),
      rodata_bytes: asSafeInt(objGet(root, "rodata_bytes")),
      rodata_pie: asBool(objGet(root, "rodata_pie")),
      rodata_sha256: asString(objGet(root, "rodata_sha256")),
      contract_sha256: asString(objGet(root, "contract_sha256")),
      spec_sha256: asString(objGet(root, "spec_sha256")) ?? "",
      hints_sha256: asString(objGet(root, "hints_sha256")),
      bindings_sha256: asString(objGet(root, "bindings_sha256")),
      wasm_func_index: subject.wasm_func_index,
      fragment_exits: subject.fragment_exits,
      image_sha256: subject.image_sha256,
      slice_offset: subject.slice_offset,
      slice_length: subject.slice_length,
      side_channel_model: sc !== null && sc.checked ? (sc.model ?? null) : null,
      concurrency_model: threadsSeal !== null ? threadsSeal.concurrency_model : null,
      blocking_context: threadsSeal !== null ? threadsSeal.blocking_context : null,
      ownership_partition_sha256: threadsSeal !== null ? threadsSeal.ownership_partition_sha256 : null,
      rely_guarantee_sha256: threadsSeal !== null ? threadsSeal.rely_guarantee_sha256 : null,
      assumed_callees: assumedCalleesRes.callees,
    });
    const receiptStmtHex = receiptStatementId.startsWith("sha256:")
      ? receiptStatementId.slice("sha256:".length)
      : receiptStatementId;
    const ciInput = opts.ciAttestationReplay;
    const grad = graduateCiAttestationAfterReplay({
      attestation: ciInput.attestation,
      publicKeyPem: ciInput.publicKeyPem,
      expectedImageSha256: subject.image_sha256,
      bundle: ciInput.bundle,
      request: {
        expected_statement_id: receiptStmtHex,
        expected_verifier_build_fingerprint: ciInput.expected_verifier_build_fingerprint,
        expected_tools_lock_sha256: ciInput.expected_tools_lock_sha256,
        expected_vc_digests: ciInput.expected_vc_digests,
      },
      replayer: ciInput.replayer,
    });
    if (!grad.ok) {
      return {
        ok: false,
        code: "receipt-ci-attestation-replay-failed",
        message: `${grad.code}: ${grad.message}`,
      };
    }
    ciReplayGraduated = true;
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
    solver !== "not_applicable" &&
    solverMode !== "none"
  ) {
    // Recompute solved_queries digest against the HMAC-sealed solved_query_set_sha256!
    const queries = parseSolvedQueriesFromReceipt(root);
    const recomputedQuerySetSha = queries !== null && queries.length > 0 ? computeQuerySetDigest(queries) : null;
    if (
      solvedQuerySetSha === null ||
      recomputedQuerySetSha === null ||
      recomputedQuerySetSha !== solvedQuerySetSha
    ) {
      functional.push("contradiction_observed");
    } else {
      const analysis = analyzeSealedQueries(root, queries!);
      if (analysis.contradicted) {
        functional.push("contradiction_observed");
      } else if (analysis.formulaChecked) {
        functional.push("formula_checked");
        // Require BOTH unsealed crosscheck summary AND sealed exact-query dual-solver agreement across all VCs.
        if (
          ccEnabled &&
          ccAgreed > 0 &&
          ccDisagreed === 0 &&
          ccIneligible === 0 &&
          analysis.dualSolverAgreed
        ) {
          functional.push("solver_crosschecked");
        }
        if (opts.proofReplayed === true || ciReplayGraduated) {
          functional.push("proof_replayed");
        }
      }
    }
  }

  // Only award base control-flow & memory-safety facts when spatial verification or SMT bounds
  // actually ran. Native ELF/leaf and non-threads Wasm targets always run static spatial
  // verification when `profile !== "smt-only"`, whereas `wasm32-threads` / `wasm64-threads`
  // skip `verifyWasmModuleLeaf` on the taint-only `side-channel` fast path (`static-taint-v1`)
  // and therefore require verified SMT proof/bounds queries (`formula_checked`) instead.
  const isWasmThreadsTarget = target === "wasm32-threads" || target === "wasm64-threads";
  const isNonThreadsVerifiedTarget =
    target === "linux-x86_64" ||
    target === "linux-aarch64" ||
    target === "wasm32" ||
    target === "wasm64";
  const baseSafetyVerified =
    okVal &&
    profile !== "smt-only" &&
    profile.length > 0 &&
    (verdict === "PROVED" || verdict === "FUNCTIONAL_PROVED" || verdict === "SIDE_CHANNEL_PROVED") &&
    (isNonThreadsVerifiedTarget ||
      (isWasmThreadsTarget &&
        lowering !== "static-taint-v1" &&
        proofMode !== "side-channel" &&
        functional.includes("formula_checked")));

  if (baseSafetyVerified) {
    cf.push("static_decoded", "dual_decoder_checked", "cfg_closed");
    spatial.push("spatial_checked");
    temporal.push("temporal_checked");
    syscalls.push("syscall_bounded");
  }

  if (solver !== "none" && solver !== "not_applicable" && solver.length > 0) {
    const hasPinnedSha = solverBinarySha !== null && SHA256_RE.test(solverBinarySha);
    if (!solverTrusted || !hasPinnedSha) {
      addUniquePremise(premises, "unpinned_path");
    } else if (opts.compiledSolverPinVerified !== true) {
      addUniquePremise(premises, "local_self_pinned");
    }
  }

  if (sc !== null && sc.checked === true) {
    const hostJitUnverified = sc.host_jit_erasure_unverified === true;
    if (hostJitUnverified) {
      addUniquePremise(premises, "wasm_host_jit_unverified");
    }
    if (sc.ok === true && sc.constant_time === true) {
      ctTiming.push("ct_taint_checked");
    } else if (sc.ok === false) {
      ctTiming.push("contradiction_observed");
    }
    if (sc.ok === true && sc.constant_time === true && !hostJitUnverified && opts.hardwareTimingModeAttested === true) {
      ctTiming.push("hardware_mode_attested");
    } else {
      addUniquePremise(premises, "cpu_timing_mode_unattested");
    }
    if (sc.secret_erasure === "failed") {
      secretErasure.push("contradiction_observed");
    } else if (sc.secret_erasure === "proved" && !hostJitUnverified) {
      secretErasure.push("erasure_checked");
    }
  }

  if (
    asBool(objGet(root, "host_memory_model_unverified")) === true ||
    (threadsSeal !== null && threadsSeal.host_memory_model_unverified === true)
  ) {
    addUniquePremise(premises, "wasm_host_memory_model_unverified");
  }
  if (
    threadsSeal !== null &&
    (isConditionalConcurrencyModel(threadsSeal.concurrency_model) ||
      (threadsSeal.assumptions !== undefined && threadsSeal.assumptions.length > 0))
  ) {
    addUniquePremise(premises, "waived");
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
      if (!entry.attested) {
        if (entry.id === "wasm_host_jit_erasure_unverified") {
          addUniquePremise(premises, "wasm_host_jit_unverified");
        } else if (entry.id === "caller_requires_unverified") {
          addUniquePremise(premises, "waived");
        } else if (KNOWN_PREMISES.has(entry.id)) {
          addUniquePremise(premises, entry.id as AssurancePremiseFlag);
        } else {
          return {
            ok: false,
            code: "receipt-unknown-assumption",
            message: `unattested unknown assumption '${entry.id}' cannot be evaluated safely`,
          };
        }
      }
    }
  }

  const assumedCallees = asArr(objGet(root, "assumed_callees"));
  if (
    verdict === "CONDITIONAL_PROVED" ||
    (assumedCallees !== null && assumedCallees.length > 0) ||
    (callerPremisesRes.premises !== null && callerPremisesRes.premises.length > 0)
  ) {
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
