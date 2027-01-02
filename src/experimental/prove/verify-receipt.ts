/**
 * Standalone fail-closed proof receipt verifier (`zero --experimental=prove verify-receipt`,
 * Roadmap v3 Section 2 Step 3).
 *
 * Verifies a `zerolang-proof-receipt-v2` file strictly read-only (0 bytes written, never
 * creating an evaluator key):
 *  1. Bounded non-symlink file reads (`lstatSync` + Windows-safe `O_NOFOLLOW` + `fstatSync`).
 *  2. Schema (`zerolang-proof-receipt-v2`), `ok: true`, `PROVED` verdict, non-`smt-only` profile,
 *     complete VCs (`checkCompleteVcs`), and zero `reduction_status === "rejected"` VCs.
 *  3. Constant-time HMAC-SHA256 `seal` verification via `verifyProofReceiptSeal` against the
 *     local evaluator key (`readEvaluatorKey()`) or an explicit `--key <path>`.
 *  4. Live SHA-256 recomputation of the full linked image (`subject.image_sha256`), sliced
 *     routine bytes (`code_sha256` at `subject.slice_offset` / `subject.slice_length`),
 *     `spec_sha256`, `contract_sha256`, and `hints_sha256`. Any 1-byte mutation in code,
 *     callee image, spec, contract, or hints fails closed with exit 1.
 */
import { createHash } from "node:crypto";
import { closeSync, constants, fstatSync, lstatSync, openSync, readSync } from "node:fs";

import { asArr, asBool, asObj, asString, canonicalJsonValue, objGet, parseJson, type JsonObject, type JsonValue } from "../../catalog/json.ts";
import { resolveV3BundleContext } from "../../catalog/layout.ts";
import { readEvaluatorKey } from "../../receipt/key.ts";
import {
  type AssurancePolicyDecision,
  type DeployablePolicyId,
} from "../../verify/assurance-policy.ts";
import { parseHexSource } from "../../verify/parse-hex.ts";
import { parseHexWithGaps } from "../../verify/source-map.ts";
import {
  buildProofSealPayload,
  canonicalizeResolvedBindingsJson,
  verifyProofReceiptSeal,
  type ProofAssumedCalleeSeal,
  type ProofAssumptionEntry,
  type ProofCallerStackWindowSeal,
  extractElf64RoLayoutForSlice,
  type ProofFpEnvSeal,
  type ProofResolvedBindings,
  type StandaloneRodataInput,
  verifyReceiptRodataBinding,
} from "./attestation.ts";
import { profileById } from "../../verify/index.ts";
import { arm64ProfileById } from "../../verify/isa-arm64.ts";
import { refuseConditionalCalleeInUnconditionalCaller } from "./callee-common.ts";
import {
  evaluateDeployedHwAttestation,
  SIGNED_HW_ATTESTATION_SCHEMA,
  verifySignedRuntimeHwAttestation,
  type DeployedArch,
  type DeployedAttestationResult,
  type LoaderProfile,
  type RuntimeHwAttestation,
  type SignedRuntimeHwAttestation,
} from "../../verify/hw-attestation.ts";
import { computeBindingsSha256, parseProofHints } from "./hints.ts";
import { evaluateProofReceiptPolicy } from "./policy-adapter.ts";
import { parseAndValidateSpec } from "./schema.ts";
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
  parseSolverProvenanceFromReceipt,
  parseThreadsSealFromReceipt,
} from "./coverage-bridge.ts";
import { isConditionalConcurrencyModel } from "./wasm-threads-rg.ts";
import { computeStatementId, isSha256StatementId } from "./statement.ts";
import { PROOF_RECEIPT_SCHEMA } from "./types.ts";

export const VERIFY_RECEIPT_REPORT_SCHEMA = "zerolang-verify-receipt-v1";
export const MAX_VERIFY_RECEIPT_FILE_BYTES = 4_194_304;
export const MAX_VERIFY_RECEIPT_HEX_EXPANDED_BYTES = 1_048_576;

const O_NOFOLLOW_FLAG: number = process.platform === "win32" ? 0 : constants.O_NOFOLLOW;
const O_NONBLOCK_FLAG: number = process.platform === "win32" ? 0 : constants.O_NONBLOCK;
const REGULAR_READ_FLAGS: number = constants.O_RDONLY | O_NONBLOCK_FLAG | O_NOFOLLOW_FLAG;

/**
 * Compiled-in release solver binary SHA-256 digests (`sha256:<64 hex>`), keyed by solver name.
 * Empty until release solver binaries are pinned directly into the `zero` executable; a receipt
 * claiming `solver_provenance: "compiled_pin"` NEVER satisfies `deployed-execution` unless every
 * participating solver binary digest matches an entry here.
 */
const COMPILED_RELEASE_SOLVER_PINS: Readonly<Record<string, readonly string[]>> = {
  z3: [],
  bitwuzla: [],
  cvc5: [],
};

function isCompiledReleaseSolverPinVerified(
  solver: string,
  primarySha: string | null,
  secondarySolver: string | null,
  secondarySha: string | null,
): boolean {
  if (solver === "none" || solver === "not_applicable") {
    return false;
  }
  const primaryPins = COMPILED_RELEASE_SOLVER_PINS[solver];
  if (primaryPins === undefined || primarySha === null || primaryPins.indexOf(primarySha) < 0) {
    return false;
  }
  if (secondarySolver !== null && secondarySolver.length > 0 && secondarySolver !== "none") {
    const secPins = COMPILED_RELEASE_SOLVER_PINS[secondarySolver];
    if (secPins === undefined || secondarySha === null || secPins.indexOf(secondarySha) < 0) {
      return false;
    }
  }
  return true;
}

export function isDeployablePolicyId(value: string): value is DeployablePolicyId {
  return (
    value === "local-replay" ||
    value === "conditional-release" ||
    value === "deployed-execution"
  );
}

export type VerifyReceiptOptions = {
  receiptPath: string;
  hexPath: string | null;
  wasmPath: string | null;
  specPath: string | null;
  contractPath: string | null;
  hintsPath: string | null;
  keyPath: string | null;
  requireTrustedSolver: boolean;
  disallowCacheHit: boolean;
  allowConditional?: boolean;
  expectedStatementId?: string | null;
  policy?: DeployablePolicyId | null;
  requireFunctional?: boolean;
  requireConstantTime?: boolean;
  requireSecretErasure?: boolean;
  hwAttestationPath?: string | null;
  /** Verifier-controlled Ed25519 trust anchor keyring (`key_id -> SPKI PEM`) for signed `--hw-attestation`. */
  hwAttestationKeyring?: Readonly<Record<string, string>> | null;
  /** Path to verifier-controlled JSON keyring file (`{ [key_id]: spkiPem }`) for signed `--hw-attestation`. */
  hwAttestationKeyringPath?: string | null;
  /** Optional ISO-8601 UTC verification clock for deterministic freshness tests (defaults to wall clock). */
  hwAttestationClockUtc?: string | null;
  requireShstk?: boolean;
  requireIbt?: boolean;
  requireBti?: boolean;
  requireDit?: boolean;
  /** Standalone rodata hex bytes when verifying a receipt bound to `--rodata-hex` / `--rodata-va`. */
  rodataHex?: string | null;
  /** Virtual address of `--rodata-hex` when verifying standalone rodata receipts. */
  rodataVa?: number | null;
  /** Virtual address of routine byte 0 when verifying standalone rodata receipts (default 0). */
  codeVa?: number | null;
};

export type VerifyReceiptResult =
  | {
      ok: true;
      schema: string;
      code: "ok";
      target: string;
      verdict: string;
      profile: string;
      solver: string;
      solver_version: string | null;
      solver_trusted: boolean;
      code_sha256: string;
      image_sha256: string;
      spec_sha256: string;
      contract_sha256: string | null;
      hints_sha256: string | null;
      bindings_sha256?: string | null;
      vc_set_sha256: string;
      solved_query_set_sha256: string | null;
      statement_id: string;
      seal_verified: true;
      policy_decision?: AssurancePolicyDecision;
      hw_attestation?: DeployedAttestationResult;
      hw_attestation_authenticated?: boolean;
    }
  | {
      ok: false;
      schema: string;
      code: string;
      message: string;
      policy_decision?: AssurancePolicyDecision;
      hw_attestation?: DeployedAttestationResult;
      hw_attestation_authenticated?: boolean;
    };

function asNum(v: JsonValue | null): number | null {
  return v !== null && v.kind === "num" ? v.value : null;
}

function sha256Buf(buf: Uint8Array): string {
  return "sha256:" + createHash("sha256").update(buf).digest("hex");
}

function sha256ByteArray(bytes: readonly number[]): string {
  const buf = Buffer.allocUnsafe(bytes.length);
  for (let i = 0; i < bytes.length; i++) {
    buf[i] = (bytes[i] as number) & 0xff;
  }
  return sha256Buf(buf);
}

function readBoundedRegularFile(
  path: string,
  label: string,
  maxBytes: number = MAX_VERIFY_RECEIPT_FILE_BYTES,
): { ok: true; bytes: Buffer; text: string; sha256: string } | { ok: false; code: string; message: string } {
  let fd = -1;
  try {
    const lst = lstatSync(path);
    if (lst.isSymbolicLink() || !lst.isFile()) {
      return { ok: false, code: "verify-receipt-io", message: `${label} '${path}' must be a regular non-symlink file` };
    }
    if (lst.size < 0 || lst.size > maxBytes) {
      return {
        ok: false,
        code: "verify-receipt-too-large",
        message: `${label} '${path}' exceeds maximum size of ${String(maxBytes)} bytes`,
      };
    }
    fd = openSync(path, REGULAR_READ_FLAGS);
    const st = fstatSync(fd);
    if (!st.isFile() || st.size < 0 || st.size > maxBytes) {
      return {
        ok: false,
        code: "verify-receipt-too-large",
        message: `${label} '${path}' exceeds maximum size of ${String(maxBytes)} bytes`,
      };
    }
    const buf = Buffer.allocUnsafe(st.size);
    let offset = 0;
    while (offset < st.size) {
      const n = readSync(fd, buf, offset, st.size - offset, null);
      if (n <= 0) break;
      offset += n;
    }
    const slice = buf.subarray(0, offset);
    return { ok: true, bytes: slice, text: slice.toString("utf8"), sha256: sha256Buf(slice) };
  } catch (err) {
    return {
      ok: false,
      code: "verify-receipt-io",
      message: `unable to read ${label} '${path}': ${(err as Error).message}`,
    };
  } finally {
    if (fd >= 0) {
      try {
        closeSync(fd);
      } catch {
        // Ignore close failure
      }
    }
  }
}

function checkNoRejectedReductions(root: JsonObject): { ok: true } | { ok: false; message: string } {
  const vcs = asArr(objGet(root, "vcs"));
  if (vcs === null) return { ok: false, message: "receipt is missing vcs array" };
  for (let i = 0; i < vcs.length; i++) {
    const vo = asObj(vcs[i] ?? null);
    if (vo === null) return { ok: false, message: `vcs[${String(i)}] is not an object` };
    const red = asString(objGet(vo, "reduction_status"));
    if (red === "rejected") {
      return { ok: false, message: `vcs[${String(i)}] has rejected reduction_status` };
    }
  }
  return { ok: true };
}

function parseRuntimeHwAttestationObj(
  obj: JsonObject,
): { ok: true; attestation: RuntimeHwAttestation } | { ok: false; message: string } {
  const archStr = asString(objGet(obj, "arch"));
  if (archStr !== "x86_64" && archStr !== "aarch64") {
    return { ok: false, message: `hw-attestation arch must be 'x86_64' or 'aarch64', got '${String(archStr)}'` };
  }
  const loaderStr = asString(objGet(obj, "loader_profile"));
  if (loaderStr !== "guest_exec" && loaderStr !== "emulator" && loaderStr !== "native_kernel") {
    return {
      ok: false,
      message: `hw-attestation loader_profile must be 'guest_exec', 'emulator', or 'native_kernel', got '${String(loaderStr)}'`,
    };
  }
  const verifiedImg = asString(objGet(obj, "verified_image_sha256"));
  const mappedBuf = asString(objGet(obj, "mapped_buffer_sha256"));
  if (verifiedImg === null || mappedBuf === null) {
    return { ok: false, message: "hw-attestation requires verified_image_sha256 and mapped_buffer_sha256 strings" };
  }

  const reqBool = (name: string): boolean | null => {
    const b = asBool(objGet(obj, name));
    return b === null ? null : b;
  };
  const guardPages = reqBool("guard_pages_mapped");
  const wxPages = reqBool("wx_pages_present");
  const cetMarker = reqBool("cet_marker_present");
  const shstk = reqBool("shstk_enforced");
  const ibt = reqBool("ibt_enforced");
  const bti = reqBool("bti_enforced");
  const dit = reqBool("dit_enforced");
  if (
    guardPages === null ||
    wxPages === null ||
    cetMarker === null ||
    shstk === null ||
    ibt === null ||
    bti === null ||
    dit === null
  ) {
    return {
      ok: false,
      message:
        "hw-attestation requires boolean guard_pages_mapped, wx_pages_present, cet_marker_present, shstk_enforced, ibt_enforced, bti_enforced, and dit_enforced fields",
    };
  }

  return {
    ok: true,
    attestation: {
      arch: archStr as DeployedArch,
      loader_profile: loaderStr as LoaderProfile,
      verified_image_sha256: verifiedImg,
      mapped_buffer_sha256: mappedBuf,
      guard_pages_mapped: guardPages,
      wx_pages_present: wxPages,
      cet_marker_present: cetMarker,
      shstk_enforced: shstk,
      ibt_enforced: ibt,
      bti_enforced: bti,
      dit_enforced: dit,
    },
  };
}

function parseRuntimeHwAttestation(
  rawText: string,
): { ok: true; attestation: RuntimeHwAttestation } | { ok: false; message: string } {
  const jp = parseJson(rawText, 256 * 1024);
  if (!jp.ok) return { ok: false, message: `hw-attestation JSON invalid: ${jp.message}` };
  const obj = asObj(jp.value);
  if (obj === null) return { ok: false, message: "hw-attestation root must be a JSON object" };
  return parseRuntimeHwAttestationObj(obj);
}

function parseSignedRuntimeHwAttestation(
  rawText: string,
): { ok: true; envelope: SignedRuntimeHwAttestation } | { ok: false; code: string; message: string } {
  const jp = parseJson(rawText, 256 * 1024);
  if (!jp.ok) {
    return { ok: false, code: "verify-receipt-hw-attestation-invalid", message: `hw-attestation JSON invalid: ${jp.message}` };
  }
  const obj = asObj(jp.value);
  if (obj === null) {
    return { ok: false, code: "verify-receipt-hw-attestation-invalid", message: "hw-attestation root must be a JSON object" };
  }
  const schema = asString(objGet(obj, "schema"));
  if (schema !== SIGNED_HW_ATTESTATION_SCHEMA) {
    return {
      ok: false,
      code: "verify-receipt-hw-attestation-unauthenticated",
      message: `hw-attestation must be a signed '${SIGNED_HW_ATTESTATION_SCHEMA}' envelope; unsigned sidecars cannot satisfy hardware requirements`,
    };
  }
  const signerKeyId = asString(objGet(obj, "signer_key_id"));
  const stmtId = asString(objGet(obj, "statement_id"));
  const sealSha = asString(objGet(obj, "receipt_seal_sha256"));
  const issuedUtc = asString(objGet(obj, "issued_utc"));
  const expiresUtc = asString(objGet(obj, "expires_utc"));
  const algo = asString(objGet(obj, "algorithm"));
  const sigB64 = asString(objGet(obj, "signature_base64"));
  const attObj = asObj(objGet(obj, "attestation"));
  if (
    signerKeyId === null ||
    stmtId === null ||
    sealSha === null ||
    issuedUtc === null ||
    expiresUtc === null ||
    algo !== "ed25519" ||
    sigB64 === null ||
    attObj === null
  ) {
    return {
      ok: false,
      code: "verify-receipt-hw-attestation-invalid",
      message: "signed hw-attestation envelope is missing required signature, binding, or timestamp fields",
    };
  }
  const parsedAtt = parseRuntimeHwAttestationObj(attObj);
  if (!parsedAtt.ok) {
    return { ok: false, code: "verify-receipt-hw-attestation-invalid", message: parsedAtt.message };
  }
  return {
    ok: true,
    envelope: {
      schema: SIGNED_HW_ATTESTATION_SCHEMA,
      signer_key_id: signerKeyId,
      statement_id: stmtId,
      receipt_seal_sha256: sealSha,
      issued_utc: issuedUtc,
      expires_utc: expiresUtc,
      attestation: parsedAtt.attestation,
      algorithm: "ed25519",
      signature_base64: sigB64,
    },
  };
}

function parseHwKeyringJson(
  rawText: string,
): { ok: true; keys: Record<string, string> } | { ok: false; message: string } {
  const jp = parseJson(rawText, 256 * 1024);
  if (!jp.ok) return { ok: false, message: `hw-attestation keyring JSON invalid: ${jp.message}` };
  const obj = asObj(jp.value);
  if (obj === null) return { ok: false, message: "hw-attestation keyring root must be a JSON object mapping key_id -> PEM" };
  const out: Record<string, string> = {};
  let count = 0;
  for (let i = 0; i < obj.keys.length; i++) {
    const k = obj.keys[i]!;
    const v = asString(obj.values[i] ?? null);
    if (k.length === 0 || v === null || v.length === 0) {
      return { ok: false, message: `hw-attestation keyring entry '${k}' must map to a non-empty PEM string` };
    }
    out[k] = v;
    count += 1;
  }
  if (count === 0) {
    return { ok: false, message: "hw-attestation keyring must contain at least one trusted public key" };
  }
  return { ok: true, keys: out };
}

function fail(code: string, message: string): VerifyReceiptResult {
  return { ok: false, schema: VERIFY_RECEIPT_REPORT_SCHEMA, code, message };
}

/**
 * Verifies a sealed `zerolang-proof-receipt-v2` file against its HMAC key and bound artifacts.
 */
export function verifyProofReceiptFile(opts: VerifyReceiptOptions): VerifyReceiptResult {
  const hasAxisRequirement =
    opts.requireFunctional === true ||
    opts.requireConstantTime === true ||
    opts.requireSecretErasure === true;
  if (hasAxisRequirement && (opts.policy === undefined || opts.policy === null)) {
    return fail(
      "verify-receipt-policy-required",
      "requireFunctional, requireConstantTime, and requireSecretErasure require an explicit policy (local-replay, conditional-release, or deployed-execution)",
    );
  }
  const hasHwRequirement =
    opts.requireShstk === true ||
    opts.requireIbt === true ||
    opts.requireBti === true ||
    opts.requireDit === true;
  if (hasHwRequirement && (opts.hwAttestationPath === undefined || opts.hwAttestationPath === null)) {
    return fail(
      "verify-receipt-hw-attestation-required",
      "requireShstk, requireIbt, requireBti, and requireDit require hwAttestationPath (--hw-attestation <path>)",
    );
  }
  const recRead = readBoundedRegularFile(opts.receiptPath, "receipt");
  if (!recRead.ok) return fail(recRead.code, recRead.message);

  const parsed = parseJson(recRead.text);
  if (!parsed.ok) return fail("verify-receipt-invalid-json", `receipt JSON invalid: ${parsed.message}`);
  const root = asObj(parsed.value);
  if (root === null) return fail("verify-receipt-invalid-json", "receipt root must be a JSON object");

  const schema = asString(objGet(root, "schema"));
  if (schema !== PROOF_RECEIPT_SCHEMA) {
    return fail(
      "verify-receipt-schema",
      `receipt schema must be '${PROOF_RECEIPT_SCHEMA}', got '${schema ?? "(missing)"}'`,
    );
  }

  const solver = asString(objGet(root, "solver"));
  const solverMode = asString(objGet(root, "solver_mode"));
  const rawProofMode = asString(objGet(root, "proof_mode"));
  const rawVerdict = asString(objGet(root, "verdict"));
  const isStaticTaintOnly =
    rawProofMode === "side-channel" &&
    (rawVerdict === "SIDE_CHANNEL_PROVED" || rawVerdict === "CONDITIONAL_PROVED") &&
    asString(objGet(root, "lowering")) === "static-taint-v1" &&
    solver === "not_applicable" &&
    solverMode === "not_applicable";
  if (
    !isStaticTaintOnly &&
    (solver === "none" ||
      solverMode === "none" ||
      (solver !== null && solver !== "z3" && solver !== "bitwuzla" && solver !== "cvc5" && solver !== "portfolio") ||
      (solverMode !== null && solverMode !== "single" && solverMode !== "portfolio"))
  ) {
    return fail(
      "verify-receipt-no-solver",
      `receipt has solver '${solver ?? "(missing)"}' (solver_mode '${solverMode ?? "(missing)"}'); no SMT solver ran, so this receipt is not a valid proof`,
    );
  }

  const okVal = asBool(objGet(root, "ok"));
  const verdict = asString(objGet(root, "verdict"));
  const concurrencyModel = asString(objGet(root, "concurrency_model"));
  const parsedAssumed = parseAssumedCalleesFromReceipt(root);
  if (!parsedAssumed.ok) {
    return fail("verify-receipt-conditional-incomplete", parsedAssumed.message);
  }
  const assumedCallees = parsedAssumed.callees;
  const parsedCallerPremises = parseCallerPremisesFromReceipt(root);
  if (!parsedCallerPremises.ok) {
    return fail("verify-receipt-conditional-incomplete", parsedCallerPremises.message);
  }
  const callerPremises = parsedCallerPremises.premises;
  const hasAssumedCallees = assumedCallees !== null && assumedCallees.length > 0;
  let hasCallerDisjointnessAssumed = false;
  const rawLedgerCond = asArr(objGet(root, "assumption_ledger"));
  if (rawLedgerCond !== null) {
    for (let i = 0; i < rawLedgerCond.length; i++) {
      const le = asObj(rawLedgerCond[i] ?? null);
      if (le !== null && asString(objGet(le, "id")) === "caller_disjointness_assumed" && asBool(objGet(le, "attested")) === false) {
        hasCallerDisjointnessAssumed = true;
        break;
      }
    }
  }
  const hasCallerPremises = callerPremises !== null && callerPremises.length > 0;
  const isConcurrencyConditional = isConditionalConcurrencyModel(concurrencyModel);
  const isConditional =
    verdict === "CONDITIONAL_PROVED" ||
    isConcurrencyConditional ||
    hasAssumedCallees ||
    hasCallerDisjointnessAssumed ||
    hasCallerPremises;
  if (isConditional) {
    if (opts.allowConditional !== true) {
      return fail(
        "verify-receipt-conditional-refused",
        `receipt is conditional (${verdict ?? "(missing)"}, concurrency_model=${concurrencyModel ?? "(none)"}, assumed_callees=${String(assumedCallees !== null ? assumedCallees.length : 0)}, caller_disjointness_assumed=${String(hasCallerDisjointnessAssumed)}, caller_premises=${String(callerPremises !== null ? callerPremises.length : 0)}); pass --allow-conditional to verify conditional proofs`,
      );
    }
    if (
      okVal !== true ||
      verdict !== "CONDITIONAL_PROVED" ||
      (!isConcurrencyConditional && !hasAssumedCallees && !hasCallerDisjointnessAssumed && !hasCallerPremises)
    ) {
      return fail(
        "verify-receipt-conditional-mismatch",
        `conditional receipt must have ok=true, verdict=CONDITIONAL_PROVED, and a conditional concurrency_model, assumed_callees, caller_disjointness_assumed, or caller_premises`,
      );
    }
  } else if (okVal !== true || (verdict !== "PROVED" && verdict !== "FUNCTIONAL_PROVED" && verdict !== "SIDE_CHANNEL_PROVED")) {
    return fail("verify-receipt-not-proved", `receipt verdict is not PROVED (ok=${String(okVal)}, verdict=${verdict ?? "(missing)"})`);
  }

  const profile = asString(objGet(root, "profile"));
  if (profile === null || profile.length === 0 || profile === "smt-only") {
    return fail("verify-receipt-smt-only", `receipt profile '${profile ?? "(missing)"}' is refused (must not be smt-only)`);
  }

  const target = asString(objGet(root, "target"));
  const proofMode = asString(objGet(root, "proof_mode"));
  const lowering = asString(objGet(root, "lowering"));
  const codeSha = asString(objGet(root, "code_sha256"));
  const specSha = asString(objGet(root, "spec_sha256"));
  const vcSetSha = asString(objGet(root, "vc_set_sha256"));
  if (
    target === null ||
    proofMode === null ||
    lowering === null ||
    codeSha === null ||
    specSha === null ||
    vcSetSha === null ||
    solver === null ||
    solverMode === null
  ) {
    return fail("verify-receipt-missing-field", "receipt is missing required core attestation fields");
  }

  const isSideChannelOnly =
    proofMode === "side-channel" &&
    (verdict === "SIDE_CHANNEL_PROVED" || (verdict === "CONDITIONAL_PROVED" && hasCallerDisjointnessAssumed));
  if (!isSideChannelOnly) {
    const vcCheck = checkCompleteVcs(root);
    if (!vcCheck.ok) {
      return fail("verify-receipt-incomplete-vcs", `receipt VCs failed completeness check: ${vcCheck.reason}`);
    }
    const redCheck = checkNoRejectedReductions(root);
    if (!redCheck.ok) {
      return fail("verify-receipt-rejected-reduction", redCheck.message);
    }
  }
  const solvedQueriesArr = asArr(objGet(root, "solved_queries"));
  const solvedQSha = asString(objGet(root, "solved_query_set_sha256"));
  if (!isStaticTaintOnly && (solvedQSha === null || solvedQueriesArr === null || solvedQueriesArr.length === 0)) {
    return fail(
      "verify-receipt-no-solved-queries",
      "receipt records zero solved solver queries (solved_query_set_sha256 or solved_queries empty); not a valid proof",
    );
  }

  const solverTrusted = asBool(objGet(root, "solver_trusted")) === true;
  const solverBinSha = asString(objGet(root, "solver_binary_sha256"));
  if (!isStaticTaintOnly && opts.requireTrustedSolver && (!solverTrusted || solverBinSha === null)) {
    return fail("verify-receipt-untrusted-solver", "receipt was not produced by an attested trusted solver binary");
  }

  const cacheObj = asObj(objGet(root, "cache"));
  if (opts.disallowCacheHit && cacheObj !== null && asBool(objGet(cacheObj, "hit")) === true) {
    return fail("verify-receipt-cache-hit", "receipt is a cache hit, which is disallowed by --no-cache-hit");
  }

  const subject = extractProofSubject(root);
  if (subject === null) return fail("verify-receipt-missing-subject", "receipt is missing a valid subject object");
  const pathCoverage = extractPathCoverage(root);
  if (pathCoverage === null) return fail("verify-receipt-missing-coverage", "receipt is missing a valid path_coverage object");
  const sideChannel = parseSideChannelFromReceipt(objGet(root, "side_channel"));
  if (sideChannel === null) return fail("verify-receipt-missing-side-channel", "receipt is missing a valid side_channel object");
  if (isStaticTaintOnly) {
    if (
      sideChannel.checked !== true ||
      sideChannel.constant_time !== true ||
      sideChannel.erased_memory_spans !== 0
    ) {
      return fail(
        "verify-receipt-side-channel-incomplete",
        "static side-channel receipt requires constant_time=true and erased_memory_spans=0",
      );
    }
  }
  const threadsSeal = parseThreadsSealFromReceipt(root);
  if (isConcurrencyConditional) {
    if (
      threadsSeal === null ||
      threadsSeal.ownership_partition_sha256 === undefined ||
      threadsSeal.ownership_partition_sha256 === null ||
      !/^sha256:[0-9a-f]{64}$/.test(threadsSeal.ownership_partition_sha256) ||
      threadsSeal.assumptions === undefined ||
      threadsSeal.assumptions.length === 0
    ) {
      return fail(
        "verify-receipt-conditional-incomplete",
        "conditional receipt must carry sealed ownership_partition_sha256 and non-empty assumptions",
      );
    }
    if (
      threadsSeal.concurrency_model === "rely-guarantee" &&
      (threadsSeal.rely_guarantee_sha256 === undefined ||
        threadsSeal.rely_guarantee_sha256 === null ||
        !/^sha256:[0-9a-f]{64}$/.test(threadsSeal.rely_guarantee_sha256))
    ) {
      return fail(
        "verify-receipt-conditional-incomplete",
        "rely-guarantee conditional receipt must carry sealed rely_guarantee_sha256",
      );
    }
  }

  // Load evaluator key strictly read-only (never creates a key!)
  let evaluatorKey: string | null = null;
  if (opts.keyPath !== null) {
    const kRead = readBoundedRegularFile(opts.keyPath, "key", 4096);
    if (!kRead.ok) return fail(kRead.code, kRead.message);
    const trimmed = kRead.text.trim();
    if (trimmed.length === 0) return fail("verify-receipt-key-empty", "evaluator key file is empty");
    evaluatorKey = trimmed;
  } else {
    evaluatorKey = readEvaluatorKey();
  }
  if (evaluatorKey === null) {
    return fail("verify-receipt-key-missing", "no local evaluator key found (pass --key <path> or seal with zero prove first)");
  }

  const sealVal = asString(objGet(root, "seal"));
  const contractSha = asString(objGet(root, "contract_sha256"));
  const hintsSha = asString(objGet(root, "hints_sha256"));
  const solvedQuerySetSha = asString(objGet(root, "solved_query_set_sha256"));
  const solverVersion = asString(objGet(root, "solver_version"));
  const receiptCodeVa = asNum(objGet(root, "code_va"));
  const receiptRodataVa = asNum(objGet(root, "rodata_va"));
  const receiptRodataBytes = asNum(objGet(root, "rodata_bytes"));
  const receiptRodataPie = asBool(objGet(root, "rodata_pie"));
  const receiptRodataSha = asString(objGet(root, "rodata_sha256"));

  const parsedLedger = parseAssumptionLedgerFromReceipt(root);
  if (!parsedLedger.ok) {
    return fail("verify-receipt-invalid-assumptions", parsedLedger.message);
  }
  const assumptionLedger = parsedLedger.ledger;
  const parsedProv = parseSolverProvenanceFromReceipt(root);
  if (!parsedProv.ok) {
    return fail("verify-receipt-invalid-provenance", parsedProv.message);
  }
  const solverProvenance = parsedProv.provenance;
  const parsedCc = parseCrosscheckFromReceipt(root);
  if (!parsedCc.ok) {
    return fail("verify-receipt-invalid-crosscheck", parsedCc.message);
  }
  const parsedAbi = parseNativeAbiAndBindingsFromReceipt(root);
  if (!parsedAbi.ok) {
    return fail("verify-receipt-invalid-abi", parsedAbi.message);
  }

  const bindingsSha = asString(objGet(root, "bindings_sha256"));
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
    code_sha256: codeSha,
    code_va: receiptCodeVa,
    rodata_va: receiptRodataVa,
    rodata_bytes: receiptRodataBytes,
    rodata_pie: receiptRodataPie,
    rodata_sha256: receiptRodataSha,
    contract_sha256: contractSha,
    spec_sha256: specSha,
    hints_sha256: hintsSha,
    bindings_sha256: bindingsSha,
    vc_set_sha256: vcSetSha,
    solved_query_set_sha256: solvedQuerySetSha,
    solver,
    solver_version: solverVersion,
    solver_mode: solverMode,
    solver_binary_sha256: solverBinSha,
    solver_trusted: solverTrusted,
    rlimit: asNum(objGet(root, "rlimit")),
    side_channel: sideChannel,
    subject,
    path_coverage: pathCoverage,
    threads: threadsSeal,
    assumed_callees: assumedCallees,
    caller_premises: callerPremises,
    assumption_ledger: assumptionLedger,
    solver_provenance: solverProvenance,
    secondary_solver: parsedCc.secondarySolver,
    secondary_solver_version: parsedCc.secondarySolverVersion,
    crosscheck: parsedCc.crosscheck,
  });

  if (!verifyProofReceiptSeal(sealPayload, sealVal, evaluatorKey)) {
    return fail("verify-receipt-bad-seal", "HMAC-SHA256 seal verification failed (receipt tampered or wrong evaluator key)");
  }

  // Verify live artifact digests (fail closed on any mismatch or omitted bound artifact)
  if (opts.hexPath !== null && opts.wasmPath !== null) {
    return fail("verify-receipt-usage", "pass either --hex or --wasm, not both");
  }
  let hexImageBytes: readonly number[] | null = null;
  if (opts.hexPath !== null) {
    const hexRead = readBoundedRegularFile(opts.hexPath, "hex");
    if (!hexRead.ok) return fail(hexRead.code, hexRead.message);
    const parsedHex = parseHexWithGaps(hexRead.text, opts.hexPath, MAX_VERIFY_RECEIPT_HEX_EXPANDED_BYTES);
    if (!parsedHex.ok) return fail("verify-receipt-hex-invalid", parsedHex.error.message);
    const imageBytes = parsedHex.map.bytes;
    hexImageBytes = imageBytes;
    const actualImageSha = sha256ByteArray(imageBytes);
    if (actualImageSha !== subject.image_sha256) {
      return fail(
        "verify-receipt-image-mismatch",
        `linked image digest mismatch: expected ${subject.image_sha256}, got ${actualImageSha}`,
      );
    }
    const start = subject.slice_offset;
    const end = start + subject.slice_length;
    if (start < 0 || subject.slice_length <= 0 || end > imageBytes.length) {
      return fail(
        "verify-receipt-slice-out-of-range",
        `subject slice [${String(start)}, ${String(end)}) exceeds image length ${String(imageBytes.length)}`,
      );
    }
    const routineSlice = imageBytes.slice(start, end);
    const actualCodeSha = sha256ByteArray(routineSlice);
    if (actualCodeSha !== codeSha) {
      return fail(
        "verify-receipt-code-mismatch",
        `routine code digest mismatch: expected ${codeSha}, got ${actualCodeSha}`,
      );
    }
  } else if (opts.wasmPath !== null) {
    const wasmRead = readBoundedRegularFile(opts.wasmPath, "wasm");
    if (!wasmRead.ok) return fail(wasmRead.code, wasmRead.message);
    if (wasmRead.sha256 !== subject.image_sha256 || wasmRead.sha256 !== codeSha) {
      return fail(
        "verify-receipt-code-mismatch",
        `wasm module digest mismatch: expected ${codeSha}, got ${wasmRead.sha256}`,
      );
    }
  } else {
    return fail("verify-receipt-missing-code", "must supply --hex <path>, --wasm <path>, or --dir <path> to verify code digest");
  }

  if (opts.specPath === null) {
    return fail("verify-receipt-missing-spec", "must supply --spec <path> (or --dir <path>) to verify spec digest");
  }
  const specRead = readBoundedRegularFile(opts.specPath, "spec");
  if (!specRead.ok) return fail(specRead.code, specRead.message);
  if (specRead.sha256 !== specSha) {
    return fail("verify-receipt-spec-mismatch", `spec digest mismatch: expected ${specSha}, got ${specRead.sha256}`);
  }

  let verifiedContractObj: JsonObject | null = null;
  let verifiedContractText: string | null = null;
  if (contractSha !== null) {
    if (opts.contractPath === null) {
      return fail("verify-receipt-missing-contract", "receipt binds contract_sha256; pass --contract <path> to verify it");
    }
    const v3Ctx = resolveV3BundleContext(opts.contractPath);
    let actualContractSha: string;
    if (v3Ctx !== null) {
      const mRead = readBoundedRegularFile(v3Ctx.manifestPath, "contract");
      if (!mRead.ok) return fail(mRead.code, mRead.message);
      const mp = parseJson(mRead.text);
      const mObj = mp.ok ? asObj(mp.value) : null;
      const arches = mObj !== null ? asObj(objGet(mObj, "arches")) : null;
      const entry = arches !== null ? asObj(objGet(arches, v3Ctx.archKey)) : null;
      const contractVal = entry !== null ? objGet(entry, "contract") : null;
      if (contractVal === null) {
        return fail("verify-receipt-io", `manifest '${v3Ctx.manifestPath}' missing arches.${v3Ctx.archKey}.contract`);
      }
      verifiedContractObj = asObj(contractVal);
      verifiedContractText = canonicalJsonValue(contractVal);
      actualContractSha = sha256Buf(Buffer.from(verifiedContractText, "utf8"));
    } else {
      const cRead = readBoundedRegularFile(opts.contractPath, "contract");
      if (!cRead.ok) return fail(cRead.code, cRead.message);
      actualContractSha = cRead.sha256;
      verifiedContractText = cRead.text;
      const cp = parseJson(cRead.text);
      const cObj = cp.ok ? asObj(cp.value) : null;
      verifiedContractObj = cObj;
      if (cObj !== null && asString(objGet(cObj, "schema")) === "zerolang-manifest-v3") {
        const arches = asObj(objGet(cObj, "arches"));
        if (arches === null || arches.keys.length === 0) {
          return fail("verify-receipt-io", `manifest '${opts.contractPath}' is missing arches`);
        }
        const archKey =
          target === "linux-aarch64"
            ? "arm64"
            : target.startsWith("wasm64")
              ? "wasm64"
              : target.startsWith("wasm32")
                ? "wasm32"
                : "x86_64";
        const chosenKey =
          arches.keys.indexOf(archKey) >= 0
            ? archKey
            : arches.keys.length === 1
              ? (arches.keys[0] as string)
              : null;
        if (chosenKey === null) {
          return fail(
            "verify-receipt-io",
            `manifest '${opts.contractPath}' does not contain contract for target '${target}'`,
          );
        }
        const entry = asObj(objGet(arches, chosenKey));
        const contractVal = entry !== null ? objGet(entry, "contract") : null;
        if (contractVal === null) {
          return fail("verify-receipt-io", `manifest '${opts.contractPath}' missing arches.${chosenKey}.contract`);
        }
        verifiedContractObj = asObj(contractVal);
        verifiedContractText = canonicalJsonValue(contractVal);
        actualContractSha = sha256Buf(Buffer.from(verifiedContractText, "utf8"));
      }
    }
    if (actualContractSha !== contractSha) {
      return fail("verify-receipt-contract-mismatch", `contract digest mismatch: expected ${contractSha}, got ${actualContractSha}`);
    }
  } else if (opts.contractPath !== null) {
    return fail("verify-receipt-contract-mismatch", "caller supplied --contract but receipt does not bind contract_sha256");
  }

  let verifiedBindingsSha: string | null = bindingsSha;
  if (hintsSha !== null) {
    if (opts.hintsPath === null) {
      return fail("verify-receipt-missing-hints", "receipt binds hints_sha256; pass --hints <path> to verify it");
    }
    const hRead = readBoundedRegularFile(opts.hintsPath, "hints");
    if (!hRead.ok) return fail(hRead.code, hRead.message);
    if (hRead.sha256 !== hintsSha) {
      return fail("verify-receipt-hints-mismatch", `hints digest mismatch: expected ${hintsSha}, got ${hRead.sha256}`);
    }
    // Soundness defense-in-depth (`ZL-P0-1`): re-validate bound hints against the verified spec
    // so pre-fix forged receipts with disallowed `ret_exprs` fail closed, and verify `bindings_sha256`.
    const parsedSpec = parseAndValidateSpec(specRead.text, verifiedContractText);
    if (!parsedSpec.ok) {
      return fail("verify-receipt-spec-invalid", `bound spec failed validation (${parsedSpec.code}): ${parsedSpec.message}`);
    }
    const parsedHints = parseProofHints(hRead.text, parsedSpec.spec);
    if (!parsedHints.ok) {
      const code =
        parsedHints.code === "hints-ret-expr-disallowed-op"
          ? "verify-receipt-hints-ret-expr-disallowed"
          : "verify-receipt-hints-invalid";
      return fail(code, `bound hints failed validation (${parsedHints.code}): ${parsedHints.message}`);
    }
    const actualBindingsSha = computeBindingsSha256(parsedHints.hints);
    if (bindingsSha !== null && bindingsSha !== actualBindingsSha) {
      return fail(
        "verify-receipt-bindings-mismatch",
        `bindings_sha256 mismatch: expected ${bindingsSha}, computed ${String(actualBindingsSha)}`,
      );
    }
    verifiedBindingsSha = bindingsSha !== null ? bindingsSha : actualBindingsSha;
  } else if (opts.hintsPath !== null) {
    return fail("verify-receipt-hints-mismatch", "caller supplied --hints but receipt does not bind hints_sha256");
  } else if (bindingsSha !== null) {
    return fail("verify-receipt-bindings-mismatch", "receipt binds bindings_sha256 without hints_sha256");
  }

  // Rodata binding check via shared helper (fail closed — never exempt on contract_sha256 alone!).
  let callerStandalone: StandaloneRodataInput | null = null;
  if (
    (opts.rodataHex !== undefined && opts.rodataHex !== null) ||
    (opts.rodataVa !== undefined && opts.rodataVa !== null) ||
    (opts.codeVa !== undefined && opts.codeVa !== null)
  ) {
    let parsedRoBytes: readonly number[] | null = null;
    if (opts.rodataHex !== undefined && opts.rodataHex !== null) {
      const roParsed = parseHexSource(opts.rodataHex);
      if (!roParsed.ok) {
        return fail("verify-receipt-rodata-invalid", `invalid --rodata-hex: ${roParsed.error.message}`);
      }
      parsedRoBytes = roParsed.source.bytes;
    }
    callerStandalone = {
      bytes: parsedRoBytes,
      rodataVa: opts.rodataVa ?? null,
      codeVa: opts.codeVa ?? null,
    };
  }
  const contractRodataObj = verifiedContractObj !== null ? asObj(objGet(verifiedContractObj, "rodata")) : null;
  const contractRodata =
    contractRodataObj !== null
      ? {
          sha256: asString(objGet(contractRodataObj, "sha256")),
          bytes: asNum(objGet(contractRodataObj, "bytes")),
        }
      : null;
  const hexElfLayout = extractElf64RoLayoutForSlice(hexImageBytes, subject.slice_offset, subject.slice_length);
  const roCheck = verifyReceiptRodataBinding({
    codeVa: receiptCodeVa,
    rodataVa: receiptRodataVa,
    rodataBytes: receiptRodataBytes,
    rodataSha256: receiptRodataSha,
    codeSliceLength: subject.slice_length,
    receiptIsPie: receiptRodataPie,
    callerStandalone,
    imageRoRegions: hexElfLayout !== null ? hexElfLayout.roRegions : null,
    imageCodeVa: hexElfLayout !== null ? hexElfLayout.codeVa : null,
    imageIsPie: hexElfLayout !== null ? hexElfLayout.isPie : null,
    contractRodata,
  });
  if (!roCheck.ok) {
    return fail(roCheck.code, roCheck.message);
  }

  const statementId = computeStatementId({
    target,
    profile,
    proof_mode: proofMode,
    code_sha256: codeSha,
    code_va: receiptCodeVa,
    rodata_va: receiptRodataVa,
    rodata_bytes: receiptRodataBytes,
    rodata_pie: receiptRodataPie,
    rodata_sha256: receiptRodataSha,
    contract_sha256: contractSha,
    spec_sha256: specSha,
    hints_sha256: hintsSha,
    bindings_sha256: bindingsSha,
    wasm_func_index: subject.wasm_func_index,
    fragment_exits: subject.fragment_exits,
    image_sha256: subject.image_sha256,
    slice_offset: subject.slice_offset,
    slice_length: subject.slice_length,
    side_channel_model: sideChannel.checked ? (sideChannel.model ?? null) : null,
    concurrency_model: threadsSeal !== null ? threadsSeal.concurrency_model : null,
    blocking_context: threadsSeal !== null ? threadsSeal.blocking_context : null,
    ownership_partition_sha256: threadsSeal?.ownership_partition_sha256 ?? null,
    rely_guarantee_sha256: threadsSeal?.rely_guarantee_sha256 ?? null,
    assumed_callees: assumedCallees,
  });

  if (opts.expectedStatementId !== undefined && opts.expectedStatementId !== null) {
    if (!isSha256StatementId(opts.expectedStatementId)) {
      return fail(
        "verify-receipt-invalid-statement-id",
        `--expected-statement-id must be sha256:<64 hex>, got '${opts.expectedStatementId}'`,
      );
    }
    if (opts.expectedStatementId !== statementId) {
      return fail(
        "verify-receipt-statement-mismatch",
        `statement_id mismatch: expected ${opts.expectedStatementId}, computed ${statementId}`,
      );
    }
  }

  // Evaluate `--hw-attestation` BEFORE policy evaluation so authenticated, receipt-bound, fresh
  // hardware evidence (such as ARM64 DIT) can feed into `--policy deployed-execution --require-ct`.
  // Unauthenticated sidecars are informational only and ALWAYS fail closed on any hardware requirement.
  let hwAttestationResult: DeployedAttestationResult | undefined = undefined;
  let hwAttestationAuthenticated: boolean | undefined = undefined;
  let hardwareTimingModeAttested = false;
  if (opts.hwAttestationPath !== undefined && opts.hwAttestationPath !== null) {
    const hwRead = readBoundedRegularFile(opts.hwAttestationPath, "hw-attestation", 256 * 1024);
    if (!hwRead.ok) return fail(hwRead.code, hwRead.message);

    let resolvedKeyring: Readonly<Record<string, string>> | null = opts.hwAttestationKeyring ?? null;
    if (resolvedKeyring === null && opts.hwAttestationKeyringPath !== undefined && opts.hwAttestationKeyringPath !== null) {
      const krRead = readBoundedRegularFile(opts.hwAttestationKeyringPath, "hw-attestation-keyring", 256 * 1024);
      if (!krRead.ok) return fail(krRead.code, krRead.message);
      const parsedKr = parseHwKeyringJson(krRead.text);
      if (!parsedKr.ok) return fail("verify-receipt-hw-keyring-invalid", parsedKr.message);
      resolvedKeyring = parsedKr.keys;
    }

    const expectedArch: DeployedArch | null =
      target === "linux-x86_64" ? "x86_64" : target === "linux-aarch64" ? "aarch64" : null;
    if (expectedArch === null) {
      return fail(
        "verify-receipt-hw-attestation-arch-mismatch",
        `hw-attestation is unsupported for receipt target '${target}'`,
      );
    }
    const expectedImageHex = subject.image_sha256.replace(/^sha256:/, "");
    const receiptSealSha256 = "sha256:" + createHash("sha256").update(sealVal ?? "", "utf8").digest("hex");
    const deployedCtRequiresHw =
      opts.policy === "deployed-execution" && opts.requireConstantTime === true && expectedArch === "aarch64";
    const anyHwRequirement =
      opts.requireShstk === true ||
      opts.requireIbt === true ||
      opts.requireBti === true ||
      opts.requireDit === true ||
      deployedCtRequiresHw;

    let att: RuntimeHwAttestation;
    if (resolvedKeyring === null) {
      // No verifier-controlled trust anchor: treat sidecar as informational only and fail closed on
      // any hardware requirement.
      if (anyHwRequirement) {
        return {
          ok: false,
          schema: VERIFY_RECEIPT_REPORT_SCHEMA,
          code: "verify-receipt-hw-attestation-unauthenticated",
          message:
            "unauthenticated --hw-attestation sidecar cannot satisfy hardware requirements; provide a verifier-controlled --hw-attestation-keyring with a signed zerolang-hw-attestation-v1 envelope",
          hw_attestation_authenticated: false,
        };
      }
      const parsedPlain = parseRuntimeHwAttestation(hwRead.text);
      if (!parsedPlain.ok) return fail("verify-receipt-hw-attestation-invalid", parsedPlain.message);
      att = parsedPlain.attestation;
      if (att.arch !== expectedArch) {
        return fail(
          "verify-receipt-hw-attestation-arch-mismatch",
          `hw-attestation arch '${att.arch}' does not match receipt target '${target}'`,
        );
      }
      if (att.verified_image_sha256 !== expectedImageHex) {
        return fail(
          "verify-receipt-hw-attestation-image-mismatch",
          `hw-attestation verified_image_sha256 '${att.verified_image_sha256}' does not match receipt image_sha256 '${expectedImageHex}'`,
        );
      }
      hwAttestationAuthenticated = false;
    } else {
      const parsedEnv = parseSignedRuntimeHwAttestation(hwRead.text);
      if (!parsedEnv.ok) {
        return {
          ok: false,
          schema: VERIFY_RECEIPT_REPORT_SCHEMA,
          code: parsedEnv.code,
          message: parsedEnv.message,
          hw_attestation_authenticated: false,
        };
      }
      const sigRes = verifySignedRuntimeHwAttestation(parsedEnv.envelope, {
        trusted_keys: resolvedKeyring,
        expected_statement_id: statementId,
        expected_receipt_seal_sha256: receiptSealSha256,
        expected_arch: expectedArch,
        expected_image_sha256_hex: expectedImageHex,
        clock_utc: opts.hwAttestationClockUtc,
      });
      if (!sigRes.ok) {
        return {
          ok: false,
          schema: VERIFY_RECEIPT_REPORT_SCHEMA,
          code: "verify-receipt-hw-attestation-unauthenticated",
          message: `signed hardware attestation rejected (${sigRes.code}): ${sigRes.message}`,
          hw_attestation_authenticated: false,
        };
      }
      att = sigRes.attestation;
      hwAttestationAuthenticated = true;
    }

    const allowedProfiles: readonly LoaderProfile[] =
      opts.policy === "deployed-execution"
        ? ["guest_exec", "native_kernel"]
        : ["guest_exec", "emulator", "native_kernel"];
    const hwEval = evaluateDeployedHwAttestation(att, {
      require_shstk: opts.requireShstk === true,
      require_ibt: opts.requireIbt === true,
      require_bti: opts.requireBti === true,
      require_dit: opts.requireDit === true || deployedCtRequiresHw,
      allowed_loader_profiles: allowedProfiles,
    });
    if (!hwEval.ok) {
      return {
        ok: false,
        schema: VERIFY_RECEIPT_REPORT_SCHEMA,
        code: "verify-receipt-hw-attestation-failed",
        message: `hardware attestation failed: ${hwEval.violations.join("; ")}`,
        hw_attestation: hwEval,
        hw_attestation_authenticated: hwAttestationAuthenticated,
      };
    }
    hwAttestationResult = hwEval;
    if (
      hwAttestationAuthenticated === true &&
      expectedArch === "aarch64" &&
      hwEval.live_enforcements.dit_enforced === true
    ) {
      hardwareTimingModeAttested = true;
    }
  }

  let policyDecision: AssurancePolicyDecision | undefined = undefined;
  if (opts.policy !== undefined && opts.policy !== null) {
    if (!isDeployablePolicyId(opts.policy)) {
      return fail(
        "verify-receipt-invalid-policy",
        `--policy must be one of local-replay, conditional-release, deployed-execution; got '${String(opts.policy)}'`,
      );
    }
    const secondarySolver = asString(objGet(root, "secondary_solver"));
    const secondarySolverBinSha = asString(objGet(root, "secondary_solver_binary_sha256"));
    const compiledSolverPinVerified =
      solverProvenance === "compiled_pin" &&
      solverTrusted &&
      isCompiledReleaseSolverPinVerified(solver, solverBinSha, secondarySolver, secondarySolverBinSha);
    const decision = evaluateProofReceiptPolicy(opts.policy, recRead.text, {
      evaluatorKey,
      compiledSolverPinVerified,
      rodataVerified: true,
      requireFunctional: opts.requireFunctional === true,
      requireConstantTime: opts.requireConstantTime === true,
      requireSecretErasure: opts.requireSecretErasure === true,
      hardwareTimingModeAttested,
    });
    if (!decision.ok) {
      const reasons = decision.failures
        .map((f) => `${f.code}(${f.axis}): ${f.detail}`)
        .join("; ");
      const failRes: VerifyReceiptResult = {
        ok: false,
        schema: VERIFY_RECEIPT_REPORT_SCHEMA,
        code: "verify-receipt-policy-failed",
        message: `receipt failed assurance policy '${opts.policy}': ${reasons}`,
        policy_decision: decision,
      };
      if (hwAttestationResult !== undefined) {
        failRes.hw_attestation = hwAttestationResult;
      }
      if (hwAttestationAuthenticated !== undefined) {
        failRes.hw_attestation_authenticated = hwAttestationAuthenticated;
      }
      return failRes;
    }
    policyDecision = decision;
  }

  const okResult: VerifyReceiptResult = {
    ok: true,
    schema: VERIFY_RECEIPT_REPORT_SCHEMA,
    code: "ok",
    target,
    verdict,
    profile,
    solver,
    solver_version: solverVersion,
    solver_trusted: solverTrusted,
    code_sha256: codeSha,
    image_sha256: subject.image_sha256,
    spec_sha256: specSha,
    contract_sha256: contractSha,
    hints_sha256: hintsSha,
    bindings_sha256: verifiedBindingsSha,
    vc_set_sha256: vcSetSha,
    solved_query_set_sha256: solvedQuerySetSha,
    statement_id: statementId,
    seal_verified: true,
  };
  if (policyDecision !== undefined) {
    okResult.policy_decision = policyDecision;
  }
  if (hwAttestationResult !== undefined) {
    okResult.hw_attestation = hwAttestationResult;
  }
  if (hwAttestationAuthenticated !== undefined) {
    okResult.hw_attestation_authenticated = hwAttestationAuthenticated;
  }
  return okResult;
}

export type CalleeReceiptCompositionOptions = {
  receiptPath: string;
  keyPath: string | null;
  expectedTarget: string;
  expectedLowering: string;
  expectedIrSchema: string | null;
  expectedAbiId: string | null;
  expectedResolvedBindings?: ProofResolvedBindings | null;
  expectedSpecSha256: string;
  expectedHintsSha256: string | null;
  expectedContractSha256: string | null;
  expectedRodataSha256: string | null;
  expectedWasmFuncIndex: number | null;
  /** For Wasm targets: exact expected module `code_sha256`. For native targets: pass `null` and supply `resolveNativeLiveBytes`. */
  expectedCodeSha256: string | null;
  resolveNativeLiveBytes?: (sliceLength: number) =>
    | { ok: true; bytes: readonly number[] }
    | { ok: false; code: string; message: string };
  callerIsConditional: boolean;
  requireTrustedSolver: boolean;
  crosscheckSolver: boolean;
  expectedFpModel: "refuse" | "opaque-bv" | "ieee";
  calleeSpecUsesFp: boolean;
};

export type CalleeReceiptCompositionResult =
  | {
      ok: true;
      verdict: string;
      codeSha256: string;
      imageSha256: string;
      sliceOffset: number;
      elfSymbolVaddr: number | null;
      receiptSha256: string;
      sliceLength: number;
      liveBytes: readonly number[] | null;
      assumptionLedger: ProofAssumptionEntry[];
      assumedCallees: ProofAssumedCalleeSeal[];
      fpEnv: ProofFpEnvSeal | null;
      callerStackWindow: ProofCallerStackWindowSeal | null;
    }
  | { ok: false; code: string; message: string };

function isCompatibleNativeAbi(receiptAbi: string, expectedAbi: string, target: string): boolean {
  if (receiptAbi === expectedAbi) return true;
  if (target === "linux-x86_64") {
    const isSysvFamily = (a: string): boolean => a === "sysv" || profileById(a) !== null;
    return isSysvFamily(receiptAbi) && isSysvFamily(expectedAbi);
  }
  if (target === "linux-aarch64") {
    const isAapcsFamily = (a: string): boolean => a === "aapcs64" || arm64ProfileById(a) !== null;
    return isAapcsFamily(receiptAbi) && isAapcsFamily(expectedAbi);
  }
  return false;
}

/**
 * Strictly verifies a sealed `zerolang-proof-receipt-v2` file for modular callee composition
 * (Hoare 1969 / Boogie). Fails closed unless the receipt's HMAC-SHA256 seal, exact live
 * `code_sha256`, target/ABI/contract/spec/hints/rodata digests, verifier/semantics version
 * fingerprint (`schema`, `lowering`, `ir_schema`), solver trust/crosscheck/FP policy, and
 * conditional-proof isolation all match, and returns the callee's `assumption_ledger` for
 * mandatory propagation into the caller's receipt.
 */
export function verifyCalleeReceiptForComposition(
  opts: CalleeReceiptCompositionOptions,
): CalleeReceiptCompositionResult {
  const recRead = readBoundedRegularFile(opts.receiptPath, "callee receipt");
  if (!recRead.ok) return { ok: false, code: "prove-callee-receipt-invalid", message: recRead.message };

  const parsed = parseJson(recRead.text);
  if (!parsed.ok) {
    return { ok: false, code: "prove-callee-receipt-invalid", message: `callee receipt JSON invalid: ${parsed.message}` };
  }
  const root = asObj(parsed.value);
  if (root === null) {
    return { ok: false, code: "prove-callee-receipt-invalid", message: "callee receipt root must be a JSON object" };
  }

  const schema = asString(objGet(root, "schema"));
  if (schema !== PROOF_RECEIPT_SCHEMA) {
    return {
      ok: false,
      code: "prove-callee-receipt-invalid",
      message: `callee receipt schema must be '${PROOF_RECEIPT_SCHEMA}', got '${schema ?? "(missing)"}'`,
    };
  }

  const lowering = asString(objGet(root, "lowering"));
  const rawIrSchema = objGet(root, "ir_schema");
  const irSchema = rawIrSchema === null || rawIrSchema.kind === "null" ? null : asString(rawIrSchema);
  if (lowering !== opts.expectedLowering || irSchema !== opts.expectedIrSchema) {
    return {
      ok: false,
      code: "prove-callee-receipt-version-mismatch",
      message: `callee receipt semantics fingerprint (${lowering ?? "(missing)"}/${irSchema ?? "null"}) does not match caller (${opts.expectedLowering}/${opts.expectedIrSchema ?? "null"})`,
    };
  }

  const target = asString(objGet(root, "target"));
  if (target !== opts.expectedTarget) {
    return {
      ok: false,
      code: "prove-callee-receipt-mismatch",
      message: `callee receipt target '${target ?? "(missing)"}' does not match caller target '${opts.expectedTarget}'`,
    };
  }

  const proofMode = asString(objGet(root, "proof_mode"));
  if (proofMode !== "full" && proofMode !== "functional" && proofMode !== "functional+side-channel") {
    return {
      ok: false,
      code: "prove-callee-receipt-invalid",
      message: `callee receipt proof_mode '${proofMode ?? "(missing)"}' does not carry a functional correctness proof`,
    };
  }

  const profile = asString(objGet(root, "profile"));
  if (profile === null || profile.length === 0 || profile === "smt-only") {
    return {
      ok: false,
      code: "prove-callee-receipt-invalid",
      message: `callee receipt profile '${profile ?? "(missing)"}' is refused (must not be smt-only)`,
    };
  }

  // Verify native profile validity (sealed `abi` and `resolved_bindings` are enforced post-HMAC below).
  if (opts.expectedTarget === "linux-x86_64" || opts.expectedTarget === "linux-aarch64") {
    const profObj = opts.expectedTarget === "linux-aarch64" ? arm64ProfileById(profile) : profileById(profile);
    if (profObj === null) {
      return {
        ok: false,
        code: "prove-callee-receipt-mismatch",
        message: `callee receipt profile '${profile}' is unknown for target '${opts.expectedTarget}'`,
      };
    }
    if (opts.expectedAbiId !== null) {
      const symKeys = ["elf_symbol", "pe_symbol", "macho_symbol"] as const;
      for (let i = 0; i < symKeys.length; i++) {
        const symObj = asObj(objGet(root, symKeys[i] as string));
        if (symObj !== null) {
          const symAbi = asString(objGet(symObj, "abi"));
          if (symAbi !== null && symAbi.length > 0 && !isCompatibleNativeAbi(symAbi, opts.expectedAbiId, opts.expectedTarget)) {
            return {
              ok: false,
              code: "prove-callee-receipt-mismatch",
              message: `callee receipt container symbol ABI '${symAbi}' is incompatible with caller ABI '${opts.expectedAbiId}'`,
            };
          }
        }
      }
    }
  }

  const okVal = asBool(objGet(root, "ok"));
  const verdict = asString(objGet(root, "verdict"));
  const concurrencyModel = asString(objGet(root, "concurrency_model"));
  const parsedAssumed = parseAssumedCalleesFromReceipt(root);
  if (!parsedAssumed.ok) {
    return { ok: false, code: "prove-callee-receipt-invalid", message: parsedAssumed.message };
  }
  const assumedCallees = parsedAssumed.callees ?? [];
  const hasAssumed = assumedCallees.length > 0;
  const isConcurrencyConditional = isConditionalConcurrencyModel(concurrencyModel);
  const isConditional = verdict === "CONDITIONAL_PROVED" || isConcurrencyConditional || hasAssumed;

  if (isConditional) {
    if (okVal !== true || verdict !== "CONDITIONAL_PROVED") {
      return {
        ok: false,
        code: "prove-callee-receipt-invalid",
        message: "conditional callee receipt must have ok=true and verdict=CONDITIONAL_PROVED",
      };
    }
    const condCheck = refuseConditionalCalleeInUnconditionalCaller(verdict, opts.callerIsConditional);
    if (!condCheck.ok) {
      return { ok: false, code: condCheck.code, message: condCheck.message };
    }
  } else if (okVal !== true || (verdict !== "PROVED" && verdict !== "FUNCTIONAL_PROVED")) {
    return {
      ok: false,
      code: "prove-callee-receipt-invalid",
      message: `callee receipt verdict is not PROVED (ok=${String(okVal)}, verdict=${verdict ?? "(missing)"})`,
    };
  }

  const solver = asString(objGet(root, "solver"));
  const solverMode = asString(objGet(root, "solver_mode"));
  if (
    solver === null ||
    solverMode === null ||
    solver === "none" ||
    solverMode === "none" ||
    (solver !== "z3" && solver !== "bitwuzla" && solver !== "cvc5" && solver !== "portfolio") ||
    (solverMode !== "single" && solverMode !== "portfolio")
  ) {
    return {
      ok: false,
      code: "prove-callee-receipt-solver-policy",
      message: `callee receipt has invalid solver '${solver ?? "(missing)"}' (mode '${solverMode ?? "(missing)"}')`,
    };
  }

  const solverTrusted = asBool(objGet(root, "solver_trusted")) === true;
  const solverBinSha = asString(objGet(root, "solver_binary_sha256"));
  if (opts.requireTrustedSolver && (!solverTrusted || solverBinSha === null || !/^sha256:[0-9a-f]{64}$/.test(solverBinSha))) {
    return {
      ok: false,
      code: "prove-callee-receipt-solver-policy",
      message: "callee receipt does not satisfy caller's --require-trusted-solver policy",
    };
  }

  const vcCheck = checkCompleteVcs(root);
  if (!vcCheck.ok) {
    return {
      ok: false,
      code: "prove-callee-receipt-invalid",
      message: `callee receipt VCs failed completeness check: ${vcCheck.reason}`,
    };
  }
  const redCheck = checkNoRejectedReductions(root);
  if (!redCheck.ok) {
    return { ok: false, code: "prove-callee-receipt-invalid", message: redCheck.message };
  }

  const codeSha = asString(objGet(root, "code_sha256"));
  const specSha = asString(objGet(root, "spec_sha256"));
  const vcSetSha = asString(objGet(root, "vc_set_sha256"));
  const solvedQuerySetSha = asString(objGet(root, "solved_query_set_sha256"));
  const contractSha = asString(objGet(root, "contract_sha256"));
  const hintsSha = asString(objGet(root, "hints_sha256"));
  const rodataSha = asString(objGet(root, "rodata_sha256"));
  if (
    codeSha === null ||
    specSha === null ||
    vcSetSha === null ||
    solvedQuerySetSha === null ||
    !/^sha256:[0-9a-f]{64}$/.test(codeSha) ||
    !/^sha256:[0-9a-f]{64}$/.test(specSha) ||
    !/^sha256:[0-9a-f]{64}$/.test(vcSetSha) ||
    !/^sha256:[0-9a-f]{64}$/.test(solvedQuerySetSha)
  ) {
    return { ok: false, code: "prove-callee-receipt-invalid", message: "callee receipt is missing required SHA-256 digests" };
  }

  const subject = extractProofSubject(root);
  if (subject === null) {
    return { ok: false, code: "prove-callee-receipt-invalid", message: "callee receipt is missing valid subject attestation" };
  }
  if (subject.fragment_exits.length > 0) {
    return {
      ok: false,
      code: "prove-callee-receipt-invalid",
      message: "partial-fragment receipt (non-empty fragment_exits) cannot be composed as a returning callee",
    };
  }
  const pathCoverage = extractPathCoverage(root);
  if (pathCoverage === null) {
    return { ok: false, code: "prove-callee-receipt-invalid", message: "callee receipt is missing valid path_coverage" };
  }
  const sideChannel = parseSideChannelFromReceipt(objGet(root, "side_channel"));
  if (sideChannel === null) {
    return { ok: false, code: "prove-callee-receipt-invalid", message: "callee receipt is missing valid side_channel block" };
  }
  const threadsSeal = parseThreadsSealFromReceipt(root);
  const parsedLedger = parseAssumptionLedgerFromReceipt(root);
  if (!parsedLedger.ok || parsedLedger.ledger === null || parsedLedger.ledger.length === 0) {
    return {
      ok: false,
      code: "prove-callee-receipt-invalid",
      message: parsedLedger.ok ? "callee receipt is missing sealed assumption_ledger" : parsedLedger.message,
    };
  }
  const assumptionLedger = parsedLedger.ledger;
  const parsedProv = parseSolverProvenanceFromReceipt(root);
  if (!parsedProv.ok) {
    return { ok: false, code: "prove-callee-receipt-invalid", message: parsedProv.message };
  }
  const parsedCc = parseCrosscheckFromReceipt(root);
  if (!parsedCc.ok) {
    return { ok: false, code: "prove-callee-receipt-invalid", message: parsedCc.message };
  }
  const parsedAbi = parseNativeAbiAndBindingsFromReceipt(root);
  if (!parsedAbi.ok) {
    return { ok: false, code: "prove-callee-receipt-invalid", message: parsedAbi.message };
  }
  const parsedCallerPremises = parseCallerPremisesFromReceipt(root);
  if (!parsedCallerPremises.ok) {
    return { ok: false, code: "prove-callee-receipt-invalid", message: parsedCallerPremises.message };
  }

  // Verify HMAC-SHA256 evaluator seal BEFORE trusting any field (including crosscheck, abi, and resolved_bindings).
  let evaluatorKey: string | null = null;
  if (opts.keyPath !== null) {
    const kRead = readBoundedRegularFile(opts.keyPath, "callee receipt key", 4096);
    if (!kRead.ok) return { ok: false, code: "prove-callee-receipt-bad-seal", message: kRead.message };
    const trimmed = kRead.text.trim();
    if (trimmed.length === 0) {
      return { ok: false, code: "prove-callee-receipt-bad-seal", message: "callee receipt evaluator key file is empty" };
    }
    evaluatorKey = trimmed;
  } else {
    evaluatorKey = readEvaluatorKey();
  }
  if (evaluatorKey === null) {
    return {
      ok: false,
      code: "prove-callee-receipt-bad-seal",
      message: "no evaluator key available to verify callee receipt HMAC-SHA256 seal",
    };
  }
  const sealVal = asString(objGet(root, "seal"));
  const bindingsSha = asString(objGet(root, "bindings_sha256"));
  const sealPayload = buildProofSealPayload({
    schema,
    lowering,
    ir_schema: irSchema,
    ok: okVal,
    verdict,
    target,
    proof_mode: proofMode,
    profile,
    abi: parsedAbi.abi,
    resolved_bindings: parsedAbi.resolvedBindings,
    fp_env: parsedAbi.fpEnv,
    caller_stack_window: parsedAbi.callerStackWindow,
    code_sha256: codeSha,
    code_va: asNum(objGet(root, "code_va")),
    rodata_va: asNum(objGet(root, "rodata_va")),
    rodata_bytes: asNum(objGet(root, "rodata_bytes")),
    rodata_pie: asBool(objGet(root, "rodata_pie")),
    rodata_sha256: rodataSha,
    contract_sha256: contractSha,
    spec_sha256: specSha,
    hints_sha256: hintsSha,
    bindings_sha256: bindingsSha,
    vc_set_sha256: vcSetSha,
    solved_query_set_sha256: solvedQuerySetSha,
    solver,
    solver_version: asString(objGet(root, "solver_version")),
    solver_mode: solverMode,
    solver_binary_sha256: solverBinSha,
    solver_trusted: solverTrusted,
    rlimit: asNum(objGet(root, "rlimit")),
    side_channel: sideChannel,
    subject,
    path_coverage: pathCoverage,
    threads: threadsSeal,
    assumed_callees: parsedAssumed.callees,
    caller_premises: parsedCallerPremises.premises,
    assumption_ledger: assumptionLedger,
    solver_provenance: parsedProv.provenance,
    secondary_solver: parsedCc.secondarySolver,
    secondary_solver_version: parsedCc.secondarySolverVersion,
    crosscheck: parsedCc.crosscheck,
  });
  if (!verifyProofReceiptSeal(sealPayload, sealVal, evaluatorKey)) {
    return {
      ok: false,
      code: "prove-callee-receipt-bad-seal",
      message: "callee receipt HMAC-SHA256 seal verification failed (tampered receipt or wrong evaluator key)",
    };
  }

  // Enforce sealed native ABI, resolved argument/return bindings, FP-environment dependence,
  // and caller-stack window strictly after HMAC verification.
  if (opts.expectedTarget === "linux-x86_64" || opts.expectedTarget === "linux-aarch64") {
    if (parsedAbi.abi === null) {
      return {
        ok: false,
        code: "prove-callee-receipt-mismatch",
        message: "native callee receipt must bind an explicit sealed 'abi' field",
      };
    }
    if (opts.expectedAbiId !== null && !isCompatibleNativeAbi(parsedAbi.abi, opts.expectedAbiId, opts.expectedTarget)) {
      return {
        ok: false,
        code: "prove-callee-receipt-mismatch",
        message: `callee receipt sealed ABI '${parsedAbi.abi}' is incompatible with caller ABI '${opts.expectedAbiId}'`,
      };
    }
    if (parsedAbi.resolvedBindings === null) {
      return {
        ok: false,
        code: "prove-callee-receipt-mismatch",
        message: "native callee receipt must bind explicit sealed 'resolved_bindings'",
      };
    }
    if (opts.expectedResolvedBindings !== undefined && opts.expectedResolvedBindings !== null) {
      const actualCanon = canonicalizeResolvedBindingsJson(parsedAbi.resolvedBindings);
      const expectedCanon = canonicalizeResolvedBindingsJson(opts.expectedResolvedBindings);
      if (actualCanon !== expectedCanon) {
        return {
          ok: false,
          code: "prove-callee-receipt-mismatch",
          message: `callee receipt sealed resolved_bindings (${actualCanon}) do not match caller-expected bindings (${expectedCanon})`,
        };
      }
    }
    if (parsedAbi.fpEnv === null) {
      return {
        ok: false,
        code: "prove-callee-receipt-mismatch",
        message: "native callee receipt must bind an explicit sealed 'fp_env' field",
      };
    }
    if (parsedAbi.callerStackWindow === null) {
      return {
        ok: false,
        code: "prove-callee-receipt-mismatch",
        message: "native callee receipt must bind an explicit sealed 'caller_stack_window' field",
      };
    }
  }

  // Enforce crosscheck policy strictly from seal-authenticated fields.
  if (opts.crosscheckSolver) {
    const cc = parsedCc.crosscheck;
    const secSolver = parsedCc.secondarySolver;
    if (
      cc === null ||
      cc.enabled !== true ||
      cc.disagreed !== 0 ||
      cc.agreed <= 0 ||
      secSolver === null ||
      secSolver === solver
    ) {
      return {
        ok: false,
        code: "prove-callee-receipt-solver-policy",
        message: "callee receipt does not satisfy caller's --crosscheck-solver policy",
      };
    }
  }

  // Verify exact spec / hints / contract / rodata digests.
  if (specSha !== opts.expectedSpecSha256) {
    return {
      ok: false,
      code: "prove-callee-receipt-mismatch",
      message: `callee receipt spec_sha256 (${specSha}) does not match live spec (${opts.expectedSpecSha256})`,
    };
  }
  if (hintsSha !== opts.expectedHintsSha256) {
    return {
      ok: false,
      code: "prove-callee-receipt-mismatch",
      message: `callee receipt hints_sha256 (${hintsSha ?? "null"}) does not match live hints (${opts.expectedHintsSha256 ?? "null"})`,
    };
  }
  if (contractSha !== opts.expectedContractSha256) {
    return {
      ok: false,
      code: "prove-callee-receipt-mismatch",
      message: `callee receipt contract_sha256 (${contractSha ?? "null"}) does not match live contract (${opts.expectedContractSha256 ?? "null"})`,
    };
  }
  if (rodataSha !== null && rodataSha !== opts.expectedRodataSha256) {
    return {
      ok: false,
      code: "prove-callee-receipt-mismatch",
      message: `callee receipt rodata_sha256 (${rodataSha}) does not match caller rodata (${opts.expectedRodataSha256 ?? "null"})`,
    };
  }

  // Enforce FP model compatibility (fail closed under default --fp-model refuse).
  const hasFpEnvLedger = assumptionLedger.some((e) => e.category === "fp_env");
  const hasOpaqueFpLedger = assumptionLedger.some((e) => e.id.indexOf("opaque") >= 0 && e.category === "fp_env");
  if (opts.expectedFpModel === "refuse" && (opts.calleeSpecUsesFp || hasFpEnvLedger)) {
    return {
      ok: false,
      code: "prove-callee-receipt-solver-policy",
      message: "callee receipt relies on floating-point semantics, which is refused under caller --fp-model refuse",
    };
  }
  if (opts.expectedFpModel === "ieee" && hasOpaqueFpLedger) {
    return {
      ok: false,
      code: "prove-callee-receipt-solver-policy",
      message: "callee receipt used opaque-bv FP model and cannot be composed under caller --fp-model ieee",
    };
  }

  // Verify live callee code bytes / wasm function index.
  let liveBytes: readonly number[] | null = null;
  if (opts.expectedWasmFuncIndex !== null) {
    if (subject.wasm_func_index !== opts.expectedWasmFuncIndex) {
      return {
        ok: false,
        code: "prove-callee-receipt-mismatch",
        message: `callee receipt wasm_func_index (${String(subject.wasm_func_index)}) does not match target function ${String(opts.expectedWasmFuncIndex)}`,
      };
    }
    if (opts.expectedCodeSha256 === null || codeSha !== opts.expectedCodeSha256) {
      return {
        ok: false,
        code: "prove-callee-bytes-mismatch",
        message: `callee receipt code_sha256 (${codeSha}) does not match live Wasm module (${opts.expectedCodeSha256 ?? "null"})`,
      };
    }
  } else {
    if (subject.slice_length <= 0) {
      return {
        ok: false,
        code: "prove-callee-receipt-invalid",
        message: "native callee receipt must have positive subject.slice_length",
      };
    }
    if (opts.resolveNativeLiveBytes === undefined) {
      return {
        ok: false,
        code: "prove-callee-receipt-invalid",
        message: "internal error: native callee receipt verification missing live-byte resolver",
      };
    }
    const resolved = opts.resolveNativeLiveBytes(subject.slice_length);
    if (!resolved.ok) return resolved;
    const liveSha = sha256ByteArray(resolved.bytes);
    if (liveSha !== codeSha) {
      return {
        ok: false,
        code: "prove-callee-bytes-mismatch",
        message: `callee receipt code_sha256 (${codeSha}) does not match live callee bytes (${liveSha})`,
      };
    }
    liveBytes = resolved.bytes;
  }

  const elfSymObj = asObj(objGet(root, "elf_symbol"));
  const elfSymbolVaddr = elfSymObj !== null ? asNum(objGet(elfSymObj, "vaddr")) : null;

  return {
    ok: true,
    verdict,
    codeSha256: codeSha,
    imageSha256: subject.image_sha256,
    sliceOffset: subject.slice_offset,
    elfSymbolVaddr,
    receiptSha256: recRead.sha256,
    sliceLength: subject.slice_length,
    liveBytes,
    assumptionLedger,
    assumedCallees,
    fpEnv: parsedAbi.fpEnv,
    callerStackWindow: parsedAbi.callerStackWindow,
  };
}
