/**
 * Per-run hardware attestation & deployed-execution helper-buffer parity evaluator (`P3.2` / `A2-08`, `A2-07`).
 *
 * Enforces two strict deployed-execution invariants:
 *   1. Immutable helper-buffer digest parity: `mapped_buffer_sha256 === verified_image_sha256`,
 *      zero W^X pages (`wx_pages_present === false`), and active guard pages (`guard_pages_mapped === true`)
 *      across explicit loader profiles (`guest_exec`, `emulator`, `native_kernel`).
 *   2. Separate per-process hardware enforcement attestations: reports `shstk_enforced`,
 *      `ibt_enforced`, `bti_enforced`, and `dit_enforced` individually and NEVER upgrades
 *      static `cet_marker_present` into live runtime SHSTK/IBT enforcement (`A2-08`).
 */

import { sign, verify } from "node:crypto";

export type DeployedArch = "x86_64" | "aarch64";

export type LoaderProfile = "guest_exec" | "emulator" | "native_kernel";

export type RuntimeHwAttestation = {
  readonly arch: DeployedArch;
  readonly loader_profile: LoaderProfile;
  readonly verified_image_sha256: string;
  readonly mapped_buffer_sha256: string;
  readonly guard_pages_mapped: boolean;
  readonly wx_pages_present: boolean;
  /** Static ELF NOTE marker — informational only, NEVER treated as live enforcement. */
  readonly cet_marker_present: boolean;
  readonly shstk_enforced: boolean;
  readonly ibt_enforced: boolean;
  readonly bti_enforced: boolean;
  readonly dit_enforced: boolean;
};

export type DeployedExecutionPolicy = {
  readonly require_shstk: boolean;
  readonly require_ibt: boolean;
  readonly require_bti: boolean;
  readonly require_dit: boolean;
  readonly allowed_loader_profiles: readonly LoaderProfile[];
};

export type DeployedAttestationResult = {
  readonly ok: boolean;
  readonly violations: readonly string[];
  readonly live_enforcements: {
    readonly shstk_enforced: boolean;
    readonly ibt_enforced: boolean;
    readonly bti_enforced: boolean;
    readonly dit_enforced: boolean;
  };
};

const HEX64_RE = /^[0-9a-f]{64}$/;

export function evaluateDeployedHwAttestation(
  att: RuntimeHwAttestation,
  policy: DeployedExecutionPolicy,
): DeployedAttestationResult {
  const violations: string[] = [];

  if (!HEX64_RE.test(att.verified_image_sha256)) {
    violations.push("verified_image_sha256 is not a 64-char lowercase hex SHA-256");
  }
  if (!HEX64_RE.test(att.mapped_buffer_sha256)) {
    violations.push("mapped_buffer_sha256 is not a 64-char lowercase hex SHA-256");
  }
  if (
    HEX64_RE.test(att.verified_image_sha256) &&
    HEX64_RE.test(att.mapped_buffer_sha256) &&
    att.mapped_buffer_sha256 !== att.verified_image_sha256
  ) {
    violations.push("mapped_buffer_sha256 does not match verified_image_sha256 (post-verify tamper)");
  }

  if (!policy.allowed_loader_profiles.includes(att.loader_profile)) {
    violations.push(`loader_profile '${att.loader_profile}' is not permitted by deployed policy`);
  }
  if (!att.guard_pages_mapped) {
    violations.push("guard_pages_mapped is false");
  }
  if (att.wx_pages_present) {
    violations.push("wx_pages_present is true (W^X violated)");
  }

  const isLiveHardwareProfile = att.loader_profile !== "emulator";
  const liveShstk = isLiveHardwareProfile && att.arch === "x86_64" && att.shstk_enforced;
  const liveIbt = isLiveHardwareProfile && att.arch === "x86_64" && att.ibt_enforced;
  const liveBti = isLiveHardwareProfile && att.arch === "aarch64" && att.bti_enforced;
  const liveDit = isLiveHardwareProfile && att.arch === "aarch64" && att.dit_enforced;

  if (att.arch === "x86_64") {
    if (policy.require_shstk && !liveShstk) {
      violations.push("x86_64 shstk_enforced is false (static cet_marker_present or emulator is insufficient)");
    }
    if (policy.require_ibt && !liveIbt) {
      violations.push("x86_64 ibt_enforced is false (static cet_marker_present or emulator is insufficient)");
    }
    if (policy.require_bti) {
      violations.push("policy requires arm64 bti_enforced on x86_64 target");
    }
    if (policy.require_dit) {
      violations.push("policy requires arm64 dit_enforced on x86_64 target");
    }
  } else if (att.arch === "aarch64") {
    if (policy.require_bti && !liveBti) {
      violations.push("aarch64 bti_enforced is false");
    }
    if (policy.require_dit && !liveDit) {
      violations.push("aarch64 dit_enforced is false");
    }
    if (policy.require_shstk) {
      violations.push("policy requires x86_64 shstk_enforced on aarch64 target");
    }
    if (policy.require_ibt) {
      violations.push("policy requires x86_64 ibt_enforced on aarch64 target");
    }
  } else {
    violations.push(`unsupported arch '${String(att.arch)}'`);
  }

  return {
    ok: violations.length === 0,
    violations,
    live_enforcements: {
      shstk_enforced: liveShstk,
      ibt_enforced: liveIbt,
      bti_enforced: liveBti,
      dit_enforced: liveDit,
    },
  };
}

export const SIGNED_HW_ATTESTATION_SCHEMA = "zerolang-hw-attestation-v1";
export const MAX_HW_ATTESTATION_TTL_MS = 24 * 60 * 60 * 1000;

export type SignedRuntimeHwAttestationPayload = {
  readonly schema: typeof SIGNED_HW_ATTESTATION_SCHEMA;
  readonly signer_key_id: string;
  readonly statement_id: string;
  readonly receipt_seal_sha256: string;
  readonly issued_utc: string;
  readonly expires_utc: string;
  readonly attestation: RuntimeHwAttestation;
};

export type SignedRuntimeHwAttestation = SignedRuntimeHwAttestationPayload & {
  readonly algorithm: "ed25519";
  readonly signature_base64: string;
};

export type SignedHwAttestationVerifyOptions = {
  readonly trusted_keys: Readonly<Record<string, string>>;
  readonly expected_statement_id: string;
  readonly expected_receipt_seal_sha256: string;
  readonly expected_arch: DeployedArch;
  readonly expected_image_sha256_hex: string;
  readonly clock_utc?: string | null;
};

export type SignedHwAttestationVerifyResult =
  | {
      readonly ok: true;
      readonly signer_key_id: string;
      readonly attestation: RuntimeHwAttestation;
    }
  | {
      readonly ok: false;
      readonly code: string;
      readonly message: string;
    };

function isIsoUtcTimestamp(s: string): boolean {
  return /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,3})?Z$/.test(s);
}

function isSha256Prefixed(s: string): boolean {
  return /^sha256:[0-9a-f]{64}$/.test(s);
}

function lookupTrustedKey(
  trustedKeys: Readonly<Record<string, string>>,
  keyId: string,
): string | null {
  const ids = Object.keys(trustedKeys);
  for (let i = 0; i < ids.length; i++) {
    if (ids[i] === keyId) {
      const pem = trustedKeys[keyId];
      return typeof pem === "string" && pem.length > 0 ? pem : null;
    }
  }
  return null;
}

/** Domain-separated canonical byte payload signed by Ed25519 for hardware attestations. */
export function canonicalSignedHwAttestationMessage(
  payload: SignedRuntimeHwAttestationPayload,
): Buffer {
  const q = (s: string): string => JSON.stringify(s);
  const b = (v: boolean): string => (v ? "true" : "false");
  const a = payload.attestation;
  const body =
    SIGNED_HW_ATTESTATION_SCHEMA + "\n" +
    "{" +
    '"schema":' + q(payload.schema) + "," +
    '"signer_key_id":' + q(payload.signer_key_id) + "," +
    '"statement_id":' + q(payload.statement_id) + "," +
    '"receipt_seal_sha256":' + q(payload.receipt_seal_sha256) + "," +
    '"issued_utc":' + q(payload.issued_utc) + "," +
    '"expires_utc":' + q(payload.expires_utc) + "," +
    '"attestation":{' +
    '"arch":' + q(a.arch) + "," +
    '"loader_profile":' + q(a.loader_profile) + "," +
    '"verified_image_sha256":' + q(a.verified_image_sha256) + "," +
    '"mapped_buffer_sha256":' + q(a.mapped_buffer_sha256) + "," +
    '"guard_pages_mapped":' + b(a.guard_pages_mapped) + "," +
    '"wx_pages_present":' + b(a.wx_pages_present) + "," +
    '"cet_marker_present":' + b(a.cet_marker_present) + "," +
    '"shstk_enforced":' + b(a.shstk_enforced) + "," +
    '"ibt_enforced":' + b(a.ibt_enforced) + "," +
    '"bti_enforced":' + b(a.bti_enforced) + "," +
    '"dit_enforced":' + b(a.dit_enforced) +
    "}" +
    "}";
  return Buffer.from(body, "utf8");
}

/** Signs a hardware attestation payload bound to a specific sealed receipt and proof run. */
export function signRuntimeHwAttestation(
  payload: SignedRuntimeHwAttestationPayload,
  privateKeyPem: string,
): SignedRuntimeHwAttestation {
  if (payload.schema !== SIGNED_HW_ATTESTATION_SCHEMA) {
    throw new Error(`signRuntimeHwAttestation: unsupported schema '${String(payload.schema)}'`);
  }
  if (payload.signer_key_id.length === 0) {
    throw new Error("signRuntimeHwAttestation: signer_key_id must be non-empty");
  }
  if (!isSha256Prefixed(payload.statement_id)) {
    throw new Error("signRuntimeHwAttestation: statement_id must be sha256:<64 hex>");
  }
  if (!isSha256Prefixed(payload.receipt_seal_sha256)) {
    throw new Error("signRuntimeHwAttestation: receipt_seal_sha256 must be sha256:<64 hex>");
  }
  if (!isIsoUtcTimestamp(payload.issued_utc) || !isIsoUtcTimestamp(payload.expires_utc)) {
    throw new Error("signRuntimeHwAttestation: issued_utc and expires_utc must be ISO-8601 UTC timestamps");
  }
  const msg = canonicalSignedHwAttestationMessage(payload);
  const sigBuf = sign(null, msg, privateKeyPem);
  return {
    schema: payload.schema,
    signer_key_id: payload.signer_key_id,
    statement_id: payload.statement_id,
    receipt_seal_sha256: payload.receipt_seal_sha256,
    issued_utc: payload.issued_utc,
    expires_utc: payload.expires_utc,
    attestation: payload.attestation,
    algorithm: "ed25519",
    signature_base64: sigBuf.toString("base64"),
  };
}

/**
 * Verifies an Ed25519-signed hardware attestation envelope against a verifier-controlled
 * trust anchor keyring, strict receipt/statement/image bindings, and a bounded freshness window.
 * Fails closed on any mismatch, tampering, expiration, or untrusted signer.
 */
export function verifySignedRuntimeHwAttestation(
  envelope: SignedRuntimeHwAttestation,
  opts: SignedHwAttestationVerifyOptions,
): SignedHwAttestationVerifyResult {
  if (envelope.schema !== SIGNED_HW_ATTESTATION_SCHEMA) {
    return {
      ok: false,
      code: "hw-attestation-bad-schema",
      message: `expected schema '${SIGNED_HW_ATTESTATION_SCHEMA}', got '${String(envelope.schema)}'`,
    };
  }
  if (envelope.algorithm !== "ed25519") {
    return {
      ok: false,
      code: "hw-attestation-bad-algorithm",
      message: `unsupported signature algorithm '${String(envelope.algorithm)}'`,
    };
  }
  if (envelope.signer_key_id.length === 0) {
    return {
      ok: false,
      code: "hw-attestation-untrusted-signer",
      message: "signer_key_id must be non-empty",
    };
  }
  const pubPem = lookupTrustedKey(opts.trusted_keys, envelope.signer_key_id);
  if (pubPem === null) {
    return {
      ok: false,
      code: "hw-attestation-untrusted-signer",
      message: `signer_key_id '${envelope.signer_key_id}' is not present in verifier-controlled keyring`,
    };
  }
  if (!isSha256Prefixed(envelope.statement_id) || envelope.statement_id !== opts.expected_statement_id) {
    return {
      ok: false,
      code: "hw-attestation-statement-mismatch",
      message: `hw-attestation statement_id '${envelope.statement_id}' does not match receipt statement_id '${opts.expected_statement_id}'`,
    };
  }
  if (
    !isSha256Prefixed(envelope.receipt_seal_sha256) ||
    envelope.receipt_seal_sha256 !== opts.expected_receipt_seal_sha256
  ) {
    return {
      ok: false,
      code: "hw-attestation-receipt-mismatch",
      message: "hw-attestation receipt_seal_sha256 does not match the verified receipt seal",
    };
  }
  if (envelope.attestation.arch !== opts.expected_arch) {
    return {
      ok: false,
      code: "hw-attestation-arch-mismatch",
      message: `hw-attestation arch '${envelope.attestation.arch}' does not match expected '${opts.expected_arch}'`,
    };
  }
  if (envelope.attestation.verified_image_sha256 !== opts.expected_image_sha256_hex) {
    return {
      ok: false,
      code: "hw-attestation-image-mismatch",
      message: `hw-attestation verified_image_sha256 '${envelope.attestation.verified_image_sha256}' does not match receipt image digest`,
    };
  }
  if (!isIsoUtcTimestamp(envelope.issued_utc) || !isIsoUtcTimestamp(envelope.expires_utc)) {
    return {
      ok: false,
      code: "hw-attestation-bad-timestamp",
      message: "hw-attestation issued_utc and expires_utc must be strict ISO-8601 UTC timestamps",
    };
  }
  const issuedMs = Date.parse(envelope.issued_utc);
  const expiresMs = Date.parse(envelope.expires_utc);
  const nowStr = opts.clock_utc !== undefined && opts.clock_utc !== null ? opts.clock_utc : new Date().toISOString();
  if (!isIsoUtcTimestamp(nowStr)) {
    return {
      ok: false,
      code: "hw-attestation-bad-timestamp",
      message: `invalid verification clock_utc '${nowStr}'`,
    };
  }
  const nowMs = Date.parse(nowStr);
  if (!Number.isFinite(issuedMs) || !Number.isFinite(expiresMs) || !Number.isFinite(nowMs)) {
    return {
      ok: false,
      code: "hw-attestation-bad-timestamp",
      message: "hw-attestation timestamp could not be parsed",
    };
  }
  if (expiresMs <= issuedMs || expiresMs - issuedMs > MAX_HW_ATTESTATION_TTL_MS) {
    return {
      ok: false,
      code: "hw-attestation-ttl-exceeded",
      message: `hw-attestation validity window must be > 0 and <= ${String(MAX_HW_ATTESTATION_TTL_MS)}ms`,
    };
  }
  if (nowMs < issuedMs) {
    return {
      ok: false,
      code: "hw-attestation-not-yet-valid",
      message: `hw-attestation issued_utc '${envelope.issued_utc}' is in the future relative to '${nowStr}'`,
    };
  }
  if (nowMs > expiresMs) {
    return {
      ok: false,
      code: "hw-attestation-expired",
      message: `hw-attestation expired at '${envelope.expires_utc}' (clock '${nowStr}')`,
    };
  }
  const sigBuf = Buffer.from(envelope.signature_base64, "base64");
  if (sigBuf.length !== 64 || sigBuf.toString("base64") !== envelope.signature_base64) {
    return {
      ok: false,
      code: "hw-attestation-bad-signature",
      message: "hw-attestation signature_base64 must be canonical 64-byte base64",
    };
  }
  const msg = canonicalSignedHwAttestationMessage({
    schema: envelope.schema,
    signer_key_id: envelope.signer_key_id,
    statement_id: envelope.statement_id,
    receipt_seal_sha256: envelope.receipt_seal_sha256,
    issued_utc: envelope.issued_utc,
    expires_utc: envelope.expires_utc,
    attestation: envelope.attestation,
  });
  try {
    const valid = verify(null, msg, pubPem, sigBuf);
    if (!valid) {
      return {
        ok: false,
        code: "hw-attestation-bad-signature",
        message: "Ed25519 signature verification failed for hw-attestation",
      };
    }
  } catch {
    return {
      ok: false,
      code: "hw-attestation-bad-signature",
      message: "Ed25519 verification threw for hw-attestation",
    };
  }
  return {
    ok: true,
    signer_key_id: envelope.signer_key_id,
    attestation: envelope.attestation,
  };
}
