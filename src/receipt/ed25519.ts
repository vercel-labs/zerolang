/**
 * Ed25519 CI attestation signer and verifier (`zerolang-ci-attestation-v1`).
 *
 * Signs the canonical tuple `(image_sha256, evidence_sha256, statement_id)` with
 * explicit domain separation and provenance labeling (`ci_signed_unreplayed` until
 * independent proof replay lands).
 *
 * Plain erasable TypeScript for Node 24 and `scriptc --strict`.
 */
import { createHash, generateKeyPairSync, sign, verify } from "node:crypto";

export const CI_ATTESTATION_SCHEMA = "zerolang-ci-attestation-v1";
export const CI_ATTESTATION_PROVENANCE = "ci_signed_unreplayed";

export type CiAttestationProvenance = "ci_signed_unreplayed" | "ci_signed_replayed";

export type CiAttestationPayload = {
  readonly schema: typeof CI_ATTESTATION_SCHEMA;
  readonly provenance: CiAttestationProvenance;
  readonly signer_key_id: string;
  readonly image_sha256: string;
  readonly evidence_sha256: string;
  readonly statement_id: string;
  readonly signed_at_utc: string;
};

export type SignedCiAttestation = CiAttestationPayload & {
  readonly algorithm: "ed25519";
  readonly signature_base64: string;
};

export type Ed25519KeyPairPem = {
  readonly publicKeyPem: string;
  readonly privateKeyPem: string;
  readonly keyId: string;
};

export type CiAttestationVerifyResult =
  | { readonly ok: true; readonly provenance: CiAttestationProvenance; readonly signer_key_id: string }
  | { readonly ok: false; readonly code: string; readonly message: string };

function isSha256Digest(s: string): boolean {
  return /^sha256:[0-9a-f]{64}$/.test(s);
}

/** Generates a fresh Ed25519 keypair in SPKI/PKCS8 PEM format with a deterministic SHA-256 key ID. */
export function generateEd25519KeyPairPem(): Ed25519KeyPairPem {
  const kp = generateKeyPairSync("ed25519", {
    publicKeyEncoding: { type: "spki", format: "pem" },
    privateKeyEncoding: { type: "pkcs8", format: "pem" },
  });
  const keyId = "sha256:" + createHash("sha256").update(kp.publicKey, "utf8").digest("hex").slice(0, 16);
  return {
    publicKeyPem: kp.publicKey,
    privateKeyPem: kp.privateKey,
    keyId,
  };
}

/** Domain-separated canonical byte payload signed by Ed25519. */
export function canonicalCiAttestationMessage(payload: CiAttestationPayload): Buffer {
  const q = (s: string): string => JSON.stringify(s);
  const body =
    CI_ATTESTATION_SCHEMA + "\n" +
    "{" +
    '"schema":' + q(payload.schema) + "," +
    '"provenance":' + q(payload.provenance) + "," +
    '"signer_key_id":' + q(payload.signer_key_id) + "," +
    '"image_sha256":' + q(payload.image_sha256) + "," +
    '"evidence_sha256":' + q(payload.evidence_sha256) + "," +
    '"statement_id":' + q(payload.statement_id) + "," +
    '"signed_at_utc":' + q(payload.signed_at_utc) +
    "}";
  return Buffer.from(body, "utf8");
}

function validatePayloadFields(payload: CiAttestationPayload): string | null {
  if (payload === null || typeof payload !== "object") {
    return "attestation must be an object";
  }
  if (payload.schema !== CI_ATTESTATION_SCHEMA) {
    return `unsupported schema '${String(payload.schema)}'`;
  }
  if (payload.provenance !== "ci_signed_unreplayed" && payload.provenance !== "ci_signed_replayed") {
    return `invalid provenance '${String(payload.provenance)}'`;
  }
  if (typeof payload.signer_key_id !== "string" || payload.signer_key_id.length === 0) {
    return "signer_key_id must be a non-empty string";
  }
  if (typeof payload.image_sha256 !== "string" || !isSha256Digest(payload.image_sha256)) {
    return "image_sha256 must be sha256:<64 hex>";
  }
  if (typeof payload.evidence_sha256 !== "string" || !isSha256Digest(payload.evidence_sha256)) {
    return "evidence_sha256 must be sha256:<64 hex>";
  }
  if (typeof payload.statement_id !== "string" || !isSha256Digest(payload.statement_id)) {
    return "statement_id must be sha256:<64 hex>";
  }
  if (typeof payload.signed_at_utc !== "string" || payload.signed_at_utc.length === 0) {
    return "signed_at_utc must be a non-empty string";
  }
  return null;
}

/** Signs a validated CI attestation payload with an Ed25519 PKCS#8 private key PEM. */
export function signCiAttestation(
  payload: CiAttestationPayload,
  privateKeyPem: string,
): SignedCiAttestation {
  const err = validatePayloadFields(payload);
  if (err !== null) {
    throw new Error(`signCiAttestation: ${err}`);
  }
  const msg = canonicalCiAttestationMessage(payload);
  const sigBuf = sign(null, msg, privateKeyPem);
  return {
    schema: payload.schema,
    provenance: payload.provenance,
    signer_key_id: payload.signer_key_id,
    image_sha256: payload.image_sha256,
    evidence_sha256: payload.evidence_sha256,
    statement_id: payload.statement_id,
    signed_at_utc: payload.signed_at_utc,
    algorithm: "ed25519",
    signature_base64: sigBuf.toString("base64"),
  };
}

/** Verifies a signed CI attestation against an Ed25519 SPKI public key PEM. Fails closed on any error. */
export function verifyCiAttestation(
  attestation: SignedCiAttestation,
  publicKeyPem: string,
): CiAttestationVerifyResult {
  if (attestation === null || typeof attestation !== "object") {
    return { ok: false, code: "attestation-invalid-payload", message: "attestation must be an object" };
  }
  if (attestation.algorithm !== "ed25519") {
    return { ok: false, code: "attestation-bad-algorithm", message: "algorithm must be ed25519" };
  }
  const err = validatePayloadFields(attestation);
  if (err !== null) {
    return { ok: false, code: "attestation-invalid-payload", message: err };
  }
  if (
    typeof attestation.signature_base64 !== "string" ||
    !/^[A-Za-z0-9+/]+=*$/.test(attestation.signature_base64) ||
    attestation.signature_base64.length < 64
  ) {
    return { ok: false, code: "attestation-bad-signature", message: "malformed base64 signature" };
  }
  if (typeof publicKeyPem !== "string" || publicKeyPem.length === 0) {
    return { ok: false, code: "attestation-verify-error", message: "publicKeyPem must be a non-empty string" };
  }
  let sigBytes: Buffer;
  try {
    sigBytes = Buffer.from(attestation.signature_base64, "base64");
  } catch {
    return { ok: false, code: "attestation-bad-signature", message: "failed to decode base64 signature" };
  }
  if (sigBytes.length !== 64) {
    return { ok: false, code: "attestation-bad-signature", message: "Ed25519 signature must be 64 bytes" };
  }
  try {
    const msg = canonicalCiAttestationMessage(attestation);
    const valid = verify(null, msg, publicKeyPem, sigBytes);
    if (!valid) {
      return { ok: false, code: "attestation-signature-mismatch", message: "Ed25519 signature verification failed" };
    }
    return { ok: true, provenance: attestation.provenance, signer_key_id: attestation.signer_key_id };
  } catch {
    return { ok: false, code: "attestation-verify-error", message: "Ed25519 public key or signature verification failed" };
  }
}
