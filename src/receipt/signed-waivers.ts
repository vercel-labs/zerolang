/**
 * Cryptographically reviewer-signed waiver contract (`P3.1` / `A2-03`).
 *
 * Waivers are NEVER self-signed or trusted from untrusted JSON flags. Every waiver must:
 *   1. Bind exact `(image_sha256, statement_id, range_id, axis, code, reason, reviewer_key_id, expires_utc)`.
 *   2. Verify its Ed25519 signature over a domain-separated canonical message against an
 *      externally supplied trusted reviewer keyring (`trusted_keys: Readonly<Record<string, string>>`).
 *   3. Be unexpired relative to the caller-supplied UTC clock (`now_utc`) with strict calendar-date validation.
 */
import { createPublicKey, sign as cryptoSign, verify as cryptoVerify } from "node:crypto";

export const REVIEWER_WAIVER_SCHEMA = "zerolang-reviewer-waiver-v1";

export type ReviewerWaiverPayload = {
  readonly schema: typeof REVIEWER_WAIVER_SCHEMA;
  readonly image_sha256: string;
  readonly statement_id: string;
  readonly range_id: string;
  readonly axis: string;
  readonly code: string;
  readonly reason: string;
  readonly reviewer_key_id: string;
  readonly expires_utc: string;
};

export type SignedReviewerWaiver = ReviewerWaiverPayload & {
  readonly signature_alg: "ed25519";
  readonly signature_base64: string;
};

export type ReviewerWaiverVerifyResult =
  | { readonly ok: true; readonly reviewer_key_id: string }
  | {
      readonly ok: false;
      readonly code:
        | "waiver-schema-invalid"
        | "waiver-binding-mismatch"
        | "waiver-expired"
        | "waiver-untrusted-key"
        | "waiver-signature-invalid";
      readonly message: string;
    };

const HEX64_RE = /^[0-9a-f]{64}$/;
const ISO_UTC_RE = /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(?:\.\d{1,3})?Z$/;
const BASE64_RE = /^[A-Za-z0-9+/]+={0,2}$/;

function parseStrictIsoUtcMs(ts: string): number | null {
  const m = ISO_UTC_RE.exec(ts);
  if (m === null) return null;
  const ms = Date.parse(ts);
  if (Number.isNaN(ms)) return null;
  const d = new Date(ms);
  const year = Number(m[1]);
  const month = Number(m[2]);
  const day = Number(m[3]);
  const hour = Number(m[4]);
  const minute = Number(m[5]);
  const second = Number(m[6]);
  if (
    d.getUTCFullYear() !== year ||
    d.getUTCMonth() + 1 !== month ||
    d.getUTCDate() !== day ||
    d.getUTCHours() !== hour ||
    d.getUTCMinutes() !== minute ||
    d.getUTCSeconds() !== second
  ) {
    return null;
  }
  return ms;
}

function validatePayloadShape(p: ReviewerWaiverPayload): string | null {
  if (p === null || typeof p !== "object" || Array.isArray(p)) {
    return "waiver payload must be a JSON object";
  }
  if (typeof p.schema !== "string" || p.schema !== REVIEWER_WAIVER_SCHEMA) {
    return "unexpected waiver schema";
  }
  if (typeof p.image_sha256 !== "string" || !HEX64_RE.test(p.image_sha256)) {
    return "image_sha256 must be 64 lowercase hex chars";
  }
  if (typeof p.statement_id !== "string" || !HEX64_RE.test(p.statement_id)) {
    return "statement_id must be 64 lowercase hex chars";
  }
  if (typeof p.range_id !== "string" || p.range_id.trim().length === 0) {
    return "range_id must be a non-empty string";
  }
  if (typeof p.axis !== "string" || p.axis.trim().length === 0) {
    return "axis must be a non-empty string";
  }
  if (typeof p.code !== "string" || p.code.trim().length === 0) {
    return "code must be a non-empty string";
  }
  if (typeof p.reason !== "string" || p.reason.trim().length === 0) {
    return "reason must be a non-empty string";
  }
  if (typeof p.reviewer_key_id !== "string" || p.reviewer_key_id.trim().length === 0) {
    return "reviewer_key_id must be a non-empty string";
  }
  if (typeof p.expires_utc !== "string" || parseStrictIsoUtcMs(p.expires_utc) === null) {
    return "expires_utc must be a valid calendar ISO-8601 UTC timestamp";
  }
  return null;
}

export function canonicalReviewerWaiverMessage(payload: ReviewerWaiverPayload): Buffer {
  const err = validatePayloadShape(payload);
  if (err !== null) {
    throw new Error(`invalid reviewer waiver payload: ${err}`);
  }
  const canonical = JSON.stringify({
    schema: payload.schema,
    image_sha256: payload.image_sha256,
    statement_id: payload.statement_id,
    range_id: payload.range_id,
    axis: payload.axis,
    code: payload.code,
    reason: payload.reason,
    reviewer_key_id: payload.reviewer_key_id,
    expires_utc: payload.expires_utc,
  });
  return Buffer.from(`${REVIEWER_WAIVER_SCHEMA}\n${canonical}`, "utf8");
}

export function signReviewerWaiver(
  payload: ReviewerWaiverPayload,
  privateKeyPem: string,
): SignedReviewerWaiver {
  const msg = canonicalReviewerWaiverMessage(payload);
  const sig = cryptoSign(null, msg, privateKeyPem);
  return {
    ...payload,
    signature_alg: "ed25519",
    signature_base64: sig.toString("base64"),
  };
}

export function verifyReviewerWaiver( // scriptc-allow SC6107 — Node crypto createPublicKey/KeyObject typings leave asymmetricKeyType untyped
  waiver: SignedReviewerWaiver,
  opts: {
    readonly expected_image_sha256: string;
    readonly expected_statement_id: string;
    readonly expected_range_id?: string;
    readonly expected_axis?: string;
    readonly expected_code?: string;
    readonly trusted_keys: Readonly<Record<string, string>>;
    readonly now_utc: string;
  },
): ReviewerWaiverVerifyResult {
  const shapeErr = validatePayloadShape(waiver);
  if (shapeErr !== null) {
    return { ok: false, code: "waiver-schema-invalid", message: shapeErr };
  }
  if (
    opts === null ||
    typeof opts !== "object" ||
    typeof opts.expected_image_sha256 !== "string" ||
    typeof opts.expected_statement_id !== "string" ||
    typeof opts.now_utc !== "string" ||
    opts.trusted_keys === null ||
    typeof opts.trusted_keys !== "object" ||
    !HEX64_RE.test(opts.expected_image_sha256) ||
    !HEX64_RE.test(opts.expected_statement_id)
  ) {
    return { ok: false, code: "waiver-schema-invalid", message: "expected digests, clock, and trusted_keys must be valid" };
  }
  if (waiver.signature_alg !== "ed25519") {
    return { ok: false, code: "waiver-schema-invalid", message: "unsupported signature_alg" };
  }
  const nowMs = parseStrictIsoUtcMs(opts.now_utc);
  const expMs = parseStrictIsoUtcMs(waiver.expires_utc);
  if (nowMs === null || expMs === null) {
    return { ok: false, code: "waiver-schema-invalid", message: "invalid UTC timestamp" };
  }
  if (waiver.image_sha256 !== opts.expected_image_sha256) {
    return { ok: false, code: "waiver-binding-mismatch", message: "waiver image_sha256 does not match image" };
  }
  if (waiver.statement_id !== opts.expected_statement_id) {
    return { ok: false, code: "waiver-binding-mismatch", message: "waiver statement_id does not match statement" };
  }
  if (opts.expected_range_id !== undefined && waiver.range_id !== opts.expected_range_id) {
    return { ok: false, code: "waiver-binding-mismatch", message: "waiver range_id does not match expected range" };
  }
  if (opts.expected_axis !== undefined && waiver.axis !== opts.expected_axis) {
    return { ok: false, code: "waiver-binding-mismatch", message: "waiver axis does not match expected axis" };
  }
  if (opts.expected_code !== undefined && waiver.code !== opts.expected_code) {
    return { ok: false, code: "waiver-binding-mismatch", message: "waiver code does not match expected code" };
  }
  if (nowMs >= expMs) {
    return { ok: false, code: "waiver-expired", message: `waiver expired at ${waiver.expires_utc}` };
  }

  let pubPem: string | undefined = undefined;
  const trustedKeyIds: readonly string[] = Object.keys(opts.trusted_keys);
  for (let i = 0; i < trustedKeyIds.length; i++) {
    if (trustedKeyIds[i] === waiver.reviewer_key_id) {
      pubPem = opts.trusted_keys[waiver.reviewer_key_id];
      break;
    }
  }
  if (typeof pubPem !== "string" || pubPem.trim().length === 0) {
    return {
      ok: false,
      code: "waiver-untrusted-key",
      message: `reviewer_key_id '${waiver.reviewer_key_id}' is not in trusted_keys`,
    };
  }

  if (
    typeof waiver.signature_base64 !== "string" ||
    waiver.signature_base64.length === 0 ||
    waiver.signature_base64.length % 4 !== 0 ||
    !BASE64_RE.test(waiver.signature_base64)
  ) {
    return { ok: false, code: "waiver-signature-invalid", message: "malformed base64 signature" };
  }
  const sigBytes = Buffer.from(waiver.signature_base64, "base64");
  if (sigBytes.length !== 64 || sigBytes.toString("base64") !== waiver.signature_base64) {
    return { ok: false, code: "waiver-signature-invalid", message: "ed25519 signature must be canonical 64-byte base64" };
  }

  try {
    const keyObj = createPublicKey(pubPem);
    if (keyObj.asymmetricKeyType !== "ed25519") {
      return { ok: false, code: "waiver-signature-invalid", message: "trusted reviewer key must be Ed25519" };
    }
    const msg = canonicalReviewerWaiverMessage(waiver);
    const valid = cryptoVerify(null, msg, keyObj, sigBytes);
    if (!valid) {
      return { ok: false, code: "waiver-signature-invalid", message: "ed25519 signature verification failed" };
    }
    return { ok: true, reviewer_key_id: waiver.reviewer_key_id };
  } catch {
    return { ok: false, code: "waiver-signature-invalid", message: "ed25519 verification threw on key/signature" };
  }
}
