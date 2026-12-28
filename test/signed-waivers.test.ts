import assert from "node:assert/strict";
import { test } from "node:test";

import { generateEd25519KeyPairPem } from "../src/receipt/ed25519.ts";
import {
  REVIEWER_WAIVER_SCHEMA,
  signReviewerWaiver,
  verifyReviewerWaiver,
  type ReviewerWaiverPayload,
} from "../src/receipt/signed-waivers.ts";

const IMG = "a".repeat(64);
const STMT = "b".repeat(64);

test("signReviewerWaiver and verifyReviewerWaiver verify an unexpired trusted reviewer signature", () => {
  const kp = generateEd25519KeyPairPem();
  const payload: ReviewerWaiverPayload = {
    schema: REVIEWER_WAIVER_SCHEMA,
    image_sha256: IMG,
    statement_id: STMT,
    range_id: "range_0",
    axis: "termination",
    code: "loop-bound-manual-review",
    reason: "Bounded by protocol MTU <= 1500 checked at ingress.",
    reviewer_key_id: "sec-reviewer-1",
    expires_utc: "2027-01-15T00:00:00Z",
  };
  const signed = signReviewerWaiver(payload, kp.privateKeyPem);
  const res = verifyReviewerWaiver(signed, {
    expected_image_sha256: IMG,
    expected_statement_id: STMT,
    trusted_keys: { "sec-reviewer-1": kp.publicKeyPem },
    now_utc: "2026-12-27T15:00:00Z",
  });
  assert.equal(res.ok, true);
  if (res.ok) assert.equal(res.reviewer_key_id, "sec-reviewer-1");
});

test("verifyReviewerWaiver negative controls reject tampered fields, expiry, invalid dates, untrusted keys, and wrong bindings", () => {
  const trusted = generateEd25519KeyPairPem();
  const attacker = generateEd25519KeyPairPem();
  const payload: ReviewerWaiverPayload = {
    schema: REVIEWER_WAIVER_SCHEMA,
    image_sha256: IMG,
    statement_id: STMT,
    range_id: "range_0",
    axis: "termination",
    code: "loop-bound-manual-review",
    reason: "Reviewed bounded loop.",
    reviewer_key_id: "sec-reviewer-1",
    expires_utc: "2026-12-28T00:00:00Z",
  };
  const signed = signReviewerWaiver(payload, trusted.privateKeyPem);
  const baseOpts = {
    expected_image_sha256: IMG,
    expected_statement_id: STMT,
    trusted_keys: { "sec-reviewer-1": trusted.publicKeyPem },
    now_utc: "2026-12-27T15:00:00Z",
  };

  const tampered = verifyReviewerWaiver({ ...signed, axis: "memory_spatial" }, baseOpts);
  assert.equal(tampered.ok, false);
  if (!tampered.ok) assert.equal(tampered.code, "waiver-signature-invalid");

  const expired = verifyReviewerWaiver(signed, { ...baseOpts, now_utc: "2026-12-29T00:00:00Z" });
  assert.equal(expired.ok, false);
  if (!expired.ok) assert.equal(expired.code, "waiver-expired");

  const invalidDate = verifyReviewerWaiver(signed, { ...baseOpts, now_utc: "2026-02-31T00:00:00Z" });
  assert.equal(invalidDate.ok, false);
  if (!invalidDate.ok) assert.equal(invalidDate.code, "waiver-schema-invalid");

  const untrusted = verifyReviewerWaiver(
    signReviewerWaiver({ ...payload, reviewer_key_id: "attacker-key" }, attacker.privateKeyPem),
    baseOpts,
  );
  assert.equal(untrusted.ok, false);
  if (!untrusted.ok) assert.equal(untrusted.code, "waiver-untrusted-key");

  const wrongSig = verifyReviewerWaiver(signReviewerWaiver(payload, attacker.privateKeyPem), baseOpts);
  assert.equal(wrongSig.ok, false);
  if (!wrongSig.ok) assert.equal(wrongSig.code, "waiver-signature-invalid");

  const wrongImg = verifyReviewerWaiver(signed, { ...baseOpts, expected_image_sha256: "f".repeat(64) });
  assert.equal(wrongImg.ok, false);
  if (!wrongImg.ok) assert.equal(wrongImg.code, "waiver-binding-mismatch");

  // Exact expiry boundary MUST fail closed.
  const exactExp = verifyReviewerWaiver(signed, { ...baseOpts, now_utc: payload.expires_utc });
  assert.equal(exactExp.ok, false);
  if (!exactExp.ok) assert.equal(exactExp.code, "waiver-expired");

  // Non-canonical base64 trailing bits MUST fail closed (blocks signature malleability).
  const sigChars = signed.signature_base64.split("");
  const lastDataIdx = sigChars.length - 3;
  sigChars[lastDataIdx] = sigChars[lastDataIdx] === "A" ? "B" : "A";
  const malleable = verifyReviewerWaiver({ ...signed, signature_base64: sigChars.join("") }, baseOpts);
  assert.equal(malleable.ok, false);
  if (!malleable.ok) assert.equal(malleable.code, "waiver-signature-invalid");

  // Malformed runtime JSON inputs (null, missing/non-string fields) MUST return waiver-schema-invalid instead of throwing TypeError.
  const nullRes = verifyReviewerWaiver(null as unknown as typeof signed, baseOpts);
  assert.equal(nullRes.ok, false);
  if (!nullRes.ok) assert.equal(nullRes.code, "waiver-schema-invalid");

  const missingRange = verifyReviewerWaiver({ ...signed, range_id: undefined as unknown as string }, baseOpts);
  assert.equal(missingRange.ok, false);
  if (!missingRange.ok) assert.equal(missingRange.code, "waiver-schema-invalid");

  const nonStringRange = verifyReviewerWaiver({ ...signed, range_id: 123 as unknown as string }, baseOpts);
  assert.equal(nonStringRange.ok, false);
  if (!nonStringRange.ok) assert.equal(nonStringRange.code, "waiver-schema-invalid");
});
