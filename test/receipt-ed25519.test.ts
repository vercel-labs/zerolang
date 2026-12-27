import assert from "node:assert/strict";
import { test } from "node:test";

import {
  CI_ATTESTATION_PROVENANCE,
  CI_ATTESTATION_SCHEMA,
  generateEd25519KeyPairPem,
  signCiAttestation,
  verifyCiAttestation,
  type CiAttestationPayload,
} from "../src/receipt/ed25519.ts";

test("Ed25519 CI attestation signs and verifies (image, evidence, statement_id) and fails closed on any tamper", () => {
  const kp1 = generateEd25519KeyPairPem();
  const kp2 = generateEd25519KeyPairPem();

  const sha1 = "sha256:" + "1".repeat(64);
  const sha2 = "sha256:" + "2".repeat(64);
  const sha3 = "sha256:" + "3".repeat(64);
  const sha4 = "sha256:" + "4".repeat(64);

  const payload: CiAttestationPayload = {
    schema: CI_ATTESTATION_SCHEMA,
    provenance: CI_ATTESTATION_PROVENANCE,
    signer_key_id: kp1.keyId,
    image_sha256: sha1,
    evidence_sha256: sha2,
    statement_id: sha3,
    signed_at_utc: "2026-12-27T00:00:00Z",
  };

  const signed = signCiAttestation(payload, kp1.privateKeyPem);
  assert.equal(signed.algorithm, "ed25519");
  assert.equal(signed.provenance, "ci_signed_unreplayed");

  // Positive: valid key verifies cleanly.
  const ok = verifyCiAttestation(signed, kp1.publicKeyPem);
  assert.equal(ok.ok, true);
  if (ok.ok) {
    assert.equal(ok.provenance, "ci_signed_unreplayed");
    assert.equal(ok.signer_key_id, kp1.keyId);
  }

  // Negative 1: wrong public key MUST fail closed.
  const wrongKey = verifyCiAttestation(signed, kp2.publicKeyPem);
  assert.equal(wrongKey.ok, false);
  if (!wrongKey.ok) assert.equal(wrongKey.code, "attestation-signature-mismatch");

  // Negative 2: 1-byte mutation to image_sha256, evidence_sha256, statement_id, provenance, or signer_key_id MUST fail.
  for (const mutated of [
    { ...signed, image_sha256: sha4 },
    { ...signed, evidence_sha256: sha4 },
    { ...signed, statement_id: sha4 },
    { ...signed, provenance: "ci_signed_replayed" as const },
    { ...signed, signer_key_id: kp2.keyId },
  ]) {
    const r = verifyCiAttestation(mutated, kp1.publicKeyPem);
    assert.equal(r.ok, false, "tampered attestation field must fail Ed25519 verification");
  }

  // Negative 3: malformed signature or invalid PEM key MUST fail closed without throwing.
  const badSig = verifyCiAttestation({ ...signed, signature_base64: "AAAA" }, kp1.publicKeyPem);
  assert.equal(badSig.ok, false);
  const badPem = verifyCiAttestation(signed, "not-a-pem-key");
  assert.equal(badPem.ok, false);

  // Negative 4: missing/null runtime fields from untrusted JSON.parse MUST fail closed without throwing.
  for (const malformed of [
    null,
    { ...signed, signer_key_id: undefined },
    { ...signed, signed_at_utc: null },
    { ...signed, image_sha256: null },
    { ...signed, signature_base64: null },
  ]) {
    const r = verifyCiAttestation(malformed as never, kp1.publicKeyPem);
    assert.equal(r.ok, false, "malformed runtime attestation must return { ok: false } without throwing");
  }
});
