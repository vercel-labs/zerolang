import assert from "node:assert/strict";
import { test } from "node:test";

import {
  createEvidenceCacheBundle,
  replayEvidenceCacheBundle,
  type EvidenceReplayRequest,
} from "../../src/experimental/prove/evidence-cache.ts";

const REQ: EvidenceReplayRequest = {
  expected_statement_id: "1".repeat(64),
  expected_verifier_build_fingerprint: "2".repeat(64),
  expected_tools_lock_sha256: "3".repeat(64),
  expected_vc_digests: ["4".repeat(64), "5".repeat(64)],
};

const VALID_LRAT = "3 1 0 1 2 0\n4 0 1 2 3 0\n";

test("replayEvidenceCacheBundle succeeds only when digests, bindings, and independent certificate replay all pass", () => {
  const bundle = createEvidenceCacheBundle({
    statement_id: REQ.expected_statement_id,
    verifier_build_fingerprint: REQ.expected_verifier_build_fingerprint,
    tools_lock_sha256: REQ.expected_tools_lock_sha256,
    vc_digests: [REQ.expected_vc_digests[1]!, REQ.expected_vc_digests[0]!],
    certificate_kind: "lrat",
    certificate_payload: VALID_LRAT,
  });

  let replayInvoked = 0;
  const res = replayEvidenceCacheBundle(bundle, REQ, (args) => {
    replayInvoked += 1;
    assert.equal(args.certificate_kind, "lrat");
    assert.equal(args.certificate_payload, VALID_LRAT);
    return { ok: true };
  });
  assert.equal(replayInvoked, 1);
  assert.equal(res.ok, true);
  if (res.ok) {
    assert.equal(res.provenance, "cache_replayed_verified");
    assert.equal(res.bundle_sha256, bundle.bundle_sha256);
  }
});

test("replayEvidenceCacheBundle negative controls reject 1-byte payload tamper, stale build/lock, VC drift, and failed replay", () => {
  const bundle = createEvidenceCacheBundle({
    statement_id: REQ.expected_statement_id,
    verifier_build_fingerprint: REQ.expected_verifier_build_fingerprint,
    tools_lock_sha256: REQ.expected_tools_lock_sha256,
    vc_digests: REQ.expected_vc_digests,
    certificate_kind: "lrat",
    certificate_payload: VALID_LRAT,
  });

  let calledOnTamper = false;
  const tamperedPayload = replayEvidenceCacheBundle(
    { ...bundle, certificate_payload: VALID_LRAT + " " },
    REQ,
    () => {
      calledOnTamper = true;
      return { ok: true };
    },
  );
  assert.equal(tamperedPayload.ok, false);
  assert.equal(calledOnTamper, false);
  if (!tamperedPayload.ok) assert.equal(tamperedPayload.code, "cache-digest-mismatch");

  const staleBuild = replayEvidenceCacheBundle(
    bundle,
    { ...REQ, expected_verifier_build_fingerprint: "9".repeat(64) },
    () => ({ ok: true }),
  );
  assert.equal(staleBuild.ok, false);
  if (!staleBuild.ok) assert.equal(staleBuild.code, "cache-binding-mismatch");

  const staleLock = replayEvidenceCacheBundle(
    bundle,
    { ...REQ, expected_tools_lock_sha256: "8".repeat(64) },
    () => ({ ok: true }),
  );
  assert.equal(staleLock.ok, false);
  if (!staleLock.ok) assert.equal(staleLock.code, "cache-binding-mismatch");

  const droppedVc = replayEvidenceCacheBundle(
    bundle,
    { ...REQ, expected_vc_digests: [REQ.expected_vc_digests[0]!] },
    () => ({ ok: true }),
  );
  assert.equal(droppedVc.ok, false);
  if (!droppedVc.ok) assert.equal(droppedVc.code, "cache-binding-mismatch");

  const unsortedVcs = replayEvidenceCacheBundle(
    { ...bundle, vc_digests: [REQ.expected_vc_digests[1]!, REQ.expected_vc_digests[0]!] },
    REQ,
    () => ({ ok: true }),
  );
  assert.equal(unsortedVcs.ok, false);
  if (!unsortedVcs.ok) assert.equal(unsortedVcs.code, "cache-schema-invalid");

  const rejectedReplay = replayEvidenceCacheBundle(bundle, REQ, () => ({
    ok: false,
    detail: "lrat-rup-step-invalid",
  }));
  assert.equal(rejectedReplay.ok, false);
  if (!rejectedReplay.ok) assert.equal(rejectedReplay.code, "cache-replay-rejected");
});
