import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";

import { readProofCacheEntry, writeProofCacheEntry, type CachedProofRecord } from "../../src/experimental/prove/cache.ts";
import { createEvidenceCacheBundle, type EvidenceReplayRequest } from "../../src/experimental/prove/evidence-cache.ts";
import {
  createLratBundleReplayer,
  encodeLratCertificatePayload,
  graduateCiAttestationAfterReplay,
  readAndReplayEvidenceCacheEntry,
  writeEvidenceCacheEntry,
} from "../../src/experimental/prove/evidence-cache-store.ts";
import { computeQuerySetDigest } from "../../src/experimental/prove/solver.ts";
import {
  CI_ATTESTATION_PROVENANCE,
  CI_ATTESTATION_SCHEMA,
  generateEd25519KeyPairPem,
  signCiAttestation,
} from "../../src/receipt/ed25519.ts";
import { computeDimacsCnfSha256 } from "../../src/verify/dimacs-lrat.ts";

// Minimal UNSAT CNF: (x1) AND (-x1) -> empty clause derived from clauses 1 and 2.
const SAMPLE_DIMACS = [
  "p cnf 1 2",
  "1 0",
  "-1 0",
  "",
].join("\n");
const SAMPLE_LRAT = "3 0 1 2 0\n";
const SAMPLE_VC_DIGEST = computeDimacsCnfSha256(SAMPLE_DIMACS).replace(/^sha256:/, "");

const STATEMENT_ID = "a".repeat(64);
const BUILD_FP = "b".repeat(64);
const TOOLS_LOCK = "c".repeat(64);
const IMAGE_SHA = "sha256:" + "d".repeat(64);

function makeValidBundle() {
  const payload = encodeLratCertificatePayload(new Map([[SAMPLE_VC_DIGEST, SAMPLE_LRAT]]));
  return createEvidenceCacheBundle({
    statement_id: STATEMENT_ID,
    verifier_build_fingerprint: BUILD_FP,
    tools_lock_sha256: TOOLS_LOCK,
    vc_digests: [SAMPLE_VC_DIGEST],
    certificate_kind: "lrat",
    certificate_payload: payload,
  });
}

function makeReplayReq(): EvidenceReplayRequest {
  return {
    expected_statement_id: STATEMENT_ID,
    expected_verifier_build_fingerprint: BUILD_FP,
    expected_tools_lock_sha256: TOOLS_LOCK,
    expected_vc_digests: [SAMPLE_VC_DIGEST],
  };
}

test("evidence cache replays stored LRAT bundles end-to-end and graduates ci_signed_unreplayed -> ci_signed_replayed", () => {
  const dir = mkdtempSync(join(tmpdir(), "zl-ev-cache-"));
  try {
    const bundle = makeValidBundle();
    const req = makeReplayReq();
    const replayer = createLratBundleReplayer(new Map([[SAMPLE_VC_DIGEST, SAMPLE_DIMACS]]));

    const w = writeEvidenceCacheEntry(dir, bundle);
    assert.equal(w.written, true);

    const r1 = readAndReplayEvidenceCacheEntry(dir, bundle.bundle_sha256, req, replayer);
    assert.equal(r1.ok, true, r1.ok ? "" : r1.message);
    if (r1.ok) {
      assert.equal(r1.provenance, "cache_replayed_verified");
      assert.equal(r1.bundle_sha256, bundle.bundle_sha256);
      assert.ok(r1.replayMs >= 0);
    }

    // Ed25519 CI attestation starts as ci_signed_unreplayed and graduates to ci_signed_replayed only after replay.
    const kp = generateEd25519KeyPairPem();
    const att = signCiAttestation(
      {
        schema: CI_ATTESTATION_SCHEMA,
        provenance: CI_ATTESTATION_PROVENANCE,
        signer_key_id: kp.keyId,
        image_sha256: IMAGE_SHA,
        evidence_sha256: `sha256:${bundle.bundle_sha256}`,
        statement_id: `sha256:${STATEMENT_ID}`,
        signed_at_utc: "2026-12-28T00:00:00Z",
      },
      kp.privateKeyPem,
    );
    const grad = graduateCiAttestationAfterReplay({
      attestation: att,
      publicKeyPem: kp.publicKeyPem,
      expectedImageSha256: IMAGE_SHA,
      bundle,
      request: req,
      replayer,
    });
    assert.equal(grad.ok, true, grad.ok ? "" : grad.message);
    if (grad.ok) {
      assert.equal(grad.provenance, "ci_signed_replayed");
      assert.equal(grad.signer_key_id, kp.keyId);
    }
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("evidence cache and graduation fail closed on certifiedPath verdict cache, tampering, bad LRAT, symlinks, FIFOs, and binding mismatches", () => {
  const dir = mkdtempSync(join(tmpdir(), "zl-ev-cache-neg-"));
  try {
    const bundle = makeValidBundle();
    const req = makeReplayReq();
    const replayer = createLratBundleReplayer(new Map([[SAMPLE_VC_DIGEST, SAMPLE_DIMACS]]));

    // 1. Verdict-only readProofCacheEntry MUST return null when certifiedPath: true.
    const vKey = "sha256:" + "1".repeat(64);
    const qRec = {
      scope: "root" as const,
      role: "original" as const,
      vc_name: "postcondition",
      part_index: null,
      solver: "z3" as const,
      status: "unsat" as const,
      ms: 1,
      query_sha256: "f".repeat(64),
      reduction_checked: true,
      reduction_status: "checked" as const,
      callee_target: null,
    };
    const vRec: CachedProofRecord = {
      schema: "zerolang-prove-cache-v1",
      key: vKey,
      ok: true,
      verdict: "PROVED",
      code: "ok",
      profile: "x86_64-linux-leaf-v1",
      proof_mode: "functional",
      smt_only: false,
      solver: "z3",
      solver_version: "5.4.1",
      solver_mode: "single",
      secondary_solver: null,
      secondary_solver_version: null,
      crosscheck: { enabled: false, agreed: 0, disagreed: 0, ineligible: 0 },
      solved_query_set_sha256: computeQuerySetDigest([qRec]),
      vcs: [
        {
          name: "postcondition",
          kind: "proof",
          status: "unsat",
          ms: 1,
          sha256: "f".repeat(64),
          reduction_checked: true,
          reduction_status: "checked",
          solved_query_digests: ["f".repeat(64)],
        },
      ],
      solved_queries: [qRec],
    };
    const vw = writeProofCacheEntry(dir, vKey, vRec);
    assert.equal(vw.stored, true);
    assert.notEqual(readProofCacheEntry(dir, vKey), null);
    assert.equal(readProofCacheEntry(dir, vKey, undefined, true, { certifiedPath: true }), null);

    // 2. 1-byte tampered certificate payload on disk -> cache-digest-mismatch.
    const w = writeEvidenceCacheEntry(dir, bundle);
    assert.equal(w.written, true);
    if (!w.written) return;
    const origText = readFileSync(w.path, "utf8");
    writeFileSync(w.path, origText.replace("3 0 1 2 0", "3 0 1 1 0"), "utf8");
    const rTamper = readAndReplayEvidenceCacheEntry(dir, bundle.bundle_sha256, req, replayer);
    assert.equal(rTamper.ok, false);
    if (!rTamper.ok) assert.equal(rTamper.code, "cache-digest-mismatch");

    // 3. Validly re-hashed bundle with bogus LRAT proof -> cache-replay-rejected (and graduation refuses!).
    const badPayload = encodeLratCertificatePayload(new Map([[SAMPLE_VC_DIGEST, "3 0 1 1 0\n"]]));
    const badBundle = createEvidenceCacheBundle({
      statement_id: STATEMENT_ID,
      verifier_build_fingerprint: BUILD_FP,
      tools_lock_sha256: TOOLS_LOCK,
      vc_digests: [SAMPLE_VC_DIGEST],
      certificate_kind: "lrat",
      certificate_payload: badPayload,
    });
    assert.equal(writeEvidenceCacheEntry(dir, badBundle).written, true);
    const rBadLrat = readAndReplayEvidenceCacheEntry(dir, badBundle.bundle_sha256, req, replayer);
    assert.equal(rBadLrat.ok, false);
    if (!rBadLrat.ok) assert.equal(rBadLrat.code, "cache-replay-rejected");

    const kp = generateEd25519KeyPairPem();
    const badAtt = signCiAttestation(
      {
        schema: CI_ATTESTATION_SCHEMA,
        provenance: CI_ATTESTATION_PROVENANCE,
        signer_key_id: kp.keyId,
        image_sha256: IMAGE_SHA,
        evidence_sha256: `sha256:${badBundle.bundle_sha256}`,
        statement_id: `sha256:${STATEMENT_ID}`,
        signed_at_utc: "2026-12-28T00:00:00Z",
      },
      kp.privateKeyPem,
    );
    const badGrad = graduateCiAttestationAfterReplay({
      attestation: badAtt,
      publicKeyPem: kp.publicKeyPem,
      expectedImageSha256: IMAGE_SHA,
      bundle: badBundle,
      request: req,
      replayer,
    });
    assert.equal(badGrad.ok, false);
    if (!badGrad.ok) assert.equal(badGrad.code, "cache-replay-rejected");

    // 4. Swapped evidence_sha256 / image_sha256 / tools_lock_sha256 -> fails closed.
    const goodAtt = signCiAttestation(
      {
        schema: CI_ATTESTATION_SCHEMA,
        provenance: CI_ATTESTATION_PROVENANCE,
        signer_key_id: kp.keyId,
        image_sha256: IMAGE_SHA,
        evidence_sha256: `sha256:${bundle.bundle_sha256}`,
        statement_id: `sha256:${STATEMENT_ID}`,
        signed_at_utc: "2026-12-28T00:00:00Z",
      },
      kp.privateKeyPem,
    );
    const wrongImg = graduateCiAttestationAfterReplay({
      attestation: goodAtt,
      publicKeyPem: kp.publicKeyPem,
      expectedImageSha256: "sha256:" + "e".repeat(64),
      bundle,
      request: req,
      replayer,
    });
    assert.equal(wrongImg.ok, false);
    if (!wrongImg.ok) assert.equal(wrongImg.code, "attestation-binding-mismatch");

    const wrongTools = graduateCiAttestationAfterReplay({
      attestation: goodAtt,
      publicKeyPem: kp.publicKeyPem,
      expectedImageSha256: IMAGE_SHA,
      bundle,
      request: { ...req, expected_tools_lock_sha256: "9".repeat(64) },
      replayer,
    });
    assert.equal(wrongTools.ok, false);
    if (!wrongTools.ok) assert.equal(wrongTools.code, "cache-binding-mismatch");

    // 5. Symlinked cache entry file -> cache-io-rejected.
    const symKey = "2".repeat(64);
    symlinkSync(w.path, join(dir, `${symKey}.evidence.json`));
    const rSym = readAndReplayEvidenceCacheEntry(dir, symKey, req, replayer);
    assert.equal(rSym.ok, false);
    if (!rSym.ok) assert.equal(rSym.code, "cache-io-rejected");

    // 6. FIFO cache entry file -> rejected promptly without hanging!
    if (process.platform !== "win32") {
      const fifoKey = "3".repeat(64);
      const fifoPath = join(dir, `${fifoKey}.evidence.json`);
      const mk = spawnSync("mkfifo", [fifoPath]);
      if (mk.status === 0) {
        const t0 = Date.now();
        const rFifo = readAndReplayEvidenceCacheEntry(dir, fifoKey, req, replayer);
        assert.equal(rFifo.ok, false);
        if (!rFifo.ok) assert.equal(rFifo.code, "cache-io-rejected");
        assert.ok(Date.now() - t0 < 2000, "FIFO evidence cache entry must not block open()");
      }
    }
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("evidence cache rejects entries exceeding maxBytes without evicting existing entries and replays valid >1 MiB bundles", () => {
  const dir = mkdtempSync(join(tmpdir(), "zl-ev-cache-budget-"));
  try {
    const req = makeReplayReq();
    const replayer = createLratBundleReplayer(new Map([[SAMPLE_VC_DIGEST, SAMPLE_DIMACS]]));

    // 1. Store an initial valid small entry.
    const smallBundle = makeValidBundle();
    const wSmall = writeEvidenceCacheEntry(dir, smallBundle);
    assert.equal(wSmall.written, true);
    if (!wSmall.written) return;

    // 2. Attempting to write a bundle larger than `maxBytes` MUST fail without storing it
    //    or evicting the existing entry.
    const mediumLrat = `c ${"a".repeat(2048)}\n${SAMPLE_LRAT}`;
    const mediumBundle = createEvidenceCacheBundle({
      statement_id: STATEMENT_ID,
      verifier_build_fingerprint: BUILD_FP,
      tools_lock_sha256: TOOLS_LOCK,
      vc_digests: [SAMPLE_VC_DIGEST],
      certificate_kind: "lrat",
      certificate_payload: encodeLratCertificatePayload(new Map([[SAMPLE_VC_DIGEST, mediumLrat]])),
    });
    const budget = wSmall.bytes + 64; // fits smallBundle, smaller than mediumBundle
    const wOver = writeEvidenceCacheEntry(dir, mediumBundle, budget);
    assert.equal(wOver.written, false, "entry larger than maxBytes budget must be refused");

    const wZero = writeEvidenceCacheEntry(dir, smallBundle, 0);
    assert.equal(wZero.written, false, "non-positive maxBytes must be refused");

    // Existing entry must still be present and replay cleanly; oversized entry must not exist.
    const rSmall = readAndReplayEvidenceCacheEntry(dir, smallBundle.bundle_sha256, req, replayer);
    assert.equal(rSmall.ok, true, rSmall.ok ? "" : rSmall.message);
    const rOver = readAndReplayEvidenceCacheEntry(dir, mediumBundle.bundle_sha256, req, replayer);
    assert.equal(rOver.ok, false);
    if (!rOver.ok) assert.equal(rOver.code, "cache-miss");

    // 3. Valid evidence bundle > 1 MiB (exceeding default 1 MiB MAX_JSON_CHARS) MUST write
    //    and replay cleanly from disk end-to-end.
    const largeLrat = `c ${"z".repeat(1_200_000)}\n${SAMPLE_LRAT}`;
    const largeBundle = createEvidenceCacheBundle({
      statement_id: STATEMENT_ID,
      verifier_build_fingerprint: BUILD_FP,
      tools_lock_sha256: TOOLS_LOCK,
      vc_digests: [SAMPLE_VC_DIGEST],
      certificate_kind: "lrat",
      certificate_payload: encodeLratCertificatePayload(new Map([[SAMPLE_VC_DIGEST, largeLrat]])),
    });
    const wLarge = writeEvidenceCacheEntry(dir, largeBundle);
    assert.equal(wLarge.written, true, wLarge.written ? "" : wLarge.reason);
    if (wLarge.written) {
      assert.ok(wLarge.bytes > 1_048_576, `expected > 1 MiB bundle, got ${String(wLarge.bytes)}`);
    }
    const rLarge = readAndReplayEvidenceCacheEntry(dir, largeBundle.bundle_sha256, req, replayer);
    assert.equal(rLarge.ok, true, rLarge.ok ? "" : rLarge.message);
    if (rLarge.ok) {
      assert.equal(rLarge.provenance, "cache_replayed_verified");
      assert.equal(rLarge.bundle_sha256, largeBundle.bundle_sha256);
    }
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
