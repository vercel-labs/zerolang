import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";

import { asObj, asString, objGet, parseJson } from "../../src/catalog/json.ts";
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

test("a bundle above the generic JSON cap still parses on replay, and one above the cache budget is refused without evicting", () => {
  const dir = mkdtempSync(join(tmpdir(), "zl-ev-big-"));
  try {
    // 1. A bundle whose serialized form is larger than MAX_JSON_CHARS (1 MiB) is written and read:
    //    the read path must reach replay, not fail at the parser. The certificate here is
    //    deliberately not a valid LRAT bundle, so replay must fail with the replayer's code, which
    //    proves the bundle itself decoded.
    const bigPayload = "x".repeat(1_100_000);
    const big = createEvidenceCacheBundle({
      statement_id: STATEMENT_ID,
      verifier_build_fingerprint: BUILD_FP,
      tools_lock_sha256: TOOLS_LOCK,
      vc_digests: [SAMPLE_VC_DIGEST],
      certificate_kind: "lrat",
      certificate_payload: bigPayload,
    });
    assert.ok(JSON.stringify(big).length > 1_048_576, "fixture must exceed the generic JSON cap");
    const wBig = writeEvidenceCacheEntry(dir, big);
    assert.equal(wBig.written, true);
    const rBig = readAndReplayEvidenceCacheEntry(dir, big.bundle_sha256, makeReplayReq(), createLratBundleReplayer(new Map()));
    assert.equal(rBig.ok, false);
    if (!rBig.ok) {
      assert.notEqual(rBig.code, "cache-schema-invalid", "a written bundle must parse on replay");
      assert.notEqual(rBig.code, "cache-miss");
    }

    // 2. A bundle larger than the cache budget is refused before it is stored, and the entry
    //    already in the cache survives.
    const kept = makeValidBundle();
    assert.equal(writeEvidenceCacheEntry(dir, kept).written, true);
    const tooBig = createEvidenceCacheBundle({
      statement_id: STATEMENT_ID,
      verifier_build_fingerprint: BUILD_FP,
      tools_lock_sha256: TOOLS_LOCK,
      vc_digests: [SAMPLE_VC_DIGEST],
      certificate_kind: "lrat",
      certificate_payload: "y".repeat(4096),
    });
    const wTooBig = writeEvidenceCacheEntry(dir, tooBig, 1024);
    assert.equal(wTooBig.written, false);
    if (!wTooBig.written) assert.match(wTooBig.reason, /exceeds the cache budget/);
    const rKept = readAndReplayEvidenceCacheEntry(dir, kept.bundle_sha256, makeReplayReq(), createLratBundleReplayer(new Map([[SAMPLE_VC_DIGEST, SAMPLE_DIMACS]])));
    assert.equal(rKept.ok, true, rKept.ok ? "" : rKept.message);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("a valid LRAT payload above the generic JSON cap reaches replay instead of failing as JSON", () => {
  const dir = mkdtempSync(join(tmpdir(), "zl-ev-lrat-big-"));
  try {
    // A payload the bundle may carry (createEvidenceCacheBundle accepts up to 16 MiB) but larger
    // than the generic 1 MiB document cap. The proof here is deliberately not a valid LRAT proof,
    // so replay must fail at the certificate check, not at JSON parsing.
    const longProof = "3 0 1 2 0\n".repeat(110_000);
    const payload = encodeLratCertificatePayload(new Map([[SAMPLE_VC_DIGEST, longProof]]));
    assert.ok(payload.length > 1_048_576, "fixture payload must exceed the generic JSON cap");
    const bundle = createEvidenceCacheBundle({
      statement_id: STATEMENT_ID,
      verifier_build_fingerprint: BUILD_FP,
      tools_lock_sha256: TOOLS_LOCK,
      vc_digests: [SAMPLE_VC_DIGEST],
      certificate_kind: "lrat",
      certificate_payload: payload,
    });
    assert.equal(writeEvidenceCacheEntry(dir, bundle).written, true);
    const replayer = createLratBundleReplayer(new Map([[SAMPLE_VC_DIGEST, SAMPLE_DIMACS]]));
    const r = readAndReplayEvidenceCacheEntry(dir, bundle.bundle_sha256, makeReplayReq(), replayer);
    assert.equal(r.ok, false);
    if (!r.ok) {
      assert.notEqual(r.message, "LRAT certificate payload must be valid JSON", "a carryable payload must parse");
      assert.notEqual(r.code, "cache-schema-invalid");
    }
    // The replayer itself must not report a JSON failure for the same payload.
    const direct = replayer({
      certificate_kind: "lrat",
      certificate_payload: payload,
      vc_digests: [SAMPLE_VC_DIGEST],
    });
    assert.equal(direct.ok, false);
    if (!direct.ok) assert.notEqual(direct.detail, "LRAT certificate payload must be valid JSON");

    // CI graduation replays the same certificate: it must also get past JSON and fail on the proof.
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
      request: makeReplayReq(),
      replayer,
    });
    assert.equal(grad.ok, false);
    if (!grad.ok) assert.notEqual(grad.code, "cache-schema-invalid", "graduation must not fail at bundle decode");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("parseJson and writeEvidenceCacheEntry reject non-positive or non-finite bounds and preserve chunked escape strings", () => {
  for (const badLimit of [0, -1, Number.NaN, Number.POSITIVE_INFINITY, 1.5]) {
    const r = parseJson('{"a":1}', badLimit);
    assert.equal(r.ok, false, `parseJson must reject bad maxChars=${String(badLimit)}`);
  }
  const chunked = parseJson('{"s":"hello\\\\world\\n\\t\\"quote\\"\\u0041tail"}');
  assert.equal(chunked.ok, true);
  if (chunked.ok) {
    const o = asObj(chunked.value);
    assert.ok(o !== null);
    assert.equal(asString(objGet(o, "s")), 'hello\\world\n\t"quote"Atail');
  }

  const dir = mkdtempSync(join(tmpdir(), "zl-ev-bad-budget-"));
  try {
    const bundle = makeValidBundle();
    for (const badBudget of [0, -10, Number.NaN, Number.POSITIVE_INFINITY, 12.5]) {
      const w = writeEvidenceCacheEntry(dir, bundle, badBudget);
      assert.equal(w.written, false, `writeEvidenceCacheEntry must reject bad maxBytes=${String(badBudget)}`);
    }
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
