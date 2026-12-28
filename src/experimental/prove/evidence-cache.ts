/**
 * Evidence-carrying proof-cache bundle & fail-closed certificate replay gate (`P2.2` / `A2-14`, `FB2-09`).
 *
 * Certified paths NEVER trust a cached boolean verdict (`ok: true` / `PROVED`). Instead, a
 * cached evidence bundle stores the exact immutable bindings (`statement_id`,
 * `verifier_build_fingerprint`, `tools_lock_sha256`, `vc_digests[]`) alongside the raw
 * certificate payload (`lrat` or `hol_cakeml_cert`) and its SHA-256 digest.
 *
 * Replay succeeds (`cache_replayed_verified`) ONLY when:
 *   1. All digests and immutable environment bindings are valid 64-hex SHA-256 digests and
 *      match the live request (with exact canonical VC digest set equality).
 *   2. The bundle's canonical `bundle_sha256` and `certificate_sha256` match the stored bytes.
 *   3. The caller's independent certificate replayer verifies the raw certificate payload
 *      against the live `vc_digests` and returns `{ ok: true }`.
 */
import { createHash } from "node:crypto";

export type EvidenceCertificateKind = "lrat" | "hol_cakeml_cert";

export type EvidenceCacheBundle = {
  readonly schema: "zerolang-evidence-cache-v1";
  readonly statement_id: string;
  readonly verifier_build_fingerprint: string;
  readonly tools_lock_sha256: string;
  readonly vc_digests: readonly string[];
  readonly certificate_kind: EvidenceCertificateKind;
  readonly certificate_payload: string;
  readonly certificate_sha256: string;
  readonly bundle_sha256: string;
};

export type EvidenceReplayRequest = {
  readonly expected_statement_id: string;
  readonly expected_verifier_build_fingerprint: string;
  readonly expected_tools_lock_sha256: string;
  readonly expected_vc_digests: readonly string[];
};

export type CertificateReplayer = (input: {
  readonly certificate_kind: EvidenceCertificateKind;
  readonly certificate_payload: string;
  readonly vc_digests: readonly string[];
}) => { readonly ok: boolean; readonly detail?: string };

export type EvidenceReplayResult =
  | {
      readonly ok: true;
      readonly provenance: "cache_replayed_verified";
      readonly bundle_sha256: string;
      readonly certificate_sha256: string;
    }
  | {
      readonly ok: false;
      readonly code:
        | "cache-schema-invalid"
        | "cache-digest-mismatch"
        | "cache-binding-mismatch"
        | "cache-replay-rejected";
      readonly message: string;
    };

const HEX64_RE = /^[0-9a-f]{64}$/;
const MAX_CERTIFICATE_BYTES = 16 * 1024 * 1024;
const MAX_VC_DIGESTS = 4096;

function sha256Hex(text: string): string {
  return createHash("sha256").update(text, "utf8").digest("hex");
}

function canonicalBundleHashInput(fields: {
  readonly statement_id: string;
  readonly verifier_build_fingerprint: string;
  readonly tools_lock_sha256: string;
  readonly vc_digests: readonly string[];
  readonly certificate_kind: EvidenceCertificateKind;
  readonly certificate_sha256: string;
}): string {
  return JSON.stringify({
    schema: "zerolang-evidence-cache-v1",
    statement_id: fields.statement_id,
    verifier_build_fingerprint: fields.verifier_build_fingerprint,
    tools_lock_sha256: fields.tools_lock_sha256,
    vc_digests: fields.vc_digests,
    certificate_kind: fields.certificate_kind,
    certificate_sha256: fields.certificate_sha256,
  });
}

export function createEvidenceCacheBundle(input: {
  readonly statement_id: string;
  readonly verifier_build_fingerprint: string;
  readonly tools_lock_sha256: string;
  readonly vc_digests: readonly string[];
  readonly certificate_kind: EvidenceCertificateKind;
  readonly certificate_payload: string;
}): EvidenceCacheBundle {
  if (!HEX64_RE.test(input.statement_id)) {
    throw new Error("statement_id must be 64 lowercase hex chars");
  }
  if (!HEX64_RE.test(input.verifier_build_fingerprint)) {
    throw new Error("verifier_build_fingerprint must be 64 lowercase hex chars");
  }
  if (!HEX64_RE.test(input.tools_lock_sha256)) {
    throw new Error("tools_lock_sha256 must be 64 lowercase hex chars");
  }
  if (input.vc_digests.length === 0 || input.vc_digests.length > MAX_VC_DIGESTS) {
    throw new Error(`vc_digests must have 1..${String(MAX_VC_DIGESTS)} entries`);
  }
  const seenVc = new Set<string>();
  for (let i = 0; i < input.vc_digests.length; i++) {
    const d = input.vc_digests[i]!;
    if (!HEX64_RE.test(d)) {
      throw new Error(`vc_digests[${String(i)}] must be 64 lowercase hex chars`);
    }
    if (seenVc.has(d)) {
      throw new Error(`duplicate vc_digests entry '${d}'`);
    }
    seenVc.add(d);
  }
  if (
    input.certificate_payload.length === 0 ||
    Buffer.byteLength(input.certificate_payload, "utf8") > MAX_CERTIFICATE_BYTES
  ) {
    throw new Error(`certificate_payload must be 1..${String(MAX_CERTIFICATE_BYTES)} bytes`);
  }

  const sortedVcs = input.vc_digests.slice().sort();
  const certSha = sha256Hex(input.certificate_payload);
  const bundleSha = sha256Hex(
    canonicalBundleHashInput({
      statement_id: input.statement_id,
      verifier_build_fingerprint: input.verifier_build_fingerprint,
      tools_lock_sha256: input.tools_lock_sha256,
      vc_digests: sortedVcs,
      certificate_kind: input.certificate_kind,
      certificate_sha256: certSha,
    }),
  );

  return {
    schema: "zerolang-evidence-cache-v1",
    statement_id: input.statement_id,
    verifier_build_fingerprint: input.verifier_build_fingerprint,
    tools_lock_sha256: input.tools_lock_sha256,
    vc_digests: sortedVcs,
    certificate_kind: input.certificate_kind,
    certificate_payload: input.certificate_payload,
    certificate_sha256: certSha,
    bundle_sha256: bundleSha,
  };
}

export function replayEvidenceCacheBundle(
  bundle: EvidenceCacheBundle,
  request: EvidenceReplayRequest,
  replayer: CertificateReplayer,
): EvidenceReplayResult {
  if (
    bundle.schema !== "zerolang-evidence-cache-v1" ||
    (bundle.certificate_kind !== "lrat" && bundle.certificate_kind !== "hol_cakeml_cert") ||
    typeof bundle.certificate_payload !== "string" ||
    bundle.certificate_payload.length === 0 ||
    Buffer.byteLength(bundle.certificate_payload, "utf8") > MAX_CERTIFICATE_BYTES ||
    typeof bundle.certificate_sha256 !== "string" ||
    !HEX64_RE.test(bundle.certificate_sha256) ||
    typeof bundle.bundle_sha256 !== "string" ||
    !HEX64_RE.test(bundle.bundle_sha256) ||
    !HEX64_RE.test(bundle.statement_id) ||
    !HEX64_RE.test(bundle.verifier_build_fingerprint) ||
    !HEX64_RE.test(bundle.tools_lock_sha256) ||
    !Array.isArray(bundle.vc_digests) ||
    bundle.vc_digests.length === 0 ||
    bundle.vc_digests.length > MAX_VC_DIGESTS ||
    !HEX64_RE.test(request.expected_statement_id) ||
    !HEX64_RE.test(request.expected_verifier_build_fingerprint) ||
    !HEX64_RE.test(request.expected_tools_lock_sha256) ||
    request.expected_vc_digests.length === 0 ||
    request.expected_vc_digests.length > MAX_VC_DIGESTS
  ) {
    return { ok: false, code: "cache-schema-invalid", message: "evidence cache bundle or request schema invalid" };
  }
  for (let i = 0; i < bundle.vc_digests.length; i++) {
    if (!HEX64_RE.test(bundle.vc_digests[i]!)) {
      return { ok: false, code: "cache-schema-invalid", message: `bundle vc_digests[${String(i)}] is not a 64-hex SHA-256` };
    }
    if (i > 0 && bundle.vc_digests[i - 1]! >= bundle.vc_digests[i]!) {
      return { ok: false, code: "cache-schema-invalid", message: "bundle vc_digests must be strictly sorted and unique" };
    }
  }
  const seenReq = new Set<string>();
  for (let i = 0; i < request.expected_vc_digests.length; i++) {
    const rd = request.expected_vc_digests[i]!;
    if (!HEX64_RE.test(rd)) {
      return { ok: false, code: "cache-schema-invalid", message: `request expected_vc_digests[${String(i)}] is not a 64-hex SHA-256` };
    }
    if (seenReq.has(rd)) {
      return { ok: false, code: "cache-schema-invalid", message: `duplicate request expected_vc_digests entry '${rd}'` };
    }
    seenReq.add(rd);
  }

  const actualCertSha = sha256Hex(bundle.certificate_payload);
  if (actualCertSha !== bundle.certificate_sha256) {
    return {
      ok: false,
      code: "cache-digest-mismatch",
      message: "certificate_payload SHA-256 does not match certificate_sha256",
    };
  }

  const expectedBundleSha = sha256Hex(
    canonicalBundleHashInput({
      statement_id: bundle.statement_id,
      verifier_build_fingerprint: bundle.verifier_build_fingerprint,
      tools_lock_sha256: bundle.tools_lock_sha256,
      vc_digests: bundle.vc_digests,
      certificate_kind: bundle.certificate_kind,
      certificate_sha256: actualCertSha,
    }),
  );
  if (expectedBundleSha !== bundle.bundle_sha256) {
    return {
      ok: false,
      code: "cache-digest-mismatch",
      message: "bundle_sha256 does not match canonical bundle contents",
    };
  }

  if (bundle.statement_id !== request.expected_statement_id) {
    return { ok: false, code: "cache-binding-mismatch", message: "cached statement_id does not match request" };
  }
  if (bundle.verifier_build_fingerprint !== request.expected_verifier_build_fingerprint) {
    return {
      ok: false,
      code: "cache-binding-mismatch",
      message: "cached verifier_build_fingerprint does not match current verifier build",
    };
  }
  if (bundle.tools_lock_sha256 !== request.expected_tools_lock_sha256) {
    return {
      ok: false,
      code: "cache-binding-mismatch",
      message: "cached tools_lock_sha256 does not match current tool lock",
    };
  }

  const reqSorted = request.expected_vc_digests.slice().sort();
  if (reqSorted.length !== bundle.vc_digests.length) {
    return { ok: false, code: "cache-binding-mismatch", message: "cached vc_digests count mismatch" };
  }
  for (let i = 0; i < reqSorted.length; i++) {
    if (reqSorted[i] !== bundle.vc_digests[i]) {
      return {
        ok: false,
        code: "cache-binding-mismatch",
        message: `cached vc_digests[${String(i)}] mismatch`,
      };
    }
  }

  let replayOutcome: { readonly ok: boolean; readonly detail?: string };
  try {
    replayOutcome = replayer({
      certificate_kind: bundle.certificate_kind,
      certificate_payload: bundle.certificate_payload,
      vc_digests: bundle.vc_digests.slice(),
    });
  } catch (err) {
    return {
      ok: false,
      code: "cache-replay-rejected",
      message: `independent certificate replay threw: ${err instanceof Error ? err.message : String(err)}`,
    };
  }
  if (!replayOutcome.ok) {
    return {
      ok: false,
      code: "cache-replay-rejected",
      message: `independent certificate replay failed: ${replayOutcome.detail ?? "rejected"}`,
    };
  }

  return {
    ok: true,
    provenance: "cache_replayed_verified",
    bundle_sha256: bundle.bundle_sha256,
    certificate_sha256: actualCertSha,
  };
}
