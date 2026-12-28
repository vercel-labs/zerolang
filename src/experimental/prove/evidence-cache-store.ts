/**
 * Disk-backed evidence-carrying proof cache store, live LRAT bundle replayer, and
 * `ci_signed_unreplayed` -> `ci_signed_replayed` attestation graduation gate (`P2.2` / `A2-14`, `FB2-09`).
 *
 * Security & soundness invariants:
 *  - Certified paths NEVER trust a cached boolean verdict; every cache read replays the stored
 *    evidence bundle through `replayEvidenceCacheBundle` and an independent certificate replayer.
 *  - Safe file I/O: rejects symlinks, non-regular files, and FIFOs before/during open via
 *    `lstatSync` + `O_NOFOLLOW | O_NONBLOCK` (guarded for `win32`) + `fstatSync` + bounded chunked read.
 *  - Atomic writes use `O_CREAT | O_EXCL | O_NOFOLLOW` with mode `0o600` + `renameSync` + LRU eviction.
 *  - CI attestation graduation checks Ed25519 signature over `(image_sha256, evidence_sha256, statement_id)`
 *    AND live independent certificate replay before returning `provenance: "ci_signed_replayed"`.
 */
import { randomBytes } from "node:crypto";
import {
  closeSync,
  constants,
  fstatSync,
  lstatSync,
  mkdirSync,
  openSync,
  readdirSync,
  readSync,
  renameSync,
  unlinkSync,
  utimesSync,
  writeSync,
} from "node:fs";
import { join } from "node:path";

import { asArr, asObj, asString, objGet, parseJson, type JsonObject } from "../../catalog/json.ts";
import { verifyCiAttestation, type SignedCiAttestation } from "../../receipt/ed25519.ts";
import { computeDimacsCnfSha256, verifyLratProof } from "../../verify/dimacs-lrat.ts";
import {
  replayEvidenceCacheBundle,
  type CertificateReplayer,
  type EvidenceCacheBundle,
  type EvidenceCertificateKind,
  type EvidenceReplayRequest,
} from "./evidence-cache.ts";

export const EVIDENCE_CACHE_DEFAULT_MAX_BYTES = 100 * 1024 * 1024;
export const EVIDENCE_CACHE_MAX_ENTRY_BYTES = 16 * 1024 * 1024 + 65_536;
export const LRAT_BUNDLE_SCHEMA = "zerolang-lrat-bundle-v1";

const HEX64_RE = /^[0-9a-f]{64}$/;
const SHA256_PREF_RE = /^sha256:[0-9a-f]{64}$/;
const EVIDENCE_FILE_RE = /^[0-9a-f]{64}\.evidence\.json$/;

const POSIX_O_NOFOLLOW = process.platform === "win32" ? 0 : constants.O_NOFOLLOW;
const POSIX_O_NONBLOCK = process.platform === "win32" ? 0 : constants.O_NONBLOCK;

export type EvidenceCacheWriteResult =
  | {
      readonly written: true;
      readonly path: string;
      readonly bytes: number;
      readonly evictedEntries: number;
      readonly evictedBytes: number;
    }
  | {
      readonly written: false;
      readonly reason: string;
    };

export type EvidenceCacheDiskReplayResult =
  | {
      readonly ok: true;
      readonly hit: true;
      readonly provenance: "cache_replayed_verified";
      readonly bundle_sha256: string;
      readonly certificate_sha256: string;
      readonly replayMs: number;
    }
  | {
      readonly ok: false;
      readonly hit: boolean;
      readonly code:
        | "cache-miss"
        | "cache-io-rejected"
        | "cache-schema-invalid"
        | "cache-digest-mismatch"
        | "cache-binding-mismatch"
        | "cache-replay-rejected";
      readonly message: string;
      readonly replayMs: number;
    };

export type CiAttestationGraduationResult =
  | {
      readonly ok: true;
      readonly provenance: "ci_signed_replayed";
      readonly signer_key_id: string;
      readonly bundle_sha256: string;
      readonly certificate_sha256: string;
      readonly replayMs: number;
    }
  | {
      readonly ok: false;
      readonly code:
        | "attestation-invalid"
        | "attestation-binding-mismatch"
        | "cache-schema-invalid"
        | "cache-digest-mismatch"
        | "cache-binding-mismatch"
        | "cache-replay-rejected";
      readonly message: string;
      readonly replayMs: number;
    };

function evidenceFileName(bundleSha256: string): string {
  return `${bundleSha256}.evidence.json`;
}

function isSafeDirectory(dir: string, createIfMissing: boolean): boolean {
  if (typeof dir !== "string" || dir.trim().length === 0) return false;
  try {
    const st = lstatSync(dir);
    return !st.isSymbolicLink() && st.isDirectory();
  } catch {
    if (!createIfMissing) return false;
    try {
      mkdirSync(dir, { recursive: true, mode: 0o700 });
      const st = lstatSync(dir);
      return !st.isSymbolicLink() && st.isDirectory();
    } catch {
      return false;
    }
  }
}

function readRegularFileBoundedNoFollow(
  filePath: string,
  maxBytes: number,
): { readonly ok: true; readonly text: string } | { readonly ok: false; readonly missing: boolean; readonly message: string } {
  let lst: ReturnType<typeof lstatSync>;
  try {
    lst = lstatSync(filePath);
  } catch (err) {
    const code = (err as NodeJS.ErrnoException).code;
    if (code === "ENOENT") {
      return { ok: false, missing: true, message: "evidence cache entry not found" };
    }
    return { ok: false, missing: false, message: `failed to stat evidence cache entry: ${String(code)}` };
  }
  if (lst.isSymbolicLink() || !lst.isFile()) {
    return { ok: false, missing: false, message: "evidence cache entry must be a regular non-symlink file" };
  }
  if (lst.size <= 0 || lst.size > maxBytes) {
    return { ok: false, missing: false, message: `evidence cache entry size ${String(lst.size)} out of bounds` };
  }

  let fd: number | null = null;
  try {
    const flags = constants.O_RDONLY | POSIX_O_NOFOLLOW | POSIX_O_NONBLOCK;
    fd = openSync(filePath, flags);
    const fst = fstatSync(fd);
    if (!fst.isFile() || fst.size <= 0 || fst.size > maxBytes) {
      return { ok: false, missing: false, message: "opened evidence cache entry is not a bounded regular file" };
    }
    const chunks: Buffer[] = [];
    const buf = Buffer.allocUnsafe(65_536);
    let total = 0;
    for (;;) {
      const n = readSync(fd, buf, 0, buf.length, null);
      if (n <= 0) break;
      total += n;
      if (total > maxBytes) {
        return { ok: false, missing: false, message: "evidence cache entry exceeded max byte cap while reading" };
      }
      chunks.push(Buffer.from(buf.subarray(0, n)));
    }
    return { ok: true, text: Buffer.concat(chunks, total).toString("utf8") };
  } catch (err) {
    return {
      ok: false,
      missing: false,
      message: `failed to open/read evidence cache entry: ${err instanceof Error ? err.message : String(err)}`,
    };
  } finally {
    if (fd !== null) {
      try {
        closeSync(fd);
      } catch {
        // ignore close errors
      }
    }
  }
}

function asStringField(obj: JsonObject, key: string): string | null {
  return asString(objGet(obj, key));
}

function decodeEvidenceCacheBundleJson(rawText: string): EvidenceCacheBundle | null {
  // Parse at the same bound the writer allows: a bundle the store accepted must parse on replay,
  // so the cap here is the entry cap rather than the generic document cap.
  const jp = parseJson(rawText, EVIDENCE_CACHE_MAX_ENTRY_BYTES);
  if (!jp.ok) return null;
  const obj = asObj(jp.value);
  if (obj === null) return null;
  const schema = asStringField(obj, "schema");
  const statementId = asStringField(obj, "statement_id");
  const buildFp = asStringField(obj, "verifier_build_fingerprint");
  const toolsLock = asStringField(obj, "tools_lock_sha256");
  const certKindRaw = asStringField(obj, "certificate_kind");
  const certPayload = asStringField(obj, "certificate_payload");
  const certSha = asStringField(obj, "certificate_sha256");
  const bundleSha = asStringField(obj, "bundle_sha256");
  const vcDigestsRaw = asArr(objGet(obj, "vc_digests"));

  if (
    schema !== "zerolang-evidence-cache-v1" ||
    statementId === null ||
    buildFp === null ||
    toolsLock === null ||
    (certKindRaw !== "lrat" && certKindRaw !== "hol_cakeml_cert") ||
    certPayload === null ||
    certSha === null ||
    bundleSha === null ||
    vcDigestsRaw === null
  ) {
    return null;
  }

  const vcDigests: string[] = [];
  for (let i = 0; i < vcDigestsRaw.length; i++) {
    const item = asString(vcDigestsRaw[i] ?? null);
    if (item === null) return null;
    vcDigests.push(item);
  }

  return {
    schema,
    statement_id: statementId,
    verifier_build_fingerprint: buildFp,
    tools_lock_sha256: toolsLock,
    vc_digests: vcDigests,
    certificate_kind: certKindRaw as EvidenceCertificateKind,
    certificate_payload: certPayload,
    certificate_sha256: certSha,
    bundle_sha256: bundleSha,
  };
}

function evictEvidenceCacheLru(
  cacheDir: string,
  maxBytes: number,
  protectName: string,
): { readonly evictedEntries: number; readonly evictedBytes: number } {
  let names: string[];
  try {
    names = readdirSync(cacheDir);
  } catch {
    return { evictedEntries: 0, evictedBytes: 0 };
  }
  const entries: Array<{ readonly name: string; readonly fullPath: string; readonly size: number; readonly mtimeMs: number }> = [];
  let total = 0;
  for (let i = 0; i < names.length; i++) {
    const name = names[i]!;
    if (!EVIDENCE_FILE_RE.test(name)) continue;
    const fullPath = join(cacheDir, name);
    try {
      const st = lstatSync(fullPath);
      if (st.isSymbolicLink() || !st.isFile()) continue;
      entries.push({ name, fullPath, size: st.size, mtimeMs: st.mtimeMs });
      total += st.size;
    } catch {
      // skip vanished files
    }
  }
  if (total <= maxBytes) return { evictedEntries: 0, evictedBytes: 0 };
  entries.sort((a, b) => (a.mtimeMs !== b.mtimeMs ? a.mtimeMs - b.mtimeMs : a.name < b.name ? -1 : a.name > b.name ? 1 : 0));
  let evictedEntries = 0;
  let evictedBytes = 0;
  for (let i = 0; i < entries.length && total > maxBytes; i++) {
    const e = entries[i]!;
    if (e.name === protectName) continue;
    try {
      unlinkSync(e.fullPath);
      total -= e.size;
      evictedEntries += 1;
      evictedBytes += e.size;
    } catch {
      // ignore concurrent unlink
    }
  }
  return { evictedEntries, evictedBytes };
}

/**
 * Atomically writes a validated evidence bundle to `cacheDir` keyed by `bundle.bundle_sha256`.
 */
export function writeEvidenceCacheEntry(
  cacheDir: string,
  bundle: EvidenceCacheBundle,
  maxBytes: number = EVIDENCE_CACHE_DEFAULT_MAX_BYTES,
): EvidenceCacheWriteResult {
  if (!HEX64_RE.test(bundle.bundle_sha256)) {
    return { written: false, reason: "invalid bundle_sha256 key" };
  }
  if (!Number.isSafeInteger(maxBytes) || maxBytes <= 0) {
    return { written: false, reason: `invalid cache maxBytes budget (${String(maxBytes)})` };
  }
  if (!isSafeDirectory(cacheDir, true)) {
    return { written: false, reason: "cacheDir is missing, not a directory, or a symlink" };
  }
  const serialized = JSON.stringify(bundle);
  const byteLen = Buffer.byteLength(serialized, "utf8");
  if (byteLen <= 0 || byteLen > EVIDENCE_CACHE_MAX_ENTRY_BYTES) {
    return { written: false, reason: `serialized evidence bundle exceeds max bytes (${String(byteLen)})` };
  }
  // An entry larger than the whole budget can never fit: storing it would evict every older entry
  // and still leave the cache over its configured size, so refuse before touching the disk.
  if (byteLen > maxBytes) {
    return {
      written: false,
      reason: `serialized evidence bundle (${String(byteLen)} bytes) exceeds the cache budget (${String(maxBytes)} bytes)`,
    };
  }
  const fileName = evidenceFileName(bundle.bundle_sha256);
  const targetPath = join(cacheDir, fileName);
  const tmpPath = join(cacheDir, `.tmp-ev-${randomBytes(6).toString("hex")}-${String(process.pid)}.json`);

  let fd: number | null = null;
  try {
    const flags = constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | POSIX_O_NOFOLLOW;
    fd = openSync(tmpPath, flags, 0o600);
    const data = Buffer.from(serialized, "utf8");
    let offset = 0;
    while (offset < data.length) {
      offset += writeSync(fd, data, offset, data.length - offset);
    }
    closeSync(fd);
    fd = null;
    renameSync(tmpPath, targetPath);
    const evicted = evictEvidenceCacheLru(cacheDir, maxBytes, fileName);
    return {
      written: true,
      path: targetPath,
      bytes: byteLen,
      evictedEntries: evicted.evictedEntries,
      evictedBytes: evicted.evictedBytes,
    };
  } catch (err) {
    if (fd !== null) {
      try {
        closeSync(fd);
      } catch {
        // ignore
      }
    }
    try {
      unlinkSync(tmpPath);
    } catch {
      // ignore
    }
    return {
      written: false,
      reason: `atomic write failed: ${err instanceof Error ? err.message : String(err)}`,
    };
  }
}

/**
 * Reads an evidence bundle from disk with symlink/FIFO protection and replays its raw certificate
 * through `replayer` before admitting a cache hit (`provenance: "cache_replayed_verified"`).
 */
export function readAndReplayEvidenceCacheEntry(
  cacheDir: string,
  bundleSha256: string,
  request: EvidenceReplayRequest,
  replayer: CertificateReplayer,
  touchMtime: boolean = true,
): EvidenceCacheDiskReplayResult {
  const startNs = process.hrtime.bigint();
  const elapsedMs = (): number => Number(process.hrtime.bigint() - startNs) / 1_000_000;

  if (!HEX64_RE.test(bundleSha256)) {
    return {
      ok: false,
      hit: false,
      code: "cache-schema-invalid",
      message: "bundleSha256 lookup key must be 64-char lowercase hex",
      replayMs: elapsedMs(),
    };
  }
  if (!isSafeDirectory(cacheDir, false)) {
    return {
      ok: false,
      hit: false,
      code: "cache-miss",
      message: "evidence cache directory does not exist or is unsafe",
      replayMs: elapsedMs(),
    };
  }
  const entryPath = join(cacheDir, evidenceFileName(bundleSha256));
  const read = readRegularFileBoundedNoFollow(entryPath, EVIDENCE_CACHE_MAX_ENTRY_BYTES);
  if (!read.ok) {
    return {
      ok: false,
      hit: false,
      code: read.missing ? "cache-miss" : "cache-io-rejected",
      message: read.message,
      replayMs: elapsedMs(),
    };
  }

  const bundle = decodeEvidenceCacheBundleJson(read.text);
  if (bundle === null) {
    return {
      ok: false,
      hit: true,
      code: "cache-schema-invalid",
      message: "stored evidence cache JSON failed schema validation",
      replayMs: elapsedMs(),
    };
  }
  if (bundle.bundle_sha256 !== bundleSha256) {
    return {
      ok: false,
      hit: true,
      code: "cache-digest-mismatch",
      message: `content-addressed key mismatch: expected ${bundleSha256}, stored ${bundle.bundle_sha256}`,
      replayMs: elapsedMs(),
    };
  }

  const replayed = replayEvidenceCacheBundle(bundle, request, replayer);
  if (!replayed.ok) {
    return {
      ok: false,
      hit: true,
      code: replayed.code,
      message: replayed.message,
      replayMs: elapsedMs(),
    };
  }

  if (touchMtime) {
    const nowSec = Date.now() / 1000;
    try {
      utimesSync(entryPath, nowSec, nowSec);
    } catch {
      // non-fatal on read-only mounts
    }
  }
  return {
    ok: true,
    hit: true,
    provenance: "cache_replayed_verified",
    bundle_sha256: replayed.bundle_sha256,
    certificate_sha256: replayed.certificate_sha256,
    replayMs: elapsedMs(),
  };
}

/**
 * Serializes a per-VC LRAT proof map into the canonical `zerolang-lrat-bundle-v1` payload string.
 */
export function encodeLratCertificatePayload(proofsByVcDigest: ReadonlyMap<string, string>): string {
  const keys = Array.from(proofsByVcDigest.keys()).sort();
  const proofs: Record<string, string> = {};
  for (let i = 0; i < keys.length; i++) {
    const k = keys[i]!;
    proofs[k] = proofsByVcDigest.get(k)!;
  }
  return JSON.stringify({
    schema: LRAT_BUNDLE_SCHEMA,
    proofs,
  });
}

/**
 * Creates a standalone fail-closed LRAT certificate replayer backed by `src/verify/dimacs-lrat.ts`.
 * Every VC digest in `vc_digests` must match its live DIMACS CNF SHA-256 and pass `verifyLratProof`.
 */
export function createLratBundleReplayer(
  dimacsByVcDigest: ReadonlyMap<string, string>,
): CertificateReplayer {
  return ({ certificate_kind, certificate_payload, vc_digests }) => {
    if (certificate_kind !== "lrat") {
      return { ok: false, detail: `expected certificate_kind 'lrat', got '${certificate_kind}'` };
    }
    // Parse the certificate at the same bound the bundle may carry it in: a payload accepted by
    // createEvidenceCacheBundle (up to MAX_CERTIFICATE_BYTES) must not be rejected here as JSON.
    const jp = parseJson(certificate_payload, EVIDENCE_CACHE_MAX_ENTRY_BYTES);
    if (!jp.ok) {
      return { ok: false, detail: "LRAT certificate payload must be valid JSON" };
    }
    const obj = asObj(jp.value);
    if (obj === null) {
      return { ok: false, detail: "LRAT certificate payload must be a JSON object" };
    }
    const bundleSchema = asStringField(obj, "schema");
    if (bundleSchema !== LRAT_BUNDLE_SCHEMA) {
      return { ok: false, detail: `unexpected LRAT bundle schema '${String(bundleSchema)}'` };
    }
    const proofsObj = asObj(objGet(obj, "proofs"));
    if (proofsObj === null) {
      return { ok: false, detail: "LRAT bundle 'proofs' field must be an object" };
    }
    const proofKeys = [...proofsObj.keys].sort();
    const expectedKeys = [...vc_digests].sort();
    if (proofKeys.length !== expectedKeys.length) {
      return { ok: false, detail: "LRAT bundle proof count does not match vc_digests" };
    }
    for (let i = 0; i < expectedKeys.length; i++) {
      const vcDigest = expectedKeys[i]!;
      if (proofKeys[i] !== vcDigest) {
        return { ok: false, detail: `missing LRAT proof for VC digest ${vcDigest}` };
      }
      const lratText = asString(objGet(proofsObj, vcDigest));
      if (lratText === null || lratText.length === 0) {
        return { ok: false, detail: `invalid LRAT text for VC digest ${vcDigest}` };
      }
      const dimacsText = dimacsByVcDigest.get(vcDigest);
      if (dimacsText === undefined) {
        return { ok: false, detail: `missing live DIMACS CNF for VC digest ${vcDigest}` };
      }
      const actualCnfDigest = computeDimacsCnfSha256(dimacsText).replace(/^sha256:/, "");
      if (actualCnfDigest !== vcDigest) {
        return { ok: false, detail: `live DIMACS CNF SHA-256 mismatch for VC digest ${vcDigest}` };
      }
      const checked = verifyLratProof(dimacsText, lratText);
      if (!checked.ok) {
        return { ok: false, detail: `LRAT replay failed for ${vcDigest}: ${checked.code}: ${checked.message}` };
      }
    }
    return { ok: true };
  };
}

/**
 * Graduates a verified Ed25519 CI attestation (`ci_signed_unreplayed`) to `ci_signed_replayed`
 * ONLY after verifying the signature over `(image_sha256, evidence_sha256, statement_id)` AND
 * independently replaying the bound evidence bundle through `replayer`.
 */
export function graduateCiAttestationAfterReplay(input: {
  readonly attestation: SignedCiAttestation;
  readonly publicKeyPem: string;
  readonly expectedImageSha256: string;
  readonly bundle: EvidenceCacheBundle;
  readonly request: EvidenceReplayRequest;
  readonly replayer: CertificateReplayer;
}): CiAttestationGraduationResult {
  const startNs = process.hrtime.bigint();
  const elapsedMs = (): number => Number(process.hrtime.bigint() - startNs) / 1_000_000;

  if (!SHA256_PREF_RE.test(input.expectedImageSha256)) {
    return {
      ok: false,
      code: "attestation-binding-mismatch",
      message: "expectedImageSha256 must be sha256:<64 hex>",
      replayMs: elapsedMs(),
    };
  }

  const sigCheck = verifyCiAttestation(input.attestation, input.publicKeyPem);
  if (!sigCheck.ok) {
    return {
      ok: false,
      code: "attestation-invalid",
      message: `${sigCheck.code}: ${sigCheck.message}`,
      replayMs: elapsedMs(),
    };
  }

  const expectedEvidenceSha = `sha256:${input.bundle.bundle_sha256}`;
  const expectedStatementSha = `sha256:${input.request.expected_statement_id}`;
  if (
    input.attestation.image_sha256 !== input.expectedImageSha256 ||
    input.attestation.evidence_sha256 !== expectedEvidenceSha ||
    input.attestation.statement_id !== expectedStatementSha
  ) {
    return {
      ok: false,
      code: "attestation-binding-mismatch",
      message: "CI attestation (image_sha256, evidence_sha256, statement_id) does not match live evidence bundle",
      replayMs: elapsedMs(),
    };
  }

  const replayed = replayEvidenceCacheBundle(input.bundle, input.request, input.replayer);
  if (!replayed.ok) {
    return {
      ok: false,
      code: replayed.code,
      message: replayed.message,
      replayMs: elapsedMs(),
    };
  }

  return {
    ok: true,
    provenance: "ci_signed_replayed",
    signer_key_id: sigCheck.signer_key_id,
    bundle_sha256: replayed.bundle_sha256,
    certificate_sha256: replayed.certificate_sha256,
    replayMs: elapsedMs(),
  };
}
