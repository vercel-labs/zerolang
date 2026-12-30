import assert from "node:assert/strict";
import { createHash, generateKeyPairSync } from "node:crypto";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";

import { computeProjectWaiverStatementId } from "../src/audit/exceptions.ts";
import { generateEd25519KeyPairPem } from "../src/receipt/ed25519.ts";
import {
  REVIEWER_WAIVER_SCHEMA,
  signReviewerWaiver,
  verifyReviewerWaiver,
  type ReviewerWaiverPayload,
} from "../src/receipt/signed-waivers.ts";
import { parseHexInput } from "../src/verify/parse-hex.ts";
import { verifyProject } from "../src/verify/project-verify.ts";
import { ROOT } from "./harness.ts";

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

test("verifyProject enforces Ed25519 reviewer_waiver signatures on exceptions.json fail-closed", () => {
  const work = mkdtempSync(join(tmpdir(), "zerolang-proj-signed-waiver-"));
  try {
    const fixtureSrc = join(ROOT, "test/fixtures/exceptions/valid-mem-bounds");
    const hexText = readFileSync(join(fixtureSrc, "code.hex"), "utf8");
    const parsedHex = parseHexInput(hexText);
    assert.equal(parsedHex.ok, true);
    if (!parsedHex.ok) return;
    mkdirSync(join(work, "tests"), { recursive: true });
    const appBytes = Buffer.from(parsedHex.bytes);
    writeFileSync(join(work, "app"), appBytes);
    writeFileSync(join(work, "intent.md"), "# valid-mem-bounds\n");
    writeFileSync(join(work, "tests", "public.json"), '{"cases":[]}\n');
    writeFileSync(join(work, "project.json"), readFileSync(join(fixtureSrc, "project.json"), "utf8"));
    writeFileSync(join(work, "exceptions.json"), readFileSync(join(fixtureSrc, "exceptions.json"), "utf8"));
    const imageSha = createHash("sha256").update(appBytes).digest("hex");
    const projectJson = JSON.parse(readFileSync(join(work, "project.json"), "utf8")) as {
      target: string;
      abi: string;
      ranges: Array<{ range_id: string; file_offset: number; capacity: number; used_length: number }>;
    };
    const { publicKey, privateKey } = generateKeyPairSync("ed25519");
    const pubPem = publicKey.export({ type: "spki", format: "pem" }).toString();
    const privPem = privateKey.export({ type: "pkcs8", format: "pem" }).toString();
    const keyring = { "rev-1": pubPem };

    // 1a. Negative: unsigned exceptions.json fails closed when requireSignedWaivers: true.
    const unsignedRes = verifyProject({
      projectDir: work,
      verifierVersion: "0.20.0",
      reviewerKeyring: keyring,
      reviewerClockUtc: "2026-12-30T00:00:00Z",
      requireSignedWaivers: true,
    });
    assert.equal(unsignedRes.ok, false, "unsigned exceptions must fail when requireSignedWaivers=true");
    assert.equal(unsignedRes.code, "waiver-signature-required");

    // 1b. Negative: passing reviewerKeyring WITHOUT requireSignedWaivers: true MUST STILL fail closed
    //     on unsigned exceptions (preventing attacker from stripping reviewer_waiver to bypass keyring).
    const keyringOnlyUnsigned = verifyProject({
      projectDir: work,
      verifierVersion: "0.20.0",
      reviewerKeyring: keyring,
      reviewerClockUtc: "2026-12-30T00:00:00Z",
    });
    assert.equal(keyringOnlyUnsigned.ok, false, "reviewerKeyring without requireSignedWaivers must still reject unsigned exceptions");
    assert.equal(keyringOnlyUnsigned.code, "waiver-signature-required");

    // 2. Positive: attaching a valid Ed25519 reviewer_waiver bound to per-entry (id, offset, length, bytes_sha256)
    //    and canonical axis passes verifyProject.
    const exPath = join(work, "exceptions.json");
    const exDoc = JSON.parse(readFileSync(exPath, "utf8")) as {
      schema: string;
      max_exceptions: number;
      exceptions: Array<Record<string, unknown>>;
    };
    const first = exDoc.exceptions[0]!;
    const firstRange = projectJson.ranges.find((r) => r.range_id === String(first.range_id));
    assert.ok(firstRange !== undefined, "fixture project.json must contain exception range");
    const statementId = computeProjectWaiverStatementId({
      target: projectJson.target,
      abi: projectJson.abi,
      image_sha256: imageSha,
      exception_id: String(first.id),
      range_id: String(first.range_id),
      range_file_offset: firstRange.file_offset,
      offset: Number(first.offset),
      length: Number(first.length),
      bytes_sha256: String(first.bytes_sha256),
    });
    const validWaiver = signReviewerWaiver(
      {
        schema: REVIEWER_WAIVER_SCHEMA,
        image_sha256: imageSha,
        statement_id: statementId,
        range_id: String(first.range_id),
        axis: "spatial",
        code: String(first.kind),
        reason: String(first.invariant),
        reviewer_key_id: "rev-1",
        expires_utc: "2027-01-31T00:00:00Z",
      },
      privPem,
    );
    first.reviewer_waiver = validWaiver;
    writeFileSync(exPath, JSON.stringify(exDoc, null, 2) + "\n", "utf8");

    const signedOk = verifyProject({
      projectDir: work,
      verifierVersion: "0.20.0",
      reviewerKeyring: keyring,
      reviewerClockUtc: "2026-12-30T00:00:00Z",
      requireSignedWaivers: true,
    });
    assert.equal(signedOk.ok, true, signedOk.message);
    assert.equal(signedOk.verdict, "verified_with_waivers");

    // 3. Negative: expired signed waiver fails closed.
    const expiredRes = verifyProject({
      projectDir: work,
      verifierVersion: "0.20.0",
      reviewerKeyring: keyring,
      reviewerClockUtc: "2027-02-01T00:00:00Z",
      requireSignedWaivers: true,
    });
    assert.equal(expiredRes.ok, false);
    assert.equal(expiredRes.code, "waiver-expired");

    // 4. Negative: missing keyring fails closed whenever reviewer_waiver is present.
    const noKeyRes = verifyProject({
      projectDir: work,
      verifierVersion: "0.20.0",
      reviewerClockUtc: "2026-12-30T00:00:00Z",
    });
    assert.equal(noKeyRes.ok, false);
    assert.equal(noKeyRes.code, "waiver-untrusted-key");

    // 5. Negative: widening entry.length while reusing the exact same valid Ed25519 signature MUST fail closed.
    const origLen = Number(first.length);
    first.length = origLen + 1;
    writeFileSync(exPath, JSON.stringify(exDoc, null, 2) + "\n", "utf8");
    const widenedRes = verifyProject({
      projectDir: work,
      verifierVersion: "0.20.0",
      reviewerKeyring: keyring,
      reviewerClockUtc: "2026-12-30T00:00:00Z",
      requireSignedWaivers: true,
    });
    assert.equal(widenedRes.ok, false, "widening exception length must break per-entry waiver binding");
    assert.equal(widenedRes.code, "waiver-binding-mismatch");
    first.length = origLen;

    // 6. Negative: signing waiver under wrong assurance axis ("temporal" for "mem-bounds") MUST fail closed.
    first.reviewer_waiver = signReviewerWaiver(
      {
        schema: REVIEWER_WAIVER_SCHEMA,
        image_sha256: imageSha,
        statement_id: statementId,
        range_id: String(first.range_id),
        axis: "temporal",
        code: String(first.kind),
        reason: String(first.invariant),
        reviewer_key_id: "rev-1",
        expires_utc: "2027-01-31T00:00:00Z",
      },
      privPem,
    );
    writeFileSync(exPath, JSON.stringify(exDoc, null, 2) + "\n", "utf8");
    const wrongAxisRes = verifyProject({
      projectDir: work,
      verifierVersion: "0.20.0",
      reviewerKeyring: keyring,
      reviewerClockUtc: "2026-12-30T00:00:00Z",
      requireSignedWaivers: true,
    });
    assert.equal(wrongAxisRes.ok, false, "mismatched waiver axis must fail closed");
    assert.equal(wrongAxisRes.code, "waiver-binding-mismatch");

    // 7. Negative: forged signature fails closed.
    const rawSig = Buffer.from(validWaiver.signature_base64, "base64");
    rawSig[0] = (rawSig[0]! ^ 0xff) & 0xff;
    first.reviewer_waiver = { ...validWaiver, signature_base64: rawSig.toString("base64") };
    writeFileSync(exPath, JSON.stringify(exDoc, null, 2) + "\n", "utf8");
    const forgedRes = verifyProject({
      projectDir: work,
      verifierVersion: "0.20.0",
      reviewerKeyring: keyring,
      reviewerClockUtc: "2026-12-30T00:00:00Z",
      requireSignedWaivers: true,
    });
    assert.equal(forgedRes.ok, false);
    assert.equal(forgedRes.code, "waiver-signature-invalid");

    // 8. Negative: old statement encoding (`zerolang-project-waiver-statement-v2` without absolute
    //    file offset) signed by a trusted reviewer key MUST be refused (`waiver-binding-mismatch`).
    const legacyV2Stmt = createHash("sha256")
      .update(
        `zerolang-project-waiver-statement-v2\n${projectJson.target}\n${projectJson.abi}\n${imageSha}\n${String(first.id)}\n${String(first.offset)}\n${String(first.length)}\n${String(first.bytes_sha256)}\n`,
        "utf8",
      )
      .digest("hex");
    first.reviewer_waiver = signReviewerWaiver(
      {
        schema: REVIEWER_WAIVER_SCHEMA,
        image_sha256: imageSha,
        statement_id: legacyV2Stmt,
        range_id: String(first.range_id),
        axis: "spatial",
        code: String(first.kind),
        reason: String(first.invariant),
        reviewer_key_id: "rev-1",
        expires_utc: "2027-01-31T00:00:00Z",
      },
      privPem,
    );
    writeFileSync(exPath, JSON.stringify(exDoc, null, 2) + "\n", "utf8");
    const legacyRes = verifyProject({
      projectDir: work,
      verifierVersion: "0.20.0",
      reviewerKeyring: keyring,
      reviewerClockUtc: "2026-12-30T00:00:00Z",
      requireSignedWaivers: true,
    });
    assert.equal(legacyRes.ok, false, "old v2 waiver statement encoding must be refused");
    assert.equal(legacyRes.code, "waiver-binding-mismatch");

    // 9. Negative (range-relocation attack): duplicate the exact range bytes at a second file_offset
    //    in the SAME image, sign a valid v3 waiver for the original file_offset, verify it passes,
    //    then edit ONLY project.json to relocate the range onto the identical duplicate bytes!
    //    Because v3 binds range_file_offset + abs_file_offset, relocation MUST fail closed.
    const dupAppBytes = Buffer.concat([appBytes, appBytes]);
    const dupImageSha = createHash("sha256").update(dupAppBytes).digest("hex");
    writeFileSync(join(work, "app"), dupAppBytes);
    const origRangeOff = firstRange.file_offset;
    const dupStatementId = computeProjectWaiverStatementId({
      target: projectJson.target,
      abi: projectJson.abi,
      image_sha256: dupImageSha,
      exception_id: String(first.id),
      range_id: String(first.range_id),
      range_file_offset: origRangeOff,
      offset: Number(first.offset),
      length: Number(first.length),
      bytes_sha256: String(first.bytes_sha256),
    });
    first.reviewer_waiver = signReviewerWaiver(
      {
        schema: REVIEWER_WAIVER_SCHEMA,
        image_sha256: dupImageSha,
        statement_id: dupStatementId,
        range_id: String(first.range_id),
        axis: "spatial",
        code: String(first.kind),
        reason: String(first.invariant),
        reviewer_key_id: "rev-1",
        expires_utc: "2027-01-31T00:00:00Z",
      },
      privPem,
    );
    writeFileSync(exPath, JSON.stringify(exDoc, null, 2) + "\n", "utf8");
    const beforeRelocate = verifyProject({
      projectDir: work,
      verifierVersion: "0.20.0",
      reviewerKeyring: keyring,
      reviewerClockUtc: "2026-12-30T00:00:00Z",
      requireSignedWaivers: true,
    });
    assert.equal(beforeRelocate.ok, true, beforeRelocate.message);

    // Edit ONLY project.json to relocate the range onto the duplicate identical bytes at +appBytes.length.
    firstRange.file_offset = origRangeOff + appBytes.length;
    writeFileSync(join(work, "project.json"), JSON.stringify(projectJson, null, 2) + "\n", "utf8");
    const relocatedRes = verifyProject({
      projectDir: work,
      verifierVersion: "0.20.0",
      reviewerKeyring: keyring,
      reviewerClockUtc: "2026-12-30T00:00:00Z",
      requireSignedWaivers: true,
    });
    assert.equal(relocatedRes.ok, false, "relocating a signed waiver onto duplicate bytes via project.json must fail closed");
    assert.equal(relocatedRes.code, "waiver-binding-mismatch");
  } finally {
    rmSync(work, { recursive: true, force: true });
  }
});
