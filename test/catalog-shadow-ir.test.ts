/**
 * Step 7 catalog cutover in shadow mode:
 *   - Runs both legacy `verifyCatalogBundle` and IR-backed `verifyCatalogBundleIr` across
 *     all 94 catalog bundles pinned in `test/fixtures/verifier-baseline.json`.
 *   - Fails on any unexpected difference, any false acceptance (`!old.ok && ir.ok`), or any
 *     drift from `CATALOG_CUTOVER_KNOWN_GAPS` (10 documented catalog-only extensions).
 *   - Verifies negative fail-closed tamper resistance (digest mismatch, external call,
 *     disallowed syscall) agrees between old and IR catalog verifiers.
 */
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { cpSync, existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";

import { computeBundleDigest } from "../src/catalog/validate.ts";
import { parseHexInput } from "../src/verify/parse-hex.ts";
import { discoverCatalogBundles, expectedCatalogVerifyCode } from "./catalog-discovery.ts";

import {
  CATALOG_CUTOVER_KNOWN_GAPS,
  formatCatalogShadowDiffs,
  verifyCatalogBundleShadow,
  type CatalogShadowDiff,
} from "../src/catalog/verify-ir.ts";
import { copyCatalogBundle } from "./harness.ts";

const ROOT = process.cwd();

test("step7 catalog shadow mode: every discovered native bundle matches legacy vs IR with 0 false acceptances and pinned known gaps", () => {
  const { native: liveNative } = discoverCatalogBundles(ROOT);
  assert.ok(liveNative.length >= 200, `expected >= 200 native catalog bundles, found ${liveNative.length}`);

  const unexpected: CatalogShadowDiff[] = [];
  const knownGapsSeen: string[] = [];
  let bothAccepted = 0;
  let bothRefused = 0;
  let auditedSyscallMatched = 0;
  let selfVerifiedMatched = 0;
  let expectedAudited = 0;
  let expectedSelfVerified = 0;
  let falseAcceptances = 0;
  let totalExactInsns = 0;
  let totalHavocInsns = 0;

  for (const b of liveNative) {
    if (b.verification_mode === "audited_syscall_primitive") expectedAudited += 1;
    else expectedSelfVerified += 1;

    const dir = join(ROOT, b.path);
    const res = verifyCatalogBundleShadow(dir);

    // Every live catalog bundle must pass legacy `verifyCatalogBundle`.
    assert.equal(res.oldResult.ok, true, `${b.path}: legacy catalog verify failed (${res.oldResult.code}: ${res.oldResult.message})`);
    assert.equal(res.oldResult.code, expectedCatalogVerifyCode(b), `${b.path}: legacy code drifted`);

    totalExactInsns += res.irResult.exactCount;
    totalHavocInsns += res.irResult.havocCount;

    if (!res.oldResult.ok && res.irResult.ok) {
      falseAcceptances += 1;
    }

    if (res.diff !== null) {
      if (res.diff.unexpected) {
        unexpected.push(res.diff);
      } else {
        const g = res.diff.knownGap;
        knownGapsSeen.push(g?.version !== undefined ? `${res.id}@${g.version}` : res.id);
      }
    } else if (res.oldResult.ok && res.irResult.ok) {
      bothAccepted += 1;
      if (b.verification_mode === "audited_syscall_primitive") auditedSyscallMatched += 1;
      else selfVerifiedMatched += 1;
    } else if (!res.oldResult.ok && !res.irResult.ok) {
      bothRefused += 1;
    }
  }

  assert.equal(falseAcceptances, 0, "IR catalog verifier must never accept a bundle refused by legacy catalog verifier");
  assert.equal(unexpected.length, 0, `Unexpected catalog shadow diffs:\n${formatCatalogShadowDiffs(unexpected)}`);

  assert.equal(auditedSyscallMatched, expectedAudited);
  assert.equal(selfVerifiedMatched, expectedSelfVerified - knownGapsSeen.length);
  assert.equal(bothAccepted, liveNative.length - bothRefused - knownGapsSeen.length);
  assert.equal(bothRefused, 0);
  assert.deepEqual(
    knownGapsSeen.sort(),
    CATALOG_CUTOVER_KNOWN_GAPS.map((g) => (g.version !== undefined ? `${g.id}@${g.version}` : g.id)).sort(),
  );
  assert.equal(bothAccepted + bothRefused + knownGapsSeen.length, liveNative.length);
  assert.ok(totalExactInsns > 2000 && totalHavocInsns > 1500);
});

test("step7 catalog shadow mode: newly proved SSE2 and SIMD bundles verify via IR with 0 shadow diffs", () => {
  const exactSse2 = [
    "catalog/core/memchr_sse2@0.0.0/x86_64",
    "catalog/core/memcmp_sse2@0.0.0/x86_64",
    "catalog/core/strnlen_sse2@0.0.0/x86_64",
  ];
  for (const rel of exactSse2) {
    const res = verifyCatalogBundleShadow(join(ROOT, rel));
    assert.equal(res.diff, null, `${rel} had shadow diff`);
    assert.equal(res.oldResult.ok, true);
    assert.equal(res.irResult.ok, true);
    assert.equal(res.irResult.code, "verified");
    assert.equal(res.irResult.havocCount, 0, `${rel} should now lift completely to exact-tier SSE2 IR`);
  }
  const havocFpSimd = [
    "catalog/rast/zbuf_clear@0.0.0/x86_64",
    "catalog/img/linear_to_srgb@0.0.0/x86_64",
  ];
  for (const rel of havocFpSimd) {
    const res = verifyCatalogBundleShadow(join(ROOT, rel));
    assert.equal(res.diff, null, `${rel} had shadow diff`);
    assert.equal(res.oldResult.ok, true);
    assert.equal(res.irResult.ok, true);
    assert.equal(res.irResult.code, "verified");
    assert.ok(res.irResult.havocCount > 0, `${rel} should exercise havoc-tier FP SIMD ops`);
  }
});

function resealBundleCode(bundleDir: string, hexText: string): void {
  const hexPath = existsSync(join(bundleDir, "code.hex")) ? join(bundleDir, "code.hex") : join(bundleDir, "x86_64/code.hex");
  writeFileSync(hexPath, hexText);
  const parsed = parseHexInput(hexText);
  assert.equal(parsed.ok, true);
  const codeSha = "sha256:" + createHash("sha256").update(Uint8Array.from(parsed.bytes)).digest("hex");

  const contractPath = join(bundleDir, "contract.json");
  const contract = JSON.parse(readFileSync(contractPath, "utf8")) as Record<string, unknown>;
  contract["code_bytes"] = parsed.bytes.length;
  contract["code_sha256"] = codeSha;
  writeFileSync(contractPath, JSON.stringify(contract, null, 2) + "\n");

  const manifestPath = join(bundleDir, "manifest.json");
  const manifest = JSON.parse(readFileSync(manifestPath, "utf8")) as {
    files: Record<string, string>;
    bundle_digest: string;
  };
  manifest.files["x86_64/code.hex"] =
    "sha256:" + createHash("sha256").update(readFileSync(hexPath)).digest("hex");
  manifest.files["contract.json"] =
    "sha256:" + createHash("sha256").update(readFileSync(contractPath)).digest("hex");
  manifest.bundle_digest = computeBundleDigest(
    Object.entries(manifest.files).map(([path, sha256]) => ({ path, sha256 })),
  );
  writeFileSync(manifestPath, JSON.stringify(manifest, null, 2) + "\n");
}

test("step7 catalog shadow mode negative: manifest tamper, digest mismatch, external call, and raw syscall fail closed identically", () => {
  const tmp = mkdtempSync(join(tmpdir(), "zerolang-step7-neg-"));
  try {
    // 1. Corrupted manifest digest (PR #665 thread PRRT_kwDOSejWrM7Gv43Q)
    const d0 = join(tmp, "tamper-manifest");
    copyCatalogBundle(join(ROOT, "catalog/core/strlen@0.0.0/x86_64"), d0);
    const manifestPath0 = join(d0, "manifest.json");
    const m0 = JSON.parse(readFileSync(manifestPath0, "utf8")) as { files: Record<string, string> };
    m0.files["intent.md"] = "sha256:" + "0".repeat(64);
    writeFileSync(manifestPath0, JSON.stringify(m0, null, 2) + "\n");
    const r0 = verifyCatalogBundleShadow(d0);
    assert.equal(r0.oldResult.ok, false);
    assert.equal(r0.irResult.ok, false);
    assert.equal(r0.oldResult.code, "catalog-digest-mismatch");
    assert.equal(r0.irResult.code, "catalog-digest-mismatch");
    assert.equal(r0.diff, null);

    // 2. Code tampering without updating manifest/contract
    const d1 = join(tmp, "tamper-digest");
    copyCatalogBundle(join(ROOT, "catalog/core/strlen@0.0.0/x86_64"), d1);
    const hexPath1 = join(d1, "x86_64/code.hex");
    writeFileSync(hexPath1, readFileSync(hexPath1, "utf8").replace("31 c0", "90 90"));
    const r1 = verifyCatalogBundleShadow(d1);
    assert.equal(r1.oldResult.ok, false);
    assert.equal(r1.irResult.ok, false);
    assert.equal(r1.oldResult.code, r1.irResult.code);
    assert.equal(r1.diff, null);

    // 3. Resealed external `call` injection -> must reach opcode policy (`external-call-not-allowed`)
    const d2 = join(tmp, "external-call");
    copyCatalogBundle(join(ROOT, "catalog/core/strlen@0.0.0/x86_64"), d2);
    resealBundleCode(d2, "e8 10 00 00 00 c3\n");
    const r2 = verifyCatalogBundleShadow(d2);
    assert.equal(r2.oldResult.ok, false);
    assert.equal(r2.irResult.ok, false);
    assert.equal(r2.oldResult.code, "external-call-not-allowed");
    assert.equal(r2.irResult.code, "external-call-not-allowed");
    assert.equal(r2.diff, null);

    // 4. Resealed raw `syscall` (`0f 05 c3`) inside a `self_verified` bundle -> must reach opcode policy (`opcode-not-allowed`)
    const d3 = join(tmp, "raw-syscall");
    copyCatalogBundle(join(ROOT, "catalog/core/strlen@0.0.0/x86_64"), d3);
    resealBundleCode(d3, "0f 05 c3\n");
    const r3 = verifyCatalogBundleShadow(d3);
    assert.equal(r3.oldResult.ok, false);
    assert.equal(r3.irResult.ok, false);
    assert.equal(r3.oldResult.code, "opcode-not-allowed");
    assert.equal(r3.irResult.code, "opcode-not-allowed");
    assert.equal(r3.diff, null);
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});
