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
import { cpSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";

import {
  CATALOG_CUTOVER_KNOWN_GAPS,
  formatCatalogShadowDiffs,
  verifyCatalogBundleShadow,
  type CatalogShadowDiff,
} from "../src/catalog/verify-ir.ts";

type BaselineBundle = {
  path: string;
  target: string;
  verification_mode: string;
  commands: {
    catalog_verify: { ok: boolean; code: string };
  };
};

type BaselineDoc = {
  bundles: BaselineBundle[];
};

const ROOT = process.cwd();
const BASELINE = JSON.parse(
  readFileSync(join(ROOT, "test/fixtures/verifier-baseline.json"), "utf8"),
) as BaselineDoc;

test("step7 catalog shadow mode: 84/94 bundles match (80 accepted + 4 refused), 0 false acceptances, 10 documented gaps pinned", () => {
  const unexpected: CatalogShadowDiff[] = [];
  const knownGapsSeen: string[] = [];
  let bothAccepted = 0;
  let bothRefused = 0;
  let auditedSyscallMatched = 0;
  let selfVerifiedMatched = 0;
  let falseAcceptances = 0;
  let totalExactInsns = 0;
  let totalHavocInsns = 0;

  for (const b of BASELINE.bundles) {
    const dir = join(ROOT, b.path);
    const res = verifyCatalogBundleShadow(dir);

    // Baseline integrity check on legacy `verifyCatalogBundle`
    assert.equal(res.oldResult.ok, b.commands.catalog_verify.ok, `${b.path}: legacy ok drifted`);
    assert.equal(res.oldResult.code, b.commands.catalog_verify.code, `${b.path}: legacy code drifted`);

    totalExactInsns += res.irResult.exactCount;
    totalHavocInsns += res.irResult.havocCount;

    if (!res.oldResult.ok && res.irResult.ok) {
      falseAcceptances += 1;
    }

    if (res.diff !== null) {
      if (res.diff.unexpected) {
        unexpected.push(res.diff);
      } else {
        knownGapsSeen.push(res.id);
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

  // Exact accounting of all 94 catalog bundles:
  //   30 audited_syscall_primitive + 50 self_verified accepted = 80 matched acceptances
  //   4 self_verified pinned refusals = 4 matched refusals
  //   10 self_verified documented catalog-only extensions = 10 pinned known gaps
  assert.equal(auditedSyscallMatched, 30);
  assert.equal(selfVerifiedMatched, 50);
  assert.equal(bothAccepted, 80);
  assert.equal(bothRefused, 4);
  assert.deepEqual(
    knownGapsSeen.sort(),
    CATALOG_CUTOVER_KNOWN_GAPS.map((g) => g.id).sort(),
  );
  assert.equal(bothAccepted + bothRefused + knownGapsSeen.length, BASELINE.bundles.length);
  assert.ok(totalExactInsns > 2000 && totalHavocInsns > 1500);
});

test("step7 catalog shadow mode: newly proved SSE2 and SIMD bundles verify via IR with 0 shadow diffs", () => {
  const newlyProved = [
    "catalog/core/memchr_sse2@0.0.0",
    "catalog/core/memcmp_sse2@0.0.0",
    "catalog/core/strnlen_sse2@0.0.0",
    "catalog/rast/zbuf_clear@0.0.0",
    "catalog/img/linear_to_srgb@0.0.0",
  ];
  for (const rel of newlyProved) {
    const res = verifyCatalogBundleShadow(join(ROOT, rel));
    assert.equal(res.diff, null, `${rel} had shadow diff`);
    assert.equal(res.oldResult.ok, true);
    assert.equal(res.irResult.ok, true);
    assert.equal(res.irResult.code, "verified");
    assert.ok(res.irResult.havocCount > 0, `${rel} should exercise havoc-tier SSE/SIMD ops`);
  }
});

test("step7 catalog shadow mode negative: tampered digest, external call, and raw syscall fail closed identically", () => {
  const tmp = mkdtempSync(join(tmpdir(), "zerolang-step7-neg-"));
  try {
    // 1. Digest tampering on `core/strlen`
    const d1 = join(tmp, "tamper-digest");
    cpSync(join(ROOT, "catalog/core/strlen@0.0.0"), d1, { recursive: true });
    const hexPath1 = join(d1, "x86_64/code.hex");
    writeFileSync(hexPath1, readFileSync(hexPath1, "utf8").replace("31 c0", "90 90"));
    const r1 = verifyCatalogBundleShadow(d1);
    assert.equal(r1.oldResult.ok, false);
    assert.equal(r1.irResult.ok, false);
    assert.equal(r1.irResult.code, "code-digest-mismatch");
    assert.equal(r1.diff, null);

    // 2. External `call` injection in a self_verified bundle (with matching updated sha256 & length)
    const d2 = join(tmp, "external-call");
    cpSync(join(ROOT, "catalog/core/strlen@0.0.0"), d2, { recursive: true });
    const callBytes = "e8 00 00 00 00 c3\n";
    writeFileSync(join(d2, "x86_64/code.hex"), callBytes);
    const c2 = JSON.parse(readFileSync(join(d2, "contract.json"), "utf8")) as Record<string, unknown>;
    c2["code_bytes"] = 6;
    c2["code_sha256"] = "sha256:e493c9e9f5d30d9be63db57d136270e5e466bf8ff689bc8666a9a7d2b4ffbb2e";
    writeFileSync(join(d2, "contract.json"), JSON.stringify(c2, null, 2));
    const r2 = verifyCatalogBundleShadow(d2);
    assert.equal(r2.oldResult.ok, false);
    assert.equal(r2.irResult.ok, false);
    assert.equal(r2.diff, null);

    // 3. Raw `syscall` (`0f 05 c3`) inside a `self_verified` bundle
    const d3 = join(tmp, "raw-syscall");
    cpSync(join(ROOT, "catalog/core/strlen@0.0.0"), d3, { recursive: true });
    writeFileSync(join(d3, "x86_64/code.hex"), "0f 05 c3\n");
    const c3 = JSON.parse(readFileSync(join(d3, "contract.json"), "utf8")) as Record<string, unknown>;
    c3["code_bytes"] = 3;
    c3["code_sha256"] = "sha256:d15be5693d98156f20b9f6cc2b67c529a1b684dd31c6df19d97f50464ff86891";
    writeFileSync(join(d3, "contract.json"), JSON.stringify(c3, null, 2));
    const r3 = verifyCatalogBundleShadow(d3);
    assert.equal(r3.oldResult.ok, false);
    assert.equal(r3.irResult.ok, false);
    assert.equal(r3.diff, null);
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});
