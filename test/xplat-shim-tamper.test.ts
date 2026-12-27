import assert from "node:assert/strict";
import { cpSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";

import {
  ALL_HOST_SHIM_OSES,
  buildHostShimManifest,
  HOST_SHIM_FILES,
  verifyHostShimManifest,
} from "../src/xplat/shim-attestation.ts";

const REPO_ROOT = join(import.meta.dirname, "..");

test("buildHostShimManifest and verifyHostShimManifest attest Linux, macOS, and Windows host shims deterministically", () => {
  const m1 = buildHostShimManifest(REPO_ROOT);
  const m2 = buildHostShimManifest(REPO_ROOT);
  assert.deepEqual(m1, m2);
  assert.equal(m1.shims.length, 3);
  for (const s of m1.shims) {
    assert.ok(s.bytes > 0, `expected non-empty shim for ${s.os}`);
  }
  const okRes = verifyHostShimManifest(REPO_ROOT, m1);
  assert.equal(okRes.ok, true);
});

test("verifyHostShimManifest negative controls catch 1-byte mutations on Linux, macOS, and Windows shims", () => {
  const pinned = buildHostShimManifest(REPO_ROOT);
  const work = mkdtempSync(join(tmpdir(), "zerolang-shim-tamper-"));
  try {
    mkdirSync(join(work, "native"), { recursive: true });
    for (const os of ALL_HOST_SHIM_OSES) {
      const rel = HOST_SHIM_FILES[os];
      cpSync(join(REPO_ROOT, rel), join(work, rel));
    }
    assert.equal(verifyHostShimManifest(work, pinned).ok, true);

    for (const os of ALL_HOST_SHIM_OSES) {
      const rel = HOST_SHIM_FILES[os];
      const full = join(work, rel);
      const orig = readFileSync(full);
      const mutated = Buffer.from(orig);
      mutated[0] = (mutated[0]! ^ 0x01) & 0xff;
      writeFileSync(full, mutated);

      const res = verifyHostShimManifest(work, pinned);
      assert.equal(res.ok, false, `1-byte mutation in ${os} shim must fail`);
      if (!res.ok) {
        assert.equal(res.code, "shim-digest-mismatch");
        assert.equal(res.os, os);
      }

      writeFileSync(full, orig);
    }

    rmSync(join(work, HOST_SHIM_FILES.win32));
    const missing = verifyHostShimManifest(work, pinned);
    assert.equal(missing.ok, false);
    if (!missing.ok) {
      assert.equal(missing.code, "shim-missing");
      assert.equal(missing.os, "win32");
    }
  } finally {
    rmSync(work, { recursive: true, force: true });
  }
});
