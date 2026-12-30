import assert from "node:assert/strict";
import { cpSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";

import {
  ALL_HOST_SHIM_OSES,
  buildHostShimManifest,
  HOST_SHIM_FILES,
  HOST_SHIM_GPU_HEADER_FILE,
  hostShimOsForAppTarget,
  PINNED_HOST_SHIM_GPU_HEADER,
  PINNED_HOST_SHIM_MANIFEST,
  verifyHostShimManifest,
  verifyPinnedHostShimGpuHeader,
  verifyPinnedHostShimGpuHeaderSha256,
  verifyPinnedHostShims,
  verifyPinnedHostShimSourceSha256,
} from "../src/xplat/shim-attestation.ts";
import { buildAppTemplate } from "../scripts/build-app-templates.ts";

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

test("PINNED_HOST_SHIM_MANIFEST matches live repo shims and buildAppTemplate fails closed on 1-byte shim mutation", () => {
  const live = buildHostShimManifest(REPO_ROOT);
  assert.deepEqual(
    live,
    PINNED_HOST_SHIM_MANIFEST,
    "compiled-in PINNED_HOST_SHIM_MANIFEST must match native/app-template-{linux.c,macos.m,win32.c} on disk",
  );
  assert.equal(verifyPinnedHostShims(REPO_ROOT).ok, true);
  assert.equal(verifyPinnedHostShimGpuHeader(REPO_ROOT).ok, true);
  assert.equal(verifyPinnedHostShimGpuHeaderSha256(`sha256:${PINNED_HOST_SHIM_GPU_HEADER.sha256}`).ok, true);
  const badHdrSha = verifyPinnedHostShimGpuHeaderSha256("sha256:" + "0".repeat(64));
  assert.equal(badHdrSha.ok, false);
  if (!badHdrSha.ok) assert.equal(badHdrSha.code, "shim-digest-mismatch");

  // Positive + negative source_sha256 pin verification across all 3 OS targets.
  for (const s of PINNED_HOST_SHIM_MANIFEST.shims) {
    assert.equal(verifyPinnedHostShimSourceSha256(s.os, `sha256:${s.sha256}`).ok, true);
    assert.equal(verifyPinnedHostShimSourceSha256(s.os, s.sha256).ok, true);
    const bad = verifyPinnedHostShimSourceSha256(s.os, "sha256:" + "0".repeat(64));
    assert.equal(bad.ok, false);
    if (!bad.ok) {
      assert.equal(bad.code, "shim-digest-mismatch");
      assert.equal(bad.os, s.os);
    }
  }
  assert.equal(hostShimOsForAppTarget("linux-x86_64"), "linux");
  assert.equal(hostShimOsForAppTarget("darwin-aarch64"), "macos");
  assert.equal(hostShimOsForAppTarget("win32-x86_64"), "win32");

  // Negative: buildAppTemplate refuses to compile when any host shim OR shared native/zl-gpu-v1.h is mutated by 1 byte.
  const work = mkdtempSync(join(tmpdir(), "zerolang-build-tpl-tamper-"));
  try {
    mkdirSync(join(work, "native"), { recursive: true });
    for (const os of ALL_HOST_SHIM_OSES) {
      cpSync(join(REPO_ROOT, HOST_SHIM_FILES[os]), join(work, HOST_SHIM_FILES[os]));
    }
    cpSync(join(REPO_ROOT, HOST_SHIM_GPU_HEADER_FILE), join(work, HOST_SHIM_GPU_HEADER_FILE));
    assert.equal(verifyPinnedHostShims(work).ok, true);

    const linuxPath = join(work, HOST_SHIM_FILES.linux);
    const origLinux = readFileSync(linuxPath);
    const mutatedLinux = Buffer.from(origLinux);
    mutatedLinux[0] = (mutatedLinux[0]! ^ 0x01) & 0xff;
    writeFileSync(linuxPath, mutatedLinux);

    const buildRes = buildAppTemplate("linux-x86_64", { root: work, outDir: join(work, "out") });
    assert.equal(buildRes.ok, false, "buildAppTemplate must refuse 1-byte tampered host shim");
    if (!buildRes.ok) {
      assert.equal(buildRes.code, "shim-digest-mismatch");
    }
    writeFileSync(linuxPath, origLinux);

    // Mutate only native/zl-gpu-v1.h while all 3 OS shims remain untouched.
    const gpuHdrPath = join(work, HOST_SHIM_GPU_HEADER_FILE);
    const origHdr = readFileSync(gpuHdrPath);
    const mutatedHdr = Buffer.from(origHdr);
    mutatedHdr[0] = (mutatedHdr[0]! ^ 0x01) & 0xff;
    writeFileSync(gpuHdrPath, mutatedHdr);

    const hdrBuildRes = buildAppTemplate("linux-x86_64", { root: work, outDir: join(work, "out") });
    assert.equal(hdrBuildRes.ok, false, "buildAppTemplate must refuse 1-byte tampered native/zl-gpu-v1.h");
    if (!hdrBuildRes.ok) {
      assert.equal(hdrBuildRes.code, "shim-digest-mismatch");
    }
  } finally {
    rmSync(work, { recursive: true, force: true });
  }
});
