import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { chmodSync, mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";

import { runExternalProofChecker, type CertifiedCheckerSpec } from "../src/verify/external-proof-checker.ts";

function sha(text: string): string {
  return "sha256:" + createHash("sha256").update(text, "utf8").digest("hex");
}

function writeExec(path: string, body: string): string {
  writeFileSync(path, body, "utf8");
  chmodSync(path, 0o755);
  return sha(body);
}

test("runExternalProofChecker accepts pinned outside-repo binary with exact VERIFIED stdout and sanitized env", () => {
  const work = mkdtempSync(join(tmpdir(), "zerolang-ext-checker-"));
  try {
    const trustedDir = join(work, "trusted-root");
    const producerDir = join(work, "producer-repo");
    mkdirSync(trustedDir, { recursive: true });
    mkdirSync(producerDir, { recursive: true });

    const checkerScript = [
      "#!/bin/sh",
      'if [ "$LC_ALL" != "C" ] || [ -n "$PATH" ] || [ -n "$ZEROLANG_SECRET_LEAK" ]; then',
      '  echo "ENV_LEAK"',
      "  exit 1",
      "fi",
      'echo "VERIFIED"',
      "exit 0",
      "",
    ].join("\n");
    const binPath = join(trustedDir, "zero-hol-check");
    const binSha = writeExec(binPath, checkerScript);

    const lockText = '{"checker":"zero-hol-check","version":"1.0.0"}\n';
    const lockPath = join(trustedDir, "checker.lock.json");
    writeFileSync(lockPath, lockText, "utf8");
    const lockSha = sha(lockText);

    const vcPath = join(producerDir, "vc.smt2");
    const proofPath = join(producerDir, "proof.lrat");
    writeFileSync(vcPath, "(assert false)\n", "utf8");
    writeFileSync(proofPath, "1 0 0\n", "utf8");

    const spec: CertifiedCheckerSpec = {
      checkerId: "zero-hol-check-v1",
      binaryPath: binPath,
      expectedBinarySha256: binSha,
      basisFfiSha256: "sha256:" + "a".repeat(64),
      lockfilePath: lockPath,
      expectedLockfileSha256: lockSha,
      producerWritableRoots: [producerDir],
      allowCache: false,
    };

    const prevLeak = process.env["ZEROLANG_SECRET_LEAK"];
    process.env["ZEROLANG_SECRET_LEAK"] = "must-not-propagate";
    try {
      const ok = runExternalProofChecker(spec, vcPath, proofPath);
      assert.equal(ok.ok, true, ok.ok ? "" : ok.message);
      if (ok.ok) {
        assert.equal(ok.stdoutToken, "VERIFIED");
        assert.equal(ok.binarySha256, binSha);
        assert.equal(ok.lockfileSha256, lockSha);
      }
    } finally {
      if (prevLeak === undefined) delete process.env["ZEROLANG_SECRET_LEAK"];
      else process.env["ZEROLANG_SECRET_LEAK"] = prevLeak;
    }
  } finally {
    rmSync(work, { recursive: true, force: true });
  }
});

test("runExternalProofChecker negative controls reject cache, absent/tampered binary, altered lockfile, producer-root binary, symlinks, stale stdout, and non-zero exit", () => {
  const work = mkdtempSync(join(tmpdir(), "zerolang-ext-checker-neg-"));
  try {
    const trustedDir = join(work, "trusted-root");
    const producerDir = join(work, "producer-repo");
    mkdirSync(trustedDir, { recursive: true });
    mkdirSync(producerDir, { recursive: true });

    const goodScript = '#!/bin/sh\necho "VERIFIED"\n';
    const binPath = join(trustedDir, "zero-hol-check");
    const binSha = writeExec(binPath, goodScript);

    const lockText = '{"checker":"v1"}\n';
    const lockPath = join(trustedDir, "checker.lock.json");
    writeFileSync(lockPath, lockText, "utf8");
    const lockSha = sha(lockText);

    const vcPath = join(producerDir, "vc.smt2");
    const proofPath = join(producerDir, "proof.lrat");
    writeFileSync(vcPath, "(assert false)\n", "utf8");
    writeFileSync(proofPath, "1 0 0\n", "utf8");

    const base: CertifiedCheckerSpec = {
      checkerId: "zero-hol-check-v1",
      binaryPath: binPath,
      expectedBinarySha256: binSha,
      basisFfiSha256: "sha256:" + "b".repeat(64),
      lockfilePath: lockPath,
      expectedLockfileSha256: lockSha,
      producerWritableRoots: [producerDir],
      allowCache: false,
    };

    const rCache = runExternalProofChecker({ ...base, allowCache: true }, vcPath, proofPath);
    assert.equal(rCache.ok, false);
    if (!rCache.ok) assert.equal(rCache.code, "checker-cache-forbidden");

    const rAbsent = runExternalProofChecker({ ...base, binaryPath: join(trustedDir, "missing") }, vcPath, proofPath);
    assert.equal(rAbsent.ok, false);
    if (!rAbsent.ok) assert.equal(rAbsent.code, "checker-file-missing");

    const rBadBin = runExternalProofChecker({ ...base, expectedBinarySha256: "sha256:" + "0".repeat(64) }, vcPath, proofPath);
    assert.equal(rBadBin.ok, false);
    if (!rBadBin.ok) assert.equal(rBadBin.code, "checker-binary-digest-mismatch");

    const rBadLock = runExternalProofChecker({ ...base, expectedLockfileSha256: "sha256:" + "1".repeat(64) }, vcPath, proofPath);
    assert.equal(rBadLock.ok, false);
    if (!rBadLock.ok) assert.equal(rBadLock.code, "checker-lockfile-digest-mismatch");

    const prodBin = join(producerDir, "producer-checker");
    const prodBinSha = writeExec(prodBin, goodScript);
    const rProd = runExternalProofChecker(
      { ...base, binaryPath: prodBin, expectedBinarySha256: prodBinSha },
      vcPath,
      proofPath,
    );
    assert.equal(rProd.ok, false);
    if (!rProd.ok) assert.equal(rProd.code, "checker-inside-producer-root");

    const symBin = join(trustedDir, "symlink-checker");
    symlinkSync(binPath, symBin);
    const rSym = runExternalProofChecker({ ...base, binaryPath: symBin }, vcPath, proofPath);
    assert.equal(rSym.ok, false);
    if (!rSym.ok) assert.equal(rSym.code, "checker-symlink-forbidden");

    const staleBin = join(trustedDir, "stale-checker");
    const staleSha = writeExec(staleBin, '#!/bin/sh\necho "stale"\necho "VERIFIED"\n');
    const rStale = runExternalProofChecker(
      { ...base, binaryPath: staleBin, expectedBinarySha256: staleSha },
      vcPath,
      proofPath,
    );
    assert.equal(rStale.ok, false);
    if (!rStale.ok) assert.equal(rStale.code, "checker-stdout-mismatch");

    const failBin = join(trustedDir, "fail-checker");
    const failSha = writeExec(failBin, '#!/bin/sh\necho "VERIFIED"\nexit 1\n');
    const rExit = runExternalProofChecker(
      { ...base, binaryPath: failBin, expectedBinarySha256: failSha },
      vcPath,
      proofPath,
    );
    assert.equal(rExit.ok, false);
    if (!rExit.ok) assert.equal(rExit.code, "checker-nonzero-exit");

    // SIGTERM-ignoring checker MUST be forcefully terminated with SIGKILL when timeoutMs elapses (`#discussion_r5069597116`).
    const hangBin = join(trustedDir, "hang-checker");
    const hangSha = writeExec(hangBin, '#!/bin/sh\ntrap "" TERM\nwhile true; do :; done\n');
    const t0 = Date.now();
    const rTimeout = runExternalProofChecker(
      { ...base, binaryPath: hangBin, expectedBinarySha256: hangSha, timeoutMs: 120 },
      vcPath,
      proofPath,
    );
    const elapsed = Date.now() - t0;
    assert.equal(rTimeout.ok, false);
    assert.ok(elapsed < 3000, `SIGTERM-ignoring checker blocked for ${String(elapsed)}ms`);

    // Non-regular FIFO input without a writer MUST be rejected immediately (never hang on open).
    const fifoPath = join(producerDir, "input.fifo");
    const mk = spawnSync("mkfifo", [fifoPath], { encoding: "utf8" });
    if (mk.status === 0) {
      const tFifo = Date.now();
      const rFifo = runExternalProofChecker(base, fifoPath, proofPath);
      assert.equal(rFifo.ok, false);
      assert.ok(Date.now() - tFifo < 1500, "FIFO input must fail immediately without blocking");
    }

    // Checker MUST receive immutable staged snapshots outside producerDir (never live producer paths).
    const isolateBin = join(trustedDir, "isolate-check");
    const isolateSha = writeExec(
      isolateBin,
      [
        "#!/bin/sh",
        `case "$1" in "${producerDir}"*) echo "UNSTAGED_VC"; exit 1 ;; esac`,
        `case "$2" in "${producerDir}"*) echo "UNSTAGED_PROOF"; exit 1 ;; esac`,
        'echo "VERIFIED"',
        "",
      ].join("\n"),
    );
    const rIso = runExternalProofChecker(
      { ...base, binaryPath: isolateBin, expectedBinarySha256: isolateSha },
      vcPath,
      proofPath,
    );
    assert.equal(rIso.ok, true, rIso.ok ? "" : rIso.message);

    // Staging root (or TMPDIR) inside a producer-writable directory MUST fail closed.
    const prevTmpdir = process.env["TMPDIR"];
    try {
      process.env["TMPDIR"] = producerDir;
      const rTmpProd = runExternalProofChecker(base, vcPath, proofPath);
      assert.equal(rTmpProd.ok, false, "TMPDIR inside producerWritableRoots must be rejected");
      if (!rTmpProd.ok) assert.equal(rTmpProd.code, "checker-staging-inside-producer-root");

      // Non-sticky world-writable staging root (0o777) MUST fail closed.
      const unsafeTmp = join(work, "unsafe-world-writable-tmp");
      mkdirSync(unsafeTmp, { recursive: true });
      chmodSync(unsafeTmp, 0o777);
      process.env["TMPDIR"] = unsafeTmp;
      const rTmpUnsafe = runExternalProofChecker(base, vcPath, proofPath);
      assert.equal(rTmpUnsafe.ok, false, "non-sticky world-writable TMPDIR must be rejected");
      if (!rTmpUnsafe.ok) assert.equal(rTmpUnsafe.code, "checker-staging-dir-unsafe");
    } finally {
      if (prevTmpdir === undefined) delete process.env["TMPDIR"];
      else process.env["TMPDIR"] = prevTmpdir;
    }
  } finally {
    rmSync(work, { recursive: true, force: true });
  }
});
