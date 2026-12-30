import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { test } from "node:test";

import { buildTrustedBlobCensus } from "../scripts/trusted-blob-census.ts";
import { parseHexSource } from "../src/verify/parse-hex.ts";

const REPO_ROOT = join(import.meta.dirname, "..");

test("buildTrustedBlobCensus inventories startup envelopes, native runtimes, and all 37 audited syscall bundles deterministically", () => {
  const r1 = buildTrustedBlobCensus(REPO_ROOT);
  const r2 = buildTrustedBlobCensus(REPO_ROOT);

  assert.equal(r1.schema, "zerolang-trusted-blob-census-v1");
  assert.ok(r1.counts_by_kind.startup_envelope >= 10, `expected >= 10 envelopes, got ${String(r1.counts_by_kind.startup_envelope)}`);
  assert.ok(r1.counts_by_kind.native_runtime >= 10, `expected >= 10 native files, got ${String(r1.counts_by_kind.native_runtime)}`);
  assert.equal(r1.counts_by_kind.audited_syscall_bundle, 37);
  assert.equal(r1.blocks_mechanized_certified, true);
  assert.deepEqual(r1, r2);

  for (const b of r1.blobs) {
    assert.match(b.sha256, /^[0-9a-f]{64}$/);
    assert.ok(b.bytes > 0);
  }
  const envBlobs = r1.blobs.filter((b) => b.kind === "startup_envelope");
  assert.ok(envBlobs.length >= 10);
  assert.ok(
    envBlobs.every((b) => b.proved === true),
    "all shipped startup envelopes must be live-verified via verifyStartupEnvelope",
  );
  assert.equal(
    r1.unproved_blobs,
    r1.counts_by_kind.native_runtime + r1.counts_by_kind.audited_syscall_bundle,
    "only native runtimes and audited syscall primitives remain unproved in the census",
  );

  // Syscall bundle bytes and SHA-256 MUST match decoded executable bytes, not annotated code.hex text.
  const writeEntry = r1.blobs.find((b) => b.id === "catalog/sys/write@0.0.0/x86_64");
  assert.ok(writeEntry !== undefined);
  const writeHex = readFileSync(join(REPO_ROOT, "catalog/sys/write@0.0.0/x86_64/code.hex"), "utf8");
  const parsedWrite = parseHexSource(writeHex);
  assert.equal(parsedWrite.ok, true);
  if (parsedWrite.ok && writeEntry !== undefined) {
    const execBuf = Uint8Array.from(parsedWrite.source.bytes);
    assert.equal(writeEntry.bytes, execBuf.length);
    assert.equal(writeEntry.sha256, createHash("sha256").update(execBuf).digest("hex"));
  }

  const cli = spawnSync(process.execPath, ["scripts/trusted-blob-census.ts", "--json"], {
    cwd: REPO_ROOT,
    encoding: "utf8",
  });
  assert.equal(cli.status, 0, cli.stdout + cli.stderr);
  const parsed = JSON.parse(cli.stdout) as { total_blobs: number };
  assert.equal(parsed.total_blobs, r1.total_blobs);
});
