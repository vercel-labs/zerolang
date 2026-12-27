import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { join } from "node:path";
import { test } from "node:test";

import { buildTrustedBlobCensus } from "../scripts/trusted-blob-census.ts";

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

  const cli = spawnSync(process.execPath, ["scripts/trusted-blob-census.ts", "--json"], {
    cwd: REPO_ROOT,
    encoding: "utf8",
  });
  assert.equal(cli.status, 0, cli.stdout + cli.stderr);
  const parsed = JSON.parse(cli.stdout) as { total_blobs: number };
  assert.equal(parsed.total_blobs, r1.total_blobs);
});
