import { test } from "node:test";
import assert from "node:assert/strict";

import { proveFiles, shardOf } from "../scripts/prove-shard.ts";

test("the shards cover every proof file exactly once", () => {
  const all = proveFiles();
  assert.ok(all.length > 0, "the suite has files");
  for (const shards of [1, 2, 3, 4]) {
    const seen: string[] = [];
    for (let shard = 1; shard <= shards; shard++) {
      const files = shardOf(all, shard, shards);
      assert.ok(files.length > 0, `shard ${String(shard)} of ${String(shards)} is not empty`);
      seen.push(...files);
    }
    assert.deepEqual([...seen].sort(), all, `every file runs once with ${String(shards)} shards`);
    assert.equal(new Set(seen).size, seen.length, `no file runs twice with ${String(shards)} shards`);
  }
});

test("a shard counts from one and refuses anything else", () => {
  const all = proveFiles();
  assert.deepEqual(shardOf(all, 1, 1), all, "one shard is the whole suite");
  assert.throws(() => shardOf(all, 0, 2), /is not a shard/);
  assert.throws(() => shardOf(all, 3, 2), /is not a shard/);
});

test("the suite holds the proof, side-channel and checker files", () => {
  const all = proveFiles();
  assert.ok(all.includes("test/ir-transfer-proofs.test.ts"), "the transfer proofs are in the suite");
  assert.ok(all.includes("test/experimental/independent-proof-check.test.ts"), "the checker is in the suite");
  assert.ok(
    all.some((file) => file.startsWith("test/experimental/side-channel")),
    "the side-channel proofs are in the suite",
  );
  assert.ok(
    all.every((file) => file.endsWith(".test.ts")),
    "only test files are run",
  );
});
