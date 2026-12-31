import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";

import { ROOT } from "./harness.ts";

function discoverNodeTestFiles(root: string): string[] {
  const top = readdirSync(join(root, "test"))
    .filter((name) => name.endsWith(".test.ts"))
    .map((name) => `test/${name}`);
  const experimental = readdirSync(join(root, "test", "experimental"))
    .filter((name) => name.endsWith(".test.ts"))
    .map((name) => `test/experimental/${name}`);
  return [...top, ...experimental].sort();
}

test("ci.yml shards test:node 4 ways with matching globs and runs parity once after all shards", () => {
  const pkg = JSON.parse(readFileSync(join(ROOT, "package.json"), "utf8")) as {
    scripts: Record<string, string>;
  };
  const ci = readFileSync(join(ROOT, ".github", "workflows", "ci.yml"), "utf8");

  const testNodeCmd = pkg.scripts["test:node"] ?? "";
  assert.ok(testNodeCmd.startsWith("node --test "), `unexpected test:node script: ${testNodeCmd}`);
  const globs = testNodeCmd.slice("node --test ".length).trim();
  assert.equal(globs, "test/*.test.ts test/experimental/*.test.ts");

  assert.match(ci, /^\s*verify-node:/m, "ci.yml must define verify-node");
  assert.match(ci, /shard:\s*\[1,\s*2,\s*3,\s*4\]/, "verify-node must declare 4 shards [1, 2, 3, 4]");
  assert.ok(
    ci.includes(`node --test --test-shard=\${{ matrix.shard }}/4 ${globs}`),
    `ci.yml must run node --test --test-shard=\${{ matrix.shard }}/4 ${globs}`,
  );
  assert.match(
    ci,
    /^\s*verify:\s*\n\s*name:[^\n]*\n\s*needs:\s*\[changes,\s*build-zero,\s*verify-node\]/m,
    "verify parity job must depend on [changes, build-zero, verify-node]",
  );
  assert.ok(ci.includes("pnpm run test:parity"), "verify job must run pnpm run test:parity");
});

test("ci.yml shards verify-strict 4 ways with matching test:strict:run globs and keeps it in ci-gate", () => {
  const pkg = JSON.parse(readFileSync(join(ROOT, "package.json"), "utf8")) as {
    scripts: Record<string, string>;
  };
  const ci = readFileSync(join(ROOT, ".github", "workflows", "ci.yml"), "utf8");

  const testStrictCmd = pkg.scripts["test:strict:run"] ?? "";
  assert.ok(
    testStrictCmd.startsWith("ZERO_BIN=dist/zero node --test "),
    `unexpected test:strict:run script: ${testStrictCmd}`,
  );
  const globs = testStrictCmd.slice("ZERO_BIN=dist/zero node --test ".length).trim();
  assert.equal(globs, "test/*.test.ts test/experimental/*.test.ts");

  const strictMatch = ci.match(/^\s*verify-strict:\n([\s\S]*?)(?=^\s{2}[a-z0-9-]+:\n)/m);
  assert.ok(strictMatch !== null, "ci.yml must define verify-strict");
  const strictBlock = strictMatch[1]!;
  assert.match(strictBlock, /name:\s*Verify \(scriptc --strict binary tests, shard \$\{\{ matrix\.shard \}\} of 4\)/);
  assert.match(strictBlock, /fail-fast:\s*false/);
  assert.match(strictBlock, /shard:\s*\[1,\s*2,\s*3,\s*4\]/);
  assert.match(strictBlock, /ZERO_BIN:\s*dist\/zero/);
  assert.ok(
    strictBlock.includes(`node --test --test-shard=\${{ matrix.shard }}/4 ${globs}`),
    `verify-strict must run node --test --test-shard=\${{ matrix.shard }}/4 ${globs}`,
  );

  const gateMatch = ci.match(/^\s*ci-gate:\n([\s\S]*)/m);
  assert.ok(gateMatch !== null, "ci.yml must define ci-gate");
  assert.match(gateMatch[1]!, /-\s*verify-strict\b/, "ci-gate must depend on verify-strict");
});

test("node --test --test-shard=1..4/4 partitions every test:node file disjointly with zero omissions", () => {
  const expected = discoverNodeTestFiles(ROOT);
  assert.ok(expected.length > 0, "expected non-empty test:node suite");

  const dir = mkdtempSync(join(tmpdir(), "zerolang-node-shard-"));
  try {
    mkdirSync(join(dir, "test", "experimental"), { recursive: true });
    for (let i = 0; i < expected.length; i++) {
      const rel = expected[i]!;
      writeFileSync(
        join(dir, rel),
        `import { test } from "node:test"; test(${JSON.stringify(rel)}, () => {});\n`,
        "utf8",
      );
    }

    const childEnv: NodeJS.ProcessEnv = { ...process.env };
    delete childEnv.NODE_TEST_CONTEXT;
    delete childEnv.NODE_TEST_WORKER_ID;

    const seen: string[] = [];
    const shardCounts: number[] = [];
    for (let shard = 1; shard <= 4; shard++) {
      const run = spawnSync(
        process.execPath,
        ["--test", "--test-isolation=none", `--test-shard=${String(shard)}/4`, "--test-reporter=tap", ...expected],
        { cwd: dir, encoding: "utf8", env: childEnv },
      );
      assert.equal(run.status, 0, `shard ${String(shard)}/4 failed: ${run.stderr}`);
      const matched = Array.from(run.stdout.matchAll(/^ok \d+ - (.+)$/gm), (m) => m[1]!);
      assert.ok(matched.length > 0, `shard ${String(shard)}/4 must not be empty`);
      shardCounts.push(matched.length);
      seen.push(...matched);
    }

    const unique = new Set(seen);
    assert.equal(unique.size, seen.length, "shards must be pairwise disjoint (no duplicate files)");
    assert.deepEqual([...seen].sort(), expected, "union of 4 shards must equal the full test:node set");
    assert.equal(
      shardCounts.reduce((a, b) => a + b, 0),
      expected.length,
      "sum of shard counts must equal total test file count",
    );
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
