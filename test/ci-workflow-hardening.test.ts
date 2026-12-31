import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { test } from "node:test";

import { ROOT } from "./harness.ts";

function checkWorkflowCurlPinning(yamlText: string): { ok: boolean; errors: string[] } {
  const errors: string[] = [];
  const lines = yamlText.split(/\r?\n/);
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i]!;
    if (/\bcurl\b/.test(line)) {
      const window = lines.slice(i, Math.min(lines.length, i + 6)).join("\n");
      if (/\bcurl\b[\s\S]*?\|\s*(?:sudo\s+)?(?:tar|sh|bash)\b/.test(window)) {
        errors.push(`line ${String(i + 1)}: unverified curl-to-pipe install without prior sha256sum check`);
      }
      if (!/\bsha256sum\s+-c\b/.test(window)) {
        errors.push(`line ${String(i + 1)}: curl download missing sha256sum -c verification`);
      }
    }
  }
  return { ok: errors.length === 0, errors };
}

test("CI workflow pins all curl release archives with sha256sum -c and runs arm64-crosscheck", () => {
  // Negative control: unverified curl-to-tar snippet MUST fail the checker.
  const badYaml = [
    "- name: Bad install",
    "  run: |",
    "    curl -fsSL https://example.invalid/tool.tar.xz \\",
    "      | sudo tar -xJ -C /usr/local/bin tool",
  ].join("\n");
  const badRes = checkWorkflowCurlPinning(badYaml);
  assert.equal(badRes.ok, false, "unverified curl pipe must be caught by workflow hardening check");

  const ciYaml = readFileSync(join(ROOT, ".github/workflows/ci.yml"), "utf8");
  const res = checkWorkflowCurlPinning(ciYaml);
  assert.equal(res.ok, true, `ci.yml curl pinning violations:\n${res.errors.join("\n")}`);

  assert.match(ciYaml, /^\s*arm64-crosscheck:/m, "ci.yml must include an arm64-crosscheck job");
  assert.match(ciYaml, /pnpm run test:arm64-crosscheck/, "arm64-crosscheck must run pnpm run test:arm64-crosscheck");
  assert.match(ciYaml, /pnpm run crosscheck:arm64-corpus/, "arm64-crosscheck must run pnpm run crosscheck:arm64-corpus");
});

function extractCiGateNeeds(yamlText: string): string[] {
  const m = /^\s*ci-gate:\s*\n([\s\S]*?)(?=^\s{2}[a-z0-9_-]+:\s*$|(?![\s\S]))/m.exec(yamlText);
  if (m === null) return [];
  const block = m[1]!;
  const needsMatch = /^\s*needs:\s*\n((?:\s*-\s+[a-z0-9_-]+\s*\n)+)/m.exec(block);
  if (needsMatch === null) return [];
  return needsMatch[1]!
    .split(/\r?\n/)
    .map((l) => l.trim().replace(/^-\s+/, ""))
    .filter((l) => l.length > 0);
}

test("CI workflow runs sharded catalog-prove and strict parity shard and requires both in ci-gate.needs", () => {
  const ciYaml = readFileSync(join(ROOT, ".github/workflows/ci.yml"), "utf8");

  assert.match(ciYaml, /^\s{2}catalog-prove:/m, "ci.yml must include a catalog-prove job");
  assert.match(ciYaml, /^\s{2}catalog-prove-strict:/m, "ci.yml must include a catalog-prove-strict job");
  assert.match(
    ciYaml,
    /node scripts\/catalog-prove-shard\.ts --reconcile --shards 8 --known-failing scripts\/catalog-prove-known-failing\.json --json/,
    "catalog-prove must reconcile obligation inventory and shards",
  );
  assert.match(
    ciYaml,
    /node scripts\/catalog-prove-shard\.ts --shard \$\{\{ matrix\.shard \}\} --shards 8 --rlimit 100000000 --timeout-ms 60000 --known-failing scripts\/catalog-prove-known-failing\.json --no-cache --json/,
    "catalog-prove must run uncached deterministic rlimit proofs across 8 shards",
  );
  assert.match(ciYaml, /ZERO_BIN:\s*dist\/zero/, "catalog-prove-strict must run against dist/zero");

  const gateNeeds = extractCiGateNeeds(ciYaml);
  assert.equal(gateNeeds.includes("catalog-prove"), true, "ci-gate.needs must include catalog-prove");
  assert.equal(gateNeeds.includes("catalog-prove-strict"), true, "ci-gate.needs must include catalog-prove-strict");

  // Negative control: removing catalog-prove from ci-gate.needs must be detected.
  const withoutCatalogProve = ciYaml.replace(/\n\s+-\s+catalog-prove\n/, "\n");
  assert.equal(
    extractCiGateNeeds(withoutCatalogProve).includes("catalog-prove"),
    false,
    "negative control must catch deletion of catalog-prove from ci-gate.needs",
  );
});
