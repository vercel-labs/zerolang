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
