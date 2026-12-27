import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { join } from "node:path";
import { test } from "node:test";

import { auditCiWorkflows, auditWorkflowText } from "../scripts/check-ci-pins.ts";

const REPO_ROOT = join(import.meta.dirname, "..");

test("check-ci-pins passes cleanly on repository .github/workflows/", () => {
  const report = auditCiWorkflows(REPO_ROOT);
  assert.equal(report.ok, true, JSON.stringify(report.violations));
  assert.ok(report.filesScanned >= 1);
  assert.ok(report.downloadsVerified >= 4, "expected >= 4 checksum-pinned binary downloads in ci.yml");

  const cli = spawnSync(process.execPath, ["scripts/check-ci-pins.ts"], {
    cwd: REPO_ROOT,
    encoding: "utf8",
  });
  assert.equal(cli.status, 0, cli.stdout + cli.stderr);
});

test("check-ci-pins negative controls fail closed on piped curl|sh, unchecksummed curl download, and floating @main action", () => {
  const r1 = auditWorkflowText(
    "bad1.yml",
    "steps:\n  - run: curl -fsSL https://example.com/install.sh | sh\n",
  );
  assert.equal(r1.violations.length, 1);
  assert.equal(r1.violations[0]!.rule, "piped-remote-exec");

  const r2 = auditWorkflowText(
    "bad2.yml",
    'steps:\n  - run: |\n      curl -fsSL "https://example.com/tool.tar.gz" -o /tmp/tool.tar.gz\n      tar -xzf /tmp/tool.tar.gz\n',
  );
  assert.equal(r2.violations.length, 1);
  assert.equal(r2.violations[0]!.rule, "unchecksummed-download");

  const r3 = auditWorkflowText(
    "bad3.yml",
    "steps:\n  - uses: some-org/some-action@main\n  - uses: other-org/other-action@latest\n",
  );
  assert.equal(r3.violations.length, 2);
  assert.equal(r3.violations[0]!.rule, "floating-action-ref");
  assert.equal(r3.violations[1]!.rule, "floating-action-ref");

  const ok = auditWorkflowText(
    "good.yml",
    [
      "steps:",
      "  - uses: actions/checkout@v4",
      "  - run: |",
      '      curl -fsSL "https://example.com/tool.tar.gz" -o /tmp/tool.tar.gz',
      `      echo "${"a".repeat(64)}  /tmp/tool.tar.gz" | sha256sum -c -`,
    ].join("\n"),
  );
  assert.equal(ok.violations.length, 0);
  assert.equal(ok.downloadsVerified, 1);
});
