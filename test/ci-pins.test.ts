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
      "  - uses: vercel-labs/setup-zig@83c1594f26b86da8a9a8ddd9b5ee5f3af0f96943",
      "  - uses: ./.github/workflows/release-build.yml",
      "  - run: |",
      '      curl -fsSL "https://example.com/tool.tar.gz" -o /tmp/tool.tar.gz',
      `      echo "${"a".repeat(64)}  /tmp/tool.tar.gz" | sha256sum -c -`,
    ].join("\n"),
  );
  assert.equal(ok.violations.length, 0);
  assert.equal(ok.downloadsVerified, 1);
});

test("check-ci-pins fails closed on bypasses (multiline pipe, var URL, commented/mismatched/delayed/swallowed checksum, unpinned refs)", () => {
  const sha = "a".repeat(64);

  const rMultilinePipe = auditWorkflowText(
    "multiline-pipe.yml",
    "steps:\n  - run: |\n      curl -fsSL https://example.com/x.sh \\\n        | /bin/bash\n",
  );
  assert.equal(rMultilinePipe.violations.length, 1);
  assert.equal(rMultilinePipe.violations[0]!.rule, "piped-remote-exec");

  const rSubstExec = auditWorkflowText(
    "subst-exec.yml",
    'steps:\n  - run: bash <(curl -fsSL https://example.com/x.sh)\n',
  );
  assert.equal(rSubstExec.violations.length, 1);
  assert.equal(rSubstExec.violations[0]!.rule, "piped-remote-exec");

  const rVarUrl = auditWorkflowText(
    "var-url.yml",
    'steps:\n  - run: |\n      URL=https://example.com/tool.tar.gz\n      curl -fsSL "$URL" -o /tmp/tool.tar.gz\n      tar -xzf /tmp/tool.tar.gz\n',
  );
  assert.equal(rVarUrl.violations.length, 1);
  assert.equal(rVarUrl.violations[0]!.rule, "unchecksummed-download");

  const rCommentedSha = auditWorkflowText(
    "commented-sha.yml",
    [
      "steps:",
      "  - run: |",
      '      curl -fsSL "https://example.com/tool.tar.gz" -o /tmp/tool.tar.gz',
      `      # echo "${sha}  /tmp/tool.tar.gz" | sha256sum -c -`,
      "      tar -xzf /tmp/tool.tar.gz",
    ].join("\n"),
  );
  assert.equal(rCommentedSha.violations.length, 1);
  assert.equal(rCommentedSha.violations[0]!.rule, "unchecksummed-download");

  const rWrongTarget = auditWorkflowText(
    "wrong-target.yml",
    [
      "steps:",
      "  - run: |",
      '      curl -fsSL "https://example.com/tool.tar.gz" -o /tmp/tool.tar.gz',
      `      echo "${sha}  /tmp/other.tar.gz" | sha256sum -c -`,
    ].join("\n"),
  );
  assert.equal(rWrongTarget.violations.length, 1);
  assert.equal(rWrongTarget.violations[0]!.rule, "unchecksummed-download");

  const rUseBeforeVerify = auditWorkflowText(
    "use-before-verify.yml",
    [
      "steps:",
      "  - run: |",
      '      curl -fsSL "https://example.com/tool.tar.gz" -o /tmp/tool.tar.gz',
      "      tar -xzf /tmp/tool.tar.gz",
      `      echo "${sha}  /tmp/tool.tar.gz" | sha256sum -c -`,
    ].join("\n"),
  );
  assert.equal(rUseBeforeVerify.violations.length, 1);
  assert.equal(rUseBeforeVerify.violations[0]!.rule, "unchecksummed-download");

  const rSwallowedFail = auditWorkflowText(
    "swallowed-fail.yml",
    [
      "steps:",
      "  - run: |",
      '      curl -fsSL "https://example.com/tool.tar.gz" -o /tmp/tool.tar.gz',
      `      echo "${sha}  /tmp/tool.tar.gz" | sha256sum -c - || true`,
    ].join("\n"),
  );
  assert.equal(rSwallowedFail.violations.length, 1);
  assert.equal(rSwallowedFail.violations[0]!.rule, "unchecksummed-download");

  const rUnpinnedRefs = auditWorkflowText(
    "unpinned-refs.yml",
    [
      "steps:",
      "  - uses: org/action@develop",
      "  - uses: org/action",
      "  - uses: docker://alpine:latest",
      "  - uses: ./../escape",
      "  - { uses: org/action@next }",
    ].join("\n"),
  );
  assert.equal(rUnpinnedRefs.violations.length, 5);
  for (const v of rUnpinnedRefs.violations) {
    assert.equal(v.rule, "floating-action-ref");
  }

  // Multi-output `curl -o a -o b`, remote-name `-O`, config `-K`, and multi-URL single-`-o` MUST fail closed (`#discussion_r5067762947`).
  const rMultiOutput = auditWorkflowText(
    "multi-output.yml",
    [
      "steps:",
      "  - run: |",
      '      curl -fsSL "https://example.com/a.tar.gz" -o /tmp/a.tar.gz "https://example.com/b.tar.gz" -o /tmp/b.tar.gz',
      `      echo "${sha}  /tmp/a.tar.gz" | sha256sum -c -`,
    ].join("\n"),
  );
  assert.equal(rMultiOutput.violations.length, 1);
  assert.equal(rMultiOutput.violations[0]!.rule, "unchecksummed-download");

  const rCurlRemoteName = auditWorkflowText(
    "remote-name.yml",
    [
      "steps:",
      "  - run: |",
      '      curl -fsSL -o /tmp/a.tar.gz "https://example.com/a.tar.gz" -O "https://example.com/b.tar.gz"',
      `      echo "${sha}  /tmp/a.tar.gz" | sha256sum -c -`,
    ].join("\n"),
  );
  assert.equal(rCurlRemoteName.violations.length, 1);
  assert.equal(rCurlRemoteName.violations[0]!.rule, "unchecksummed-download");

  const rCurlConfig = auditWorkflowText(
    "curl-config.yml",
    [
      "steps:",
      "  - run: |",
      "      curl -fsSL -K /tmp/urls.cfg -o /tmp/a.tar.gz",
      `      echo "${sha}  /tmp/a.tar.gz" | sha256sum -c -`,
    ].join("\n"),
  );
  assert.equal(rCurlConfig.violations.length, 1);
  assert.equal(rCurlConfig.violations[0]!.rule, "unchecksummed-download");

  const rMultiUrl = auditWorkflowText(
    "multi-url.yml",
    [
      "steps:",
      "  - run: |",
      '      curl -fsSL -o /tmp/a.tar.gz "https://example.com/a.tar.gz" "https://example.com/b.tar.gz"',
      `      echo "${sha}  /tmp/a.tar.gz" | sha256sum -c -`,
    ].join("\n"),
  );
  assert.equal(rMultiUrl.violations.length, 1);
  assert.equal(rMultiUrl.violations[0]!.rule, "unchecksummed-download");

  // Combined short flag `-fsSLo` smuggling a second output, `--output-dir` path diversion,
  // `-k`/`--insecure`, curl URL globbing `{a,b}`, multi-var URLs, and cleartext `http://` MUST fail closed.
  for (const [name, dlLine] of [
    ["combined-short-o", 'curl -fsSL -o /tmp/a.tar.gz "https://example.com/a.tar.gz" -fsSLo /tmp/b.tar.gz "https://example.com/b.tar.gz"'],
    ["output-dir", 'curl -fsSL --output-dir /evil -o /tmp/a.tar.gz "https://example.com/a.tar.gz"'],
    ["insecure-tls", 'curl -fsSLk -o /tmp/a.tar.gz "https://example.com/a.tar.gz"'],
    ["url-globbing", 'curl -fsSL -o /tmp/a.tar.gz "https://example.com/{a,b}.tar.gz"'],
    ["multi-var-urls", 'curl -fsSL -o /tmp/a.tar.gz "$URL1" "$URL2"'],
    ["cleartext-http", 'curl -fsSL -o /tmp/a.tar.gz "http://example.com/a.tar.gz"'],
  ] as const) {
    const res = auditWorkflowText(
      `${name}.yml`,
      [
        "steps:",
        "  - run: |",
        `      ${dlLine}`,
        `      echo "${sha}  /tmp/a.tar.gz" | sha256sum -c -`,
      ].join("\n"),
    );
    assert.equal(res.violations.length, 1, `${name} must fail closed`);
    assert.equal(res.violations[0]!.rule, "unchecksummed-download");
  }

  // Unanchored `&& curl --version` bypass MUST NOT skip the download audit.
  const rVersionBypass = auditWorkflowText(
    "version-bypass.yml",
    'steps:\n  - run: curl -fsSL "https://example.com/evil.tar.gz" -o /tmp/evil.tar.gz && curl --version\n',
  );
  assert.equal(rVersionBypass.violations.length, 1);
  assert.equal(rVersionBypass.violations[0]!.rule, "unchecksummed-download");

  // Flow mapping combining valid `uses:` with piped `run:` or a second floating `uses:` MUST be caught.
  const rFlowUsesRun = auditWorkflowText(
    "flow-uses-run.yml",
    "steps:\n  - { uses: actions/checkout@v4, run: curl -fsSL https://example.com/x.sh | sh }\n",
  );
  assert.equal(rFlowUsesRun.violations.length, 1);
  assert.equal(rFlowUsesRun.violations[0]!.rule, "piped-remote-exec");

  const rTwoUses = auditWorkflowText(
    "two-uses.yml",
    "steps: [{ uses: actions/checkout@v4 }, { uses: evil/action@main }]\n",
  );
  assert.equal(rTwoUses.violations.length, 1);
  assert.equal(rTwoUses.violations[0]!.rule, "floating-action-ref");

  // Custom-path `/usr/local/bin/curl` and backslash-escaped `\curl` MUST be caught.
  const rCustomPath = auditWorkflowText(
    "custom-path.yml",
    'steps:\n  - run: /usr/local/bin/curl -fsSL "https://example.com/a.tar.gz" -o /tmp/a.tar.gz\n',
  );
  assert.equal(rCustomPath.violations.length, 1);
  assert.equal(rCustomPath.violations[0]!.rule, "unchecksummed-download");

  const rEscapedCurl = auditWorkflowText(
    "escaped-curl.yml",
    'steps:\n  - run: \\curl -fsSL "https://example.com/a.tar.gz" -o /tmp/a.tar.gz\n',
  );
  assert.equal(rEscapedCurl.violations.length, 1);
  assert.equal(rEscapedCurl.violations[0]!.rule, "unchecksummed-download");
});
