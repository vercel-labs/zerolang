import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { test } from "node:test";

const REPO_ROOT = join(import.meta.dirname, "..");

test("CI workflow and package.json wire all assurance gates (policy-sinks, env-ledger, tcb-manifest, ci-pins, decoder-independence, trusted-blobs, strong-spec-census)", () => {
  const pkg = JSON.parse(readFileSync(join(REPO_ROOT, "package.json"), "utf8")) as {
    scripts: Record<string, string>;
  };
  const ci = readFileSync(join(REPO_ROOT, ".github/workflows/ci.yml"), "utf8");

  const required: readonly { readonly script: string; readonly file: string; readonly args?: readonly string[] }[] = [
    { script: "check:policy-sinks", file: "scripts/check-policy-sinks.ts" },
    { script: "check:env-ledger", file: "scripts/check-env-ledger.ts" },
    { script: "check:tcb-manifest", file: "scripts/tcb-manifest.ts" },
    { script: "check:ci-pins", file: "scripts/check-ci-pins.ts" },
    { script: "check:decoder-independence", file: "scripts/check-decoder-independence.ts" },
    { script: "check:trusted-blobs", file: "scripts/trusted-blob-census.ts" },
    { script: "check:strong-spec-census", file: "scripts/strong-spec-census.ts" },
    {
      script: "check:mutation-ratchet",
      file: "scripts/soundness-mutate.ts",
      args: ["--target", "src/verify/alloc-liveness.ts", "--test", "test/alloc-liveness.test.ts", "--min-kill-rate", "0.60"],
    },
    { script: "check:blind-recall", file: "scripts/check-blind-recall.ts" },
  ];

  for (let i = 0; i < required.length; i++) {
    const req = required[i]!;
    assert.ok(
      typeof pkg.scripts[req.script] === "string" && pkg.scripts[req.script]!.includes(req.file),
      `package.json must define ${req.script} invoking ${req.file}`,
    );
    assert.ok(
      ci.includes(`pnpm run ${req.script}`),
      `.github/workflows/ci.yml must run pnpm run ${req.script}`,
    );

    const run = spawnSync(process.execPath, [req.file, ...(req.args ?? [])], {
      cwd: REPO_ROOT,
      encoding: "utf8",
    });
    assert.equal(run.status, 0, `${req.file} must exit 0: ${run.stdout}${run.stderr}`);
  }
});
