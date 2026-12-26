import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";

import { runCli } from "./harness.ts";

test("run-elf accepts --unsafe-skip-verify, refuses combining it with --project, and logs unverified_execution", () => {
  const tmp = mkdtempSync(join(tmpdir(), "zerolang-unsafe-skip-verify-"));
  try {
    const pdir = join(tmp, "proj");
    const init = runCli(["new", pdir, "--template", "elf64-pie"]);
    assert.equal(init.status, 0, init.stdout + init.stderr);
    const appPath = join(pdir, "app");

    // 1. Negative: combining --project with --unsafe-skip-verify must exit 2 (usage error).
    const both = runCli(["run-elf", "--elf", appPath, "--project", pdir, "--unsafe-skip-verify", "--json"]);
    assert.equal(both.status, 2, both.stdout + both.stderr);
    const jBoth = JSON.parse(both.stderr || both.stdout) as { ok: boolean; error: string; detail: string };
    assert.equal(jBoth.ok, false);
    assert.equal(jBoth.error, "usage");
    assert.match(jBoth.detail, /--unsafe-skip-verify/);

    // 2. --unsafe-skip-verify runs without verification and explicitly emits unverified_execution: true.
    const unv = runCli(["run-elf", "--elf", appPath, "--unsafe-skip-verify", "--json"]);
    assert.equal(unv.status, 0, unv.stdout + unv.stderr);
    const jUnv = JSON.parse(unv.stdout) as Record<string, unknown>;
    assert.equal(jUnv["verified"], false);
    assert.equal(jUnv["unverified_execution"], true, "unverified run-elf must explicitly log unverified_execution: true");

    // 3. Verified run-elf explicitly emits unverified_execution: false and verified: true.
    const ver = runCli(["run-elf", "--elf", appPath, "--project", pdir, "--json"]);
    assert.equal(ver.status, 0, ver.stdout + ver.stderr);
    const jVer = JSON.parse(ver.stdout) as Record<string, unknown>;
    assert.equal(jVer["verified"], true);
    assert.equal(jVer["unverified_execution"], false);
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});
