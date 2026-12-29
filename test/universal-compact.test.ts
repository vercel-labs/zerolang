import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { AGENT_ENV_SIGNALS } from "../src/cli/output-mode.ts";

const ZERO_BIN = process.env["ZERO_BIN"] ?? "";

function runCli(
  args: readonly string[],
  envOverrides: Record<string, string | undefined> = {},
): { status: number; stdout: string; stderr: string } {
  const env: NodeJS.ProcessEnv = { ...process.env };
  delete env["ZERO_OUTPUT"];
  for (const s of AGENT_ENV_SIGNALS) delete env[s];
  for (const [k, v] of Object.entries(envOverrides)) {
    if (v === undefined) delete env[k];
    else env[k] = v;
  }
  const res =
    ZERO_BIN !== ""
      ? spawnSync(ZERO_BIN, args, { encoding: "utf8", env })
      : spawnSync(process.execPath, ["src/cli.ts", ...args], { encoding: "utf8", env });
  return {
    status: res.status ?? -1,
    stdout: res.stdout ?? "",
    stderr: res.stderr ?? "",
  };
}

test("fmt, pack, offset propose, catalog place, audit, revisions, rollback, and project-abi support --compact and --no-compact", () => {
  const dir = mkdtempSync(join(tmpdir(), "zerolang-univ-compact-"));
  try {
    // 1. fmt --compact & --check
    const fmtFull = runCli(["fmt", "--file", "catalog/core/x86_64/strlen@0.0.0/x86_64/code.hex", "--check"]);
    const fmtCmp = runCli(["fmt", "--file", "catalog/core/x86_64/strlen@0.0.0/x86_64/code.hex", "--check", "--compact"]);
    assert.equal(fmtFull.status, 0);
    assert.equal(fmtCmp.status, 0, fmtCmp.stderr);
    assert.equal(fmtCmp.stdout.trimEnd().includes("\n"), false);
    assert.ok(fmtCmp.stdout.length < fmtFull.stdout.length);
    assert.equal((JSON.parse(fmtCmp.stdout) as { ok: boolean; code: string }).code, "format-ok");

    // Negative: fmt with invalid ZERO_OUTPUT must not rewrite a dirty file.
    const dirtyHex = join(dir, "dirty.hex");
    const dirtyContent = "31 c0 c3\n";
    writeFileSync(dirtyHex, dirtyContent);
    assert.equal(runCli(["fmt", "--file", dirtyHex], { ZERO_OUTPUT: "bogus" }).status, 2);
    assert.equal(readFileSync(dirtyHex, "utf8"), dirtyContent);

    // 2. pack --compact + fail-before-write on invalid ZERO_OUTPUT
    const outBin = join(dir, "wc_out");
    const packBad = runCli(["pack", "--file", "examples/wc/src/x86_64/wc.hex", "--out", outBin, "--compact", "--no-compact"]);
    assert.equal(packBad.status, 2);
    assert.equal(existsSync(outBin), false, "pack must not write --out on conflicting compact flags");

    const packCmp = runCli(["pack", "--file", "examples/wc/src/x86_64/wc.hex", "--out", outBin, "--executable", "--compact"]);
    assert.equal(packCmp.status, 0, packCmp.stderr);
    assert.equal(packCmp.stdout.trimEnd().includes("\n"), false);
    const pkObj = JSON.parse(packCmp.stdout) as { ok: boolean; code: string; bytes: number; executable: boolean };
    assert.equal(pkObj.ok, true);
    assert.equal(pkObj.code, "packed");
    assert.ok(pkObj.bytes > 0);
    assert.equal(pkObj.executable, true);

    // 3. offset propose --compact (both with and without --json)
    const offFull = runCli([
      "offset",
      "propose",
      "--file",
      "test/fixtures/arm64/count-newlines.hex",
      "--target",
      "linux-aarch64",
      "--at",
      "0x0c",
      "--expected",
      "7f 28 00 71",
      "--new",
      "1f 20 03 d5 7f 28 00 71",
      "--json",
    ]);
    const offCmp = runCli([
      "offset",
      "propose",
      "--file",
      "test/fixtures/arm64/count-newlines.hex",
      "--target",
      "linux-aarch64",
      "--at",
      "0x0c",
      "--expected",
      "7f 28 00 71",
      "--new",
      "1f 20 03 d5 7f 28 00 71",
      "--compact",
    ]);
    assert.equal(offFull.status, 0, offFull.stderr);
    assert.equal(offCmp.status, 0, offCmp.stderr);
    assert.equal(offCmp.stdout.trimEnd().includes("\n"), false);
    assert.ok(offCmp.stdout.length * 2 < offFull.stdout.length);
    const offObj = JSON.parse(offCmp.stdout) as { ok: boolean; delta: number; proposed_hex: string };
    assert.equal(offObj.ok, true);
    assert.equal(offObj.delta, 4);
    assert.equal(typeof offObj.proposed_hex, "string");

    // 4. catalog place, audit, revisions, rollback, project-abi under --compact + fail-before-write
    const proj = join(dir, "multi");
    assert.equal(
      runCli(["create", proj, "--range", "entry:4096:128", "--range", "split_eq:4224:128", "--leaf", "31 c0 c3", "--compact"]).status,
      0,
    );
    const rev0 = (JSON.parse(runCli(["revisions", "--project", proj, "--compact"]).stdout) as { current: string }).current;

    // Negative: catalog place with invalid ZERO_OUTPUT must not publish.
    assert.equal(
      runCli(["catalog", "place", "--project", proj, "--bundle", "catalog/cli/x86_64/opt_split_eq@0.0.0", "--range", "split_eq"], {
        ZERO_OUTPUT: "bogus",
      }).status,
      2,
    );
    const revStill0 = (JSON.parse(runCli(["revisions", "--project", proj, "--compact"]).stdout) as { current: string }).current;
    assert.equal(revStill0, rev0);

    const placed = runCli([
      "catalog",
      "place",
      "--project",
      proj,
      "--bundle",
      "catalog/cli/x86_64/opt_split_eq@0.0.0",
      "--range",
      "split_eq",
      "--compact",
    ]);
    assert.equal(placed.status, 0, placed.stderr);
    assert.equal(placed.stdout.trimEnd().includes("\n"), false);
    const plObj = JSON.parse(placed.stdout) as { ok: boolean; bundle: string; range: string };
    assert.equal(plObj.ok, true);
    assert.equal(plObj.bundle, "cli/opt_split_eq@0.0.0");
    assert.equal(plObj.range, "split_eq");

    const audFull = runCli(["audit", "--project", proj]);
    const audCmp = runCli(["audit", "--project", proj, "--compact"]);
    assert.equal(audFull.status, 0);
    assert.equal(audCmp.status, 0, audCmp.stderr);
    assert.equal(audCmp.stdout.trimEnd().includes("\n"), false);
    assert.ok(audCmp.stdout.length < audFull.stdout.length);

    const rbCmp = runCli(["rollback", "--project", proj, "--to", rev0, "--compact"]);
    assert.equal(rbCmp.status, 0, rbCmp.stderr);
    assert.equal(rbCmp.stdout.trimEnd().includes("\n"), false);

    const abiCmp = runCli(["project-abi", "--project", proj, "--abi", "zerolang-func-v2", "--compact"]);
    assert.equal(abiCmp.status, 0, abiCmp.stderr);
    assert.equal(abiCmp.stdout.trimEnd().includes("\n"), false);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
