import { test } from "node:test";
import assert from "node:assert/strict";
import { existsSync, mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { runCli } from "./harness.ts";
import { ALL_COMMANDS, USAGE } from "../src/cli/commands.ts";
import { maybeRunCommandHelp } from "../src/cli/command-help.ts";

test("every stable command answers --help, -h, and zero help <cmd> with concise usage and exit 0", () => {
  const fullHelpLen = USAGE.length;

  const allTargets: string[][] = [
    ["init"],
    ["read"],
    ["catalog", "validate"],
    ["catalog", "verify"],
    ["catalog", "search"],
    ["catalog", "show"],
    ["catalog", "place"],
    ["offset", "propose"],
  ];
  for (const cmd of ALL_COMMANDS) {
    if (cmd.startsWith("--")) continue;
    allTargets.push([cmd]);
  }

  // Unit-check every command and subcommand across all three help forms.
  for (const argv of allTargets) {
    const label = argv.join(" ");
    const longRes = maybeRunCommandHelp(["node", "zero", ...argv, "--help"]);
    assert.ok(longRes !== null, `${label} --help returned null`);
    assert.equal(longRes.status, 0, `${label} --help failed: ${longRes.stderr}`);
    assert.equal(longRes.stderr, "");
    assert.ok(longRes.stdout.includes("zero "), `${label} --help missing usage line`);
    assert.ok(
      longRes.stdout.length < fullHelpLen / 2,
      `${label} --help (${longRes.stdout.length} B) should be much smaller than full --help (${fullHelpLen} B)`,
    );

    const shortRes = maybeRunCommandHelp(["node", "zero", ...argv, "-h"]);
    assert.ok(shortRes !== null);
    assert.equal(shortRes.stdout, longRes.stdout, `${label} -h differs from --help`);

    const wordRes = maybeRunCommandHelp(["node", "zero", "help", ...argv]);
    assert.ok(wordRes !== null);
    assert.equal(wordRes.stdout, longRes.stdout, `help ${label} differs from --help`);
  }

  // End-to-end subprocess check across every dispatch path (project, evaluator, host, hex-index, catalog, offset, mcp).
  const cliTargets: string[][] = [
    ["create"],
    ["write"],
    ["verify-leaf"],
    ["run-leaf"],
    ["index"],
    ["catalog", "place"],
    ["offset", "propose"],
    ["mcp"],
  ];
  for (const argv of cliTargets) {
    const res = runCli([...argv, "--help"]);
    assert.equal(res.status, 0, `${argv.join(" ")} --help failed: ${res.stderr}`);
    assert.equal(res.stderr, "");
    assert.ok(res.stdout.includes("zero "));
    assert.ok(res.stdout.length < fullHelpLen / 2);
  }
  const shortRun = runCli(["create", "-h"]);
  const wordRun = runCli(["help", "create"]);
  assert.equal(shortRun.status, 0);
  assert.equal(wordRun.status, 0);
  assert.equal(shortRun.stdout, wordRun.stdout);
});

test("subcommand --help --json returns structured single-line JSON with usage and flags", () => {
  const res = runCli(["create", "--help", "--json"]);
  assert.equal(res.status, 0, res.stderr);
  assert.equal(res.stderr, "");
  assert.equal(res.stdout.trimEnd().includes("\n"), false);
  const parsed = JSON.parse(res.stdout) as { ok: boolean; command: string; usage: string[]; flags: string[] };
  assert.equal(parsed.ok, true);
  assert.equal(parsed.command, "create");
  assert.ok(parsed.usage.length >= 2);
  assert.ok(parsed.flags.includes("--leaf"));
  assert.ok(parsed.flags.includes("--tests-file"));
  assert.ok(parsed.flags.includes("--compact"));

  const place = runCli(["catalog", "place", "--help", "--json"]);
  assert.equal(place.status, 0, place.stderr);
  const pObj = JSON.parse(place.stdout) as { ok: boolean; command: string; usage: string[]; flags: string[] };
  assert.equal(pObj.command, "catalog place");
  assert.ok(pObj.flags.includes("--bundle"));
  assert.ok(pObj.flags.includes("--range"));

  const offset = runCli(["offset", "propose", "--help", "--json"]);
  assert.equal(offset.status, 0, offset.stderr);
  const oObj = JSON.parse(offset.stdout) as { ok: boolean; command: string; flags: string[] };
  assert.equal(oObj.command, "offset propose");
  assert.ok(oObj.flags.includes("--at"));
  assert.ok(oObj.flags.includes("--expected"));
});

test("subcommand --help never mutates disk, unknown commands stay exit 2, and text-value flags do not trigger help", () => {
  const dir = mkdtempSync(join(tmpdir(), "zerolang-cmd-help-"));
  try {
    // Mutating command with --help must not create files.
    const proj = join(dir, "never-created");
    const res = runCli(["create", proj, "--help"]);
    assert.equal(res.status, 0, res.stderr);
    assert.equal(existsSync(proj), false, "create --help must not create a project directory");

    // Negative: unknown commands fail closed with exit 2.
    const bad1 = runCli(["frobnicate", "--help"]);
    assert.equal(bad1.status, 2);
    assert.equal(bad1.stdout, "");

    const bad2 = runCli(["help", "frobnicate"]);
    assert.equal(bad2.status, 2);
    assert.equal(bad2.stdout, "");

    // Negative: `zero mcp --extra` still fails closed with exit 2.
    const badMcp = runCli(["mcp", "--extra"]);
    assert.equal(badMcp.status, 2);

    // Text-value flag taking "-h" as its literal query must run the search, not print help.
    const searchRes = runCli(["search", "--file", "examples/wc/src/x86_64/wc.hex", "--query", "-h", "--raw"]);
    assert.equal(searchRes.status, 0, searchRes.stderr);
    assert.equal(searchRes.stdout.includes("Flags:"), false);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
