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
    ["skills", "list"],
    ["skills", "get"],
    ["skills", "path"],
    ["coverage", "report"],
    ["coverage", "show"],
    ["coverage", "export"],
    ["coverage", "merge"],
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

  const trace = runCli(["trace", "--help", "--json"]);
  assert.equal(trace.status, 0, trace.stderr);
  const tObj = JSON.parse(trace.stdout) as { ok: boolean; command: string; flags: string[] };
  assert.equal(tObj.command, "trace");
  assert.ok(tObj.flags.includes("--break-pc"));
  assert.ok(tObj.flags.includes("--watch"));
  assert.ok(tObj.flags.includes("--workers"));
  assert.ok(tObj.flags.includes("--detect-races"));
  assert.equal(tObj.flags.includes("--file"), false);
  assert.equal(tObj.flags.includes("--target"), false);
  assert.equal(tObj.flags.includes("--profile"), false);

  const runElf = runCli(["run-elf", "--help", "--json"]);
  assert.equal(runElf.status, 0, runElf.stderr);
  const reObj = JSON.parse(runElf.stdout) as { ok: boolean; command: string; flags: string[] };
  assert.equal(reObj.command, "run-elf");
  assert.ok(reObj.flags.includes("--argv"));
  assert.ok(reObj.flags.includes("--elf-mode"));
  assert.ok(reObj.flags.includes("--fixture-dir"));
  assert.ok(reObj.flags.includes("--max-bss-bytes"));
  assert.equal(reObj.flags.includes("--arg"), false);
  assert.equal(reObj.flags.includes("--target"), false);
  assert.equal(reObj.flags.includes("--max-rss-bytes"), false);

  const runLeaf = runCli(["run-leaf", "--help", "--json"]);
  assert.equal(runLeaf.status, 0, runLeaf.stderr);
  const rlObj = JSON.parse(runLeaf.stdout) as { ok: boolean; command: string; flags: string[] };
  assert.ok(rlObj.flags.includes("--u64-arg"));
  assert.equal(rlObj.flags.includes("--u64"), false);

  const fuzz = runCli(["fuzz", "--help", "--json"]);
  assert.equal(fuzz.status, 0, fuzz.stderr);
  const fzObj = JSON.parse(fuzz.stdout) as { ok: boolean; command: string; flags: string[] };
  assert.ok(fzObj.flags.includes("--max-input"));
  assert.ok(fzObj.flags.includes("--no-shrink"));
  assert.equal(fzObj.flags.includes("--max-len"), false);
  assert.equal(fzObj.flags.includes("--unverified"), false);

  const skillsList = runCli(["skills", "list", "--help", "--json"]);
  assert.equal(skillsList.status, 0, skillsList.stderr);
  const slObj = JSON.parse(skillsList.stdout) as { ok: boolean; command: string; usage: string[] };
  assert.equal(slObj.command, "skills list");
  assert.ok(slObj.usage.length >= 1 && slObj.usage[0]!.includes("zero skills"));

  const covRep = runCli(["coverage", "report", "--help", "--json"]);
  assert.equal(covRep.status, 0, covRep.stderr);
  const crObj = JSON.parse(covRep.stdout) as { ok: boolean; command: string; usage: string[] };
  assert.equal(crObj.command, "coverage report");
  assert.ok(crObj.usage.length >= 1 && crObj.usage[0]!.includes("zero coverage"));

  // With --experimental=prove enabled, lsp and coverage --help must still return exit 0 help.
  const expLsp = runCli(["--experimental=prove", "lsp", "--help"]);
  assert.equal(expLsp.status, 0, expLsp.stderr);
  assert.ok(expLsp.stdout.includes("zero lsp"));

  const expCov = runCli(["--experimental=prove", "coverage", "--proof-coverage", "--help"]);
  assert.equal(expCov.status, 0, expCov.stderr);
  assert.ok(expCov.stdout.includes("zero coverage"));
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

    // `--argv` takes free-form guest arguments, so a `--help` there is argv[0] for the guest,
    // not a request for zero's own help: the command runs and refuses for its missing project.
    const argvHelp = runCli(["run-elf", "--elf", "examples/wc/src/x86_64/wc.hex", "--argv", "--help"]);
    assert.equal(argvHelp.stdout.includes("Flags:"), false, "run-elf --argv --help must not print zero's help");
    assert.equal(argvHelp.status, 2, argvHelp.stderr);
    assert.ok((argvHelp.stdout + argvHelp.stderr).includes("no-project"), argvHelp.stdout + argvHelp.stderr);
    assert.equal(maybeRunCommandHelp(["node", "zero", "run-elf", "--elf", "x", "--argv", "--help"]), null);

    // `--fuzz-argv` takes no value, so the `--help` after it is still a help request.
    const fuzzHelp = runCli(["fuzz", "--fuzz-argv", "--help"]);
    assert.equal(fuzzHelp.status, 0, fuzzHelp.stderr);
    assert.ok(fuzzHelp.stdout.includes("Flags:"), fuzzHelp.stdout);
    assert.ok(maybeRunCommandHelp(["node", "zero", "fuzz", "--fuzz-argv", "--help"]) !== null);
    const fuzzShortHelp = runCli(["fuzz", "--fuzz-argv", "-h"]);
    assert.equal(fuzzShortHelp.status, 0, fuzzShortHelp.stderr);
    assert.ok(fuzzShortHelp.stdout.includes("Flags:"), fuzzShortHelp.stdout);

    // The value-taking `--argv` keeps hiding a following `-h` from help detection.
    const fuzzArgv = runCli(["fuzz", "--elf", "examples/wc/src/x86_64/wc.hex", "--argv", "-h"]);
    assert.equal(fuzzArgv.stdout.includes("Flags:"), false, "fuzz --argv -h must not print zero's help");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
