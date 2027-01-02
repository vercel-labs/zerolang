import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { ROOT, packageJson, runCli } from "./harness.ts";
import { buildGuest } from "../src/host/guest-exec.ts";
import { ALL_COMMANDS, hostPlatform } from "../src/cli/commands.ts";

test("--version --json reports the package version and target profile", () => {
  const result = runCli(["--version", "--json"]);

  assert.equal(result.status, 0);
  assert.equal(result.stderr, "");
  assert.equal(result.stdout.endsWith("\n"), true);
  assert.equal(result.stdout.trimEnd().includes("\n"), false, "version JSON is one line");

  const report = JSON.parse(result.stdout) as Record<string, string>;
  assert.deepEqual(Object.keys(report).sort(), [
    "contract",
    "leafAbi",
    "name",
    "platform",
    "target",
    "version",
  ]);
  assert.equal(report["name"], "zero");
  assert.equal(report["version"], packageJson().version);
  assert.equal(report["platform"], hostPlatform(process.platform, process.arch));
  assert.equal(report["target"], "linux-x86_64");
  assert.equal(report["leafAbi"], "zerolang-leaf-v1");
  assert.equal(report["contract"], "v1");
});

test("--version prints one human-readable line", () => {
  const { version } = packageJson();
  const result = runCli(["--version"]);

  assert.equal(result.status, 0);
  assert.equal(result.stderr, "");
  assert.equal(result.stdout, `zero ${version} (${hostPlatform(process.platform, process.arch)})\n`);
});

test("the version platform names the host, not the default target", () => {
  // The tool emits Linux code by default from any host, so the platform it reports has to
  // come from the running process: a Windows binary reported linux-x86_64.
  assert.equal(hostPlatform("win32", "x64"), "win32-x86_64");
  assert.equal(hostPlatform("win32", "arm64"), "win32-aarch64");
  assert.equal(hostPlatform("darwin", "arm64"), "darwin-aarch64");
  assert.equal(hostPlatform("darwin", "x64"), "darwin-x86_64");
  assert.equal(hostPlatform("linux", "x64"), "linux-x86_64");
  assert.equal(hostPlatform("linux", "arm64"), "linux-aarch64");
});

test("--help lists the commands that exist", () => {
  const result = runCli(["--help"]);

  assert.equal(result.status, 0);
  assert.equal(result.stderr, "");
  assert.match(result.stdout, /Usage:/);
  assert.match(result.stdout, /--version/);
  assert.match(result.stdout, /--help/);
  assert.match(result.stdout, /verify-leaf/);
  assert.match(result.stdout, /run-leaf/);
  assert.match(result.stdout, /trace-leaf/);
  assert.match(result.stdout, /zero new/);
  assert.match(result.stdout, /zero create/);
  assert.match(result.stdout, /zero write/);
  assert.match(result.stdout, /^Catalog:\n/m);
  assert.match(result.stdout, /zero catalog search/);
  assert.match(result.stdout, /zero catalog show/);
  assert.match(result.stdout, /zero catalog place/);
  assert.match(result.stdout, /zero catalog validate/);
  assert.match(result.stdout, /zero catalog verify/);
  assert.match(result.stdout, /zero infer-contract/);
  assert.match(result.stdout, /zero mcp\s+serve 11 read-only tools/);
  assert.match(result.stdout, /zero skills/);

  const catalogHeading = result.stdout.indexOf("\nCatalog:\n");
  const commandsHeading = result.stdout.indexOf("\nCommands:\n");
  assert.ok(catalogHeading > 0, "Catalog: heading must appear in --help");
  assert.ok(commandsHeading > catalogHeading, "Catalog: heading must appear above Commands:");
  const catalogBlock = result.stdout.slice(catalogHeading, commandsHeading);
  for (const sub of ["search", "show", "place", "validate", "verify"]) {
    assert.ok(catalogBlock.includes(`zero catalog ${sub}`), `Catalog: block must list zero catalog ${sub}`);
  }
});

test("--help --json lists the commands as JSON", () => {
  const result = runCli(["--help", "--json"]);

  assert.equal(result.status, 0);
  const report = JSON.parse(result.stdout) as { commands: string[] };
  // The commands this release always answers to. A packet that adds a command appends it to
  // the list and leaves this baseline alone, so two additions do not conflict here.
  const BASELINE: readonly string[] = [
    "--version",
    "--help",
    "verify-leaf",
    "verify-elf",
    "run-leaf",
    "trace-leaf",
    "run-elf",
    "fuzz",
    "profile",
    "lint-offsets",
    "fmt",
    "lint",
    "lsp",
    "catalog",
    "new",
    "create",
    "observe",
    "edit",
    "write",
    "test",
    "revisions",
    "receipt",
    "rollback",
    "offset",
  ];
  for (const command of BASELINE) {
    assert.equal(report.commands.includes(command), true, "the help JSON lists " + command);
  }
  // The list the binary prints is the list it dispatches: a command registered in one and
  // not the other shows up here, in the Node build and in the shipped binary alike.
  assert.deepEqual(report.commands, ALL_COMMANDS);
});

test("no command is a usage error", () => {
  const result = runCli([]);

  assert.equal(result.status, 2);
  assert.equal(result.stdout, "");
  assert.match(result.stderr, /no command given/);
  assert.match(result.stderr, /Usage:/);
});

test("an unknown command fails closed with structured JSON", () => {
  const result = runCli(["bogus"]);

  assert.equal(result.status, 2);
  assert.equal(result.stdout, "");
  const lines = result.stderr.trimEnd().split("\n");
  assert.equal(lines.length, 1, "one JSON line on stderr");
  const error = JSON.parse(lines[0] as string) as Record<string, unknown>;
  assert.deepEqual(error, {
    ok: false,
    error: "unknown-command",
    command: "bogus",
  });
});

test("trailing arguments do not change a known command", () => {
  const result = runCli(["--version", "--json", "extra"]);

  assert.equal(result.status, 0);
  assert.equal((JSON.parse(result.stdout) as Record<string, string>)["name"], "zero");
});

/**
 * The failure and refusal page states which stream each kind of refusal takes and which fields it
 * carries. A client that reads the wrong stream misses the diagnostic, so the shapes below are the
 * page's claim, checked against the binary.
 */
test("refusals report on the stream and fields the failure-codes page documents", () => {
  const doc = readFileSync(join(ROOT, "docs", "content", "docs", "reference", "failure-codes.mdx"), "utf8");
  const dir = mkdtempSync(join(tmpdir(), "zerolang-refusals-"));

  // A project command refuses on stdout, with code and message.
  const project = runCli(["observe", "--project", join(dir, "missing")]);
  assert.equal(project.status, 1);
  assert.equal(project.stderr, "");
  const refusal = JSON.parse(project.stdout) as Record<string, unknown>;
  assert.equal(refusal["ok"], false);
  assert.equal(typeof refusal["code"], "string");
  assert.equal(typeof refusal["message"], "string");

  // verify-leaf spells a usage error with `error`, and keeps stdout empty.
  const verified = runCli(["verify-leaf"]);
  assert.equal(verified.status, 2);
  assert.equal(verified.stdout, "");
  const verifyUsage = JSON.parse(verified.stderr) as Record<string, unknown>;
  assert.equal(verifyUsage["error"], "usage");
  assert.equal(typeof verifyUsage["message"], "string");

  // lint-offsets spells the same kind of error with `code`.
  const linted = runCli(["lint-offsets"]);
  assert.equal(linted.status, 2);
  assert.equal(linted.stdout, "");
  const lintUsage = JSON.parse(linted.stderr) as Record<string, unknown>;
  assert.equal(lintUsage["code"], "usage");
  assert.equal(typeof lintUsage["message"], "string");

  // A host command that cannot carry out the request reports on stderr with error, detail, usage.
  const unreadable = runCli(["run-elf", "--elf", join(dir, "nope")]);
  assert.equal(unreadable.status, 2);
  assert.equal(unreadable.stdout, "");
  const hostError = JSON.parse(unreadable.stderr) as Record<string, unknown>;
  assert.equal(hostError["error"], "elf-unreadable");
  assert.equal(hostError["detail"], join(dir, "nope"));
  assert.equal(Array.isArray(hostError["usage"]), true);

  // A verifier refusal from a host command names the verifier's code on stdout.
  const leafRefusal = runCli(["trace-leaf", "--code-hex", "cc"]);
  assert.equal(leafRefusal.status, 1);
  assert.equal(leafRefusal.stderr, "");
  const refused = JSON.parse(leafRefusal.stdout) as Record<string, unknown>;
  assert.equal(refused["error"], "unverified");
  assert.equal(refused["code"], "opcode-not-allowed");

  // A host command that cannot carry out the request reports on stderr with the usage text. The
  // missing flag is caught before the helper is looked for, so that shape needs no helper.
  const noImage = runCli(["run-elf"]);
  assert.equal(noImage.status, 2);
  assert.equal(noImage.stdout, "");
  const usageError = JSON.parse(noImage.stderr) as Record<string, unknown>;
  assert.equal(usageError["error"], "usage");
  assert.equal(typeof usageError["detail"], "string");
  assert.equal(Array.isArray(usageError["usage"]), true);

  // An image the loader refuses is the status-1 exception the overview table names: one JSON line
  // on stderr, not a run report. The loader reads the image before the helper runs, so the helper
  // has to exist for this path, and the test builds it the way the host tests do.
  const built = buildGuest();
  assert.equal(built.error, "", "building native/guest-exec.c failed: " + built.detail);
  writeFileSync(join(dir, "bad.elf"), "not an elf", "utf8");
  const image = runCli(["run-elf", "--unverified", "--elf", join(dir, "bad.elf")]);
  assert.equal(image.status, 1);
  assert.equal(image.stdout, "");
  const imageError = JSON.parse(image.stderr) as Record<string, unknown>;
  assert.equal(imageError["error"], "elf-header-short");
  assert.equal(Array.isArray(imageError["usage"]), true);

  // The four lint-offsets problem codes and its success code are on the page.
  for (const code of ["offsets-match", "ruler-mismatch", "branch-target-mismatch", "label-unknown", "label-duplicate"]) {
    assert.equal(doc.includes("`" + code + "`"), true, "the page documents " + code);
  }
});

/**
 * The two JSON lines the CLI reference prints for `--version --json` and `--help --json` are
 * copies of the binary's output. A version bump or a new command that misses them leaves the
 * reference teaching the wrong payload.
 */
test("the version and help examples in the CLI reference are the binary's output", () => {
  const doc = readFileSync(join(ROOT, "docs", "content", "docs", "cli", "index.mdx"), "utf8");
  const version = runCli(["--version", "--json"]);
  const help = runCli(["--help", "--json"]);

  assert.equal(version.status, 0);
  assert.equal(help.status, 0);
  assert.equal(doc.includes(version.stdout.trimEnd()), true, "the page shows the version JSON");
  assert.equal(doc.includes(help.stdout.trimEnd()), true, "the page shows the help JSON");
  assert.equal(doc.includes("zero " + packageJson().version + " (linux-x86_64)"), true);
});

test("a flag the command does not read is a usage error, and nothing runs", () => {
  const selfChecked = ["run-leaf", "trace-leaf", "run-elf", "fuzz", "trace", "coverage"];
  const commands: string[][] = [["catalog", "validate"], ["catalog", "verify"], ["catalog", "place"], ["init"], ["read"]];
  for (const command of ALL_COMMANDS) {
    if (command !== "catalog" && command !== "mcp" && command.startsWith("--") === false) commands.push([command]);
  }
  for (const command of commands) {
    const result = runCli([...command, "--bogus", "x"]);
    assert.equal(result.status, 2, command.join(" "));
    assert.equal(result.stdout, "", command.join(" "));
    assert.equal(result.stderr.includes("--bogus"), true, command.join(" ") + ": " + result.stderr);
    if (selfChecked.indexOf(command[0] as string) < 0) {
      assert.equal((JSON.parse(result.stderr) as { message: string }).message, command.join(" ") + " has no flag --bogus");
    }
  }

  const dir = join(mkdtempSync(join(tmpdir(), "zero-flags-")), "app");
  assert.equal(runCli(["new", dir]).status, 0);
  const before = runCli(["revisions", "--project", dir]).stdout;
  const dropped = runCli(["write", "--project", dir, "--range", "leaf_main", "--leaf-hex", "31 c0 c3", "--test-file=cases.json"]);
  assert.equal(dropped.status, 2);
  assert.equal(runCli(["revisions", "--project", dir]).stdout, before, "no revision was published");
});
