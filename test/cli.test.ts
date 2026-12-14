import { test } from "node:test";
import assert from "node:assert/strict";

import { packageJson, runCli } from "./harness.ts";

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
    "target",
    "version",
  ]);
  assert.equal(report["name"], "zero");
  assert.equal(report["version"], packageJson().version);
  assert.equal(report["target"], "linux-x86_64");
  assert.equal(report["leafAbi"], "zerolang-leaf-v1");
  assert.equal(report["contract"], "v1");
});

test("--version prints one human-readable line", () => {
  const { version } = packageJson();
  const result = runCli(["--version"]);

  assert.equal(result.status, 0);
  assert.equal(result.stderr, "");
  assert.equal(result.stdout, `zero ${version} (linux-x86_64)\n`);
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
  assert.match(result.stdout, /zero catalog validate/);
});

test("--help --json lists the commands as JSON", () => {
  const result = runCli(["--help", "--json"]);

  assert.equal(result.status, 0);
  const report = JSON.parse(result.stdout) as { commands: string[] };
  assert.deepEqual(report.commands, [
    "--version",
    "--help",
    "verify-leaf",
    "run-leaf",
    "trace-leaf",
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
  ]);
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
