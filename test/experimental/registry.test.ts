/**
 * The experimental framework: the opt-in on the command line and in the environment, the
 * help it adds, and the JSON contract an experimental command reports through.
 *
 * The fixture experiment in `fixtures/` stands in for a real experiment. It is passed to
 * the registry functions directly, and it is not in the registry the binary builds, which
 * is why the last group of tests spawns the CLI: it checks the no-opt-in surface is the
 * one that shipped before experiments existed.
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";

import {
  EXPERIMENTAL_ENV,
  EXPERIMENTAL_FEATURES,
  experimentalHelp,
  experimentalRun,
  prepareExperimental,
  wantsHelp,
} from "../../src/experimental/registry.ts";
import type { ExperimentalFeature } from "../../src/experimental/registry.ts";
import { ALL_COMMANDS, USAGE } from "../../src/cli/commands.ts";
import { ROOT, cli } from "../harness.ts";
import { ECHO, FIXTURES, PING } from "./fixtures/echo-experiment.ts";

type Setup = {
  argv: readonly string[];
  features: readonly ExperimentalFeature[];
};

function accepted(argv: readonly string[], env?: string): Setup {
  const setup = prepareExperimental(argv, env, FIXTURES);
  if (setup.ok === false) {
    throw new Error("expected an opt-in to be accepted: " + setup.error);
  }
  return { argv: setup.argv, features: setup.features };
}

function refused(argv: readonly string[], env?: string): string {
  const setup = prepareExperimental(argv, env, FIXTURES);
  if (setup.ok) {
    throw new Error("expected a usage error");
  }
  return setup.error;
}

function names(features: readonly ExperimentalFeature[]): string[] {
  const out: string[] = [];
  for (const feature of features) {
    out.push(feature.name);
  }
  return out;
}

type Outcome = { status: number; stdout: string; stderr: string };

function runZero(args: readonly string[], env: Record<string, string> = {}): Outcome {
  const { file, prefix } = cli();
  const result = spawnSync(file, [...prefix, ...args], {
    cwd: ROOT,
    encoding: "utf8",
    timeout: 30_000,
    env: { ...process.env, ...env },
  });
  return {
    status: result.status ?? -1,
    stdout: result.stdout ?? "",
    stderr: result.stderr ?? "",
  };
}

const PROGRAM: readonly string[] = ["node", "src/cli.ts"];

test("the registry lists the shipped experiments", () => {
  assert.deepEqual(names(EXPERIMENTAL_FEATURES), ["clobbers"]);
  assert.equal(EXPERIMENTAL_ENV, "ZERO_EXPERIMENTAL");

  // Graduated feature `--experimental=prove` is accepted as a no-op with a deprecation warning.
  const depFlag = prepareExperimental([...PROGRAM, "--experimental=prove", "spec-check"], undefined, EXPERIMENTAL_FEATURES);
  assert.equal(depFlag.ok, true);
  if (depFlag.ok) {
    assert.deepEqual(depFlag.argv, [...PROGRAM, "spec-check"]);
    assert.deepEqual(depFlag.features, []);
    assert.ok(depFlag.warnings !== undefined && depFlag.warnings.length === 1);
    assert.match(depFlag.warnings[0] as string, /--experimental=prove is deprecated/);
  }
  const depEnv = prepareExperimental([...PROGRAM, "spec-check"], "prove", EXPERIMENTAL_FEATURES);
  assert.equal(depEnv.ok, true);
  if (depEnv.ok) {
    assert.deepEqual(depEnv.features, []);
    assert.ok(depEnv.warnings !== undefined && depEnv.warnings.length === 1);
  }
});

test("the flag turns a feature on wherever it appears", () => {
  const before = accepted([...PROGRAM, "--experimental=echo", "echo", "--json"]);
  const after = accepted([...PROGRAM, "echo", "--experimental=echo", "--json"]);
  const middle = accepted([...PROGRAM, "echo", "--json", "--experimental=echo"]);

  assert.deepEqual(before.argv, [...PROGRAM, "echo", "--json"]);
  assert.deepEqual(after.argv, [...PROGRAM, "echo", "--json"]);
  assert.deepEqual(middle.argv, [...PROGRAM, "echo", "--json"]);
  assert.deepEqual(names(before.features), ["echo"]);
  assert.deepEqual(names(after.features), ["echo"]);
  assert.deepEqual(names(middle.features), ["echo"]);
});

test("a comma list and repeated flags turn each feature on once", () => {
  const setup = accepted([
    ...PROGRAM,
    "--experimental=ping,echo",
    "--experimental=echo",
    "--experimental=ping",
    "echo",
  ]);

  // Registry order, not the order the names came in.
  assert.deepEqual(names(setup.features), ["echo", "ping"]);
});

test("empty items are ignored", () => {
  const setup = accepted([...PROGRAM, "--experimental=,,echo,,", "echo"]);
  assert.deepEqual(names(setup.features), ["echo"]);

  const fromEnv = accepted([...PROGRAM, "echo"], " , , ");
  assert.deepEqual(names(fromEnv.features), []);
});

test("a bare flag is a usage error", () => {
  assert.equal(
    refused([...PROGRAM, "--experimental", "echo"]),
    JSON.stringify({
      ok: false,
      code: "usage",
      message: "--experimental needs a value: --experimental=<name>",
    }),
  );
});

test("an unknown name is a usage error that names it", () => {
  assert.equal(
    refused([...PROGRAM, "--experimental=paint", "--help"]),
    JSON.stringify({ ok: false, code: "usage", message: "unknown experimental feature: paint" }),
  );
});

test("there is no wildcard", () => {
  assert.equal(
    refused([...PROGRAM, "--experimental=*", "echo"]),
    JSON.stringify({ ok: false, code: "usage", message: "unknown experimental feature: *" }),
  );
});

test("the environment merges with the flag", () => {
  const setup = accepted([...PROGRAM, "--experimental=ping", "echo"], " echo ");
  assert.deepEqual(names(setup.features), ["echo", "ping"]);
  assert.deepEqual(setup.argv, [...PROGRAM, "echo"]);
});

test("an unknown name in the environment is a usage error", () => {
  assert.equal(
    refused([...PROGRAM, "echo"], "echo,paint"),
    JSON.stringify({ ok: false, code: "usage", message: "unknown experimental feature: paint" }),
  );
});

test("without an opt-in no feature is active and the arguments are unchanged", () => {
  const argv = [...PROGRAM, "verify-leaf", "--hex", "31 c0 c3", "--json"];
  const setup = accepted(argv);
  assert.deepEqual(setup.features, []);
  assert.deepEqual(setup.argv, argv);

  const empty = accepted([...PROGRAM, "--experimental=", "echo"]);
  assert.deepEqual(empty.features, []);
  assert.deepEqual(empty.argv, [...PROGRAM, "echo"]);
});

test("a JSON report carries the feature name after its own fields", () => {
  const run = experimentalRun([...PROGRAM, "echo", "a", "b"], FIXTURES);
  assert.equal(run.handled, true);
  assert.equal(run.status, 0);
  assert.equal(run.stderr, "");
  assert.equal(run.stdout, '{"ok":true,"code":"echoed","args":["a","b"],"experimental":"echo"}\n');
});

test("the arguments after the command name are the command's own", () => {
  const run = experimentalRun([...PROGRAM, "echo", "--json", "--", "x"], FIXTURES);
  assert.equal(run.stdout.endsWith("\n"), true);
  assert.equal(run.stdout.trimEnd().includes("\n"), false, "one JSON line");
  assert.deepEqual(JSON.parse(run.stdout), {
    ok: true,
    code: "echoed",
    args: ["--json", "--", "x"],
    experimental: "echo",
  });
});

test("a text report prints as text", () => {
  const run = experimentalRun([...PROGRAM, "echo-text", "a", "b"], FIXTURES);
  assert.equal(run.stdout, "a b\n");
});

test("a refusal keeps its status and its JSON", () => {
  const run = experimentalRun([...PROGRAM, "echo-refuse"], FIXTURES);
  assert.equal(run.status, 1);
  assert.deepEqual(JSON.parse(run.stdout), {
    ok: false,
    code: "rejected",
    message: "the fixture rejects this",
    experimental: "echo",
  });
});

test("a command no active feature owns is not handled", () => {
  assert.equal(experimentalRun([...PROGRAM, "verify-leaf"], FIXTURES).handled, false);
  assert.equal(experimentalRun([...PROGRAM, "ping"], [ECHO]).handled, false);
  assert.equal(experimentalRun([...PROGRAM, "echo"], []).handled, false);
  assert.equal(experimentalRun(PROGRAM, FIXTURES).handled, false);
});

test("the help names the help command", () => {
  assert.equal(wantsHelp([...PROGRAM, "--help"]), true);
  assert.equal(wantsHelp([...PROGRAM, "-h"]), true);
  assert.equal(wantsHelp([...PROGRAM, "help"]), true);
  assert.equal(wantsHelp([...PROGRAM, "--version"]), false);
  assert.equal(wantsHelp(PROGRAM), false);
});

test("the text help keeps the stable message and appends an Experimental section", () => {
  const help = experimentalHelp([...PROGRAM, "--help"], [ECHO]);
  assert.equal(help.status, 0);
  assert.equal(help.stdout.startsWith(USAGE + "\n\n"), true, "the stable message comes first");
  assert.match(help.stdout, /\nExperimental:\n/);
  assert.match(help.stdout, /zero echo\b/);
  assert.match(help.stdout, /print the arguments it was given as JSON/);
  assert.match(help.stdout, /may change or be removed without a major version change\./);
  assert.equal(help.stdout.endsWith("\n"), true);
  assert.equal(help.stdout.trimEnd().includes("\n\n\n"), false, "one blank line between blocks");
});

test("the JSON help keeps the command list and adds an experimental array", () => {
  const help = experimentalHelp([...PROGRAM, "--help", "--json"], [ECHO, PING]);
  assert.equal(help.status, 0);
  const report = JSON.parse(help.stdout) as Record<string, unknown>;

  assert.deepEqual(Object.keys(report), ["name", "version", "commands", "experimental"]);
  assert.deepEqual(report["commands"], ALL_COMMANDS);
  assert.deepEqual(report["experimental"], [
    {
      name: "echo",
      summary: "fixture experiment that repeats its arguments",
      commands: ["echo", "echo-text", "echo-refuse"],
    },
    {
      name: "ping",
      summary: "fixture experiment that answers with its name",
      commands: ["ping"],
    },
  ]);
});

test("the framework reports a bare flag as a JSON usage error on stderr", () => {
  const result = runZero(["--experimental"]);
  assert.equal(result.status, 2);
  assert.equal(result.stdout, "");
  assert.equal(
    result.stderr,
    '{"ok":false,"code":"usage","message":"--experimental needs a value: --experimental=<name>"}\n',
  );
});

test("the framework reports an unknown name before the command runs", () => {
  const result = runZero(["--experimental=paint", "--help"]);
  assert.equal(result.status, 2);
  assert.equal(result.stdout, "");
  assert.equal(
    result.stderr,
    '{"ok":false,"code":"usage","message":"unknown experimental feature: paint"}\n',
  );
});

test("a fixture command stays an unknown command without an opt-in", () => {
  const result = runZero(["echo"]);
  assert.equal(result.status, 2);
  assert.equal(result.stdout, "");
  assert.deepEqual(JSON.parse(result.stderr), {
    ok: false,
    error: "unknown-command",
    command: "echo",
  });
});

test("an empty environment value changes no output", () => {
  const cases: readonly string[][] = [
    ["--help"],
    ["--help", "--json"],
    ["--version"],
    ["--version", "--json"],
  ];
  for (const args of cases) {
    const plain = runZero(args);
    for (const value of ["", "  ", " , "]) {
      const empty = runZero(args, { [EXPERIMENTAL_ENV]: value });
      assert.equal(empty.status, plain.status, args.join(" ") + " status");
      assert.equal(empty.stdout, plain.stdout, args.join(" ") + " stdout");
      assert.equal(empty.stderr, plain.stderr, args.join(" ") + " stderr");
    }
  }
});

test("the JSON help list is ALL_COMMANDS", () => {
  const result = runZero(["--help", "--json"]);
  assert.equal(result.status, 0);
  const report = JSON.parse(result.stdout) as Record<string, unknown>;
  assert.deepEqual(report["commands"], ALL_COMMANDS);
  assert.equal("experimental" in report, false);
});
