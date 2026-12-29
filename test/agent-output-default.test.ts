import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { existsSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { AGENT_ENV_SIGNALS, detectAgentEnv, resolveOutputMode } from "../src/cli/output-mode.ts";

const ZERO_BIN = process.env["ZERO_BIN"] ?? "";
const GOOD_LEAF_HEX = "31 c0 48 85 f6 74 11 31 d2 0f b6 0c 17 48 01 c8 48 ff c2 48 39 f2 72 f1 c3";

function cleanEnv(overrides: Record<string, string | undefined> = {}): NodeJS.ProcessEnv {
  const env: NodeJS.ProcessEnv = { ...process.env };
  delete env["ZERO_OUTPUT"];
  for (const name of AGENT_ENV_SIGNALS) {
    delete env[name];
  }
  for (const [k, v] of Object.entries(overrides)) {
    if (v === undefined) delete env[k];
    else env[k] = v;
  }
  return env;
}

function runCli(
  args: readonly string[],
  envOverrides: Record<string, string | undefined> = {},
): { status: number; stdout: string; stderr: string } {
  const env = cleanEnv(envOverrides);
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

test("output-mode precedence: flags > ZERO_OUTPUT > agent signals > full default", () => {
  const base = cleanEnv();
  assert.equal(detectAgentEnv(base), null);
  assert.deepEqual(resolveOutputMode([], base), {
    ok: true,
    compact: false,
    explicitCompact: false,
    source: "default",
    signal: null,
  });

  // Generic CI variables never trigger compact.
  const ciOnly = cleanEnv({ CI: "true", GITHUB_ACTIONS: "true", TERM: "dumb" });
  assert.equal(detectAgentEnv(ciOnly), null);
  const ciMode = resolveOutputMode([], ciOnly);
  assert.equal(ciMode.ok && ciMode.compact, false);

  // Agent signals trigger compact (and falsy values "0"/"false"/"" do not).
  const agentEnv = cleanEnv({ AI_AGENT: "fx" });
  assert.equal(detectAgentEnv(agentEnv), "AI_AGENT");
  const agentMode = resolveOutputMode([], agentEnv);
  assert.equal(agentMode.ok && agentMode.compact && !agentMode.explicitCompact && agentMode.source === "agent", true);

  assert.equal(detectAgentEnv(cleanEnv({ AI_AGENT: "0", CLAUDECODE: "false", CODEX_SANDBOX: "  " })), null);

  // ZERO_OUTPUT overrides agent detection.
  const envFull = resolveOutputMode([], cleanEnv({ AI_AGENT: "fx", ZERO_OUTPUT: "full" }));
  assert.equal(envFull.ok && !envFull.compact && envFull.source === "env", true);
  const envCompact = resolveOutputMode([], cleanEnv({ ZERO_OUTPUT: "COMPACT" }));
  assert.equal(envCompact.ok && envCompact.compact && !envCompact.explicitCompact && envCompact.source === "env", true);

  // Invalid ZERO_OUTPUT fails closed.
  const envBad = resolveOutputMode([], cleanEnv({ ZERO_OUTPUT: "minimal" }));
  assert.equal(envBad.ok, false);

  // Explicit CLI flags override ZERO_OUTPUT and agent signals.
  const flagNoCompact = resolveOutputMode(["--no-compact"], cleanEnv({ ZERO_OUTPUT: "compact", AI_AGENT: "fx" }));
  assert.equal(flagNoCompact.ok && !flagNoCompact.compact && flagNoCompact.source === "flag", true);
  const flagCompact = resolveOutputMode(["--compact"], cleanEnv({ ZERO_OUTPUT: "full" }));
  assert.equal(flagCompact.ok && flagCompact.compact && flagCompact.explicitCompact && flagCompact.source === "flag", true);

  // Both flags together fail closed.
  assert.equal(resolveOutputMode(["--compact", "--no-compact"], base).ok, false);
});

test("CLI commands default to full JSON for people/CI and compact JSON for ZERO_OUTPUT=compact or agent env", () => {
  // Default (clean env) -> full JSON on verify-leaf.
  const human = runCli(["verify-leaf", "--hex", GOOD_LEAF_HEX]);
  assert.equal(human.status, 0, human.stderr);
  assert.ok(human.stdout.includes("\n  "), "clean env emits full multi-line JSON");
  assert.ok(Array.isArray((JSON.parse(human.stdout) as { instructions: unknown }).instructions));

  // Agent signal (AI_AGENT=fx, CLAUDECODE=1, CODEX_SANDBOX=1) -> compact single-line JSON by default.
  for (const [k, v] of [["AI_AGENT", "fx"], ["CLAUDECODE", "1"], ["CODEX_SANDBOX", "1"]] as const) {
    const agent = runCli(["verify-leaf", "--hex", GOOD_LEAF_HEX], { [k]: v });
    assert.equal(agent.status, 0, agent.stderr);
    assert.equal(agent.stdout.trimEnd().includes("\n"), false, `${k}=${v} emits single-line compact JSON`);
    assert.equal(typeof (JSON.parse(agent.stdout) as { instructions: unknown }).instructions, "number");
    assert.ok(agent.stdout.length * 4 < human.stdout.length);
  }

  // --no-compact overrides both agent env and ZERO_OUTPUT=compact.
  const overrideFull = runCli(["verify-leaf", "--hex", GOOD_LEAF_HEX, "--no-compact"], {
    AI_AGENT: "fx",
    ZERO_OUTPUT: "compact",
  });
  assert.equal(overrideFull.status, 0, overrideFull.stderr);
  assert.ok(overrideFull.stdout.includes("\n  "));
  assert.ok(Array.isArray((JSON.parse(overrideFull.stdout) as { instructions: unknown }).instructions));

  // ZERO_OUTPUT=full overrides agent env, and --compact overrides ZERO_OUTPUT=full.
  const envFull = runCli(["verify-leaf", "--hex", GOOD_LEAF_HEX], { AI_AGENT: "fx", ZERO_OUTPUT: "full" });
  assert.equal(envFull.status, 0, envFull.stderr);
  assert.ok(envFull.stdout.includes("\n  "));

  const flagCompact = runCli(["verify-leaf", "--hex", GOOD_LEAF_HEX, "--compact"], { ZERO_OUTPUT: "full" });
  assert.equal(flagCompact.status, 0, flagCompact.stderr);
  assert.equal(flagCompact.stdout.trimEnd().includes("\n"), false);

  // Invalid ZERO_OUTPUT and conflicting flags fail closed with exit 2.
  assert.equal(runCli(["verify-leaf", "--hex", GOOD_LEAF_HEX], { ZERO_OUTPUT: "bogus" }).status, 2);
  assert.equal(runCli(["verify-leaf", "--hex", GOOD_LEAF_HEX, "--compact", "--no-compact"]).status, 2);

  // Scoped check, lint, and lint-offsets respect agent default and --no-compact.
  const lintAgent = runCli(["lint", "--file", "catalog/core/x86_64/strlen@0.0.0/x86_64/code.hex"], { AI_AGENT: "fx" });
  assert.equal(lintAgent.status, 0, lintAgent.stderr);
  assert.equal(lintAgent.stdout.trimEnd().includes("\n"), false);

  const lintOffAgent = runCli(["lint-offsets", "--file", "examples/wc/src/x86_64/wc.hex"], { AI_AGENT: "fx" });
  assert.equal(lintOffAgent.status, 0, lintOffAgent.stderr);
  assert.equal(lintOffAgent.stdout.trimEnd().includes("\n"), false);

  const scopedAgent = runCli(["verify-leaf", "--hex", GOOD_LEAF_HEX, "--scope", "0x0..0x6"], { AI_AGENT: "fx" });
  assert.equal(scopedAgent.status, 0, scopedAgent.stderr);
  assert.equal(typeof (JSON.parse(scopedAgent.stdout) as { instructions: unknown }).instructions, "number");
});

test("auto-compact falls back cleanly on debug/trace/coverage commands while explicit --compact still fails closed", () => {
  const dir = mkdtempSync(join(tmpdir(), "zerolang-agent-default-"));
  try {
    const proj = join(dir, "demo");
    // Project lifecycle commands default to compact under agent env.
    const created = runCli(["new", proj, "--template", "elf64-pie"], { AI_AGENT: "fx" });
    assert.equal(created.status, 0, created.stderr);
    assert.equal(created.stdout.trimEnd().includes("\n"), false);
    assert.equal("next" in (JSON.parse(created.stdout) as object), false);

    const verified = runCli(["verify", "--project", proj], { AI_AGENT: "fx" });
    assert.equal(verified.status, 0, verified.stderr);
    assert.equal(verified.stdout.trimEnd().includes("\n"), false);

    const tested = runCli(["test", "--project", proj], { AI_AGENT: "fx" });
    assert.equal(tested.status, 0, tested.stderr);
    assert.equal(tested.stdout.trimEnd().includes("\n"), false);

    const receipt = runCli(["receipt", "--project", proj], { AI_AGENT: "fx" });
    assert.equal(receipt.status, 0, receipt.stderr);
    assert.equal(receipt.stdout.trimEnd().includes("\n"), false);

    // run-leaf defaults to compact under ZERO_OUTPUT=compact, while trace-leaf and --break-offset fall back to full.
    const leafCompact = runCli(["run-leaf", "--code-hex", "31c0c3"], { ZERO_OUTPUT: "compact" });
    assert.equal(leafCompact.status, 0, leafCompact.stderr);
    assert.equal("regions" in (JSON.parse(leafCompact.stdout) as object), false);

    const traced = runCli(["trace-leaf", "--code-hex", "31c0c3"], { ZERO_OUTPUT: "compact" });
    assert.equal(traced.status, 0, traced.stderr);
    assert.ok(Array.isArray((JSON.parse(traced.stdout) as { trace: unknown }).trace));

    const broken = runCli(["run-leaf", "--code-hex", "31c0c3", "--break-offset", "0"], { ZERO_OUTPUT: "compact" });
    assert.equal(broken.status, 0, broken.stderr);
    assert.ok(Array.isArray((JSON.parse(broken.stdout) as { hwHits: unknown }).hwHits));

    // Explicit --compact still exits 2 on trace-leaf / --break-offset / test --coverage.
    assert.equal(runCli(["trace-leaf", "--code-hex", "31c0c3", "--compact"], { ZERO_OUTPUT: "compact" }).status, 2);
    assert.equal(runCli(["run-leaf", "--code-hex", "31c0c3", "--break-offset", "0", "--compact"]).status, 2);
    assert.equal(runCli(["test", "--project", proj, "--coverage", "--compact"]).status, 2);

    // Auto-compact on test --coverage falls back to full (runs coverage instead of exiting 2).
    const leafPath = join(dir, "leaf.hex");
    const intentPath = join(dir, "intent.md");
    const testsPath = join(dir, "tests.json");
    writeFileSync(leafPath, GOOD_LEAF_HEX + "\n");
    writeFileSync(intentPath, "# sum\n");
    writeFileSync(
      testsPath,
      JSON.stringify({ cases: [{ name: "abc", stdin_hex: "616263", stdout: "294\n", exit: 0 }] }),
    );
    assert.equal(
      runCli(
        ["write", "--project", proj, "--range", "leaf_main", "--leaf-file", leafPath, "--intent-file", intentPath, "--tests-file", testsPath],
        { AI_AGENT: "fx" },
      ).status,
      0,
    );
    const covTest = runCli(["test", "--project", proj, "--coverage"], { AI_AGENT: "fx" });
    assert.equal(covTest.status, 0, covTest.stderr);
    assert.equal(typeof (JSON.parse(covTest.stdout) as { coverage_file?: unknown }).coverage_file, "string");

    // catalog search, catalog show, observe, and batched run-leaf respect agent default + --no-compact + --flow fallback.
    const catSearchAgent = runCli(["catalog", "search", "--q", "fnv", "--target", "linux-x86_64"], { AI_AGENT: "fx" });
    assert.equal(catSearchAgent.status, 0, catSearchAgent.stderr);
    assert.equal("total_scanned" in (JSON.parse(catSearchAgent.stdout) as object), false);

    const catSearchFull = runCli(["catalog", "search", "--q", "fnv", "--target", "linux-x86_64", "--no-compact"], {
      AI_AGENT: "fx",
    });
    assert.equal(catSearchFull.status, 0, catSearchFull.stderr);
    assert.equal(typeof (JSON.parse(catSearchFull.stdout) as { total_scanned?: unknown }).total_scanned, "number");

    const catShowAgent = runCli(["catalog", "show", "--id", "core/fnv1a_64@0.0.0"], { AI_AGENT: "fx" });
    assert.equal(catShowAgent.status, 0, catShowAgent.stderr);
    assert.equal("code_sha256" in (JSON.parse(catShowAgent.stdout) as object), false);

    const catShowFull = runCli(["catalog", "show", "--id", "core/fnv1a_64@0.0.0", "--no-compact"], {
      ZERO_OUTPUT: "compact",
    });
    assert.equal(catShowFull.status, 0, catShowFull.stderr);
    assert.equal(typeof (JSON.parse(catShowFull.stdout) as { code_sha256?: unknown }).code_sha256, "string");

    const obsAgent = runCli(["observe", "--project", proj, "--range", "leaf_main"], { AI_AGENT: "fx" });
    assert.equal(obsAgent.status, 0, obsAgent.stderr);
    assert.equal(typeof (JSON.parse(obsAgent.stdout) as { instructions: unknown }).instructions, "number");

    const obsFlowFallback = runCli(["observe", "--project", proj, "--range", "leaf_main", "--flow"], { AI_AGENT: "fx" });
    assert.equal(obsFlowFallback.status, 0, obsFlowFallback.stderr);
    const obsFlowObj = JSON.parse(obsFlowFallback.stdout) as { flow?: unknown; instructions?: unknown };
    assert.equal(typeof obsFlowObj.flow, "object");
    assert.notEqual(obsFlowObj.flow, null);
    assert.ok(Array.isArray(obsFlowObj.instructions));

    assert.equal(
      runCli(["observe", "--project", proj, "--range", "leaf_main", "--flow", "--compact"], { AI_AGENT: "fx" }).status,
      2,
    );

    const batchAgent = runCli(["run-leaf", "--code-hex", "31c0c3", "--case", "=0", "--case", "61=0"], {
      AI_AGENT: "fx",
    });
    assert.equal(batchAgent.status, 0, batchAgent.stderr);
    assert.equal("results" in (JSON.parse(batchAgent.stdout) as object), false);

    // Regression: invalid ZERO_OUTPUT or conflicting flags must fail BEFORE mutating disk on create/write/edit.
    const uncreated = join(dir, "never-created");
    assert.equal(runCli(["new", uncreated, "--template", "elf64-pie"], { ZERO_OUTPUT: "bogus" }).status, 2);
    assert.equal(existsSync(uncreated), false, "new with invalid ZERO_OUTPUT must not create project dir");
    assert.equal(
      runCli(["create", uncreated, "--range", "entry:4096:64", "--leaf", "31 c0 c3", "--compact", "--no-compact"]).status,
      2,
    );
    assert.equal(existsSync(uncreated), false, "create with conflicting flags must not create project dir");

    const revBefore = (JSON.parse(runCli(["receipt", "--project", proj], { ZERO_OUTPUT: "full" }).stdout) as { revision: string }).revision;
    const altLeaf = join(dir, "alt.hex");
    writeFileSync(altLeaf, "31 c0 c3\n");
    assert.equal(
      runCli(["write", "--project", proj, "--range", "leaf_main", "--leaf-file", altLeaf], { ZERO_OUTPUT: "bogus" }).status,
      2,
    );
    assert.equal(
      runCli([
        "edit",
        "--project",
        proj,
        "--range",
        "leaf_main",
        "--offset",
        "0",
        "--expected",
        "31 c0",
        "--new",
        "33 c0",
        "--compact",
        "--no-compact",
      ]).status,
      2,
    );
    const revAfter = (JSON.parse(runCli(["receipt", "--project", proj], { ZERO_OUTPUT: "full" }).stdout) as { revision: string }).revision;
    assert.equal(revAfter, revBefore, "write/edit with invalid output mode must not publish a revision");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
