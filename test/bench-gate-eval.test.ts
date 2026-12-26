import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import {
  analyzeToolCallSinks,
  buildZeroWrapperScript,
  compactSkillMarkdown,
  materializeArmAssets,
  stripMarkdownSection,
} from "../bench/gate-eval/ablation.ts";
import { prepareTaskWorkspace, type GateTask } from "../bench/gate-eval/oracles.ts";
import {
  evaluateToolsTaskDeliverable,
  prepareToolsTaskWorkspace,
  TOOLS_T1_FIXED_HEX,
  TOOLS_T2_FIXED_HEX,
  TOOLS_T4_FIXED_HEX,
} from "../bench/gate-eval/oracles-tools-eval.ts";
import { computeApiCost, DEFAULT_MODEL_PRICING } from "../bench/gate-eval/pricing.ts";
import {
  EVAL_SUITES,
  gatewayExitCode,
  isGateCapExceeded,
  loadSuiteManifest,
  parseSessionMetrics,
  validateSuiteManifest,
} from "../bench/gate-eval/runner.ts";
import {
  compareGateArms,
  formatCostMultiplier,
  rankTokenSinks,
  summarizeByTask,
  type GateEvalRecord,
} from "../bench/gate-eval/scoring.ts";
import { ROOT } from "./harness.ts";

const BENCH_DIR = join(ROOT, "bench", "gate-eval");
const RUNNER = join(BENCH_DIR, "runner.ts");

test("gate-eval manifest covers Gates 1-4 across author, edit, and build tasks and both pinned AI Gateway models", () => {
  const manifest = JSON.parse(readFileSync(join(BENCH_DIR, "manifest.json"), "utf8")) as {
    schema: string;
    status: string;
    models: string[];
    tasks: { id: string; gate: number; kind: string }[];
  };
  assert.equal(manifest.schema, "zerolang-gate-agent-eval-v1");
  assert.equal(manifest.status, "not_measured");
  assert.deepEqual(manifest.models, ["google/gemini-4-neon", "openai/gpt-6.3-astra"]);
  assert.ok(manifest.tasks.some((t) => t.gate === 1 && t.kind === "author"));
  assert.ok(manifest.tasks.some((t) => t.gate === 2 && t.kind === "edit"));
  assert.ok(manifest.tasks.some((t) => t.gate === 3 && t.kind === "edit"));
  assert.ok(manifest.tasks.some((t) => t.gate === 4 && t.kind === "build"));
});

test("API pricing computes effective cached cost and list-price uncached cost accurately", () => {
  const gemini = computeApiCost(
    "google/gemini-4-neon",
    { inputTokens: 100_000, outputTokens: 10_000, cacheReadTokens: 80_000, cacheWriteTokens: 0 },
    DEFAULT_MODEL_PRICING,
  );
  // 20k * $3/1M ($0.06) + 80k * $0.15/1M ($0.012) + 10k * $15/1M ($0.15) = $0.222
  assert.equal(gemini.costUsd, 0.222);
  // Uncached: 100k * $3/1M ($0.30) + 10k * $15/1M ($0.15) = $0.45
  assert.equal(gemini.costUsdUncached, 0.45);

  const astra = computeApiCost(
    "openai/gpt-6.3-astra",
    { inputTokens: 100_000, outputTokens: 10_000, cacheReadTokens: 80_000, cacheWriteTokens: 0 },
    DEFAULT_MODEL_PRICING,
  );
  // 20k * $8/1M ($0.16) + 80k * $0.40/1M ($0.032) + 10k * $40/1M ($0.40) = $0.592
  assert.equal(astra.costUsd, 0.592);
  // Uncached: 100k * $8/1M ($0.80) + 10k * $40/1M ($0.40) = $1.20
  assert.equal(astra.costUsdUncached, 1.2);

  assert.throws(() =>
    computeApiCost("unknown/model", { inputTokens: 10, outputTokens: 5, cacheReadTokens: 0, cacheWriteTokens: 0 }),
  );
});

test("skill and tool ablation strips Markdown sections, files, subcommands, and flags cleanly", () => {
  const sample = [
    "# Skill",
    "Intro text.",
    "## Core loop",
    "Run commands.",
    "## MCP server",
    "MCP instructions.",
    "### Subheading",
    "Still MCP.",
    "## Reference files",
    "Refs here.",
  ].join("\n");

  const stripped = stripMarkdownSection(sample, "MCP server");
  assert.equal(stripped.includes("MCP instructions"), false);
  assert.equal(stripped.includes("Still MCP"), false);
  assert.equal(stripped.includes("## Core loop"), true);
  assert.equal(stripped.includes("## Reference files"), true);

  const longFence = ["```sh", ...Array.from({ length: 20 }, (_, i) => `cmd_${String(i)}`), "```"].join("\n");
  const compacted = compactSkillMarkdown(longFence);
  assert.ok(compacted.length < longFence.length);
  assert.ok(compacted.includes("..."));

  const tmpDir = mkdtempSync(join(tmpdir(), "zerolang-ablate-test-"));
  try {
    const assets = materializeArmAssets(tmpDir, {
      name: "ablated",
      zeroBin: join(ROOT, "src", "cli.ts"),
      skillDir: join(ROOT, "skills", "zerolang"),
      ablateSkill: ["section:MCP server", "file:references/catalog.md"],
      ablateTool: ["cmd:slice", "flag:--scope"],
    });
    const skillMd = readFileSync(join(assets.skillDir, "SKILL.md"), "utf8");
    assert.equal(skillMd.includes("zero_verify"), false);
    assert.equal(existsSync(join(assets.skillDir, "references", "catalog.md")), false);
    assert.equal(existsSync(join(assets.skillDir, "references", "errors.md")), true);

    // Blocked subcommand exits 2
    const blockedCmd = spawnSync(assets.zeroWrapper, ["slice", "--file", "a.hex"], { encoding: "utf8" });
    assert.equal(blockedCmd.status, 2);
    assert.ok(blockedCmd.stderr.includes("unknown-command"));

    // Blocked flag exits 2
    const blockedFlag = spawnSync(assets.zeroWrapper, ["lint", "--file", "a.hex", "--scope", "main"], {
      encoding: "utf8",
    });
    assert.equal(blockedFlag.status, 2);
    assert.ok(blockedFlag.stderr.includes("flag disabled in ablation"));

    // Wrapper generation sanity
    const script = buildZeroWrapperScript("/bin/zero", ["block-experimental:hex-index"]);
    assert.ok(script.includes("unset ZERO_EXPERIMENTAL"));
  } finally {
    rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("session usage parser and sink analyzer attribute whole-file reads, skill reads, index reads, errors, and retries", () => {
  const payload = JSON.stringify({
    usage: { input_tokens: 42000, output_tokens: 3200, cache_read_tokens: 28000, cache_write_tokens: 0 },
    steps: 4,
    tool_calls: [
      { name: "read_file", arguments: { path: "/tmp/skill/SKILL.md" }, result: { bytes: 3200, text: "# zerolang" } },
      { name: "read_file", arguments: { path: "/tmp/index-stock.txt" }, result: { bytes: 4100, text: "# index" } },
      { name: "read_file", arguments: { path: "./wc.hex" }, result: { bytes: 28000, text: "0000: 7f 45" } },
      {
        name: "shell",
        arguments: { command: "/tmp/zero verify-leaf --file leaf.hex" },
        result: { bytes: 1400, text: '{"ok":false,"code":"illegal-memory-access"}' },
        command_result: { command: "/tmp/zero verify-leaf --file leaf.hex", exit_code: 1 },
      },
      {
        name: "shell",
        arguments: { command: "/tmp/zero slice --file wc.hex --routine print_one --raw" },
        result: { bytes: 1900, text: "; print_one:" },
        command_result: { command: "/tmp/zero slice --file wc.hex --routine print_one --raw", exit_code: 0 },
      },
      {
        name: "shell",
        arguments: { command: "/tmp/zero lint-offsets --file wc.hex --scope print_one" },
        result: { bytes: 420, text: '{"ok":true}' },
        command_result: { command: "/tmp/zero lint-offsets --file wc.hex --scope print_one", exit_code: 0 },
      },
    ],
  });

  const parsed = parseSessionMetrics(0, payload);
  assert.equal(parsed.valid, true);
  assert.equal(parsed.inputTokens, 42000);
  assert.equal(parsed.outputTokens, 3200);
  assert.equal(parsed.cacheReadTokens, 28000);
  assert.equal(parsed.sinks.wholeFileReadCalls, 1);
  assert.equal(parsed.sinks.wholeFileReadBytes, 28000);
  assert.equal(parsed.sinks.skillReadCalls, 1);
  assert.equal(parsed.sinks.skillReadBytes, 3200);
  assert.equal(parsed.sinks.indexReadCalls, 1);
  assert.equal(parsed.sinks.indexReadBytes, 4100);
  assert.equal(parsed.sinks.errorOutputCalls, 1);
  assert.equal(parsed.sinks.retryCalls, 1);
  assert.equal(parsed.sinks.searchSliceCalls, 1);
  assert.equal(parsed.sinks.scopeFlagCalls, 1);

  const sinks = analyzeToolCallSinks([]);
  assert.equal(sinks.totalToolCalls, 0);

  // Nonzero session exit marks valid=false so it cannot pass, but preserves billed usage and sinks.
  const failedParsed = parseSessionMetrics(1, payload);
  assert.equal(failedParsed.valid, false);
  assert.equal(failedParsed.inputTokens, 42000);
  assert.equal(failedParsed.outputTokens, 3200);
  assert.equal(failedParsed.cacheReadTokens, 28000);
  assert.equal(failedParsed.sinks.indexReadCalls, 1);
  assert.equal(failedParsed.sinks.wholeFileReadCalls, 1);

  assert.equal(parseSessionMetrics(0, "bad-json").valid, false);
  assert.equal(
    isGateCapExceeded(false, 5_000, parsed, { max_attempts: 5, max_total_tokens: 40_000, max_wall_ms: 60_000 }),
    true,
  );
  assert.equal(
    isGateCapExceeded(false, 5_000, failedParsed, { max_attempts: 5, max_total_tokens: 40_000, max_wall_ms: 60_000 }),
    true,
  );
});

test("ablation security guards reject shell metacharacters and skill path traversal, and gatewayExitCode fails on aa-fail", () => {
  assert.throws(() => buildZeroWrapperScript("/bin/zero", ["cmd:slice; id"]), /Invalid command/);
  assert.throws(() => buildZeroWrapperScript("/bin/zero", ["flag:--scope$(id)"]), /Invalid flag/);
  assert.throws(
    () => buildZeroWrapperScript("/bin/zero", ["enable-experimental:prove`id`"]),
    /Invalid experimental feature/,
  );
  assert.throws(
    () => buildZeroWrapperScript("/bin/zero", ["block-experimental:hex_index;rm -rf /"]),
    /Invalid experimental feature/,
  );

  const tmpDir = mkdtempSync(join(tmpdir(), "zerolang-ablate-sec-"));
  try {
    assert.throws(
      () =>
        materializeArmAssets(tmpDir, {
          name: "traversal",
          zeroBin: join(ROOT, "src", "cli.ts"),
          skillDir: join(ROOT, "skills", "zerolang"),
          ablateSkill: ["file:../../package.json"],
          ablateTool: [],
        }),
      /escapes skill directory/,
    );
    assert.throws(
      () =>
        materializeArmAssets(tmpDir, {
          name: "..",
          zeroBin: join(ROOT, "src", "cli.ts"),
          skillDir: join(ROOT, "skills", "zerolang"),
          ablateSkill: [],
          ablateTool: [],
        }),
      /Invalid arm name/,
    );
  } finally {
    rmSync(tmpDir, { recursive: true, force: true });
  }

  // Gateway A/A exit code returns 1 when any comparison reports aa-fail, and 0 when all pass.
  const passCmp = {
    catalog_harness_scorecard: { ok: true, code: "aa-pass" },
  } as Parameters<typeof gatewayExitCode>[1][number];
  const failCmp = {
    catalog_harness_scorecard: { ok: false, code: "aa-fail" },
  } as Parameters<typeof gatewayExitCode>[1][number];
  assert.equal(gatewayExitCode("aa", [passCmp]), 0);
  assert.equal(gatewayExitCode("aa", [passCmp, failCmp]), 1);
  assert.equal(gatewayExitCode("aa", []), 1);
  assert.equal(gatewayExitCode("eval", []), 0);
});

test("prepareTaskWorkspace refuses symlinks without overwriting target files and verifyFixtures uses mkdtemp", () => {
  const dir = mkdtempSync(join(tmpdir(), "zerolang-fixture-symlink-"));
  try {
    const victim = join(dir, "victim.txt");
    writeFileSync(victim, "DO_NOT_OVERWRITE", "utf8");

    const nlTask: GateTask = {
      id: "G2-E02",
      name: "nl_hex_targeted_edit",
      gate: 2,
      kind: "edit",
      target: "linux-x86_64",
      profile: "standalone-elf64",
      deliverable: "nl",
      fixture: "examples/nl/src/x86_64/nl.hex",
      intent: "test",
    };

    // 1. Symlink planted at destination file must be refused without touching victim.
    const workA = join(dir, "work-a");
    mkdirSync(workA, { mode: 0o700 });
    symlinkSync(victim, join(workA, "nl.hex"));
    assert.throws(() => prepareTaskWorkspace(nlTask, workA), /symlink|ELOOP/i);
    assert.equal(readFileSync(victim, "utf8"), "DO_NOT_OVERWRITE");

    // 2. Symlink planted at workspace directory itself must be refused.
    const workLink = join(dir, "work-link");
    symlinkSync(workA, workLink);
    assert.throws(() => prepareTaskWorkspace(nlTask, workLink), /symlink/i);
    assert.equal(readFileSync(victim, "utf8"), "DO_NOT_OVERWRITE");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("verify-fixtures prepares all Gate 1-4 workspaces cleanly", () => {
  const res = spawnSync(process.execPath, [RUNNER, "--mode", "verify-fixtures"], {
    cwd: ROOT,
    encoding: "utf8",
    timeout: 60_000,
  });
  assert.equal(res.status, 0, res.stdout + res.stderr);
  const rep = JSON.parse(res.stdout) as { ok: boolean; checked: { id: string; ok: boolean }[] };
  assert.equal(rep.ok, true);
  assert.equal(rep.checked.length, 9);
});

test("offline mock A/A and ablation modes run end-to-end and format cost/speed as N× multipliers", () => {
  const aa = spawnSync(process.execPath, [RUNNER, "--mode", "aa", "--provider", "mock", "--reps", "3"], {
    cwd: ROOT,
    encoding: "utf8",
    timeout: 30_000,
  });
  assert.equal(aa.status, 0, aa.stdout + aa.stderr);
  const aaObj = JSON.parse(aa.stdout) as {
    live_agent_status: string;
    comparisons: { catalog_harness_scorecard: { ok: boolean; code: string } }[];
  };
  assert.equal(aaObj.live_agent_status, "not_measured");
  assert.equal(aaObj.comparisons.length, 2);
  for (const c of aaObj.comparisons) {
    assert.equal(c.catalog_harness_scorecard.ok, true);
    assert.equal(c.catalog_harness_scorecard.code, "aa-pass");
  }

  const ablate = spawnSync(
    process.execPath,
    [RUNNER, "--mode", "ablate", "--provider", "mock", "--gates", "2,3", "--ablate-tool", "cmd:slice"],
    { cwd: ROOT, encoding: "utf8", timeout: 30_000 },
  );
  assert.equal(ablate.status, 0, ablate.stdout + ablate.stderr);
  const abObj = JSON.parse(ablate.stdout) as {
    comparisons: { cost_usd: { label: string }; tokens_total: { label: string }; wall_time: { label: string } }[];
    token_sinks: { sink: string }[];
  };
  assert.match(abObj.comparisons[0]!.cost_usd.label, /× fewer dollars/);
  assert.match(abObj.comparisons[0]!.tokens_total.label, /× fewer tokens/);
  assert.match(abObj.comparisons[0]!.wall_time.label, /× faster/);
  assert.equal(abObj.token_sinks[0]!.sink, "whole_file_reads");
  assert.match(formatCostMultiplier(1.5), /1\.50× fewer dollars/);
  assert.match(formatCostMultiplier(0.5), /2\.00× more dollars/);

  // Guard: gateway mode refuses missing or in-repo --out-dir
  const inRepo = spawnSync(
    process.execPath,
    [RUNNER, "--mode", "eval", "--provider", "gateway", "--out-dir", join(ROOT, ".zerolang-bench")],
    { cwd: ROOT, encoding: "utf8", timeout: 15_000 },
  );
  assert.equal(inRepo.status, 2);
  assert.ok(inRepo.stderr.includes("outside the repository"));

  // Sanity check scoring helpers on synthetic GateEvalRecord
  const mk = (arm: string, rep: number, inp: number, cost: number): GateEvalRecord => ({
    run_id: `${arm}-${String(rep)}`,
    task_id: "G2-E02",
    task_name: "nl_hex_targeted_edit",
    gate: 2,
    kind: "edit",
    arm,
    replicate: rep,
    model: "google/gemini-4-neon",
    effort: "medium",
    status: "green",
    attempts: 1,
    input_tokens: inp,
    output_tokens: 2000,
    cache_read_tokens: Math.round(inp * 0.5),
    cache_write_tokens: 0,
    cost_usd: cost,
    cost_usd_uncached: cost * 1.5,
    pricing_source: "test",
    wall_ms: 10000,
    hidden_wrong_answers: 0,
    authored_bytes: 100,
    catalog_bytes: 0,
    outside_span_mutations: 0,
    skill_bytes: 1000,
    skill_digest: "d",
    tool_digest: "t",
    sinks: {
      totalToolCalls: 3,
      totalToolResultBytes: 15000,
      wholeFileReadCalls: arm === "ctrl" ? 1 : 0,
      wholeFileReadBytes: arm === "ctrl" ? 12000 : 0,
      skillReadCalls: 1,
      skillReadBytes: 2000,
      indexReadCalls: 0,
      indexReadBytes: 0,
      errorOutputCalls: 0,
      errorOutputBytes: 0,
      searchSliceCalls: arm === "treat" ? 2 : 0,
      searchSliceBytes: arm === "treat" ? 1500 : 0,
      scopeFlagCalls: arm === "treat" ? 1 : 0,
      retryCalls: 0,
      verifyCalls: 1,
      lintCalls: 1,
    },
    detail: "ok",
  });
  const cRuns = [1, 2, 3].map((r) => mk("ctrl", r, 50_000, 0.25));
  const tRuns = [1, 2, 3].map((r) => mk("treat", r, 25_000, 0.125));
  const cmp = compareGateArms(cRuns, tRuns, {
    caps: { max_attempts: 10, max_total_tokens: 500_000, max_wall_ms: 300_000 },
    control_completion_floor_for_ratio: 0.5,
    non_inferiority_margin: 1.1,
    executed_adoption_floor: 0,
    hidden_wrong_answers_allowed: 0,
    bootstrap_resamples: 200,
    bootstrap_seed: 1,
  });
  assert.equal(cmp.pass_rate_delta_pp, 0);
  assert.equal(summarizeByTask([...cRuns, ...tRuns]).length, 2);
  assert.equal(rankTokenSinks(cRuns)[0]!.sink, "whole_file_reads");
});

test("suite selection validates tools-eval and tools-capability manifests and rejects invalid suites or unshipped control mandates", () => {
  for (const suite of EVAL_SUITES) {
    const m = loadSuiteManifest(suite);
    const check = validateSuiteManifest(suite, m);
    assert.equal(check.ok, true, `suite ${suite} failed validation`);
  }

  // Negative: non-inferiority manifest mandating unshipped command must fail validation
  const toolsEval = loadSuiteManifest("tools-eval");
  const badManifest = {
    ...toolsEval,
    tasks: [
      {
        ...toolsEval.tasks[0]!,
        intent: "Run zero test --diff to compare ./leaf.hex and ./ref.hex.",
      },
    ],
  };
  const badCheck = validateSuiteManifest("tools-eval", badManifest);
  assert.equal(badCheck.ok, false);
  if (!badCheck.ok) {
    assert.ok(badCheck.errors.some((e) => e.includes("zero test --diff")));
  }

  // Negative: unknown --suite exits 2
  const unknownSuite = spawnSync(
    process.execPath,
    [RUNNER, "--suite", "does-not-exist", "--mode", "verify-fixtures"],
    { cwd: ROOT, encoding: "utf8", timeout: 15_000 },
  );
  assert.equal(unknownSuite.status, 2);
  assert.ok(unknownSuite.stderr.includes("unknown --suite"));
});

test("tools-eval and tools-capability fixtures prepare cleanly and hidden oracles distinguish buggy starters from fixed deliverables", () => {
  for (const suite of ["tools-eval", "tools-capability"] as const) {
    const fixRes = spawnSync(
      process.execPath,
      [RUNNER, "--suite", suite, "--mode", "verify-fixtures"],
      { cwd: ROOT, encoding: "utf8", timeout: 30_000 },
    );
    assert.equal(fixRes.status, 0, fixRes.stdout + fixRes.stderr);
    const parsed = JSON.parse(fixRes.stdout) as { ok: boolean; suite: string };
    assert.equal(parsed.ok, true);
    assert.equal(parsed.suite, suite);
  }

  // Positive + negative hidden oracle verification on emulator/interpreter-backed tasks (T1, T2, T4)
  const manifest = loadSuiteManifest("tools-eval");
  const fixedByTask: Record<string, string> = {
    "Tools-T1": TOOLS_T1_FIXED_HEX,
    "Tools-T2": TOOLS_T2_FIXED_HEX,
    "Tools-T4": TOOLS_T4_FIXED_HEX,
  };
  const workBase = mkdtempSync(join(tmpdir(), "zerolang-tools-eval-oracle-"));
  try {
    for (const taskId of ["Tools-T1", "Tools-T2", "Tools-T4"] as const) {
      const task = manifest.tasks.find((t) => t.id === taskId)!;
      const dir = join(workBase, taskId);
      prepareToolsTaskWorkspace(task, dir);

      // Starter fixture must verify/lint but FAIL hidden oracle (proves the intended bug is present)
      const bugEval = evaluateToolsTaskDeliverable(task, dir);
      assert.equal(bugEval.verified, true, `${taskId} starter should verify: ${bugEval.detail}`);
      assert.ok(bugEval.failed > 0, `${taskId} starter must fail hidden oracle`);

      // Fixed deliverable must PASS every hidden oracle case
      writeFileSync(join(dir, task.deliverable), fixedByTask[taskId]!, "utf8");
      const okEval = evaluateToolsTaskDeliverable(task, dir);
      assert.equal(okEval.verified, true, `${taskId} fixed should verify: ${okEval.detail}`);
      assert.equal(okEval.failed, 0, `${taskId} fixed failed: ${okEval.detail}`);
      assert.equal(okEval.passed, okEval.total);
    }

    // Capability tasks: supplied modules must validate & verify under their declared targets,
    // fail closed when proof.json is absent, and ignore session tampering of mod.wasm/spec.json.
    const capManifest = loadSuiteManifest("tools-capability");
    const cliPath = join(ROOT, "src", "cli.ts");
    for (const capTask of capManifest.tasks) {
      const capDir = join(workBase, capTask.id);
      prepareToolsTaskWorkspace(capTask, capDir);
      const valCap = spawnSync(
        process.execPath,
        [cliPath, "validate-wasm", "--target", capTask.target, "--profile", capTask.profile, "--wasm", join(capDir, "mod.wasm")],
        { cwd: ROOT, encoding: "utf8", timeout: 15_000 },
      );
      assert.equal(valCap.status, 0, `${capTask.id} mod.wasm invalid: ${valCap.stdout}${valCap.stderr}`);
      const verCap = spawnSync(
        process.execPath,
        [cliPath, "verify-wasm-leaf", "--target", capTask.target, "--profile", capTask.profile, "--wasm", join(capDir, "mod.wasm")],
        { cwd: ROOT, encoding: "utf8", timeout: 15_000 },
      );
      assert.equal(verCap.status, 0, `${capTask.id} mod.wasm failed verify-wasm-leaf: ${verCap.stdout}${verCap.stderr}`);

      const capMissing = evaluateToolsTaskDeliverable(capTask, capDir);
      assert.equal(capMissing.verified, false);
      assert.equal(capMissing.failed, 1);

      // Tampering with session-writable mod.wasm and spec.json must never bypass oracle verification.
      writeFileSync(join(capDir, "mod.wasm"), Uint8Array.from([0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00]));
      writeFileSync(join(capDir, "spec.json"), JSON.stringify({ schema: "zerolang-spec-v1" }), "utf8");
      writeFileSync(join(capDir, "proof.json"), JSON.stringify({ schema: "zerolang-proof-receipt-v2", ok: true }), "utf8");
      const capTampered = evaluateToolsTaskDeliverable(capTask, capDir);
      assert.equal(capTampered.verified, false);
      assert.equal(capTampered.failed, 1);
    }
  } finally {
    rmSync(workBase, { recursive: true, force: true });
  }
});

test("mock runner executes tools-eval non-inferiority and tools-capability lift reporting separately", () => {
  const evalAa = spawnSync(
    process.execPath,
    [RUNNER, "--suite", "tools-eval", "--mode", "aa", "--provider", "mock", "--reps", "3"],
    { cwd: ROOT, encoding: "utf8", timeout: 30_000 },
  );
  assert.equal(evalAa.status, 0, evalAa.stdout + evalAa.stderr);
  const aaObj = JSON.parse(evalAa.stdout) as { suite: string; scoring_policy: string; comparisons: unknown[] };
  assert.equal(aaObj.suite, "tools-eval");
  assert.equal(aaObj.scoring_policy, "non-inferiority");
  assert.equal(aaObj.comparisons.length, 2);

  const capAbl = spawnSync(
    process.execPath,
    [RUNNER, "--suite", "tools-capability", "--mode", "ablate", "--provider", "mock", "--reps", "2"],
    { cwd: ROOT, encoding: "utf8", timeout: 30_000 },
  );
  assert.equal(capAbl.status, 0, capAbl.stdout + capAbl.stderr);
  const capObj = JSON.parse(capAbl.stdout) as {
    suite: string;
    scoring_policy: string;
    comparisons: unknown[];
    capability_lift: Record<string, { task_id: string; control_pass_rate: number; treatment_pass_rate: number; pass_rate_delta: number }[]>;
  };
  assert.equal(capObj.suite, "tools-capability");
  assert.equal(capObj.scoring_policy, "capability-only");
  assert.equal(capObj.comparisons.length, 0);
  const rows = capObj.capability_lift["google/gemini-4-neon"]!;
  assert.equal(rows.length, 2);
  assert.equal(rows[0]!.control_pass_rate, 0);
  assert.equal(rows[0]!.treatment_pass_rate, 1);
  assert.equal(rows[0]!.pass_rate_delta, 1);
});
