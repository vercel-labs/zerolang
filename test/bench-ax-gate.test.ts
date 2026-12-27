import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import {
  AX_CI_VERDICT_SCHEMA,
  AX_SCORE_SCHEMA,
  AX_SURFACE_SCHEMA,
  compareLinuxAgentSurface,
  computeLinuxAgentSurface,
  normalizeSurfaceVersion,
  parseRunJsonl,
  scoreAxGateRecords,
  verifyTier2CiVerdict,
  type AxCiVerdict,
  type LinuxAgentSurfaceSnapshot,
} from "../bench/gate-eval/ax-gate.ts";
import { gatewayExitCode } from "../bench/gate-eval/runner.ts";
import type { GateEvalRecord } from "../bench/gate-eval/scoring.ts";
import { ROOT } from "./harness.ts";

const AX_GATE_CLI = join(ROOT, "bench", "gate-eval", "ax-gate.ts");

function makeRecord(overrides: Partial<GateEvalRecord> & {
  arm: string;
  task_id: string;
  replicate: number;
}): GateEvalRecord {
  const arm = overrides.arm;
  const taskId = overrides.task_id;
  const rep = overrides.replicate;
  return {
    run_id: overrides.run_id ?? `live-${arm}-${taskId}-r${String(rep)}`,
    task_id: taskId,
    task_name: overrides.task_name ?? "count_ascii_digits",
    gate: overrides.gate ?? 1,
    kind: overrides.kind ?? "author",
    arm,
    replicate: rep,
    model: overrides.model ?? "google/gemini-4-neon",
    effort: overrides.effort ?? "medium",
    status: overrides.status ?? "green",
    attempts: overrides.attempts ?? 1,
    input_tokens: overrides.input_tokens ?? 10_000,
    output_tokens: overrides.output_tokens ?? 2_000,
    cache_read_tokens: overrides.cache_read_tokens ?? 0,
    cache_write_tokens: overrides.cache_write_tokens ?? 0,
    cost_usd: overrides.cost_usd ?? 0.06,
    cost_usd_uncached: overrides.cost_usd_uncached ?? 0.06,
    pricing_source: overrides.pricing_source ?? "gateway-live",
    wall_ms: overrides.wall_ms ?? 5_000,
    hidden_wrong_answers: overrides.hidden_wrong_answers ?? 0,
    authored_bytes: overrides.authored_bytes ?? 32,
    catalog_bytes: overrides.catalog_bytes ?? 0,
    outside_span_mutations: overrides.outside_span_mutations ?? 0,
    skill_bytes: overrides.skill_bytes ?? 4096,
    skill_digest: overrides.skill_digest ?? "sha256:aaa",
    tool_digest: overrides.tool_digest ?? "sha256:bbb",
    sinks: overrides.sinks ?? {
      totalToolCalls: 2,
      totalToolResultBytes: 1000,
      wholeFileReadCalls: 0,
      wholeFileReadBytes: 0,
      skillReadCalls: 1,
      skillReadBytes: 500,
      indexReadCalls: 0,
      indexReadBytes: 0,
      errorOutputCalls: 0,
      errorOutputBytes: 0,
      searchSliceCalls: 0,
      searchSliceBytes: 0,
      scopeFlagCalls: 0,
      retryCalls: 0,
      verifyCalls: 1,
      lintCalls: 1,
    },
    detail: overrides.detail ?? "ok",
  };
}

function makePairedSet(
  treatOverrides?: (taskId: string, rep: number) => Partial<GateEvalRecord>,
): GateEvalRecord[] {
  const tasks = ["G1-A01", "G1-A02", "G2-E01", "G3-E02"];
  const out: GateEvalRecord[] = [];
  for (const taskId of tasks) {
    for (let rep = 1; rep <= 3; rep++) {
      out.push(makeRecord({ arm: "before", task_id: taskId, replicate: rep }));
      out.push(
        makeRecord({
          arm: "after",
          task_id: taskId,
          replicate: rep,
          ...(treatOverrides ? treatOverrides(taskId, rep) : {}),
        }),
      );
    }
  }
  return out;
}

test("gatewayExitCode fails closed on ablate regressions and empty comparisons", () => {
  const passCmp = {
    catalog_harness_scorecard: { ok: true, code: "gate-pass" },
  } as Parameters<typeof gatewayExitCode>[1][number];
  const failCmp = {
    catalog_harness_scorecard: { ok: false, code: "gate-fail" },
  } as Parameters<typeof gatewayExitCode>[1][number];
  assert.equal(gatewayExitCode("ablate", [passCmp]), 0);
  assert.equal(gatewayExitCode("ablate", [passCmp, failCmp]), 1);
  assert.equal(gatewayExitCode("ablate", []), 1);
});

test("AX scorer accepts unchanged positive control and rejects one regression per metric", () => {
  // Positive control: identical before/after passes
  const unchanged = makePairedSet();
  const okVerdict = scoreAxGateRecords(unchanged, {
    controlArm: "before",
    treatmentArm: "after",
    nonInferiorityMargin: 1.1,
    compareWall: true,
  });
  assert.equal(okVerdict.schema, AX_SCORE_SCHEMA);
  assert.equal(okVerdict.ok, true);
  assert.equal(okVerdict.code, "ax-pass");
  assert.equal(okVerdict.total_pairs, 12);
  assert.equal(okVerdict.failures.length, 0);

  // Token regression (> 1.1x)
  const tokReg = makePairedSet(() => ({ input_tokens: 18_000, output_tokens: 3_000 }));
  const tokV = scoreAxGateRecords(tokReg, { controlArm: "before", treatmentArm: "after" });
  assert.equal(tokV.ok, false);
  assert.equal(tokV.code, "ax-regression-tokens");

  // USD spend regression (> 1.1x)
  const costReg = makePairedSet(() => ({ cost_usd: 0.12 }));
  const costV = scoreAxGateRecords(costReg, { controlArm: "before", treatmentArm: "after" });
  assert.equal(costV.ok, false);
  assert.equal(costV.code, "ax-regression-cost");

  // Pass-rate regression
  const passReg = makePairedSet((t, r) => (t === "G1-A01" && r === 1 ? { status: "failed" } : {}));
  const passV = scoreAxGateRecords(passReg, { controlArm: "before", treatmentArm: "after" });
  assert.equal(passV.ok, false);
  assert.equal(passV.code, "ax-regression-pass-rate");

  // Wall-time regression (only gated when compareWall is true)
  const wallReg = makePairedSet(() => ({ wall_ms: 9_000 }));
  const wallSkipped = scoreAxGateRecords(wallReg, { controlArm: "before", treatmentArm: "after", compareWall: false });
  assert.equal(wallSkipped.ok, true);
  const wallChecked = scoreAxGateRecords(wallReg, { controlArm: "before", treatmentArm: "after", compareWall: true });
  assert.equal(wallChecked.ok, false);
  assert.equal(wallChecked.code, "ax-regression-wall");

  // Hidden wrong answer
  const wrongReg = makePairedSet((t, r) => (t === "G2-E01" && r === 2 ? { hidden_wrong_answers: 1 } : {}));
  const wrongV = scoreAxGateRecords(wrongReg, { controlArm: "before", treatmentArm: "after" });
  assert.equal(wrongV.ok, false);
  assert.equal(wrongV.code, "ax-hidden-wrong-answer");
});

test("AX scorer fails closed on integrity defects: empty, mock, missing/duplicate pair, zero completions, inconclusive, malformed JSONL", () => {
  // Empty run
  const emptyV = scoreAxGateRecords([], { controlArm: "before", treatmentArm: "after" });
  assert.equal(emptyV.ok, false);
  assert.equal(emptyV.code, "ax-empty-run");

  // Mock record refused unless allowMock=true
  const mockSet = makePairedSet(() => ({ pricing_source: "mock" }));
  const mockV = scoreAxGateRecords(mockSet, { controlArm: "before", treatmentArm: "after" });
  assert.equal(mockV.ok, false);
  assert.equal(mockV.code, "ax-mock-record");

  // Missing pair
  const missingPair = makePairedSet().slice(0, -1);
  const missV = scoreAxGateRecords(missingPair, { controlArm: "before", treatmentArm: "after" });
  assert.equal(missV.ok, false);
  assert.equal(missV.code, "ax-incomplete-pairs");

  // Duplicate pair
  const dupSet = makePairedSet();
  dupSet.push(dupSet[0]!);
  const dupV = scoreAxGateRecords(dupSet, { controlArm: "before", treatmentArm: "after" });
  assert.equal(dupV.ok, false);
  assert.equal(dupV.code, "ax-duplicate-pair");

  // Zero completions
  const zeroComp = makePairedSet(() => ({ status: "failed" }));
  const zeroV = scoreAxGateRecords(zeroComp, { controlArm: "before", treatmentArm: "after" });
  assert.equal(zeroV.ok, false);
  assert.equal(zeroV.code, "ax-zero-completions");

  // Inconclusive / censored (completion rate below 0.5 floor on every task, but > 0 overall)
  const censored = makePairedSet((_t, r) => (r <= 2 ? { status: "failed" } : {}));
  const incV = scoreAxGateRecords(censored, { controlArm: "before", treatmentArm: "after" });
  assert.equal(incV.ok, false);
  assert.ok(incV.failures.some((f) => f.code === "ax-inconclusive"));

  // Malformed JSONL
  const badJson = parseRunJsonl('{"run_id":"x"}\nnot-json\n');
  assert.equal(badJson.ok, false);
  if (!badJson.ok) {
    assert.equal(badJson.code, "ax-malformed-jsonl");
  }
});

test("AX Tier-1 Linux surface check verifies byte identity and detects any 1-byte SKILL.md change", () => {
  const snap = computeLinuxAgentSurface({ rootDir: ROOT });
  assert.equal(snap.schema, AX_SURFACE_SCHEMA);
  assert.equal(snap.skill_md_path, "skills/zerolang/SKILL.md");
  assert.ok(snap.skill_md_bytes > 0);
  assert.ok(snap.skill_references.length > 0);

  const same = compareLinuxAgentSurface(snap, snap);
  assert.equal(same.ok, true);
  assert.equal(same.code, "tier1-identical");
  assert.equal(same.skill_md_changed, false);
  assert.equal(same.skill_md_byte_delta, 0);
  assert.equal(same.requires_tier2_live, false);

  const altered: LinuxAgentSurfaceSnapshot = {
    ...snap,
    skill_md_bytes: snap.skill_md_bytes + 1,
    skill_md_sha256: "sha256:0000000000000000000000000000000000000000000000000000000000000000",
    overall_sha256: "sha256:1111111111111111111111111111111111111111111111111111111111111111",
  };
  const diff = compareLinuxAgentSurface(snap, altered);
  assert.equal(diff.ok, false);
  assert.equal(diff.code, "tier1-surface-changed");
  assert.equal(diff.skill_md_changed, true);
  assert.equal(diff.skill_md_byte_delta, 1);
  assert.equal(diff.requires_tier2_live, true);
  assert.ok(diff.changed_fields.includes("skills/zerolang/SKILL.md"));
});

test("ax-gate CLI exits 0 on pass and 1 on regression or surface change", () => {
  const dir = mkdtempSync(join(tmpdir(), "zerolang-ax-cli-"));
  try {
    const snapPath = join(dir, "surface.json");
    const snapRes = spawnSync(process.execPath, [AX_GATE_CLI, "--mode", "surface-snapshot", "--out", snapPath], {
      cwd: ROOT,
      encoding: "utf8",
      timeout: 30_000,
    });
    assert.equal(snapRes.status, 0, snapRes.stderr);

    const checkOk = spawnSync(process.execPath, [AX_GATE_CLI, "--mode", "surface-check", "--baseline", snapPath], {
      cwd: ROOT,
      encoding: "utf8",
      timeout: 30_000,
    });
    assert.equal(checkOk.status, 0, checkOk.stderr);

    const okJsonl = join(dir, "ok.jsonl");
    writeFileSync(okJsonl, makePairedSet().map((r) => JSON.stringify(r)).join("\n") + "\n", "utf8");
    const scoreOk = spawnSync(
      process.execPath,
      [AX_GATE_CLI, "--mode", "score", "--run-jsonl", okJsonl, "--control-arm", "before", "--treatment-arm", "after"],
      { cwd: ROOT, encoding: "utf8", timeout: 15_000 },
    );
    assert.equal(scoreOk.status, 0, scoreOk.stdout + scoreOk.stderr);

    const regJsonl = join(dir, "reg.jsonl");
    writeFileSync(
      regJsonl,
      makePairedSet(() => ({ cost_usd: 0.25 })).map((r) => JSON.stringify(r)).join("\n") + "\n",
      "utf8",
    );
    const scoreFail = spawnSync(
      process.execPath,
      [AX_GATE_CLI, "--mode", "score", "--run-jsonl", regJsonl, "--control-arm", "before", "--treatment-arm", "after"],
      { cwd: ROOT, encoding: "utf8", timeout: 15_000 },
    );
    assert.equal(scoreFail.status, 1, scoreFail.stdout + scoreFail.stderr);
    const rep = JSON.parse(scoreFail.stdout) as { ok: boolean; code: string };
    assert.equal(rep.ok, false);
    assert.equal(rep.code, "ax-regression-cost");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("AX scorer rejects host_unavailable records, negative/zero-token green metrics, and regressions confined to failed runs", () => {
  // 1. host_unavailable in both arms with matching remaining green pairs must fail closed.
  const hostUnavail = makePairedSet();
  for (let i = 0; i < hostUnavail.length; i++) {
    const r = hostUnavail[i]!;
    if (r.task_id === "G1-A01" && r.replicate === 1) {
      hostUnavail[i] = { ...r, status: "host_unavailable" };
    }
  }
  const huV = scoreAxGateRecords(hostUnavail, { controlArm: "before", treatmentArm: "after" });
  assert.equal(huV.ok, false);
  assert.equal(huV.code, "ax-host-unavailable");

  // 2. Green record with zero tokens and records with negative usage/spend fail both JSONL parse and direct scoring.
  const zeroTokGreen = makeRecord({ arm: "before", task_id: "G1-A01", replicate: 1, status: "green", input_tokens: 0, output_tokens: 0 });
  const parsedZero = parseRunJsonl(JSON.stringify(zeroTokGreen) + "\n");
  assert.equal(parsedZero.ok, false);
  if (!parsedZero.ok) assert.equal(parsedZero.code, "ax-malformed-jsonl");

  const negCost = makeRecord({ arm: "before", task_id: "G1-A01", replicate: 1, cost_usd: -0.05 });
  const parsedNegCost = parseRunJsonl(JSON.stringify(negCost) + "\n");
  assert.equal(parsedNegCost.ok, false);

  const negTok = makeRecord({ arm: "before", task_id: "G1-A01", replicate: 1, input_tokens: -10 });
  const parsedNegTok = parseRunJsonl(JSON.stringify(negTok) + "\n");
  assert.equal(parsedNegTok.ok, false);

  const negWall = makeRecord({ arm: "before", task_id: "G1-A01", replicate: 1, wall_ms: -1 });
  const parsedNegWall = parseRunJsonl(JSON.stringify(negWall) + "\n");
  assert.equal(parsedNegWall.ok, false);

  const zeroTokSet = makePairedSet((t, r) => (t === "G1-A01" && r === 1 ? { input_tokens: 0, output_tokens: 0 } : {}));
  const zeroTokV = scoreAxGateRecords(zeroTokSet, { controlArm: "before", treatmentArm: "after" });
  assert.equal(zeroTokV.ok, false);
  assert.equal(zeroTokV.code, "ax-invalid-metrics");

  const negSet = makePairedSet((t, r) => (t === "G1-A01" && r === 1 ? { cost_usd: -1 } : {}));
  const negV = scoreAxGateRecords(negSet, { controlArm: "before", treatmentArm: "after" });
  assert.equal(negV.ok, false);
  assert.equal(negV.code, "ax-invalid-metrics");

  // 3. USD-spend regression confined strictly to failed pairs (equal pass rate, identical green pairs) must fail closed.
  const failedSpendSet = makePairedSet();
  for (let i = 0; i < failedSpendSet.length; i++) {
    const r = failedSpendSet[i]!;
    if (r.task_id === "G1-A01" && r.replicate === 1) {
      failedSpendSet[i] =
        r.arm === "before"
          ? { ...r, status: "failed", cost_usd: 0.06 }
          : { ...r, status: "failed", cost_usd: 2.50 };
    }
  }
  const failSpendV = scoreAxGateRecords(failedSpendSet, { controlArm: "before", treatmentArm: "after" });
  assert.equal(failSpendV.ok, false);
  assert.ok(failSpendV.failures.some((f) => f.code === "ax-regression-cost" && f.message.includes("all-attempts")));

  // Token regression confined strictly to failed pairs must also fail closed.
  const failedTokSet = makePairedSet();
  for (let i = 0; i < failedTokSet.length; i++) {
    const r = failedTokSet[i]!;
    if (r.task_id === "G1-A01" && r.replicate === 1) {
      failedTokSet[i] =
        r.arm === "before"
          ? { ...r, status: "failed", input_tokens: 10_000, output_tokens: 2_000 }
          : { ...r, status: "failed", input_tokens: 200_000, output_tokens: 40_000 };
    }
  }
  const failTokV = scoreAxGateRecords(failedTokSet, { controlArm: "before", treatmentArm: "after" });
  assert.equal(failTokV.ok, false);
  assert.ok(failTokV.failures.some((f) => f.code === "ax-regression-tokens" && f.message.includes("all-attempts")));

  // Wall-time regression confined strictly to failed pairs must fail closed when compareWall=true.
  const failedWallSet = makePairedSet();
  for (let i = 0; i < failedWallSet.length; i++) {
    const r = failedWallSet[i]!;
    if (r.task_id === "G1-A01" && r.replicate === 1) {
      failedWallSet[i] =
        r.arm === "before"
          ? { ...r, status: "failed", wall_ms: 5_000 }
          : { ...r, status: "failed", wall_ms: 120_000 };
    }
  }
  const failWallOff = scoreAxGateRecords(failedWallSet, { controlArm: "before", treatmentArm: "after", compareWall: false });
  assert.equal(failWallOff.ok, true);
  const failWallOn = scoreAxGateRecords(failedWallSet, { controlArm: "before", treatmentArm: "after", compareWall: true });
  assert.equal(failWallOn.ok, false);
  assert.ok(failWallOn.failures.some((f) => f.code === "ax-regression-wall" && f.message.includes("all-attempts")));
});

test("Tier-1 surface snapshot hashes MCP tools/list and pinned CLI probes and detects drift or schema mismatch", () => {
  const snap = computeLinuxAgentSurface({ rootDir: ROOT });
  assert.equal(snap.mcp_tools_count, 11);
  assert.ok(snap.mcp_tools_list_bytes > 10_000);
  assert.ok(snap.mcp_tools_list_sha256.startsWith("sha256:"));
  assert.equal(snap.cli_probes.length, 4);

  // 1-byte MCP tools/list change
  const mcpAltered: LinuxAgentSurfaceSnapshot = {
    ...snap,
    mcp_tools_list_bytes: snap.mcp_tools_list_bytes + 1,
    mcp_tools_list_sha256: "sha256:2222222222222222222222222222222222222222222222222222222222222222",
    overall_sha256: "sha256:3333333333333333333333333333333333333333333333333333333333333333",
  };
  const mcpDiff = compareLinuxAgentSurface(snap, mcpAltered);
  assert.equal(mcpDiff.ok, false);
  assert.equal(mcpDiff.mcp_tools_changed, true);
  assert.equal(mcpDiff.mcp_tools_byte_delta, 1);
  assert.ok(mcpDiff.changed_fields.includes("zero mcp tools/list"));

  // CLI probe change
  const probeAltered: LinuxAgentSurfaceSnapshot = {
    ...snap,
    cli_probes: snap.cli_probes.map((p, idx) =>
      idx === 0 ? { ...p, sha256: "sha256:4444444444444444444444444444444444444444444444444444444444444444" } : p,
    ),
    overall_sha256: "sha256:5555555555555555555555555555555555555555555555555555555555555555",
  };
  const probeDiff = compareLinuxAgentSurface(snap, probeAltered);
  assert.equal(probeDiff.ok, false);
  assert.ok(probeDiff.changed_fields.includes(`cli-probe:${snap.cli_probes[0]!.name}`));

  // Schema mismatch must fail closed
  const wrongSchema = {
    ...snap,
    schema: "zerolang-ax-surface-v1",
  } as unknown as LinuxAgentSurfaceSnapshot;
  const schemaDiff = compareLinuxAgentSurface(wrongSchema, snap);
  assert.equal(schemaDiff.ok, false);
  assert.ok(schemaDiff.changed_fields.includes("schema"));
});

test("Tier-2 CI verdict verification accepts valid passing verdicts and fails closed on every defect", () => {
  const dir = mkdtempSync(join(tmpdir(), "zerolang-ax-verdict-"));
  try {
    const snap = computeLinuxAgentSurface({ rootDir: ROOT });
    const fakeBase: LinuxAgentSurfaceSnapshot = {
      ...snap,
      skill_md_bytes: snap.skill_md_bytes - 10,
      skill_md_sha256: "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
      overall_sha256: "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
    };
    const basePath = join(dir, "base.json");
    writeFileSync(basePath, JSON.stringify(fakeBase), "utf8");

    const passingScore = scoreAxGateRecords(makePairedSet(), {
      controlArm: "before",
      treatmentArm: "after",
      compareWall: true,
    });
    assert.equal(passingScore.ok, true);

    const validVerdict: AxCiVerdict = {
      schema: AX_CI_VERDICT_SCHEMA,
      base_sha: "662970a2",
      head_sha: "12345678",
      base_surface_sha256: fakeBase.overall_sha256,
      head_surface_sha256: snap.overall_sha256,
      aa_pass: true,
      raw_jsonl_sha256: "sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc",
      score: passingScore,
    };

    const okDirect = verifyTier2CiVerdict(validVerdict, {
      baseSurfaceSha256: fakeBase.overall_sha256,
      headSurfaceSha256: snap.overall_sha256,
      baseSha: "662970a2",
      headSha: "12345678",
    });
    assert.equal(okDirect.ok, true);

    // Negative controls: aa_pass false, compare_wall false, head_sha mismatch, surface mismatch
    assert.equal(
      verifyTier2CiVerdict({ ...validVerdict, aa_pass: false }, {
        baseSurfaceSha256: fakeBase.overall_sha256,
        headSurfaceSha256: snap.overall_sha256,
      }).ok,
      false,
    );
    assert.equal(
      verifyTier2CiVerdict(
        { ...validVerdict, score: { ...passingScore, compare_wall: false } },
        { baseSurfaceSha256: fakeBase.overall_sha256, headSurfaceSha256: snap.overall_sha256 },
      ).ok,
      false,
    );
    assert.equal(
      verifyTier2CiVerdict(validVerdict, {
        baseSurfaceSha256: fakeBase.overall_sha256,
        headSurfaceSha256: snap.overall_sha256,
        baseSha: "662970a2",
        headSha: "deadbeef",
      }).ok,
      false,
    );
    assert.equal(
      verifyTier2CiVerdict({ ...validVerdict, head_surface_sha256: "sha256:dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd" }, {
        baseSurfaceSha256: fakeBase.overall_sha256,
        headSurfaceSha256: snap.overall_sha256,
      }).ok,
      false,
    );

    // CLI --root and --verdict-dir end-to-end: missing verdict fails closed (exit 1), valid verdict passes (exit 0)
    const emptyVerdictDir = join(dir, "empty-verdicts");
    const missingRes = spawnSync(
      process.execPath,
      [AX_GATE_CLI, "--mode", "surface-check", "--root", ROOT, "--baseline", basePath, "--verdict-dir", emptyVerdictDir, "--base-sha", "662970a2", "--head-sha", "12345678"],
      { cwd: ROOT, encoding: "utf8", timeout: 30_000 },
    );
    assert.equal(missingRes.status, 1, missingRes.stdout + missingRes.stderr);

    const verdictPath = join(dir, "verdict.json");
    writeFileSync(verdictPath, JSON.stringify(validVerdict), "utf8");
    const passRes = spawnSync(
      process.execPath,
      [AX_GATE_CLI, "--mode", "surface-check", "--root", ROOT, "--baseline", basePath, "--verdict", verdictPath, "--base-sha", "662970a2", "--head-sha", "12345678"],
      { cwd: ROOT, encoding: "utf8", timeout: 30_000 },
    );
    assert.equal(passRes.status, 0, passRes.stdout + passRes.stderr);
    const out = JSON.parse(passRes.stdout) as { ok: boolean; code: string };
    assert.equal(out.ok, true);
    assert.equal(out.code, "tier2-verdict-verified");

    // Checked-in PR verdict workflow: binding via --base-sha + base/head surface digests
    // succeeds even after committing the verdict file advances git HEAD past verdict.head_sha.
    const checkedInDir = join(dir, "checked-in-verdicts");
    mkdirSync(checkedInDir, { recursive: true });
    writeFileSync(join(checkedInDir, "pr-verdict.json"), JSON.stringify(validVerdict), "utf8");
    const checkedInPass = spawnSync(
      process.execPath,
      [AX_GATE_CLI, "--mode", "surface-check", "--root", ROOT, "--baseline", basePath, "--verdict-dir", checkedInDir, "--base-sha", "662970a2"],
      { cwd: ROOT, encoding: "utf8", timeout: 30_000 },
    );
    assert.equal(checkedInPass.status, 0, checkedInPass.stdout + checkedInPass.stderr);
    const checkedInOut = JSON.parse(checkedInPass.stdout) as { ok: boolean; code: string };
    assert.equal(checkedInOut.ok, true);
    assert.equal(checkedInOut.code, "tier2-verdict-verified");

    // If the PR base advances or surface drifts, --verdict-dir with --base-sha still fails closed.
    const wrongBase = spawnSync(
      process.execPath,
      [AX_GATE_CLI, "--mode", "surface-check", "--root", ROOT, "--baseline", basePath, "--verdict-dir", checkedInDir, "--base-sha", "deadbeef"],
      { cwd: ROOT, encoding: "utf8", timeout: 30_000 },
    );
    assert.equal(wrongBase.status, 1, wrongBase.stdout + wrongBase.stderr);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("AX Tier-1 surface ignores the tool version so a version-only release bump is not a surface change", () => {
  // The surface snapshot runs the CLI for --help, --help --json, and mcp tools/list. A stable
  // fake CLI that prints whatever `package.json` says lets us change only the version.
  const dir = mkdtempSync(join(tmpdir(), "zerolang-ax-version-"));
  try {
    const root = join(dir, "root");
    mkdirSync(join(root, "skills", "zerolang", "references"), { recursive: true });
    mkdirSync(join(root, "bench", "gate-eval"), { recursive: true });
    writeFileSync(join(root, "skills", "zerolang", "SKILL.md"), "# skill\n", "utf8");
    writeFileSync(join(root, "skills", "zerolang", "references", "a.md"), "# ref\n", "utf8");
    writeFileSync(join(root, "bench", "gate-eval", "manifest.json"), JSON.stringify({ tasks: [] }), "utf8");

    const fakeCli = join(dir, "fake-zero.mjs");
    const writeFakeCli = (usageNote: string): void => {
      writeFileSync(
        fakeCli,
        `
import { readFileSync } from "node:fs";
const args = process.argv.slice(2);
const v = JSON.parse(readFileSync("package.json", "utf8")).version;
const has = (a) => args.includes(a);
if (args[0] === "mcp") {
  process.stdout.write(JSON.stringify({ jsonrpc: "2.0", id: 1, result: { protocolVersion: "2025-03-26", serverInfo: { name: "zero", version: v } } }) + "\\n");
  process.stdout.write(JSON.stringify({ jsonrpc: "2.0", id: 2, result: { tools: [{ name: "verify", description: "run" }] } }) + "\\n");
} else if (has("--json")) {
  process.stdout.write(JSON.stringify({ name: "zero", version: v, commands: ["verify", "run-leaf"] }) + "\\n");
} else if (has("--help")) {
  process.stdout.write("zero " + v + ": build and change programs written as hex bytes\\n" + ${JSON.stringify(usageNote)} + "\\n");
} else {
  process.stdout.write(JSON.stringify({ ok: true, version: v }) + "\\n");
}
`,
        "utf8",
      );
    };
    const surfaceFor = (version: string, usageNote: string): LinuxAgentSurfaceSnapshot => {
      writeFileSync(join(root, "package.json"), JSON.stringify({ name: "zerolang", version }), "utf8");
      writeFakeCli(usageNote);
      return computeLinuxAgentSurface({ rootDir: root, zeroCmd: [process.execPath, fakeCli] });
    };

    const a = surfaceFor("0.18.1", "usage: zero verify");
    const b = surfaceFor("0.18.2", "usage: zero verify");
    const bumped = compareLinuxAgentSurface(a, b);
    assert.equal(bumped.ok, true, `version-only bump must be identical: ${JSON.stringify(bumped.changed_fields)}`);
    assert.equal(bumped.code, "tier1-identical");
    assert.equal(bumped.requires_tier2_live, false);
    assert.equal(a.overall_sha256, b.overall_sha256);

    // A version of a different length (patch rollover to a two-digit patch) is neutral too.
    const c = surfaceFor("0.18.10", "usage: zero verify");
    assert.equal(a.overall_sha256, c.overall_sha256);

    // A real surface change still trips the gate.
    const d = surfaceFor("0.18.2", "usage: zero verify --verbose");
    const changed = compareLinuxAgentSurface(a, d);
    assert.equal(changed.ok, false);
    assert.equal(changed.code, "tier1-surface-changed");
    assert.equal(changed.requires_tier2_live, true);
    assert.ok(changed.changed_fields.includes("zero --help"));

    // The normalization is version-scoped: a version that is part of a longer dotted number
    // is left alone, and other text is untouched.
    assert.equal(normalizeSurfaceVersion("0.18.10 and 0.18.1", "0.18.1"), "0.18.10 and @VERSION@");
    assert.equal(normalizeSurfaceVersion("no version here", "0.18.1"), "no version here");
    assert.equal(normalizeSurfaceVersion("0.18.1", null), "0.18.1");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
