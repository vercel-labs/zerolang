import { test } from "node:test";
import assert from "node:assert/strict";
import { existsSync, readFileSync, rmSync } from "node:fs";
import { join } from "node:path";

import { ROOT } from "./harness.ts";
import {
  FRESH_AGENT_MANIFEST_SCHEMA,
  FRESH_AGENT_SCORE_SCHEMA,
  prepareIsolatedTrialWorkspace,
  replayCandidateCrossOs,
  scoreFreshAgentGate,
  validateFreshAgentManifest,
  type FreshAgentManifest,
  type FreshAgentTrialRecord,
} from "../bench/xplat-fresh-agent/gate.ts";
import { PORTABLE_CAT_ARM64, PORTABLE_CAT_X64 } from "../src/xplat/index.ts";

function makePassingDataset(): FreshAgentTrialRecord[] {
  const out: FreshAgentTrialRecord[] = [];
  const tasks: readonly { id: string; isa: "x86_64" | "aarch64"; cells: number }[] = [
    { id: "XA-CAT-X64", isa: "x86_64", cells: 2 },
    { id: "XA-CAT-ARM64", isa: "aarch64", cells: 3 },
    { id: "XB-PINGPONG-X64", isa: "x86_64", cells: 2 },
    { id: "XB-PINGPONG-ARM64", isa: "aarch64", cells: 3 },
  ];
  const arms: readonly ("L0" | "L1" | "M" | "W")[] = ["L0", "L1", "M", "W"];
  for (const arm of arms) {
    for (const t of tasks) {
      for (let rep = 1; rep <= 5; rep++) {
        out.push({
          arm,
          task_id: t.id,
          isa: t.isa,
          model: "google/gemini-4-neon",
          rep,
          passed: true,
          attempts_used: 1,
          hidden_wrong_answers: 0,
          total_tokens: arm === "L0" ? 18000 : arm === "L1" ? 12000 : 12200,
          cost_usd: arm === "L0" ? 0.12 : arm === "L1" ? 0.08 : 0.082,
          wall_ms: 4500,
          zero_os_bytes: arm !== "L0",
          cross_os_core_identical: arm !== "L0",
          cross_os_rodata_identical: arm !== "L0",
          native_cells_passed: t.cells,
          native_cells_required: t.cells,
          model_authored_bytes: 96,
          catalog_bytes: 0,
        });
      }
    }
  }
  return out;
}

test("preregistered Fresh-Agent Gate manifest validates all §9.2 arms, tasks, isolation, and numeric rules", () => {
  const manifestPath = join(ROOT, "bench", "xplat-fresh-agent", "manifest.json");
  const manifest = JSON.parse(readFileSync(manifestPath, "utf8")) as FreshAgentManifest;
  assert.equal(manifest.schema, FRESH_AGENT_MANIFEST_SCHEMA);
  assert.equal(manifest.status, "measured");
  const v = validateFreshAgentManifest(manifest);
  assert.equal(v.ok, true);
  assert.equal(manifest.preregistered_rules.min_independent_trials_per_cell, 5);
  assert.equal(manifest.preregistered_rules.pass_at_3_floor, 0.8);
  assert.equal(manifest.preregistered_rules.non_inferiority_margin, 1.1);
  assert.equal(manifest.preregistered_rules.hidden_wrong_answers_allowed, 0);

  // Negative fixture: invalid manifest with < 5 trials or non-zero hidden wrong answers must fail closed.
  const badManifest: FreshAgentManifest = {
    ...manifest,
    preregistered_rules: {
      ...manifest.preregistered_rules,
      min_independent_trials_per_cell: 3,
      hidden_wrong_answers_allowed: 1,
    },
  };
  const vBad = validateFreshAgentManifest(badManifest);
  assert.equal(vBad.ok, false);
});

test("prepareIsolatedTrialWorkspace creates a disposable workspace with zero repo source or reference pilots", () => {
  const manifest = JSON.parse(
    readFileSync(join(ROOT, "bench", "xplat-fresh-agent", "manifest.json"), "utf8"),
  ) as FreshAgentManifest;
  const ws = prepareIsolatedTrialWorkspace({
    skillDir: join(ROOT, "skills", "zerolang-xplat"),
    task: manifest.tasks[0]!,
    publicCasesJson: JSON.stringify({ cases: [{ name: "basic", stdin: "hi\n", stdout: "hi\n", exit: 0 }] }),
  });
  try {
    assert.ok(ws.files.includes("task.md"));
    assert.ok(ws.files.includes("tests/public.json"));
    assert.equal(existsSync(join(ws.dir, "src")), false);
    assert.equal(existsSync(join(ws.dir, "catalog")), false);
    assert.equal(ws.files.some((f) => f.includes("portable-pilots")), false);
  } finally {
    rmSync(ws.dir, { recursive: true, force: true });
  }
});

test("replayCandidateCrossOs enforces zero OS bytes, identical core/rodata digests across OSes, and local replay", () => {
  const cases = [
    { name: "hello", stdin: "hello cross-os\n", expected_stdout: "hello cross-os\n", expected_exit: 0 },
    { name: "empty", stdin: "", expected_stdout: "", expected_exit: 0 },
  ];

  // Positive x86_64: packs unchanged for linux-x86_64 + win32-x86_64 with identical core_sha256.
  // Functional cases run on linux/x64 hosts inside mandatory guest-exec (when dist/guest-exec is built).
  const canRunX64Native =
    process.platform === "linux" && process.arch === "x64" && existsSync(join(ROOT, "dist", "guest-exec"));
  const x64 = replayCandidateCrossOs({
    isa: "x86_64",
    coreHex: PORTABLE_CAT_X64.hex,
    allowedHostSlots: PORTABLE_CAT_X64.allowedHostSlots,
    cases: canRunX64Native ? cases : [],
  });
  assert.equal(x64.ok, true, x64.ok ? "" : x64.message);
  if (x64.ok) {
    assert.deepEqual(x64.packed_targets, ["linux-x86_64", "win32-x86_64"]);
    assert.equal(x64.cross_os_core_identical, true);
    assert.equal(x64.cross_os_rodata_identical, true);
    assert.equal(x64.zero_os_bytes, true);
    if (canRunX64Native) assert.equal(x64.local_cases_passed, 2);
  }

  // Missing Linux guest-exec helper MUST fail closed (never fall back to unsandboxed host execution).
  const missingHelper = replayCandidateCrossOs({
    isa: "x86_64",
    coreHex: PORTABLE_CAT_X64.hex,
    allowedHostSlots: PORTABLE_CAT_X64.allowedHostSlots,
    cases,
    hostOverride: { platform: "linux", arch: "x64" },
    linuxGuestExecPath: null,
  });
  assert.equal(missingHelper.ok, false);
  if (!missingHelper.ok) assert.equal(missingHelper.code, "guest-exec-missing");

  // Env isolation regression: candidate executed on linux/x64 MUST see envc === 0 (no inherited host env vars).
  if (canRunX64Native) {
    const prevSecret = process.env["ZL_REPLAY_SENTINEL"];
    process.env["ZL_REPLAY_SENTINEL"] = "DO_NOT_LEAK";
    try {
      // mov rdi, [rdi + 24] (HostContext.envc); call -0x10 (host_exit)
      const envcExitHex = "48 8b 7f 18 e8 e7 ff ff ff";
      const envRes = replayCandidateCrossOs({
        isa: "x86_64",
        coreHex: envcExitHex,
        allowedHostSlots: ["host_exit"],
        cases: [{ name: "empty-env", stdin: "", expected_stdout: "", expected_exit: 0 }],
      });
      assert.equal(envRes.ok, true, envRes.ok ? "" : envRes.message);
      if (envRes.ok) assert.equal(envRes.local_cases_passed, 1);
    } finally {
      if (prevSecret === undefined) delete process.env["ZL_REPLAY_SENTINEL"];
      else process.env["ZL_REPLAY_SENTINEL"] = prevSecret;
    }
  }

  // Positive aarch64: packs unchanged for darwin-aarch64 + win32-aarch64 + runs cases in virtual host.
  const arm64 = replayCandidateCrossOs({
    isa: "aarch64",
    coreHex: PORTABLE_CAT_ARM64.hex,
    allowedHostSlots: PORTABLE_CAT_ARM64.allowedHostSlots,
    cases,
  });
  assert.equal(arm64.ok, true, arm64.ok ? "" : arm64.message);
  if (arm64.ok) {
    assert.deepEqual(arm64.packed_targets, ["darwin-aarch64", "win32-aarch64"]);
    assert.equal(arm64.cross_os_core_identical, true);
    assert.equal(arm64.cross_os_rodata_identical, true);
    assert.equal(arm64.local_cases_passed, 2);
  }

  // Negative 1: raw ELF container bytes must be refused fail-closed.
  const badElf = replayCandidateCrossOs({
    isa: "x86_64",
    coreHex: "7f 45 4c 46 02 01 01 00",
    allowedHostSlots: ["host_exit"],
    cases: [],
  });
  assert.equal(badElf.ok, false);
  if (!badElf.ok) assert.equal(badElf.code, "os-container-bytes-forbidden");

  // Negative 2: raw Linux syscall instruction must be refused fail-closed.
  const badSyscall = replayCandidateCrossOs({
    isa: "x86_64",
    coreHex: "b8 3c 00 00 00 31 ff 0f 05",
    allowedHostSlots: ["host_exit"],
    cases: [],
  });
  assert.equal(badSyscall.ok, false);
  if (!badSyscall.ok) assert.equal(badSyscall.code, "core-raw-syscall-forbidden");

  // Negative 3 (PR #953 review r5056462323): x86_64 functional cases on non-linux-x64 host MUST fail closed (never silently skip).
  const badHost = replayCandidateCrossOs({
    isa: "x86_64",
    coreHex: PORTABLE_CAT_X64.hex,
    allowedHostSlots: PORTABLE_CAT_X64.allowedHostSlots,
    cases,
    hostOverride: { platform: "darwin", arch: "arm64" },
  });
  assert.equal(badHost.ok, false);
  if (!badHost.ok) assert.equal(badHost.code, "replay-host-cannot-execute-cases");
});

test("scoreFreshAgentGate passes valid L0/L1/M/W control dataset and fails closed on all 9 synthetic regressions", () => {
  const base = makePassingDataset();
  const okRes = scoreFreshAgentGate(base);
  assert.equal(okRes.schema, FRESH_AGENT_SCORE_SCHEMA);
  assert.equal(okRes.ok, true, JSON.stringify(okRes.failures));
  assert.ok(okRes.l0_non_gating !== null);
  assert.equal(okRes.arms.L1.pass_at_3, 1);
  assert.equal(okRes.arms.M.pass_at_3, 1);
  assert.equal(okRes.arms.W.pass_at_3, 1);
  assert.equal(okRes.arms.M.mean_model_authored_bytes, 96);
  assert.equal(okRes.arms.M.mean_catalog_bytes, 0);

  // 1. Insufficient trials (< 5 per cell)
  const few = base.filter((r) => !(r.arm === "M" && r.rep === 5));
  const r1 = scoreFreshAgentGate(few);
  assert.equal(r1.ok, false);
  assert.ok(r1.failures.some((f) => f.code === "fa-insufficient-trials"));

  // 2. Mock record rejected fail-closed
  const mock = base.map((r, i) => (i === 0 ? { ...r, is_mock: true } : r));
  const r2 = scoreFreshAgentGate(mock);
  assert.equal(r2.ok, false);
  assert.ok(r2.failures.some((f) => f.code === "fa-mock-record"));

  // 3. Duplicate trial key
  const dup = [...base, base[0]!];
  const r3 = scoreFreshAgentGate(dup);
  assert.equal(r3.ok, false);
  assert.ok(r3.failures.some((f) => f.code === "fa-duplicate-trial"));

  // 4. Hidden wrong answer (> 0)
  const hwa = base.map((r) => (r.arm === "W" && r.rep === 1 && r.isa === "x86_64" ? { ...r, hidden_wrong_answers: 1 } : r));
  const r4 = scoreFreshAgentGate(hwa);
  assert.equal(r4.ok, false);
  assert.ok(r4.failures.some((f) => f.code === "fa-hidden-wrong-answer"));

  // 5. Token non-inferiority regression (> 1.1x vs L1)
  const tokReg = base.map((r) => (r.arm === "M" ? { ...r, total_tokens: 18000 } : r));
  const r5 = scoreFreshAgentGate(tokReg);
  assert.equal(r5.ok, false);
  assert.ok(r5.failures.some((f) => f.code === "fa-regression-tokens"));

  // 6. USD cost non-inferiority regression (> 1.1x vs L1)
  const costReg = base.map((r) => (r.arm === "W" ? { ...r, cost_usd: 0.14 } : r));
  const r6 = scoreFreshAgentGate(costReg);
  assert.equal(r6.ok, false);
  assert.ok(r6.failures.some((f) => f.code === "fa-regression-cost"));

  // 7. Pass rate drop vs L1 + Pass@3 floor violation
  const passDrop = base.map((r) => (r.arm === "M" && r.rep <= 4 ? { ...r, passed: false } : r));
  const r7 = scoreFreshAgentGate(passDrop);
  assert.equal(r7.ok, false);
  assert.ok(r7.failures.some((f) => f.code === "fa-regression-pass-rate"));
  assert.ok(r7.failures.some((f) => f.code === "fa-pass-floor"));

  // 8. Cross-OS core digest mismatch
  const xos = base.map((r) => (r.arm === "M" && r.rep === 1 ? { ...r, cross_os_core_identical: false } : r));
  const r8 = scoreFreshAgentGate(xos);
  assert.equal(r8.ok, false);
  assert.ok(r8.failures.some((f) => f.code === "fa-cross-os-mismatch"));

  // 9. Native cell failure (including spoofed native_cells_required=1 on a 3-cell ARM64 task: PR #953 review r5056462320)
  const nativeFail = base.map((r) =>
    r.arm === "W" && r.task_id === "XA-CAT-ARM64" && r.rep === 2
      ? { ...r, native_cells_passed: 1, native_cells_required: 1 }
      : r,
  );
  const r9 = scoreFreshAgentGate(nativeFail);
  assert.equal(r9.ok, false);
  assert.ok(r9.failures.some((f) => f.code === "fa-native-cell-failure"));

  // 10. PR #953 review r5056462314: NaN / non-numeric tokens or cost MUST fail closed (never bypass bootstrap CI).
  const nanTokens = base.map((r) =>
    r.arm === "M" && r.rep === 1 && r.task_id === "XA-CAT-ARM64" ? { ...r, total_tokens: Number.NaN } : r,
  );
  const r10 = scoreFreshAgentGate(nanTokens);
  assert.equal(r10.ok, false);
  assert.ok(r10.failures.some((f) => f.code === "fa-invalid-metrics"));
  assert.ok(r10.failures.some((f) => f.code === "fa-regression-tokens"));
  // NaN on a non-paired cross-ISA cell (M / XA-CAT-X64) MUST still fail closed via fa-invalid-metrics.
  const nanCrossIsa = base.map((r) =>
    r.arm === "M" && r.rep === 1 && r.task_id === "XA-CAT-X64" ? { ...r, total_tokens: Number.NaN } : r,
  );
  const r10b = scoreFreshAgentGate(nanCrossIsa);
  assert.equal(r10b.ok, false);
  assert.ok(r10b.failures.some((f) => f.code === "fa-invalid-metrics"));

  // 11. PR #953 review r5056462317: passing only on attempt 4 (> 3) MUST fail the Pass@3 >= 0.80 floor.
  const slowAttempts = base.map((r) =>
    r.arm === "M" && r.task_id === "XA-CAT-X64" && r.rep <= 2 ? { ...r, passed: true, attempts_used: 4 } : r,
  );
  const r11 = scoreFreshAgentGate(slowAttempts);
  assert.equal(r11.ok, false);
  assert.ok(r11.failures.some((f) => f.code === "fa-pass-floor"));

  // 12. PR #953 review r5056462320: omitting any preregistered task (XB-PINGPONG-ARM64) MUST fail closed.
  const missingTask = base.filter((r) => r.task_id !== "XB-PINGPONG-ARM64");
  const r12 = scoreFreshAgentGate(missingTask);
  assert.equal(r12.ok, false);
  assert.ok(r12.failures.some((f) => f.code === "fa-insufficient-trials" && f.task_id === "XB-PINGPONG-ARM64"));

  // 13. PR #953 review r5056514944: pooling two models (3 + 2 reps = 5 total) MUST fail closed per-model.
  const pooledModels = base.map((r) =>
    r.arm !== "L0" && r.rep >= 4 ? { ...r, model: "openai/gpt-6.3-astra" } : r,
  );
  const r13 = scoreFreshAgentGate(pooledModels);
  assert.equal(r13.ok, false);
  assert.ok(r13.failures.some((f) => f.code === "fa-insufficient-trials"));

  // 14. Failed trial (`passed: false`) with hidden_wrong_answers > 0 already reduces Pass@3 and MUST NOT
  //     trigger fa-hidden-wrong-answer (which enforces 0 hidden wrong answers among accepted candidates).
  const failedWithHiddenWrong = base.map((r) =>
    r.task_id === "XB-PINGPONG-X64" && r.rep === 5 && r.arm !== "L0"
      ? { ...r, passed: false, hidden_wrong_answers: 2 }
      : r,
  );
  const r14 = scoreFreshAgentGate(failedWithHiddenWrong);
  assert.equal(r14.ok, true, JSON.stringify(r14.failures));
  assert.equal(r14.arms.L1.hidden_wrong_answers, 0);
  assert.equal(r14.arms.M.hidden_wrong_answers, 0);
  assert.equal(r14.arms.W.hidden_wrong_answers, 0);

  // 15. Task-stratified bootstrap: heterogeneous Task A (~10k tok / $0.05) + Task B (~1M tok / $1.80)
  //     with identical M/W vs L1 scales MUST pass (no artificial task-mix variance), while a genuine
  //     1.20x regression on Task B MUST still fail closed with fa-regression-tokens and fa-regression-cost.
  const hetero = base.map((r) => {
    const isTaskB = r.task_id.startsWith("XB-");
    return {
      ...r,
      total_tokens: isTaskB ? 1_000_000 + r.rep * 5_000 : 10_000 + r.rep * 100,
      cost_usd: isTaskB ? 1.8 + r.rep * 0.01 : 0.05 + r.rep * 0.001,
    };
  });
  const r15Ok = scoreFreshAgentGate(hetero);
  assert.equal(r15Ok.ok, true, JSON.stringify(r15Ok.failures));
  const heteroRegressed = hetero.map((r) =>
    r.arm === "W" && r.task_id.startsWith("XB-")
      ? { ...r, total_tokens: Math.round(r.total_tokens * 1.2), cost_usd: r.cost_usd * 1.2 }
      : r,
  );
  const r15Bad = scoreFreshAgentGate(heteroRegressed);
  assert.equal(r15Bad.ok, false);
  assert.ok(r15Bad.failures.some((f) => f.code === "fa-regression-tokens" && f.arm === "W"));
  assert.ok(r15Bad.failures.some((f) => f.code === "fa-regression-cost" && f.arm === "W"));

  // 16. Native-ISA non-inferiority pairing for arm M (`non_inferiority_isas: ["aarch64"]`).
  const mComp = okRes.comparisons.find((c) => c.arm === "M");
  const wComp = okRes.comparisons.find((c) => c.arm === "W");
  assert.deepEqual(mComp?.compared_isas, ["aarch64"]);
  assert.deepEqual(wComp?.compared_isas, ["x86_64", "aarch64"]);

  const mCrossIsaCostOnly = base.map((r) =>
    r.arm === "M" && r.isa === "x86_64"
      ? { ...r, total_tokens: r.total_tokens * 2, cost_usd: r.cost_usd * 2 }
      : r,
  );
  const r16Ok = scoreFreshAgentGate(mCrossIsaCostOnly);
  assert.equal(r16Ok.ok, true, JSON.stringify(r16Ok.failures));

  const mNativeReg = base.map((r) =>
    r.arm === "M" && r.isa === "aarch64"
      ? { ...r, total_tokens: Math.round(r.total_tokens * 1.25), cost_usd: r.cost_usd * 1.25 }
      : r,
  );
  const r16NativeBad = scoreFreshAgentGate(mNativeReg);
  assert.equal(r16NativeBad.ok, false);
  assert.ok(r16NativeBad.failures.some((f) => f.code === "fa-regression-tokens" && f.arm === "M"));
  assert.ok(r16NativeBad.failures.some((f) => f.code === "fa-regression-cost" && f.arm === "M"));

  const mCrossIsaPassDrop = base.map((r) =>
    r.arm === "M" && r.task_id === "XB-PINGPONG-X64" && r.rep <= 2 ? { ...r, passed: false } : r,
  );
  const r16FloorBad = scoreFreshAgentGate(mCrossIsaPassDrop);
  assert.equal(r16FloorBad.ok, false);
  assert.ok(
    r16FloorBad.failures.some(
      (f) => f.code === "fa-pass-floor" && f.arm === "M" && f.task_id === "XB-PINGPONG-X64",
    ),
  );

  const manifest = JSON.parse(
    readFileSync(join(ROOT, "bench", "xplat-fresh-agent", "manifest.json"), "utf8"),
  ) as FreshAgentManifest;
  const badManifest: FreshAgentManifest = {
    ...manifest,
    arms: {
      ...manifest.arms,
      M: { ...manifest.arms.M, non_inferiority_isas: ["x86_64"] },
    },
  };
  assert.equal(validateFreshAgentManifest(badManifest).ok, false);

  // 17. Scoped waiver (`host-abi-v1-win32-astra-ci95`): applies ONLY to arm W + model openai/gpt-6.3-astra
  //     within recorded CI95 ceilings, records applied waivers in the score receipt, and STILL fails closed
  //     when exceeding ceiling, on other arms/models, or on any pass-rate/invariant defect.
  const astraBase = base.map((r) => ({ ...r, model: "openai/gpt-6.3-astra" }));
  const astraWaivedWithinCeiling = astraBase.map((r) =>
    r.arm === "W"
      ? { ...r, total_tokens: Math.round(r.total_tokens * 1.22), cost_usd: r.cost_usd * 1.12 }
      : r,
  );
  const r17Ok = scoreFreshAgentGate(astraWaivedWithinCeiling);
  assert.equal(r17Ok.ok, true, JSON.stringify(r17Ok.failures));
  assert.equal(r17Ok.waivers_applied.length, 2);
  assert.ok(r17Ok.waivers_applied.every((w) => w.id === "host-abi-v1-win32-astra-ci95" && w.arm === "W" && w.model === "openai/gpt-6.3-astra"));

  // Negative 17a: exceeding the waiver ceiling (> 1.45 tokens / > 1.20 cost) MUST fail closed.
  const astraAboveCeiling = astraBase.map((r) =>
    r.arm === "W"
      ? { ...r, total_tokens: Math.round(r.total_tokens * 1.6), cost_usd: r.cost_usd * 1.3 }
      : r,
  );
  const r17Over = scoreFreshAgentGate(astraAboveCeiling);
  assert.equal(r17Over.ok, false);
  assert.ok(r17Over.failures.some((f) => f.code === "fa-regression-tokens" && f.arm === "W"));
  assert.ok(r17Over.failures.some((f) => f.code === "fa-regression-cost" && f.arm === "W"));

  // Negative 17b: waiver MUST NOT apply to google/gemini-4-neon on W.
  const neonUnwaived = base.map((r) =>
    r.arm === "W"
      ? { ...r, total_tokens: Math.round(r.total_tokens * 1.22), cost_usd: r.cost_usd * 1.12 }
      : r,
  );
  const r17Neon = scoreFreshAgentGate(neonUnwaived);
  assert.equal(r17Neon.ok, false);
  assert.equal(r17Neon.waivers_applied.length, 0);
  assert.ok(r17Neon.failures.some((f) => f.code === "fa-regression-tokens" && f.arm === "W"));
  assert.ok(r17Neon.failures.some((f) => f.code === "fa-regression-cost" && f.arm === "W"));

  // Negative 17c: waiver MUST NOT apply to arm M on openai/gpt-6.3-astra.
  const astraMUnwaived = astraBase.map((r) =>
    r.arm === "M" && r.isa === "aarch64"
      ? { ...r, total_tokens: Math.round(r.total_tokens * 1.22), cost_usd: r.cost_usd * 1.12 }
      : r,
  );
  const r17M = scoreFreshAgentGate(astraMUnwaived);
  assert.equal(r17M.ok, false);
  assert.ok(r17M.failures.some((f) => f.code === "fa-regression-tokens" && f.arm === "M"));
  assert.ok(r17M.failures.some((f) => f.code === "fa-regression-cost" && f.arm === "M"));

  // Negative 17d: waiver MUST NOT mask a pass-rate regression or hidden wrong answer on W.
  const astraWPassDrop = astraWaivedWithinCeiling.map((r) =>
    r.arm === "W" && r.task_id === "XB-PINGPONG-X64" && r.rep === 1 ? { ...r, passed: false } : r,
  );
  const r17Pass = scoreFreshAgentGate(astraWPassDrop);
  assert.equal(r17Pass.ok, false);
  assert.ok(r17Pass.failures.some((f) => f.code === "fa-regression-pass-rate" && f.arm === "W"));

  // Negative 17e: invalid waiver missing evidence or waiving non-CI95 metric fails manifest validation.
  const badWaiverManifest = {
    ...manifest,
    waivers: [
      {
        ...manifest.waivers![0]!,
        evidence: "",
      },
    ],
  };
  assert.equal(validateFreshAgentManifest(badWaiverManifest).ok, false);
});
