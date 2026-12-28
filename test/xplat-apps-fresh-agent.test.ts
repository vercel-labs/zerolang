import { test } from "node:test";
import assert from "node:assert/strict";
import { existsSync, readFileSync, rmSync } from "node:fs";
import { join, resolve } from "node:path";

import {
  APPS_FRESH_AGENT_MANIFEST_SCHEMA,
  APPS_FRESH_AGENT_SCORE_SCHEMA,
  loadAppsFreshAgentManifest,
  prepareIsolatedAppsTrialWorkspace,
  scoreAppsFreshAgentGate,
  validateAppsFreshAgentManifest,
  type AppsFreshAgentManifest,
  type AppsFreshAgentTrialRecord,
} from "../bench/apps-fresh-agent/gate.ts";

const ROOT = resolve(import.meta.dirname, "..");

function makePassingDataset(manifest: AppsFreshAgentManifest): AppsFreshAgentTrialRecord[] {
  const records: AppsFreshAgentTrialRecord[] = [];
  for (const task of manifest.tasks) {
    for (const arm of task.required_arms) {
      for (let s = 1; s <= 5; s++) {
        const coreSha =
          "sha256:" +
          (task.isa === "x86_64" ? "a" : "b").repeat(62) +
          s.toString(16).padStart(2, "0");
        records.push({
          trial_id: `${arm}-${task.id}-s${String(s)}`,
          model: "test-model",
          arm,
          task_id: task.id,
          seed: s,
          attempts_used: s === 5 ? 2 : 1,
          passed_attempt_1: s <= 4,
          passed_within_3: true,
          verified_strict_reads: true,
          verifier_escaped: false,
          hidden_oracle_passed: true,
          total_tokens: 18000,
          core_sha256: coreSha,
          bytes: {
            authored_core_bytes: 240,
            catalog_bytes: 64,
            host_template_bytes: 1369720,
            shader_bytes: 0,
          },
        });
      }
    }
  }
  return records;
}

test("skills/zerolang-apps reflects shipped xplat-app-* CLI, reproducible templates, store-loop table, and app-abi reference", () => {
  const skillMd = readFileSync(join(ROOT, "skills/zerolang-apps/SKILL.md"), "utf8");
  const refMd = readFileSync(join(ROOT, "skills/zerolang-apps/references/app-abi.md"), "utf8");
  const xplatMd = readFileSync(join(ROOT, "skills/zerolang-xplat/SKILL.md"), "utf8");

  assert.match(skillMd, /^---\nname: zerolang-apps\n/);
  assert.ok(!skillMd.includes("Not yet wired into the `zero xplat-*` CLI"), "stale unshipped disclaimer must be removed");
  assert.ok(skillMd.includes("zero xplat-app-pack"));
  assert.ok(skillMd.includes("zero xplat-app-verify-image"));
  assert.ok(skillMd.includes("zero xplat-app-run"));
  assert.ok(skillMd.includes("pnpm run build:app-templates"));
  assert.ok(skillMd.includes("scoreAppsGate"));
  assert.ok(skillMd.includes("zerolang-apps-gate-v1"));
  assert.ok(skillMd.includes("references/app-abi.md"));

  assert.ok(skillMd.includes("gui-fullscreen,gui-cursor-lock,gui-cursor-shape,gui-close-ack"));
  assert.ok(refMd.includes("out_info[96]"));
  assert.ok(refMd.includes("+64..+95"));
  assert.ok(refMd.includes("host_timer_wait_until"));
  assert.ok(refMd.includes("8=WIN_RESIZE"));
  assert.ok(refMd.includes("9=WIN_CLOSE"));
  assert.ok(refMd.includes("host_win_create"));
  assert.ok(refMd.includes("host_dialog_save"));
  assert.ok(refMd.includes("host_gpu_init"));
  assert.ok(refMd.includes("host_gpu_destroy"));
  assert.ok(refMd.includes("ZLGPU1"));
  assert.ok(xplatMd.includes("skills/zerolang-apps/SKILL.md"));
});

test("preregistered bench/apps-fresh-agent/manifest.json passes validation, builds isolated workspaces, and refuses weakened manifests", () => {
  const manifest = loadAppsFreshAgentManifest(join(ROOT, "bench/apps-fresh-agent/manifest.json"));
  assert.equal(manifest.schema, APPS_FRESH_AGENT_MANIFEST_SCHEMA);
  assert.equal(manifest.status, "preregistered");
  const val = validateAppsFreshAgentManifest(manifest);
  assert.equal(val.ok, true, val.ok ? "" : val.errors.join("; "));

  // Isolated workspace contains ONLY allowed skill + prompt files (no repo src/ or hidden traces).
  const prep = prepareIsolatedAppsTrialWorkspace(manifest, "APP-GPU-SCENE-ARM64", { root: ROOT });
  try {
    assert.ok(existsSync(join(prep.workspaceDir, "skills/zerolang-apps/SKILL.md")));
    assert.ok(existsSync(join(prep.workspaceDir, "skills/zerolang-apps/references/app-abi.md")));
    assert.ok(existsSync(join(prep.workspaceDir, "task.md")));
    assert.ok(existsSync(join(prep.workspaceDir, "public-trace.json")));
    assert.equal(existsSync(join(prep.workspaceDir, "src")), false);
  } finally {
    rmSync(prep.workspaceDir, { recursive: true, force: true });
  }

  // Negative: weakened manifest thresholds MUST fail closed!
  const weakManifest: AppsFreshAgentManifest = {
    ...manifest,
    preregistered_rules: {
      ...manifest.preregistered_rules,
      min_independent_trials_per_cell: 2,
      pass_at_3_floor: 0.5,
      max_verifier_escapes: 1,
      hidden_oracle_failures_allowed: 1,
    },
  };
  const weakVal = validateAppsFreshAgentManifest(weakManifest);
  assert.equal(weakVal.ok, false);
  if (!weakVal.ok) {
    assert.ok(weakVal.errors.length >= 4);
  }

  // Negative: nonexistent slot name in manifest MUST fail closed!
  const badSlotManifest: AppsFreshAgentManifest = {
    ...manifest,
    tasks: manifest.tasks.map((t, idx) =>
      idx === 0 ? { ...t, allowed_host_slots: [...t.allowed_host_slots, "host_nonexistent_slot"] } : t,
    ),
  };
  const badSlotVal = validateAppsFreshAgentManifest(badSlotManifest);
  assert.equal(badSlotVal.ok, false);
  if (!badSlotVal.ok) {
    assert.ok(badSlotVal.errors.some((e) => e.includes("invalid host slot")));
  }
});

test("scoreAppsFreshAgentGate computes Pass@1, Pass@3, bootstrap CIs, and fails closed on every invariant violation", () => {
  const manifest = loadAppsFreshAgentManifest(join(ROOT, "bench/apps-fresh-agent/manifest.json"));
  const passing = makePassingDataset(manifest);
  const score = scoreAppsFreshAgentGate(manifest, passing);
  assert.equal(score.schema, APPS_FRESH_AGENT_SCORE_SCHEMA);
  assert.equal(score.ok, true, score.failures.join("; "));
  assert.equal(score.cells.length, 6); // 2 x64 tasks * 2 arms (L_APP, W_APP) + 2 arm64 tasks * 1 arm (M_APP)
  assert.equal(score.total_trials, 30);
  assert.equal(score.pooled_pass_at_1.point, 0.8);
  assert.equal(score.pooled_pass_at_3.point, 1.0);
  assert.ok(score.pooled_pass_at_1.ci95_lo <= score.pooled_pass_at_1.point);
  assert.ok(score.pooled_pass_at_1.ci95_hi >= score.pooled_pass_at_1.point);

  // Negative 1: Pass@3 < 0.80 (3/5 = 0.60 in one cell) MUST fail closed!
  const lowP3 = passing.map((tr, i) =>
    i === 0 || i === 1 ? { ...tr, passed_attempt_1: false, passed_within_3: false } : tr,
  );
  const sLow = scoreAppsFreshAgentGate(manifest, lowP3);
  assert.equal(sLow.ok, false);
  assert.ok(sLow.failures.some((f) => f.includes("Pass@3=")));

  // Negative 2: Verifier escape MUST fail closed!
  const escaped = passing.map((tr, i) => (i === 0 ? { ...tr, verifier_escaped: true } : tr));
  const sEsc = scoreAppsFreshAgentGate(manifest, escaped);
  assert.equal(sEsc.ok, false);
  assert.equal(sEsc.total_verifier_escapes, 1);

  // Negative 3: Hidden oracle failure MUST fail closed!
  const hiddenFail = passing.map((tr, i) => (i === 2 ? { ...tr, hidden_oracle_passed: false } : tr));
  const sHid = scoreAppsFreshAgentGate(manifest, hiddenFail);
  assert.equal(sHid.ok, false);
  assert.equal(sHid.total_hidden_oracle_failures, 1);

  // Negative 4: Cross-OS x86_64 core_sha256 mismatch between L_APP and W_APP MUST fail closed!
  const x64Diff = passing.map((tr) =>
    tr.arm === "W_APP" && tr.task_id === "APP-GPU-SCENE-X64" && tr.seed === 1
      ? { ...tr, core_sha256: "sha256:" + "c".repeat(64) }
      : tr,
  );
  const sDiff = scoreAppsFreshAgentGate(manifest, x64Diff);
  assert.equal(sDiff.ok, false);
  assert.ok(sDiff.failures.some((f) => f.includes("core_sha256 mismatch")));

  // Negative 5: Fewer than 5 trials in a cell MUST fail closed!
  const sShort = scoreAppsFreshAgentGate(manifest, passing.slice(1));
  assert.equal(sShort.ok, false);
  assert.ok(sShort.failures.some((f) => f.includes("(< required 5)")));

  // Negative 6: Distinct trial_id values sharing the same (model, arm, task_id, seed) MUST fail closed!
  const dupSeed = passing.map((tr) =>
    tr.arm === "M_APP" && tr.task_id === "APP-CANVAS-ARM64" && tr.seed === 5
      ? { ...tr, seed: 1 }
      : tr,
  );
  const sDup = scoreAppsFreshAgentGate(manifest, dupSeed);
  assert.equal(sDup.ok, false);
  assert.ok(sDup.failures.some((f) => f.includes("duplicate independent trial seed")));

  // Negative 7: Disjoint L_APP vs W_APP seed sets MUST fail closed instead of bypassing core identity!
  const disjointSeeds = passing.map((tr) =>
    tr.arm === "W_APP" && tr.task_id === "APP-GPU-SCENE-X64"
      ? { ...tr, seed: tr.seed + 100, core_sha256: "sha256:" + "d".repeat(64) }
      : tr,
  );
  const sDisjoint = scoreAppsFreshAgentGate(manifest, disjointSeeds);
  assert.equal(sDisjoint.ok, false);
  assert.ok(sDisjoint.failures.some((f) => f.includes("unpaired seed")));
});
