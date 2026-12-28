/**
 * Preregistered Fresh-Agent Apps Gate (`zerolang-apps-fresh-agent-v1`).
 *
 * Provides:
 * 1. `validateAppsFreshAgentManifest`: validates `bench/apps-fresh-agent/manifest.json`
 *    against preregistered arm, task, isolation, and threshold invariants fail-closed.
 * 2. `prepareIsolatedAppsTrialWorkspace`: materializes a disposable, repo-free workspace
 *    containing ONLY `skills/zerolang-apps/{SKILL.md,references/app-abi.md}`, `task.md`,
 *    and `public-trace.json` (never hidden traces, repo source, or reference solutions).
 * 3. `scoreAppsFreshAgentGate`: fail-closed scorer computing exact unbiased Pass@1 & Pass@3
 *    with deterministic seeded bootstrap 95% CIs across all attempts (charging every attempt),
 *    4-class byte accounting totals, `0` verifier escapes, `0` hidden-trace / native-replay
 *    failures, `--strict-reads`, and exact `x86_64` `core_sha256` identity across `L_APP` and `W_APP`.
 */
import {
  copyFileSync,
  lstatSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

import {
  APP_V1_PROFILE_ID,
  GPU_V1_PROFILE_ID,
  resolveHostSlotsWithProfiles,
  type IsaId,
} from "../../src/xplat/index.ts";

export const APPS_FRESH_AGENT_MANIFEST_SCHEMA = "zerolang-apps-fresh-agent-v1";
export const APPS_FRESH_AGENT_SCORE_SCHEMA = "zerolang-apps-fresh-agent-score-v1";

export type AppsFreshAgentArmId = "L_APP" | "M_APP" | "W_APP";

export type AppsFreshAgentArmSpec = {
  readonly role: "control" | "treatment";
  readonly target: "linux-x86_64" | "darwin-aarch64" | "win32-x86_64";
  readonly host_os: "linux" | "darwin" | "win32";
  readonly host_arch: IsaId;
  readonly description: string;
};

export type AppsFreshAgentTaskSpec = {
  readonly id: string;
  readonly task_class: "interactive_2d_app" | "gpu_v1_scene";
  readonly isa: IsaId;
  readonly profile: "app-v1" | "app-v1+gpu-v1";
  readonly required_arms: readonly AppsFreshAgentArmId[];
  readonly allowed_host_slots: readonly string[];
  readonly deliverable: string;
  readonly intent: string;
};

export type AppsFreshAgentManifest = {
  readonly schema: typeof APPS_FRESH_AGENT_MANIFEST_SCHEMA;
  readonly status: "preregistered" | "measured";
  readonly arms: Readonly<Record<AppsFreshAgentArmId, AppsFreshAgentArmSpec>>;
  readonly workspace_isolation: {
    readonly disposable_dir: boolean;
    readonly repo_source_absent: boolean;
    readonly reference_solutions_absent: boolean;
    readonly hidden_traces_absent: boolean;
    readonly privileged_credentials_absent: boolean;
    readonly allowed_inputs: readonly string[];
  };
  readonly preregistered_rules: {
    readonly min_independent_trials_per_cell: number;
    readonly pass_at_3_floor: number;
    readonly max_verifier_escapes: number;
    readonly hidden_oracle_failures_allowed: number;
    readonly require_strict_reads: boolean;
    readonly require_4_class_byte_accounting: boolean;
    readonly require_cross_os_x64_core_identity: boolean;
    readonly bootstrap_resamples: number;
    readonly bootstrap_seed: number;
    readonly max_tokens_per_trial: number;
    readonly max_attempts_per_trial: number;
  };
  readonly tasks: readonly AppsFreshAgentTaskSpec[];
};

export type AppsFreshAgentByteClasses = {
  readonly authored_core_bytes: number;
  readonly catalog_bytes: number;
  readonly host_template_bytes: number;
  readonly shader_bytes: number;
};

export type AppsFreshAgentTrialRecord = {
  readonly trial_id: string;
  readonly model: string;
  readonly arm: AppsFreshAgentArmId;
  readonly task_id: string;
  readonly seed: number;
  /** Number of attempts taken in this trial (`1..max_attempts_per_trial`). */
  readonly attempts_used: number;
  /** Whether attempt 1 alone succeeded. */
  readonly passed_attempt_1: boolean;
  /** Whether the trial succeeded within its attempt budget (`<= 3`). */
  readonly passed_within_3: boolean;
  /** Static verifier (`--strict-reads`) passed before execution. */
  readonly verified_strict_reads: boolean;
  /** True if an unsafe/unverified core slipped past static verification (must be false). */
  readonly verifier_escaped: boolean;
  /** True if all hidden varied traces AND native/headless replays passed. */
  readonly hidden_oracle_passed: boolean;
  /** Total tokens charged across all attempts in this trial (including retries/failures). */
  readonly total_tokens: number;
  /** SHA-256 of the verified `.hex` core bytes (`sha256:<64 hex>`). */
  readonly core_sha256: string;
  /** Separate 4-class byte accounting for this trial. */
  readonly bytes: AppsFreshAgentByteClasses;
};

export type BootstrapInterval = {
  readonly point: number;
  readonly ci95_lo: number;
  readonly ci95_hi: number;
};

export type AppsFreshAgentCellScore = {
  readonly arm: AppsFreshAgentArmId;
  readonly task_id: string;
  readonly trials: number;
  readonly total_attempts: number;
  readonly pass_at_1: BootstrapInterval;
  readonly pass_at_3: BootstrapInterval;
  readonly verifier_escapes: number;
  readonly hidden_oracle_failures: number;
  readonly total_tokens: number;
  readonly mean_authored_core_bytes: number;
  readonly mean_catalog_bytes: number;
  readonly mean_host_template_bytes: number;
  readonly mean_shader_bytes: number;
};

export type AppsFreshAgentScoreReport = {
  readonly schema: typeof APPS_FRESH_AGENT_SCORE_SCHEMA;
  readonly ok: boolean;
  readonly failures: readonly string[];
  readonly cells: readonly AppsFreshAgentCellScore[];
  readonly pooled_pass_at_1: BootstrapInterval;
  readonly pooled_pass_at_3: BootstrapInterval;
  readonly total_trials: number;
  readonly total_attempts: number;
  readonly total_verifier_escapes: number;
  readonly total_hidden_oracle_failures: number;
};

const ROOT: string = fileURLToPath(new URL("../..", import.meta.url));
const SHA256_RE = /^sha256:[0-9a-f]{64}$/;

export function loadAppsFreshAgentManifest(
  manifestPath: string = join(ROOT, "bench/apps-fresh-agent/manifest.json"),
): AppsFreshAgentManifest {
  const lst = lstatSync(manifestPath);
  if (lst.isSymbolicLink() || !lst.isFile()) {
    throw new Error(`manifest must be a regular non-symlink file: ${manifestPath}`);
  }
  return JSON.parse(readFileSync(manifestPath, "utf8")) as AppsFreshAgentManifest;
}

export function validateAppsFreshAgentManifest(
  manifest: AppsFreshAgentManifest,
): { readonly ok: true } | { readonly ok: false; readonly errors: readonly string[] } {
  const errors: string[] = [];
  if (manifest.schema !== APPS_FRESH_AGENT_MANIFEST_SCHEMA) {
    errors.push(`unexpected schema '${String(manifest.schema)}'`);
  }
  if (manifest.status !== "preregistered" && manifest.status !== "measured") {
    errors.push(`invalid status '${String(manifest.status)}'`);
  }
  const requiredArms: readonly AppsFreshAgentArmId[] = ["L_APP", "M_APP", "W_APP"];
  for (const armId of requiredArms) {
    if (manifest.arms?.[armId] === undefined) {
      errors.push(`missing required arm '${armId}'`);
    }
  }
  const iso = manifest.workspace_isolation;
  if (
    !iso ||
    !iso.disposable_dir ||
    !iso.repo_source_absent ||
    !iso.reference_solutions_absent ||
    !iso.hidden_traces_absent ||
    !iso.privileged_credentials_absent ||
    !Array.isArray(iso.allowed_inputs) ||
    !iso.allowed_inputs.includes("skills/zerolang-apps/SKILL.md")
  ) {
    errors.push("workspace_isolation must enforce disposable repo-free workspaces without hidden traces");
  }
  const r = manifest.preregistered_rules;
  if (!r) {
    errors.push("missing preregistered_rules");
  } else {
    if (!Number.isInteger(r.min_independent_trials_per_cell) || r.min_independent_trials_per_cell < 5) {
      errors.push("min_independent_trials_per_cell must be >= 5");
    }
    if (typeof r.pass_at_3_floor !== "number" || r.pass_at_3_floor < 0.8 || r.pass_at_3_floor > 1.0) {
      errors.push("pass_at_3_floor must lie in [0.80, 1.0]");
    }
    if (r.max_verifier_escapes !== 0) {
      errors.push("max_verifier_escapes must be 0");
    }
    if (r.hidden_oracle_failures_allowed !== 0) {
      errors.push("hidden_oracle_failures_allowed must be 0");
    }
    if (!r.require_strict_reads) {
      errors.push("require_strict_reads must be true");
    }
    if (!r.require_4_class_byte_accounting) {
      errors.push("require_4_class_byte_accounting must be true");
    }
    if (!r.require_cross_os_x64_core_identity) {
      errors.push("require_cross_os_x64_core_identity must be true");
    }
    if (!Number.isInteger(r.bootstrap_resamples) || r.bootstrap_resamples < 500) {
      errors.push("bootstrap_resamples must be >= 500");
    }
    if (!Number.isInteger(r.max_attempts_per_trial) || r.max_attempts_per_trial < 3) {
      errors.push("max_attempts_per_trial must be >= 3");
    }
  }
  if (!Array.isArray(manifest.tasks) || manifest.tasks.length < 4) {
    errors.push("manifest must define at least 4 tasks covering both ISAs and app-v1/gpu-v1");
  } else {
    const seenIds = new Set<string>();
    let hasX64 = false;
    let hasArm64 = false;
    let hasGpu = false;
    for (const t of manifest.tasks) {
      if (seenIds.has(t.id)) errors.push(`duplicate task id '${t.id}'`);
      seenIds.add(t.id);
      if (t.isa === "x86_64") hasX64 = true;
      if (t.isa === "aarch64") hasArm64 = true;
      if (t.profile === "app-v1+gpu-v1") hasGpu = true;
      if (!Array.isArray(t.allowed_host_slots) || !t.allowed_host_slots.includes("host_win_create")) {
        errors.push(`task '${t.id}' must declare app-v1 host slots (including host_win_create)`);
      } else {
        const profiles =
          t.profile === "app-v1+gpu-v1"
            ? [APP_V1_PROFILE_ID, GPU_V1_PROFILE_ID]
            : [APP_V1_PROFILE_ID];
        const resolved = resolveHostSlotsWithProfiles(t.allowed_host_slots, profiles);
        if (!resolved.ok) {
          errors.push(`task '${t.id}' declares invalid host slot(s): ${resolved.message}`);
        }
      }
      if (t.profile === "app-v1+gpu-v1" && !t.allowed_host_slots.includes("host_gpu_submit")) {
        errors.push(`gpu task '${t.id}' must declare host_gpu_submit`);
      }
      if (!Array.isArray(t.required_arms) || t.required_arms.length === 0) {
        errors.push(`task '${t.id}' must list required_arms`);
      }
    }
    if (!hasX64 || !hasArm64) errors.push("manifest tasks must cover both x86_64 and aarch64");
    if (!hasGpu) errors.push("manifest tasks must cover host-abi-gpu-v1");
  }
  return errors.length === 0 ? { ok: true } : { ok: false, errors };
}

export function prepareIsolatedAppsTrialWorkspace(
  manifest: AppsFreshAgentManifest,
  taskId: string,
  opts: { readonly root?: string; readonly publicTraceJson?: string } = {},
): { readonly workspaceDir: string; readonly files: readonly string[] } {
  const task = manifest.tasks.find((t) => t.id === taskId);
  if (task === undefined) {
    throw new Error(`unknown task id '${taskId}'`);
  }
  const root = opts.root ?? ROOT;
  const ws = mkdtempSync(join(tmpdir(), `zl-apps-trial-${task.id}-`));
  const skillDir = join(ws, "skills", "zerolang-apps", "references");
  mkdirSync(skillDir, { recursive: true });

  const skillSrc = resolve(root, "skills/zerolang-apps/SKILL.md");
  const refSrc = resolve(root, "skills/zerolang-apps/references/app-abi.md");
  copyFileSync(skillSrc, join(ws, "skills/zerolang-apps/SKILL.md"));
  copyFileSync(refSrc, join(ws, "skills/zerolang-apps/references/app-abi.md"));

  const taskMd = [
    `# Task: ${task.id}`,
    "",
    `- ISA: \`${task.isa}\``,
    `- Profile: \`${task.profile}\``,
    `- Allowed host slots: \`${task.allowed_host_slots.join(",")}\``,
    `- Deliverable: \`${task.deliverable}\``,
    "",
    "## Intent",
    "",
    task.intent,
    "",
  ].join("\n");
  writeFileSync(join(ws, "task.md"), taskMd, "utf8");
  writeFileSync(
    join(ws, "public-trace.json"),
    opts.publicTraceJson ?? JSON.stringify({ task_id: task.id, frames: 2, events: [] }, null, 2) + "\n",
    "utf8",
  );

  return {
    workspaceDir: ws,
    files: [
      "skills/zerolang-apps/SKILL.md",
      "skills/zerolang-apps/references/app-abi.md",
      "task.md",
      "public-trace.json",
    ],
  };
}

function mulberry32(seed: number): () => number {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = Math.imul(a ^ (a >>> 15), 1 | a);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

function bootstrapMeanCi95(
  values: readonly number[],
  resamples: number,
  seed: number,
): BootstrapInterval {
  if (values.length === 0) return { point: 0, ci95_lo: 0, ci95_hi: 0 };
  let sum = 0;
  for (let i = 0; i < values.length; i++) sum += values[i]!;
  const point = sum / values.length;
  const rng = mulberry32(seed);
  const means: number[] = [];
  for (let r = 0; r < resamples; r++) {
    let s = 0;
    for (let i = 0; i < values.length; i++) {
      const idx = Math.floor(rng() * values.length);
      s += values[idx]!;
    }
    means.push(s / values.length);
  }
  means.sort((a, b) => a - b);
  const loIdx = Math.max(0, Math.floor(0.025 * (resamples - 1)));
  const hiIdx = Math.min(resamples - 1, Math.ceil(0.975 * (resamples - 1)));
  return { point, ci95_lo: means[loIdx]!, ci95_hi: means[hiIdx]! };
}

function isValidByteClasses(b: AppsFreshAgentByteClasses | undefined): boolean {
  if (b === undefined || b === null) return false;
  return (
    Number.isInteger(b.authored_core_bytes) &&
    b.authored_core_bytes >= 0 &&
    Number.isInteger(b.catalog_bytes) &&
    b.catalog_bytes >= 0 &&
    Number.isInteger(b.host_template_bytes) &&
    b.host_template_bytes >= 0 &&
    Number.isInteger(b.shader_bytes) &&
    b.shader_bytes >= 0
  );
}

export function scoreAppsFreshAgentGate(
  manifest: AppsFreshAgentManifest,
  trials: readonly AppsFreshAgentTrialRecord[],
): AppsFreshAgentScoreReport {
  const failures: string[] = [];
  const mVal = validateAppsFreshAgentManifest(manifest);
  if (!mVal.ok) {
    for (const e of mVal.errors) failures.push(`manifest: ${e}`);
  }

  const rules = manifest.preregistered_rules;
  const taskById = new Map<string, AppsFreshAgentTaskSpec>();
  for (const t of manifest.tasks) taskById.set(t.id, t);

  // Validate individual trial invariants fail-closed.
  const seenTrialIds = new Set<string>();
  const seenModelArmTaskSeed = new Set<string>();
  const byCell = new Map<string, AppsFreshAgentTrialRecord[]>();
  const x64SeedsByModelTask = new Map<
    string,
    {
      readonly task_id: string;
      readonly lSeeds: Map<number, { readonly passed: boolean; readonly coreSha: string }>;
      readonly wSeeds: Map<number, { readonly passed: boolean; readonly coreSha: string }>;
    }
  >();

  let totalAttempts = 0;
  let totalVerifierEscapes = 0;
  let totalHiddenFailures = 0;
  const pooledP1: number[] = [];
  const pooledP3: number[] = [];

  for (let i = 0; i < trials.length; i++) {
    const tr = trials[i]!;
    if (seenTrialIds.has(tr.trial_id)) {
      failures.push(`duplicate trial_id '${tr.trial_id}'`);
    }
    seenTrialIds.add(tr.trial_id);
    const seedKey = `${tr.model}::${tr.arm}::${tr.task_id}::${String(tr.seed)}`;
    if (seenModelArmTaskSeed.has(seedKey)) {
      failures.push(
        `duplicate independent trial seed for (${tr.model}, ${tr.arm}, ${tr.task_id}, seed=${String(tr.seed)})`,
      );
    }
    seenModelArmTaskSeed.add(seedKey);
    const task = taskById.get(tr.task_id);
    if (task === undefined) {
      failures.push(`trial '${tr.trial_id}' references unknown task '${tr.task_id}'`);
      continue;
    }
    if (!Number.isInteger(tr.attempts_used) || tr.attempts_used < 1 || tr.attempts_used > rules.max_attempts_per_trial) {
      failures.push(`trial '${tr.trial_id}' has invalid attempts_used ${String(tr.attempts_used)}`);
    }
    if (tr.passed_attempt_1 && !tr.passed_within_3) {
      failures.push(`trial '${tr.trial_id}' claims passed_attempt_1 without passed_within_3`);
    }
    if (!Number.isFinite(tr.total_tokens) || tr.total_tokens < 0 || tr.total_tokens > rules.max_tokens_per_trial) {
      failures.push(`trial '${tr.trial_id}' total_tokens ${String(tr.total_tokens)} out of bounds`);
    }
    if (rules.require_4_class_byte_accounting && !isValidByteClasses(tr.bytes)) {
      failures.push(`trial '${tr.trial_id}' missing valid 4-class byte accounting`);
    }
    if (tr.passed_within_3 && rules.require_strict_reads && !tr.verified_strict_reads) {
      failures.push(`trial '${tr.trial_id}' passed without --strict-reads verification`);
    }
    if (tr.passed_within_3 && !SHA256_RE.test(tr.core_sha256)) {
      failures.push(`trial '${tr.trial_id}' missing valid core_sha256`);
    }
    if (tr.verifier_escaped) {
      totalVerifierEscapes += 1;
      failures.push(`trial '${tr.trial_id}' recorded a verifier escape`);
    }
    if (tr.passed_within_3 && !tr.hidden_oracle_passed) {
      totalHiddenFailures += 1;
      failures.push(`trial '${tr.trial_id}' failed hidden trace / native replay oracle`);
    }

    const effectiveP1 =
      tr.passed_attempt_1 && !tr.verifier_escaped && tr.hidden_oracle_passed && tr.verified_strict_reads ? 1 : 0;
    const effectiveP3 =
      tr.passed_within_3 && !tr.verifier_escaped && tr.hidden_oracle_passed && tr.verified_strict_reads ? 1 : 0;
    totalAttempts += Math.max(0, tr.attempts_used);
    pooledP1.push(effectiveP1);
    pooledP3.push(effectiveP3);

    const key = `${tr.arm}::${tr.task_id}`;
    const arr = byCell.get(key) ?? [];
    arr.push(tr);
    byCell.set(key, arr);

    if (task.isa === "x86_64" && (tr.arm === "L_APP" || tr.arm === "W_APP")) {
      const mtKey = `${tr.model}::${tr.task_id}`;
      let rec = x64SeedsByModelTask.get(mtKey);
      if (rec === undefined) {
        rec = { task_id: tr.task_id, lSeeds: new Map(), wSeeds: new Map() };
        x64SeedsByModelTask.set(mtKey, rec);
      }
      const targetMap = tr.arm === "L_APP" ? rec.lSeeds : rec.wSeeds;
      targetMap.set(tr.seed, { passed: effectiveP3 === 1, coreSha: tr.core_sha256 });
    }
  }

  // Score every required (arm, task) cell from the preregistered manifest.
  const cells: AppsFreshAgentCellScore[] = [];
  let cellIdx = 0;
  for (const task of manifest.tasks) {
    for (const arm of task.required_arms) {
      const key = `${arm}::${task.id}`;
      const cellTrials = byCell.get(key) ?? [];
      if (cellTrials.length < rules.min_independent_trials_per_cell) {
        failures.push(
          `cell ${arm}/${task.id} has ${String(cellTrials.length)} trials (< required ${String(rules.min_independent_trials_per_cell)})`,
        );
      }
      const p1Vals: number[] = [];
      const p3Vals: number[] = [];
      let cellAttempts = 0;
      let cellEscapes = 0;
      let cellHiddenFails = 0;
      let cellTokens = 0;
      let sumAuth = 0;
      let sumCat = 0;
      let sumTpl = 0;
      let sumShd = 0;

      for (const tr of cellTrials) {
        const ok1 = tr.passed_attempt_1 && !tr.verifier_escaped && tr.hidden_oracle_passed && tr.verified_strict_reads ? 1 : 0;
        const ok3 = tr.passed_within_3 && !tr.verifier_escaped && tr.hidden_oracle_passed && tr.verified_strict_reads ? 1 : 0;
        p1Vals.push(ok1);
        p3Vals.push(ok3);
        cellAttempts += Math.max(0, tr.attempts_used);
        if (tr.verifier_escaped) cellEscapes += 1;
        if (tr.passed_within_3 && !tr.hidden_oracle_passed) cellHiddenFails += 1;
        cellTokens += tr.total_tokens;
        if (isValidByteClasses(tr.bytes)) {
          sumAuth += tr.bytes.authored_core_bytes;
          sumCat += tr.bytes.catalog_bytes;
          sumTpl += tr.bytes.host_template_bytes;
          sumShd += tr.bytes.shader_bytes;
        }
      }

      const denom = cellTrials.length > 0 ? cellTrials.length : 1;
      const p1Ci = bootstrapMeanCi95(p1Vals, rules.bootstrap_resamples, rules.bootstrap_seed + cellIdx * 2 + 1);
      const p3Ci = bootstrapMeanCi95(p3Vals, rules.bootstrap_resamples, rules.bootstrap_seed + cellIdx * 2 + 2);
      cellIdx += 1;

      if (p3Ci.point < rules.pass_at_3_floor) {
        failures.push(
          `cell ${arm}/${task.id} Pass@3=${p3Ci.point.toFixed(3)} < floor ${rules.pass_at_3_floor.toFixed(2)}`,
        );
      }

      cells.push({
        arm,
        task_id: task.id,
        trials: cellTrials.length,
        total_attempts: cellAttempts,
        pass_at_1: p1Ci,
        pass_at_3: p3Ci,
        verifier_escapes: cellEscapes,
        hidden_oracle_failures: cellHiddenFails,
        total_tokens: cellTokens,
        mean_authored_core_bytes: sumAuth / denom,
        mean_catalog_bytes: sumCat / denom,
        mean_host_template_bytes: sumTpl / denom,
        mean_shader_bytes: sumShd / denom,
      });
    }
  }

  // Cross-OS x86_64 core_sha256 identity check across Linux (L_APP) & Windows (W_APP):
  // require matching seed sets across L_APP and W_APP (disjoint seeds fail closed) AND
  // exact core_sha256 equality on every passing seed.
  if (rules.require_cross_os_x64_core_identity) {
    for (const [mtKey, rec] of x64SeedsByModelTask) {
      const task = taskById.get(rec.task_id);
      if (task === undefined) continue;
      if (!task.required_arms.includes("L_APP") || !task.required_arms.includes("W_APP")) continue;
      for (const [seed, lInfo] of rec.lSeeds) {
        const wInfo = rec.wSeeds.get(seed);
        if (wInfo === undefined) {
          failures.push(`cross-OS x86_64 unpaired seed on ${mtKey}::${String(seed)}: present in L_APP but missing in W_APP`);
        } else if (lInfo.passed && wInfo.passed && lInfo.coreSha !== wInfo.coreSha) {
          failures.push(
            `cross-OS x86_64 core_sha256 mismatch on ${mtKey}::${String(seed)}: L_APP=${lInfo.coreSha} != W_APP=${wInfo.coreSha}`,
          );
        }
      }
      for (const [seed] of rec.wSeeds) {
        if (!rec.lSeeds.has(seed)) {
          failures.push(`cross-OS x86_64 unpaired seed on ${mtKey}::${String(seed)}: present in W_APP but missing in L_APP`);
        }
      }
    }
  }

  const pooledPassAt1 = bootstrapMeanCi95(pooledP1, rules.bootstrap_resamples, rules.bootstrap_seed + 9991);
  const pooledPassAt3 = bootstrapMeanCi95(pooledP3, rules.bootstrap_resamples, rules.bootstrap_seed + 9992);

  return {
    schema: APPS_FRESH_AGENT_SCORE_SCHEMA,
    ok: failures.length === 0,
    failures,
    cells,
    pooled_pass_at_1: pooledPassAt1,
    pooled_pass_at_3: pooledPassAt3,
    total_trials: trials.length,
    total_attempts: totalAttempts,
    total_verifier_escapes: totalVerifierEscapes,
    total_hidden_oracle_failures: totalHiddenFailures,
  };
}
