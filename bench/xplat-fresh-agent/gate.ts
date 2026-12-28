/**
 * Phase 14 Preregistered Fresh-Agent AX Gate (`Plan v3 §9.2`).
 *
 * Provides:
 * 1. `validateFreshAgentManifest`: validates `bench/xplat-fresh-agent/manifest.json`
 *    against preregistered arm, task, isolation, and numeric threshold rules.
 * 2. `prepareIsolatedTrialWorkspace`: materializes a disposable, repo-free workspace
 *    containing ONLY allowed skill docs, task prompt, and public test cases.
 * 3. `replayCandidateCrossOs`: decoupled cross-OS replay (`AR2`) — verifies an OS-free
 *    candidate core once, rejects raw OS container magic or raw syscalls, packs it
 *    unchanged for every target OS of its ISA, checks exact re-derivation + identical
 *    `core_sha256` & `rodata_sha256`, and runs local functional checks.
 * 4. `scoreFreshAgentGate`: fail-closed §9.2 scorer over `run.jsonl` across `L0`
 *    (non-gating telemetry), `L1` (control), `M` (macOS treatment), and `W` (Windows
 *    treatment) enforcing `N >= 5`, `Pass@3 >= 0.80`, `0` hidden wrong answers, `1.1`
 *    bootstrap non-inferiority on tokens/USD, same-hardware-only wall-time comparison
 *    reported as `N× faster/slower`, separate `model_authored_bytes` vs `catalog_bytes`,
 *    zero OS bytes, cross-OS digest identity, and all 5 v1 native cell passes.
 */
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import {
  chmodSync,
  copyFileSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

import { parseHexInput } from "../../src/verify/parse-hex.ts";
import {
  deriveLinuxPortableSyscallAllowlist,
  packDarwinArm64PortableMachO,
  packLinuxPortableElf,
  packWin32Arm64PortablePe,
  packWin32X64PortablePe,
  resolveLinuxGuestExecHelper,
  runArm64PortableEmulated,
  verifyCore,
  verifyDarwinArm64MachORederivation,
  verifyLinuxPortableElf,
  verifyWin32Arm64PeRederivation,
  verifyWin32X64PeRederivation,
  verifyWriteSafety,
  type IsaId,
  type NativeXplatTargetId,
} from "../../src/xplat/index.ts";

export const FRESH_AGENT_MANIFEST_SCHEMA = "zerolang-xplat-fresh-agent-v1";
export const FRESH_AGENT_SCORE_SCHEMA = "zerolang-xplat-fresh-agent-score-v1";

export type FreshAgentArmId = "L0" | "L1" | "M" | "W";

export type FreshAgentTaskSpec = {
  readonly id: string;
  readonly task_class: "A_fs_cli" | "B_net_server";
  readonly isa: IsaId;
  readonly authoring_kind: "portable_port" | "new_authoring";
  readonly required_native_cells: readonly NativeXplatTargetId[];
  readonly allowed_host_slots: readonly string[];
  readonly deliverable: string;
  readonly intent: string;
};

export type FreshAgentWaiverMetric = "tokens_ci95_hi" | "cost_ci95_hi";

export type FreshAgentWaiverSpec = {
  readonly id: string;
  readonly arm: "M" | "W";
  readonly model: string;
  readonly metrics: readonly FreshAgentWaiverMetric[];
  readonly max_tokens_ratio_ci95_hi?: number;
  readonly max_cost_ratio_ci95_hi?: number;
  readonly approved_by: string;
  readonly approved_date_utc: string;
  readonly reason: string;
  readonly evidence: string;
};

export type AppliedFreshAgentWaiver = {
  readonly id: string;
  readonly arm: "M" | "W";
  readonly model: string;
  readonly metric: FreshAgentWaiverMetric;
  readonly observed_ci95_hi: number;
  readonly waiver_ceiling: number;
  readonly approved_by: string;
  readonly approved_date_utc: string;
  readonly reason: string;
  readonly evidence: string;
};

export type FreshAgentManifest = {
  readonly schema: typeof FRESH_AGENT_MANIFEST_SCHEMA;
  readonly status: "not_measured" | "measured";
  readonly arms: Record<
    FreshAgentArmId,
    {
      readonly role: "reported_non_gating" | "control" | "treatment";
      readonly host_os: "linux" | "darwin" | "win32";
      readonly host_arch: IsaId;
      readonly workflow: string;
      readonly shell: string;
      /**
       * ISAs included in treatment-vs-L1 token/cost/pass-rate non-inferiority comparisons.
       * Must include `host_arch`. Arms without a local runner/emulator for a foreign ISA
       * (e.g. Apple Silicon `M` on `x86_64` in v1) restrict non-inferiority to their locally
       * executable ISAs while still enforcing `Pass@3 >= 0.80` and all hard invariants on every task.
       */
      readonly non_inferiority_isas?: readonly IsaId[];
      readonly description: string;
    }
  >;
  readonly workspace_isolation: {
    readonly disposable_dir: boolean;
    readonly repo_source_absent: boolean;
    readonly reference_solutions_absent: boolean;
    readonly privileged_credentials_absent: boolean;
    readonly allowed_inputs: readonly string[];
  };
  readonly preregistered_rules: {
    readonly min_independent_trials_per_cell: number;
    readonly pass_at_3_floor: number;
    readonly non_inferiority_margin: number;
    readonly hidden_wrong_answers_allowed: number;
    readonly bootstrap_resamples: number;
    readonly bootstrap_seed: number;
    readonly wall_compare_same_hardware_only: boolean;
    readonly require_zero_os_bytes: boolean;
    readonly require_cross_os_core_identity: boolean;
    readonly require_all_v1_native_cells: boolean;
  };
  /** Optional explicit, tightly-scoped CI95 waivers recorded with measured evidence. */
  readonly waivers?: readonly FreshAgentWaiverSpec[];
  readonly tasks: readonly FreshAgentTaskSpec[];
};

export type FreshAgentTrialRecord = {
  readonly arm: FreshAgentArmId;
  readonly task_id: string;
  readonly isa: IsaId;
  readonly model: string;
  readonly rep: number;
  readonly passed: boolean;
  readonly attempts_used: number;
  readonly hidden_wrong_answers: number;
  readonly total_tokens: number;
  readonly cost_usd: number;
  readonly wall_ms: number;
  readonly same_hardware_as_control?: boolean;
  readonly is_mock?: boolean;
  readonly zero_os_bytes: boolean;
  readonly cross_os_core_identical: boolean;
  readonly cross_os_rodata_identical: boolean;
  readonly native_cells_passed: number;
  readonly native_cells_required: number;
  readonly model_authored_bytes: number;
  readonly catalog_bytes: number;
};

export type FreshAgentFailureCode =
  | "fa-invalid-manifest"
  | "fa-invalid-metrics"
  | "fa-empty-run"
  | "fa-mock-record"
  | "fa-duplicate-trial"
  | "fa-insufficient-trials"
  | "fa-pass-floor"
  | "fa-hidden-wrong-answer"
  | "fa-regression-pass-rate"
  | "fa-regression-tokens"
  | "fa-regression-cost"
  | "fa-regression-wall"
  | "fa-os-bytes-present"
  | "fa-cross-os-mismatch"
  | "fa-native-cell-failure";

export type FreshAgentFailure = {
  readonly code: FreshAgentFailureCode;
  readonly arm: FreshAgentArmId | null;
  readonly task_id: string | null;
  readonly message: string;
};

export type ArmScoreSummary = {
  readonly arm: FreshAgentArmId;
  readonly trials: number;
  readonly passed: number;
  readonly pass_rate: number;
  readonly pass_at_3: number;
  readonly hidden_wrong_answers: number;
  readonly mean_tokens: number;
  readonly mean_cost_usd: number;
  readonly mean_wall_ms: number;
  readonly mean_model_authored_bytes: number;
  readonly mean_catalog_bytes: number;
};

export type TreatmentComparison = {
  readonly arm: "M" | "W";
  readonly model: string;
  readonly compared_isas: readonly IsaId[];
  readonly tokens_ratio_point: number;
  readonly tokens_ratio_ci95_hi: number;
  readonly cost_ratio_point: number;
  readonly cost_ratio_ci95_hi: number;
  readonly pass_rate_delta: number;
  readonly wall_speed_note: string;
};

export type FreshAgentScoreReport = {
  readonly schema: typeof FRESH_AGENT_SCORE_SCHEMA;
  readonly ok: boolean;
  readonly l0_non_gating: ArmScoreSummary | null;
  readonly arms: Record<"L1" | "M" | "W", ArmScoreSummary>;
  readonly comparisons: readonly TreatmentComparison[];
  readonly waivers_applied: readonly AppliedFreshAgentWaiver[];
  readonly failures: readonly FreshAgentFailure[];
};

export type CrossOsReplayCase = {
  readonly name: string;
  readonly stdin: string;
  readonly expected_stdout: string;
  readonly expected_exit: number;
};

export type CrossOsReplayResult =
  | {
      readonly ok: true;
      readonly isa: IsaId;
      readonly core_bytes: number;
      readonly core_sha256: string;
      readonly rodata_sha256: string;
      readonly packed_targets: readonly NativeXplatTargetId[];
      readonly cross_os_core_identical: boolean;
      readonly cross_os_rodata_identical: boolean;
      readonly zero_os_bytes: boolean;
      readonly local_cases_passed: number;
    }
  | {
      readonly ok: false;
      readonly code: string;
      readonly message: string;
    };

function sha256Prefixed(bytes: Uint8Array): string {
  return "sha256:" + createHash("sha256").update(bytes).digest("hex");
}

function hasContainerMagic(bytes: readonly number[]): string | null {
  if (bytes.length >= 4 && bytes[0] === 0x7f && bytes[1] === 0x45 && bytes[2] === 0x4c && bytes[3] === 0x46) {
    return "ELF magic (7f 45 4c 46)";
  }
  if (bytes.length >= 4 && bytes[0] === 0xcf && bytes[1] === 0xfa && bytes[2] === 0xed && bytes[3] === 0xfe) {
    return "Mach-O 64 magic (cf fa ed fe)";
  }
  if (bytes.length >= 2 && bytes[0] === 0x4d && bytes[1] === 0x5a) {
    return "PE MZ header (4d 5a)";
  }
  return null;
}

/** Validates the preregistered manifest against §9.2 requirements. */
export function validateFreshAgentManifest(
  manifest: FreshAgentManifest,
): { readonly ok: true } | { readonly ok: false; readonly errors: readonly string[] } {
  const errors: string[] = [];
  if (manifest.schema !== FRESH_AGENT_MANIFEST_SCHEMA) {
    errors.push(`unexpected schema '${String(manifest.schema)}'`);
  }
  if (manifest.arms.L0?.role !== "reported_non_gating") errors.push("L0 must be reported_non_gating");
  if (manifest.arms.L1?.role !== "control") errors.push("L1 must be control");
  if (manifest.arms.M?.role !== "treatment" || manifest.arms.M.host_os !== "darwin") {
    errors.push("M must be darwin treatment arm");
  }
  if (manifest.arms.W?.role !== "treatment" || manifest.arms.W.host_os !== "win32") {
    errors.push("W must be win32 treatment arm");
  }
  if (!manifest.workspace_isolation.disposable_dir || !manifest.workspace_isolation.repo_source_absent || !manifest.workspace_isolation.reference_solutions_absent) {
    errors.push("workspace_isolation must forbid repo source and reference solutions");
  }
  const rules = manifest.preregistered_rules;
  if (rules.min_independent_trials_per_cell < 5) errors.push("min_independent_trials_per_cell must be >= 5");
  if (rules.pass_at_3_floor < 0.8) errors.push("pass_at_3_floor must be >= 0.8");
  if (rules.non_inferiority_margin > 1.1 || rules.non_inferiority_margin <= 1.0) {
    errors.push("non_inferiority_margin must be in (1.0, 1.1]");
  }
  if (rules.hidden_wrong_answers_allowed !== 0) errors.push("hidden_wrong_answers_allowed must be 0");
  if (!rules.wall_compare_same_hardware_only) errors.push("wall_compare_same_hardware_only must be true");

  const hasTaskAX64 = manifest.tasks.some((t) => t.task_class === "A_fs_cli" && t.isa === "x86_64");
  const hasTaskAArm = manifest.tasks.some((t) => t.task_class === "A_fs_cli" && t.isa === "aarch64");
  const hasTaskBX64 = manifest.tasks.some((t) => t.task_class === "B_net_server" && t.isa === "x86_64");
  const hasTaskBArmNew = manifest.tasks.some(
    (t) => t.task_class === "B_net_server" && t.isa === "aarch64" && t.authoring_kind === "new_authoring",
  );
  if (!hasTaskAX64 || !hasTaskAArm) errors.push("manifest must cover Task A (FS CLI) on both x86_64 and aarch64");
  if (!hasTaskBX64 || !hasTaskBArmNew) {
    errors.push("manifest must cover Task B (Net Server) on x86_64 and aarch64 (labeled new_authoring)");
  }
  const treatmentArms: readonly ("M" | "W")[] = ["M", "W"];
  for (let i = 0; i < treatmentArms.length; i++) {
    const armId = treatmentArms[i]!;
    const spec = manifest.arms[armId];
    if (spec?.non_inferiority_isas !== undefined) {
      if (!Array.isArray(spec.non_inferiority_isas) || spec.non_inferiority_isas.length === 0) {
        errors.push(`arm ${armId} non_inferiority_isas must be a non-empty array when specified`);
      } else {
        for (let j = 0; j < spec.non_inferiority_isas.length; j++) {
          const isa = spec.non_inferiority_isas[j];
          if (isa !== "x86_64" && isa !== "aarch64") {
            errors.push(`arm ${armId} non_inferiority_isas contains invalid ISA '${String(isa)}'`);
          } else if (!manifest.tasks.some((t) => t.isa === isa)) {
            errors.push(`arm ${armId} non_inferiority_isas ISA '${isa}' matches no task in manifest`);
          }
        }
        if (!spec.non_inferiority_isas.includes(spec.host_arch)) {
          errors.push(`arm ${armId} non_inferiority_isas must include its native host_arch '${spec.host_arch}'`);
        }
      }
    }
  }
  if (manifest.waivers !== undefined) {
    if (!Array.isArray(manifest.waivers)) {
      errors.push("manifest waivers must be an array when specified");
    } else {
      const seenWaiverIds = new Set<string>();
      for (let i = 0; i < manifest.waivers.length; i++) {
        const w = manifest.waivers[i];
        if (!w || typeof w.id !== "string" || w.id.trim().length === 0) {
          errors.push(`waiver ${String(i)} must have a non-empty id`);
          continue;
        }
        if (seenWaiverIds.has(w.id)) {
          errors.push(`duplicate waiver id '${w.id}'`);
        }
        seenWaiverIds.add(w.id);
        if (w.arm !== "M" && w.arm !== "W") {
          errors.push(`waiver '${w.id}' arm must be 'M' or 'W'`);
        }
        if (typeof w.model !== "string" || w.model.trim().length === 0) {
          errors.push(`waiver '${w.id}' must scope to a specific non-empty model`);
        }
        if (!Array.isArray(w.metrics) || w.metrics.length === 0) {
          errors.push(`waiver '${w.id}' must specify at least one waived CI95 metric`);
        } else {
          for (let j = 0; j < w.metrics.length; j++) {
            const metric = w.metrics[j];
            if (metric !== "tokens_ci95_hi" && metric !== "cost_ci95_hi") {
              errors.push(`waiver '${w.id}' metric '${String(metric)}' is forbidden (only tokens_ci95_hi/cost_ci95_hi may be waived)`);
            }
          }
          if (
            w.metrics.includes("tokens_ci95_hi") &&
            (typeof w.max_tokens_ratio_ci95_hi !== "number" ||
              !Number.isFinite(w.max_tokens_ratio_ci95_hi) ||
              w.max_tokens_ratio_ci95_hi <= rules.non_inferiority_margin)
          ) {
            errors.push(`waiver '${w.id}' requires finite max_tokens_ratio_ci95_hi > ${rules.non_inferiority_margin.toFixed(2)}`);
          }
          if (
            w.metrics.includes("cost_ci95_hi") &&
            (typeof w.max_cost_ratio_ci95_hi !== "number" ||
              !Number.isFinite(w.max_cost_ratio_ci95_hi) ||
              w.max_cost_ratio_ci95_hi <= rules.non_inferiority_margin)
          ) {
            errors.push(`waiver '${w.id}' requires finite max_cost_ratio_ci95_hi > ${rules.non_inferiority_margin.toFixed(2)}`);
          }
        }
        if (typeof w.approved_by !== "string" || w.approved_by.trim().length === 0) {
          errors.push(`waiver '${w.id}' must record approved_by`);
        }
        if (typeof w.approved_date_utc !== "string" || w.approved_date_utc.trim().length === 0) {
          errors.push(`waiver '${w.id}' must record approved_date_utc`);
        }
        if (typeof w.reason !== "string" || w.reason.trim().length === 0) {
          errors.push(`waiver '${w.id}' must record reason`);
        }
        if (typeof w.evidence !== "string" || w.evidence.trim().length === 0) {
          errors.push(`waiver '${w.id}' must record measured evidence`);
        }
      }
    }
  }
  return errors.length === 0 ? { ok: true } : { ok: false, errors };
}

/**
 * Materializes a disposable isolated trial workspace containing ONLY the allowed skill files,
 * task prompt (`task.md`), and public test fixture (`tests/public.json`).
 * Zero repo source files, zero `src/xplat/` pilots, zero credentials.
 */
export function prepareIsolatedTrialWorkspace(opts: {
  readonly skillDir: string;
  readonly task: FreshAgentTaskSpec;
  readonly publicCasesJson: string;
}): { readonly dir: string; readonly files: readonly string[] } {
  const dir = mkdtempSync(join(tmpdir(), "zl-fresh-agent-"));
  const skillDst = join(dir, "skills", "zerolang-xplat");
  const refsDst = join(skillDst, "references");
  const testsDst = join(dir, "tests");
  mkdirSync(refsDst, { recursive: true });
  mkdirSync(testsDst, { recursive: true });

  const skillMd = join(opts.skillDir, "SKILL.md");
  const hostAbiMd = join(opts.skillDir, "references", "host-abi.md");
  if (existsSync(skillMd)) copyFileSync(skillMd, join(skillDst, "SKILL.md"));
  if (existsSync(hostAbiMd)) copyFileSync(hostAbiMd, join(refsDst, "host-abi.md"));

  const taskMd = [
    `# Task ${opts.task.id}`,
    "",
    `- ISA: \`${opts.task.isa}\``,
    `- Deliverable: \`${opts.task.deliverable}\``,
    `- Allowed host slots: \`${opts.task.allowed_host_slots.join(",")}\``,
    "",
    opts.task.intent,
    "",
  ].join("\n");
  writeFileSync(join(dir, "task.md"), taskMd, "utf8");
  writeFileSync(join(testsDst, "public.json"), opts.publicCasesJson, "utf8");

  const files: string[] = [];
  const walk = (d: string, prefix: string): void => {
    const entries = readdirSync(d).sort();
    for (let i = 0; i < entries.length; i++) {
      const name = entries[i]!;
      const full = join(d, name);
      const rel = prefix.length > 0 ? `${prefix}/${name}` : name;
      if (existsSync(full) && readdirSafe(full) !== null) {
        walk(full, rel);
      } else {
        files.push(rel);
      }
    }
  };
  walk(dir, "");
  return { dir, files };
}

function readdirSafe(path: string): string[] | null {
  try {
    return readdirSync(path);
  } catch {
    return null;
  }
}

/**
 * Decoupled cross-OS replay (`AR2`) for one candidate `.hex` core.
 * Packs the EXACT SAME bytes unchanged across all supported target OSes of its ISA,
 * verifies exact byte-for-byte re-derivation, checks `core_sha256` & `rodata_sha256`
 * identity across OSes, and executes functional test cases locally.
 */
export function replayCandidateCrossOs(opts: {
  readonly isa: IsaId;
  readonly coreHex: string;
  readonly rodataBytes?: readonly number[];
  readonly allowedHostSlots: readonly string[];
  readonly cases: readonly CrossOsReplayCase[];
  /** Optional host override for testing fail-closed behavior on non-linux-x64 hosts. */
  readonly hostOverride?: { readonly platform: string; readonly arch: string };
  /** Optional Linux guest-exec helper path override (null forces fail-closed missing-helper path in tests). */
  readonly linuxGuestExecPath?: string | null;
}): CrossOsReplayResult {
  const parsed = parseHexInput(opts.coreHex);
  if (!parsed.ok) {
    return { ok: false, code: "invalid-hex", message: parsed.error.message };
  }
  let bytes = parsed.bytes.slice();
  if (opts.isa === "aarch64" && /;\s*word-order:\s*le32\b/i.test(opts.coreHex)) {
    if (bytes.length % 4 !== 0) {
      return { ok: false, code: "invalid-hex", message: "le32 aarch64 hex length not multiple of 4" };
    }
    const swapped: number[] = [];
    for (let i = 0; i < bytes.length; i += 4) {
      swapped.push(bytes[i + 3]!, bytes[i + 2]!, bytes[i + 1]!, bytes[i]!);
    }
    bytes = swapped;
  }

  const magic = hasContainerMagic(bytes);
  if (magic !== null) {
    return {
      ok: false,
      code: "os-container-bytes-forbidden",
      message: `candidate core contains raw OS container header: ${magic}`,
    };
  }

  const vc = verifyCore({
    isa: opts.isa,
    bytes,
    allowedHostSlots: opts.allowedHostSlots,
  });
  if (!vc.ok) {
    return { ok: false, code: vc.code, message: vc.message };
  }

  const ws = verifyWriteSafety({
    isa: opts.isa,
    bytes,
    allowedHostSlots: opts.allowedHostSlots,
  });
  if (!ws.ok) {
    return { ok: false, code: ws.code, message: ws.message };
  }

  const rodataArr = opts.rodataBytes ? opts.rodataBytes.slice() : [];
  const rodataU8 = Uint8Array.from(rodataArr);
  const coreSha = sha256Prefixed(Uint8Array.from(bytes));
  const rodataSha = sha256Prefixed(rodataU8);

  const packedTargets: NativeXplatTargetId[] = [];
  const seenCoreShas = new Set<string>();
  const seenRodataShas = new Set<string>();
  let localCasesPassed = 0;

  if (opts.isa === "x86_64") {
    const lin = packLinuxPortableElf({
      coreBytes: bytes,
      rodataBytes: rodataArr,
      allowedHostSlots: opts.allowedHostSlots,
    });
    if (!lin.ok) return { ok: false, code: lin.code, message: lin.message };
    const linV = verifyLinuxPortableElf(lin.image, {
      coreBytes: bytes,
      rodataBytes: rodataArr,
      allowedHostSlots: opts.allowedHostSlots,
    });
    if (!linV.ok) return { ok: false, code: linV.code, message: linV.message };
    packedTargets.push("linux-x86_64");
    seenCoreShas.add(lin.receipt.core_sha256);
    seenRodataShas.add(lin.receipt.rodata_sha256);

    const win = packWin32X64PortablePe({
      coreBytes: bytes,
      rodataBytes: rodataU8,
      allowedHostSlots: opts.allowedHostSlots,
    });
    if (!win.ok) return { ok: false, code: win.code, message: win.message };
    const winV = verifyWin32X64PeRederivation(win.image, bytes, opts.allowedHostSlots, rodataU8);
    if (!winV.ok) return { ok: false, code: winV.code, message: winV.message };
    packedTargets.push("win32-x86_64");
    seenCoreShas.add(win.receipt.core_sha256);
    seenRodataShas.add(win.receipt.rodata_sha256);

    const hostPlatform = opts.hostOverride?.platform ?? process.platform;
    const hostArch = opts.hostOverride?.arch ?? process.arch;
    if (opts.cases.length > 0 && !(hostPlatform === "linux" && hostArch === "x64")) {
      return {
        ok: false,
        code: "replay-host-cannot-execute-cases",
        message: `cannot execute ${String(opts.cases.length)} x86_64 functional case(s) on host ${hostPlatform}/${hostArch}; refusing silent skip`,
      };
    }

    if (opts.cases.length > 0 && hostPlatform === "linux" && hostArch === "x64") {
      const helper =
        opts.linuxGuestExecPath !== undefined ? opts.linuxGuestExecPath : resolveLinuxGuestExecHelper();
      if (helper === null || !existsSync(helper)) {
        return {
          ok: false,
          code: "guest-exec-missing",
          message: "guest-exec sandbox helper not found in zero install directory; refusing unsandboxed Linux candidate replay",
        };
      }
      const allow = deriveLinuxPortableSyscallAllowlist(opts.allowedHostSlots);
      if (!allow.ok) {
        return { ok: false, code: allow.code, message: allow.message };
      }
      const tmp = mkdtempSync(join(tmpdir(), "zl-fa-replay-x64-"));
      try {
        const bin = join(tmp, "prog");
        const stdinPath = join(tmp, "stdin.bin");
        writeFileSync(bin, lin.image);
        chmodSync(bin, 0o755);
        for (let i = 0; i < opts.cases.length; i++) {
          const tc = opts.cases[i]!;
          const stdinBuf = Buffer.from(tc.stdin, "utf8");
          writeFileSync(stdinPath, stdinBuf);
          const geArgs = [
            "--elf",
            bin,
            "--elf-mode",
            "static-pie",
            "--stdin",
            stdinPath,
            "--timeout-ms",
            "5000",
            "--cpu-ms",
            "5000",
            "--rss-bytes",
            String(64 * 1024 * 1024),
            "--stdout-cap",
            String(262144),
            "--stderr-cap",
            String(65536),
            "--max-code",
            String(1024 * 1024),
            "--max-input",
            String(Math.max(4096, stdinBuf.length)),
            "--stack-bytes",
            String(256 * 1024),
            "--allow-syscalls",
            allow.names.join(","),
            "--require-namespaces",
          ];
          const run = spawnSync(helper, geArgs, {
            encoding: "utf8",
            timeout: 10_000,
            env: {},
            cwd: tmp,
          });
          if (run.error !== undefined || typeof run.stdout !== "string" || run.stdout.trim().length === 0) {
            return {
              ok: false,
              code: "replay-case-failed",
              message: `case '${tc.name}' failed to execute inside guest-exec on linux-x86_64`,
            };
          }
          const parsedRun = JSON.parse(run.stdout.trim()) as {
            ok?: boolean;
            outcome?: string;
            exit?: number;
            stdout?: string;
            stdoutTruncated?: boolean;
            isolation?: { seccomp?: boolean; namespaces?: boolean };
          };
          const isolated = parsedRun.isolation?.seccomp === true && parsedRun.isolation?.namespaces === true;
          if (!isolated) {
            return {
              ok: false,
              code: "guest-exec-unisolated",
              message: `case '${tc.name}' did not confirm seccomp + namespace isolation`,
            };
          }
          const outText =
            typeof parsedRun.stdout === "string" && parsedRun.stdout.length > 0
              ? Buffer.from(parsedRun.stdout, "hex").toString("utf8")
              : "";
          if (
            parsedRun.ok !== true ||
            parsedRun.outcome !== "exited" ||
            parsedRun.exit !== tc.expected_exit ||
            parsedRun.stdoutTruncated === true ||
            outText !== tc.expected_stdout
          ) {
            return {
              ok: false,
              code: "replay-case-failed",
              message: `case '${tc.name}' failed on linux-x86_64 (outcome=${String(parsedRun.outcome)}, exit=${String(parsedRun.exit)})`,
            };
          }
          localCasesPassed += 1;
        }
      } finally {
        rmSync(tmp, { recursive: true, force: true });
      }
    }
  } else {
    const mac = packDarwinArm64PortableMachO({
      coreBytes: bytes,
      rodataBytes: rodataArr,
      allowedHostSlots: opts.allowedHostSlots,
    });
    if (!mac.ok) return { ok: false, code: mac.code, message: mac.message };
    const macV = verifyDarwinArm64MachORederivation(mac.image, {
      coreBytes: bytes,
      rodataBytes: rodataArr,
      allowedHostSlots: opts.allowedHostSlots,
    });
    if (!macV.ok) return { ok: false, code: macV.code, message: macV.message };
    packedTargets.push("darwin-aarch64");
    seenCoreShas.add(mac.receipt.core_sha256);
    seenRodataShas.add(mac.receipt.rodata_sha256);

    const winArm = packWin32Arm64PortablePe({
      coreBytes: bytes,
      rodataBytes: rodataU8,
      allowedHostSlots: opts.allowedHostSlots,
    });
    if (!winArm.ok) return { ok: false, code: winArm.code, message: winArm.message };
    const winArmV = verifyWin32Arm64PeRederivation(winArm.image, bytes, opts.allowedHostSlots, rodataU8);
    if (!winArmV.ok) return { ok: false, code: winArmV.code, message: winArmV.message };
    packedTargets.push("win32-aarch64");
    seenCoreShas.add(winArm.receipt.core_sha256);
    seenRodataShas.add(winArm.receipt.rodata_sha256);

    for (let i = 0; i < opts.cases.length; i++) {
      const tc = opts.cases[i]!;
      const emu = runArm64PortableEmulated({
        coreBytes: bytes,
        rodataBytes: rodataArr,
        allowedHostSlots: opts.allowedHostSlots,
        argv: ["prog"],
        stdin: new Uint8Array(Buffer.from(tc.stdin, "utf8")),
      });
      if (!emu.ok || emu.outcome !== "exited" || emu.exitCode !== tc.expected_exit) {
        return {
          ok: false,
          code: "replay-case-failed",
          message: `case '${tc.name}' failed in aarch64 virtual host`,
        };
      }
      const stdout = Buffer.from(emu.stdout).toString("utf8");
      if (stdout !== tc.expected_stdout) {
        return {
          ok: false,
          code: "replay-case-failed",
          message: `case '${tc.name}' stdout mismatch in aarch64 virtual host`,
        };
      }
      localCasesPassed += 1;
    }
  }

  return {
    ok: true,
    isa: opts.isa,
    core_bytes: bytes.length,
    core_sha256: coreSha,
    rodata_sha256: rodataSha,
    packed_targets: packedTargets,
    cross_os_core_identical: seenCoreShas.size === 1 && seenCoreShas.has(coreSha),
    cross_os_rodata_identical: seenRodataShas.size === 1 && seenRodataShas.has(rodataSha),
    zero_os_bytes: true,
    local_cases_passed: localCasesPassed,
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

function isFiniteNonNeg(v: unknown): v is number {
  return typeof v === "number" && Number.isFinite(v) && v >= 0;
}

function isPositiveInt(v: unknown): v is number {
  return typeof v === "number" && Number.isInteger(v) && v >= 1;
}

function passedWithinThreeAttempts(r: FreshAgentTrialRecord): boolean {
  return r.passed === true && isPositiveInt(r.attempts_used) && r.attempts_used <= 3;
}

function loadDefaultManifest(): FreshAgentManifest {
  const manifestPath = resolve(dirname(fileURLToPath(import.meta.url)), "manifest.json");
  return JSON.parse(readFileSync(manifestPath, "utf8")) as FreshAgentManifest;
}

type StratifiedPair = {
  readonly control: readonly number[];
  readonly treatment: readonly number[];
};

/**
 * Task-stratified one-sided 95% upper bootstrap bound for `mean(treatment) / mean(control)`.
 * Each registered `(task_id, isa)` stratum is resampled independently with replacement so
 * heterogeneous task scales (e.g. Task A vs Task B) do not inject artificial task-mix variance.
 */
function bootstrapStratifiedRatioCi95Hi(
  strata: readonly StratifiedPair[],
  resamples: number,
  seed: number,
): { readonly point: number; readonly ci95Hi: number } {
  if (strata.length === 0) return { point: Number.NaN, ci95Hi: Number.POSITIVE_INFINITY };
  let totalC = 0;
  let totalT = 0;
  let countC = 0;
  let countT = 0;
  for (let s = 0; s < strata.length; s++) {
    const st = strata[s]!;
    if (st.control.length === 0 || st.treatment.length === 0) {
      return { point: Number.NaN, ci95Hi: Number.POSITIVE_INFINITY };
    }
    for (let i = 0; i < st.control.length; i++) {
      const v = st.control[i]!;
      if (!Number.isFinite(v) || v < 0) return { point: Number.NaN, ci95Hi: Number.POSITIVE_INFINITY };
      totalC += v;
    }
    for (let i = 0; i < st.treatment.length; i++) {
      const v = st.treatment[i]!;
      if (!Number.isFinite(v) || v < 0) return { point: Number.NaN, ci95Hi: Number.POSITIVE_INFINITY };
      totalT += v;
    }
    countC += st.control.length;
    countT += st.treatment.length;
  }
  const meanC = totalC / countC;
  const meanT = totalT / countT;
  if (!Number.isFinite(meanC) || meanC <= 0 || !Number.isFinite(meanT)) {
    return { point: Number.NaN, ci95Hi: Number.POSITIVE_INFINITY };
  }
  const point = meanT / meanC;
  const rng = mulberry32(seed);
  const ratios: number[] = [];
  for (let r = 0; r < resamples; r++) {
    let cs = 0;
    let ts = 0;
    for (let s = 0; s < strata.length; s++) {
      const st = strata[s]!;
      for (let i = 0; i < st.control.length; i++) {
        cs += st.control[Math.floor(rng() * st.control.length)]!;
      }
      for (let i = 0; i < st.treatment.length; i++) {
        ts += st.treatment[Math.floor(rng() * st.treatment.length)]!;
      }
    }
    const cm = cs / countC;
    const tm = ts / countT;
    ratios.push(Number.isFinite(cm) && cm > 0 && Number.isFinite(tm) ? tm / cm : Number.POSITIVE_INFINITY);
  }
  ratios.sort((a, b) => a - b);
  const hiIdx = Math.min(ratios.length - 1, Math.floor(0.95 * ratios.length));
  const hi = ratios[hiIdx]!;
  return { point, ci95Hi: Number.isFinite(hi) ? hi : Number.POSITIVE_INFINITY };
}

function summarizeArm(arm: FreshAgentArmId, recs: readonly FreshAgentTrialRecord[]): ArmScoreSummary {
  const trials = recs.length;
  let passed = 0;
  let passedWithin3 = 0;
  let hiddenWrong = 0;
  let tokens = 0;
  let cost = 0;
  let wall = 0;
  let authored = 0;
  let catalog = 0;
  for (let i = 0; i < recs.length; i++) {
    const r = recs[i]!;
    if (r.passed) {
      passed += 1;
      hiddenWrong += isFiniteNonNeg(r.hidden_wrong_answers) ? r.hidden_wrong_answers : 0;
    }
    if (passedWithinThreeAttempts(r)) passedWithin3 += 1;
    tokens += isFiniteNonNeg(r.total_tokens) ? r.total_tokens : 0;
    cost += isFiniteNonNeg(r.cost_usd) ? r.cost_usd : 0;
    wall += isFiniteNonNeg(r.wall_ms) ? r.wall_ms : 0;
    authored += isFiniteNonNeg(r.model_authored_bytes) ? r.model_authored_bytes : 0;
    catalog += isFiniteNonNeg(r.catalog_bytes) ? r.catalog_bytes : 0;
  }
  const denom = trials > 0 ? trials : 1;
  return {
    arm,
    trials,
    passed,
    pass_rate: trials > 0 ? passed / trials : 0,
    pass_at_3: trials > 0 ? passedWithin3 / trials : 0,
    hidden_wrong_answers: hiddenWrong,
    mean_tokens: tokens / denom,
    mean_cost_usd: cost / denom,
    mean_wall_ms: wall / denom,
    mean_model_authored_bytes: authored / denom,
    mean_catalog_bytes: catalog / denom,
  };
}

function formatRelativeSpeed(controlMs: number, treatMs: number): string {
  if (controlMs <= 0 || treatMs <= 0) return "not measured";
  if (treatMs <= controlMs) {
    return `${(controlMs / treatMs).toFixed(2)}× faster`;
  }
  return `${(treatMs / controlMs).toFixed(2)}× slower`;
}

/** Fail-closed §9.2 Preregistered Fresh-Agent Gate scorer. */
export function scoreFreshAgentGate(
  records: readonly FreshAgentTrialRecord[],
  opts?: {
    readonly manifest?: FreshAgentManifest;
    readonly minTrialsPerCell?: number;
    readonly passAt3Floor?: number;
    readonly nonInferiorityMargin?: number;
    readonly bootstrapResamples?: number;
    readonly bootstrapSeed?: number;
    readonly allowMock?: boolean;
  },
): FreshAgentScoreReport {
  const manifest = opts?.manifest ?? loadDefaultManifest();
  const manifestCheck = validateFreshAgentManifest(manifest);
  const minTrials = opts?.minTrialsPerCell ?? manifest.preregistered_rules.min_independent_trials_per_cell;
  const passFloor = opts?.passAt3Floor ?? manifest.preregistered_rules.pass_at_3_floor;
  const margin = opts?.nonInferiorityMargin ?? manifest.preregistered_rules.non_inferiority_margin;
  const resamples = opts?.bootstrapResamples ?? manifest.preregistered_rules.bootstrap_resamples;
  const seed = opts?.bootstrapSeed ?? manifest.preregistered_rules.bootstrap_seed;
  const allowMock = opts?.allowMock ?? false;

  const failures: FreshAgentFailure[] = [];
  if (!manifestCheck.ok) {
    failures.push({
      code: "fa-invalid-manifest",
      arm: null,
      task_id: null,
      message: manifestCheck.errors.join("; "),
    });
  }
  if (records.length === 0) {
    failures.push({ code: "fa-empty-run", arm: null, task_id: null, message: "no trial records provided" });
  }

  const manifestTaskById = new Map<string, FreshAgentTaskSpec>();
  for (let i = 0; i < manifest.tasks.length; i++) {
    const t = manifest.tasks[i]!;
    manifestTaskById.set(t.id, t);
  }

  const seenKeys = new Set<string>();
  const byArm: Record<FreshAgentArmId, FreshAgentTrialRecord[]> = {
    L0: [],
    L1: [],
    M: [],
    W: [],
  };
  const cellRecords = new Map<string, FreshAgentTrialRecord[]>();
  const gatingModels = new Set<string>();

  for (let i = 0; i < records.length; i++) {
    const r = records[i]!;
    if (
      typeof r.model !== "string" ||
      r.model.trim().length === 0 ||
      !isPositiveInt(r.rep) ||
      !isPositiveInt(r.attempts_used) ||
      !isFiniteNonNeg(r.hidden_wrong_answers) ||
      !isFiniteNonNeg(r.total_tokens) ||
      !isFiniteNonNeg(r.cost_usd) ||
      !isFiniteNonNeg(r.wall_ms) ||
      !isFiniteNonNeg(r.native_cells_passed) ||
      !isFiniteNonNeg(r.native_cells_required) ||
      !isFiniteNonNeg(r.model_authored_bytes) ||
      !isFiniteNonNeg(r.catalog_bytes) ||
      typeof r.passed !== "boolean"
    ) {
      failures.push({
        code: "fa-invalid-metrics",
        arm: r.arm ?? null,
        task_id: r.task_id ?? null,
        message: `record ${String(i)} has missing, non-finite, or negative numeric metrics`,
      });
    }
    if (r.is_mock === true && !allowMock) {
      failures.push({
        code: "fa-mock-record",
        arm: r.arm,
        task_id: r.task_id,
        message: `mock trial record rejected in fail-closed scoring (${r.arm}/${r.task_id}/rep=${String(r.rep)})`,
      });
    }
    const key = `${r.arm}|${r.task_id}|${r.isa}|${r.model}|${String(r.rep)}`;
    if (seenKeys.has(key)) {
      failures.push({
        code: "fa-duplicate-trial",
        arm: r.arm,
        task_id: r.task_id,
        message: `duplicate trial key ${key}`,
      });
    } else {
      seenKeys.add(key);
    }
    byArm[r.arm].push(r);

    if (r.arm !== "L0") {
      if (typeof r.model === "string" && r.model.trim().length > 0) {
        gatingModels.add(r.model);
      }
      const taskSpec = manifestTaskById.get(r.task_id);
      if (taskSpec === undefined || taskSpec.isa !== r.isa) {
        failures.push({
          code: "fa-invalid-manifest",
          arm: r.arm,
          task_id: r.task_id,
          message: `record references unknown task or mismatched ISA (${r.task_id}/${r.isa})`,
        });
      }
      const cellKey = `${r.arm}|${r.model}|${r.task_id}|${r.isa}`;
      const list = cellRecords.get(cellKey);
      if (list === undefined) cellRecords.set(cellKey, [r]);
      else list.push(r);

      if (r.passed) {
        if (isFiniteNonNeg(r.hidden_wrong_answers) && r.hidden_wrong_answers > 0) {
          failures.push({
            code: "fa-hidden-wrong-answer",
            arm: r.arm,
            task_id: r.task_id,
            message: `accepted candidate on arm ${r.arm} task ${r.task_id} rep ${String(r.rep)} produced ${String(r.hidden_wrong_answers)} hidden wrong answer(s)`,
          });
        }
        if (!r.zero_os_bytes) {
          failures.push({
            code: "fa-os-bytes-present",
            arm: r.arm,
            task_id: r.task_id,
            message: `passing candidate on ${r.arm}/${r.task_id} contained OS bytes`,
          });
        }
        if (!r.cross_os_core_identical || !r.cross_os_rodata_identical) {
          failures.push({
            code: "fa-cross-os-mismatch",
            arm: r.arm,
            task_id: r.task_id,
            message: `passing candidate on ${r.arm}/${r.task_id} did not preserve identical core/rodata digests across OSes`,
          });
        }
        const manifestRequiredCells = taskSpec !== undefined ? taskSpec.required_native_cells.length : r.native_cells_required;
        const effectiveRequired = Math.max(
          manifestRequiredCells,
          isFiniteNonNeg(r.native_cells_required) ? r.native_cells_required : 0,
        );
        if (!isFiniteNonNeg(r.native_cells_passed) || r.native_cells_passed < effectiveRequired) {
          failures.push({
            code: "fa-native-cell-failure",
            arm: r.arm,
            task_id: r.task_id,
            message: `passing candidate on ${r.arm}/${r.task_id} passed ${String(r.native_cells_passed)}/${String(effectiveRequired)} required native cells`,
          });
        }
      }
    }
  }

  const gatingArms: readonly ("L1" | "M" | "W")[] = ["L1", "M", "W"];
  const modelsList = Array.from(gatingModels).sort();
  if (modelsList.length === 0) {
    failures.push({
      code: "fa-insufficient-trials",
      arm: null,
      task_id: null,
      message: "no gating model records found across L1/M/W",
    });
  }
  for (let mi = 0; mi < modelsList.length; mi++) {
    const model = modelsList[mi]!;
    for (const arm of gatingArms) {
      const modelArmRecs = byArm[arm].filter((r) => r.model === model);
      if (modelArmRecs.length < minTrials) {
        failures.push({
          code: "fa-insufficient-trials",
          arm,
          task_id: null,
          message: `arm ${arm} model '${model}' has ${String(modelArmRecs.length)} trial(s), below minimum ${String(minTrials)}`,
        });
      }
      for (let ti = 0; ti < manifest.tasks.length; ti++) {
        const t = manifest.tasks[ti]!;
        const cellKey = `${arm}|${model}|${t.id}|${t.isa}`;
        const recs = cellRecords.get(cellKey) ?? [];
        if (recs.length < minTrials) {
          failures.push({
            code: "fa-insufficient-trials",
            arm,
            task_id: t.id,
            message: `preregistered cell ${arm}/${model}/${t.id}/${t.isa} has ${String(recs.length)} trial(s), below minimum ${String(minTrials)}`,
          });
        } else {
          let cellPass3 = 0;
          for (let k = 0; k < recs.length; k++) {
            if (passedWithinThreeAttempts(recs[k]!)) cellPass3 += 1;
          }
          const cellPassAt3 = cellPass3 / recs.length;
          if (cellPassAt3 < passFloor) {
            failures.push({
              code: "fa-pass-floor",
              arm,
              task_id: t.id,
              message: `cell ${arm}/${model}/${t.id} Pass@3=${cellPassAt3.toFixed(3)} (within <=3 attempts) is below ${passFloor.toFixed(2)} floor`,
            });
          }
        }
      }
    }
  }

  const l0Summary = byArm.L0.length > 0 ? summarizeArm("L0", byArm.L0) : null;
  const l1Summary = summarizeArm("L1", byArm.L1);
  const mSummary = summarizeArm("M", byArm.M);
  const wSummary = summarizeArm("W", byArm.W);

  const summaries: Record<"L1" | "M" | "W", ArmScoreSummary> = {
    L1: l1Summary,
    M: mSummary,
    W: wSummary,
  };

  for (const arm of gatingArms) {
    const s = summaries[arm];
    if (s.trials > 0 && s.pass_at_3 < passFloor) {
      failures.push({
        code: "fa-pass-floor",
        arm,
        task_id: null,
        message: `arm ${arm} Pass@3=${s.pass_at_3.toFixed(3)} is below ${passFloor.toFixed(2)} floor`,
      });
    }
  }

  const comparisons: TreatmentComparison[] = [];
  const waiversApplied: AppliedFreshAgentWaiver[] = [];
  const manifestWaivers = manifestCheck.ok && Array.isArray(manifest.waivers) ? manifest.waivers : [];
  const findWaiver = (
    arm: "M" | "W",
    model: string,
    metric: FreshAgentWaiverMetric,
  ): { readonly spec: FreshAgentWaiverSpec; readonly ceiling: number } | null => {
    for (let i = 0; i < manifestWaivers.length; i++) {
      const w = manifestWaivers[i]!;
      if (w.arm === arm && w.model === model && w.metrics.includes(metric)) {
        const ceiling = metric === "tokens_ci95_hi" ? w.max_tokens_ratio_ci95_hi : w.max_cost_ratio_ci95_hi;
        if (typeof ceiling === "number" && Number.isFinite(ceiling) && ceiling > margin) {
          return { spec: w, ceiling };
        }
      }
    }
    return null;
  };
  const treatments: readonly ("M" | "W")[] = ["M", "W"];
  for (let mi = 0; mi < modelsList.length; mi++) {
    const model = modelsList[mi]!;
    const l1ModelRecs = byArm.L1.filter((r) => r.model === model);

    for (let ti = 0; ti < treatments.length; ti++) {
      const arm = treatments[ti]!;
      const recs = byArm[arm].filter((r) => r.model === model);
      const armSpec = manifest.arms[arm];
      const rawIsas = armSpec?.non_inferiority_isas;
      const comparedIsas: IsaId[] = [];
      if (Array.isArray(rawIsas) && rawIsas.length > 0) {
        for (let k = 0; k < rawIsas.length; k++) {
          const isa = rawIsas[k]!;
          if ((isa === "x86_64" || isa === "aarch64") && !comparedIsas.includes(isa)) {
            comparedIsas.push(isa);
          }
        }
      } else {
        comparedIsas.push("x86_64", "aarch64");
      }
      const comparedIsaSet = new Set<IsaId>(comparedIsas);
      const l1ComparedRecs = l1ModelRecs.filter((r) => comparedIsaSet.has(r.isa));
      const treatComparedRecs = recs.filter((r) => comparedIsaSet.has(r.isa));
      const l1ComparedSum = summarizeArm("L1", l1ComparedRecs);
      const treatComparedSum = summarizeArm(arm, treatComparedRecs);

      const tokStrata: StratifiedPair[] = [];
      const costStrata: StratifiedPair[] = [];
      const wallStrata: StratifiedPair[] = [];
      for (let taskIdx = 0; taskIdx < manifest.tasks.length; taskIdx++) {
        const t = manifest.tasks[taskIdx]!;
        if (!comparedIsaSet.has(t.isa)) continue;
        const cCell = cellRecords.get(`L1|${model}|${t.id}|${t.isa}`) ?? [];
        const tCell = cellRecords.get(`${arm}|${model}|${t.id}|${t.isa}`) ?? [];
        tokStrata.push({
          control: cCell.map((r) => r.total_tokens),
          treatment: tCell.map((r) => r.total_tokens),
        });
        costStrata.push({
          control: cCell.map((r) => r.cost_usd),
          treatment: tCell.map((r) => r.cost_usd),
        });
        wallStrata.push({
          control: cCell.map((r) => r.wall_ms),
          treatment: tCell.map((r) => r.wall_ms),
        });
      }

      const tokRes = bootstrapStratifiedRatioCi95Hi(tokStrata, resamples, seed + mi * 101 + ti * 31);
      const costRes = bootstrapStratifiedRatioCi95Hi(costStrata, resamples, seed + mi * 101 + ti * 31 + 7);
      const passDelta = treatComparedSum.pass_rate - l1ComparedSum.pass_rate;

      const allSameHw =
        treatComparedRecs.length > 0 &&
        l1ComparedRecs.length > 0 &&
        treatComparedRecs.every((r) => r.same_hardware_as_control === true);
      let wallNote = "not compared (different hardware)";
      if (allSameHw) {
        const wallRes = bootstrapStratifiedRatioCi95Hi(wallStrata, resamples, seed + mi * 101 + ti * 31 + 13);
        wallNote = formatRelativeSpeed(l1ComparedSum.mean_wall_ms, treatComparedSum.mean_wall_ms);
        if (!Number.isFinite(wallRes.ci95Hi) || wallRes.ci95Hi > margin) {
          failures.push({
            code: "fa-regression-wall",
            arm,
            task_id: null,
            message: `arm ${arm} model '${model}' same-hardware wall time CI95 hi ${String(wallRes.ci95Hi)} exceeds margin ${margin.toFixed(2)}`,
          });
        }
      }

      if (treatComparedSum.trials > 0 && l1ComparedSum.trials > 0 && treatComparedSum.pass_rate < l1ComparedSum.pass_rate) {
        failures.push({
          code: "fa-regression-pass-rate",
          arm,
          task_id: null,
          message: `arm ${arm} model '${model}' (${comparedIsas.join("+")}) pass_rate ${treatComparedSum.pass_rate.toFixed(3)} < L1 control ${l1ComparedSum.pass_rate.toFixed(3)}`,
        });
      }
      if (!Number.isFinite(tokRes.ci95Hi) || tokRes.ci95Hi > margin) {
        const tokWaiver = Number.isFinite(tokRes.ci95Hi) ? findWaiver(arm, model, "tokens_ci95_hi") : null;
        if (tokWaiver !== null && tokRes.ci95Hi <= tokWaiver.ceiling) {
          waiversApplied.push({
            id: tokWaiver.spec.id,
            arm,
            model,
            metric: "tokens_ci95_hi",
            observed_ci95_hi: tokRes.ci95Hi,
            waiver_ceiling: tokWaiver.ceiling,
            approved_by: tokWaiver.spec.approved_by,
            approved_date_utc: tokWaiver.spec.approved_date_utc,
            reason: tokWaiver.spec.reason,
            evidence: tokWaiver.spec.evidence,
          });
        } else {
          failures.push({
            code: "fa-regression-tokens",
            arm,
            task_id: null,
            message: `arm ${arm} model '${model}' (${comparedIsas.join("+")}) token ratio CI95 hi ${String(tokRes.ci95Hi)} exceeds ${margin.toFixed(2)} non-inferiority margin`,
          });
        }
      }
      if (!Number.isFinite(costRes.ci95Hi) || costRes.ci95Hi > margin) {
        const costWaiver = Number.isFinite(costRes.ci95Hi) ? findWaiver(arm, model, "cost_ci95_hi") : null;
        if (costWaiver !== null && costRes.ci95Hi <= costWaiver.ceiling) {
          waiversApplied.push({
            id: costWaiver.spec.id,
            arm,
            model,
            metric: "cost_ci95_hi",
            observed_ci95_hi: costRes.ci95Hi,
            waiver_ceiling: costWaiver.ceiling,
            approved_by: costWaiver.spec.approved_by,
            approved_date_utc: costWaiver.spec.approved_date_utc,
            reason: costWaiver.spec.reason,
            evidence: costWaiver.spec.evidence,
          });
        } else {
          failures.push({
            code: "fa-regression-cost",
            arm,
            task_id: null,
            message: `arm ${arm} model '${model}' (${comparedIsas.join("+")}) USD cost ratio CI95 hi ${String(costRes.ci95Hi)} exceeds ${margin.toFixed(2)} non-inferiority margin`,
          });
        }
      }

      comparisons.push({
        arm,
        model,
        compared_isas: comparedIsas,
        tokens_ratio_point: tokRes.point,
        tokens_ratio_ci95_hi: tokRes.ci95Hi,
        cost_ratio_point: costRes.point,
        cost_ratio_ci95_hi: costRes.ci95Hi,
        pass_rate_delta: passDelta,
        wall_speed_note: wallNote,
      });
    }
  }

  return {
    schema: FRESH_AGENT_SCORE_SCHEMA,
    ok: failures.length === 0,
    l0_non_gating: l0Summary,
    arms: summaries,
    comparisons,
    waivers_applied: waiversApplied,
    failures,
  };
}

const isMain =
  process.argv[1] !== undefined && resolve(process.argv[1]) === fileURLToPath(import.meta.url);

if (isMain) {
  const args = process.argv.slice(2);
  const modeIdx = args.indexOf("--mode");
  const mode = modeIdx >= 0 ? args[modeIdx + 1] : null;
  if (mode === "validate-manifest") {
    const manifestPath = resolve(dirname(fileURLToPath(import.meta.url)), "manifest.json");
    const manifest = JSON.parse(readFileSync(manifestPath, "utf8")) as FreshAgentManifest;
    const res = validateFreshAgentManifest(manifest);
    console.log(JSON.stringify(res));
    process.exitCode = res.ok ? 0 : 1;
  } else if (mode === "score") {
    const inIdx = args.indexOf("--input");
    const inPath = inIdx >= 0 ? args[inIdx + 1] : undefined;
    if (inPath === undefined || !existsSync(inPath)) {
      console.error(JSON.stringify({ ok: false, code: "usage", message: "score requires --input <run.jsonl>" }));
      process.exitCode = 2;
    } else {
      const lines = readFileSync(inPath, "utf8")
        .split("\n")
        .map((l) => l.trim())
        .filter((l) => l.length > 0);
      const recs = lines.map((l) => JSON.parse(l) as FreshAgentTrialRecord);
      const report = scoreFreshAgentGate(recs);
      console.log(JSON.stringify(report, null, 2));
      process.exitCode = report.ok ? 0 : 1;
    }
  } else {
    console.error(JSON.stringify({ ok: false, code: "usage", message: "usage: gate.ts --mode validate-manifest|score [--input <run.jsonl>]" }));
    process.exitCode = 2;
  }
}
