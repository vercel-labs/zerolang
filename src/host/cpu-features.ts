/**
 * Host CPU feature probe and per-profile capability report for `zero host-features --json`.
 *
 * Uses live CPUID/OSXSAVE/XGETBV results from `dist/guest-exec --probe-features` when the
 * native helper is built, and falls back cleanly to `/proc/cpuinfo` on Linux hosts.
 */
import { spawnSync } from "node:child_process";
import { existsSync, readFileSync } from "node:fs";

import { guestBinaryPath } from "./guest-exec.ts";
import { profileScope, type CpuLevel } from "../verify/isa-policy.ts";

export type ProfileHostStatus = {
  profile: string;
  target: string;
  required_isa: CpuLevel;
  scope: "full" | "verify-only";
  can_verify: boolean;
  can_run: boolean;
  runtime: string;
  missing_features: string[];
};

export type HostFeaturesReport = {
  ok: true;
  platform: string;
  arch: string;
  guest_exec_available: boolean;
  probe_source: "guest-exec" | "proc-cpuinfo" | "none";
  supported_isa_levels: CpuLevel[];
  feature_mask: number;
  features: string[];
  profiles: ProfileHostStatus[];
};

const V2_FEATURES: readonly string[] = ["cmov", "cx16", "lahf_lm", "popcnt", "sse3", "ssse3", "sse4_1", "sse4_2"];
const V3_FEATURES: readonly string[] = ["avx", "avx2", "bmi1", "bmi2", "f16c", "fma", "abm", "movbe", "osxsave"];
const V4_FEATURES: readonly string[] = ["avx512f", "avx512bw", "avx512cd", "avx512dq", "avx512vl"];

function parseLinuxCpuinfoFlags(): string[] {
  try {
    if (!existsSync("/proc/cpuinfo")) return [];
    const text = readFileSync("/proc/cpuinfo", "utf8");
    const lines = text.split("\n");
    for (let i = 0; i < lines.length; i++) {
      const line = lines[i] as string;
      const idx = line.indexOf(":");
      if (idx < 0) continue;
      const key = line.slice(0, idx).trim().toLowerCase();
      if (key === "flags" || key === "features") {
        const raw = line.slice(idx + 1).trim().split(/\s+/);
        const out: string[] = [];
        for (let j = 0; j < raw.length; j++) {
          const tok = (raw[j] as string).toLowerCase();
          if (tok.length > 0 && out.indexOf(tok) < 0) out.push(tok);
        }
        out.sort();
        return out;
      }
    }
  } catch {
    return [];
  }
  return [];
}

function probeGuestExecFeatures(binary: string): { features: string[]; levels: CpuLevel[]; featureMask: number } | null {
  if (binary === "" || process.platform !== "linux") return null;
  try {
    const out = spawnSync(binary, ["--probe-features"], { encoding: "utf8", timeout: 3000 });
    if (out.error || out.status !== 0) return null;
    const parsed = JSON.parse((out.stdout ?? "").trim()) as {
      ok?: boolean;
      features?: string[];
      levels?: string[];
      feature_mask?: number;
    };
    if (parsed.ok !== true || !Array.isArray(parsed.features) || !Array.isArray(parsed.levels)) {
      return null;
    }
    const levels: CpuLevel[] = [];
    for (let i = 0; i < parsed.levels.length; i++) {
      const lv = parsed.levels[i] as string;
      if (
        lv === "x86-64-v1" ||
        lv === "x86-64-v2" ||
        lv === "x86-64-v3" ||
        lv === "x86-64-v4" ||
        lv === "armv8-a"
      ) {
        levels.push(lv);
      }
    }
    const featureMask = typeof parsed.feature_mask === "number" && Number.isSafeInteger(parsed.feature_mask)
      ? parsed.feature_mask
      : 0;
    return { features: parsed.features.slice().sort(), levels, featureMask };
  } catch {
    return null;
  }
}

function missingForX64Level(level: CpuLevel, featureSet: ReadonlySet<string>): string[] {
  const missing: string[] = [];
  if (level === "x86-64-v1") return missing;
  for (let i = 0; i < V2_FEATURES.length; i++) {
    const f = V2_FEATURES[i] as string;
    if (!featureSet.has(f)) missing.push(f);
  }
  if (level === "x86-64-v2") return missing;
  for (let i = 0; i < V3_FEATURES.length; i++) {
    const f = V3_FEATURES[i] as string;
    if (f === "abm" && (featureSet.has("abm") || featureSet.has("lzcnt"))) continue;
    if (!featureSet.has(f)) missing.push(f);
  }
  if (level === "x86-64-v3") return missing;
  for (let i = 0; i < V4_FEATURES.length; i++) {
    const f = V4_FEATURES[i] as string;
    if (!featureSet.has(f)) missing.push(f);
  }
  return missing;
}

/** Collects host CPU features and per-profile run/verify capabilities. */
export function collectHostFeatures(): HostFeaturesReport {
  const binary = guestBinaryPath();
  const hasHelper = binary !== "";
  const isLinuxX64 = process.platform === "linux" && process.arch === "x64";
  const isLinuxArm64 = process.platform === "linux" && process.arch === "arm64";

  let probeSource: "guest-exec" | "proc-cpuinfo" | "none" = "none";
  let features: string[] = [];
  let supportedLevels: CpuLevel[] = [];
  let featureMask = 0;

  const helperProbe = probeGuestExecFeatures(binary);
  if (helperProbe !== null) {
    probeSource = "guest-exec";
    features = helperProbe.features;
    supportedLevels = helperProbe.levels;
    featureMask = helperProbe.featureMask;
  } else if (process.platform === "linux") {
    features = parseLinuxCpuinfoFlags();
    probeSource = features.length > 0 ? "proc-cpuinfo" : "none";
    const fset = new Set<string>(features);
    if (isLinuxX64) {
      supportedLevels.push("x86-64-v1");
      if (missingForX64Level("x86-64-v2", fset).length === 0) supportedLevels.push("x86-64-v2");
      if (missingForX64Level("x86-64-v3", fset).length === 0) supportedLevels.push("x86-64-v3");
      if (missingForX64Level("x86-64-v4", fset).length === 0) supportedLevels.push("x86-64-v4");
    } else if (isLinuxArm64) {
      supportedLevels.push("armv8-a");
    }
  }

  const featureSet = new Set<string>(features);
  const specs: readonly { profile: string; target: string; required: CpuLevel }[] = [
    { profile: "zerolang-leaf-v1", target: "linux-x86_64", required: "x86-64-v1" },
    { profile: "zerolang-func-v2", target: "linux-x86_64", required: "x86-64-v1" },
    { profile: "zerolang-func-v3", target: "linux-x86_64", required: "x86-64-v1" },
    { profile: "zerolang-stream-v1", target: "linux-x86_64", required: "x86-64-v1" },
    { profile: "zerolang-simd-v1", target: "linux-x86_64", required: "x86-64-v1" },
    { profile: "zerolang-simd-v2", target: "linux-x86_64", required: "x86-64-v1" },
    { profile: "zerolang-module-v1", target: "linux-x86_64", required: "x86-64-v1" },
    { profile: "zerolang-sse4-v1", target: "linux-x86_64", required: "x86-64-v2" },
    { profile: "zerolang-sse4-v2", target: "linux-x86_64", required: "x86-64-v2" },
    { profile: "zerolang-avx2-v1", target: "linux-x86_64", required: "x86-64-v3" },
    { profile: "zerolang-avx2-v2", target: "linux-x86_64", required: "x86-64-v3" },
    { profile: "zerolang-avx512-v1", target: "linux-x86_64", required: "x86-64-v4" },
    { profile: "zerolang-avx512-v2", target: "linux-x86_64", required: "x86-64-v4" },
    { profile: "zerolang-kernel-avx512-v1", target: "linux-x86_64", required: "x86-64-v4" },
    { profile: "zerolang-kernel-avx512-v2", target: "linux-x86_64", required: "x86-64-v4" },
    { profile: "zerolang-leaf-arm64-v1", target: "linux-aarch64", required: "armv8-a" },
    { profile: "zerolang-func-arm64-v2", target: "linux-aarch64", required: "armv8-a" },
    { profile: "zerolang-stream-arm64-v1", target: "linux-aarch64", required: "armv8-a" },
    { profile: "zerolang-neon-arm64-v1", target: "linux-aarch64", required: "armv8-a" },
    { profile: "zerolang-neon-arm64-v2", target: "linux-aarch64", required: "armv8-a" },
    { profile: "zerolang-module-arm64-v1", target: "linux-aarch64", required: "armv8-a" },
  ];

  const profiles: ProfileHostStatus[] = [];
  for (let i = 0; i < specs.length; i++) {
    const s = specs[i]!;
    const isArm = s.target === "linux-aarch64";
    if (isArm) {
      const nativeArm = isLinuxArm64 && hasHelper;
      profiles.push({
        profile: s.profile,
        target: s.target,
        required_isa: s.required,
        scope: profileScope(s.profile),
        can_verify: true,
        can_run: true,
        runtime: nativeArm ? "native-guest-exec" : "arm64-emulator",
        missing_features: [],
      });
    } else {
      const missing = isLinuxX64 ? missingForX64Level(s.required, featureSet) : ["linux-x86_64-host"];
      const levelOk = supportedLevels.indexOf(s.required) >= 0;
      const canRun = isLinuxX64 && hasHelper && levelOk && missing.length === 0;
      profiles.push({
        profile: s.profile,
        target: s.target,
        required_isa: s.required,
        scope: profileScope(s.profile),
        can_verify: true,
        can_run: canRun,
        runtime: canRun ? "native-guest-exec" : hasHelper ? "unavailable-cpu" : "missing-guest-exec",
        missing_features: missing,
      });
    }
  }

  return {
    ok: true,
    platform: process.platform,
    arch: process.arch,
    guest_exec_available: hasHelper,
    probe_source: probeSource,
    supported_isa_levels: supportedLevels,
    feature_mask: featureMask,
    features,
    profiles,
  };
}
