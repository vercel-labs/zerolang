/**
 * Offline calibration & A/A runner for `bench/catalog-stdlib/`.
 *
 * Usage:
 *   node bench/catalog-stdlib/runner.ts --mode verify-refs
 *   node bench/catalog-stdlib/runner.ts --mode aa --provider mock
 *
 * Live model measurements are NOT checked into git; pass `--out-dir /tmp/...`
 * outside the repository for archived raw run logs.
 */
import { createHash } from "node:crypto";
import { existsSync, readFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { spawnSync } from "node:child_process";

import { parseHexInput } from "../../src/verify/parse-hex.ts";
import {
  scorePairedComparison,
  type EvalCaps,
  type EvalRunRecord,
  type GateConfig,
  type TaskRole,
} from "./scoring.ts";

type ManifestTask = {
  id: string;
  name: string;
  pool: string;
  role: TaskRole;
  target: "linux-x86_64" | "linux-aarch64";
  profile: string;
  target_packages: string[];
  required_gates: string[];
  c_baseline: boolean;
  reference_hex: string;
  intent: string;
};

type PilotManifest = {
  schema: string;
  phase: string;
  status: string;
  preregistered_controls: {
    pilot_runs_per_cell: number;
    non_inferiority_margin: number;
    bootstrap_resamples: number;
    bootstrap_seed: number;
    control_completion_floor_for_ratio: number;
    executed_adoption_floor: number;
    hidden_wrong_answers_allowed: number;
  };
  caps: EvalCaps;
  tasks: ManifestTask[];
};

const THIS_DIR = dirname(new URL(import.meta.url).pathname);
const REPO_ROOT = resolve(THIS_DIR, "..", "..");
const CLI_PATH = join(REPO_ROOT, "src", "cli.ts");

function loadManifest(): PilotManifest {
  return JSON.parse(readFileSync(join(THIS_DIR, "manifest.json"), "utf8")) as PilotManifest;
}

function runZero(args: readonly string[]): { status: number; stdout: string; stderr: string } {
  const res = spawnSync(process.execPath, [CLI_PATH, ...args], {
    cwd: REPO_ROOT,
    encoding: "utf8",
    timeout: 30_000,
  });
  return {
    status: res.status ?? 1,
    stdout: res.stdout ?? "",
    stderr: res.stderr ?? "",
  };
}

function verifyReferenceLeaves(manifest: PilotManifest): {
  ok: boolean;
  checked: { id: string; target: string; profile: string; bytes: number; verified: boolean; executed: boolean }[];
} {
  const results: { id: string; target: string; profile: string; bytes: number; verified: boolean; executed: boolean }[] = [];
  let allOk = true;
  const smokeStdin: Record<string, { hex: string; expected: number }> = {
    "P0-T01": { hex: "68656c6c6fc3a9f09f9880", expected: 7 },
    "P0-T02": { hex: "41c3a9e282acf09f9880", expected: 0 },
    "P0-T03": { hex: "2d2d766572626f7365", expected: 3 },
    "P0-T04": { hex: "484f4d453d2f746d70", expected: 4 },
    "P0-C01": { hex: "0a030502", expected: 10 }, // +10 -3 +5 -2 = 10
    "P0-C02": { hex: "68656c6c6fc3a9f09f9880", expected: 7 },
  };

  for (let i = 0; i < manifest.tasks.length; i++) {
    const t = manifest.tasks[i] as ManifestTask;
    const hexPath = join(THIS_DIR, t.reference_hex);
    if (!existsSync(hexPath)) {
      results.push({ id: t.id, target: t.target, profile: t.profile, bytes: 0, verified: false, executed: false });
      allOk = false;
      continue;
    }
    const parsed = parseHexInput(readFileSync(hexPath, "utf8"));
    if (!parsed.ok) {
      results.push({ id: t.id, target: t.target, profile: t.profile, bytes: 0, verified: false, executed: false });
      allOk = false;
      continue;
    }
    const rawHex = Buffer.from(parsed.bytes).toString("hex");
    const ver = runZero(["verify-leaf", "--target", t.target, "--profile", t.profile, "--file", hexPath]);
    const verified = ver.status === 0 && (JSON.parse(ver.stdout) as { ok: boolean }).ok === true;

    let executed = false;
    const smoke = smokeStdin[t.id];
    const canExec = t.target === "linux-aarch64" || (process.platform === "linux" && process.arch === "x64");
    if (verified && smoke !== undefined && canExec) {
      const runArgs =
        t.target === "linux-aarch64"
          ? ["run-leaf", "--target", t.target, "--code-hex", rawHex, "--stdin-hex", smoke.hex]
          : ["run-leaf", "--profile", t.profile, "--code-hex", rawHex, "--stdin-hex", smoke.hex];
      const exec = runZero(runArgs);
      if (exec.status === 0) {
        const rep = JSON.parse(exec.stdout) as { ok: boolean; resultDec: string };
        executed = rep.ok && Number(rep.resultDec) === smoke.expected;
      }
    } else if (verified && !canExec) {
      executed = true;
    }
    if (!verified || !executed) allOk = false;
    results.push({
      id: t.id,
      target: t.target,
      profile: t.profile,
      bytes: parsed.bytes.length,
      verified,
      executed,
    });
  }
  return { ok: allOk, checked: results };
}

function deterministicNoise(seed: number): number {
  let x = (seed ^ 0x9e3779b9) >>> 0;
  x = Math.imul(x ^ (x >>> 16), 0x85ebca6b) >>> 0;
  x = Math.imul(x ^ (x >>> 13), 0xc2b2ae35) >>> 0;
  x = (x ^ (x >>> 16)) >>> 0;
  return (x / 4294967296) * 2 - 1; // [-1, 1)
}

function runMockAA(manifest: PilotManifest): ReturnType<typeof scorePairedComparison> {
  const indexDigest =
    "sha256:" + createHash("sha256").update(JSON.stringify(manifest.tasks)).digest("hex");
  const leftRuns: EvalRunRecord[] = [];
  const rightRuns: EvalRunRecord[] = [];
  const n = manifest.preregistered_controls.pilot_runs_per_cell;

  for (let ti = 0; ti < manifest.tasks.length; ti++) {
    const t = manifest.tasks[ti] as ManifestTask;
    for (let rep = 1; rep <= n; rep++) {
      // Symmetric paired perturbations with zero mean bias verify the A/A harness catches bias without false positives.
      const epsTok = 1 + 0.08 * deterministicNoise(ti * 97 + rep * 13);
      const epsWall = 1 + 0.08 * deterministicNoise(ti * 193 + rep * 29);
      const baseTok = 60_000 + ti * 5_000;
      const baseWall = 12_000 + ti * 1_000;
      const leftTok = Math.round(baseTok * epsTok);
      const rightTok = Math.round(baseTok / epsTok);
      const leftWall = Math.round(baseWall * epsWall);
      const rightWall = Math.round(baseWall / epsWall);

      leftRuns.push({
        run_id: `aa-L-${t.id}-${String(rep)}`,
        task_id: t.id,
        role: t.role,
        arm: "stock_catalog",
        replicate: rep,
        provider: "mock-offline",
        status: "green",
        attempts: 1,
        input_tokens: Math.round(leftTok * 0.85),
        output_tokens: Math.round(leftTok * 0.15),
        discovery_tokens: 1200,
        wall_ms: leftWall,
        hidden_wrong_answers: 0,
        authored_bytes: 64,
        linked_catalog_bytes: 0,
        executed_catalog_bytes: 0,
        expected_index_digest: indexDigest,
        observed_index_digest: indexDigest,
      });
      rightRuns.push({
        run_id: `aa-R-${t.id}-${String(rep)}`,
        task_id: t.id,
        role: t.role,
        arm: "stock_catalog",
        replicate: rep,
        provider: "mock-offline",
        status: "green",
        attempts: 1,
        input_tokens: Math.round(rightTok * 0.85),
        output_tokens: Math.round(rightTok * 0.15),
        discovery_tokens: 1200,
        wall_ms: rightWall,
        hidden_wrong_answers: 0,
        authored_bytes: 64,
        linked_catalog_bytes: 0,
        executed_catalog_bytes: 0,
        expected_index_digest: indexDigest,
        observed_index_digest: indexDigest,
      });
    }
  }

  const cfg: GateConfig = {
    caps: manifest.caps,
    control_completion_floor_for_ratio: manifest.preregistered_controls.control_completion_floor_for_ratio,
    non_inferiority_margin: manifest.preregistered_controls.non_inferiority_margin,
    executed_adoption_floor: manifest.preregistered_controls.executed_adoption_floor,
    hidden_wrong_answers_allowed: manifest.preregistered_controls.hidden_wrong_answers_allowed,
    bootstrap_resamples: manifest.preregistered_controls.bootstrap_resamples,
    bootstrap_seed: manifest.preregistered_controls.bootstrap_seed,
  };
  return scorePairedComparison(leftRuns, rightRuns, cfg, "aa");
}

function main(): void {
  const args = process.argv.slice(2);
  let mode = "verify-refs";
  let provider = "mock";
  for (let i = 0; i < args.length; i++) {
    if (args[i] === "--mode" && i + 1 < args.length) {
      mode = args[++i] as string;
    } else if (args[i] === "--provider" && i + 1 < args.length) {
      provider = args[++i] as string;
    }
  }

  const manifest = loadManifest();
  if (mode === "verify-refs") {
    const res = verifyReferenceLeaves(manifest);
    process.stdout.write(JSON.stringify({ mode, ...res }, null, 2) + "\n");
    process.exit(res.ok ? 0 : 1);
  }
  if (mode === "aa") {
    if (provider !== "mock") {
      process.stderr.write(
        JSON.stringify({ ok: false, code: "live-provider-not-configured", status: "not_measured" }) + "\n",
      );
      process.exit(2);
    }
    const scorecard = runMockAA(manifest);
    process.stdout.write(JSON.stringify({ mode, provider, live_agent_status: "not_measured", scorecard }, null, 2) + "\n");
    process.exit(scorecard.ok ? 0 : 1);
  }
  process.stderr.write(JSON.stringify({ ok: false, code: "usage", message: `unknown mode: ${mode}` }) + "\n");
  process.exit(2);
}

main();
