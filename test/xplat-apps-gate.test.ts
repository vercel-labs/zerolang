import { test } from "node:test";
import assert from "node:assert/strict";
import { existsSync, readFileSync } from "node:fs";
import { spawnSync } from "node:child_process";
import { resolve } from "node:path";

import {
  APPS_GATE_SCHEMA,
  scoreAppsGate,
  type AppGateTrialRecord,
  type AppsGateDataset,
} from "../src/xplat/index.ts";

const ROOT = resolve(import.meta.dirname, "..");

function runZero(args: readonly string[]): { status: number; stdout: string; stderr: string } {
  const zeroBin = process.env["ZERO_BIN"];
  const res = zeroBin
    ? spawnSync(zeroBin, args, { cwd: ROOT, encoding: "utf8" })
    : spawnSync(process.execPath, ["src/cli.ts", ...args], { cwd: ROOT, encoding: "utf8" });
  return { status: res.status ?? -1, stdout: res.stdout ?? "", stderr: res.stderr ?? "" };
}

test("skills/zerolang-apps/SKILL.md is discoverable via `zero skills` while existing skills stay intact", () => {
  const appsSkill = resolve(ROOT, "skills/zerolang-apps/SKILL.md");
  const xplatSkill = resolve(ROOT, "skills/zerolang-xplat/SKILL.md");
  const coreSkill = resolve(ROOT, "skills/zerolang/SKILL.md");
  assert.equal(existsSync(appsSkill), true);
  assert.equal(existsSync(xplatSkill), true);
  assert.equal(existsSync(coreSkill), true);

  const md = readFileSync(appsSkill, "utf8");
  assert.match(md, /^---\nname: zerolang-apps\n/);
  assert.ok(md.includes("host-abi-v1"));
  assert.ok(md.includes("host-abi-app-v1"));
  assert.ok(md.includes("zero xplat-app-pack"));
  assert.ok(md.includes("authored_core_bytes"));
  assert.ok(md.includes("shader_bytes"));

  const r = runZero(["skills"]);
  assert.equal(r.status, 0, r.stderr);
  assert.ok(r.stdout.includes("zerolang-apps"), "zero skills must list zerolang-apps");
  assert.ok(r.stdout.includes("zerolang-xplat"), "zero skills must keep zerolang-xplat");
  assert.ok(r.stdout.includes("zerolang"), "zero skills must keep zerolang");
});

test("scoreAppsGate passes valid 4-class control dataset and fails closed on 9 synthetic regressions", () => {
  const validTrial: AppGateTrialRecord = {
    app_id: "demo-synth-v1",
    target: "darwin-aarch64",
    verified: true,
    allow_unverified_shaders: false,
    total_attempts: 2,
    passed_attempts: 1,
    failed_attempts: 1,
    bytes: {
      authored_core_bytes: 1840,
      catalog_bytes: 960,
      template_bytes: 79120,
      shader_bytes: 0,
    },
    frames_rendered: 60,
    non_blank_frames: 60,
    distinct_frame_digests: 60,
    replay_digest_matched: true,
    startup_ms: 82.4,
    p99_frame_jitter_ms: 1.1,
    dropped_frames_per_1000: 0.5,
    audio_underruns: 0,
  };

  const validDataset: AppsGateDataset = {
    schema: APPS_GATE_SCHEMA,
    manifest_sha256: "sha256:" + "a".repeat(64),
    trials: [validTrial],
  };

  const pass = scoreAppsGate(validDataset);
  assert.equal(pass.ok, true, JSON.stringify(pass.failures));
  assert.equal(pass.trials_evaluated, 1);
  assert.equal(pass.total_attempts_charged, 2);
  assert.equal(pass.pass_rate, 0.5);
  assert.deepEqual(pass.total_bytes, validTrial.bytes);
  assert.match(pass.report_sha256, /^sha256:[0-9a-f]{64}$/);

  const regressions: readonly { readonly name: string; readonly mutate: (t: AppGateTrialRecord) => AppGateTrialRecord; readonly code: string }[] = [
    { name: "unverified core", mutate: (t) => ({ ...t, verified: false }), code: "gate-unverified-core" },
    { name: "uncharged retries", mutate: (t) => ({ ...t, total_attempts: 3, passed_attempts: 1, failed_attempts: 1 }), code: "gate-attempts-uncharged" },
    {
      name: "negative byte accounting",
      mutate: (t) => ({ ...t, bytes: { ...t.bytes, catalog_bytes: -1 } }),
      code: "gate-invalid-byte-accounting",
    },
    {
      name: "unauthorized shader bytes",
      mutate: (t) => ({ ...t, allow_unverified_shaders: false, bytes: { ...t.bytes, shader_bytes: 512 } }),
      code: "gate-unauthorized-shader-bytes",
    },
    { name: "blank frame", mutate: (t) => ({ ...t, non_blank_frames: 59 }), code: "gate-blank-frame" },
    { name: "static non-animated frame", mutate: (t) => ({ ...t, distinct_frame_digests: 1 }), code: "gate-static-frames" },
    { name: "replay digest mismatch", mutate: (t) => ({ ...t, replay_digest_matched: false }), code: "gate-replay-mismatch" },
    { name: "p99 jitter regression", mutate: (t) => ({ ...t, p99_frame_jitter_ms: 6.2 }), code: "gate-frame-jitter-regression" },
    { name: "audio underrun", mutate: (t) => ({ ...t, audio_underruns: 1 }), code: "gate-audio-underrun" },
  ];

  for (let i = 0; i < regressions.length; i++) {
    const reg = regressions[i]!;
    const res = scoreAppsGate({ ...validDataset, trials: [reg.mutate(validTrial)] });
    assert.equal(res.ok, false, `regression '${reg.name}' must fail closed`);
    assert.ok(
      res.failures.some((f) => f.code === reg.code),
      `regression '${reg.name}' expected ${reg.code}, got ${JSON.stringify(res.failures)}`,
    );
  }
});
