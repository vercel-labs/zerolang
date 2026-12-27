/**
 * Preregistered Apps Gate v1 (`zerolang-apps-gate-v1`) scoring harness.
 *
 * Enforces strict 4-class byte accounting (`authored_core_bytes`, `catalog_bytes`,
 * `template_bytes`, `shader_bytes`), deterministic headless replay v2 agreement,
 * non-blank animated output verification, frame-pacing/audio-underrun/startup ceilings,
 * and full-attempt charging (never scoring survivors alone).
 *
 * Strictly isolated under `src/xplat/` and statically typed for `scriptc --strict`.
 */
import { createHash } from "node:crypto";

export const APPS_GATE_SCHEMA = "zerolang-apps-gate-v1";

export const APPS_GATE_THRESHOLDS = {
  MAX_STARTUP_MS: 250,
  MAX_P99_FRAME_JITTER_MS: 4.0,
  MAX_DROPPED_FRAMES_PER_1000: 1,
  MAX_AUDIO_UNDERRUNS: 0,
  MIN_ANIMATED_FRAMES: 2,
  MIN_DISTINCT_FRAME_DIGESTS: 2,
} as const;

export type FourClassByteAccounting = {
  readonly authored_core_bytes: number;
  readonly catalog_bytes: number;
  readonly template_bytes: number;
  readonly shader_bytes: number;
};

export type AppGateTrialRecord = {
  readonly app_id: string;
  readonly target: string;
  readonly verified: boolean;
  readonly allow_unverified_shaders: boolean;
  readonly total_attempts: number;
  readonly passed_attempts: number;
  readonly failed_attempts: number;
  readonly bytes: FourClassByteAccounting;
  readonly frames_rendered: number;
  readonly non_blank_frames: number;
  readonly distinct_frame_digests: number;
  readonly replay_digest_matched: boolean;
  readonly startup_ms: number;
  readonly p99_frame_jitter_ms: number;
  readonly dropped_frames_per_1000: number;
  readonly audio_underruns: number;
};

export type AppsGateDataset = {
  readonly schema: typeof APPS_GATE_SCHEMA;
  readonly manifest_sha256: string;
  readonly trials: readonly AppGateTrialRecord[];
};

export type AppsGateFailure = {
  readonly app_id: string;
  readonly code: string;
  readonly message: string;
};

export type AppsGateScoreReport = {
  readonly schema: typeof APPS_GATE_SCHEMA;
  readonly ok: boolean;
  readonly trials_evaluated: number;
  readonly total_attempts_charged: number;
  readonly pass_rate: number;
  readonly total_bytes: FourClassByteAccounting;
  readonly failures: readonly AppsGateFailure[];
  readonly report_sha256: string;
};

function isNonNegInt(n: number): boolean {
  return Number.isSafeInteger(n) && n >= 0;
}

function isNonNegFinite(n: number): boolean {
  return Number.isFinite(n) && n >= 0;
}

/**
 * Scores a preregistered Apps Gate v1 dataset fail-closed.
 * Any missing 4-class accounting, uncharged attempt, unverified core, blank/static frame,
 * replay mismatch, unauthorized shader byte, or performance/audio regression fails the gate.
 */
export function scoreAppsGate(dataset: AppsGateDataset): AppsGateScoreReport {
  const failures: AppsGateFailure[] = [];

  if (dataset.schema !== APPS_GATE_SCHEMA) {
    failures.push({ app_id: "<dataset>", code: "gate-bad-schema", message: `expected ${APPS_GATE_SCHEMA}` });
  }
  if (!/^sha256:[0-9a-f]{64}$/.test(dataset.manifest_sha256)) {
    failures.push({ app_id: "<dataset>", code: "gate-bad-manifest-digest", message: "invalid manifest_sha256" });
  }
  if (dataset.trials.length === 0) {
    failures.push({ app_id: "<dataset>", code: "gate-empty-trials", message: "dataset must contain at least one trial" });
  }

  let totalAttempts = 0;
  let totalPassed = 0;
  let sumAuthored = 0;
  let sumCatalog = 0;
  let sumTemplate = 0;
  let sumShader = 0;

  for (let i = 0; i < dataset.trials.length; i++) {
    const t = dataset.trials[i]!;
    const id = t.app_id.length > 0 ? t.app_id : `trial[${String(i)}]`;

    if (!t.verified) {
      failures.push({ app_id: id, code: "gate-unverified-core", message: "interactive app core must pass static verification" });
    }
    if (
      !isNonNegInt(t.total_attempts) ||
      !isNonNegInt(t.passed_attempts) ||
      !isNonNegInt(t.failed_attempts) ||
      t.total_attempts < 1 ||
      t.passed_attempts + t.failed_attempts !== t.total_attempts
    ) {
      failures.push({
        app_id: id,
        code: "gate-attempts-uncharged",
        message: "passed_attempts + failed_attempts must equal total_attempts (>= 1)",
      });
    } else {
      totalAttempts += t.total_attempts;
      totalPassed += t.passed_attempts;
    }

    const b = t.bytes;
    if (
      !isNonNegInt(b.authored_core_bytes) ||
      !isNonNegInt(b.catalog_bytes) ||
      !isNonNegInt(b.template_bytes) ||
      !isNonNegInt(b.shader_bytes) ||
      b.authored_core_bytes + b.catalog_bytes === 0
    ) {
      failures.push({
        app_id: id,
        code: "gate-invalid-byte-accounting",
        message: "all 4 byte classes must be non-negative integers with non-zero core+catalog bytes",
      });
    } else {
      sumAuthored += b.authored_core_bytes;
      sumCatalog += b.catalog_bytes;
      sumTemplate += b.template_bytes;
      sumShader += b.shader_bytes;
      if (b.shader_bytes > 0 && !t.allow_unverified_shaders) {
        failures.push({
          app_id: id,
          code: "gate-unauthorized-shader-bytes",
          message: "non-zero shader_bytes requires allow_unverified_shaders=true",
        });
      }
    }

    if (!isNonNegInt(t.frames_rendered) || t.frames_rendered < APPS_GATE_THRESHOLDS.MIN_ANIMATED_FRAMES) {
      failures.push({
        app_id: id,
        code: "gate-insufficient-frames",
        message: `rendered ${String(t.frames_rendered)} frames (< ${String(APPS_GATE_THRESHOLDS.MIN_ANIMATED_FRAMES)})`,
      });
    }
    if (!isNonNegInt(t.non_blank_frames) || t.non_blank_frames < t.frames_rendered) {
      failures.push({
        app_id: id,
        code: "gate-blank-frame",
        message: `blank frames detected (${String(t.non_blank_frames)}/${String(t.frames_rendered)} non-blank)`,
      });
    }
    if (!isNonNegInt(t.distinct_frame_digests) || t.distinct_frame_digests < APPS_GATE_THRESHOLDS.MIN_DISTINCT_FRAME_DIGESTS) {
      failures.push({
        app_id: id,
        code: "gate-static-frames",
        message: `frames did not animate (${String(t.distinct_frame_digests)} distinct digests)`,
      });
    }
    if (!t.replay_digest_matched) {
      failures.push({
        app_id: id,
        code: "gate-replay-mismatch",
        message: "headless replay v2 digest did not match live transcript",
      });
    }
    if (!isNonNegFinite(t.startup_ms) || t.startup_ms > APPS_GATE_THRESHOLDS.MAX_STARTUP_MS) {
      failures.push({
        app_id: id,
        code: "gate-startup-regression",
        message: `startup_ms ${String(t.startup_ms)} exceeds ${String(APPS_GATE_THRESHOLDS.MAX_STARTUP_MS)} ms`,
      });
    }
    if (!isNonNegFinite(t.p99_frame_jitter_ms) || t.p99_frame_jitter_ms > APPS_GATE_THRESHOLDS.MAX_P99_FRAME_JITTER_MS) {
      failures.push({
        app_id: id,
        code: "gate-frame-jitter-regression",
        message: `p99_frame_jitter_ms ${String(t.p99_frame_jitter_ms)} exceeds ${String(APPS_GATE_THRESHOLDS.MAX_P99_FRAME_JITTER_MS)} ms`,
      });
    }
    if (!isNonNegFinite(t.dropped_frames_per_1000) || t.dropped_frames_per_1000 > APPS_GATE_THRESHOLDS.MAX_DROPPED_FRAMES_PER_1000) {
      failures.push({
        app_id: id,
        code: "gate-dropped-frames-regression",
        message: `dropped_frames_per_1000 ${String(t.dropped_frames_per_1000)} exceeds ${String(APPS_GATE_THRESHOLDS.MAX_DROPPED_FRAMES_PER_1000)}`,
      });
    }
    if (!isNonNegInt(t.audio_underruns) || t.audio_underruns > APPS_GATE_THRESHOLDS.MAX_AUDIO_UNDERRUNS) {
      failures.push({
        app_id: id,
        code: "gate-audio-underrun",
        message: `audio_underruns ${String(t.audio_underruns)} exceeds ${String(APPS_GATE_THRESHOLDS.MAX_AUDIO_UNDERRUNS)}`,
      });
    }
  }

  const totalBytes: FourClassByteAccounting = {
    authored_core_bytes: sumAuthored,
    catalog_bytes: sumCatalog,
    template_bytes: sumTemplate,
    shader_bytes: sumShader,
  };
  const passRate = totalAttempts > 0 ? totalPassed / totalAttempts : 0;
  const ok = failures.length === 0 && totalPassed > 0;
  const digestPayload = JSON.stringify({
    schema: APPS_GATE_SCHEMA,
    ok,
    trials_evaluated: dataset.trials.length,
    total_attempts_charged: totalAttempts,
    pass_rate: passRate,
    total_bytes: totalBytes,
    failures,
  });
  const reportSha = "sha256:" + createHash("sha256").update(digestPayload).digest("hex");

  return {
    schema: APPS_GATE_SCHEMA,
    ok,
    trials_evaluated: dataset.trials.length,
    total_attempts_charged: totalAttempts,
    pass_rate: passRate,
    total_bytes: totalBytes,
    failures,
    report_sha256: reportSha,
  };
}
