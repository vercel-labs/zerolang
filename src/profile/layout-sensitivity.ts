/**
 * Code-layout sensitivity diagnostic for `zero profile --layout-check`.
 *
 * Measures timing sensitivity of an unmodified routine across multiple entry code
 * alignments/offsets (e.g. 0, 16, 32, 48, 64, 96, 128, 192 bytes within an RX page)
 * using either:
 *   - Live isolated leaf sweeps via `guest-exec --code-va` (placing exact unmodified author
 *     bytes at shifted RX offsets with interleaved rounds — zero NOP insertion or rewriting), OR
 *   - Offline analysis of recorded per-offset timing samples (`zero-layout-samples-v1` JSON).
 *
 * Reports per-offset medians, variance, stddev, CV%, cross-offset spread, signal-to-noise
 * ratio, `"N× faster"` speedup between fastest and slowest layouts, and a verdict
 * (`layout-sensitive`, `layout-stable`, or `noisy-host`).
 */
import { asArr, asObj, asSafeInt, asString, objGet, parseJson, type JsonValue } from "../catalog/json.ts";
import { DEFAULT_LIMITS, isArm64EmuBackend, runGuest, type GuestLimits } from "../host/guest-exec.ts";

export const LAYOUT_REPORT_SCHEMA = "zero-layout-sensitivity-v1";
export const LAYOUT_SAMPLES_JSON_SCHEMA = "zero-layout-samples-v1";
export const MAX_LAYOUT_FILE_BYTES = 4 * 1024 * 1024;
export const MAX_LAYOUT_OFFSETS = 32;
export const MAX_SAMPLES_PER_OFFSET = 10_000;
export const MAX_TOTAL_LAYOUT_SAMPLES = 100_000;
export const MAX_SAMPLE_NS = 1e15;
export const MAX_LAYOUT_LIVE_RUNS = 256;
export const DEFAULT_LAYOUT_OFFSETS: readonly number[] = [0, 16, 32, 48, 64, 96, 128, 192];
export const DEFAULT_LAYOUT_REPEATS = 5;
export const MAX_LAYOUT_REPEATS = 64;
export const DEFAULT_THRESHOLD_PCT = 5;
export const LAYOUT_SWEEP_BASE_VA = 0x10000;

export type LayoutOffsetGroup = {
  readonly offset: number;
  readonly samples_ns: number[];
};

export type LayoutOffsetStats = {
  readonly offset: number;
  readonly offset_hex: string;
  readonly alignment_mod_64: number;
  readonly alignment_mod_4096: number;
  readonly count: number;
  readonly min_ns: number;
  readonly median_ns: number;
  readonly mean_ns: number;
  readonly p95_ns: number;
  readonly max_ns: number;
  readonly stddev_ns: number;
  readonly cv_permille: number;
};

export type LayoutDiagnosis = "layout-sensitive" | "layout-stable" | "noisy-host";

export type LayoutSensitivityReport = {
  readonly schema: typeof LAYOUT_REPORT_SCHEMA;
  readonly ok: true;
  readonly code: "layout-checked";
  readonly mode: "samples" | "live-leaf";
  readonly offset_count: number;
  readonly total_samples: number;
  readonly threshold_permille: number;
  readonly fastest_offset: number;
  readonly fastest_median_ns: number;
  readonly slowest_offset: number;
  readonly slowest_median_ns: number;
  readonly spread_permille: number;
  readonly speedup_label: string;
  readonly between_offset_variance_ns2: number;
  readonly between_offset_stddev_ns: number;
  readonly between_offset_cv_permille: number;
  readonly within_offset_median_cv_permille: number;
  readonly signal_to_noise_permille: number;
  readonly layout_sensitive: boolean;
  readonly diagnosis: LayoutDiagnosis;
  readonly offsets: LayoutOffsetStats[];
};

export type LayoutParseResult =
  | { readonly ok: true; readonly groups: LayoutOffsetGroup[] }
  | { readonly ok: false; readonly code: "layout-invalid" | "layout-empty"; readonly message: string };

export type LayoutOffsetsParseResult =
  | { readonly ok: true; readonly offsets: number[] }
  | { readonly ok: false; readonly message: string };

export type LayoutAnalyzeOptions = {
  readonly mode: "samples" | "live-leaf";
  readonly thresholdPct?: number;
};

export type LeafLayoutSweepOptions = {
  readonly offsets: readonly number[];
  readonly repeats: number;
  readonly thresholdPct?: number;
  readonly targetArch?: string;
  readonly requireNamespaces?: boolean;
  readonly limits?: GuestLimits;
};

export type LeafLayoutSweepResult =
  | LayoutSensitivityReport
  | {
      readonly ok: false;
      readonly code:
        | "layout-guest-failed"
        | "layout-result-mismatch"
        | "layout-invalid"
        | "layout-emulator-unsupported";
      readonly message: string;
      readonly offset?: number;
    };

function roundTo(val: number, decimals: number): number {
  const factor = Math.pow(10, decimals);
  return Math.round(val * factor) / factor;
}

function asPositiveFiniteNum(val: JsonValue | null): number | null {
  if (val === null || val.kind !== "num") return null;
  return Number.isFinite(val.value) && val.value > 0 && val.value <= MAX_SAMPLE_NS ? val.value : null;
}

/**
 * Parses a comma-separated list of alignment offsets (decimal or `0x` hex).
 * Requires at least 2 distinct offsets, each non-negative, 4-byte aligned (arm64-safe),
 * strictly below 4096 (single-page alignment sweep), and at most `MAX_LAYOUT_OFFSETS`.
 */
export function parseLayoutOffsets(text: string): LayoutOffsetsParseResult {
  if (text.length > 1024) {
    return { ok: false, message: "layout offsets string exceeds 1024 character limit" };
  }
  const parts = text.split(",");
  const offsets: number[] = [];
  const seen = new Set<number>();
  for (let i = 0; i < parts.length; i++) {
    const raw = (parts[i] as string).trim();
    if (raw.length === 0) continue;
    let val: number;
    if (/^0x[0-9a-fA-F]{1,4}$/.test(raw)) {
      val = parseInt(raw.slice(2), 16);
    } else if (/^[0-9]{1,5}$/.test(raw)) {
      val = Number(raw);
    } else {
      return { ok: false, message: `invalid offset "${raw}" (expected non-negative integer or 0x hex)` };
    }
    if (!Number.isSafeInteger(val) || val < 0 || val >= 4096) {
      return { ok: false, message: `offset ${String(val)} out of range [0, 4092]` };
    }
    if (val % 4 !== 0) {
      return { ok: false, message: `offset ${String(val)} must be a multiple of 4 bytes` };
    }
    if (!seen.has(val)) {
      seen.add(val);
      offsets.push(val);
    }
  }
  if (offsets.length < 2) {
    return { ok: false, message: "layout check requires at least 2 distinct offsets" };
  }
  if (offsets.length > MAX_LAYOUT_OFFSETS) {
    return { ok: false, message: `layout check supports at most ${String(MAX_LAYOUT_OFFSETS)} offsets` };
  }
  offsets.sort((a, b) => a - b);
  return { ok: true, offsets };
}

/**
 * Parses a `zero-layout-samples-v1` JSON document using the statically compiled JSON parser.
 */
export function parseLayoutSamplesJson(text: string): LayoutParseResult {
  if (text.length > MAX_LAYOUT_FILE_BYTES) {
    return {
      ok: false,
      code: "layout-invalid",
      message: `layout samples JSON exceeds ${String(MAX_LAYOUT_FILE_BYTES)} bytes`,
    };
  }
  const parsed = parseJson(text);
  if (parsed.ok === false) {
    return { ok: false, code: "layout-invalid", message: "invalid layout samples JSON: " + parsed.message };
  }
  const root = asObj(parsed.value);
  if (root === null) {
    return { ok: false, code: "layout-invalid", message: "layout samples JSON must be an object" };
  }
  if (asString(objGet(root, "schema")) !== LAYOUT_SAMPLES_JSON_SCHEMA) {
    return {
      ok: false,
      code: "layout-invalid",
      message: `layout samples schema must be "${LAYOUT_SAMPLES_JSON_SCHEMA}"`,
    };
  }
  const rawOffsets = asArr(objGet(root, "offsets"));
  if (rawOffsets === null || rawOffsets.length === 0) {
    return { ok: false, code: "layout-empty", message: "layout samples JSON contains no offset groups" };
  }
  if (rawOffsets.length < 2) {
    return { ok: false, code: "layout-invalid", message: "layout sensitivity check requires at least 2 distinct offsets" };
  }
  if (rawOffsets.length > MAX_LAYOUT_OFFSETS) {
    return { ok: false, code: "layout-invalid", message: `layout samples exceeds ${String(MAX_LAYOUT_OFFSETS)} offsets` };
  }

  const groups: LayoutOffsetGroup[] = [];
  const seenOffsets = new Set<number>();
  let totalSampleCount = 0;
  for (let i = 0; i < rawOffsets.length; i++) {
    const entry = asObj(rawOffsets[i] ?? null);
    if (entry === null) {
      return { ok: false, code: "layout-invalid", message: `offsets[${String(i)}] must be an object` };
    }
    const offset = asSafeInt(objGet(entry, "offset"));
    if (offset === null || offset < 0 || offset > 0x1000000) {
      return { ok: false, code: "layout-invalid", message: `offsets[${String(i)}].offset must be a non-negative integer` };
    }
    if (seenOffsets.has(offset)) {
      return { ok: false, code: "layout-invalid", message: `duplicate offset ${String(offset)}` };
    }
    seenOffsets.add(offset);

    const rawSamples = asArr(objGet(entry, "samples_ns"));
    if (rawSamples === null || rawSamples.length === 0) {
      return { ok: false, code: "layout-invalid", message: `offsets[${String(i)}].samples_ns must be a non-empty array` };
    }
    if (rawSamples.length > MAX_SAMPLES_PER_OFFSET) {
      return {
        ok: false,
        code: "layout-invalid",
        message: `offsets[${String(i)}].samples_ns exceeds ${String(MAX_SAMPLES_PER_OFFSET)} samples`,
      };
    }
    totalSampleCount += rawSamples.length;
    if (totalSampleCount > MAX_TOTAL_LAYOUT_SAMPLES) {
      return {
        ok: false,
        code: "layout-invalid",
        message: `layout samples exceeds total cap of ${String(MAX_TOTAL_LAYOUT_SAMPLES)} samples`,
      };
    }
    const samples: number[] = [];
    for (let j = 0; j < rawSamples.length; j++) {
      const v = asPositiveFiniteNum(rawSamples[j] ?? null);
      if (v === null) {
        return {
          ok: false,
          code: "layout-invalid",
          message: `offsets[${String(i)}].samples_ns[${String(j)}] must be a positive finite number`,
        };
      }
      samples.push(v);
    }
    groups.push({ offset, samples_ns: samples });
  }
  return { ok: true, groups };
}

function medianOfSorted(sorted: readonly number[]): number {
  const n = sorted.length;
  if (n === 0) return 0;
  const mid = Math.floor(n / 2);
  if (n % 2 === 1) return sorted[mid] as number;
  return ((sorted[mid - 1] as number) + (sorted[mid] as number)) / 2;
}

function p95OfSorted(sorted: readonly number[]): number {
  const n = sorted.length;
  if (n === 0) return 0;
  const idx = Math.min(n - 1, Math.floor((n - 1) * 0.95));
  return sorted[idx] as number;
}

function sampleVariance(vals: readonly number[], mean: number): number {
  if (vals.length < 2) return 0;
  let sumSq = 0;
  for (let i = 0; i < vals.length; i++) {
    const d = (vals[i] as number) - mean;
    sumSq += d * d;
  }
  return sumSq / (vals.length - 1);
}

/**
 * Computes per-offset and cross-offset layout sensitivity statistics and diagnosis.
 */
export function analyzeLayoutSamples(
  rawGroups: readonly LayoutOffsetGroup[],
  options: LayoutAnalyzeOptions,
): LayoutSensitivityReport {
  const thresholdPct =
    options.thresholdPct !== undefined && Number.isFinite(options.thresholdPct) && options.thresholdPct > 0
      ? options.thresholdPct
      : DEFAULT_THRESHOLD_PCT;
  const thresholdPermille = Math.round(thresholdPct * 10);

  const sortedGroups = rawGroups.slice().sort((a, b) => a.offset - b.offset);
  const offsetStats: LayoutOffsetStats[] = [];
  const medians: number[] = [];
  const withinCvs: number[] = [];
  let totalSamples = 0;

  for (let i = 0; i < sortedGroups.length; i++) {
    const g = sortedGroups[i] as LayoutOffsetGroup;
    const s = g.samples_ns.slice().sort((a, b) => a - b);
    totalSamples += s.length;
    let sum = 0;
    for (let j = 0; j < s.length; j++) sum += s[j] as number;
    const mean = sum / s.length;
    const med = medianOfSorted(s);
    const p95 = p95OfSorted(s);
    const variance = sampleVariance(s, mean);
    const stddev = Math.sqrt(variance);
    const cvPermille = mean > 0 ? Math.round((stddev / mean) * 1000) : 0;

    medians.push(med);
    withinCvs.push(cvPermille);
    offsetStats.push({
      offset: g.offset,
      offset_hex: "0x" + g.offset.toString(16).padStart(4, "0"),
      alignment_mod_64: g.offset % 64,
      alignment_mod_4096: g.offset % 4096,
      count: s.length,
      min_ns: roundTo(s[0] as number, 2),
      median_ns: roundTo(med, 2),
      mean_ns: roundTo(mean, 2),
      p95_ns: roundTo(p95, 2),
      max_ns: roundTo(s[s.length - 1] as number, 2),
      stddev_ns: roundTo(stddev, 2),
      cv_permille: cvPermille,
    });
  }

  let fastestIdx = 0;
  let slowestIdx = 0;
  let medSum = 0;
  for (let i = 0; i < medians.length; i++) {
    const m = medians[i] as number;
    medSum += m;
    if (m < (medians[fastestIdx] as number)) fastestIdx = i;
    if (m > (medians[slowestIdx] as number)) slowestIdx = i;
  }

  const fastestMed = medians[fastestIdx] as number;
  const slowestMed = medians[slowestIdx] as number;
  const fastestOffset = (offsetStats[fastestIdx] as LayoutOffsetStats).offset;
  const slowestOffset = (offsetStats[slowestIdx] as LayoutOffsetStats).offset;

  const spreadPermille = fastestMed > 0 ? Math.round(((slowestMed - fastestMed) * 1000) / fastestMed) : 0;
  const speedup = fastestMed > 0 ? slowestMed / fastestMed : 1;
  const speedupLabel = roundTo(speedup, 2).toFixed(2) + "× faster";

  const medMean = medSum / medians.length;
  const betweenVar = sampleVariance(medians, medMean);
  const betweenStd = Math.sqrt(betweenVar);
  const betweenCvPermille = medMean > 0 ? Math.round((betweenStd / medMean) * 1000) : 0;

  const sortedWithinCvs = withinCvs.slice().sort((a, b) => a - b);
  const withinMedianCvPermille = Math.round(medianOfSorted(sortedWithinCvs));
  const denom = withinMedianCvPermille > 0 ? withinMedianCvPermille : 1;
  const snrPermille = Math.round((betweenCvPermille * 1000) / denom);

  let diagnosis: LayoutDiagnosis;
  if (withinMedianCvPermille >= thresholdPermille && withinMedianCvPermille >= spreadPermille) {
    diagnosis = "noisy-host";
  } else if (spreadPermille >= thresholdPermille) {
    diagnosis = "layout-sensitive";
  } else {
    diagnosis = "layout-stable";
  }

  return {
    schema: LAYOUT_REPORT_SCHEMA,
    ok: true,
    code: "layout-checked",
    mode: options.mode,
    offset_count: offsetStats.length,
    total_samples: totalSamples,
    threshold_permille: thresholdPermille,
    fastest_offset: fastestOffset,
    fastest_median_ns: roundTo(fastestMed, 2),
    slowest_offset: slowestOffset,
    slowest_median_ns: roundTo(slowestMed, 2),
    spread_permille: spreadPermille,
    speedup_label: speedupLabel,
    between_offset_variance_ns2: roundTo(betweenVar, 2),
    between_offset_stddev_ns: roundTo(betweenStd, 2),
    between_offset_cv_permille: betweenCvPermille,
    within_offset_median_cv_permille: withinMedianCvPermille,
    signal_to_noise_permille: snrPermille,
    layout_sensitive: diagnosis === "layout-sensitive",
    diagnosis,
    offsets: offsetStats,
  };
}

/**
 * Runs an unmodified leaf routine across each requested alignment offset via `guest-exec --code-va`
 * using interleaved rounds to cancel thermal/frequency drift, verifies return-value equivalence
 * across every offset, and reports timing variance and layout sensitivity.
 */
export function runLeafLayoutSweep(
  code: Uint8Array,
  stdin: Uint8Array,
  options: LeafLayoutSweepOptions,
): LeafLayoutSweepResult {
  if (options.offsets.length < 2 || options.offsets.length > MAX_LAYOUT_OFFSETS) {
    return { ok: false, code: "layout-invalid", message: "layout sweep requires 2..32 offsets" };
  }
  if (!Number.isSafeInteger(options.repeats) || options.repeats < 1 || options.repeats > MAX_LAYOUT_REPEATS) {
    return { ok: false, code: "layout-invalid", message: `repeats must be in [1, ${String(MAX_LAYOUT_REPEATS)}]` };
  }
  if (options.offsets.length * options.repeats > MAX_LAYOUT_LIVE_RUNS) {
    return {
      ok: false,
      code: "layout-invalid",
      message: `offsets * repeats (${String(options.offsets.length * options.repeats)}) exceeds live sweep cap of ${String(MAX_LAYOUT_LIVE_RUNS)} runs`,
    };
  }
  if (code.length === 0 || code.length > 65536) {
    return { ok: false, code: "layout-invalid", message: "leaf code must be 1..65536 bytes" };
  }
  if (options.targetArch !== undefined && isArm64EmuBackend(options.targetArch)) {
    return {
      ok: false,
      code: "layout-emulator-unsupported",
      message:
        "live code-layout sensitivity sweeps require native execution; the built-in AArch64 emulator executes at a fixed address and cannot measure hardware layout sensitivity (run on native arm64 Linux or pass recorded timings via --layout-input)",
    };
  }

  const samplesByOffset = new Map<number, number[]>();
  for (let i = 0; i < options.offsets.length; i++) {
    samplesByOffset.set(options.offsets[i] as number, []);
  }

  let expectedReturn: string | null = null;
  const limits = options.limits ?? DEFAULT_LIMITS;

  for (let round = 0; round < options.repeats; round++) {
    for (let k = 0; k < options.offsets.length; k++) {
      // Interleave offset order across rounds so CPU frequency ramp never biases one offset.
      const idx = (round + k) % options.offsets.length;
      const offset = options.offsets[idx] as number;
      const codeVa = LAYOUT_SWEEP_BASE_VA + offset;

      const t0 = performance.now();
      const reply = runGuest({
        code,
        stdin,
        limits,
        trace: false,
        maxSteps: 0,
        unverified: false,
        requireNamespaces: options.requireNamespaces !== false,
        targetArch: options.targetArch,
        codeVa,
      });
      const t1 = performance.now();

      if (reply.error !== "" || !reply.run.ok || reply.run.outcome !== "returned") {
        const detail = reply.error !== "" ? reply.error + ": " + reply.detail : "outcome=" + reply.run.outcome;
        return {
          ok: false,
          code: "layout-guest-failed",
          message: `leaf execution failed at offset 0x${offset.toString(16)}: ${detail}`,
          offset,
        };
      }
      if (expectedReturn === null) {
        expectedReturn = reply.run.result;
      } else if (reply.run.result !== expectedReturn) {
        return {
          ok: false,
          code: "layout-result-mismatch",
          message: `return value diverged at offset 0x${offset.toString(16)}: got ${reply.run.result}, expected ${expectedReturn}`,
          offset,
        };
      }

      // Prefer pure guest wall time (`wallUs * 1000`) when nonzero; fall back to high-res host delta.
      const hostNs = Math.max(1, Math.round((t1 - t0) * 1_000_000));
      const sampleNs = reply.run.wallUs > 0 ? reply.run.wallUs * 1000 : hostNs;
      const list = samplesByOffset.get(offset);
      if (list !== undefined) list.push(sampleNs);
    }
  }

  const groups: LayoutOffsetGroup[] = [];
  for (let i = 0; i < options.offsets.length; i++) {
    const off = options.offsets[i] as number;
    groups.push({ offset: off, samples_ns: samplesByOffset.get(off) ?? [] });
  }
  return analyzeLayoutSamples(groups, { mode: "live-leaf", thresholdPct: options.thresholdPct });
}
