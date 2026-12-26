/**
 * Parallel worker-thread pool for independent read-only verification tasks (PR 3, 0 B cache).
 *
 * Security & determinism guarantees:
 * - Parent retains a private copy of `app` and checks a SHA-256 of the `SharedArrayBuffer`
 *   before and after worker join to detect any cross-thread mutation.
 * - Finite `Atomics.wait` timeout; every worker registers an `error` handler and is terminated
 *   and `unref()`'d in `finally`.
 * - Deterministic refusal/error fallback: if any worker returns a refusal (`ok === false`),
 *   crashes, times out, overflows its output buffer, or fails the post-join SAB hash check,
 *   all parallel outputs are discarded and the caller replays sequentially over the frozen snapshot.
 * - Default `--jobs 1` everywhere; `--jobs auto` activates only above per-runtime break-even
 *   thresholds so small single-project runs never pay worker startup overhead.
 */
import { createHash } from "node:crypto";
import { availableParallelism } from "node:os";
import { Worker } from "node:worker_threads";

import { asArr, asBool, asObj, asSafeInt, asString, objGet, parseJson } from "../catalog/json.ts";
import { verifyCatalogBundle } from "../catalog/verify.ts";
import type { CallTarget } from "./calls.ts";
import type { AllowedRangeSyscalls } from "./syscalls.ts";
import type { VerifyWorkerData } from "./verify-worker.ts";

export type JobsSpec = number | "auto";

export const MAX_VERIFY_JOBS = 32;
export const DEFAULT_WORKER_TIMEOUT_MS = 60_000;
const PER_WORKER_OUT_CAP_BYTES = 1024 * 1024;
const NODE_AUTO_BREAK_EVEN_ITEMS = 16;
const COMPILED_AUTO_BREAK_EVEN_ITEMS = 4;

const STATUS_RUNNING = 0;
const STATUS_OK = 1;
const STATUS_ERROR = 2;

// `@types/node` types `WorkerOptions.workerData` as `any`; isolate worker construction here.
function spawnVerifyWorker( // scriptc-allow SC6107
  workerUrl: URL,
  workerData: VerifyWorkerData,
  ctrl: Int32Array,
  slotIdx: number,
): Worker {
  const w = new Worker(workerUrl, { workerData });
  w.on("error", () => {
    Atomics.store(ctrl, slotIdx * 2, STATUS_ERROR);
    Atomics.notify(ctrl, slotIdx * 2, 1);
  });
  return w;
}

export function parseJobsFlag(
  raw: string | null,
): { readonly ok: true; readonly jobs: JobsSpec } | { readonly ok: false; readonly message: string } {
  if (raw === null) return { ok: true, jobs: 1 };
  const trimmed = raw.trim();
  if (trimmed === "auto") return { ok: true, jobs: "auto" };
  if (!/^[0-9]+$/.test(trimmed)) {
    return {
      ok: false,
      message: `invalid --jobs "${raw}"; expected "auto" or an integer in 1..${String(MAX_VERIFY_JOBS)}`,
    };
  }
  const n = Number.parseInt(trimmed, 10);
  if (n < 1 || n > MAX_VERIFY_JOBS) {
    return {
      ok: false,
      message: `invalid --jobs "${raw}"; expected "auto" or an integer in 1..${String(MAX_VERIFY_JOBS)}`,
    };
  }
  return { ok: true, jobs: n };
}

/** Resolves the effective worker count, respecting `--jobs 1` default and `--jobs auto` break-even. */
export function resolveWorkerCount(
  jobs: JobsSpec,
  itemCount: number,
  isCompiledBinary: boolean = false,
): number {
  if (itemCount <= 1) return 1;
  if (jobs === 1) return 1;
  const maxCpus = Math.max(1, Math.min(availableParallelism(), MAX_VERIFY_JOBS));
  if (jobs === "auto") {
    const threshold = isCompiledBinary ? COMPILED_AUTO_BREAK_EVEN_ITEMS : NODE_AUTO_BREAK_EVEN_ITEMS;
    if (itemCount < threshold) return 1;
    return Math.min(maxCpus, itemCount, 8);
  }
  return Math.max(1, Math.min(jobs, itemCount, MAX_VERIFY_JOBS));
}

export function sha256Buffer(view: Uint8Array): string {
  return createHash("sha256").update(view).digest("hex");
}

/** Verifies that `inputSab` still matches `expectedPreDigest` byte-for-byte after worker join. */
export function verifySabIntegrity(inputSab: SharedArrayBuffer, expectedPreDigest: string): boolean {
  const postDigest = sha256Buffer(new Uint8Array(inputSab));
  return postDigest === expectedPreDigest;
}

export type ParallelAuthoredRangeInput = {
  readonly rangeId: string;
  readonly fileOffset: number;
  readonly usedLength: number;
  readonly codeVa: number | null;
  readonly allowedSyscalls: AllowedRangeSyscalls | null;
};

export type ParallelRoRegionSlice = {
  readonly vaddr: number;
  readonly fileOffset: number;
  readonly size: number;
};

export type ParallelRangeOutcome = {
  readonly rangeId: string;
  readonly ok: boolean;
  readonly code: string;
  readonly offset: number | null;
  readonly message: string;
  readonly bytes: number;
};

export type ParallelAuthoredResult =
  | {
      readonly ok: true;
      readonly outcomes: readonly ParallelRangeOutcome[];
      readonly workerCount: number;
      readonly mergedDigest: string;
    }
  | {
      readonly ok: false;
      readonly fallbackReason: string;
    };

function serializeAllowedSyscalls(s: AllowedRangeSyscalls | null): string {
  if (s === null) return "null";
  const offs = Array.from(s.offsets).sort((a, b) => a - b);
  const terms = Array.from(s.terminatingOffsets).sort((a, b) => a - b);
  const names: string[] = [];
  for (let i = 0; i < offs.length; i++) {
    const off = offs[i] as number;
    const nm = s.namesByOffset.get(off);
    if (nm !== undefined) {
      names.push("[" + String(off) + "," + JSON.stringify(nm) + "]");
    }
  }
  return (
    '{"offsets":[' + offs.join(",") +
    '],"terminatingOffsets":[' + terms.join(",") +
    '],"names":[' + names.join(",") + "]}"
  );
}

/** Deterministic SHA-256 over merged range verification outcomes for single- vs multi-thread equivalence tests. */
export function mergedRangeOutcomesDigest(outcomes: readonly ParallelRangeOutcome[]): string {
  const h = createHash("sha256");
  h.update("zerolang-parallel-ranges-v1\0");
  for (let i = 0; i < outcomes.length; i++) {
    const o = outcomes[i] as ParallelRangeOutcome;
    h.update(
      o.rangeId + "\0" + (o.ok ? "1" : "0") + "\0" + o.code + "\0" +
      (o.offset === null ? "null" : String(o.offset)) + "\0" +
      String(o.bytes) + "\0" + o.message + "\0",
    );
  }
  return h.digest("hex");
}

/**
 * Verifies independent non-waived authored ranges across `workerCount` worker threads.
 * Returns `{ ok: false, fallbackReason }` on any refusal, crash, timeout, or post-join SAB
 * integrity mismatch so the caller replays deterministically in single-threaded mode.
 */
// Coordinates `node:worker_threads` `Worker` instances (dynamic host objects under scriptc).
export function runParallelAuthoredRanges( // scriptc-allow SC6107
  app: readonly number[],
  target: string,
  abi: string,
  isPie: boolean,
  roRegions: readonly ParallelRoRegionSlice[],
  callTargets: readonly CallTarget[],
  ranges: readonly ParallelAuthoredRangeInput[],
  workerCount: number,
  timeoutMs: number = DEFAULT_WORKER_TIMEOUT_MS,
  mutateSabBeforeCheckForTest?: (sab: SharedArrayBuffer) => void,
): ParallelAuthoredResult {
  if (workerCount <= 1 || ranges.length <= 1) {
    return { ok: false, fallbackReason: "below-worker-threshold" };
  }
  const actualWorkers = Math.min(workerCount, ranges.length, MAX_VERIFY_JOBS);

  // Copy parent's private `app` into `SharedArrayBuffer` and hash BEFORE spawning workers.
  const inputSab = new SharedArrayBuffer(app.length);
  const inputView = new Uint8Array(inputSab);
  for (let i = 0; i < app.length; i++) {
    inputView[i] = app[i] as number;
  }
  const preDigest = sha256Buffer(inputView);

  const ctrlSab = new SharedArrayBuffer(actualWorkers * 2 * 4);
  const ctrl = new Int32Array(ctrlSab);
  const outSab = new SharedArrayBuffer(actualWorkers * PER_WORKER_OUT_CAP_BYTES);

  // Partition ranges round-robin to balance uneven range sizes across workers.
  const buckets: ParallelAuthoredRangeInput[][] = [];
  for (let w = 0; w < actualWorkers; w++) buckets.push([]);
  for (let i = 0; i < ranges.length; i++) {
    (buckets[i % actualWorkers] as ParallelAuthoredRangeInput[]).push(ranges[i] as ParallelAuthoredRangeInput);
  }

  const roParts: string[] = [];
  for (let i = 0; i < roRegions.length; i++) {
    const r = roRegions[i] as ParallelRoRegionSlice;
    roParts.push(
      '{"vaddr":' + String(r.vaddr) + ',"fileOffset":' + String(r.fileOffset) + ',"size":' + String(r.size) + "}",
    );
  }
  const targetParts: string[] = [];
  for (let i = 0; i < callTargets.length; i++) {
    const t = callTargets[i] as CallTarget;
    targetParts.push(
      '{"rangeId":' + JSON.stringify(t.rangeId) +
      ',"entryVa":' + String(t.entryVa) +
      ',"allowedOffsets":' + JSON.stringify(t.allowedOffsets) +
      ',"callees":' + JSON.stringify(t.callees) +
      ',"contract":' + JSON.stringify(t.contract) + "}",
    );
  }
  const sharedPrefix =
    '{"target":' + JSON.stringify(target) +
    ',"abi":' + JSON.stringify(abi) +
    ',"isPie":' + (isPie ? "true" : "false") +
    ',"roRegions":[' + roParts.join(",") +
    '],"callTargets":[' + targetParts.join(",") + '],"ranges":[';

  const workerUrl = new URL("./verify-worker.ts", import.meta.url);
  const workers: Worker[] = [];
  const deadline = Date.now() + timeoutMs;

  try {
    for (let slot = 0; slot < actualWorkers; slot++) {
      const bucket = buckets[slot] as ParallelAuthoredRangeInput[];
      const rangeParts: string[] = [];
      for (let i = 0; i < bucket.length; i++) {
        const rg = bucket[i] as ParallelAuthoredRangeInput;
        rangeParts.push(
          '{"rangeId":' + JSON.stringify(rg.rangeId) +
          ',"fileOffset":' + String(rg.fileOffset) +
          ',"usedLength":' + String(rg.usedLength) +
          ',"codeVa":' + (rg.codeVa === null ? "null" : String(rg.codeVa)) +
          ',"allowedSyscalls":' + serializeAllowedSyscalls(rg.allowedSyscalls) + "}",
        );
      }
      const taskJson = sharedPrefix + rangeParts.join(",") + "]}";
      const workerData: VerifyWorkerData = {
        mode: "authored-ranges",
        inputSab,
        ctrlSab,
        outSab,
        slot,
        outOffset: slot * PER_WORKER_OUT_CAP_BYTES,
        outCap: PER_WORKER_OUT_CAP_BYTES,
        taskJson,
      };
      workers.push(spawnVerifyWorker(workerUrl, workerData, ctrl, slot));
    }

    for (let slot = 0; slot < actualWorkers; slot++) {
      while (Atomics.load(ctrl, slot * 2) === STATUS_RUNNING) {
        const remaining = deadline - Date.now();
        if (remaining <= 0) {
          return { ok: false, fallbackReason: "worker-timeout" };
        }
        const waitRes = Atomics.wait(ctrl, slot * 2, STATUS_RUNNING, remaining);
        if (waitRes === "timed-out" && Atomics.load(ctrl, slot * 2) === STATUS_RUNNING) {
          return { ok: false, fallbackReason: "worker-timeout" };
        }
      }
      if (Atomics.load(ctrl, slot * 2) !== STATUS_OK) {
        return { ok: false, fallbackReason: "worker-error" };
      }
    }
  } catch {
    return { ok: false, fallbackReason: "worker-spawn-failed" };
  } finally {
    for (let i = 0; i < workers.length; i++) {
      const w = workers[i] as Worker;
      try {
        void w.terminate();
        w.unref();
      } catch {
        // ignore cleanup error
      }
    }
  }

  if (mutateSabBeforeCheckForTest !== undefined) {
    mutateSabBeforeCheckForTest(inputSab);
  }
  if (!verifySabIntegrity(inputSab, preDigest)) {
    return { ok: false, fallbackReason: "sab-integrity-mismatch" };
  }

  const byId = new Map<string, ParallelRangeOutcome>();
  for (let slot = 0; slot < actualWorkers; slot++) {
    const byteLen = Atomics.load(ctrl, slot * 2 + 1);
    if (byteLen <= 0 || byteLen > PER_WORKER_OUT_CAP_BYTES) {
      return { ok: false, fallbackReason: "worker-empty-output" };
    }
    const raw = Buffer.from(new Uint8Array(outSab, slot * PER_WORKER_OUT_CAP_BYTES, byteLen)).toString("utf8");
    const parsed = parseJson(raw);
    if (!parsed.ok) return { ok: false, fallbackReason: "worker-bad-json" };
    const root = asObj(parsed.value);
    if (root === null || asBool(objGet(root, "ok")) !== true) {
      return { ok: false, fallbackReason: "worker-reported-error" };
    }
    const arr = asArr(objGet(root, "results"));
    if (arr === null) return { ok: false, fallbackReason: "worker-missing-results" };
    for (let i = 0; i < arr.length; i++) {
      const item = asObj(arr[i]!);
      if (item === null) return { ok: false, fallbackReason: "worker-bad-item" };
      const rangeId = asString(objGet(item, "rangeId"));
      const ok = asBool(objGet(item, "ok"));
      const code = asString(objGet(item, "code"));
      const offsetVal = objGet(item, "offset");
      const offset = offsetVal === null || offsetVal.kind === "null" ? null : asSafeInt(offsetVal);
      const message = asString(objGet(item, "message"));
      const bytes = asSafeInt(objGet(item, "bytes"));
      if (rangeId === null || ok === null || code === null || message === null || bytes === null) {
        return { ok: false, fallbackReason: "worker-malformed-item" };
      }
      // Deterministic refusal fallback: discard parallel outputs and replay sequentially on any refusal.
      if (!ok) {
        return { ok: false, fallbackReason: "refusal-replay-sequential" };
      }
      byId.set(rangeId, { rangeId, ok, code, offset, message, bytes });
    }
  }

  const ordered: ParallelRangeOutcome[] = [];
  for (let i = 0; i < ranges.length; i++) {
    const rg = ranges[i] as ParallelAuthoredRangeInput;
    const found = byId.get(rg.rangeId);
    if (found === undefined) {
      return { ok: false, fallbackReason: "worker-missing-range" };
    }
    ordered.push(found);
  }

  return {
    ok: true,
    outcomes: ordered,
    workerCount: actualWorkers,
    mergedDigest: mergedRangeOutcomesDigest(ordered),
  };
}

export type CatalogBundleSummary = {
  readonly dir: string;
  readonly ok: boolean;
  readonly code: string;
  readonly message: string;
};

export type ParallelCatalogBatchResult = {
  readonly results: readonly CatalogBundleSummary[];
  readonly usedWorkers: number;
  readonly mergedDigest: string;
  readonly fallbackReason: string | null;
};

export function mergedCatalogSummariesDigest(results: readonly CatalogBundleSummary[]): string {
  const h = createHash("sha256");
  h.update("zerolang-parallel-catalog-v1\0");
  for (let i = 0; i < results.length; i++) {
    const r = results[i] as CatalogBundleSummary;
    h.update(r.dir + "\0" + (r.ok ? "1" : "0") + "\0" + r.code + "\0" + r.message + "\0");
  }
  return h.digest("hex");
}

function runCatalogSequential(
  bundleDirs: readonly string[],
  runCases: boolean,
  fallbackReason: string | null,
): ParallelCatalogBatchResult {
  const results: CatalogBundleSummary[] = [];
  for (let i = 0; i < bundleDirs.length; i++) {
    const dir = bundleDirs[i] as string;
    const report = verifyCatalogBundle(dir, runCases);
    results.push({ dir, ok: report.ok, code: report.code, message: report.message });
  }
  return {
    results,
    usedWorkers: 1,
    mergedDigest: mergedCatalogSummariesDigest(results),
    fallbackReason,
  };
}

/**
 * Verifies a batch of catalog bundle directories across `workerCount` worker threads,
 * checking post-join SAB integrity and falling back deterministically to sequential
 * verification on any refusal, crash, timeout, or integrity failure.
 */
export function verifyCatalogBundlesParallel(
  bundleDirs: readonly string[],
  jobs: JobsSpec = 1,
  runCases: boolean = false,
  timeoutMs: number = DEFAULT_WORKER_TIMEOUT_MS,
  mutateSabBeforeCheckForTest?: (sab: SharedArrayBuffer) => void,
): ParallelCatalogBatchResult {
  const workerCount = resolveWorkerCount(jobs, bundleDirs.length, false);
  if (workerCount <= 1) {
    return runCatalogSequential(bundleDirs, runCases, null);
  }

  // Sentinel input SAB checked before and after join.
  const sentinelBytes = Buffer.from(bundleDirs.join("\0"), "utf8");
  const inputSab = new SharedArrayBuffer(Math.max(1, sentinelBytes.length));
  const inputView = new Uint8Array(inputSab);
  inputView.set(sentinelBytes, 0);
  const preDigest = sha256Buffer(inputView);

  const ctrlSab = new SharedArrayBuffer(workerCount * 2 * 4);
  const ctrl = new Int32Array(ctrlSab);
  const outSab = new SharedArrayBuffer(workerCount * PER_WORKER_OUT_CAP_BYTES);

  const buckets: string[][] = [];
  for (let w = 0; w < workerCount; w++) buckets.push([]);
  for (let i = 0; i < bundleDirs.length; i++) {
    (buckets[i % workerCount] as string[]).push(bundleDirs[i] as string);
  }

  const workerUrl = new URL("./verify-worker.ts", import.meta.url);
  const workers: Worker[] = [];
  const deadline = Date.now() + timeoutMs;

  try {
    for (let slot = 0; slot < workerCount; slot++) {
      const bucket = buckets[slot] as string[];
      const taskJson =
        '{"runCases":' + (runCases ? "true" : "false") + ',"dirs":' + JSON.stringify(bucket) + "}";
      const workerData: VerifyWorkerData = {
        mode: "catalog-bundles",
        inputSab,
        ctrlSab,
        outSab,
        slot,
        outOffset: slot * PER_WORKER_OUT_CAP_BYTES,
        outCap: PER_WORKER_OUT_CAP_BYTES,
        taskJson,
      };
      workers.push(spawnVerifyWorker(workerUrl, workerData, ctrl, slot));
    }

    for (let slot = 0; slot < workerCount; slot++) {
      while (Atomics.load(ctrl, slot * 2) === STATUS_RUNNING) {
        const remaining = deadline - Date.now();
        if (remaining <= 0) {
          return runCatalogSequential(bundleDirs, runCases, "worker-timeout");
        }
        const waitRes = Atomics.wait(ctrl, slot * 2, STATUS_RUNNING, remaining);
        if (waitRes === "timed-out" && Atomics.load(ctrl, slot * 2) === STATUS_RUNNING) {
          return runCatalogSequential(bundleDirs, runCases, "worker-timeout");
        }
      }
      if (Atomics.load(ctrl, slot * 2) !== STATUS_OK) {
        return runCatalogSequential(bundleDirs, runCases, "worker-error");
      }
    }
  } catch {
    return runCatalogSequential(bundleDirs, runCases, "worker-spawn-failed");
  } finally {
    for (let i = 0; i < workers.length; i++) {
      const w = workers[i] as Worker;
      try {
        void w.terminate();
        w.unref();
      } catch {
        // ignore
      }
    }
  }

  if (mutateSabBeforeCheckForTest !== undefined) {
    mutateSabBeforeCheckForTest(inputSab);
  }
  if (!verifySabIntegrity(inputSab, preDigest)) {
    return runCatalogSequential(bundleDirs, runCases, "sab-integrity-mismatch");
  }

  const byDir = new Map<string, CatalogBundleSummary>();
  for (let slot = 0; slot < workerCount; slot++) {
    const byteLen = Atomics.load(ctrl, slot * 2 + 1);
    if (byteLen <= 0 || byteLen > PER_WORKER_OUT_CAP_BYTES) {
      return runCatalogSequential(bundleDirs, runCases, "worker-empty-output");
    }
    const raw = Buffer.from(new Uint8Array(outSab, slot * PER_WORKER_OUT_CAP_BYTES, byteLen)).toString("utf8");
    const parsed = parseJson(raw);
    if (!parsed.ok) return runCatalogSequential(bundleDirs, runCases, "worker-bad-json");
    const root = asObj(parsed.value);
    if (root === null || asBool(objGet(root, "ok")) !== true) {
      return runCatalogSequential(bundleDirs, runCases, "worker-reported-error");
    }
    const arr = asArr(objGet(root, "results"));
    if (arr === null) return runCatalogSequential(bundleDirs, runCases, "worker-missing-results");
    for (let i = 0; i < arr.length; i++) {
      const item = asObj(arr[i]!);
      if (item === null) return runCatalogSequential(bundleDirs, runCases, "worker-bad-item");
      const dir = asString(objGet(item, "dir"));
      const ok = asBool(objGet(item, "ok"));
      const code = asString(objGet(item, "code"));
      const message = asString(objGet(item, "message"));
      if (dir === null || ok === null || code === null || message === null) {
        return runCatalogSequential(bundleDirs, runCases, "worker-malformed-item");
      }
      if (!ok) {
        return runCatalogSequential(bundleDirs, runCases, "refusal-replay-sequential");
      }
      byDir.set(dir, { dir, ok, code, message });
    }
  }

  const ordered: CatalogBundleSummary[] = [];
  for (let i = 0; i < bundleDirs.length; i++) {
    const dir = bundleDirs[i] as string;
    const found = byDir.get(dir);
    if (found === undefined) {
      return runCatalogSequential(bundleDirs, runCases, "worker-missing-bundle");
    }
    ordered.push(found);
  }

  return {
    results: ordered,
    usedWorkers: workerCount,
    mergedDigest: mergedCatalogSummariesDigest(ordered),
    fallbackReason: null,
  };
}
