/**
 * Multi-thread determinism check (`zero test --wasm <path> --threads 1,2,3,4`).
 *
 * Runs the same WebAssembly shared-memory test at each requested thread count on the
 * cooperative scheduler and compares the resulting output bytes against the first count.
 * A byte difference fails with the first differing thread count and byte offset.
 *
 * This checks output determinism across the requested thread counts under the cooperative
 * scheduler. It does not prove race freedom.
 */
import { createHash } from "node:crypto";

import {
  DEFAULT_DPOR_MAX_SCHEDULES,
  HARD_DPOR_MAX_SCHEDULES,
  HARD_MAX_THREADS,
  decodeWasmModule,
  exploreWasmThreadsDpor,
  i32Val,
  i64Val,
  runCooperativeThreads,
  type DporExploreReport,
  type RaceLintReport,
  type SchedulePolicy,
  type SchedulerStatus,
  type ThreadPlanEntry,
  type WasmModule,
  type WasmValue,
} from "./interp/index.ts";
import { parseWasmTypedArg, type WasmTraceMemoryWrite } from "./trace.ts";
import { normalizeWasmFeatures, type WasmExport, type WasmFeatureSet, type WasmFuncType } from "./types.ts";

export type WasmThreadArgSpec =
  | { kind: "value"; value: WasmValue }
  | { kind: "tid"; type: "i32" | "i64" }
  | { kind: "threads"; type: "i32" | "i64" };

export type WasmThreadsTestOptions = {
  threadCounts: readonly number[];
  exportName?: string | null;
  args?: readonly WasmThreadArgSpec[];
  memoryWrites?: readonly WasmTraceMemoryWrite[];
  memDump?: { offset: number; len: number } | null;
  schedule?: SchedulePolicy;
  scheduleSeed?: number;
  quantum?: number;
  nsPerStep?: number;
  fuel?: number;
  timeoutMs?: number;
  maxMemoryBytes?: number;
  abortOnTrap?: boolean;
  mainThreadNoWait?: boolean;
  detectRaces?: boolean;
  maxRaceShadowBytes?: number;
  features?: WasmFeatureSet;
  exploreRaces?: boolean;
  maxSchedules?: number;
};

export type WasmThreadsTestRunSummary = {
  threads: number;
  status: SchedulerStatus;
  total_steps: number;
  output_bytes: number;
  output_sha256: string;
  race_lint?: RaceLintReport;
};

export type WasmThreadsTestWorkerFailure = {
  tid: number;
  export_name: string;
  status: string;
  trap: string | null;
  trap_detail: string | null;
};

export type WasmThreadsTestReport =
  | {
      ok: true;
      code: "verified";
      mode: "threads";
      checks_race_freedom: false;
      threads: number[];
      baseline_threads: number;
      export_name: string;
      output_bytes: number;
      output_sha256: string;
      runs: WasmThreadsTestRunSummary[];
      message: string;
    }
  | {
      ok: false;
      code: "threads-output-mismatch";
      mode: "threads";
      checks_race_freedom: false;
      threads: number[];
      baseline_threads: number;
      export_name: string;
      differing_threads: number;
      differing_offset: number;
      memory_offset: number;
      expected_byte: number | null;
      actual_byte: number | null;
      baseline_bytes: number;
      actual_bytes: number;
      runs: WasmThreadsTestRunSummary[];
      message: string;
    }
  | {
      ok: false;
      code: string;
      mode: "threads";
      checks_race_freedom: false;
      threads: number[];
      failed_threads?: number;
      status?: SchedulerStatus;
      workers?: WasmThreadsTestWorkerFailure[];
      runs: WasmThreadsTestRunSummary[];
      message: string;
    };

const MAX_THREAD_COUNT_LIST = 64;

const DEFAULT_EXPORT_NAMES: readonly string[] = [
  "_start",
  "leaf_main",
  "simd_main",
  "run",
  "main",
];

function sha256Bytes(bytes: Uint8Array): string {
  return "sha256:" + createHash("sha256").update(bytes).digest("hex");
}

function hexByte(b: number): string {
  const v = b & 0xff;
  return "0x" + (v < 16 ? "0" : "") + v.toString(16);
}

/**
 * Parse a comma-separated `--threads` list such as `"1,2,3,4"`.
 * Every entry must be an integer in `[1, HARD_MAX_THREADS]`.
 */
export function parseThreadCountsList(
  raw: string,
): { ok: true; counts: number[] } | { ok: false; message: string } {
  const trimmed = raw.trim();
  if (trimmed.length === 0) {
    return { ok: false, message: "--threads requires a comma-separated list of positive integers (for example 1,2,3,4)" };
  }
  const parts = trimmed.split(",");
  if (parts.length > MAX_THREAD_COUNT_LIST) {
    return { ok: false, message: `--threads accepts at most ${String(MAX_THREAD_COUNT_LIST)} counts` };
  }
  const counts: number[] = [];
  for (let i = 0; i < parts.length; i++) {
    const part = (parts[i] as string).trim();
    if (!/^[0-9]+$/.test(part)) {
      return { ok: false, message: `invalid thread count "${part}" in --threads` };
    }
    const n = Number(part);
    if (!Number.isSafeInteger(n) || n < 1 || n > HARD_MAX_THREADS) {
      return {
        ok: false,
        message: `thread count ${part} in --threads must be between 1 and ${String(HARD_MAX_THREADS)}`,
      };
    }
    counts.push(n);
  }
  return { ok: true, counts };
}

/**
 * Parse an `--arg` value for `zero test --threads`, supporting `i32:tid`, `i32:threads`,
 * `i64:tid`, and `i64:threads` in addition to fixed typed literals.
 */
export function parseWasmThreadArgSpec(raw: string): WasmThreadArgSpec | null {
  if (raw === "i32:tid") return { kind: "tid", type: "i32" };
  if (raw === "i64:tid") return { kind: "tid", type: "i64" };
  if (raw === "i32:threads") return { kind: "threads", type: "i32" };
  if (raw === "i64:threads") return { kind: "threads", type: "i64" };
  const val = parseWasmTypedArg(raw);
  if (val === null) return null;
  return { kind: "value", value: val };
}

function resolveDefaultThreadExport(exports: readonly WasmExport[]): string | null {
  const funcExports: WasmExport[] = [];
  for (let i = 0; i < exports.length; i++) {
    const e = exports[i]!;
    if (e.kind === "func") funcExports.push(e);
  }
  if (funcExports.length === 1) return funcExports[0]!.name;
  for (let i = 0; i < DEFAULT_EXPORT_NAMES.length; i++) {
    const wanted = DEFAULT_EXPORT_NAMES[i] as string;
    for (let j = 0; j < funcExports.length; j++) {
      if (funcExports[j]!.name === wanted) return wanted;
    }
  }
  return null;
}

function resolveExportFuncType(mod: WasmModule, exportName: string): WasmFuncType | null {
  for (let i = 0; i < mod.exports.length; i++) {
    const e = mod.exports[i]!;
    if (e.kind !== "func" || e.name !== exportName) continue;
    const funcIdx = e.index;
    if (funcIdx < mod.importedFuncCount) {
      let seen = 0;
      for (let j = 0; j < mod.imports.length; j++) {
        const imp = mod.imports[j]!;
        if (imp.desc.kind !== "func") continue;
        if (seen === funcIdx) {
          return mod.types[imp.desc.typeIndex] ?? null;
        }
        seen += 1;
      }
      return null;
    }
    const localIdx = funcIdx - mod.importedFuncCount;
    const typeIdx = mod.funcTypeIndices[localIdx];
    if (typeIdx === undefined) return null;
    return mod.types[typeIdx] ?? null;
  }
  return null;
}

function buildWorkerArgs(
  tid: number,
  threadCount: number,
  explicitSpecs: readonly WasmThreadArgSpec[] | undefined,
  funcType: WasmFuncType | null,
): WasmValue[] {
  if (explicitSpecs !== undefined && explicitSpecs.length > 0) {
    const out: WasmValue[] = [];
    for (let i = 0; i < explicitSpecs.length; i++) {
      const spec = explicitSpecs[i]!;
      if (spec.kind === "value") {
        out.push(spec.value);
      } else if (spec.kind === "tid") {
        out.push(spec.type === "i64" ? i64Val(tid >>> 0, 0) : i32Val(tid));
      } else {
        out.push(spec.type === "i64" ? i64Val(threadCount >>> 0, 0) : i32Val(threadCount));
      }
    }
    return out;
  }
  if (funcType === null || funcType.params.length === 0) {
    return [];
  }
  if (funcType.params.length === 1) {
    const p0 = funcType.params[0];
    if (p0 === "i32") return [i32Val(tid)];
    if (p0 === "i64") return [i64Val(tid >>> 0, 0)];
    return [];
  }
  if (funcType.params.length === 2) {
    const p0 = funcType.params[0];
    const p1 = funcType.params[1];
    if ((p0 === "i32" || p0 === "i64") && (p1 === "i32" || p1 === "i64")) {
      return [
        p0 === "i64" ? i64Val(tid >>> 0, 0) : i32Val(tid),
        p1 === "i64" ? i64Val(threadCount >>> 0, 0) : i32Val(threadCount),
      ];
    }
  }
  return [];
}

function findFirstByteDifference(baseline: Uint8Array, actual: Uint8Array): number {
  const minLen = baseline.length < actual.length ? baseline.length : actual.length;
  for (let i = 0; i < minLen; i++) {
    if (baseline[i] !== actual[i]) return i;
  }
  if (baseline.length !== actual.length) return minLen;
  return -1;
}

/**
 * Run a shared-memory WebAssembly module at each thread count in `options.threadCounts`
 * and verify that the output bytes match the first count byte-for-byte.
 */
export function runWasmThreadsDeterminismTest(
  rawBytes: Uint8Array,
  options: WasmThreadsTestOptions,
): WasmThreadsTestReport {
  const counts = options.threadCounts.slice();
  const runs: WasmThreadsTestRunSummary[] = [];

  if (counts.length === 0) {
    return {
      ok: false,
      code: "invalid-thread-counts",
      mode: "threads",
      checks_race_freedom: false,
      threads: counts,
      runs,
      message: "--threads requires at least one thread count",
    };
  }

  const features = normalizeWasmFeatures(options.features);
  const dec = decodeWasmModule(rawBytes, { features });
  if (!dec.ok) {
    return {
      ok: false,
      code: "wasm-decode-error",
      mode: "threads",
      checks_race_freedom: false,
      threads: counts,
      runs,
      message: `${dec.error} (at offset ${String(dec.offset)})`,
    };
  }
  const mod = dec.module;

  let exportName = options.exportName ?? null;
  if (exportName === null || exportName.length === 0) {
    exportName = resolveDefaultThreadExport(mod.exports);
    if (exportName === null) {
      return {
        ok: false,
        code: "no-export",
        mode: "threads",
        checks_race_freedom: false,
        threads: counts,
        runs,
        message: "module has no default exported function, pass --invoke <name>",
      };
    }
  }

  const funcType = resolveExportFuncType(mod, exportName);
  const dumpStart = options.memDump !== undefined && options.memDump !== null ? options.memDump.offset : 0;

  let baselineThreads = counts[0] as number;
  let baselineBytes: Uint8Array | null = null;
  let baselineSha = "";

  for (let i = 0; i < counts.length; i++) {
    const threadCount = counts[i] as number;
    const plan: ThreadPlanEntry[] = [];
    for (let t = 0; t < threadCount; t++) {
      plan.push({
        tid: t,
        exportName,
        args: buildWorkerArgs(t, threadCount, options.args, funcType),
      });
    }

    const res = runCooperativeThreads(mod, {
      threadPlan: plan,
      initialWrites: options.memoryWrites,
      schedule: options.schedule,
      scheduleSeed: options.scheduleSeed,
      quantum: options.quantum,
      nsPerStep: options.nsPerStep,
      aggregateFuel: options.fuel,
      timeoutMs: options.timeoutMs,
      maxMemoryBytes: options.maxMemoryBytes,
      abortOnTrap: options.abortOnTrap,
      mainThreadNoWait: options.mainThreadNoWait,
      detectRaces: options.detectRaces,
      maxRaceShadowBytes: options.maxRaceShadowBytes,
      features,
    });

    if (!res.ok) {
      return {
        ok: false,
        code: res.code,
        mode: "threads",
        checks_race_freedom: false,
        threads: counts,
        failed_threads: threadCount,
        runs,
        message: `thread count ${String(threadCount)} failed: ${res.message}`,
      };
    }

    const failedWorkers: WasmThreadsTestWorkerFailure[] = [];
    for (let wIdx = 0; wIdx < res.workers.length; wIdx++) {
      const w = res.workers[wIdx]!;
      if (w.status !== "returned") {
        failedWorkers.push({
          tid: w.tid,
          export_name: w.exportName,
          status: w.status,
          trap: w.trap,
          trap_detail: w.trapDetail,
        });
      }
    }
    if (res.status !== "completed" || failedWorkers.length > 0) {
      const detail =
        failedWorkers.length > 0 && failedWorkers[0]!.trap !== null
          ? `${failedWorkers[0]!.trap}: ${failedWorkers[0]!.trap_detail ?? ""}`
          : res.status;
      return {
        ok: false,
        code: "threads-run-failed",
        mode: "threads",
        checks_race_freedom: false,
        threads: counts,
        failed_threads: threadCount,
        status: res.status,
        workers: failedWorkers,
        runs,
        message: `thread count ${String(threadCount)} did not complete cleanly (${detail})`,
      };
    }

    const memBytes = res.sharedMemory.bytes;
    let outputBytes: Uint8Array;
    if (options.memDump !== undefined && options.memDump !== null) {
      const off = options.memDump.offset;
      const len = options.memDump.len;
      if (off < 0 || len < 0 || off + len > memBytes.length) {
        return {
          ok: false,
          code: "memory-out-of-bounds",
          mode: "threads",
          checks_race_freedom: false,
          threads: counts,
          failed_threads: threadCount,
          runs,
          message: `--mem-dump ${String(off)}:${String(len)} exceeds shared memory size ${String(memBytes.length)} at thread count ${String(threadCount)}`,
        };
      }
      outputBytes = memBytes.slice(off, off + len);
    } else {
      outputBytes = memBytes.slice();
    }

    const outSha = sha256Bytes(outputBytes);
    const summary: WasmThreadsTestRunSummary = {
      threads: threadCount,
      status: res.status,
      total_steps: res.totalSteps,
      output_bytes: outputBytes.length,
      output_sha256: outSha,
      ...(res.raceLint !== null ? { race_lint: res.raceLint } : {}),
    };
    runs.push(summary);

    if (baselineBytes === null) {
      baselineThreads = threadCount;
      baselineBytes = outputBytes;
      baselineSha = outSha;
      continue;
    }

    const diffOffset = findFirstByteDifference(baselineBytes, outputBytes);
    if (diffOffset >= 0) {
      const expectedByte = diffOffset < baselineBytes.length ? (baselineBytes[diffOffset] as number) : null;
      const actualByte = diffOffset < outputBytes.length ? (outputBytes[diffOffset] as number) : null;
      const expStr = expectedByte !== null ? hexByte(expectedByte) : "EOF";
      const actStr = actualByte !== null ? hexByte(actualByte) : "EOF";
      return {
        ok: false,
        code: "threads-output-mismatch",
        mode: "threads",
        checks_race_freedom: false,
        threads: counts,
        baseline_threads: baselineThreads,
        export_name: exportName,
        differing_threads: threadCount,
        differing_offset: diffOffset,
        memory_offset: dumpStart + diffOffset,
        expected_byte: expectedByte,
        actual_byte: actualByte,
        baseline_bytes: baselineBytes.length,
        actual_bytes: outputBytes.length,
        runs,
        message: `output bytes differ at thread count ${String(threadCount)}, offset ${String(diffOffset)} (expected ${expStr} from ${String(baselineThreads)} thread(s), got ${actStr})`,
      };
    }
  }

  return {
    ok: true,
    code: "verified",
    mode: "threads",
    checks_race_freedom: false,
    threads: counts,
    baseline_threads: baselineThreads,
    export_name: exportName,
    output_bytes: baselineBytes !== null ? baselineBytes.length : 0,
    output_sha256: baselineSha,
    runs,
    message: `output bytes matched across thread counts ${counts.join(",")} (checks determinism only, not race freedom)`,
  };
}

export type WasmThreadsDporTestReport = DporExploreReport & {
  readonly mode: "threads-dpor";
  readonly threads: number;
  readonly export_name: string | null;
};

/**
 * Bounded stateless DPOR exploration (`zero test --wasm <path> --threads <N> --explore-races`).
 * Explicitly labeled as bounded dynamic evidence (`checks_race_freedom: false`,
 * `exploration_bounded: true`).
 */
export function runWasmThreadsDporTest(
  wasmBytes: Uint8Array | readonly number[],
  options: WasmThreadsTestOptions,
): WasmThreadsDporTestReport {
  const raw = wasmBytes instanceof Uint8Array ? wasmBytes : Uint8Array.from(wasmBytes);
  const threadCount = options.threadCounts.length > 0 ? (options.threadCounts[options.threadCounts.length - 1] as number) : 2;
  const maxSchedules = options.maxSchedules ?? DEFAULT_DPOR_MAX_SCHEDULES;
  if (!Number.isInteger(threadCount) || threadCount < 1 || threadCount > HARD_MAX_THREADS) {
    return {
      ok: false,
      code: "dpor-usage",
      mode: "threads-dpor",
      checks_race_freedom: false,
      exploration_bounded: true,
      exhausted: false,
      schedules_explored: 0,
      max_schedules: maxSchedules,
      race_found: false,
      output_mismatch_found: false,
      deadlock_found: false,
      baseline_output_sha256: null,
      witness_output_sha256: null,
      witness_schedule: null,
      first_race: null,
      threads: threadCount,
      export_name: null,
      message: `invalid thread count ${String(threadCount)} (must be in [1, ${String(HARD_MAX_THREADS)}])`,
    };
  }
  if (!Number.isInteger(maxSchedules) || maxSchedules < 1 || maxSchedules > HARD_DPOR_MAX_SCHEDULES) {
    return {
      ok: false,
      code: "dpor-usage",
      mode: "threads-dpor",
      checks_race_freedom: false,
      exploration_bounded: true,
      exhausted: false,
      schedules_explored: 0,
      max_schedules: maxSchedules,
      race_found: false,
      output_mismatch_found: false,
      deadlock_found: false,
      baseline_output_sha256: null,
      witness_output_sha256: null,
      witness_schedule: null,
      first_race: null,
      threads: threadCount,
      export_name: null,
      message: `--max-schedules must be an integer in [1, ${String(HARD_DPOR_MAX_SCHEDULES)}]`,
    };
  }
  const features = normalizeWasmFeatures(options.features);
  const dec = decodeWasmModule(raw, { features });
  if (!dec.ok) {
    return {
      ok: false,
      code: "dpor-worker-error",
      mode: "threads-dpor",
      checks_race_freedom: false,
      exploration_bounded: true,
      exhausted: false,
      schedules_explored: 0,
      max_schedules: maxSchedules,
      race_found: false,
      output_mismatch_found: false,
      deadlock_found: false,
      baseline_output_sha256: null,
      witness_output_sha256: null,
      witness_schedule: null,
      first_race: null,
      threads: threadCount,
      export_name: null,
      message: `${dec.error} (at offset ${String(dec.offset)})`,
    };
  }
  const mod = dec.module;
  let exportName = options.exportName ?? null;
  if (exportName === null || exportName.length === 0) {
    exportName = resolveDefaultThreadExport(mod.exports);
    if (exportName === null) {
      return {
        ok: false,
        code: "dpor-worker-error",
        mode: "threads-dpor",
        checks_race_freedom: false,
        exploration_bounded: true,
        exhausted: false,
        schedules_explored: 0,
        max_schedules: maxSchedules,
        race_found: false,
        output_mismatch_found: false,
        deadlock_found: false,
        baseline_output_sha256: null,
        witness_output_sha256: null,
        witness_schedule: null,
        first_race: null,
        threads: threadCount,
        export_name: null,
        message: "module has no default exported function, pass --invoke <name>",
      };
    }
  }
  const funcType = resolveExportFuncType(mod, exportName);
  const plan: ThreadPlanEntry[] = [];
  for (let t = 0; t < threadCount; t++) {
    plan.push({
      tid: t,
      exportName,
      args: buildWorkerArgs(t, threadCount, options.args, funcType),
    });
  }
  const report = exploreWasmThreadsDpor(mod, {
    scheduler: {
      threadPlan: plan,
      initialWrites: options.memoryWrites,
      nsPerStep: options.nsPerStep,
      aggregateFuel: options.fuel,
      timeoutMs: options.timeoutMs,
      maxMemoryBytes: options.maxMemoryBytes,
      abortOnTrap: options.abortOnTrap,
      mainThreadNoWait: options.mainThreadNoWait,
      detectRaces: true,
      maxRaceShadowBytes: options.maxRaceShadowBytes,
      features,
    },
    maxSchedules,
    memDump: options.memDump ?? null,
  });
  return {
    ...report,
    mode: "threads-dpor",
    threads: threadCount,
    export_name: exportName,
  };
}
