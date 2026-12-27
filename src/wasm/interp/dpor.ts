/**
 * Bounded stateless Dynamic Partial-Order Reduction (DPOR) explorer for WebAssembly Threads
 * (`P4.6`, Flanagan & Godefroid 2005).
 *
 * Explores distinct conflicting shared-memory interleavings up to `maxSchedules` without
 * exponential state cloning:
 *  - Replays deterministic schedule prefixes via `runCooperativeThreads({ forcedPrefix, quantum: 1 })`.
 *  - Computes dynamic backtrack points ONLY at dependent cross-thread memory access pairs
 *    (overlapping `[addr, addr + width)` where at least one access writes), so threads touching
 *    disjoint memory explore exactly 1 schedule.
 *  - Explicitly labels every result as bounded dynamic evidence:
 *    `checks_race_freedom: false`, `exploration_bounded: true`.
 */
import { createHash } from "node:crypto";

import type { WasmModule } from "./decode.ts";
import type { RaceConflict } from "./race-lint.ts";
import {
  runCooperativeThreads,
  type SchedulerOptions,
  type SchedulerStatus,
} from "./scheduler.ts";
import type { RaceAccessKind } from "./types.ts";

export const DEFAULT_DPOR_MAX_SCHEDULES = 64;
export const HARD_DPOR_MAX_SCHEDULES = 1024;
const MAX_TRACKED_MEM_EVENTS = 8192;
const MAX_TRACKED_DECISIONS = 8192;
const MAX_TOTAL_HISTORY_ENTRIES = 65_536;

export type DporExploreOptions = {
  /** Base scheduler configuration (quantum is forced to 1; detectRaces forced to true). */
  readonly scheduler: SchedulerOptions;
  /** Maximum number of distinct schedules to explore (1..1024, default 64). */
  readonly maxSchedules?: number;
  /** Optional memory slice to hash for cross-schedule output determinism checks. */
  readonly memDump?: { readonly offset: number; readonly len: number } | null;
};

export type DporExploreReport = {
  readonly ok: boolean;
  readonly code:
    | "dpor-clean"
    | "dpor-race-found"
    | "dpor-output-mismatch"
    | "dpor-deadlock"
    | "dpor-worker-error"
    | "dpor-usage";
  /** Dynamic exploration is evidence, never a static proof of race freedom. */
  readonly checks_race_freedom: false;
  readonly exploration_bounded: true;
  readonly exhausted: boolean;
  readonly schedules_explored: number;
  readonly max_schedules: number;
  readonly race_found: boolean;
  readonly output_mismatch_found: boolean;
  readonly deadlock_found: boolean;
  readonly baseline_output_sha256: string | null;
  readonly witness_output_sha256: string | null;
  readonly witness_schedule: number[] | null;
  readonly first_race: RaceConflict | null;
  readonly message: string;
};

type RecordedDecision = {
  readonly decisionIndex: number;
  readonly chosenTid: number;
  readonly runnable: number[];
};

type RecordedMemEvent = {
  readonly decisionIndex: number;
  readonly tid: number;
  readonly addr: number;
  readonly width: number;
  readonly isWrite: boolean;
};

type LazyPrefixRef = {
  /** Shared reference to an earlier explored schedule (never copied during prefix generation). */
  readonly baseSchedule: readonly number[] | null;
  readonly prefixLen: number;
  /** Alternative thread ID appended after `baseSchedule[0..prefixLen)`, or -1 for the initial empty prefix. */
  readonly altTid: number;
};

function mixHash32(h: number, v: number): number {
  const x = (h ^ ((v + 1) | 0)) | 0;
  return Math.imul(x, 16777619) >>> 0;
}

function mixHash32Alt(h: number, v: number): number {
  const x = (h ^ ((v + 0x9e3779b9) | 0)) | 0;
  return Math.imul(x, 2246822519) >>> 0;
}

function materializeLazyPrefix(ref: LazyPrefixRef): number[] {
  if (ref.baseSchedule === null || ref.altTid < 0) return [];
  const out: number[] = [];
  for (let i = 0; i < ref.prefixLen; i++) {
    out.push(ref.baseSchedule[i] as number);
  }
  out.push(ref.altTid);
  return out;
}

function isWriteKind(kind: RaceAccessKind): boolean {
  return (
    kind === "plain-write" ||
    kind === "atomic-write" ||
    kind === "atomic-rmw" ||
    kind === "atomic-cas-ok"
  );
}

function sha256Slice(bytes: Uint8Array): string {
  return "sha256:" + createHash("sha256").update(bytes).digest("hex");
}

function arraysOverlap(aStart: number, aWidth: number, bStart: number, bWidth: number): boolean {
  return aStart < bStart + bWidth && bStart < aStart + aWidth;
}

/**
 * Runs bounded stateless DPOR over `mod` with `opts.scheduler`.
 */
export function exploreWasmThreadsDpor(
  mod: WasmModule,
  opts: DporExploreOptions,
): DporExploreReport {
  const maxSchedules = opts.maxSchedules ?? DEFAULT_DPOR_MAX_SCHEDULES;
  if (!Number.isInteger(maxSchedules) || maxSchedules < 1 || maxSchedules > HARD_DPOR_MAX_SCHEDULES) {
    return {
      ok: false,
      code: "dpor-usage",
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
      message: `maxSchedules must be an integer in [1, ${String(HARD_DPOR_MAX_SCHEDULES)}]`,
    };
  }

  // Stateless DPOR worklist keyed by O(1) rolling hashes over shared schedule prefixes.
  const visitedPrefixHashes = new Set<string>();
  const aggregateTimeoutMs = opts.scheduler.timeoutMs ?? 10_000;
  const wallDeadlineMs = aggregateTimeoutMs >= 0 ? Date.now() + aggregateTimeoutMs : -1;

  let explored = 0;
  let totalHistoryEntries = 0;
  let historyTruncated = false;
  let hasMoreSchedules = false;
  let baselineSha: string | null = null;
  let raceFound = false;
  let outputMismatch = false;
  let deadlockFound = false;
  let witnessSchedule: number[] | null = null;
  let witnessSha: string | null = null;
  let firstRace: RaceConflict | null = null;
  let workerErrorMsg: string | null = null;

  const runWithPrefix = (prefix: readonly number[]): {
    ok: boolean;
    status: SchedulerStatus | null;
    decisions: RecordedDecision[];
    events: RecordedMemEvent[];
    truncated: boolean;
    outSha: string | null;
    race: RaceConflict | null;
    errorMsg: string | null;
  } => {
    let runTimeoutMs = -1;
    if (wallDeadlineMs >= 0) {
      const remainingMs = wallDeadlineMs - Date.now();
      if (remainingMs <= 0) {
        return {
          ok: false,
          status: "timeout",
          decisions: [],
          events: [],
          truncated: true,
          outSha: null,
          race: null,
          errorMsg: `DPOR aggregate wall-clock timeout (${String(aggregateTimeoutMs)} ms) exceeded`,
        };
      }
      runTimeoutMs = remainingMs;
    }
    const decisions: RecordedDecision[] = [];
    const events: RecordedMemEvent[] = [];
    let truncated = false;
    const res = runCooperativeThreads(mod, {
      ...opts.scheduler,
      timeoutMs: runTimeoutMs,
      quantum: 1,
      detectRaces: true,
      forcedPrefix: prefix,
      onDecision: (decisionIndex: number, chosenTid: number, runnable: readonly number[]): void => {
        if (decisions.length < MAX_TRACKED_DECISIONS) {
          decisions.push({
            decisionIndex,
            chosenTid,
            runnable: runnable.slice(),
          });
        } else {
          truncated = true;
        }
      },
      onMemoryEvent: (decisionIndex: number, tid: number, addr: number, width: number, kind: RaceAccessKind): void => {
        if (events.length < MAX_TRACKED_MEM_EVENTS) {
          events.push({
            decisionIndex,
            tid,
            addr,
            width,
            isWrite: isWriteKind(kind),
          });
        } else {
          truncated = true;
        }
      },
    });
    if (res.ok === false) {
      return {
        ok: false,
        status: null,
        decisions,
        events,
        truncated,
        outSha: null,
        race: null,
        errorMsg: res.message,
      };
    }
    if (res.status === "out-of-fuel" || res.status === "timeout" || res.status === "aborted-on-trap") {
      return {
        ok: false,
        status: res.status,
        decisions,
        events,
        truncated,
        outSha: null,
        race: null,
        errorMsg: `schedule ended abnormally with status "${res.status}"`,
      };
    }
    if (res.status === "completed") {
      for (let wi = 0; wi < res.workers.length; wi++) {
        const w = res.workers[wi];
        if (w !== undefined && (w.trap !== null || w.status !== "returned")) {
          return {
            ok: false,
            status: res.status,
            decisions,
            events,
            truncated,
            outSha: null,
            race: null,
            errorMsg: `worker ${String(w.tid)} did not complete cleanly (status=${w.status}, trap=${w.trapDetail ?? w.trap ?? "unknown"})`,
          };
        }
      }
    }
    let dumpBytes: Uint8Array;
    if (opts.memDump !== undefined && opts.memDump !== null) {
      const start = opts.memDump.offset;
      const len = opts.memDump.len;
      const memLen = res.sharedMemory.bytes.length;
      if (!Number.isInteger(start) || !Number.isInteger(len) || start < 0 || len < 0 || start + len > memLen) {
        return {
          ok: false,
          status: res.status,
          decisions,
          events,
          truncated,
          outSha: null,
          race: null,
          errorMsg: `--mem-dump range [${String(start)}, ${String(start + len)}) is out of bounds for shared memory (${String(memLen)} bytes)`,
        };
      }
      dumpBytes = res.sharedMemory.bytes.subarray(start, start + len);
    } else {
      dumpBytes = res.sharedMemory.bytes;
    }
    const outSha = sha256Slice(dumpBytes);
    const race =
      res.raceLint !== null && res.raceLint.conflicts.length > 0
        ? (res.raceLint.conflicts[0] as RaceConflict)
        : null;
    if (res.raceLint !== null && res.raceLint.status === "incomplete" && race === null) {
      return {
        ok: false,
        status: res.status,
        decisions,
        events,
        truncated,
        outSha: null,
        race: null,
        errorMsg: "race-lint shadow memory budget exhausted; cannot claim dpor-clean",
      };
    }
    return {
      ok: true,
      status: res.status,
      decisions,
      events,
      truncated,
      outSha,
      race,
      errorMsg: null,
    };
  };

  // Seed initial schedule with empty prefix (zero-copy ref).
  const pendingRefs: LazyPrefixRef[] = [{ baseSchedule: null, prefixLen: 0, altTid: -1 }];
  visitedPrefixHashes.add("empty");

  while (pendingRefs.length > 0 && explored < maxSchedules) {
    const curRef = pendingRefs.pop() as LazyPrefixRef;
    const curPrefix = materializeLazyPrefix(curRef);
    explored += 1;

    const run = runWithPrefix(curPrefix);
    if (!run.ok) {
      workerErrorMsg = run.errorMsg ?? "worker execution error";
      break;
    }
    if (run.truncated) {
      historyTruncated = true;
    }

    const fullSchedule: number[] = [];
    for (let i = 0; i < run.decisions.length; i++) {
      fullSchedule.push(run.decisions[i]!.chosenTid);
    }

    if (baselineSha === null) {
      baselineSha = run.outSha;
    } else if (run.outSha !== null && run.outSha !== baselineSha && !outputMismatch) {
      outputMismatch = true;
      if (witnessSchedule === null) {
        witnessSchedule = fullSchedule;
        witnessSha = run.outSha;
      }
    }

    if (run.race !== null && !raceFound) {
      raceFound = true;
      firstRace = run.race;
      if (witnessSchedule === null) {
        witnessSchedule = fullSchedule;
        witnessSha = run.outSha;
      }
    }

    if (run.status === "deadlock" && !deadlockFound) {
      deadlockFound = true;
      if (witnessSchedule === null) {
        witnessSchedule = fullSchedule;
        witnessSha = run.outSha;
      }
    }

    // Stop early once we have both a race witness and mismatch (or deadlock), keeping exploration fast.
    if (deadlockFound || (raceFound && outputMismatch)) {
      break;
    }

    // Precompute O(1) rolling prefix hashes over `fullSchedule` once per schedule.
    const schedLen = fullSchedule.length;
    const h1 = new Uint32Array(schedLen + 1);
    const h2 = new Uint32Array(schedLen + 1);
    h1[0] = 2166136261;
    h2[0] = 0x811c9dc5;
    for (let k = 0; k < schedLen; k++) {
      const tid = fullSchedule[k] as number;
      h1[k + 1] = mixHash32(h1[k] as number, tid);
      h2[k + 1] = mixHash32Alt(h2[k] as number, tid);
    }

    // DPOR dynamic backtrack computation under strict schedule budget, total-history cap, and wall deadline.
    const remainingBudget = maxSchedules - explored;
    const canRetainBase =
      remainingBudget > 0 &&
      totalHistoryEntries + schedLen <= MAX_TOTAL_HISTORY_ENTRIES;
    let retainedThisSchedule = false;

    const events = run.events;
    let scanSteps = 0;
    let timedOutInBacktrack = false;
    outer: for (let j = 1; j < events.length; j++) {
      const ej = events[j] as RecordedMemEvent;
      // Find the MOST RECENT conflicting access `e_i` by another thread before `e_j`.
      for (let i = j - 1; i >= 0; i--) {
        scanSteps += 1;
        if (wallDeadlineMs >= 0 && (scanSteps & 1023) === 0 && Date.now() > wallDeadlineMs) {
          timedOutInBacktrack = true;
          break outer;
        }
        const ei = events[i] as RecordedMemEvent;
        if (ei.tid === ej.tid) continue;
        if (!ei.isWrite && !ej.isWrite) continue;
        if (!arraysOverlap(ei.addr, ei.width, ej.addr, ej.width)) continue;

        const dIdx = ei.decisionIndex;
        const dec = dIdx >= 0 && dIdx < run.decisions.length ? run.decisions[dIdx] : undefined;
        if (dec !== undefined && dec.runnable.length > 1) {
          const altTid = dec.runnable.indexOf(ej.tid) >= 0
            ? ej.tid
            : dec.runnable.find((t) => t !== dec.chosenTid);
          if (altTid !== undefined && altTid !== dec.chosenTid) {
            const p1 = mixHash32(h1[dIdx] as number, altTid);
            const p2 = mixHash32Alt(h2[dIdx] as number, altTid);
            const key = String(dIdx + 1) + ":" + String(p1) + ":" + String(p2);
            if (!visitedPrefixHashes.has(key)) {
              if (!canRetainBase || pendingRefs.length >= remainingBudget) {
                // Budget or history cap reached: record that unexplored schedules exist and stop immediately (zero copies!).
                hasMoreSchedules = true;
                break outer;
              }
              visitedPrefixHashes.add(key);
              pendingRefs.push({
                baseSchedule: fullSchedule,
                prefixLen: dIdx,
                altTid,
              });
              if (!retainedThisSchedule) {
                retainedThisSchedule = true;
                totalHistoryEntries += schedLen;
              }
            }
          }
        }
        break; // Only need the immediately preceding dependent access per thread pair.
      }
    }
    if (timedOutInBacktrack) {
      workerErrorMsg = `DPOR aggregate wall-clock timeout (${String(aggregateTimeoutMs)} ms) exceeded during backtrack generation`;
      break;
    }
  }

  const exhausted =
    pendingRefs.length === 0 &&
    !hasMoreSchedules &&
    !historyTruncated &&
    workerErrorMsg === null &&
    !(deadlockFound || (raceFound && outputMismatch));

  if (workerErrorMsg !== null) {
    return {
      ok: false,
      code: "dpor-worker-error",
      checks_race_freedom: false,
      exploration_bounded: true,
      exhausted: false,
      schedules_explored: explored,
      max_schedules: maxSchedules,
      race_found: raceFound,
      output_mismatch_found: outputMismatch,
      deadlock_found: deadlockFound,
      baseline_output_sha256: baselineSha,
      witness_output_sha256: witnessSha,
      witness_schedule: witnessSchedule,
      first_race: firstRace,
      message: workerErrorMsg,
    };
  }

  if (deadlockFound) {
    return {
      ok: false,
      code: "dpor-deadlock",
      checks_race_freedom: false,
      exploration_bounded: true,
      exhausted: false,
      schedules_explored: explored,
      max_schedules: maxSchedules,
      race_found: raceFound,
      output_mismatch_found: outputMismatch,
      deadlock_found: true,
      baseline_output_sha256: baselineSha,
      witness_output_sha256: witnessSha,
      witness_schedule: witnessSchedule,
      first_race: firstRace,
      message: `DPOR found deadlock after exploring ${String(explored)} schedule(s) (dynamic evidence only)`,
    };
  }

  if (raceFound) {
    return {
      ok: false,
      code: "dpor-race-found",
      checks_race_freedom: false,
      exploration_bounded: true,
      exhausted: false,
      schedules_explored: explored,
      max_schedules: maxSchedules,
      race_found: true,
      output_mismatch_found: outputMismatch,
      deadlock_found: false,
      baseline_output_sha256: baselineSha,
      witness_output_sha256: witnessSha,
      witness_schedule: witnessSchedule,
      first_race: firstRace,
      message: `DPOR found data race${outputMismatch ? " and output mismatch" : ""} after exploring ${String(explored)} schedule(s) (dynamic evidence only)`,
    };
  }

  if (outputMismatch) {
    return {
      ok: false,
      code: "dpor-output-mismatch",
      checks_race_freedom: false,
      exploration_bounded: true,
      exhausted: false,
      schedules_explored: explored,
      max_schedules: maxSchedules,
      race_found: false,
      output_mismatch_found: true,
      deadlock_found: false,
      baseline_output_sha256: baselineSha,
      witness_output_sha256: witnessSha,
      witness_schedule: witnessSchedule,
      first_race: null,
      message: `DPOR found schedule-dependent output mismatch after exploring ${String(explored)} schedule(s) (dynamic evidence only)`,
    };
  }

  return {
    ok: true,
    code: "dpor-clean",
    checks_race_freedom: false,
    exploration_bounded: true,
    exhausted,
    schedules_explored: explored,
    max_schedules: maxSchedules,
    race_found: false,
    output_mismatch_found: false,
    deadlock_found: false,
    baseline_output_sha256: baselineSha,
    witness_output_sha256: null,
    witness_schedule: null,
    first_race: null,
    message: `DPOR explored ${String(explored)} schedule(s) (bounded dynamic evidence only; does not prove race freedom)`,
  };
}
