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

type DporNode = {
  readonly prefix: number[];
  readonly backtrack: number[];
  readonly done: number[];
};

function isWriteKind(kind: RaceAccessKind): boolean {
  return kind === "plain-write" || kind === "atomic-write" || kind === "atomic-rmw";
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

  // Stateless DPOR worklist keyed by deterministic serialized decision prefixes.
  const visitedPrefixes = new Set<string>();
  const stack: DporNode[] = [{ prefix: [], backtrack: [], done: [] }];
  const nodeByPrefix = new Map<string, DporNode>();
  nodeByPrefix.set("", stack[0] as DporNode);

  let explored = 0;
  let baselineSha: string | null = null;
  let raceFound = false;
  let outputMismatch = false;
  let deadlockFound = false;
  let witnessSchedule: number[] | null = null;
  let witnessSha: string | null = null;
  let firstRace: RaceConflict | null = null;
  let workerErrorMsg: string | null = null;

  const prefixKey = (p: readonly number[]): string => p.join(",");

  const runWithPrefix = (prefix: readonly number[]): {
    ok: boolean;
    status: SchedulerStatus | null;
    decisions: RecordedDecision[];
    events: RecordedMemEvent[];
    outSha: string | null;
    race: RaceConflict | null;
    errorMsg: string | null;
  } => {
    const decisions: RecordedDecision[] = [];
    const events: RecordedMemEvent[] = [];
    const res = runCooperativeThreads(mod, {
      ...opts.scheduler,
      quantum: 1,
      detectRaces: true,
      forcedPrefix: prefix,
      onDecision: (decisionIndex: number, chosenTid: number, runnable: readonly number[]): void => {
        decisions.push({
          decisionIndex,
          chosenTid,
          runnable: runnable.slice(),
        });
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
        }
      },
    });
    if (res.ok === false) {
      return {
        ok: false,
        status: null,
        decisions,
        events,
        outSha: null,
        race: null,
        errorMsg: res.message,
      };
    }
    let dumpBytes: Uint8Array;
    if (opts.memDump !== undefined && opts.memDump !== null) {
      const start = opts.memDump.offset;
      const end = Math.min(res.sharedMemory.bytes.length, start + opts.memDump.len);
      dumpBytes = start < end ? res.sharedMemory.bytes.subarray(start, end) : new Uint8Array(0);
    } else {
      dumpBytes = res.sharedMemory.bytes;
    }
    const outSha = sha256Slice(dumpBytes);
    const race =
      res.raceLint !== null && res.raceLint.conflicts.length > 0
        ? (res.raceLint.conflicts[0] as RaceConflict)
        : null;
    return {
      ok: true,
      status: res.status,
      decisions,
      events,
      outSha,
      race,
      errorMsg: null,
    };
  };

  // Seed initial schedule with empty prefix.
  const pendingPrefixes: number[][] = [[]];
  visitedPrefixes.add("");

  while (pendingPrefixes.length > 0 && explored < maxSchedules) {
    const curPrefix = pendingPrefixes.pop() as number[];
    explored += 1;

    const run = runWithPrefix(curPrefix);
    if (!run.ok) {
      workerErrorMsg = run.errorMsg ?? "worker execution error";
      break;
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

    // DPOR dynamic backtrack computation:
    // For each dependent pair `(e_i, e_j)` (`i < j`, different threads, overlapping address range,
    // at least one write), schedule `e_j.tid` at the decision point of `e_i` if `e_j.tid` was
    // runnable there (or schedule the earliest runnable alternative at `e_i` that can flip the race).
    const events = run.events;
    for (let j = 1; j < events.length; j++) {
      const ej = events[j] as RecordedMemEvent;
      // Find the MOST RECENT conflicting access `e_i` by another thread before `e_j`.
      for (let i = j - 1; i >= 0; i--) {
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
            const nextPrefix = fullSchedule.slice(0, dIdx);
            nextPrefix.push(altTid);
            const key = prefixKey(nextPrefix);
            if (!visitedPrefixes.has(key)) {
              visitedPrefixes.add(key);
              pendingPrefixes.push(nextPrefix);
            }
          }
        }
        break; // Only need the immediately preceding dependent access per thread pair.
      }
    }
  }

  const exhausted = pendingPrefixes.length === 0 && workerErrorMsg === null && !(deadlockFound || (raceFound && outputMismatch));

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
