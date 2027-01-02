/**
 * Deterministic cooperative multi-thread scheduler (`WasmScheduler`) for WebAssembly Threads
 * modules (`src/wasm/interp/`).
 *
 * Key invariants (zero `BigInt`, zero `Date.now()` non-determinism, 100% `scriptc --strict` static):
 *   - Requires an imported shared linear memory (`0x03`/`0x07` with explicit `max`,
 *     refusing defined-only or unshared memory with `shared-import-required`).
 *   - Shares one backing `HostMemory` across all workers while keeping globals, tables, and
 *     passive data segments strictly per instance.
 *   - Runs each worker's `start` function cooperatively with clocks, budgets, and race-lint active
 *     before instruction 0 (`deferStart: true`), then invokes its explicit `--thread-plan` export/args.
 *   - Checked 96-bit `(hi, mid, lo)` virtual clock (`nsPerStep`, default 100 ns) checks timed
 *     waiter expirations at EVERY instruction boundary (even while other threads spin), resolving
 *     same-tick `notify`-vs-deadline ties in favor of `notify` (removing once, pushing one result),
 *     fast-forwarding ONLY when 0 threads are runnable, and reporting `"deadlock"` when all
 *     waiting threads block indefinitely with 0 runnable threads.
 */
import {
  completeBlockedWait,
  instantiateModule,
  prepareCall,
  prepareCallByIndex,
  step,
  type WasmInstance,
} from "./engine.ts";
import {
  DEFAULT_MAX_RACE_SHADOW_BYTES,
  SparseRaceLinter,
  type RaceLintReport,
} from "./race-lint.ts";
import type { WasmModule } from "./decode.ts";
import type { WasmFeatureSet } from "../types.ts";
import {
  DEFAULT_LIMITS,
  WASM_HARD_MAX_MEMORY_BYTES,
  WASM_PAGE_BYTES,
  type HostMemory,
  type ImportEntry,
  type RaceAccessKind,
  type RuntimeLimits,
  type TrapKind,
  type WasmValue,
} from "./types.ts";

export const DEFAULT_MAX_THREADS = 8;
export const HARD_MAX_THREADS = 64;
export const DEFAULT_MAX_WAITERS_PER_ADDRESS = 64;
export const DEFAULT_NS_PER_STEP = 100;
export const DEFAULT_QUANTUM = 1;

export type SchedulePolicy = "round-robin" | "random";

export type ThreadPlanEntry = {
  tid: number;
  exportName: string;
  args: WasmValue[];
};

export type SchedulerOptions = {
  /** Number of workers (`1..64`, ignored when `threadPlan` is provided). */
  workers?: number;
  /** Explicit per-worker entry plans (e.g. `worker_main(tid, stack_top, arg)`). */
  threadPlan?: readonly ThreadPlanEntry[];
  /** Default export name when `threadPlan` is omitted. */
  exportName?: string;
  /** Default args when `threadPlan` is omitted. */
  defaultArgs?: readonly WasmValue[];
  /** Optional pre-existing shared linear memory to reuse across multi-step scheduled runs. */
  sharedMemory?: HostMemory;
  /**
   * Optional pre-existing per-worker `WasmInstance`s to reuse across sequential multi-step
   * runs on the same shared memory without re-instantiating (so active data segments and
   * `start` do not re-run and instance-local globals/tables/passive segments persist).
   */
  existingInstances?: readonly WasmInstance[];
  /** Initial shared memory byte writes (applied before running workers). */
  initialWrites?: readonly { offset: number; bytes: readonly number[] }[];
  /** Deterministic scheduling policy (`"round-robin"` or `"random"`). */
  schedule?: SchedulePolicy;
  /** Deterministic PRNG seed for `"random"` schedule. */
  scheduleSeed?: number;
  /** Instructions per worker turn before yielding (default `1`). */
  quantum?: number;
  /** Virtual nanoseconds elapsed per stepped instruction (default `100`). */
  nsPerStep?: number;
  /** Aggregate instruction fuel across all workers (default `DEFAULT_LIMITS.fuel`). */
  aggregateFuel?: number;
  /** Wall-clock timeout in milliseconds across the entire scheduled run (default `DEFAULT_LIMITS.timeoutMs`; `< 0` disables). */
  timeoutMs?: number;
  /** Hard linear memory byte cap (default `DEFAULT_LIMITS.maxMemoryBytes`, max 4 GiB). */
  maxMemoryBytes?: number;
  /** Maximum waiters queued at a single byte address (default `64`). */
  maxWaitersPerAddress?: number;
  /** When true, any worker trap halts the entire scheduler immediately (default `false`: isolated). */
  abortOnTrap?: boolean;
  /** When true, `tid === 0` traps on `memory.atomic.wait32`/`wait64` (`[[CanBlock]] = false`). */
  mainThreadNoWait?: boolean;
  /** Enable bounded sparse per-location conflict lint. */
  detectRaces?: boolean;
  /** Unified shadow byte cap for race lint (default `64 MiB`). */
  maxRaceShadowBytes?: number;
  /** Optional deterministic schedule prefix (per decision index) for stateless DPOR replay. */
  forcedPrefix?: readonly number[];
  /** Optional callback invoked at each scheduling decision before stepping `chosenTid`. */
  onDecision?: (decisionIndex: number, chosenTid: number, runnable: readonly number[]) => void;
  /** Optional callback invoked on every linear-memory access event with the active decision index. */
  onMemoryEvent?: (decisionIndex: number, tid: number, addr: number, width: number, kind: RaceAccessKind) => void;
  /** Optional opt-in WebAssembly feature authorizations forwarded to worker instantiation. */
  features?: WasmFeatureSet;
  /** Optional non-memory host imports shared across workers. */
  extraImports?: readonly ImportEntry[];
};

export type WorkerState = "runnable" | "waiting" | "returned" | "trapped";

export type WorkerTrapPhase = "start" | "prepare" | "export";

export type WorkerSummary = {
  tid: number;
  exportName: string;
  status: WorkerState;
  steps: number;
  values: WasmValue[];
  trap: TrapKind | null;
  trapDetail: string | null;
  trapPhase: WorkerTrapPhase | null;
};

export type SchedulerStatus = "completed" | "deadlock" | "out-of-fuel" | "timeout" | "aborted-on-trap";

export type VirtualClock96 = {
  lo: number;
  mid: number;
  hi: number;
};

export type SchedulerRunResult =
  | {
      ok: true;
      status: SchedulerStatus;
      totalSteps: number;
      virtualClockNs: VirtualClock96;
      workers: WorkerSummary[];
      instances: WasmInstance[];
      sharedMemory: HostMemory;
      raceLint: RaceLintReport | null;
      scheduleTrace: number[];
    }
  | {
      ok: false;
      code: string;
      message: string;
    };

type QueuedWaiter = {
  tid: number;
  ea: number;
  width: 4 | 8;
  hasDeadline: boolean;
  deadlineLo: number;
  deadlineMid: number;
  deadlineHi: number;
};

type WorkerSlot = {
  tid: number;
  exportName: string;
  args: WasmValue[];
  inst: WasmInstance;
  state: WorkerState;
  runningStart: boolean;
  steps: number;
  values: WasmValue[];
  trap: TrapKind | null;
  trapDetail: string | null;
  trapPhase: WorkerTrapPhase | null;
};

// ---------------------------------------------------------------------------
// Checked 96-bit unsigned virtual clock helpers (zero BigInt)
// ---------------------------------------------------------------------------

export function clockAddU64(clk: VirtualClock96, addLo: number, addHi: number): VirtualClock96 {
  const s0 = (clk.lo >>> 0) + (addLo >>> 0);
  const c0 = s0 >= 0x100000000 ? 1 : 0;
  const s1 = (clk.mid >>> 0) + (addHi >>> 0) + c0;
  const c1 = s1 >= 0x100000000 ? 1 : 0;
  const s2 = (clk.hi >>> 0) + c1;
  if (s2 >= 0x100000000) {
    // Saturate at 2^96 - 1 rather than ever wrapping around!
    return { lo: 0xffffffff, mid: 0xffffffff, hi: 0xffffffff };
  }
  return { lo: s0 >>> 0, mid: s1 >>> 0, hi: s2 >>> 0 };
}

export function clockCmp(a: VirtualClock96, b: VirtualClock96): number {
  const ah = a.hi >>> 0;
  const bh = b.hi >>> 0;
  if (ah !== bh) return ah < bh ? -1 : 1;
  const am = a.mid >>> 0;
  const bm = b.mid >>> 0;
  if (am !== bm) return am < bm ? -1 : 1;
  const al = a.lo >>> 0;
  const bl = b.lo >>> 0;
  if (al !== bl) return al < bl ? -1 : 1;
  return 0;
}

function nextXorshift32(state: { s: number }): number {
  let x = state.s >>> 0;
  if (x === 0) x = 0x9e3779b9;
  x ^= (x << 13) >>> 0;
  x ^= x >>> 17;
  x ^= (x << 5) >>> 0;
  state.s = x >>> 0;
  return x >>> 0;
}

export function runCooperativeThreads(mod: WasmModule, options: SchedulerOptions = {}): SchedulerRunResult {
  const plan: ThreadPlanEntry[] = [];
  if (options.threadPlan !== undefined) {
    for (let i = 0; i < options.threadPlan.length; i++) {
      const e = options.threadPlan[i] as ThreadPlanEntry;
      plan.push({ tid: e.tid, exportName: e.exportName, args: e.args.slice() });
    }
  } else {
    const count = options.workers !== undefined ? options.workers : 2;
    const expName = options.exportName ?? "";
    const defArgs = options.defaultArgs !== undefined ? options.defaultArgs : [];
    for (let t = 0; t < count; t++) {
      plan.push({ tid: t, exportName: expName, args: defArgs.slice() });
    }
  }

  if (plan.length < 1 || plan.length > HARD_MAX_THREADS) {
    return {
      ok: false,
      code: "invalid-worker-count",
      message: `worker count must be in [1, ${String(HARD_MAX_THREADS)}], got ${String(plan.length)}`,
    };
  }

  // Enforce `shared-import-required`: memory 0 MUST be an imported shared memory with explicit max.
  let memImportMod = "";
  let memImportName = "";
  let memMinPages = 0;
  let memMinPagesHi = 0;
  let memMaxPages: number | null = null;
  let memMaxPagesHi = 0;
  let memIs64 = false;
  let memIsShared = false;
  let foundMemImport = false;
  for (let i = 0; i < mod.imports.length; i++) {
    const imp = mod.imports[i] as WasmModule["imports"][number];
    if (imp.desc.kind === "memory") {
      foundMemImport = true;
      memImportMod = imp.module;
      memImportName = imp.name;
      memMinPages = imp.desc.memoryType.limits.min;
      memMinPagesHi = imp.desc.memoryType.limits.minHi ?? 0;
      memMaxPages = imp.desc.memoryType.limits.max;
      memMaxPagesHi = imp.desc.memoryType.limits.maxHi ?? 0;
      memIs64 = imp.desc.memoryType.limits.memory64 === true;
      memIsShared = imp.desc.memoryType.limits.shared === true;
      break;
    }
  }
  if (!foundMemImport || !memIsShared || memMaxPages === null) {
    return {
      ok: false,
      code: "shared-import-required",
      message: "multi-thread execution requires memory 0 to be an imported shared linear memory (0x03 or 0x07) with explicit max",
    };
  }

  const maxMemoryBytes =
    options.maxMemoryBytes !== undefined
      ? Math.min(options.maxMemoryBytes, WASM_HARD_MAX_MEMORY_BYTES)
      : DEFAULT_LIMITS.maxMemoryBytes;
  const initialByteLen = memMinPages * WASM_PAGE_BYTES;
  if (memMinPagesHi !== 0 || initialByteLen > maxMemoryBytes) {
    return {
      ok: false,
      code: "memory-cap",
      message: `initial shared memory (${String(memMinPages)} pages) exceeds cap of ${String(maxMemoryBytes)} bytes`,
    };
  }

  let sharedMem: HostMemory;
  if (options.sharedMemory !== undefined) {
    const provided = options.sharedMemory;
    if (
      provided.isShared !== true ||
      provided.isMemory64 !== memIs64 ||
      provided.maxPages !== memMaxPages ||
      provided.maxPagesHi !== memMaxPagesHi ||
      provided.bytes.length < initialByteLen ||
      provided.bytes.length > maxMemoryBytes ||
      provided.bytes.length % WASM_PAGE_BYTES !== 0
    ) {
      return {
        ok: false,
        code: "shared-memory-mismatch",
        message: "provided sharedMemory does not match the module's imported shared memory limits",
      };
    }
    sharedMem = provided;
  } else {
    let sharedBytes: Uint8Array;
    try {
      sharedBytes = new Uint8Array(initialByteLen);
    } catch {
      return {
        ok: false,
        code: "memory-cap",
        message: `initial shared memory allocation failed (${String(memMinPages)} pages, ${String(initialByteLen)} bytes)`,
      };
    }

    sharedMem = {
      bytes: sharedBytes,
      maxPages: memMaxPages,
      maxPagesHi: memMaxPagesHi,
      isMemory64: memIs64,
      isShared: true,
    };
  }

  const raceLinter =
    options.detectRaces === true
      ? new SparseRaceLinter(plan.length, options.maxRaceShadowBytes ?? DEFAULT_MAX_RACE_SHADOW_BYTES)
      : null;
  const forcedPrefix = options.forcedPrefix ?? null;
  const onDecision = options.onDecision ?? null;
  const onMemoryEvent = options.onMemoryEvent ?? null;
  let currentDecisionIdx = -1;

  if (options.existingInstances !== undefined) {
    if (options.existingInstances.length !== plan.length) {
      return {
        ok: false,
        code: "existing-instance-mismatch",
        message: `existingInstances length (${String(options.existingInstances.length)}) does not match thread plan (${String(plan.length)})`,
      };
    }
    for (let i = 0; i < options.existingInstances.length; i++) {
      const existing = options.existingInstances[i]!;
      if (existing.module !== mod || existing.memories[0] !== sharedMem) {
        return {
          ok: false,
          code: "existing-instance-mismatch",
          message: `existingInstances[${String(i)}] does not match module or sharedMemory`,
        };
      }
    }
  }

  const nsPerStep = options.nsPerStep !== undefined && options.nsPerStep > 0 ? (options.nsPerStep >>> 0) : DEFAULT_NS_PER_STEP;
  const quantum = options.quantum !== undefined && options.quantum > 0 ? (options.quantum >>> 0) : DEFAULT_QUANTUM;
  const aggregateFuel = options.aggregateFuel !== undefined ? options.aggregateFuel : DEFAULT_LIMITS.fuel;
  const timeoutMs = options.timeoutMs !== undefined ? options.timeoutMs : DEFAULT_LIMITS.timeoutMs;
  const deadlineWallMs = timeoutMs >= 0 ? Date.now() + timeoutMs : -1;
  const maxWaitersPerAddress =
    options.maxWaitersPerAddress !== undefined && options.maxWaitersPerAddress > 0
      ? options.maxWaitersPerAddress
      : DEFAULT_MAX_WAITERS_PER_ADDRESS;
  const abortOnTrap = options.abortOnTrap === true;
  const mainThreadNoWait = options.mainThreadNoWait === true;
  const schedule: SchedulePolicy = options.schedule ?? "round-robin";
  const rngState = { s: (options.scheduleSeed ?? 0x12345678) >>> 0 };

  let clock: VirtualClock96 = { lo: 0, mid: 0, hi: 0 };
  const waiterQueues = new Map<number, QueuedWaiter[]>();
  const workers: WorkerSlot[] = [];

  const memImportEntry: ImportEntry = {
    module: memImportMod,
    name: memImportName,
    kind: "memory",
    func: null,
    global: null,
    table: null,
    memory: sharedMem,
  };
  const allImports: ImportEntry[] = [memImportEntry];
  if (options.extraImports !== undefined) {
    for (let i = 0; i < options.extraImports.length; i++) {
      allImports.push(options.extraImports[i] as ImportEntry);
    }
  }

  const perInstLimits: Partial<RuntimeLimits> = {
    fuel: aggregateFuel,
    timeoutMs: -1, // Wall-clock independent!
    maxMemoryBytes,
    maxCallDepth: DEFAULT_LIMITS.maxCallDepth,
    maxValueStack: DEFAULT_LIMITS.maxValueStack,
    maxTableElements: DEFAULT_LIMITS.maxTableElements,
  };

  for (let i = 0; i < plan.length; i++) {
    const entry = plan[i] as ThreadPlanEntry;
    const tid = i;
    const reusing = options.existingInstances !== undefined;
    let inst: WasmInstance;
    if (reusing) {
      inst = options.existingInstances![i]!;
      inst.limits.fuel = aggregateFuel;
      inst.limits.timeoutMs = -1;
    } else {
      const instRes = instantiateModule(mod, {
        limits: perInstLimits,
        imports: allImports,
        hooks: null,
        deferStart: true,
        features: options.features,
      });
      if (!instRes.ok) {
        return {
          ok: false,
          code: instRes.error,
          message: `worker ${String(tid)} instantiation failed: ${instRes.detail}`,
        };
      }
      inst = instRes.instance;
    }
    if (raceLinter !== null && tid > 0) {
      raceLinter.recordSpawn(0, tid);
    }
    if (raceLinter !== null || onMemoryEvent !== null) {
      const capturedTid = tid;
      inst.onRaceEvent = (addr: number, width: number, kind: RaceAccessKind): void => {
        if (raceLinter !== null) {
          raceLinter.recordAccess(capturedTid, addr, width, kind);
        }
        if (onMemoryEvent !== null && currentDecisionIdx >= 0) {
          onMemoryEvent(currentDecisionIdx, capturedTid, addr, width, kind);
        }
      };
    }

    const capturedTid = tid;
    inst.schedulerBridge = {
      mainThreadNoWait: mainThreadNoWait && capturedTid === 0,
      notifyWaiters: (ea: number, count: number): number => {
        const q = waiterQueues.get(ea);
        if (q === undefined || q.length === 0 || count === 0) return 0;
        const toWake = count < q.length ? count : q.length;
        const notifyClock = raceLinter !== null ? raceLinter.recordNotify(capturedTid) : null;
        for (let k = 0; k < toWake; k++) {
          const waiter = q.shift() as QueuedWaiter;
          const wSlot = workers[waiter.tid] as WorkerSlot;
          if (wSlot.state === "waiting") {
            completeBlockedWait(wSlot.inst, 0);
            wSlot.state = "runnable";
            if (raceLinter !== null && notifyClock !== null) {
              raceLinter.recordWake(waiter.tid, notifyClock);
            }
          }
        }
        if (q.length === 0) waiterQueues.delete(ea);
        return toWake;
      },
      enqueueWait: (ea: number, width: 4 | 8, timeoutLo: number, timeoutHi: number): string | null => {
        let q = waiterQueues.get(ea);
        if (q === undefined) {
          q = [];
          waiterQueues.set(ea, q);
        }
        if (q.length >= maxWaitersPerAddress) {
          return `waiter queue at address ${String(ea)} exceeded cap (${String(maxWaitersPerAddress)})`;
        }
        const isNegative = (timeoutHi & 0x80000000) !== 0;
        let dlLo = 0;
        let dlMid = 0;
        let dlHi = 0;
        if (!isNegative) {
          const dl = clockAddU64(clock, timeoutLo, timeoutHi);
          dlLo = dl.lo;
          dlMid = dl.mid;
          dlHi = dl.hi;
        }
        q.push({
          tid: capturedTid,
          ea,
          width,
          hasDeadline: !isNegative,
          deadlineLo: dlLo,
          deadlineMid: dlMid,
          deadlineHi: dlHi,
        });
        const wSlot = workers[capturedTid] as WorkerSlot;
        wSlot.state = "waiting";
        return null;
      },
    };

    const hasStart = !reusing && mod.startFunc !== null;
    if (hasStart) {
      const prep = prepareCallByIndex(inst, mod.startFunc as number, []);
      if (!prep.ok) {
        return { ok: false, code: prep.error, message: `worker ${String(tid)} start prepare failed: ${prep.detail}` };
      }
    } else {
      const prep = prepareCall(inst, entry.exportName, entry.args);
      if (!prep.ok) {
        return { ok: false, code: prep.error, message: `worker ${String(tid)} export '${entry.exportName}' prepare failed: ${prep.detail}` };
      }
    }

    workers.push({
      tid,
      exportName: entry.exportName,
      args: entry.args,
      inst,
      state: "runnable",
      runningStart: hasStart,
      steps: 0,
      values: [],
      trap: null,
      trapDetail: null,
      trapPhase: null,
    });
  }

  /* Apply initialWrites after instantiation (so active data segments do not overwrite test
   * patches) and before any worker executes its deferred start function or export. */
  if (options.initialWrites !== undefined) {
    for (let i = 0; i < options.initialWrites.length; i++) {
      const w = options.initialWrites[i]!;
      if (w.offset < 0 || w.offset + w.bytes.length > sharedMem.bytes.length) {
        return {
          ok: false,
          code: "memory-out-of-bounds",
          message: `initial write [${String(w.offset)}, +${String(w.bytes.length)}) exceeds shared memory`,
        };
      }
      for (let k = 0; k < w.bytes.length; k++) {
        sharedMem.bytes[w.offset + k] = (w.bytes[k] as number) & 0xff;
      }
      if (raceLinter !== null) raceLinter.recordHostInitWrite(w.offset, w.bytes.length);
    }
  }

  const expireTimedWaiters = (): number => {
    let woken = 0;
    const emptyAddrs: number[] = [];
    waiterQueues.forEach((q, ea) => {
      let writeIdx = 0;
      for (let i = 0; i < q.length; i++) {
        const w = q[i] as QueuedWaiter;
        if (w.hasDeadline && clockCmp(clock, { lo: w.deadlineLo, mid: w.deadlineMid, hi: w.deadlineHi }) >= 0) {
          const slot = workers[w.tid] as WorkerSlot;
          if (slot.state === "waiting") {
            completeBlockedWait(slot.inst, 2);
            slot.state = "runnable";
            woken += 1;
          }
        } else {
          q[writeIdx] = w;
          writeIdx += 1;
        }
      }
      q.length = writeIdx;
      if (q.length === 0) emptyAddrs.push(ea);
    });
    for (let i = 0; i < emptyAddrs.length; i++) {
      waiterQueues.delete(emptyAddrs[i] as number);
    }
    return woken;
  };

  const findEarliestFiniteDeadline = (): VirtualClock96 | null => {
    let best: VirtualClock96 | null = null;
    waiterQueues.forEach((q) => {
      for (let i = 0; i < q.length; i++) {
        const w = q[i] as QueuedWaiter;
        if (!w.hasDeadline) continue;
        const cand: VirtualClock96 = { lo: w.deadlineLo, mid: w.deadlineMid, hi: w.deadlineHi };
        if (best === null || clockCmp(cand, best) < 0) {
          best = cand;
        }
      }
    });
    return best;
  };

  let totalSteps = 0;
  let aggregateFuelRemaining = aggregateFuel;
  let rrCursor = 0;
  let finalStatus: SchedulerStatus = "completed";
  const scheduleTrace: number[] = [];

    let decisionCount = 0;
    while (true) {
      const runnable: number[] = [];
      let waitingCount = 0;
      for (let i = 0; i < workers.length; i++) {
        const st = (workers[i] as WorkerSlot).state;
        if (st === "runnable") runnable.push(i);
        else if (st === "waiting") waitingCount += 1;
      }

      if (runnable.length === 0) {
        if (waitingCount === 0) {
          finalStatus = "completed";
          break;
        }
        // Fast-forward virtual clock ONLY when 0 threads are runnable!
        const earliest = findEarliestFiniteDeadline();
        if (earliest === null) {
          finalStatus = "deadlock";
          break;
        }
        if (clockCmp(earliest, clock) > 0) {
          clock = earliest;
        }
        const woken = expireTimedWaiters();
        if (woken === 0) {
          finalStatus = "deadlock";
          break;
        }
        continue;
      }

      let chosenTid: number;
      if (forcedPrefix !== null) {
        if (decisionCount < forcedPrefix.length) {
          const want = forcedPrefix[decisionCount] as number;
          chosenTid =
            want >= 0 && want < workers.length && (workers[want] as WorkerSlot).state === "runnable"
              ? want
              : (runnable[0] as number);
        } else {
          chosenTid = runnable[0] as number;
        }
      } else if (schedule === "random") {
        chosenTid = runnable[nextXorshift32(rngState) % runnable.length] as number;
      } else {
        let picked = runnable[0] as number;
        for (let k = 0; k < workers.length; k++) {
          const cand = (rrCursor + k) % workers.length;
          if ((workers[cand] as WorkerSlot).state === "runnable") {
            picked = cand;
            rrCursor = (cand + 1) % workers.length;
            break;
          }
        }
        chosenTid = picked;
      }
      currentDecisionIdx = decisionCount;
      if (onDecision !== null) {
        onDecision(decisionCount, chosenTid, runnable);
      }
      decisionCount += 1;

    const w = workers[chosenTid] as WorkerSlot;
    for (let qStep = 0; qStep < quantum; qStep++) {
      if (w.state !== "runnable") break;
      if (aggregateFuelRemaining <= 0) {
        finalStatus = "out-of-fuel";
        break;
      }
      if (deadlineWallMs >= 0 && (timeoutMs === 0 || (totalSteps & 63) === 0) && Date.now() >= deadlineWallMs) {
        finalStatus = "timeout";
        break;
      }
      const fuelBefore = w.inst.fuelConsumed;
      w.inst.fuelRemaining = aggregateFuelRemaining;
      w.inst.deadlineWallMs = deadlineWallMs;
      const res = step(w.inst);
      const spent = w.inst.fuelConsumed - fuelBefore;
      aggregateFuelRemaining -= spent > 0 ? spent : 1;
      totalSteps += 1;
      w.steps += 1;
      if (scheduleTrace.length < 4096) scheduleTrace.push(chosenTid);

      if (res.status === "stopped" && res.reason === "out-of-fuel") {
        aggregateFuelRemaining = 0;
        finalStatus = "out-of-fuel";
        break;
      }
      if (res.status === "stopped" && res.reason === "timeout") {
        finalStatus = "timeout";
        break;
      }

      // Advance checked 96-bit virtual clock and check instruction-boundary timeout expiry AFTER
      // the step (so same-tick `notify` already won the tie and removed the waiter once!).
      clock = clockAddU64(clock, nsPerStep, 0);
      expireTimedWaiters();

      if (res.status === "returned") {
        if (w.runningStart) {
          w.runningStart = false;
          const prep = prepareCall(w.inst, w.exportName, w.args);
          if (!prep.ok) {
            w.state = "trapped";
            w.trap = "host-trap";
            w.trapDetail = `export '${w.exportName}' prepare failed after start: ${prep.detail}`;
            w.trapPhase = "prepare";
            if (abortOnTrap) {
              finalStatus = "aborted-on-trap";
              break;
            }
          }
        } else {
          w.state = "returned";
          w.values = res.values;
        }
      } else if (res.status === "trapped") {
        w.state = "trapped";
        w.trap = res.trap;
        w.trapDetail = res.detail;
        w.trapPhase = w.runningStart ? "start" : "export";
        if (abortOnTrap) {
          finalStatus = "aborted-on-trap";
          break;
        }
      } else if (res.status === "stopped") {
        if (res.reason === "blocked-wait") {
          // `enqueueWait` already set `w.state = "waiting"`.
          break;
        }
        w.state = "trapped";
        w.trap = "host-trap";
        w.trapDetail = `unexpected stop (${res.reason}): ${res.detail}`;
        w.trapPhase = w.runningStart ? "start" : "export";
        if (abortOnTrap) {
          finalStatus = "aborted-on-trap";
          break;
        }
      }
    }

    if (finalStatus === "out-of-fuel" || finalStatus === "timeout" || finalStatus === "aborted-on-trap") {
      break;
    }
  }

  const summaries: WorkerSummary[] = [];
  const workerInstances: WasmInstance[] = [];
  for (let i = 0; i < workers.length; i++) {
    const w = workers[i] as WorkerSlot;
    summaries.push({
      tid: w.tid,
      exportName: w.exportName,
      status: w.state,
      steps: w.steps,
      values: w.values,
      trap: w.trap,
      trapDetail: w.trapDetail,
      trapPhase: w.trapPhase,
    });
    workerInstances.push(w.inst);
  }

  return {
    ok: true,
    status: finalStatus,
    totalSteps,
    virtualClockNs: clock,
    workers: summaries,
    instances: workerInstances,
    sharedMemory: sharedMem,
    raceLint: raceLinter !== null ? raceLinter.report() : null,
    scheduleTrace,
  };
}
