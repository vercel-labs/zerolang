/**
 * Multi-core scheduling diagnostic for `zero profile --sched-input <path>`.
 *
 * Parses Linux `perf script` / `ftrace` scheduling traces (`sched_switch`, `sched_wakeup`,
 * `sched_wakeup_new`, `sched_migrate_task`) or structured `zero-sched-trace-v1` JSON traces
 * and computes per-worker run/wait/sleep time, runqueue stalls, preemptions, core placement,
 * migrations, and same-core worker co-scheduling collisions (`two-workers-same-core`).
 *
 * Pure read-only analysis ("lab equipment"): inspects trace text only, never spawns
 * privileged processes or modifies binaries.
 */

import { asArr, asObj, asSafeInt, asString, objGet, parseJson } from "../catalog/json.ts";

export const SCHED_PROFILE_SCHEMA = "zero-sched-profile-v1";
export const SCHED_TRACE_JSON_SCHEMA = "zero-sched-trace-v1";
export const MAX_SCHED_FILE_BYTES = 16 * 1024 * 1024;
export const MAX_SCHED_EVENTS = 500_000;
export const MAX_SCHED_LINES = 1_000_000;
export const MAX_SCHED_LINE_CHARS = 4096;
export const MAX_SCHED_WORKERS = 4096;
export const MAX_SCHED_CORES = 1024;
export const MAX_SCHED_CPU_ID = 4095;
export const MAX_SCHED_COLLISIONS = 4096;
export const MAX_RUNNABLE_WAITERS_PER_CORE = 64;
export const MAX_OVERLAP_CHECKS = 500_000;
export const MAX_SCHED_WARNINGS = 256;
export const MAX_COMM_LEN = 64;
export const DEFAULT_STALL_THRESHOLD_US = 1000;

export type SchedSwitchEvent = {
  readonly kind: "switch";
  readonly tsNs: number;
  readonly cpu: number;
  readonly seq: number;
  readonly prevComm: string;
  readonly prevPid: number;
  readonly prevState: string;
  readonly nextComm: string;
  readonly nextPid: number;
};

export type SchedWakeupEvent = {
  readonly kind: "wakeup";
  readonly tsNs: number;
  readonly cpu: number;
  readonly seq: number;
  readonly comm: string;
  readonly pid: number;
  readonly targetCpu: number;
};

export type SchedMigrateEvent = {
  readonly kind: "migrate";
  readonly tsNs: number;
  readonly cpu: number;
  readonly seq: number;
  readonly comm: string;
  readonly pid: number;
  readonly origCpu: number;
  readonly destCpu: number;
};

export type SchedEvent = SchedSwitchEvent | SchedWakeupEvent | SchedMigrateEvent;

export type SchedParseResult =
  | { readonly ok: true; readonly format: "perf-script" | "json"; readonly events: SchedEvent[] }
  | { readonly ok: false; readonly code: "sched-empty" | "sched-invalid" | "sched-too-large"; readonly message: string; readonly line?: number };

export type WorkerCorePlacement = {
  readonly core: number;
  readonly run_ns: number;
  readonly switches_in: number;
};

export type WorkerSchedSummary = {
  readonly tid: number;
  readonly comm: string;
  readonly run_ns: number;
  readonly wait_ns: number;
  readonly sleep_ns: number;
  readonly wait_ratio_permille: number;
  readonly max_wait_ns: number;
  readonly stall_count: number;
  readonly switches_in: number;
  readonly preemptions: number;
  readonly migrations: number;
  readonly primary_core: number | null;
  readonly cores_used: WorkerCorePlacement[];
};

export type CoreSchedSummary = {
  readonly core: number;
  readonly total_run_ns: number;
  readonly distinct_workers: number;
  readonly worker_tids: number[];
  readonly contention_events: number;
  readonly contention_ns: number;
};

export type CoreCollision = {
  readonly core: number;
  readonly worker_a_tid: number;
  readonly worker_a_comm: string;
  readonly worker_b_tid: number;
  readonly worker_b_comm: string;
  readonly collisions: number;
  readonly preemptions: number;
  readonly contention_ns: number;
};

export type SchedWarning = {
  readonly severity: "high" | "medium" | "low";
  readonly code: "two-workers-same-core" | "runqueue-stall" | "excessive-migrations" | "analysis-truncated";
  readonly message: string;
  readonly core?: number;
  readonly tids: number[];
};

export type SchedProfileReport = {
  readonly schema: typeof SCHED_PROFILE_SCHEMA;
  readonly ok: true;
  readonly code: "sched-profiled";
  readonly format: "perf-script" | "json";
  readonly trace_duration_ns: number;
  readonly event_count: number;
  readonly worker_count: number;
  readonly core_count: number;
  readonly stall_threshold_us: number;
  readonly has_same_core_collision: boolean;
  readonly truncated: boolean;
  readonly truncation_reasons: string[];
  readonly workers: WorkerSchedSummary[];
  readonly cores: CoreSchedSummary[];
  readonly core_collisions: CoreCollision[];
  readonly warnings: SchedWarning[];
};

export type SchedAnalyzeOptions = {
  readonly workerFilter?: string | null;
  readonly stallThresholdUs?: number;
};

function isSwapper(pid: number, comm: string): boolean {
  return pid === 0 || comm.startsWith("swapper");
}

function isRunnablePrevState(prevState: string): boolean {
  return prevState === "R" || prevState === "R+" || prevState.startsWith("R|");
}

/** Strips ASCII/C1 control characters and caps length so untrusted trace `comm` names cannot inject escapes or bloat output. */
function sanitizeComm(raw: string): string {
  let out = "";
  const limit = raw.length < MAX_COMM_LEN ? raw.length : MAX_COMM_LEN;
  for (let i = 0; i < limit; i++) {
    const ch = raw.charCodeAt(i);
    if (ch >= 0x20 && ch !== 0x7f && (ch < 0x80 || ch > 0x9f)) {
      out += raw.charAt(i);
    }
  }
  return out.trim();
}

function addSafeInt(a: number, b: number): number {
  if (b <= 0) return a;
  const sum = a + b;
  return sum <= Number.MAX_SAFE_INTEGER ? sum : Number.MAX_SAFE_INTEGER;
}

/**
 * Parses a decimal seconds timestamp like `1234.567890` into exact integer nanoseconds
 * without float rounding drift on fractional digits.
 */
function parseSecondsToNs(text: string): number | null {
  const clean = text.endsWith(":") ? text.slice(0, -1) : text;
  if (!/^[0-9]+(?:\.[0-9]{1,9})?$/.test(clean)) return null;
  const dot = clean.indexOf(".");
  if (dot < 0) {
    const sec = Number(clean);
    if (!Number.isSafeInteger(sec) || sec < 0) return null;
    const ns = sec * 1_000_000_000;
    return Number.isSafeInteger(ns) ? ns : null;
  }
  const secPart = Number(clean.slice(0, dot));
  const fracRaw = clean.slice(dot + 1);
  const fracPadded = (fracRaw + "000000000").slice(0, 9);
  const fracPart = Number(fracPadded);
  if (!Number.isSafeInteger(secPart) || !Number.isSafeInteger(fracPart)) return null;
  const total = secPart * 1_000_000_000 + fracPart;
  return Number.isSafeInteger(total) ? total : null;
}

function parseNonNegInt(text: string): number | null {
  if (!/^[0-9]{1,15}$/.test(text)) return null;
  const n = Number(text);
  return Number.isSafeInteger(n) && n >= 0 ? n : null;
}

function extractKv(payload: string, key: string): string | null {
  const marker = key + "=";
  let pos = 0;
  while (pos < payload.length) {
    const idx = payload.indexOf(marker, pos);
    if (idx < 0) return null;
    if (idx > 0 && payload.charAt(idx - 1) !== " " && payload.charAt(idx - 1) !== "\t") {
      pos = idx + marker.length;
      continue;
    }
    const valStart = idx + marker.length;
    if (key === "comm" || key === "prev_comm" || key === "next_comm") {
      const nextKey = key === "prev_comm" ? " prev_pid=" : key === "next_comm" ? " next_pid=" : " pid=";
      const end = payload.indexOf(nextKey, valStart);
      if (end > valStart) return payload.slice(valStart, end).trim();
    }
    let end = valStart;
    while (end < payload.length && payload.charAt(end) !== " " && payload.charAt(end) !== "\t") {
      end++;
    }
    return payload.slice(valStart, end);
  }
  return null;
}

function parseJsonSchedTrace(text: string): SchedParseResult {
  const parsed = parseJson(text);
  if (parsed.ok === false) {
    return { ok: false, code: "sched-invalid", message: "invalid JSON scheduling trace: " + parsed.message };
  }
  const root = asObj(parsed.value);
  if (root === null) {
    return { ok: false, code: "sched-invalid", message: "JSON scheduling trace must be an object" };
  }
  if (asString(objGet(root, "schema")) !== SCHED_TRACE_JSON_SCHEMA) {
    return {
      ok: false,
      code: "sched-invalid",
      message: `JSON scheduling trace schema must be "${SCHED_TRACE_JSON_SCHEMA}"`,
    };
  }
  const rawEvents = asArr(objGet(root, "events"));
  if (rawEvents === null) {
    return { ok: false, code: "sched-invalid", message: "JSON scheduling trace must contain an events array" };
  }
  if (rawEvents.length === 0) {
    return { ok: false, code: "sched-empty", message: "scheduling trace contains no events" };
  }
  if (rawEvents.length > MAX_SCHED_EVENTS) {
    return {
      ok: false,
      code: "sched-too-large",
      message: `scheduling trace exceeds ${String(MAX_SCHED_EVENTS)} events`,
    };
  }

  const events: SchedEvent[] = [];
  for (let i = 0; i < rawEvents.length; i++) {
    const e = asObj(rawEvents[i] ?? null);
    if (e === null) {
      return { ok: false, code: "sched-invalid", message: `events[${String(i)}] must be an object` };
    }
    const tsNs = asSafeInt(objGet(e, "ts_ns"));
    const cpu = asSafeInt(objGet(e, "cpu"));
    const kind = asString(objGet(e, "event"));
    if (tsNs === null || tsNs < 0) {
      return { ok: false, code: "sched-invalid", message: `events[${String(i)}].ts_ns must be a non-negative safe integer` };
    }
    if (cpu === null || cpu < 0 || cpu > MAX_SCHED_CPU_ID) {
      return { ok: false, code: "sched-invalid", message: `events[${String(i)}].cpu must be a valid core index (0..${String(MAX_SCHED_CPU_ID)})` };
    }
    if (kind === "switch") {
      const prevPid = asSafeInt(objGet(e, "prev_pid"));
      const nextPid = asSafeInt(objGet(e, "next_pid"));
      if (prevPid === null || prevPid < 0) {
        return { ok: false, code: "sched-invalid", message: `events[${String(i)}].prev_pid must be a non-negative integer` };
      }
      if (nextPid === null || nextPid < 0) {
        return { ok: false, code: "sched-invalid", message: `events[${String(i)}].next_pid must be a non-negative integer` };
      }
      const prevComm = sanitizeComm(asString(objGet(e, "prev_comm")) ?? ("tid-" + String(prevPid))) || ("tid-" + String(prevPid));
      const nextComm = sanitizeComm(asString(objGet(e, "next_comm")) ?? ("tid-" + String(nextPid))) || ("tid-" + String(nextPid));
      const prevState = sanitizeComm(asString(objGet(e, "prev_state")) ?? "S") || "S";
      events.push({ kind: "switch", tsNs, cpu, seq: i, prevComm, prevPid, prevState, nextComm, nextPid });
    } else if (kind === "wakeup") {
      const pid = asSafeInt(objGet(e, "pid"));
      if (pid === null || pid < 0) {
        return { ok: false, code: "sched-invalid", message: `events[${String(i)}].pid must be a non-negative integer` };
      }
      const rawTarget = objGet(e, "target_cpu");
      const targetCpu = rawTarget === null ? cpu : asSafeInt(rawTarget);
      if (targetCpu === null || targetCpu < 0 || targetCpu > MAX_SCHED_CPU_ID) {
        return { ok: false, code: "sched-invalid", message: `events[${String(i)}].target_cpu must be a valid core index (0..${String(MAX_SCHED_CPU_ID)})` };
      }
      const comm = sanitizeComm(asString(objGet(e, "comm")) ?? ("tid-" + String(pid))) || ("tid-" + String(pid));
      events.push({ kind: "wakeup", tsNs, cpu, seq: i, comm, pid, targetCpu });
    } else if (kind === "migrate") {
      const pid = asSafeInt(objGet(e, "pid"));
      const origCpu = asSafeInt(objGet(e, "orig_cpu"));
      const destCpu = asSafeInt(objGet(e, "dest_cpu"));
      if (
        pid === null || pid < 0 ||
        origCpu === null || origCpu < 0 || origCpu > MAX_SCHED_CPU_ID ||
        destCpu === null || destCpu < 0 || destCpu > MAX_SCHED_CPU_ID
      ) {
        return { ok: false, code: "sched-invalid", message: `events[${String(i)}] migrate requires valid pid and orig_cpu/dest_cpu in 0..${String(MAX_SCHED_CPU_ID)}` };
      }
      const comm = sanitizeComm(asString(objGet(e, "comm")) ?? ("tid-" + String(pid))) || ("tid-" + String(pid));
      events.push({ kind: "migrate", tsNs, cpu, seq: i, comm, pid, origCpu, destCpu });
    } else {
      return {
        ok: false,
        code: "sched-invalid",
        message: `events[${String(i)}].event must be "switch", "wakeup", or "migrate"`,
      };
    }
  }
  return { ok: true, format: "json", events };
}

/** Reads up to `maxTokens` whitespace-separated tokens from `s` without splitting the full line. */
function readLeadingTokens(s: string, maxTokens: number): { tokens: string[]; ends: number[] } {
  const tokens: string[] = [];
  const ends: number[] = [];
  let pos = 0;
  const n = s.length;
  while (pos < n && tokens.length < maxTokens) {
    while (pos < n && (s.charCodeAt(pos) === 32 || s.charCodeAt(pos) === 9)) pos++;
    if (pos >= n) break;
    const start = pos;
    while (pos < n && s.charCodeAt(pos) !== 32 && s.charCodeAt(pos) !== 9) pos++;
    tokens.push(s.slice(start, pos));
    ends.push(pos);
  }
  return { tokens, ends };
}

/**
 * Parses either a `perf script` / `ftrace` scheduling trace or a `zero-sched-trace-v1` JSON trace.
 */
export function parseSchedTrace(text: string): SchedParseResult {
  if (text.length > MAX_SCHED_FILE_BYTES) {
    return {
      ok: false,
      code: "sched-too-large",
      message: `scheduling trace exceeds ${String(MAX_SCHED_FILE_BYTES)} bytes`,
    };
  }
  const trimmedStart = text.trimStart();
  if (trimmedStart.length === 0) {
    return { ok: false, code: "sched-empty", message: "scheduling trace is empty" };
  }
  if (trimmedStart.startsWith("{")) {
    return parseJsonSchedTrace(text);
  }

  const events: SchedEvent[] = [];
  let lineStart = 0;
  let lineNum = 0;
  const totalLen = text.length;
  while (lineStart <= totalLen) {
    const nl = text.indexOf("\n", lineStart);
    const lineEnd = nl < 0 ? totalLen : nl;
    lineNum++;
    if (lineNum > MAX_SCHED_LINES) {
      return {
        ok: false,
        code: "sched-too-large",
        message: `scheduling trace exceeds ${String(MAX_SCHED_LINES)} lines`,
        line: lineNum,
      };
    }
    const lineLen = lineEnd - lineStart;
    if (lineLen > MAX_SCHED_LINE_CHARS) {
      return {
        ok: false,
        code: "sched-invalid",
        message: `line ${String(lineNum)}: exceeds ${String(MAX_SCHED_LINE_CHARS)} character limit`,
        line: lineNum,
      };
    }
    const rawLine = text.slice(lineStart, lineEnd).trim();
    lineStart = nl < 0 ? totalLen + 1 : nl + 1;
    if (rawLine.length === 0 || rawLine.startsWith("#")) continue;

    const lBracket = rawLine.indexOf("[");
    const rBracket = lBracket >= 0 ? rawLine.indexOf("]", lBracket + 1) : -1;
    if (lBracket < 0 || rBracket < 0) continue;

    const cpuText = rawLine.slice(lBracket + 1, rBracket).trim();
    const cpu = parseNonNegInt(cpuText);
    if (cpu === null || cpu > MAX_SCHED_CPU_ID) continue;

    const afterCpu = rawLine.slice(rBracket + 1).trimStart();
    const leading = readLeadingTokens(afterCpu, 6);
    const parts = leading.tokens;
    let tsNs: number | null = null;
    let eventTokIdx = -1;
    for (let p = 0; p < parts.length && p < 4; p++) {
      const tok = parts[p] as string;
      if (tok.endsWith(":")) {
        const parsed = parseSecondsToNs(tok);
        if (parsed !== null) {
          tsNs = parsed;
          eventTokIdx = p + 1;
          break;
        }
      }
    }
    if (tsNs === null || eventTokIdx < 0 || eventTokIdx >= parts.length) continue;

    const eventTok = parts[eventTokIdx] as string;
    const eventName = eventTok.endsWith(":") ? eventTok.slice(0, -1) : eventTok;
    const payloadStart = leading.ends[eventTokIdx] as number;
    const payload = afterCpu.slice(payloadStart).trim();

    if (eventName === "sched:sched_switch" || eventName === "sched_switch") {
      const prevPidStr = extractKv(payload, "prev_pid");
      const nextPidStr = extractKv(payload, "next_pid");
      const prevPid = prevPidStr !== null ? parseNonNegInt(prevPidStr) : null;
      const nextPid = nextPidStr !== null ? parseNonNegInt(nextPidStr) : null;
      if (prevPid === null || nextPid === null) {
        return {
          ok: false,
          code: "sched-invalid",
          message: `line ${String(lineNum)}: malformed sched_switch event`,
          line: lineNum,
        };
      }
      const prevComm = sanitizeComm(extractKv(payload, "prev_comm") ?? ("tid-" + String(prevPid))) || ("tid-" + String(prevPid));
      const nextComm = sanitizeComm(extractKv(payload, "next_comm") ?? ("tid-" + String(nextPid))) || ("tid-" + String(nextPid));
      const prevState = sanitizeComm(extractKv(payload, "prev_state") ?? "S") || "S";
      events.push({ kind: "switch", tsNs, cpu, seq: events.length, prevComm, prevPid, prevState, nextComm, nextPid });
    } else if (
      eventName === "sched:sched_wakeup" ||
      eventName === "sched_wakeup" ||
      eventName === "sched:sched_wakeup_new" ||
      eventName === "sched_wakeup_new"
    ) {
      const pidStr = extractKv(payload, "pid");
      const pid = pidStr !== null ? parseNonNegInt(pidStr) : null;
      if (pid === null) {
        return {
          ok: false,
          code: "sched-invalid",
          message: `line ${String(lineNum)}: malformed sched_wakeup event`,
          line: lineNum,
        };
      }
      const targetStr = extractKv(payload, "target_cpu");
      const parsedTarget = targetStr !== null ? parseNonNegInt(targetStr) : null;
      const targetCpu = parsedTarget !== null && parsedTarget <= MAX_SCHED_CPU_ID ? parsedTarget : cpu;
      const comm = sanitizeComm(extractKv(payload, "comm") ?? ("tid-" + String(pid))) || ("tid-" + String(pid));
      events.push({ kind: "wakeup", tsNs, cpu, seq: events.length, comm, pid, targetCpu });
    } else if (eventName === "sched:sched_migrate_task" || eventName === "sched_migrate_task") {
      const pidStr = extractKv(payload, "pid");
      const origStr = extractKv(payload, "orig_cpu");
      const destStr = extractKv(payload, "dest_cpu");
      const pid = pidStr !== null ? parseNonNegInt(pidStr) : null;
      const origCpu = origStr !== null ? parseNonNegInt(origStr) : null;
      const destCpu = destStr !== null ? parseNonNegInt(destStr) : null;
      if (
        pid === null ||
        origCpu === null || origCpu > MAX_SCHED_CPU_ID ||
        destCpu === null || destCpu > MAX_SCHED_CPU_ID
      ) {
        return {
          ok: false,
          code: "sched-invalid",
          message: `line ${String(lineNum)}: malformed sched_migrate_task event`,
          line: lineNum,
        };
      }
      const comm = sanitizeComm(extractKv(payload, "comm") ?? ("tid-" + String(pid))) || ("tid-" + String(pid));
      events.push({ kind: "migrate", tsNs, cpu, seq: events.length, comm, pid, origCpu, destCpu });
    }

    if (events.length > MAX_SCHED_EVENTS) {
      return {
        ok: false,
        code: "sched-too-large",
        message: `scheduling trace exceeds ${String(MAX_SCHED_EVENTS)} events`,
        line: lineNum,
      };
    }
  }

  if (events.length === 0) {
    return {
      ok: false,
      code: "sched-empty",
      message: "no sched_switch, sched_wakeup, or sched_migrate_task events found in trace",
    };
  }
  return { ok: true, format: "perf-script", events };
}

type WorkerAcc = {
  tid: number;
  comm: string;
  state: "unknown" | "running" | "runnable" | "sleeping";
  stateSinceNs: number;
  waitCpuSinceNs: number;
  currentCpu: number | null;
  waitCpu: number | null;
  lastCpu: number | null;
  runNs: number;
  waitNs: number;
  sleepNs: number;
  maxWaitNs: number;
  stallCount: number;
  switchesIn: number;
  preemptions: number;
  migrations: number;
  coreRunNs: Map<number, { runNs: number; switchesIn: number }>;
};

type CollisionAcc = {
  core: number;
  aTid: number;
  bTid: number;
  collisions: number;
  preemptions: number;
  contentionNs: number;
};

type CoreAcc = {
  core: number;
  totalRunNs: number;
  runningTid: number | null;
  runningSinceNs: number;
  workerTids: Set<number>;
  runnableWaiters: Set<number>;
  contentionEvents: number;
  contentionNs: number;
};

/**
 * Analyzes parsed scheduling events into per-worker run/wait/sleep metrics,
 * core placement maps, and same-core co-scheduling collision diagnostics.
 */
export function analyzeSchedEvents(
  rawEvents: readonly SchedEvent[],
  format: "perf-script" | "json",
  options: SchedAnalyzeOptions = {},
): SchedProfileReport {
  const filter = options.workerFilter !== undefined && options.workerFilter !== null && options.workerFilter.length > 0
    ? options.workerFilter.toLowerCase()
    : null;
  const stallThresholdUs =
    options.stallThresholdUs !== undefined && Number.isSafeInteger(options.stallThresholdUs) && options.stallThresholdUs > 0
      ? options.stallThresholdUs
      : DEFAULT_STALL_THRESHOLD_US;
  const stallThresholdNs = stallThresholdUs * 1000;

  const events: SchedEvent[] = rawEvents.slice();
  events.sort((a, b) => (a.tsNs !== b.tsNs ? a.tsNs - b.tsNs : a.seq - b.seq));

  const firstTs = events.length > 0 ? (events[0] as SchedEvent).tsNs : 0;
  const lastTs = events.length > 0 ? (events[events.length - 1] as SchedEvent).tsNs : 0;

  const workers = new Map<number, WorkerAcc>();
  const cores = new Map<number, CoreAcc>();
  const collisions = new Map<string, CollisionAcc>();
  const truncationReasons = new Set<string>();

  const matchesFilter = (pid: number, comm: string): boolean => {
    if (isSwapper(pid, comm)) return false;
    if (filter === null) return true;
    return comm.toLowerCase().includes(filter) || String(pid) === filter;
  };

  const getCore = (cpu: number): CoreAcc | null => {
    let c = cores.get(cpu);
    if (c === undefined) {
      if (cores.size >= MAX_SCHED_CORES) {
        truncationReasons.add("max-cores");
        return null;
      }
      c = {
        core: cpu,
        totalRunNs: 0,
        runningTid: null,
        runningSinceNs: firstTs,
        workerTids: new Set<number>(),
        runnableWaiters: new Set<number>(),
        contentionEvents: 0,
        contentionNs: 0,
      };
      cores.set(cpu, c);
    }
    return c;
  };

  const getWorker = (pid: number, comm: string, tsNs: number): WorkerAcc | null => {
    if (!matchesFilter(pid, comm)) return null;
    let w = workers.get(pid);
    if (w === undefined) {
      if (workers.size >= MAX_SCHED_WORKERS) {
        truncationReasons.add("max-workers");
        return null;
      }
      w = {
        tid: pid,
        comm,
        state: "unknown",
        stateSinceNs: tsNs,
        waitCpuSinceNs: tsNs,
        currentCpu: null,
        waitCpu: null,
        lastCpu: null,
        runNs: 0,
        waitNs: 0,
        sleepNs: 0,
        maxWaitNs: 0,
        stallCount: 0,
        switchesIn: 0,
        preemptions: 0,
        migrations: 0,
        coreRunNs: new Map<number, { runNs: number; switchesIn: number }>(),
      };
      workers.set(pid, w);
    } else if (comm.length > 0 && w.comm.startsWith("tid-")) {
      w.comm = comm;
    }
    return w;
  };

  const recordCollision = (core: number, tid1: number, tid2: number, contentionNs: number, isPreemption: boolean): void => {
    if (tid1 === tid2) return;
    const aTid = tid1 < tid2 ? tid1 : tid2;
    const bTid = tid1 < tid2 ? tid2 : tid1;
    const key = `${String(core)}:${String(aTid)}:${String(bTid)}`;
    let acc = collisions.get(key);
    if (acc === undefined) {
      if (collisions.size >= MAX_SCHED_COLLISIONS) {
        truncationReasons.add("max-collisions");
        return;
      }
      acc = { core, aTid, bTid, collisions: 0, preemptions: 0, contentionNs: 0 };
      collisions.set(key, acc);
    }
    acc.collisions++;
    if (isPreemption) acc.preemptions++;
    acc.contentionNs = addSafeInt(acc.contentionNs, contentionNs);
    const coreAcc = getCore(core);
    if (coreAcc !== null) {
      coreAcc.contentionEvents++;
      coreAcc.contentionNs = addSafeInt(coreAcc.contentionNs, contentionNs);
    }
  };

  const setWaitCpu = (w: WorkerAcc, newCpu: number | null): void => {
    if (w.waitCpu !== null && w.waitCpu !== newCpu) {
      const oldC = cores.get(w.waitCpu);
      if (oldC !== undefined) oldC.runnableWaiters.delete(w.tid);
    }
    w.waitCpu = newCpu;
    if (newCpu !== null) {
      const newC = getCore(newCpu);
      if (newC !== null) {
        if (newC.runnableWaiters.has(w.tid) || newC.runnableWaiters.size < MAX_RUNNABLE_WAITERS_PER_CORE) {
          newC.runnableWaiters.add(w.tid);
        } else {
          truncationReasons.add("max-runnable-waiters-per-core");
        }
      }
    }
  };

  let overlapChecks = 0;

  for (let i = 0; i < events.length; i++) {
    const ev = events[i] as SchedEvent;
    const coreAcc = getCore(ev.cpu);
    if (coreAcc === null) continue;

    if (ev.kind === "wakeup") {
      const w = getWorker(ev.pid, ev.comm, ev.tsNs);
      if (w === null) continue;
      if (w.state === "sleeping") {
        const dt = ev.tsNs - w.stateSinceNs;
        if (dt > 0) w.sleepNs = addSafeInt(w.sleepNs, dt);
      }
      if (w.state !== "running") {
        w.state = "runnable";
        w.stateSinceNs = ev.tsNs;
        w.waitCpuSinceNs = ev.tsNs;
        setWaitCpu(w, ev.targetCpu);
      }
    } else if (ev.kind === "migrate") {
      const w = getWorker(ev.pid, ev.comm, ev.tsNs);
      if (w === null) continue;
      if (ev.origCpu !== ev.destCpu) {
        w.migrations++;
        if (w.state === "runnable") {
          // Credit any pre-migration contention on the source core before moving `w` to `destCpu`,
          // then reset `waitCpuSinceNs` so pre-migration wait is never attributed to `destCpu`.
          const srcCpu = w.waitCpu !== null ? w.waitCpu : ev.origCpu;
          const srcCore = cores.get(srcCpu);
          if (srcCore !== undefined && srcCore.runningTid !== null && srcCore.runningTid !== w.tid) {
            const overlapStart = w.waitCpuSinceNs > srcCore.runningSinceNs ? w.waitCpuSinceNs : srcCore.runningSinceNs;
            const overlapNs = ev.tsNs - overlapStart;
            if (overlapNs > 0) {
              recordCollision(srcCpu, srcCore.runningTid, w.tid, overlapNs, false);
            }
          }
          setWaitCpu(w, ev.destCpu);
          w.waitCpuSinceNs = ev.tsNs;
        }
        w.lastCpu = ev.destCpu;
      }
    } else {
      const prevW = getWorker(ev.prevPid, ev.prevComm, ev.tsNs);
      const nextW = getWorker(ev.nextPid, ev.nextComm, ev.tsNs);
      const prevRunnable = isRunnablePrevState(ev.prevState);
      let nextPreemptionCredited = false;

      if (prevW !== null) {
        const prevRunStart = prevW.state === "running" ? prevW.stateSinceNs : coreAcc.runningSinceNs;
        if (prevW.state === "running") {
          const dt = ev.tsNs - prevW.stateSinceNs;
          if (dt > 0) {
            prevW.runNs = addSafeInt(prevW.runNs, dt);
            coreAcc.totalRunNs = addSafeInt(coreAcc.totalRunNs, dt);
            const prevCore = prevW.coreRunNs.get(ev.cpu);
            if (prevCore !== undefined) {
              prevCore.runNs = addSafeInt(prevCore.runNs, dt);
            } else {
              prevW.coreRunNs.set(ev.cpu, { runNs: dt, switchesIn: 0 });
            }
          }
        }
        // Attribute exact per-slice overlap [max(waitCpuSinceNs, prevRunStart), ev.tsNs] to every
        // worker currently waiting on this core's runqueue while `prevW` occupied the core,
        // bounded by MAX_RUNNABLE_WAITERS_PER_CORE and MAX_OVERLAP_CHECKS to prevent O(N*W) DoS.
        if (overlapChecks < MAX_OVERLAP_CHECKS) {
          for (const waitTid of coreAcc.runnableWaiters) {
            overlapChecks++;
            if (overlapChecks > MAX_OVERLAP_CHECKS) {
              truncationReasons.add("max-overlap-checks");
              break;
            }
            if (waitTid === prevW.tid) continue;
            const ww = workers.get(waitTid);
            if (ww === undefined || ww.state !== "runnable") continue;
            const overlapStart = ww.waitCpuSinceNs > prevRunStart ? ww.waitCpuSinceNs : prevRunStart;
            const overlapNs = ev.tsNs - overlapStart;
            if (overlapNs > 0) {
              const isPreempt = prevRunnable && nextW !== null && nextW.tid === waitTid;
              if (isPreempt) nextPreemptionCredited = true;
              recordCollision(ev.cpu, prevW.tid, waitTid, overlapNs, isPreempt);
            }
          }
        } else if (coreAcc.runnableWaiters.size > 0) {
          truncationReasons.add("max-overlap-checks");
        }
        coreAcc.workerTids.add(prevW.tid);
        prevW.lastCpu = ev.cpu;
        prevW.currentCpu = null;
        if (prevRunnable) {
          prevW.preemptions++;
          prevW.state = "runnable";
          prevW.stateSinceNs = ev.tsNs;
          prevW.waitCpuSinceNs = ev.tsNs;
          setWaitCpu(prevW, ev.cpu);
        } else {
          prevW.state = "sleeping";
          prevW.stateSinceNs = ev.tsNs;
          setWaitCpu(prevW, null);
        }
      }

      if (nextW !== null) {
        let waitDelta = 0;
        if (nextW.state === "runnable") {
          waitDelta = ev.tsNs - nextW.stateSinceNs;
          if (waitDelta > 0) {
            nextW.waitNs = addSafeInt(nextW.waitNs, waitDelta);
            if (waitDelta > nextW.maxWaitNs) nextW.maxWaitNs = waitDelta;
            if (waitDelta >= stallThresholdNs) nextW.stallCount++;
          }
        } else if (nextW.state === "sleeping") {
          const dt = ev.tsNs - nextW.stateSinceNs;
          if (dt > 0) nextW.sleepNs = addSafeInt(nextW.sleepNs, dt);
        }

        if (prevW !== null && prevW.tid !== nextW.tid && prevRunnable && !nextPreemptionCredited) {
          recordCollision(ev.cpu, prevW.tid, nextW.tid, 0, true);
        }

        if (nextW.lastCpu !== null && nextW.lastCpu !== ev.cpu) {
          nextW.migrations++;
        }
        nextW.state = "running";
        nextW.stateSinceNs = ev.tsNs;
        nextW.currentCpu = ev.cpu;
        setWaitCpu(nextW, null);
        nextW.lastCpu = ev.cpu;
        nextW.switchesIn++;
        coreAcc.workerTids.add(nextW.tid);
        const curCore = nextW.coreRunNs.get(ev.cpu);
        if (curCore !== undefined) {
          curCore.switchesIn++;
        } else {
          nextW.coreRunNs.set(ev.cpu, { runNs: 0, switchesIn: 1 });
        }
        coreAcc.runningTid = nextW.tid;
        coreAcc.runningSinceNs = ev.tsNs;
      } else {
        coreAcc.runningTid = null;
        coreAcc.runningSinceNs = ev.tsNs;
      }
    }
  }

  for (const w of workers.values()) {
    const dt = lastTs - w.stateSinceNs;
    if (dt > 0) {
      if (w.state === "running" && w.currentCpu !== null) {
        w.runNs = addSafeInt(w.runNs, dt);
        const cAcc = getCore(w.currentCpu);
        if (cAcc !== null) cAcc.totalRunNs = addSafeInt(cAcc.totalRunNs, dt);
        const cEntry = w.coreRunNs.get(w.currentCpu);
        if (cEntry !== undefined) {
          cEntry.runNs = addSafeInt(cEntry.runNs, dt);
        } else {
          w.coreRunNs.set(w.currentCpu, { runNs: dt, switchesIn: 0 });
        }
      } else if (w.state === "runnable") {
        w.waitNs = addSafeInt(w.waitNs, dt);
        if (dt > w.maxWaitNs) w.maxWaitNs = dt;
        if (dt >= stallThresholdNs) w.stallCount++;
        if (w.waitCpu !== null) {
          const cAcc = cores.get(w.waitCpu);
          if (cAcc !== undefined && cAcc.runningTid !== null && cAcc.runningTid !== w.tid) {
            const overlapStart = w.waitCpuSinceNs > cAcc.runningSinceNs ? w.waitCpuSinceNs : cAcc.runningSinceNs;
            const overlapNs = lastTs - overlapStart;
            if (overlapNs > 0) {
              recordCollision(w.waitCpu, cAcc.runningTid, w.tid, overlapNs, false);
            }
          }
        }
      } else if (w.state === "sleeping") {
        w.sleepNs = addSafeInt(w.sleepNs, dt);
      }
    }
  }

  const workerSummaries: WorkerSchedSummary[] = [];
  for (const w of workers.values()) {
    const placements: WorkerCorePlacement[] = [];
    let primaryCore: number | null = null;
    let primaryRunNs = -1;
    for (const [core, stats] of w.coreRunNs.entries()) {
      placements.push({ core, run_ns: stats.runNs, switches_in: stats.switchesIn });
      if (stats.runNs > primaryRunNs || (stats.runNs === primaryRunNs && (primaryCore === null || core < primaryCore))) {
        primaryRunNs = stats.runNs;
        primaryCore = core;
      }
    }
    placements.sort((a, b) => a.core - b.core);
    const active = w.runNs + w.waitNs;
    const waitRatioPermille = active > 0 ? Math.round((w.waitNs * 1000) / active) : 0;
    workerSummaries.push({
      tid: w.tid,
      comm: w.comm,
      run_ns: w.runNs,
      wait_ns: w.waitNs,
      sleep_ns: w.sleepNs,
      wait_ratio_permille: waitRatioPermille,
      max_wait_ns: w.maxWaitNs,
      stall_count: w.stallCount,
      switches_in: w.switchesIn,
      preemptions: w.preemptions,
      migrations: w.migrations,
      primary_core: primaryCore,
      cores_used: placements,
    });
  }
  workerSummaries.sort((a, b) => (b.wait_ns !== a.wait_ns ? b.wait_ns - a.wait_ns : a.tid - b.tid));

  const coreSummaries: CoreSchedSummary[] = [];
  for (const c of cores.values()) {
    if (c.workerTids.size === 0 && c.totalRunNs === 0) continue;
    const tids = Array.from(c.workerTids.values()).sort((a, b) => a - b);
    coreSummaries.push({
      core: c.core,
      total_run_ns: c.totalRunNs,
      distinct_workers: tids.length,
      worker_tids: tids,
      contention_events: c.contentionEvents,
      contention_ns: c.contentionNs,
    });
  }
  coreSummaries.sort((a, b) => a.core - b.core);

  const coreCollisions: CoreCollision[] = [];
  for (const col of collisions.values()) {
    const wa = workers.get(col.aTid);
    const wb = workers.get(col.bTid);
    coreCollisions.push({
      core: col.core,
      worker_a_tid: col.aTid,
      worker_a_comm: wa !== undefined ? wa.comm : "tid-" + String(col.aTid),
      worker_b_tid: col.bTid,
      worker_b_comm: wb !== undefined ? wb.comm : "tid-" + String(col.bTid),
      collisions: col.collisions,
      preemptions: col.preemptions,
      contention_ns: col.contentionNs,
    });
  }
  coreCollisions.sort((a, b) =>
    b.contention_ns !== a.contention_ns
      ? b.contention_ns - a.contention_ns
      : b.collisions !== a.collisions
        ? b.collisions - a.collisions
        : a.core - b.core,
  );

  const warnings: SchedWarning[] = [];
  const pushWarning = (w: SchedWarning): void => {
    if (warnings.length < MAX_SCHED_WARNINGS) {
      warnings.push(w);
    } else {
      truncationReasons.add("max-warnings");
    }
  };
  for (let i = 0; i < coreCollisions.length; i++) {
    const c = coreCollisions[i] as CoreCollision;
    pushWarning({
      severity: "high",
      code: "two-workers-same-core",
      core: c.core,
      tids: [c.worker_a_tid, c.worker_b_tid],
      message: `workers ${c.worker_a_comm} (${String(c.worker_a_tid)}) and ${c.worker_b_comm} (${String(c.worker_b_tid)}) contended on core ${String(c.core)} (${String(c.collisions)} collisions, ${String(c.preemptions)} preemptions, ${String(c.contention_ns)} ns wait)`,
    });
  }
  for (let i = 0; i < workerSummaries.length; i++) {
    const w = workerSummaries[i] as WorkerSchedSummary;
    if (w.stall_count > 0) {
      pushWarning({
        severity: "medium",
        code: "runqueue-stall",
        tids: [w.tid],
        message: `worker ${w.comm} (${String(w.tid)}) had ${String(w.stall_count)} runqueue stall(s) >= ${String(stallThresholdUs)} us (max ${String(w.max_wait_ns)} ns)`,
      });
    }
    if (w.migrations >= 4) {
      pushWarning({
        severity: "low",
        code: "excessive-migrations",
        tids: [w.tid],
        message: `worker ${w.comm} (${String(w.tid)}) migrated cores ${String(w.migrations)} times across ${String(w.cores_used.length)} core(s)`,
      });
    }
  }

  const truncationList = Array.from(truncationReasons.values()).sort();
  if (truncationList.length > 0) {
    const truncWarn: SchedWarning = {
      severity: "medium",
      code: "analysis-truncated",
      tids: [],
      message: `scheduling analysis reached safety cap(s): ${truncationList.join(", ")}; collision and/or warning results are partial`,
    };
    if (warnings.length < MAX_SCHED_WARNINGS) {
      warnings.push(truncWarn);
    } else {
      warnings[warnings.length - 1] = truncWarn;
    }
  }

  return {
    schema: SCHED_PROFILE_SCHEMA,
    ok: true,
    code: "sched-profiled",
    format,
    trace_duration_ns: lastTs >= firstTs ? lastTs - firstTs : 0,
    event_count: events.length,
    worker_count: workerSummaries.length,
    core_count: coreSummaries.length,
    stall_threshold_us: stallThresholdUs,
    has_same_core_collision: coreCollisions.length > 0,
    truncated: truncationList.length > 0,
    truncation_reasons: truncationList,
    workers: workerSummaries,
    cores: coreSummaries,
    core_collisions: coreCollisions,
    warnings,
  };
}
