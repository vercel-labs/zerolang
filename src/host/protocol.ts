/**
 * The wire contract between `zero` and `guest-exec`.
 *
 * `guest-exec` prints one JSON object per run. Every field here is a field of that
 * object, with the same name: the evaluator does not invent a second vocabulary for the
 * same facts, so a change on one side is a change to `docs/artifact-contract.md` and to
 * both sides at once.
 *
 * A reply always has the same shape. `steps` and `trace` are present as `0` and `[]`
 * when the run was not traced, and an error reply always carries `error` and `detail`.
 * Nothing is optional, and nothing throws: a malformed reply from the helper is a
 * failure value, because a broken harness must never read as an accepted program.
 *
 * Byte strings (`stdout`, `stderr`) are lowercase hex without separators. Register
 * values are 64-bit hex strings with a `0x` prefix: they do not fit a double, and a
 * trace is compared exactly, so they never travel as JSON numbers.
 */

import { DEFAULT_ARCH } from "../arch/descriptor.ts";

export type GuestOutcome =
  | "returned"
  | "exited"
  | "trap"
  | "fault"
  | "seccomp"
  | "timeout"
  | "cpu-limit"
  | "step-limit"
  | "rss-limit"
  | "thread-limit"
  | "setup";

export type MemoryEnforcementMode = "rlimit-as" | "cgroup-v2" | "advisory-poll";

export type GuestFault = {
  signal: number;
  code: number;
  /** Instruction offset inside the leaf, or null when the fault was outside it. */
  offset: number | null;
  rip: string;
  addr: string;
  registers: Record<string, string>;
  /** `rsp` when the guest stopped, and the bytes read from it at that moment. */
  stackDumpBase: string;
  /** Up to 64 bytes from `stackDumpBase`, lowercase hex; shorter when the window ends. */
  stackDump: string;
};

export type TraceStep = {
  offset: number;
  rax?: string;
  rdi?: string;
  rsi?: string;
  rcx?: string;
  rdx?: string;
  r8?: string;
  r9?: string;
  r10?: string;
  r11?: string;
  rflags?: string;
  x0?: string;
  x1?: string;
  x2?: string;
  x3?: string;
  x4?: string;
  x5?: string;
  x6?: string;
  x7?: string;
  sp?: string;
  nzcv?: string;
};

/** The limits the helper enforced, as it reported them back. */
export type GuestLimitsEcho = {
  timeoutMs: number;
  cpuMs: number;
  rssBytes: number;
  stdoutCap: number;
  stderrCap: number;
  /** The largest image the helper would read, and the largest stack it would map. */
  maxCodeBytes: number;
  maxInputBytes: number;
  stackBytes: number;
};

/** One mapping the guest can touch, as the helper made it. */
export type GuestRegion = {
  /** `code`, `input`, `input-guard`, `stack`, `stack-guard`, `text`, `data`, or `rodata`. */
  name: string;
  base: string;
  size: number;
  /** `r`, `rw`, `rx`, or `none` for a page with no access at all. */
  perms: string;
  /** The file offset of the region's first byte, or null for a range with no file. */
  fileOffset: number | null;
};

/** The read-only directory a whole program may open, at a fixed guest path. */
export type GuestFixture = {
  path: string;
  readOnly: boolean;
  /** True when the directory is a read-only bind mount inside the guest's root. */
  mounted: boolean;
};

/** One armed hardware slot: an execute breakpoint or a data watchpoint. */
export type GuestHwSlot = {
  /** The slot number, `0` to `3`, in the order the caller named it. */
  slot: number;
  /** `execute`, `write`, or `read-write`. */
  kind: string;
  /** The address the processor compares against. */
  addr: string;
  /** How many bytes an execute slot fetches at `addr`, or how many a watch slot covers. */
  len: number;
  /** The image offset an execute slot was named by, or `null` for a watch slot. */
  offset: number | null;
  /** How many stops this slot took. */
  hits: number;
};

/**
 * One hardware stop. An execute breakpoint stops before its instruction runs, so `rip` is
 * the breakpoint. A watchpoint stops after the instruction that touched the address, so
 * `rip` is the instruction that follows it.
 */
export type GuestHwHit = {
  slot: number;
  kind: string;
  /** Which stop this was for its slot, counting from 1. */
  hit: number;
  /** The instruction the guest stopped at. */
  rip: string;
  /** The address the slot compares against. */
  addr: string;
  /** Where `rip` fell in the bytes the caller named, or `null` when it fell outside them. */
  offset: number | null;
  /** `DR6` as the parent read it at the stop, with every bit the processor left set. */
  dr6: string;
};

export type GuestAddresses = {
  code: string;
  input: string;
  stackTop: string;
};

export type GuestIsolation = {
  seccomp: boolean;
  /** True when the guest ran in its own user, mount, net, ipc, uts, and pid namespaces. */
  namespaces: boolean;
  /** True when the caller required them, so a false `namespaces` here is a refusal. */
  required: boolean;
  /**
   * True when the guest entered an empty root directory, so no host path exists for it.
   * A host that denies the capability inside its namespaces reports false here.
   */
  root: boolean;
  /**
   * True when the guest runs under a Landlock ruleset that allows no file system access,
   * which holds without any capability. At least one of `root` and `fs` is true on a
   * correctly working host.
   */
  fs: boolean;
};

export type GuestCanaryViolation = {
  side: "underflow" | "overflow" | "both";
  byteOffset: number;
  expectedByte: number;
  actualByte: number;
};

export const MAX_DEBUG_PEEK_BYTES = 256;
export const MAX_DEBUG_PEEKS = 16;
export const MAX_DEBUG_STACK_WORDS = 64;
export const MIN_DEBUG_STACK_BYTES = 16384;
export const MAX_DEBUG_STACK_BYTES = 67108864;

export type GuestDebugPeek = {
  readonly addr: number;
  readonly len: number;
};

export type GuestDebugPeekResult = {
  readonly addr: string;
  readonly requested: number;
  readonly bytesHex: string;
};

export type GuestCoverage = {
  steps: number;
  truncated: boolean;
  saturated: boolean;
  /** Compact `[offset, hits]` pairs sorted ascending by offset. */
  insns: [number, number][];
  /** Compact `[from, to, hits]` transition pairs sorted ascending by `(from, to)`. */
  edges: [number, number, number][];
};

export type GuestRun = {
  ok: boolean;
  outcome: GuestOutcome;
  /** rax (x86-64) or x0 (AArch64) on return, as a 64-bit hex string. */
  result: string;
  /**
   * Final architectural general-purpose registers captured at leaf return (`outcome === "returned"`),
   * keyed by target register name (`r8..r15, rdi, rsi, rbp, rbx, rdx, rax, rcx, rsp` on x86-64;
   * `x0..x30, sp` on AArch64). Present on returned leaf runs so callers can inspect secondary GPRs
   * without single-step tracing.
   */
  registers?: Record<string, string> | null;
  /** The 16 vector registers as 32-hex strings when the caller asked for them, else null. */
  vectors?: string[] | null;
  /**
   * One entry per call of a re-entrant run, in order, each the register the call returned in.
   * Present only when the run asked for more than one call.
   */
  calls?: string[] | null;
  /**
   * One final-GPR snapshot per call of a re-entrant (`--calls`) run, in order.
   * Present only when the run asked for more than one call.
   */
  callRegisters?: Record<string, string>[] | null;
  /** What the routine wrote to the pipe it was given at fd 4, as hex, when asked for it. */
  pipeOut?: string | null;
  /** Set when the routine wrote more than a case can capture, so the kept bytes are a prefix. */
  pipeOutTruncated?: boolean | null;
  /** The same value read as a signed 64-bit integer. */
  resultDec: string;
  /** Process exit status: the guest's own, or 128 plus the signal that killed it. */
  exit: number;
  stdout: string;
  stderr: string;
  stdoutTruncated: boolean;
  stderrTruncated: boolean;
  signal: number | null;
  signalName: string | null;
  fault: GuestFault | null;
  /** `leaf` for the leaf ABI, `elf` for a whole static program. */
  mode: string;
  /** The address the guest was entered at; `0x0` when the leaf ABI called the code. */
  entry: string;
  /** The argument vector the guest was given; empty in leaf mode. */
  argv: string[];
  /** The declared syscall set, by the names the caller wrote. */
  syscalls: { declared: string[] };
  /**
   * Which call a seccomp refusal was about, when the supervisor could see it. A run that ends
   * this way names the number so a reader knows what to declare, rather than only that the
   * filter said no.
   */
  seccomp?: { syscallNr: number };
  fixture: GuestFixture | null;
  output: GuestFixture | null;
  regions: GuestRegion[];
  /** How many hardware breakpoint slots were armed; 0 for every run that names none. */
  hwBreakpoints: number;
  /** The armed slots, in the order the caller named them; empty when it named none. */
  hwSlots: GuestHwSlot[];
  /** Every stop the slots took, in the order they happened; empty when there were none. */
  hwHits: GuestHwHit[];
  /** True when a slot stopped more times than the reply names. */
  hwHitsTruncated: boolean;
  /** Bounded read-only memory peek results (`--peek <addr:len>`), empty when none requested. */
  peeks?: GuestDebugPeekResult[];
  /** 64-bit stack words read from `sp` (`--stack-words <n>`), empty when none requested. */
  stackWords?: string[];
  isolation: GuestIsolation;
  addresses: GuestAddresses;
  /** The limits the helper actually applied, which may be tighter than the request. */
  limits: GuestLimitsEcho;
  /** Number of traced instructions: 0 when the run was not traced. */
  steps: number;
  trace: TraceStep[];
  /** Present when the helper ran with `--coverage` on a leaf (`--code`). */
  coverage?: GuestCoverage;
  /** Present when armed guest-memory canaries detected a non-faulting buffer corruption at exit. */
  canaryViolation?: GuestCanaryViolation | null;
  /** Present when `--max-virtual-bytes` was explicitly requested. */
  memoryEnforcement?: MemoryEnforcementMode;
  /** Microseconds of wall clock, measured by the helper. */
  wallUs: number;
};

/** What a failed host operation carries: the run never produced a verdict. */
export type Failure = {
  error: string;
  detail: string;
};

export function noFailure(): Failure {
  return { error: "", detail: "" };
}

export const OUTCOMES: readonly GuestOutcome[] = [
  "returned",
  "exited",
  "trap",
  "fault",
  "seccomp",
  "timeout",
  "cpu-limit",
  "step-limit",
  "rss-limit",
  "thread-limit",
  "setup",
];

/** Register names a trace step carries, in the order they are printed. */
export const TRACE_REGISTERS: readonly string[] = DEFAULT_ARCH.traceRegisters;

/** Register names an AArch64 trace step carries, matching `native/guest-arch-arm64.h`. */
export const ARM64_TRACE_REGISTERS: readonly string[] = [
  "x0", "x1", "x2", "x3", "x4", "x5", "x6", "x7", "sp", "nzcv",
];

/** A run that never happened, for reply types that always carry a run. */
export function emptyRun(): GuestRun {
  return {
    ok: false,
    outcome: "setup",
    result: "0x0",
    resultDec: "0",
    exit: 0,
    stdout: "",
    stderr: "",
    stdoutTruncated: false,
    stderrTruncated: false,
    signal: null,
    signalName: null,
    fault: null,
    mode: "leaf",
    entry: "0x0",
    argv: [],
    syscalls: { declared: [] },
    seccomp: undefined,
    fixture: null,
    output: null,
    regions: [],
    hwBreakpoints: 0,
    hwSlots: [],
    hwHits: [],
    hwHitsTruncated: false,
    peeks: [],
    stackWords: [],
    isolation: { seccomp: false, namespaces: false, required: false, root: false, fs: false },
    addresses: { code: "", input: "", stackTop: "" },
    limits: { timeoutMs: 0, cpuMs: 0, rssBytes: 0, stdoutCap: 0, stderrCap: 0, maxCodeBytes: 0, maxInputBytes: 0, stackBytes: 0 },
    steps: 0,
    trace: [],
    wallUs: 0,
  };
}

function isOutcome(value: string): boolean {
  for (const outcome of OUTCOMES) {
    if (outcome === value) return true;
  }
  return false;
}

function isHexRegMap(map: Record<string, string>): boolean {
  if (map === null || typeof map !== "object" || Array.isArray(map)) return false;
  const keys: string[] = Object.keys(map);
  for (let i = 0; i < keys.length; i++) {
    const val: string = map[keys[i] as string] as string;
    if (typeof val !== "string" || !/^0x[0-9a-fA-F]{1,16}$/.test(val)) return false;
  }
  return true;
}

/** Parse one successful helper reply, or null when it is not one. */
export function parseGuestRun(text: string): GuestRun | null {
  const trimmed: string = text.trim();
  if (trimmed.length === 0) return null;
  let raw: GuestRun;
  try {
    raw = JSON.parse(trimmed) as GuestRun;
  } catch {
    return null;
  }
  if (typeof raw.outcome !== "string" || !isOutcome(raw.outcome)) return null;
  if (typeof raw.ok !== "boolean" || typeof raw.result !== "string") return null;
  if (typeof raw.stdout !== "string" || typeof raw.exit !== "number") return null;
  if (raw.registers !== undefined && raw.registers !== null) {
    if (!isHexRegMap(raw.registers)) return null;
  }
  if (raw.calls !== undefined && raw.calls !== null) {
    if (!Array.isArray(raw.calls) || raw.calls.some((item: unknown) => typeof item !== "string")) return null;
  }
  if (raw.callRegisters !== undefined && raw.callRegisters !== null) {
    if (!Array.isArray(raw.callRegisters)) return null;
    for (let i = 0; i < raw.callRegisters.length; i++) {
      const entry = raw.callRegisters[i] as Record<string, string>;
      if (!isHexRegMap(entry)) return null;
    }
  }
  if (raw.output === undefined) raw.output = null;
  if (
    raw.memoryEnforcement !== undefined &&
    raw.memoryEnforcement !== "rlimit-as" &&
    raw.memoryEnforcement !== "cgroup-v2" &&
    raw.memoryEnforcement !== "advisory-poll"
  ) {
    return null;
  }
  if (raw.coverage !== undefined) {
    const cov = raw.coverage;
    if (
      cov === null ||
      typeof cov !== "object" ||
      typeof cov.steps !== "number" ||
      typeof cov.truncated !== "boolean" ||
      typeof cov.saturated !== "boolean" ||
      !Array.isArray(cov.insns) ||
      !Array.isArray(cov.edges)
    ) {
      return null;
    }
  }
  if (raw.peeks !== undefined) {
    if (!Array.isArray(raw.peeks)) return null;
    for (let i = 0; i < raw.peeks.length; i++) {
      const p = raw.peeks[i] as GuestDebugPeekResult;
      if (
        p === null ||
        typeof p !== "object" ||
        typeof p.addr !== "string" ||
        typeof p.requested !== "number" ||
        typeof p.bytesHex !== "string"
      ) {
        return null;
      }
    }
  }
  if (raw.stackWords !== undefined) {
    if (!Array.isArray(raw.stackWords)) return null;
    for (let i = 0; i < raw.stackWords.length; i++) {
      const w = raw.stackWords[i] as string;
      if (typeof w !== "string" || !/^0x[0-9a-fA-F]{1,16}$/.test(w)) return null;
    }
  }
  return raw;
}

/** Parse a helper error reply (`ok:false`, exit status 2), or null. */
export function parseGuestError(text: string): Failure | null {
  const trimmed: string = text.trim();
  if (trimmed.length === 0) return null;
  let raw: { ok: boolean; error: string; detail: string };
  try {
    raw = JSON.parse(trimmed) as { ok: boolean; error: string; detail: string };
  } catch {
    return null;
  }
  if (raw.ok !== false || typeof raw.error !== "string") return null;
  return { error: raw.error, detail: typeof raw.detail === "string" ? raw.detail : "" };
}
