/**
 * `zero trace-elf` driver (`P3.3`): symbol-aware ELF64 debugging, predictions (`--predict`),
 * and compact delta-encoded step traces built on `src/host/guest-debug.ts`.
 *
 * Pure statically typed TypeScript (zero `JSON.parse`, zero `BigInt`) for exact Node 24 /
 * `scriptc --strict` parity.
 */
import { DEFAULT_ARCH } from "../arch/descriptor.ts";
import {
  parseForeignElf,
  readForeignElfFileBounded,
  type ParsedForeignElf,
} from "../foreign/elf-symbols.ts";
import {
  MAX_DEBUG_PEEK_BYTES,
  runGuestDebug,
  type BacktraceResult,
  type GuestDebugBreakpoint,
  type GuestDebugDeltaStep,
  type GuestDebugEvent,
  type GuestDebugFullStep,
  type GuestDebugPeek,
  type GuestDebugPeekResult,
  type GuestDebugReply,
  type VerifiedRangeFrameInfo,
} from "../host/guest-debug.ts";
import type { Watchpoint } from "../host/guest-exec.ts";
import { loadProject } from "../project/project.ts";

export type PredictionKind = "exit" | "outcome" | "reg" | "hit" | "syscall" | "stdout-hex";

export type TracePredictionSpec = {
  readonly raw: string;
  readonly kind: PredictionKind;
  readonly key: string;
  readonly expected: string;
};

export type TracePredictionResult = {
  readonly expr: string;
  readonly kind: PredictionKind;
  readonly expected: string;
  readonly actual: string;
  readonly matched: boolean;
};

export type TraceElfOptions = {
  readonly elfPath: string;
  readonly projectDir?: string | null;
  readonly unverified?: boolean;
  readonly targetArch?: "linux-x86_64" | "linux-aarch64" | null;
  readonly allowSyscalls?: string | null;
  readonly argv?: readonly string[];
  readonly stdin?: Uint8Array;
  readonly breaks?: readonly string[];
  readonly watches?: readonly string[];
  readonly breakSyscalls?: readonly string[];
  readonly stepFrom?: string | null;
  readonly maxSteps?: number;
  readonly peeks?: readonly string[];
  readonly stackWords?: number;
  readonly timeoutMs?: number;
  readonly rssBytes?: number;
  readonly fullSteps?: boolean;
  readonly predictions?: readonly string[];
};

export type TraceElfReport =
  | {
      readonly ok: true;
      readonly code: "traced" | "prediction-failed";
      readonly elf: string;
      readonly arch: string;
      readonly backend: "guest-debug" | "arm64-emu";
      readonly outcome: GuestDebugReply["outcome"];
      readonly exitCode: number;
      readonly signal: number;
      readonly seccompSyscall: number | null;
      readonly seccompSyscallName: string | null;
      readonly loadBias: string;
      readonly entry: string;
      readonly pc: string | null;
      readonly sp: string | null;
      readonly regs: Record<string, string> | null;
      readonly events: readonly GuestDebugEvent[];
      readonly peeks: readonly GuestDebugPeekResult[];
      readonly stackWords: readonly string[];
      readonly stepEncoding: "delta" | "full";
      readonly stepCount: number;
      readonly deltaSteps?: readonly GuestDebugDeltaStep[];
      readonly steps?: readonly GuestDebugFullStep[];
      readonly backtrace: BacktraceResult;
      readonly stdoutHex: string;
      readonly stderrHex: string;
      readonly predictions: readonly TracePredictionResult[];
      readonly predictionsPassed: boolean;
    }
  | {
      readonly ok: false;
      readonly code: string;
      readonly message: string;
      readonly usage?: boolean;
      readonly outcome?: GuestDebugReply["outcome"];
      readonly exitCode?: number;
      readonly signal?: number;
      readonly seccompSyscall?: number | null;
      readonly seccompSyscallName?: string | null;
      readonly events?: readonly GuestDebugEvent[];
      readonly backtrace?: BacktraceResult;
      readonly predictions?: readonly TracePredictionResult[];
      readonly predictionsPassed?: boolean;
    };

function parseUintString(raw: string): number | null {
  const s = raw.trim();
  if (s.length === 0) return null;
  if (s.startsWith("0x") || s.startsWith("0X")) {
    const body = s.slice(2);
    if (body.length === 0 || !/^[0-9a-fA-F]+$/.test(body)) return null;
    const n = parseInt(body, 16);
    return Number.isSafeInteger(n) && n >= 0 ? n : null;
  }
  if (!/^[0-9]+$/.test(s)) return null;
  const n = Number(s);
  return Number.isSafeInteger(n) && n >= 0 ? n : null;
}

function normalizeHexValue(raw: string): string | null {
  const s = raw.trim().toLowerCase();
  if (s.length === 0) return null;
  if (s.startsWith("0x")) {
    const body = s.slice(2).replace(/^0+/, "");
    if (!/^[0-9a-f]*$/.test(body)) return null;
    return "0x" + (body.length === 0 ? "0" : body);
  }
  if (/^[0-9]+$/.test(s)) {
    const n = Number(s);
    if (!Number.isSafeInteger(n) || n < 0) return null;
    return "0x" + n.toString(16);
  }
  return null;
}

function lookupSymbolInElf(
  parsedElf: ParsedForeignElf | null,
  name: string,
): { readonly vaddr: number; readonly fileOffset: number } | null {
  if (parsedElf === null) return null;
  for (let i = 0; i < parsedElf.symbols.length; i++) {
    const sym = parsedElf.symbols[i]!;
    if (sym.name === name) {
      let fileOffset = -1;
      for (let j = 0; j < parsedElf.loadSegments.length; j++) {
        const seg = parsedElf.loadSegments[j]!;
        if (sym.vaddr >= seg.vaddr && sym.vaddr < seg.vaddr + seg.fileSize) {
          fileOffset = seg.fileOffset + (sym.vaddr - seg.vaddr);
          break;
        }
      }
      return { vaddr: sym.vaddr, fileOffset };
    }
  }
  return null;
}

/**
 * Parses `<va|va:<addr>|off:<off>|sym:<name>>[@hitN]` into a `GuestDebugBreakpoint`.
 * For `ET_DYN` (PIE) symbols with a known file offset, translates via `kind: "offset"` so
 * PIE load bias is applied automatically by both `guest-debug` and `arm64-emu`.
 */
export function parseTraceTargetSpec(
  raw: string,
  parsedElf: ParsedForeignElf | null,
  isPie: boolean,
):
  | { readonly ok: true; readonly bp: GuestDebugBreakpoint; readonly resolvedVa: number | null }
  | { readonly ok: false; readonly code: string; readonly message: string; readonly usage: boolean } {
  const trimmed = raw.trim();
  if (trimmed.length === 0) {
    return { ok: false, code: "usage", message: "empty breakpoint specification", usage: true };
  }
  let targetPart = trimmed;
  let hit = 1;
  const atIdx = trimmed.lastIndexOf("@");
  if (atIdx >= 0) {
    targetPart = trimmed.slice(0, atIdx);
    let hitStr = trimmed.slice(atIdx + 1);
    if (hitStr.startsWith("hit")) hitStr = hitStr.slice(3);
    const parsedHit = parseUintString(hitStr);
    if (parsedHit === null || parsedHit < 1) {
      return { ok: false, code: "usage", message: `invalid hit count in "${raw}"`, usage: true };
    }
    hit = parsedHit;
  }

  if (targetPart.startsWith("sym:")) {
    const symName = targetPart.slice(4);
    if (symName.length === 0) {
      return { ok: false, code: "usage", message: `missing symbol name in "${raw}"`, usage: true };
    }
    const found = lookupSymbolInElf(parsedElf, symName);
    if (found === null) {
      return {
        ok: false,
        code: "symbol-not-found",
        message: `ELF symbol "${symName}" was not found in .symtab/.dynsym`,
        usage: false,
      };
    }
    if (isPie && found.fileOffset >= 0) {
      return { ok: true, bp: { kind: "offset", addr: found.fileOffset, hit }, resolvedVa: found.vaddr };
    }
    return { ok: true, bp: { kind: "va", addr: found.vaddr, hit }, resolvedVa: found.vaddr };
  }

  if (targetPart.startsWith("off:")) {
    const off = parseUintString(targetPart.slice(4));
    if (off === null) {
      return { ok: false, code: "usage", message: `invalid offset in "${raw}"`, usage: true };
    }
    return { ok: true, bp: { kind: "offset", addr: off, hit }, resolvedVa: null };
  }

  const vaRaw = targetPart.startsWith("va:") ? targetPart.slice(3) : targetPart;
  const va = parseUintString(vaRaw);
  if (va === null) {
    return { ok: false, code: "usage", message: `invalid address in "${raw}"`, usage: true };
  }
  return { ok: true, bp: { kind: "va", addr: va, hit }, resolvedVa: va };
}

export function parseTraceWatchSpec(
  raw: string,
): { readonly ok: true; readonly watch: Watchpoint } | { readonly ok: false; readonly message: string } {
  const parts = raw.trim().split(":");
  if (parts.length !== 3) {
    return { ok: false, message: `watch spec "${raw}" must have form <addr>:<len>:<r|w|rw>` };
  }
  const addr = parseUintString(parts[0]!);
  const len = parseUintString(parts[1]!);
  const access = parts[2]!;
  if (addr === null || len === null) {
    return { ok: false, message: `invalid address or length in watch spec "${raw}"` };
  }
  if (len !== 1 && len !== 2 && len !== 4 && len !== 8) {
    return { ok: false, message: `watch length ${String(len)} must be 1, 2, 4, or 8` };
  }
  if (access !== "r" && access !== "w" && access !== "rw") {
    return { ok: false, message: `watch access "${access}" must be r, w, or rw` };
  }
  return { ok: true, watch: { addr, len, access } };
}

export function parseTracePeekSpec(
  raw: string,
): { readonly ok: true; readonly peek: GuestDebugPeek } | { readonly ok: false; readonly code: string; readonly message: string } {
  const parts = raw.trim().split(":");
  if (parts.length !== 2) {
    return { ok: false, code: "usage", message: `peek spec "${raw}" must have form <addr>:<len>` };
  }
  const addr = parseUintString(parts[0]!);
  const len = parseUintString(parts[1]!);
  if (addr === null || len === null || len < 1) {
    return { ok: false, code: "usage", message: `invalid address or length in peek spec "${raw}"` };
  }
  if (len > MAX_DEBUG_PEEK_BYTES) {
    return {
      ok: false,
      code: "peek-too-large",
      message: `peek length ${String(len)} exceeds ceiling of ${String(MAX_DEBUG_PEEK_BYTES)} bytes`,
    };
  }
  return { ok: true, peek: { addr, len } };
}

export function parsePredictionSpec(
  raw: string,
  parsedElf: ParsedForeignElf | null,
):
  | { readonly ok: true; readonly spec: TracePredictionSpec }
  | { readonly ok: false; readonly code: string; readonly message: string; readonly usage: boolean } {
  const s = raw.trim();
  if (s.startsWith("exit=")) {
    const val = parseUintString(s.slice(5));
    if (val === null) return { ok: false, code: "usage", message: `invalid exit prediction "${raw}"`, usage: true };
    return { ok: true, spec: { raw: s, kind: "exit", key: "exit", expected: String(val) } };
  }
  if (s.startsWith("outcome=")) {
    const val = s.slice(8);
    if (val !== "returned" && val !== "seccomp" && val !== "timeout" && val !== "fault") {
      return { ok: false, code: "usage", message: `invalid outcome prediction "${raw}"`, usage: true };
    }
    return { ok: true, spec: { raw: s, kind: "outcome", key: "outcome", expected: val } };
  }
  if (s.startsWith("reg:")) {
    const eq = s.indexOf("=");
    if (eq <= 4) return { ok: false, code: "usage", message: `invalid register prediction "${raw}"`, usage: true };
    const regName = s.slice(4, eq).toLowerCase();
    const norm = normalizeHexValue(s.slice(eq + 1));
    if (norm === null) return { ok: false, code: "usage", message: `invalid register value in "${raw}"`, usage: true };
    return { ok: true, spec: { raw: s, kind: "reg", key: regName, expected: norm } };
  }
  if (s.startsWith("hit:")) {
    const target = s.slice(4);
    if (target.startsWith("sym:")) {
      const symName = target.slice(4);
      const found = lookupSymbolInElf(parsedElf, symName);
      if (found === null) {
        return {
          ok: false,
          code: "symbol-not-found",
          message: `prediction symbol "${symName}" was not found in ELF`,
          usage: false,
        };
      }
      return { ok: true, spec: { raw: s, kind: "hit", key: symName, expected: "0x" + found.vaddr.toString(16) } };
    }
    const norm = normalizeHexValue(target);
    if (norm === null) return { ok: false, code: "usage", message: `invalid hit target in "${raw}"`, usage: true };
    return { ok: true, spec: { raw: s, kind: "hit", key: target, expected: norm } };
  }
  if (s.startsWith("syscall:")) {
    const name = s.slice(8).trim();
    if (name.length === 0) return { ok: false, code: "usage", message: `empty syscall prediction "${raw}"`, usage: true };
    return { ok: true, spec: { raw: s, kind: "syscall", key: name, expected: name } };
  }
  if (s.startsWith("stdout-hex=")) {
    const hex = s.slice(11).toLowerCase();
    if (!/^[0-9a-f]*$/.test(hex) || (hex.length & 1) !== 0) {
      return { ok: false, code: "usage", message: `invalid stdout-hex prediction "${raw}"`, usage: true };
    }
    return { ok: true, spec: { raw: s, kind: "stdout-hex", key: "stdout", expected: hex } };
  }
  return {
    ok: false,
    code: "usage",
    message: `unknown --predict form "${raw}" (expected exit=N, outcome=..., reg:<r>=<v>, hit:<va|sym:name>, syscall:<name>, or stdout-hex=<hex>)`,
    usage: true,
  };
}

export function evaluatePredictions(
  specs: readonly TracePredictionSpec[],
  reply: GuestDebugReply,
): { readonly passed: boolean; readonly results: TracePredictionResult[] } {
  const results: TracePredictionResult[] = [];
  let passed = true;
  for (let i = 0; i < specs.length; i++) {
    const sp = specs[i]!;
    let actual = "";
    let matched = false;
    if (sp.kind === "exit") {
      actual = String(reply.exitCode);
      matched = actual === sp.expected;
    } else if (sp.kind === "outcome") {
      actual = reply.outcome;
      matched = actual === sp.expected;
    } else if (sp.kind === "reg") {
      const rawActual = reply.regs !== null ? (reply.regs[sp.key] ?? null) : null;
      const normActual = rawActual !== null ? normalizeHexValue(rawActual) : null;
      actual = normActual ?? "<unavailable>";
      matched = normActual !== null && normActual === sp.expected;
    } else if (sp.kind === "hit") {
      const hitPcs: string[] = [];
      for (let e = 0; e < reply.events.length; e++) {
        const ev = reply.events[e]!;
        if (ev.kind === "breakpoint" || ev.kind === "watchpoint") {
          const normPc = normalizeHexValue(ev.pc) ?? ev.pc;
          hitPcs.push(normPc);
          if (normPc === sp.expected) matched = true;
        }
      }
      actual = hitPcs.length > 0 ? hitPcs.join(",") : "<none>";
    } else if (sp.kind === "syscall") {
      const seen: string[] = [];
      for (let e = 0; e < reply.events.length; e++) {
        const ev = reply.events[e]!;
        if (ev.kind === "syscall") {
          const name = ev.syscallName ?? String(ev.syscall ?? "");
          seen.push(name);
          if (name === sp.expected || String(ev.syscall ?? "") === sp.expected) matched = true;
        }
      }
      actual = seen.length > 0 ? seen.join(",") : "<none>";
    } else if (sp.kind === "stdout-hex") {
      actual = reply.stdoutHex.toLowerCase();
      matched = actual === sp.expected;
    }
    if (!matched) passed = false;
    results.push({
      expr: sp.raw,
      kind: sp.kind,
      expected: sp.expected,
      actual,
      matched,
    });
  }
  return { passed, results };
}

function detectElfArchAndPie(bytes: Uint8Array): {
  readonly arch: "linux-x86_64" | "linux-aarch64" | null;
  readonly isPie: boolean;
} {
  if (bytes.length < 20 || bytes[0] !== 0x7f || bytes[1] !== 0x45 || bytes[2] !== 0x4c || bytes[3] !== 0x46) {
    return { arch: null, isPie: false };
  }
  const eType = (bytes[16]! | (bytes[17]! << 8)) >>> 0;
  const eMachine = (bytes[18]! | (bytes[19]! << 8)) >>> 0;
  const arch: "linux-x86_64" | "linux-aarch64" | null =
    eMachine === 183 ? "linux-aarch64" : eMachine === 62 ? "linux-x86_64" : null;
  return { arch, isPie: eType === 3 };
}

export function runTraceElf(opts: TraceElfOptions): TraceElfReport {
  const hasProject = opts.projectDir !== undefined && opts.projectDir !== null && opts.projectDir.length > 0;
  if (!hasProject && opts.unverified !== true) {
    return {
      ok: false,
      code: "unverified-elf-refused",
      message: "trace-elf requires either --project <dir> or explicit --unverified to execute an ELF image",
      usage: true,
    };
  }

  const readRes = readForeignElfFileBounded(opts.elfPath);
  if (readRes.ok === false) {
    return {
      ok: false,
      code: readRes.kind === "too-large" ? "elf-too-large" : "elf-unreadable",
      message:
        readRes.kind === "too-large"
          ? `ELF image is ${String(readRes.size)} bytes, past the file size cap`
          : `cannot read ${opts.elfPath}: ${readRes.detail}`,
      usage: true,
    };
  }
  const elfBytes = readRes.bytes;
  const detected = detectElfArchAndPie(elfBytes);
  const targetArch: "linux-x86_64" | "linux-aarch64" =
    opts.targetArch ?? detected.arch ?? (DEFAULT_ARCH.id as "linux-x86_64" | "linux-aarch64");

  const parsedElfRes = parseForeignElf(elfBytes);
  const parsedElf: ParsedForeignElf | null = parsedElfRes.ok ? parsedElfRes.elf : null;

  const breakpoints: GuestDebugBreakpoint[] = [];
  if (opts.breaks !== undefined) {
    for (let i = 0; i < opts.breaks.length; i++) {
      const r = parseTraceTargetSpec(opts.breaks[i]!, parsedElf, detected.isPie);
      if (r.ok === false) {
        return { ok: false, code: r.code, message: r.message, usage: r.usage };
      }
      breakpoints.push(r.bp);
    }
  }

  let stepFromBp: GuestDebugBreakpoint | null = null;
  if (opts.stepFrom !== undefined && opts.stepFrom !== null && opts.stepFrom.length > 0) {
    const r = parseTraceTargetSpec(opts.stepFrom, parsedElf, detected.isPie);
    if (r.ok === false) {
      return { ok: false, code: r.code, message: r.message, usage: r.usage };
    }
    stepFromBp = r.bp;
  }

  const watchpoints: Watchpoint[] = [];
  if (opts.watches !== undefined) {
    for (let i = 0; i < opts.watches.length; i++) {
      const r = parseTraceWatchSpec(opts.watches[i]!);
      if (r.ok === false) return { ok: false, code: "usage", message: r.message, usage: true };
      watchpoints.push(r.watch);
    }
  }

  const peeks: GuestDebugPeek[] = [];
  if (opts.peeks !== undefined) {
    for (let i = 0; i < opts.peeks.length; i++) {
      const r = parseTracePeekSpec(opts.peeks[i]!);
      if (r.ok === false) return { ok: false, code: r.code, message: r.message, usage: r.code === "usage" };
      peeks.push(r.peek);
    }
  }

  const predSpecs: TracePredictionSpec[] = [];
  if (opts.predictions !== undefined) {
    for (let i = 0; i < opts.predictions.length; i++) {
      const r = parsePredictionSpec(opts.predictions[i]!, parsedElf);
      if (r.ok === false) return { ok: false, code: r.code, message: r.message, usage: r.usage };
      predSpecs.push(r.spec);
    }
  }

  let verifiedRanges: VerifiedRangeFrameInfo[] | undefined = undefined;
  let provedSyscalls: readonly string[] | undefined = undefined;
  if (hasProject) {
    const loaded = loadProject(opts.projectDir!);
    if (loaded.ok === false) {
      return { ok: false, code: loaded.code, message: loaded.message, usage: false };
    }
    if (loaded.project.file.allowed_syscalls !== undefined && loaded.project.file.allowed_syscalls.length > 0) {
      provedSyscalls = loaded.project.file.allowed_syscalls;
    }
    const vr: VerifiedRangeFrameInfo[] = [];
    for (let i = 0; i < loaded.project.file.ranges.length; i++) {
      const rg = loaded.project.file.ranges[i]!;
      if (rg.kind === "data") continue;
      let vaStart = rg.file_offset;
      if (parsedElf !== null) {
        for (let s = 0; s < parsedElf.loadSegments.length; s++) {
          const seg = parsedElf.loadSegments[s]!;
          if (rg.file_offset >= seg.fileOffset && rg.file_offset < seg.fileOffset + seg.fileSize) {
            vaStart = seg.vaddr + (rg.file_offset - seg.fileOffset);
            break;
          }
        }
      }
      // Without per-PC frame-slot proof attached, conservatively mark verifiedReturnSlotOffset: null
      // so Astra R2-2 unwinding fails closed (`unverified_frame`, `partial: true`) rather than guessing.
      vr.push({
        rangeId: rg.range_id,
        vaStart,
        vaEnd: vaStart + rg.capacity,
        verifiedReturnSlotOffset: null,
      });
    }
    if (vr.length > 0) verifiedRanges = vr;
  }

  const reply = runGuestDebug({
    elf: elfBytes,
    argv: opts.argv,
    stdin: opts.stdin,
    targetArch,
    allowSyscalls: opts.allowSyscalls ?? "elf-static",
    provedSyscalls,
    limits: {
      ...(opts.timeoutMs !== undefined ? { timeoutMs: opts.timeoutMs } : {}),
      ...(opts.rssBytes !== undefined ? { rssBytes: opts.rssBytes } : {}),
    },
    breakpoints,
    watchpoints,
    breakSyscalls: opts.breakSyscalls,
    stepFrom: stepFromBp,
    maxSteps: opts.maxSteps,
    peeks,
    stackWords: opts.stackWords,
    verifiedRanges,
    unverified: opts.unverified === true,
  });

  if (reply.error.length > 0) {
    return {
      ok: false,
      code: reply.error,
      message: reply.detail,
      usage: reply.error === "usage",
      outcome: reply.outcome,
    };
  }

  const evaluated = evaluatePredictions(predSpecs, reply);
  const fullSteps = opts.fullSteps === true;
  if (!reply.ok) {
    return {
      ok: false,
      code: reply.outcome === "seccomp" ? "trace-seccomp" : reply.outcome === "timeout" ? "trace-timeout" : "trace-fault",
      message: `guest ended with outcome=${reply.outcome} (signal=${String(reply.signal)})`,
      outcome: reply.outcome,
      exitCode: reply.exitCode,
      signal: reply.signal,
      seccompSyscall: reply.seccompSyscall,
      seccompSyscallName: reply.seccompSyscallName,
      events: reply.events,
      backtrace: reply.backtrace,
      predictions: evaluated.results,
      predictionsPassed: evaluated.passed,
    };
  }

  return {
    ok: true,
    code: evaluated.passed ? "traced" : "prediction-failed",
    elf: opts.elfPath,
    arch: reply.arch,
    backend: reply.backend,
    outcome: reply.outcome,
    exitCode: reply.exitCode,
    signal: reply.signal,
    seccompSyscall: reply.seccompSyscall,
    seccompSyscallName: reply.seccompSyscallName,
    loadBias: reply.loadBias,
    entry: reply.entry,
    pc: reply.pc,
    sp: reply.sp,
    regs: reply.regs,
    events: reply.events,
    peeks: reply.peeks,
    stackWords: reply.stackWords,
    stepEncoding: fullSteps ? "full" : "delta",
    stepCount: reply.steps.length,
    ...(fullSteps ? { steps: reply.steps } : { deltaSteps: reply.deltaSteps }),
    backtrace: reply.backtrace,
    stdoutHex: reply.stdoutHex,
    stderrHex: reply.stderrHex,
    predictions: evaluated.results,
    predictionsPassed: evaluated.passed,
  };
}
