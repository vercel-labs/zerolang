/**
 * `zero trace-elf` driver (`P3.3`): symbol-aware ELF64 debugging, predictions (`--predict`),
 * and compact delta-encoded step traces built on `src/host/guest-debug.ts`.
 *
 * Pure statically typed TypeScript (zero `JSON.parse`, zero `BigInt`, zero `src/foreign/`
 * imports so the foreign-isolation boundary remains intact) for exact Node 24 / `scriptc --strict`
 * parity.
 */
import { readFileBounded } from "../test/diff.ts";

import { DEFAULT_ARCH } from "../arch/descriptor.ts";
import { type ElfMode } from "../host/guest-exec.ts";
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
import { verifyElfAgainstProject } from "../verify/elf-project.ts";

const MAX_TRACE_ELF_BYTES = 16 * 1024 * 1024;
const MAX_TRACE_SYMBOLS = 16384;
const MAX_TRACE_SYMBOL_NAME_BYTES = 1024 * 1024;

export type TraceElfSymbol = {
  readonly name: string;
  readonly vaddr: number;
  readonly size: number;
};

export type TraceElfLoadSeg = {
  readonly fileOffset: number;
  readonly vaddr: number;
  readonly fileSize: number;
  readonly memSize: number;
};

export type TraceElfMeta = {
  readonly isPie: boolean;
  readonly arch: "linux-x86_64" | "linux-aarch64" | null;
  readonly loadSegments: readonly TraceElfLoadSeg[];
  readonly symbols: readonly TraceElfSymbol[];
};

export type PredictionKind = "exit" | "outcome" | "reg" | "hit" | "syscall" | "stdout-hex";

export type TracePredictionSpec = {
  readonly raw: string;
  readonly kind: PredictionKind;
  readonly key: string;
  readonly expected: string;
  /** True when `hit:sym:<name>` holds an unrelocated symbol address that must add PIE `loadBias`. */
  readonly relocateByLoadBias?: boolean;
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
  readonly elfMode?: ElfMode;
  readonly guardHeap?: boolean;
  readonly projectDir?: string | null;
  readonly unverified?: boolean;
  readonly targetArch?: "linux-x86_64" | "linux-aarch64" | null;
  readonly allowSyscalls?: string | null;
  readonly allowNoNamespaces?: boolean;
  readonly argv?: readonly string[];
  readonly stdin?: Uint8Array;
  readonly breaks?: readonly string[];
  readonly watches?: readonly string[];
  readonly breakSyscalls?: readonly string[];
  readonly stepFrom?: string | null;
  readonly maxSteps?: number;
  readonly peeks?: readonly string[];
  readonly stackWords?: number;
  readonly stackBytes?: number;
  readonly timeoutMs?: number;
  readonly cpuMs?: number;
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
      readonly elf?: string;
      readonly arch?: string;
      readonly backend?: "guest-debug" | "arm64-emu";
      readonly outcome?: GuestDebugReply["outcome"];
      readonly exitCode?: number;
      readonly signal?: number;
      readonly seccompSyscall?: number | null;
      readonly seccompSyscallName?: string | null;
      readonly loadBias?: string;
      readonly entry?: string;
      readonly pc?: string | null;
      readonly sp?: string | null;
      readonly regs?: Record<string, string> | null;
      readonly events?: readonly GuestDebugEvent[];
      readonly peeks?: readonly GuestDebugPeekResult[];
      readonly stackWords?: readonly string[];
      readonly stepEncoding?: "delta" | "full";
      readonly stepCount?: number;
      readonly deltaSteps?: readonly GuestDebugDeltaStep[];
      readonly steps?: readonly GuestDebugFullStep[];
      readonly backtrace?: BacktraceResult;
      readonly stdoutHex?: string;
      readonly stderrHex?: string;
      readonly predictions?: readonly TracePredictionResult[];
      readonly predictionsPassed?: boolean;
    };

function readU16Le(buf: Uint8Array, off: number): number {
  return (buf[off]! | (buf[off + 1]! << 8)) >>> 0;
}

function readU32Le(buf: Uint8Array, off: number): number {
  return (buf[off]! | (buf[off + 1]! << 8) | (buf[off + 2]! << 16) | (buf[off + 3]! << 24)) >>> 0;
}

function readU64LeSafe(buf: Uint8Array, off: number): number {
  return readU32Le(buf, off + 4) * 4294967296 + readU32Le(buf, off);
}

function readTraceElfFileBounded(
  path: string,
):
  | { readonly ok: true; readonly bytes: Uint8Array }
  | { readonly ok: false; readonly code: string; readonly message: string } {
  const res = readFileBounded(path, MAX_TRACE_ELF_BYTES);
  if (res.ok === false) {
    return {
      ok: false,
      code: res.code === "diff-file-too-large" ? "elf-too-large" : "elf-unreadable",
      message: res.detail,
    };
  }
  return { ok: true, bytes: res.bytes };
}

function readCStringBounded(buf: Uint8Array, start: number, end: number, maxLen: number = 256): string {
  if (start < 0 || start >= end || end > buf.length) return "";
  let pos = start;
  const limit = start + maxLen < end ? start + maxLen : end;
  while (pos < limit && buf[pos] !== 0) pos += 1;
  const dec = new TextDecoder("utf-8", { fatal: false });
  return dec.decode(buf.subarray(start, pos));
}

/** Parses ELF64 `PT_LOAD` segments and `.symtab`/`.dynsym` function symbols with strict bounds. */
export function parseTraceElfMeta(bytes: Uint8Array): TraceElfMeta {
  if (bytes.length < 64 || bytes[0] !== 0x7f || bytes[1] !== 0x45 || bytes[2] !== 0x4c || bytes[3] !== 0x46) {
    return { isPie: false, arch: null, loadSegments: [], symbols: [] };
  }
  if (bytes[4] !== 2 || bytes[5] !== 1) {
    return { isPie: false, arch: null, loadSegments: [], symbols: [] };
  }
  const eType = readU16Le(bytes, 16);
  const eMachine = readU16Le(bytes, 18);
  const arch: "linux-x86_64" | "linux-aarch64" | null =
    eMachine === 183 ? "linux-aarch64" : eMachine === 62 ? "linux-x86_64" : null;
  const isPie = eType === 3;

  const loadSegments: TraceElfLoadSeg[] = [];
  const phoff = readU64LeSafe(bytes, 32);
  const phentsize = readU16Le(bytes, 54);
  const phnum = readU16Le(bytes, 56);
  if (phentsize === 56 && phnum > 0 && phnum <= 64 && phoff + phnum * phentsize <= bytes.length) {
    for (let i = 0; i < phnum; i++) {
      const off = phoff + i * 56;
      if (readU32Le(bytes, off) !== 1) continue; // PT_LOAD
      loadSegments.push({
        fileOffset: readU64LeSafe(bytes, off + 8),
        vaddr: readU64LeSafe(bytes, off + 16),
        fileSize: readU64LeSafe(bytes, off + 32),
        memSize: readU64LeSafe(bytes, off + 40),
      });
    }
  }

  const symbols: TraceElfSymbol[] = [];
  const shoff = readU64LeSafe(bytes, 40);
  const shentsize = readU16Le(bytes, 58);
  const shnum = readU16Le(bytes, 60);
  if (shentsize === 64 && shnum > 0 && shnum <= 256 && shoff + shnum * shentsize <= bytes.length) {
    // Reject duplicate or overlapping file-backed section ranges (prevents aliasing amplification),
    // and pick at most ONE symbol table (prefer SHT_SYMTAB, else SHT_DYNSYM) under strict global caps.
    const seenRanges: { lo: number; hi: number }[] = [];
    let sectionsValid = true;
    let chosenSymSh = -1;
    let chosenIsSymtab = false;
    for (let s = 0; s < shnum; s++) {
      const sh = shoff + s * 64;
      const shType = readU32Le(bytes, sh + 4);
      const secOff = readU64LeSafe(bytes, sh + 24);
      const secSize = readU64LeSafe(bytes, sh + 32);
      if (shType !== 0 && shType !== 8 && secSize > 0) {
        const secEnd = secOff + secSize;
        if (!Number.isSafeInteger(secEnd) || secEnd > bytes.length) {
          sectionsValid = false;
          break;
        }
        for (let prev = 0; prev < seenRanges.length; prev++) {
          const r = seenRanges[prev]!;
          if (secOff < r.hi && r.lo < secEnd) {
            sectionsValid = false;
            break;
          }
        }
        if (!sectionsValid) break;
        seenRanges.push({ lo: secOff, hi: secEnd });
      }
      if (shType === 2 && !chosenIsSymtab) {
        chosenSymSh = s;
        chosenIsSymtab = true;
      } else if (shType === 11 && chosenSymSh < 0) {
        chosenSymSh = s;
      }
    }

    if (sectionsValid && chosenSymSh >= 0) {
      const sh = shoff + chosenSymSh * 64;
      const symOff = readU64LeSafe(bytes, sh + 24);
      const symSize = readU64LeSafe(bytes, sh + 32);
      const strIdx = readU32Le(bytes, sh + 40);
      const entsize = readU64LeSafe(bytes, sh + 56);
      if (entsize === 24 && symSize > 0 && symOff + symSize <= bytes.length && strIdx < shnum && strIdx !== chosenSymSh) {
        const strSh = shoff + strIdx * 64;
        const strType = readU32Le(bytes, strSh + 4);
        const strOff = readU64LeSafe(bytes, strSh + 24);
        const strSize = readU64LeSafe(bytes, strSh + 32);
        const noOverlap = symOff + symSize <= strOff || strOff + strSize <= symOff;
        if (strType === 3 && strSize > 0 && strOff + strSize <= bytes.length && noOverlap) {
          const count = Math.min(Math.floor(symSize / 24), MAX_TRACE_SYMBOLS);
          let totalNameBytes = 0;
          for (let i = 0; i < count && symbols.length < MAX_TRACE_SYMBOLS; i++) {
            const entry = symOff + i * 24;
            const stName = readU32Le(bytes, entry);
            const stShndx = readU16Le(bytes, entry + 6);
            const stValue = readU64LeSafe(bytes, entry + 8);
            const stSize = readU64LeSafe(bytes, entry + 16);
            if (stName === 0 || stShndx === 0 || stValue === 0) continue;
            const name = readCStringBounded(bytes, strOff + stName, strOff + strSize);
            if (name.length > 0) {
              if (totalNameBytes + name.length > MAX_TRACE_SYMBOL_NAME_BYTES) break;
              totalNameBytes += name.length;
              symbols.push({ name, vaddr: stValue, size: stSize });
            }
          }
        }
      }
    }
  }

  return { isPie, arch, loadSegments, symbols };
}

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
  meta: TraceElfMeta,
  name: string,
): { readonly vaddr: number; readonly fileOffset: number } | null {
  for (let i = 0; i < meta.symbols.length; i++) {
    const sym = meta.symbols[i]!;
    if (sym.name === name) {
      let fileOffset = -1;
      for (let j = 0; j < meta.loadSegments.length; j++) {
        const seg = meta.loadSegments[j]!;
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
  meta: TraceElfMeta,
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
    const found = lookupSymbolInElf(meta, symName);
    if (found === null) {
      return {
        ok: false,
        code: "symbol-not-found",
        message: `ELF symbol "${symName}" was not found in .symtab/.dynsym`,
        usage: false,
      };
    }
    if (meta.isPie && found.fileOffset >= 0) {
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
  meta: TraceElfMeta,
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
    if (
      val !== "returned" &&
      val !== "seccomp" &&
      val !== "timeout" &&
      val !== "fault" &&
      val !== "cpu-exceeded"
    ) {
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
      const found = lookupSymbolInElf(meta, symName);
      if (found === null) {
        return {
          ok: false,
          code: "symbol-not-found",
          message: `prediction symbol "${symName}" was not found in ELF`,
          usage: false,
        };
      }
      return {
        ok: true,
        spec: {
          raw: s,
          kind: "hit",
          key: symName,
          expected: "0x" + found.vaddr.toString(16),
          relocateByLoadBias: meta.isPie,
        },
      };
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
  const loadBias = parseUintString(reply.loadBias) ?? 0;
  const results: TracePredictionResult[] = [];
  let passed = true;
  for (let i = 0; i < specs.length; i++) {
    const sp = specs[i]!;
    let expected = sp.expected;
    let actual = "";
    let matched = false;
    if (sp.kind === "exit") {
      actual = String(reply.exitCode);
      matched = actual === expected;
    } else if (sp.kind === "outcome") {
      actual = reply.outcome;
      matched = actual === expected;
    } else if (sp.kind === "reg") {
      const rawActual = reply.regs !== null ? (reply.regs[sp.key] ?? null) : null;
      const normActual = rawActual !== null ? normalizeHexValue(rawActual) : null;
      actual = normActual ?? "<unavailable>";
      matched = normActual !== null && normActual === expected;
    } else if (sp.kind === "hit") {
      if (sp.relocateByLoadBias === true && loadBias > 0) {
        const baseSym = parseUintString(sp.expected);
        if (baseSym !== null && Number.isSafeInteger(baseSym + loadBias)) {
          expected = "0x" + (baseSym + loadBias).toString(16);
        }
      }
      const hitPcs: string[] = [];
      for (let e = 0; e < reply.events.length; e++) {
        const ev = reply.events[e]!;
        if (ev.kind === "breakpoint" || ev.kind === "watchpoint") {
          const normPc = normalizeHexValue(ev.pc) ?? ev.pc;
          hitPcs.push(normPc);
          if (normPc === expected) matched = true;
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
          if (name === expected || String(ev.syscall ?? "") === expected) matched = true;
        }
      }
      actual = seen.length > 0 ? seen.join(",") : "<none>";
    } else if (sp.kind === "stdout-hex") {
      actual = reply.stdoutHex.toLowerCase();
      matched = actual === expected;
    }
    if (!matched) passed = false;
    results.push({
      expr: sp.raw,
      kind: sp.kind,
      expected,
      actual,
      matched,
    });
  }
  return { passed, results };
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

  const readRes = readTraceElfFileBounded(opts.elfPath);
  if (readRes.ok === false) {
    return { ok: false, code: readRes.code, message: readRes.message, usage: true };
  }
  const elfBytes = readRes.bytes;
  const meta = parseTraceElfMeta(elfBytes);
  const targetArch: "linux-x86_64" | "linux-aarch64" =
    opts.targetArch ?? meta.arch ?? (DEFAULT_ARCH.id as "linux-x86_64" | "linux-aarch64");

  const breakpoints: GuestDebugBreakpoint[] = [];
  if (opts.breaks !== undefined) {
    for (let i = 0; i < opts.breaks.length; i++) {
      const r = parseTraceTargetSpec(opts.breaks[i]!, meta);
      if (r.ok === false) {
        return { ok: false, code: r.code, message: r.message, usage: r.usage };
      }
      breakpoints.push(r.bp);
    }
  }

  let stepFromBp: GuestDebugBreakpoint | null = null;
  if (opts.stepFrom !== undefined && opts.stepFrom !== null && opts.stepFrom.length > 0) {
    const r = parseTraceTargetSpec(opts.stepFrom, meta);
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
      const r = parsePredictionSpec(opts.predictions[i]!, meta);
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
    // Verify the actual ELF image against the project before executing (unless --unverified was explicitly passed).
    if (opts.unverified !== true) {
      const imageBytes: number[] = [];
      for (let i = 0; i < elfBytes.length; i++) imageBytes.push(elfBytes[i]!);
      const resolvedLayout =
        loaded.project.file.abi === "zerolang-func-v2" && loaded.project.file.ranges.length > 0
          ? "standalone"
          : undefined;
      const verdict = verifyElfAgainstProject(imageBytes, opts.projectDir!, {
        layout: resolvedLayout,
      });
      if (verdict.status === "usage") {
        return { ok: false, code: "project-invalid", message: verdict.message, usage: true };
      }
      if (verdict.status === "project") {
        return { ok: false, code: verdict.code, message: verdict.message, usage: false };
      }
      if (verdict.status === "refused") {
        const refCode = verdict.report.ok === false ? verdict.report.code : "project-verify-failed";
        const refMsg = verdict.report.ok === false ? verdict.report.message : "ELF failed project verification";
        return { ok: false, code: refCode, message: refMsg, usage: false };
      }
    }
    if (loaded.project.file.allowed_syscalls !== undefined && loaded.project.file.allowed_syscalls.length > 0) {
      provedSyscalls = loaded.project.file.allowed_syscalls;
    }
    const vr: VerifiedRangeFrameInfo[] = [];
    for (let i = 0; i < loaded.project.file.ranges.length; i++) {
      const rg = loaded.project.file.ranges[i]!;
      if (rg.kind === "data") continue;
      let vaStart = rg.file_offset;
      for (let s = 0; s < meta.loadSegments.length; s++) {
        const seg = meta.loadSegments[s]!;
        if (rg.file_offset >= seg.fileOffset && rg.file_offset < seg.fileOffset + seg.fileSize) {
          vaStart = seg.vaddr + (rg.file_offset - seg.fileOffset);
          break;
        }
      }
      vr.push({
        rangeId: rg.range_id,
        vaStart,
        vaEnd: vaStart + rg.capacity,
        verifiedReturnSlotOffset: null,
      });
    }
    if (vr.length > 0) verifiedRanges = vr;
  }

  let explicitAllowSyscalls: string[] | null = null;
  const trimmedAllow = opts.allowSyscalls !== undefined && opts.allowSyscalls !== null ? opts.allowSyscalls.trim() : "";
  const isNamedDynamicProfile =
    opts.elfMode === "dynamic-pie" && (trimmedAllow === "runtime-libc" || trimmedAllow === "runtime-libc-threads");
  if (trimmedAllow.length > 0 && trimmedAllow !== "elf-static" && !isNamedDynamicProfile) {
    explicitAllowSyscalls = trimmedAllow
      .split(/[,\s]+/)
      .filter((s) => s.length > 0);
  }

  // When a project declares allowed_syscalls AND the caller passes a narrower --allow-syscalls
  // subset, narrow provedSyscalls to the exact intersection before passing explicitAllowSyscalls
  // to resolveExecutionPolicy (widening beyond provedSyscalls still fails closed as syscall-exceeds-verified).
  let effectiveProvedSyscalls: readonly string[] | undefined = provedSyscalls;
  if (provedSyscalls !== undefined && explicitAllowSyscalls !== null && explicitAllowSyscalls.length > 0) {
    const provedSet = new Set<string>(provedSyscalls);
    let allWithinProved = true;
    for (let i = 0; i < explicitAllowSyscalls.length; i++) {
      if (!provedSet.has(explicitAllowSyscalls[i]!)) {
        allWithinProved = false;
        break;
      }
    }
    if (allWithinProved) {
      const explicitSet = new Set<string>(explicitAllowSyscalls);
      effectiveProvedSyscalls = provedSyscalls.filter((s) => explicitSet.has(s));
    }
  }

  const reply = runGuestDebug({
    elf: elfBytes,
    elfMode: opts.elfMode,
    guardHeap: opts.guardHeap === true,
    argv: opts.argv,
    stdin: opts.stdin,
    targetArch,
    allowSyscalls: opts.allowSyscalls ?? (opts.elfMode === "dynamic-pie" ? "runtime-libc" : "elf-static"),
    provedSyscalls: effectiveProvedSyscalls,
    explicitAllowSyscalls,
    limits: {
      ...(opts.timeoutMs !== undefined ? { timeoutMs: opts.timeoutMs } : {}),
      ...(opts.cpuMs !== undefined ? { cpuMs: opts.cpuMs } : {}),
      ...(opts.rssBytes !== undefined ? { rssBytes: opts.rssBytes } : {}),
    },
    breakpoints,
    watchpoints,
    breakSyscalls: opts.breakSyscalls,
    stepFrom: stepFromBp,
    maxSteps: opts.maxSteps,
    peeks,
    stackWords: opts.stackWords,
    stackBytes: opts.stackBytes,
    verifiedRanges,
    unverified: opts.unverified === true,
    allowNoNamespaces: opts.allowNoNamespaces === true,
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
      code:
        reply.outcome === "seccomp"
          ? "trace-seccomp"
          : reply.outcome === "timeout"
            ? "trace-timeout"
            : reply.outcome === "cpu-exceeded"
              ? "trace-cpu-limit"
              : "trace-fault",
      message:
        reply.outcome === "cpu-exceeded"
          ? "guest ended: CPU time limit exceeded"
          : `guest ended with outcome=${reply.outcome} (signal=${String(reply.signal)})`,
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
