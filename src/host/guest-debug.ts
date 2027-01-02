/**
 * Companion debug helper host driver (`P3.2`, `native/guest-debug.c` + ARM64 emulator parity).
 *
 * Design invariants:
 * - Delegates execution policy strictly to `resolveExecutionPolicy` (`src/verify/syscall-catalog.ts`)
 *   so `guest-debug` enforces the exact same syscall, grant, ISA, and refusal rules as `guest-exec`.
 * - Hardware debug registers only (zero `PTRACE_POKETEXT` software patching; refuses >4 slots).
 * - Backtrace provenance (`Astra R2-2`): unwinds verified ranges ONLY when the verifier has proven
 *   exact return-address slot provenance along all paths; otherwise marks the frame `partial: true`
 *   with `provenance: "unverified_frame"` (and falls back to bounded frame-pointer unwinding marked
 *   `frame_pointer_unverified` on foreign ELFs).
 * - Pure statically typed TypeScript (`src/catalog/json.ts`, zero `JSON.parse`, zero `BigInt`)
 *   for exact Node 24 / `scriptc --strict` parity.
 */
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { lstatSync, mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";

import { AARCH64_ARCH, DEFAULT_ARCH } from "../arch/descriptor.ts";
import { asArr, asBool, asObj, asSafeInt, asString, objGet, parseJson, type JsonObject } from "../catalog/json.ts";
import { stepCpu } from "../arm64/emu/cpu.ts";
import { EmuMemory, EMU_PAGE_SIZE, PERM_R, PERM_W, PERM_X } from "../arm64/emu/memory.ts";
import { Arm64Cpu, STEP_BRK, STEP_FAULT, STEP_ILL, STEP_OK, STEP_SVC } from "../arm64/emu/state.ts";
import {
  Arm64SyscallEnv,
  SIGSYS,
  SYS_RESULT_EXIT,
  SYS_RESULT_SECCOMP,
  SYS_RESULT_SIGNAL,
  SYS_RESULT_TIMEOUT,
  parseDeclaredArm64Syscalls,
} from "../arm64/emu/syscall.ts";
import {
  resolveExecutionPolicy,
  type ExecutionPolicyResult,
  type OperatorGrantId,
  type RunnerBackendKind,
} from "../verify/syscall-catalog.ts";
import {
  DEFAULT_LIMITS,
  clampLimits,
  helperLaunch,
  isArm64EmuBackend,
  platformSupportsGuest,
  stripDriveLetterSlash,
  type ElfMode,
  type GuestLimits,
  type Watchpoint,
} from "./guest-exec.ts";
import {
  MAX_DEBUG_PEEKS,
  MAX_DEBUG_PEEK_BYTES,
  MAX_DEBUG_STACK_BYTES,
  MAX_DEBUG_STACK_WORDS,
  MIN_DEBUG_STACK_BYTES,
  type GuestDebugPeek,
  type GuestDebugPeekResult,
} from "./protocol.ts";

export {
  MAX_DEBUG_PEEKS,
  MAX_DEBUG_PEEK_BYTES,
  MAX_DEBUG_STACK_BYTES,
  MAX_DEBUG_STACK_WORDS,
  MIN_DEBUG_STACK_BYTES,
  type GuestDebugPeek,
  type GuestDebugPeekResult,
};

export const MAX_DEBUG_SLOTS = 4;
export const MAX_DEBUG_STEPS = 65536;
export const MAX_BACKTRACE_FRAMES = 32;

export type GuestDebugBreakpoint = {
  readonly kind: "va" | "offset";
  readonly addr: number;
  readonly hit?: number;
};

export type VerifiedRangeFrameInfo = {
  readonly rangeId: string;
  readonly vaStart: number;
  readonly vaEnd: number;
  /**
   * Proven byte offset from current SP to the saved entry return-address slot along all paths,
   * or `null` when the verifier has not proven exact return-address slot provenance.
   */
  readonly verifiedReturnSlotOffset: number | null;
  /** True on AArch64 when `x30` (LR) is proven to still hold the entry return address at this PC. */
  readonly returnInLr?: boolean;
};

export type GuestDebugRequest = {
  readonly elf: Uint8Array;
  readonly elfMode?: ElfMode;
  readonly guardHeap?: boolean;
  readonly argv?: readonly string[];
  readonly stdin?: Uint8Array;
  readonly targetArch?: "linux-x86_64" | "linux-aarch64";
  readonly allowSyscalls?: string;
  readonly allowNoNamespaces?: boolean;
  readonly provedSyscalls?: readonly string[];
  readonly operatorGrants?: readonly OperatorGrantId[];
  readonly explicitAllowSyscalls?: readonly string[] | null;
  readonly pinnedTls?: boolean;
  readonly limits?: Partial<GuestLimits>;
  readonly stackBytes?: number;
  readonly breakpoints?: readonly GuestDebugBreakpoint[];
  readonly watchpoints?: readonly Watchpoint[];
  readonly breakSyscalls?: readonly string[];
  readonly stepFrom?: GuestDebugBreakpoint | null;
  readonly maxSteps?: number;
  readonly peeks?: readonly GuestDebugPeek[];
  readonly stackWords?: number;
  readonly verifiedRanges?: readonly VerifiedRangeFrameInfo[];
  readonly unverified?: boolean;
};

export type GuestDebugRegion = {
  readonly name: string;
  readonly base: string;
  readonly size: number;
  readonly fileOffset: number;
  readonly read: boolean;
  readonly write: boolean;
  readonly exec: boolean;
};

export type GuestDebugEvent = {
  readonly kind: "breakpoint" | "watchpoint" | "syscall";
  readonly pc: string;
  readonly sp: string;
  readonly slot: number;
  readonly hitCount: number;
  readonly syscall?: number;
  readonly syscallName?: string;
  readonly args?: readonly string[];
  readonly ret?: number;
};

export type GuestDebugFullStep = {
  readonly pc: string;
  readonly regs: Record<string, string>;
};

export type GuestDebugDeltaStep = {
  readonly pc: string;
  readonly delta: Record<string, string>;
};

export type BacktraceProvenance =
  | "current_pc"
  | "verified_slot"
  | "unverified_frame"
  | "frame_pointer_unverified";

export type BacktraceFrame = {
  readonly index: number;
  readonly pc: string;
  readonly sp: string | null;
  readonly rangeId: string | null;
  readonly provenance: BacktraceProvenance;
  readonly partial: boolean;
  readonly note?: string;
};

export type BacktraceResult = {
  readonly frames: readonly BacktraceFrame[];
  readonly complete: boolean;
  readonly partial: boolean;
};

export type GuestDebugReply = {
  readonly ok: boolean;
  readonly error: string;
  readonly detail: string;
  readonly missingGrants?: readonly OperatorGrantId[];
  readonly arch: string;
  readonly backend: "guest-debug" | "arm64-emu";
  readonly outcome: "returned" | "seccomp" | "timeout" | "fault" | "setup" | "cpu-exceeded";
  readonly exitCode: number;
  readonly signal: number;
  readonly seccompSyscall: number | null;
  readonly seccompSyscallName: string | null;
  readonly loadBias: string;
  readonly entry: string;
  readonly stdoutHex: string;
  readonly stderrHex: string;
  readonly stdoutTruncated: boolean;
  readonly stderrTruncated: boolean;
  readonly regions: readonly GuestDebugRegion[];
  readonly pc: string | null;
  readonly sp: string | null;
  readonly regs: Record<string, string> | null;
  readonly events: readonly GuestDebugEvent[];
  readonly peeks: readonly GuestDebugPeekResult[];
  readonly stackWords: readonly string[];
  readonly steps: readonly GuestDebugFullStep[];
  readonly deltaSteps: readonly GuestDebugDeltaStep[];
  readonly backtrace: BacktraceResult;
};

/** Resolves the execution policy for `guest-debug` via the exact shared `resolveExecutionPolicy`. */
export function resolveGuestDebugPolicy(req: {
  readonly arch: "linux-x86_64" | "linux-aarch64";
  readonly runner: RunnerBackendKind;
  readonly provedSyscalls: readonly string[];
  readonly operatorGrants?: readonly OperatorGrantId[];
  readonly explicitAllowSyscalls?: readonly string[] | null;
  readonly pinnedTls?: boolean;
}): ExecutionPolicyResult {
  return resolveExecutionPolicy({
    command: "run-elf",
    arch: req.arch,
    runner: req.runner,
    provedSyscalls: req.provedSyscalls,
    operatorGrants: req.operatorGrants ?? [],
    explicitAllowSyscalls: req.explicitAllowSyscalls ?? null,
    pinnedTls: req.pinnedTls,
  });
}

function parseUintSpec(raw: string): number | null {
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

/** Parses one `--peek <addr>:<len>` spec with the shared fail-closed 256-byte ceiling. */
export function parseGuestDebugPeekSpec(
  raw: string,
): { readonly ok: true; readonly peek: GuestDebugPeek } | { readonly ok: false; readonly code: string; readonly message: string } {
  const parts = raw.trim().split(":");
  if (parts.length !== 2) {
    return { ok: false, code: "usage", message: `peek spec "${raw}" must have form <addr>:<len>` };
  }
  const addr = parseUintSpec(parts[0]!);
  const len = parseUintSpec(parts[1]!);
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

/** Parses `--stack-words <n>` in `[0, MAX_DEBUG_STACK_WORDS]`. */
export function parseGuestDebugStackWords(
  raw: string,
): { readonly ok: true; readonly stackWords: number } | { readonly ok: false; readonly message: string } {
  if (!/^[0-9]+$/.test(raw)) {
    return { ok: false, message: `invalid --stack-words value: ${raw}` };
  }
  const n = Number(raw);
  if (!Number.isSafeInteger(n) || n < 0 || n > MAX_DEBUG_STACK_WORDS) {
    return {
      ok: false,
      message: `--stack-words ${raw} must be an integer in [0, ${String(MAX_DEBUG_STACK_WORDS)}]`,
    };
  }
  return { ok: true, stackWords: n };
}

/** Parses `--stack-bytes <n>` in `[MIN_DEBUG_STACK_BYTES, MAX_DEBUG_STACK_BYTES]`. */
export function parseGuestDebugStackBytes(
  raw: string,
): { readonly ok: true; readonly stackBytes: number } | { readonly ok: false; readonly message: string } {
  if (!/^[0-9]+$/.test(raw)) {
    return {
      ok: false,
      message: `--stack-bytes must be an integer between ${String(MIN_DEBUG_STACK_BYTES)} and ${String(MAX_DEBUG_STACK_BYTES)}`,
    };
  }
  const n = Number(raw);
  if (!Number.isSafeInteger(n) || n < MIN_DEBUG_STACK_BYTES || n > MAX_DEBUG_STACK_BYTES) {
    return {
      ok: false,
      message: `--stack-bytes must be an integer between ${String(MIN_DEBUG_STACK_BYTES)} and ${String(MAX_DEBUG_STACK_BYTES)}`,
    };
  }
  return { ok: true, stackBytes: n };
}

/** Formats one `--peek` helper argument as `0x<addr>:<len>`. */
export function formatGuestDebugPeekArg(p: GuestDebugPeek): string {
  return `0x${p.addr.toString(16)}:${String(p.len)}`;
}

/** Validates `--peek`, `--stack-words`, and `--stack-bytes` bounds fail-closed across ELF and leaf debug runs. */
export function validateGuestDebugMemoryOptions(opts: {
  readonly peeks?: readonly GuestDebugPeek[];
  readonly stackWords?: number;
  readonly stackBytes?: number;
}): { readonly ok: true } | { readonly ok: false; readonly error: string; readonly detail: string } {
  if (opts.peeks !== undefined) {
    if (opts.peeks.length > MAX_DEBUG_PEEKS) {
      return { ok: false, error: "usage", detail: `at most ${String(MAX_DEBUG_PEEKS)} --peek requests are allowed` };
    }
    for (let i = 0; i < opts.peeks.length; i++) {
      const p = opts.peeks[i]!;
      if (!Number.isSafeInteger(p.addr) || p.addr < 0) {
        return { ok: false, error: "usage", detail: `invalid peek address ${String(p.addr)}` };
      }
      if (!Number.isSafeInteger(p.len) || p.len < 1) {
        return { ok: false, error: "usage", detail: `invalid peek length ${String(p.len)}` };
      }
      if (p.len > MAX_DEBUG_PEEK_BYTES) {
        return {
          ok: false,
          error: "peek-too-large",
          detail: `peek length ${String(p.len)} exceeds ceiling of ${String(MAX_DEBUG_PEEK_BYTES)} bytes`,
        };
      }
    }
  }
  if (
    opts.stackWords !== undefined &&
    (!Number.isSafeInteger(opts.stackWords) || opts.stackWords < 0 || opts.stackWords > MAX_DEBUG_STACK_WORDS)
  ) {
    return {
      ok: false,
      error: "usage",
      detail: `stackWords ${String(opts.stackWords)} must be in [0, ${String(MAX_DEBUG_STACK_WORDS)}]`,
    };
  }
  if (
    opts.stackBytes !== undefined &&
    (!Number.isSafeInteger(opts.stackBytes) ||
      opts.stackBytes < MIN_DEBUG_STACK_BYTES ||
      opts.stackBytes > MAX_DEBUG_STACK_BYTES)
  ) {
    return {
      ok: false,
      error: "usage",
      detail: `stackBytes ${String(opts.stackBytes)} must be in [${String(MIN_DEBUG_STACK_BYTES)}, ${String(MAX_DEBUG_STACK_BYTES)}]`,
    };
  }
  return { ok: true };
}

/** Validates debug slot limits, watchpoint alignment, and peek/step bounds fail-closed. */
export function validateGuestDebugRequest(
  req: GuestDebugRequest,
): { readonly ok: true } | { readonly ok: false; readonly error: string; readonly detail: string } {
  const bpCount = req.breakpoints !== undefined ? req.breakpoints.length : 0;
  const wpCount = req.watchpoints !== undefined ? req.watchpoints.length : 0;
  const stepSlot = req.stepFrom !== undefined && req.stepFrom !== null ? 1 : 0;
  const totalSlots = bpCount + wpCount + stepSlot;
  if (totalSlots > MAX_DEBUG_SLOTS) {
    return {
      ok: false,
      error: "too-many-debug-slots",
      detail: `requested ${String(totalSlots)} hardware debug slots, exceeding processor limit of ${String(MAX_DEBUG_SLOTS)} (software PTRACE_POKETEXT patching is prohibited)`,
    };
  }
  if (req.watchpoints !== undefined) {
    for (let i = 0; i < req.watchpoints.length; i++) {
      const w = req.watchpoints[i]!;
      if (w.len !== 1 && w.len !== 2 && w.len !== 4 && w.len !== 8) {
        return { ok: false, error: "usage", detail: `watchpoint length ${String(w.len)} must be 1, 2, 4, or 8` };
      }
      if (w.addr < 0 || w.addr % w.len !== 0) {
        return {
          ok: false,
          error: "watch-address-unaligned",
          detail: `watchpoint address 0x${w.addr.toString(16)} is not aligned to ${String(w.len)} bytes`,
        };
      }
    }
  }
  const memCheck = validateGuestDebugMemoryOptions({
    peeks: req.peeks,
    stackWords: req.stackWords,
    stackBytes: req.stackBytes,
  });
  if (!memCheck.ok) return memCheck;
  if (req.maxSteps !== undefined && (req.maxSteps < 0 || req.maxSteps > MAX_DEBUG_STEPS)) {
    return {
      ok: false,
      error: "usage",
      detail: `maxSteps ${String(req.maxSteps)} must be in [0, ${String(MAX_DEBUG_STEPS)}]`,
    };
  }
  return { ok: true };
}

/** Delta-encodes a full step trace: step 0 carries every register, step k>0 carries only changed keys. */
export function encodeDeltaSteps(steps: readonly GuestDebugFullStep[]): GuestDebugDeltaStep[] {
  const out: GuestDebugDeltaStep[] = [];
  let prevRegs: Record<string, string> | null = null;
  for (let i = 0; i < steps.length; i++) {
    const cur = steps[i]!;
    const delta: Record<string, string> = {};
    const keys = Object.keys(cur.regs);
    for (let k = 0; k < keys.length; k++) {
      const key = keys[k]!;
      const val = cur.regs[key]!;
      if (prevRegs === null || prevRegs[key] !== val) {
        delta[key] = val;
      }
    }
    out.push({ pc: cur.pc, delta });
    prevRegs = cur.regs;
  }
  return out;
}

/** Decodes delta-encoded steps back into full register snapshots. */
export function decodeDeltaSteps(deltaSteps: readonly GuestDebugDeltaStep[]): GuestDebugFullStep[] {
  const out: GuestDebugFullStep[] = [];
  const state: Record<string, string> = {};
  for (let i = 0; i < deltaSteps.length; i++) {
    const ds = deltaSteps[i]!;
    const keys = Object.keys(ds.delta);
    for (let k = 0; k < keys.length; k++) {
      const key = keys[k]!;
      state[key] = ds.delta[key]!;
    }
    const snap: Record<string, string> = {};
    const allKeys = Object.keys(state);
    for (let k = 0; k < allKeys.length; k++) {
      const key = allKeys[k]!;
      snap[key] = state[key]!;
    }
    out.push({ pc: ds.pc, regs: snap });
  }
  return out;
}

function parseHexAddr(s: string | null | undefined): number | null {
  if (s === undefined || s === null) return null;
  const trimmed = s.startsWith("0x") || s.startsWith("0X") ? s.slice(2) : s;
  if (trimmed.length === 0 || !/^[0-9a-fA-F]+$/.test(trimmed)) return null;
  const n = parseInt(trimmed, 16);
  return Number.isSafeInteger(n) ? n : null;
}

function formatHexAddr(n: number): string {
  return "0x" + Math.max(0, Math.trunc(n)).toString(16);
}

/** Formats an exact 64-bit unsigned integer from (lo, hi) 32-bit halves without float precision loss. */
function formatU64WordsHex(lo: number, hi: number): string {
  const uLo = lo >>> 0;
  const uHi = hi >>> 0;
  if (uHi === 0) return "0x" + uLo.toString(16);
  return "0x" + uHi.toString(16) + uLo.toString(16).padStart(8, "0");
}

function writeStackU64(mem: EmuMemory, addr: number, val: number): void {
  const lo = val >>> 0;
  const hi = Math.floor(val / 4294967296) >>> 0;
  mem.writeU32(addr, lo);
  mem.writeU32(addr + 4, hi);
}

function populateArm64InitialStack(
  mem: EmuMemory,
  stackBase: number,
  stackSize: number,
  argv: readonly string[],
): number {
  const fullArgv: string[] = ["image", ...argv];
  const enc = new TextEncoder();
  let sp = stackBase + stackSize;
  const argAddrs: number[] = [];
  for (let i = fullArgv.length - 1; i >= 0; i--) {
    const bytes = enc.encode(fullArgv[i]!);
    sp -= bytes.length + 1;
    for (let b = 0; b < bytes.length; b++) mem.writeU8(sp + b, bytes[b]!);
    mem.writeU8(sp + bytes.length, 0);
    argAddrs.unshift(sp);
  }
  sp = Math.floor(sp / 16) * 16;
  const words = 1 + fullArgv.length + 1 + 1 + 4; // argc + argv + NULL + envp NULL + AT_PAGESZ + AT_NULL
  sp -= words * 8;
  sp = Math.floor(sp / 16) * 16;
  let cur = sp;
  writeStackU64(mem, cur, fullArgv.length); cur += 8;
  for (let i = 0; i < argAddrs.length; i++) {
    writeStackU64(mem, cur, argAddrs[i]!); cur += 8;
  }
  writeStackU64(mem, cur, 0); cur += 8; // argv terminator
  writeStackU64(mem, cur, 0); cur += 8; // envp terminator
  writeStackU64(mem, cur, 6); cur += 8; // AT_PAGESZ
  writeStackU64(mem, cur, EMU_PAGE_SIZE); cur += 8;
  writeStackU64(mem, cur, 0); cur += 8; // AT_NULL
  writeStackU64(mem, cur, 0);
  return sp;
}

function resolveFileOffsetToExecVa(fileOffset: number, regions: readonly GuestDebugRegion[]): number | null {
  for (let i = 0; i < regions.length; i++) {
    const r = regions[i]!;
    if (!r.exec) continue;
    const base = parseHexAddr(r.base);
    if (base === null) continue;
    if (fileOffset >= r.fileOffset && fileOffset < r.fileOffset + r.size) {
      return base + (fileOffset - r.fileOffset);
    }
  }
  return null;
}

function isAddrInExecRegion(addr: number, regions: readonly GuestDebugRegion[]): boolean {
  for (let i = 0; i < regions.length; i++) {
    const r = regions[i]!;
    if (!r.exec) continue;
    const base = parseHexAddr(r.base);
    if (base !== null && addr >= base && addr < base + r.size) return true;
  }
  return false;
}

function findVerifiedRangeAt(
  pc: number,
  verifiedRanges: readonly VerifiedRangeFrameInfo[],
): VerifiedRangeFrameInfo | null {
  for (let i = 0; i < verifiedRanges.length; i++) {
    const vr = verifiedRanges[i]!;
    if (pc >= vr.vaStart && pc < vr.vaEnd) return vr;
  }
  return null;
}

/**
 * Unwinds a call stack with explicit `Astra R2-2` backtrace provenance:
 * - For a verified range (`verifiedRanges`), unwinds ONLY when the verifier has proven exact
 *   return-address slot provenance (`verifiedReturnSlotOffset !== null` or AArch64 `returnInLr`);
 *   otherwise emits `{ provenance: "unverified_frame", partial: true }` and stops fail-closed.
 * - For foreign/unverified ELFs (when `verifiedRanges` has no entry for `pc`), falls back to
 *   bounded upward-monotonic frame-pointer (`rbp`/`x29`) unwinding within the captured stack
 *   snapshot, marking every frame `{ provenance: "frame_pointer_unverified", partial: true }`.
 */
export function unwindBacktraceWithProvenance(opts: {
  readonly arch: "linux-x86_64" | "linux-aarch64";
  readonly pc: string | null;
  readonly sp: string | null;
  readonly regs: Record<string, string> | null;
  readonly stackWords: readonly string[];
  readonly regions: readonly GuestDebugRegion[];
  readonly verifiedRanges?: readonly VerifiedRangeFrameInfo[];
}): BacktraceResult {
  const pcNum = parseHexAddr(opts.pc);
  const spNum = parseHexAddr(opts.sp);
  if (pcNum === null) {
    return { frames: [], complete: false, partial: true };
  }
  const verifiedRanges = opts.verifiedRanges ?? [];
  const frames: BacktraceFrame[] = [];
  const curVr = findVerifiedRangeAt(pcNum, verifiedRanges);

  frames.push({
    index: 0,
    pc: formatHexAddr(pcNum),
    sp: spNum !== null ? formatHexAddr(spNum) : null,
    rangeId: curVr !== null ? curVr.rangeId : null,
    provenance: "current_pc",
    partial: false,
  });

  if (curVr !== null) {
    // Verified range: unwind ONLY with proven return-address slot provenance!
    if (opts.arch === "linux-aarch64" && curVr.returnInLr === true) {
      const lrNum = parseHexAddr(opts.regs !== null ? opts.regs["x30"] : null);
      if (lrNum !== null && isAddrInExecRegion(lrNum, opts.regions)) {
        const callerVr = findVerifiedRangeAt(lrNum, verifiedRanges);
        frames.push({
          index: 1,
          pc: formatHexAddr(lrNum),
          sp: spNum !== null ? formatHexAddr(spNum) : null,
          rangeId: callerVr !== null ? callerVr.rangeId : null,
          provenance: "verified_slot",
          partial: false,
        });
        return { frames, complete: true, partial: false };
      }
    }
    if (curVr.verifiedReturnSlotOffset !== null && curVr.verifiedReturnSlotOffset >= 0 && curVr.verifiedReturnSlotOffset % 8 === 0) {
      const wordIdx = curVr.verifiedReturnSlotOffset / 8;
      if (wordIdx < opts.stackWords.length) {
        const retPc = parseHexAddr(opts.stackWords[wordIdx]);
        if (retPc !== null && isAddrInExecRegion(retPc, opts.regions)) {
          const callerVr = findVerifiedRangeAt(retPc, verifiedRanges);
          frames.push({
            index: 1,
            pc: formatHexAddr(retPc),
            sp: spNum !== null ? formatHexAddr(spNum + curVr.verifiedReturnSlotOffset + 8) : null,
            rangeId: callerVr !== null ? callerVr.rangeId : null,
            provenance: "verified_slot",
            partial: false,
          });
          return { frames, complete: true, partial: false };
        }
      }
    }
    // Fail-closed: verified range lacks proven return-address slot at this PC.
    frames.push({
      index: 1,
      pc: "0x0",
      sp: spNum !== null ? formatHexAddr(spNum) : null,
      rangeId: curVr.rangeId,
      provenance: "unverified_frame",
      partial: true,
      note: "return-address slot provenance not proven along all paths to this PC",
    });
    return { frames, complete: false, partial: true };
  }

  // Foreign / unverified ELF: bounded frame-pointer walk (`rbp` on x86-64, `x29` on AArch64).
  if (spNum === null || opts.regs === null || opts.stackWords.length === 0) {
    return { frames, complete: false, partial: true };
  }
  const fpRegName = opts.arch === "linux-aarch64" ? "x29" : "rbp";
  let fp = parseHexAddr(opts.regs[fpRegName]);
  const stackEnd = spNum + opts.stackWords.length * 8;
  while (
    fp !== null &&
    frames.length < MAX_BACKTRACE_FRAMES &&
    fp >= spNum &&
    fp + 16 <= stackEnd &&
    (fp - spNum) % 8 === 0
  ) {
    const idx = (fp - spNum) / 8;
    const savedFp = parseHexAddr(opts.stackWords[idx]);
    const savedRet = parseHexAddr(opts.stackWords[idx + 1]);
    if (savedRet === null || !isAddrInExecRegion(savedRet, opts.regions)) {
      break;
    }
    frames.push({
      index: frames.length,
      pc: formatHexAddr(savedRet),
      sp: formatHexAddr(fp + 16),
      rangeId: null,
      provenance: "frame_pointer_unverified",
      partial: true,
    });
    if (savedFp === null || savedFp <= fp) break;
    fp = savedFp;
  }

  return { frames, complete: false, partial: true };
}

const MODULE_URL: string = import.meta.url;

/**
 * Decodes a `file://` module URL (or plain filesystem path) into an OS path without
 * leaving percent-encoded characters encoded. Rejects non-local authorities and encoded
 * path separators (`%2f`, `%5c`) or NUL (`%00`) fail-closed.
 */
export function decodeModuleFileUrlPath(url: string, windows: boolean = process.platform === "win32"): string | null {
  if (url.length === 0) return null;
  if (!url.startsWith("file://")) {
    return url;
  }
  const rest: string = url.slice("file://".length);
  let rawPath: string;
  if (rest.startsWith("/")) {
    rawPath = rest;
  } else if (rest.startsWith("localhost/")) {
    rawPath = rest.slice("localhost".length);
  } else {
    return null;
  }
  const lower: string = rawPath.toLowerCase();
  if (lower.indexOf("%2f") >= 0 || lower.indexOf("%5c") >= 0 || lower.indexOf("%00") >= 0) {
    return null;
  }
  let decoded: string;
  try {
    decoded = decodeURIComponent(rawPath);
  } catch {
    return null;
  }
  if (decoded.indexOf("\0") >= 0) return null;
  return stripDriveLetterSlash(decoded, windows);
}

/**
 * Verifies a helper binary candidate is a trusted regular file (never a symlink) whose file
 * and ancestor directories on POSIX are owned by the current user or root and not group- or
 * world-writable. When `expectedRoot` is provided, also requires the candidate's resolved real
 * parent directory to sit inside `realpathSync(expectedRoot)`.
 */
export function isTrustedHelperBinary(
  candidate: string,
  expectedRoot: string | null = null,
  platform: string = process.platform,
): boolean {
  let st;
  try {
    st = lstatSync(candidate);
  } catch {
    return false;
  }
  if (!st.isFile() || st.isSymbolicLink()) return false;
  const absCandidate: string = resolve(candidate);
  let realParent: string;
  try {
    realParent = realpathSync(dirname(absCandidate));
  } catch {
    return false;
  }
  if (expectedRoot !== null) {
    let realRoot: string;
    try {
      realRoot = realpathSync(expectedRoot);
    } catch {
      return false;
    }
    const prefix: string = realRoot.endsWith("/") || realRoot.endsWith("\\") ? realRoot : realRoot + (platform === "win32" ? "\\" : "/");
    if (realParent !== realRoot && !realParent.startsWith(prefix)) {
      return false;
    }
  }
  if (platform !== "win32" && typeof process.getuid === "function") {
    const myUid: number = process.getuid();
    if ((st.uid !== myUid && st.uid !== 0) || (st.mode & 0o022) !== 0) {
      return false;
    }
    let cur: string = realParent;
    for (let depth = 0; depth < 128; depth++) {
      let dst;
      try {
        dst = lstatSync(cur);
      } catch {
        return false;
      }
      if ((dst.uid !== myUid && dst.uid !== 0) || (dst.mode & 0o022) !== 0) {
        return false;
      }
      const parent: string = dirname(cur);
      if (parent === cur) break;
      cur = parent;
    }
  }
  return true;
}

function buildRoot(moduleUrl: string = MODULE_URL, windows: boolean = process.platform === "win32"): string | null {
  const decoded: string | null = decodeModuleFileUrlPath(moduleUrl, windows);
  if (decoded === null) return null;
  const candidateRoot: string = resolve(dirname(dirname(dirname(decoded))));
  try {
    return realpathSync(candidateRoot);
  } catch {
    return candidateRoot;
  }
}

export function guestDebugHelperCandidates(
  execPath: string = process.execPath,
  platform: string = process.platform,
  arch: string = process.arch,
  moduleUrl: string = MODULE_URL,
): string[] {
  const baseDir = dirname(execPath);
  const out: string[] = [join(baseDir, "guest-debug")];
  if (platform === "linux" && (arch === "x64" || arch === "arm64")) {
    out.push(join(baseDir, `guest-debug-linux-${arch}`));
  }
  const root: string | null = buildRoot(moduleUrl, platform === "win32");
  if (root !== null) {
    out.push(join(root, "dist", "guest-debug"));
  }
  return out;
}

export function guestDebugBinaryPath(): string {
  const baseDir = dirname(process.execPath);
  const execCandidates: string[] = [join(baseDir, "guest-debug")];
  if (process.platform === "linux" && (process.arch === "x64" || process.arch === "arm64")) {
    execCandidates.push(join(baseDir, `guest-debug-linux-${process.arch}`));
  }
  for (let i = 0; i < execCandidates.length; i++) {
    const c = execCandidates[i]!;
    if (isTrustedHelperBinary(c, null)) return c;
  }
  const root: string | null = buildRoot(MODULE_URL, process.platform === "win32");
  if (root !== null) {
    const checkoutCandidate: string = join(root, "dist", "guest-debug");
    if (isTrustedHelperBinary(checkoutCandidate, root)) return checkoutCandidate;
  }
  return "";
}

export function guestDebugArguments(
  req: GuestDebugRequest,
  elfPath: string,
  stdinPath: string,
  effectiveSyscalls: string,
): string[] {
  const mergedLimits: GuestLimits = clampLimits({
    timeoutMs: req.limits?.timeoutMs ?? DEFAULT_LIMITS.timeoutMs,
    cpuMs: req.limits?.cpuMs ?? DEFAULT_LIMITS.cpuMs,
    rssBytes: req.limits?.rssBytes ?? DEFAULT_LIMITS.rssBytes,
    stdoutCap: req.limits?.stdoutCap ?? DEFAULT_LIMITS.stdoutCap,
    stderrCap: req.limits?.stderrCap ?? DEFAULT_LIMITS.stderrCap,
  });
  const elfSha256 = createHash("sha256").update(req.elf).digest("hex");
  const args: string[] = [
    "--elf", elfPath,
    "--expected-code-sha256", elfSha256,
    "--stdin", stdinPath,
    "--allow-syscalls", effectiveSyscalls,
    "--timeout-ms", String(mergedLimits.timeoutMs),
    "--cpu-ms", String(mergedLimits.cpuMs),
    "--rss-bytes", String(mergedLimits.rssBytes),
    "--stdout-cap", String(mergedLimits.stdoutCap),
    "--stderr-cap", String(mergedLimits.stderrCap),
  ];
  if (req.elfMode === "static-pie" || req.elfMode === "dynamic-pie") {
    args.push("--elf-mode", req.elfMode);
  }
  if (req.guardHeap === true) {
    args.push("--guard-heap");
  }
  if (req.allowNoNamespaces === true) {
    args.push("--allow-no-namespaces");
  }
  if (req.stackBytes !== undefined) {
    args.push("--stack-bytes", String(req.stackBytes));
  }
  if (req.argv !== undefined) {
    for (let i = 0; i < req.argv.length; i++) {
      args.push("--arg", req.argv[i]!);
    }
  }
  if (req.breakpoints !== undefined) {
    for (let i = 0; i < req.breakpoints.length; i++) {
      const bp = req.breakpoints[i]!;
      const flag = bp.kind === "offset" ? "--break-offset" : "--break-va";
      const hitSuffix = bp.hit !== undefined && bp.hit > 1 ? `@hit${String(bp.hit)}` : "";
      args.push(flag, "0x" + bp.addr.toString(16) + hitSuffix);
    }
  }
  if (req.watchpoints !== undefined) {
    for (let i = 0; i < req.watchpoints.length; i++) {
      const w = req.watchpoints[i]!;
      args.push("--watch-addr", `0x${w.addr.toString(16)}:${String(w.len)}:${w.access}`);
    }
  }
  if (req.breakSyscalls !== undefined) {
    for (let i = 0; i < req.breakSyscalls.length; i++) {
      args.push("--break-syscall", req.breakSyscalls[i]!);
    }
  }
  if (req.stepFrom !== undefined && req.stepFrom !== null) {
    const sf = req.stepFrom;
    const flag = sf.kind === "offset" ? "--step-from-offset" : "--step-from";
    const hitSuffix = sf.hit !== undefined && sf.hit > 1 ? `@hit${String(sf.hit)}` : "";
    args.push(flag, "0x" + sf.addr.toString(16) + hitSuffix);
  }
  if (req.maxSteps !== undefined && req.maxSteps > 0) {
    args.push("--max-steps", String(req.maxSteps));
  }
  if (req.peeks !== undefined) {
    for (let i = 0; i < req.peeks.length; i++) {
      args.push("--peek", formatGuestDebugPeekArg(req.peeks[i]!));
    }
  }
  if (req.stackWords !== undefined) {
    args.push("--stack-words", String(req.stackWords));
  }
  return args;
}

function emptyDebugReply(
  arch: string,
  backend: "guest-debug" | "arm64-emu",
  error: string,
  detail: string,
  missingGrants?: readonly OperatorGrantId[],
): GuestDebugReply {
  return {
    ok: false,
    error,
    detail,
    ...(missingGrants !== undefined ? { missingGrants } : {}),
    arch,
    backend,
    outcome: "setup",
    exitCode: 0,
    signal: 0,
    seccompSyscall: null,
    seccompSyscallName: null,
    loadBias: "0x0",
    entry: "0x0",
    stdoutHex: "",
    stderrHex: "",
    stdoutTruncated: false,
    stderrTruncated: false,
    regions: [],
    pc: null,
    sp: null,
    regs: null,
    events: [],
    peeks: [],
    stackWords: [],
    steps: [],
    deltaSteps: [],
    backtrace: { frames: [], complete: false, partial: true },
  };
}

function readU16Le(buf: Uint8Array, off: number): number {
  return (buf[off]! | (buf[off + 1]! << 8)) >>> 0;
}
function readU32Le(buf: Uint8Array, off: number): number {
  return (buf[off]! | (buf[off + 1]! << 8) | (buf[off + 2]! << 16) | (buf[off + 3]! << 24)) >>> 0;
}
function readU64LeSafe(buf: Uint8Array, off: number): number {
  const lo = readU32Le(buf, off);
  const hi = readU32Le(buf, off + 4);
  return hi * 4294967296 + lo;
}

const ARM64_SYSCALL_NR_TO_NAME: readonly [number, string][] = [
  [63, "read"],
  [64, "write"],
  [57, "close"],
  [80, "fstat"],
  [62, "lseek"],
  [222, "mmap"],
  [226, "mprotect"],
  [215, "munmap"],
  [214, "brk"],
  [93, "exit"],
  [94, "exit_group"],
  [113, "clock_gettime"],
  [278, "getrandom"],
  [98, "futex"],
  [96, "set_tid_address"],
  [56, "openat"],
];

function arm64SyscallName(nr: number): string {
  for (let i = 0; i < ARM64_SYSCALL_NR_TO_NAME.length; i++) {
    if (ARM64_SYSCALL_NR_TO_NAME[i]![0] === nr) return ARM64_SYSCALL_NR_TO_NAME[i]![1];
  }
  return "syscall_" + String(nr);
}

function arm64SyscallNumber(name: string): number {
  for (let i = 0; i < ARM64_SYSCALL_NR_TO_NAME.length; i++) {
    if (ARM64_SYSCALL_NR_TO_NAME[i]![1] === name) return ARM64_SYSCALL_NR_TO_NAME[i]![0];
  }
  const n = Number(name);
  return Number.isSafeInteger(n) && n >= 0 ? n : -1;
}

/**
 * Pure-TypeScript AArch64 ELF64 debug runner with 100% feature and OS policy parity with
 * `native/guest-debug.c` (HW breakpoints `@hitN`, watchpoints, `--break-syscall`,
 * `--step-from --max-steps`, `--peek <= 256 B`, `stackWords`, `unwindBacktraceWithProvenance`,
 * and delta-encoded steps).
 */
export function runArm64DebugEmu(
  req: GuestDebugRequest,
  effectiveSyscalls: string,
): GuestDebugReply {
  const elf = req.elf;
  if (elf.length < 64 || elf[0] !== 0x7f || elf[1] !== 0x45 || elf[2] !== 0x4c || elf[3] !== 0x46) {
    return emptyDebugReply(AARCH64_ARCH.id, "arm64-emu", "elf-bad-header", "not an ELF64 image");
  }
  if (elf[4] !== 2 || elf[5] !== 1 || readU16Le(elf, 18) !== AARCH64_ARCH.elfMachine) {
    return emptyDebugReply(AARCH64_ARCH.id, "arm64-emu", "elf-wrong-arch", "not a little-endian AArch64 ELF64 image");
  }
  const eType = readU16Le(elf, 16);
  if (eType !== 2 && eType !== 3) {
    return emptyDebugReply(AARCH64_ARCH.id, "arm64-emu", "elf-unsupported-type", "ELF must be ET_EXEC or ET_DYN");
  }
  const loadBias = eType === 3 ? 0x60000000 : 0;
  const entry = readU64LeSafe(elf, 24) + loadBias;
  const phoff = readU64LeSafe(elf, 32);
  const phentsize = readU16Le(elf, 54);
  const phnum = readU16Le(elf, 56);
  if (phentsize !== 56 || phnum === 0 || phnum > 32 || phoff + phnum * phentsize > elf.length) {
    return emptyDebugReply(AARCH64_ARCH.id, "arm64-emu", "elf-bad-phdr", "invalid program header table");
  }

  const limits = clampLimits({
    timeoutMs: req.limits?.timeoutMs ?? DEFAULT_LIMITS.timeoutMs,
    cpuMs: req.limits?.cpuMs ?? DEFAULT_LIMITS.cpuMs,
    rssBytes: req.limits?.rssBytes ?? DEFAULT_LIMITS.rssBytes,
    stdoutCap: req.limits?.stdoutCap ?? DEFAULT_LIMITS.stdoutCap,
    stderrCap: req.limits?.stderrCap ?? DEFAULT_LIMITS.stderrCap,
  });
  const deadline = Date.now() + limits.timeoutMs;
  const mem = new EmuMemory(limits.rssBytes);
  mem.deadlineMs = deadline;

  const stackSize = req.stackBytes ?? 256 * 1024;
  const stackBase = 0x30000000;
  const maxCopyBytes = Math.min(limits.rssBytes, 16 * 1024 * 1024);

  // Pass 1: validate every PT_LOAD segment, reject overlapping/duplicate page ranges,
  // and bound total mapped bytes and total copy work BEFORE mapping or copying any bytes.
  const plannedSpans: { start: number; end: number; pOffset: number; pVaddr: number; pFilesz: number; pFlags: number; idx: number }[] = [];
  let totalMappedBytes = stackSize;
  let totalCopyBytes = 0;
  for (let i = 0; i < phnum; i++) {
    if (Date.now() >= deadline) {
      return { ...emptyDebugReply(AARCH64_ARCH.id, "arm64-emu", "timeout", "deadline exceeded while parsing ELF segments"), outcome: "timeout" };
    }
    const off = phoff + i * 56;
    const pType = readU32Le(elf, off);
    if (pType !== 1) continue; // PT_LOAD
    const pFlags = readU32Le(elf, off + 4);
    if ((pFlags & 0x3) === 0x3) {
      return emptyDebugReply(AARCH64_ARCH.id, "arm64-emu", "elf-wx-segment", "ELF segment is both writable and executable");
    }
    const pOffset = readU64LeSafe(elf, off + 8);
    const pVaddr = readU64LeSafe(elf, off + 16) + loadBias;
    const pFilesz = readU64LeSafe(elf, off + 32);
    const pMemsz = readU64LeSafe(elf, off + 40);
    if (pMemsz === 0) continue;
    if (pFilesz > pMemsz || pOffset + pFilesz > elf.length) {
      return emptyDebugReply(AARCH64_ARCH.id, "arm64-emu", "elf-bad-segment", "segment exceeds ELF bounds");
    }
    const pageStart = Math.floor(pVaddr / EMU_PAGE_SIZE) * EMU_PAGE_SIZE;
    const pageOff = pVaddr - pageStart;
    const mapSize = Math.ceil((pageOff + pMemsz) / EMU_PAGE_SIZE) * EMU_PAGE_SIZE;
    const pageEnd = pageStart + mapSize;
    if (mapSize <= 0 || !Number.isSafeInteger(pageEnd)) {
      return emptyDebugReply(AARCH64_ARCH.id, "arm64-emu", "elf-bad-segment", "segment size overflow");
    }
    for (let j = 0; j < plannedSpans.length; j++) {
      const prev = plannedSpans[j]!;
      if (pageStart < prev.end && prev.start < pageEnd) {
        return emptyDebugReply(
          AARCH64_ARCH.id,
          "arm64-emu",
          "elf-overlapping-segment",
          `PT_LOAD segment ${String(i)} overlaps segment ${String(prev.idx)}`,
        );
      }
    }
    if (pageStart < stackBase + stackSize && stackBase < pageEnd) {
      return emptyDebugReply(AARCH64_ARCH.id, "arm64-emu", "elf-overlapping-segment", "PT_LOAD segment overlaps stack region");
    }
    totalMappedBytes += mapSize;
    totalCopyBytes += pFilesz;
    if (totalMappedBytes > limits.rssBytes || totalCopyBytes > maxCopyBytes) {
      return emptyDebugReply(AARCH64_ARCH.id, "arm64-emu", "rss-limit-exceeded", "ELF segments exceed --rss-bytes");
    }
    plannedSpans.push({ start: pageStart, end: pageEnd, pOffset, pVaddr, pFilesz, pFlags, idx: i });
  }

  // Pass 2: map non-overlapping verified segments within the active deadline.
  const regions: GuestDebugRegion[] = [];
  for (let i = 0; i < plannedSpans.length; i++) {
    if (Date.now() >= deadline) {
      return { ...emptyDebugReply(AARCH64_ARCH.id, "arm64-emu", "timeout", "deadline exceeded while loading ELF segments"), outcome: "timeout" };
    }
    const seg = plannedSpans[i]!;
    const mapSize = seg.end - seg.start;
    const pageOff = seg.pVaddr - seg.start;
    const perm = ((seg.pFlags & 4) !== 0 ? PERM_R : 0) | ((seg.pFlags & 2) !== 0 ? PERM_W : 0) | ((seg.pFlags & 1) !== 0 ? PERM_X : 0);
    if (!mem.mapPages(seg.start, mapSize, perm, true)) {
      return emptyDebugReply(AARCH64_ARCH.id, "arm64-emu", "rss-limit-exceeded", "ELF segments exceed --rss-bytes");
    }
    if (seg.pFilesz > 0) {
      mem.loadBytes(seg.pVaddr, elf, seg.pOffset, seg.pFilesz);
    }
    regions.push({
      name: `load${String(seg.idx)}`,
      base: formatHexAddr(seg.start),
      size: mapSize,
      fileOffset: seg.pOffset >= pageOff ? seg.pOffset - pageOff : 0,
      read: (seg.pFlags & 4) !== 0,
      write: (seg.pFlags & 2) !== 0,
      exec: (seg.pFlags & 1) !== 0,
    });
  }

  if (!mem.mapPages(stackBase, stackSize, PERM_R | PERM_W, true)) {
    return emptyDebugReply(AARCH64_ARCH.id, "arm64-emu", "rss-limit-exceeded", "stack exceeds --rss-bytes");
  }
  regions.push({
    name: "stack",
    base: formatHexAddr(stackBase),
    size: stackSize,
    fileOffset: 0,
    read: true,
    write: true,
    exec: false,
  });

  const spInit = populateArm64InitialStack(mem, stackBase, stackSize, req.argv ?? []);

  const parsedSc = parseDeclaredArm64Syscalls(effectiveSyscalls);
  if (parsedSc.ok === false) {
    return emptyDebugReply(AARCH64_ARCH.id, "arm64-emu", parsedSc.error, parsedSc.detail);
  }
  const scEnv = new Arm64SyscallEnv(
    parsedSc.numbers,
    req.stdin ?? new Uint8Array(0),
    limits.stdoutCap,
    limits.stderrCap,
    null,
    null,
  );
  scEnv.wallDeadlineMs = deadline;

  const cpu = new Arm64Cpu();
  cpu.setPc(entry);
  cpu.setRegAddr(31, spInit, true);

  const bpSlots: { va: number; targetHit: number; seen: number; isStepFrom: boolean }[] = [];
  if (req.breakpoints !== undefined) {
    for (let i = 0; i < req.breakpoints.length; i++) {
      const b = req.breakpoints[i]!;
      let resolvedVa = b.addr;
      if (b.kind === "offset") {
        const mapped = resolveFileOffsetToExecVa(b.addr, regions);
        if (mapped === null) {
          return emptyDebugReply(AARCH64_ARCH.id, "arm64-emu", "breakpoint-offset-unmapped", `file offset 0x${b.addr.toString(16)} is not in an executable PT_LOAD segment`);
        }
        resolvedVa = mapped;
      }
      bpSlots.push({
        va: resolvedVa,
        targetHit: b.hit ?? 1,
        seen: 0,
        isStepFrom: false,
      });
    }
  }
  if (req.stepFrom !== undefined && req.stepFrom !== null) {
    let resolvedVa = req.stepFrom.addr;
    if (req.stepFrom.kind === "offset") {
      const mapped = resolveFileOffsetToExecVa(req.stepFrom.addr, regions);
      if (mapped === null) {
        return emptyDebugReply(AARCH64_ARCH.id, "arm64-emu", "breakpoint-offset-unmapped", `step-from offset 0x${req.stepFrom.addr.toString(16)} is not in an executable PT_LOAD segment`);
      }
      resolvedVa = mapped;
    }
    bpSlots.push({
      va: resolvedVa,
      targetHit: req.stepFrom.hit ?? 1,
      seen: 0,
      isStepFrom: true,
    });
  }
  const wpSeenHits = new Map<number, number>();
  if (req.watchpoints !== undefined) {
    for (let i = 0; i < req.watchpoints.length; i++) {
      const w = req.watchpoints[i]!;
      const slotIdx = bpSlots.length + i;
      const onRead = w.access === "rw" || w.access === "r";
      mem.watchSlots.push({ slot: slotIdx, addr: w.addr, len: w.len, onRead });
      wpSeenHits.set(slotIdx, 0);
    }
  }
  const scBreaks = new Set<number>();
  if (req.breakSyscalls !== undefined) {
    for (let i = 0; i < req.breakSyscalls.length; i++) {
      const nr = arm64SyscallNumber(req.breakSyscalls[i]!);
      if (nr >= 0) scBreaks.add(nr);
    }
  }

  const events: GuestDebugEvent[] = [];
  const steps: GuestDebugFullStep[] = [];
  const peeksOut: GuestDebugPeekResult[] = [];
  let peeksCaptured = false;
  const maxSteps = req.maxSteps ?? 0;
  let stepping = maxSteps > 0 && (req.stepFrom === undefined || req.stepFrom === null);
  const stackWordsReq = req.stackWords ?? 16;
  const stackWords: string[] = [];

  const captureRegs = (): Record<string, string> => {
    const out: Record<string, string> = {};
    for (let r = 0; r < 31; r++) {
      out["x" + String(r)] = formatU64WordsHex(cpu.xLo[r]!, cpu.xHi[r]!);
    }
    out["sp"] = formatU64WordsHex(cpu.xLo[31]!, cpu.xHi[31]!);
    return out;
  };

  const capturePeeks = (): void => {
    if (peeksCaptured || req.peeks === undefined || req.peeks.length === 0) return;
    peeksCaptured = true;
    for (let i = 0; i < req.peeks.length; i++) {
      const p = req.peeks[i]!;
      peeksOut.push({ addr: formatHexAddr(p.addr), requested: p.len, bytesHex: mem.peekHex(p.addr, p.len) });
    }
  };

  const captureStack = (): void => {
    if (stackWords.length > 0 || stackWordsReq === 0) return;
    const words = mem.peekU64Words(cpu.getRegAddr(31, true), stackWordsReq);
    for (let i = 0; i < words.length; i++) stackWords.push(words[i]!);
  };

  let outcome: GuestDebugReply["outcome"] = "timeout";
  let exitCode = 0;
  let signal = 0;
  let seccompSyscall: number | null = null;
  let seccompSyscallName: string | null = null;
  const MAX_INSNS = 2_000_000;

  // Enforce the CPU budget with real process CPU time (process.cpuUsage), not wall clock,
  // so a tight loop that stays under the wall timeout but burns CPU past the budget is
  // still stopped. Sampled every few hundred instructions so the check itself is cheap.
  const cpuBudgetUs = limits.cpuMs * 1000;
  const cpuStart = process.cpuUsage();
  let cpuExceeded = false;

  for (let iter = 0; iter < MAX_INSNS; iter++) {
    if ((iter & 0x3ff) === 0) {
      if (Date.now() >= deadline) {
        outcome = "timeout";
        break;
      }
      if (cpuBudgetUs > 0) {
        const spent = process.cpuUsage(cpuStart);
        if (spent.user + spent.system >= cpuBudgetUs) {
          outcome = "cpu-exceeded";
          cpuExceeded = true;
          break;
        }
      }
    }
    const curPc = cpu.getPc();
    const curSp = cpu.getRegAddr(31, true);
    for (let s = 0; s < bpSlots.length; s++) {
      const slot = bpSlots[s]!;
      if (curPc === slot.va) {
        slot.seen += 1;
        if (slot.seen >= slot.targetHit) {
          if (events.length < 256) {
            events.push({
              kind: "breakpoint",
              pc: formatHexAddr(curPc),
              sp: formatHexAddr(curSp),
              slot: s,
              hitCount: slot.seen,
            });
          }
          capturePeeks();
          captureStack();
          if (slot.isStepFrom && maxSteps > 0) stepping = true;
        }
      }
    }

    if (stepping && steps.length < maxSteps) {
      steps.push({ pc: formatHexAddr(curPc), regs: captureRegs() });
      if (steps.length >= maxSteps) stepping = false;
    }

    const res = stepCpu(cpu, mem);
    if (mem.pendingWatches.length > 0) {
      const postPc = cpu.getPc();
      const postSp = cpu.getRegAddr(31, true);
      for (let wi = 0; wi < mem.pendingWatches.length; wi++) {
        const trig = mem.pendingWatches[wi]!;
        const nextHit = (wpSeenHits.get(trig.slot) ?? 0) + 1;
        wpSeenHits.set(trig.slot, nextHit);
        if (events.length < 256) {
          events.push({
            kind: "watchpoint",
            pc: formatHexAddr(postPc),
            sp: formatHexAddr(postSp),
            slot: trig.slot,
            hitCount: nextHit,
          });
        }
        capturePeeks();
        captureStack();
      }
      mem.pendingWatches.length = 0;
    }
    if (res === STEP_OK) continue;
    if (res === STEP_SVC) {
      const nr = cpu.xLo[8]! >>> 0;
      const args: string[] = [];
      for (let a = 0; a < 6; a++) {
        args.push(formatU64WordsHex(cpu.xLo[a]!, cpu.xHi[a]!));
      }
      const scRes = scEnv.handleSyscall(cpu, mem);
      if (scRes === SYS_RESULT_SECCOMP) {
        outcome = "seccomp";
        signal = SIGSYS;
        seccompSyscall = nr;
        seccompSyscallName = arm64SyscallName(nr);
        captureStack();
        break;
      }
      if (scBreaks.has(nr) && events.length < 256) {
        const retVal = (cpu.xHi[0]! | 0) * 4294967296 + (cpu.xLo[0]! >>> 0);
        events.push({
          kind: "syscall",
          pc: formatHexAddr(curPc),
          sp: formatHexAddr(curSp),
          slot: -1,
          hitCount: 1,
          syscall: nr,
          syscallName: arm64SyscallName(nr),
          args,
          ret: retVal,
        });
        capturePeeks();
      }
      if (scRes === SYS_RESULT_EXIT) {
        outcome = "returned";
        exitCode = scEnv.exitCode;
        break;
      }
      if (scRes === SYS_RESULT_TIMEOUT) {
        outcome = "timeout";
        break;
      }
      if (scRes === SYS_RESULT_SIGNAL) {
        outcome = "fault";
        signal = scEnv.killedSignal ?? 11;
        captureStack();
        break;
      }
      continue;
    }
    if (res === STEP_FAULT || res === STEP_ILL || res === STEP_BRK) {
      outcome = "fault";
      signal = cpu.faultSignal || 11;
      capturePeeks();
      captureStack();
      break;
    }
  }

  const regsSnap = captureRegs();
  const pcHex = formatHexAddr(cpu.getPc());
  const spHex = formatHexAddr(cpu.getRegAddr(31, true));
  const bt = unwindBacktraceWithProvenance({
    arch: "linux-aarch64",
    pc: pcHex,
    sp: spHex,
    regs: regsSnap,
    stackWords,
    regions,
    verifiedRanges: req.verifiedRanges,
  });

  return {
    ok: outcome === "returned",
    error: "",
    detail: "",
    arch: AARCH64_ARCH.id,
    backend: "arm64-emu",
    outcome,
    exitCode,
    signal,
    seccompSyscall,
    seccompSyscallName,
    loadBias: formatHexAddr(loadBias),
    entry: formatHexAddr(entry),
    stdoutHex: scEnv.getStdoutHex(),
    stderrHex: scEnv.getStderrHex(),
    stdoutTruncated: scEnv.stdoutTruncated,
    stderrTruncated: scEnv.stderrTruncated,
    regions,
    pc: pcHex,
    sp: spHex,
    regs: regsSnap,
    events,
    peeks: peeksOut,
    stackWords,
    steps,
    deltaSteps: encodeDeltaSteps(steps),
    backtrace: bt,
  };
}

function parseNativeGuestDebugJson(
  text: string,
  arch: "linux-x86_64" | "linux-aarch64",
  verifiedRanges?: readonly VerifiedRangeFrameInfo[],
): GuestDebugReply {
  const parsed = parseJson(text.trim());
  if (parsed.ok === false) {
    return emptyDebugReply(arch, "guest-debug", "guest-debug-bad-json", parsed.message);
  }
  const root = asObj(parsed.value);
  if (root === null) {
    return emptyDebugReply(arch, "guest-debug", "guest-debug-bad-json", "reply root is not an object");
  }
  const errStr = asString(objGet(root, "error"));
  if (errStr !== null && errStr.length > 0) {
    return emptyDebugReply(arch, "guest-debug", errStr, asString(objGet(root, "detail")) ?? "");
  }

  const regions: GuestDebugRegion[] = [];
  const regArr = asArr(objGet(root, "regions"));
  if (regArr !== null) {
    for (let i = 0; i < regArr.length; i++) {
      const ro = asObj(regArr[i] ?? null);
      if (ro === null) continue;
      regions.push({
        name: asString(objGet(ro, "name")) ?? "",
        base: asString(objGet(ro, "base")) ?? "0x0",
        size: asSafeInt(objGet(ro, "size")) ?? 0,
        fileOffset: asSafeInt(objGet(ro, "fileOffset")) ?? 0,
        read: asBool(objGet(ro, "read")) === true,
        write: asBool(objGet(ro, "write")) === true,
        exec: asBool(objGet(ro, "exec")) === true,
      });
    }
  }

  const regsObj = asObj(objGet(root, "regs"));
  let regs: Record<string, string> | null = null;
  if (regsObj !== null) {
    regs = {};
    for (let i = 0; i < regsObj.keys.length; i++) {
      const k = regsObj.keys[i]!;
      const v = asString(regsObj.values[i] ?? null);
      if (v !== null) regs[k] = v;
    }
  }

  const events: GuestDebugEvent[] = [];
  const evArr = asArr(objGet(root, "events"));
  if (evArr !== null) {
    for (let i = 0; i < evArr.length; i++) {
      const eo = asObj(evArr[i] ?? null);
      if (eo === null) continue;
      const kindStr = asString(objGet(eo, "kind"));
      const kind: GuestDebugEvent["kind"] =
        kindStr === "watchpoint" ? "watchpoint" : kindStr === "syscall" ? "syscall" : "breakpoint";
      const scNr = asSafeInt(objGet(eo, "syscall"));
      const argsArr = asArr(objGet(eo, "args"));
      const args: string[] = [];
      if (argsArr !== null) {
        for (let a = 0; a < argsArr.length; a++) {
          const av = asString(argsArr[a] ?? null);
          if (av !== null) args.push(av);
        }
      }
      const ev: GuestDebugEvent = {
        kind,
        pc: asString(objGet(eo, "pc")) ?? "0x0",
        sp: asString(objGet(eo, "sp")) ?? "0x0",
        slot: asSafeInt(objGet(eo, "slot")) ?? -1,
        hitCount: asSafeInt(objGet(eo, "hitCount")) ?? 1,
        ...(scNr !== null ? { syscall: scNr, syscallName: asString(objGet(eo, "syscallName")) ?? "unknown", args, ret: asSafeInt(objGet(eo, "ret")) ?? 0 } : {}),
      };
      events.push(ev);
    }
  }

  const peeks: GuestDebugPeekResult[] = [];
  const pArr = asArr(objGet(root, "peeks"));
  if (pArr !== null) {
    for (let i = 0; i < pArr.length; i++) {
      const po = asObj(pArr[i] ?? null);
      if (po === null) continue;
      peeks.push({
        addr: asString(objGet(po, "addr")) ?? "0x0",
        requested: asSafeInt(objGet(po, "requested")) ?? 0,
        bytesHex: asString(objGet(po, "bytesHex")) ?? "",
      });
    }
  }

  const stackWords: string[] = [];
  const swArr = asArr(objGet(root, "stackWords"));
  if (swArr !== null) {
    for (let i = 0; i < swArr.length; i++) {
      const w = asString(swArr[i] ?? null);
      if (w !== null) stackWords.push(w);
    }
  }

  const steps: GuestDebugFullStep[] = [];
  const stArr = asArr(objGet(root, "steps"));
  if (stArr !== null) {
    for (let i = 0; i < stArr.length; i++) {
      const so = asObj(stArr[i] ?? null);
      if (so === null) continue;
      const pc = asString(objGet(so, "pc")) ?? "0x0";
      const sr: Record<string, string> = {};
      for (let j = 0; j < so.keys.length; j++) {
        const k = so.keys[j]!;
        if (k === "pc") continue;
        const sv = asString(so.values[j] ?? null);
        if (sv !== null) sr[k] = sv;
      }
      steps.push({ pc, regs: sr });
    }
  }

  const pcStr = asString(objGet(root, "pc"));
  const spStr = asString(objGet(root, "sp"));
  const outcomeRaw = asString(objGet(root, "outcome"));
  const outcome: GuestDebugReply["outcome"] =
    outcomeRaw === "returned" || outcomeRaw === "seccomp" || outcomeRaw === "timeout" || outcomeRaw === "fault"
      ? outcomeRaw
      : "setup";

  const bt = unwindBacktraceWithProvenance({
    arch,
    pc: pcStr,
    sp: spStr,
    regs,
    stackWords,
    regions,
    verifiedRanges,
  });

  return {
    ok: asBool(objGet(root, "ok")) === true,
    error: "",
    detail: "",
    arch: asString(objGet(root, "arch")) ?? arch,
    backend: "guest-debug",
    outcome,
    exitCode: asSafeInt(objGet(root, "exitCode")) ?? 0,
    signal: asSafeInt(objGet(root, "signal")) ?? 0,
    seccompSyscall: asSafeInt(objGet(root, "seccompSyscall")),
    seccompSyscallName: asString(objGet(root, "seccompSyscallName")),
    loadBias: asString(objGet(root, "loadBias")) ?? "0x0",
    entry: asString(objGet(root, "entry")) ?? "0x0",
    stdoutHex: asString(objGet(root, "stdoutHex")) ?? "",
    stderrHex: asString(objGet(root, "stderrHex")) ?? "",
    stdoutTruncated: asBool(objGet(root, "stdoutTruncated")) === true,
    stderrTruncated: asBool(objGet(root, "stderrTruncated")) === true,
    regions,
    pc: pcStr,
    sp: spStr,
    regs,
    events,
    peeks,
    stackWords,
    steps,
    deltaSteps: encodeDeltaSteps(steps),
    backtrace: bt,
  };
}

/**
 * Runs a debug session on an ELF64 image with exact OS policy parity (`resolveExecutionPolicy`)
 * and hardware-only debug registers (`dist/guest-debug` on Linux or `arm64-emu` for AArch64).
 */
export function runGuestDebug(req: GuestDebugRequest): GuestDebugReply {
  const arch: "linux-x86_64" | "linux-aarch64" = req.targetArch ?? (DEFAULT_ARCH.id as "linux-x86_64" | "linux-aarch64");
  const useArm64Emu = arch === "linux-aarch64" && isArm64EmuBackend(arch);
  const backend: "guest-debug" | "arm64-emu" = useArm64Emu ? "arm64-emu" : "guest-debug";

  const valid = validateGuestDebugRequest(req);
  if (!valid.ok) {
    return emptyDebugReply(arch, backend, valid.error, valid.detail);
  }

  let effectiveSyscalls = req.allowSyscalls ?? "elf-static";
  if (req.provedSyscalls !== undefined) {
    const policy = resolveGuestDebugPolicy({
      arch,
      runner: useArm64Emu ? "arm64-emu" : "guest-exec",
      provedSyscalls: req.provedSyscalls,
      operatorGrants: req.operatorGrants,
      explicitAllowSyscalls: req.explicitAllowSyscalls,
      pinnedTls: req.pinnedTls,
    });
    if (policy.ok === false) {
      return emptyDebugReply(arch, backend, policy.code, policy.message, policy.missingGrants);
    }
    effectiveSyscalls = policy.effectiveSyscalls.join(",");
  }

  if (useArm64Emu) {
    return runArm64DebugEmu(req, effectiveSyscalls);
  }

  if (!platformSupportsGuest(process.platform)) {
    return emptyDebugReply(
      arch,
      "guest-debug",
      "unsupported-host",
      `guest-debug requires Linux and is not available on ${process.platform}`,
    );
  }

  const bin = guestDebugBinaryPath();
  if (bin === "") {
    return emptyDebugReply(
      arch,
      "guest-debug",
      "guest-debug-missing",
      "dist/guest-debug is not built (run `pnpm run build:guest` on Linux)",
    );
  }

  const runDir = mkdtempSync(join(tmpdir(), "zerolang-debug-"));
  try {
    const elfPath = join(runDir, "guest.elf");
    const stdinPath = join(runDir, "stdin.bin");
    writeFileSync(elfPath, req.elf);
    writeFileSync(stdinPath, req.stdin ?? new Uint8Array(0));
    const args = guestDebugArguments(req, elfPath, stdinPath, effectiveSyscalls);
    const launch = helperLaunch(bin, args, runDir);
    const launcherTimeoutMs =
      clampLimits({
        timeoutMs: req.limits?.timeoutMs ?? DEFAULT_LIMITS.timeoutMs,
        cpuMs: req.limits?.cpuMs ?? DEFAULT_LIMITS.cpuMs,
        rssBytes: req.limits?.rssBytes ?? DEFAULT_LIMITS.rssBytes,
        stdoutCap: req.limits?.stdoutCap ?? DEFAULT_LIMITS.stdoutCap,
        stderrCap: req.limits?.stderrCap ?? DEFAULT_LIMITS.stderrCap,
      }).timeoutMs + 5000;
    const spawned = spawnSync(launch.command, launch.argv, {
      cwd: launch.cwd,
      env: launch.env,
      encoding: "utf8",
      timeout: launcherTimeoutMs,
      maxBuffer: 64 * 1024 * 1024,
    });
    if (spawned.error !== undefined) {
      const msg: string = spawned.error.message;
      if (msg.indexOf("ETIMEDOUT") >= 0) {
        return {
          ...emptyDebugReply(arch, "guest-debug", "timeout", "guest-debug launcher timeout exceeded"),
          outcome: "timeout",
        };
      }
      return emptyDebugReply(arch, "guest-debug", "guest-debug-spawn", msg);
    }
    const outText: string = (spawned.stdout ?? "").trim();
    if (outText.length === 0) {
      if (spawned.signal === "SIGKILL" || spawned.signal === "SIGTERM") {
        return {
          ...emptyDebugReply(arch, "guest-debug", "timeout", "guest-debug launcher killed after timeout"),
          outcome: "timeout",
        };
      }
      return emptyDebugReply(
        arch,
        "guest-debug",
        "guest-debug-empty",
        `guest-debug exited ${String(spawned.status)} with no JSON output`,
      );
    }
    return parseNativeGuestDebugJson(outText, arch, req.verifiedRanges);
  } finally {
    rmSync(runDir, { recursive: true, force: true });
  }
}

export function ensureGuestDebugDir(root: string): void {
  mkdirSync(join(root, "dist"), { recursive: true });
}
