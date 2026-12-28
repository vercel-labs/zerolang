/**
 * Companion profiling helper host driver (`P3.4`, `native/guest-prof.c` + ARM64 emulator parity).
 *
 * Security & policy invariants:
 * - Delegates execution policy strictly to `resolveExecutionPolicy` (`src/verify/syscall-catalog.ts`).
 * - ARM64 ELF loader enforces deadline BEFORE segment parsing/mapping, rejects overlapping/duplicate
 *   `PT_LOAD` page spans (`elf-overlapping-segment`), caps `phnum <= 32`, bounds total mapped/copy
 *   bytes, and defaults instruction-cap exhaustion to `outcome: "timeout"`.
 * - Native launcher enforces fallback `timeout: launcherTimeoutMs` with `killSignal: "SIGKILL"`.
 * - Pure statically typed TypeScript (`src/catalog/json.ts`, zero `JSON.parse`, zero `BigInt`).
 */
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { lstatSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";

import { AARCH64_ARCH, DEFAULT_ARCH } from "../arch/descriptor.ts";
import { asArr, asBool, asObj, asSafeInt, asString, objGet, parseJson } from "../catalog/json.ts";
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
import type { PerfSample } from "../profile/perf-script.ts";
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
  type GuestLimits,
} from "./guest-exec.ts";

export const MIN_SAMPLE_HZ = 10;
export const MAX_SAMPLE_HZ = 10000;
export const MAX_PROF_SAMPLES = 65536;
export const MIN_EMU_SAMPLE_EVERY = 1;
export const MAX_EMU_SAMPLE_EVERY = 100000;

export type GuestProfRequest = {
  readonly elf: Uint8Array;
  readonly argv?: readonly string[];
  readonly stdin?: Uint8Array;
  readonly targetArch?: "linux-x86_64" | "linux-aarch64";
  readonly allowSyscalls?: string;
  readonly provedSyscalls?: readonly string[];
  readonly operatorGrants?: readonly OperatorGrantId[];
  readonly explicitAllowSyscalls?: readonly string[] | null;
  readonly pinnedTls?: boolean;
  readonly limits?: Partial<GuestLimits>;
  readonly stackBytes?: number;
  readonly sampleHz?: number;
  readonly sampleEvery?: number;
  readonly maxSamples?: number;
};

export type GuestProfRegion = {
  readonly name: string;
  readonly base: string;
  readonly size: number;
  readonly fileOffset: number;
  readonly read: boolean;
  readonly write: boolean;
  readonly exec: boolean;
};

export type GuestProfCounters = {
  readonly cycles: number;
  readonly instructions: number;
  readonly branchMisses: number;
};

export type HotIpEntry = {
  readonly ip: string;
  readonly samples: number;
  readonly period: number;
  readonly sharePermille: number;
};

export type GuestProfReply = {
  readonly ok: boolean;
  readonly error: string;
  readonly detail: string;
  readonly missingGrants?: readonly OperatorGrantId[];
  readonly arch: string;
  readonly backend: "guest-prof" | "arm64-emu";
  readonly pmuMode: "hw-perf" | "sw-perf" | "ptrace-timer" | "emu-pc-sample";
  readonly outcome: "returned" | "seccomp" | "timeout" | "fault" | "setup";
  readonly exitCode: number;
  readonly signal: number;
  readonly seccompSyscall: number | null;
  readonly seccompSyscallName: string | null;
  readonly elapsedNs: number;
  readonly counters: GuestProfCounters;
  readonly loadBias: string;
  readonly entry: string;
  readonly stdoutHex: string;
  readonly stderrHex: string;
  readonly regions: readonly GuestProfRegion[];
  readonly samples: readonly PerfSample[];
  readonly hotIps: readonly HotIpEntry[];
};

export function resolveGuestProfPolicy(req: {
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

export function validateGuestProfRequest(
  req: GuestProfRequest,
): { readonly ok: true } | { readonly ok: false; readonly error: string; readonly detail: string } {
  const hz = req.sampleHz ?? 1000;
  if (!Number.isSafeInteger(hz) || hz < MIN_SAMPLE_HZ || hz > MAX_SAMPLE_HZ) {
    return {
      ok: false,
      error: "usage",
      detail: `sampleHz ${String(hz)} must be an integer in [${String(MIN_SAMPLE_HZ)}, ${String(MAX_SAMPLE_HZ)}]`,
    };
  }
  const maxSamples = req.maxSamples ?? 16384;
  if (!Number.isSafeInteger(maxSamples) || maxSamples < 1 || maxSamples > MAX_PROF_SAMPLES) {
    return {
      ok: false,
      error: "usage",
      detail: `maxSamples ${String(maxSamples)} must be an integer in [1, ${String(MAX_PROF_SAMPLES)}]`,
    };
  }
  const every = req.sampleEvery ?? 16;
  if (!Number.isSafeInteger(every) || every < MIN_EMU_SAMPLE_EVERY || every > MAX_EMU_SAMPLE_EVERY) {
    return {
      ok: false,
      error: "usage",
      detail: `sampleEvery ${String(every)} must be an integer in [${String(MIN_EMU_SAMPLE_EVERY)}, ${String(MAX_EMU_SAMPLE_EVERY)}]`,
    };
  }
  return { ok: true };
}

function formatHexAddr(n: number): string {
  return "0x" + Math.max(0, Math.trunc(n)).toString(16);
}

function parseHexAddr(s: string | null | undefined): number | null {
  if (s === undefined || s === null) return null;
  const trimmed = s.startsWith("0x") || s.startsWith("0X") ? s.slice(2) : s;
  if (trimmed.length === 0 || !/^[0-9a-fA-F]+$/.test(trimmed)) return null;
  const n = parseInt(trimmed, 16);
  return Number.isSafeInteger(n) ? n : null;
}

export function aggregateHotIps(samples: readonly PerfSample[], top: number = 20): HotIpEntry[] {
  const counts = new Map<number, { samples: number; period: number }>();
  let totalSamples = 0;
  for (let i = 0; i < samples.length; i++) {
    const s = samples[i]!;
    totalSamples += 1;
    const prev = counts.get(s.ip);
    if (prev !== undefined) {
      prev.samples += 1;
      prev.period += s.period;
    } else {
      counts.set(s.ip, { samples: 1, period: s.period });
    }
  }
  const out: HotIpEntry[] = [];
  counts.forEach((acc, ip) => {
    out.push({
      ip: formatHexAddr(ip),
      samples: acc.samples,
      period: acc.period,
      sharePermille: totalSamples > 0 ? Math.round((acc.samples / totalSamples) * 1000) : 0,
    });
  });
  out.sort((a, b) => (b.samples !== a.samples ? b.samples - a.samples : a.ip.localeCompare(b.ip)));
  return out.length > top ? out.slice(0, top) : out;
}

function emptyProfReply(
  arch: string,
  backend: "guest-prof" | "arm64-emu",
  error: string,
  detail: string,
  missingGrants?: readonly OperatorGrantId[],
  outcome: GuestProfReply["outcome"] = "setup",
): GuestProfReply {
  return {
    ok: false,
    error,
    detail,
    ...(missingGrants !== undefined ? { missingGrants } : {}),
    arch,
    backend,
    pmuMode: backend === "arm64-emu" ? "emu-pc-sample" : "ptrace-timer",
    outcome,
    exitCode: 0,
    signal: 0,
    seccompSyscall: null,
    seccompSyscallName: null,
    elapsedNs: 0,
    counters: { cycles: 0, instructions: 0, branchMisses: 0 },
    loadBias: "0x0",
    entry: "0x0",
    stdoutHex: "",
    stderrHex: "",
    regions: [],
    samples: [],
    hotIps: [],
  };
}

function readU16Le(buf: Uint8Array, off: number): number {
  return (buf[off]! | (buf[off + 1]! << 8)) >>> 0;
}
function readU32Le(buf: Uint8Array, off: number): number {
  return (buf[off]! | (buf[off + 1]! << 8) | (buf[off + 2]! << 16) | (buf[off + 3]! << 24)) >>> 0;
}
function readU64LeSafe(buf: Uint8Array, off: number): number {
  return readU32Le(buf, off + 4) * 4294967296 + readU32Le(buf, off);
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
  const words = 1 + fullArgv.length + 1 + 1 + 4;
  sp -= words * 8;
  sp = Math.floor(sp / 16) * 16;
  let cur = sp;
  writeStackU64(mem, cur, fullArgv.length); cur += 8;
  for (let i = 0; i < argAddrs.length; i++) {
    writeStackU64(mem, cur, argAddrs[i]!); cur += 8;
  }
  writeStackU64(mem, cur, 0); cur += 8;
  writeStackU64(mem, cur, 0); cur += 8;
  writeStackU64(mem, cur, 6); cur += 8; // AT_PAGESZ
  writeStackU64(mem, cur, EMU_PAGE_SIZE); cur += 8;
  writeStackU64(mem, cur, 0); cur += 8; // AT_NULL
  writeStackU64(mem, cur, 0);
  return sp;
}

/** Pure-TypeScript AArch64 ELF64 PC-sampling profiler with exact OS policy parity. */
export function runArm64ProfileEmu(
  req: GuestProfRequest,
  effectiveSyscalls: string,
): GuestProfReply {
  const elf = req.elf;
  if (elf.length < 64 || elf[0] !== 0x7f || elf[1] !== 0x45 || elf[2] !== 0x4c || elf[3] !== 0x46) {
    return emptyProfReply(AARCH64_ARCH.id, "arm64-emu", "elf-bad-header", "not an ELF64 image");
  }
  if (elf[4] !== 2 || elf[5] !== 1 || readU16Le(elf, 18) !== AARCH64_ARCH.elfMachine) {
    return emptyProfReply(AARCH64_ARCH.id, "arm64-emu", "elf-wrong-arch", "not an AArch64 ELF64 image");
  }
  const eType = readU16Le(elf, 16);
  if (eType !== 2 && eType !== 3) {
    return emptyProfReply(AARCH64_ARCH.id, "arm64-emu", "elf-unsupported-type", "ELF must be ET_EXEC or ET_DYN");
  }
  const loadBias = eType === 3 ? 0x60000000 : 0;
  const entry = readU64LeSafe(elf, 24) + loadBias;
  const phoff = readU64LeSafe(elf, 32);
  const phentsize = readU16Le(elf, 54);
  const phnum = readU16Le(elf, 56);
  if (phentsize !== 56 || phnum === 0 || phnum > 32 || phoff + phnum * phentsize > elf.length) {
    return emptyProfReply(AARCH64_ARCH.id, "arm64-emu", "elf-bad-phdr", "invalid program header table");
  }

  const limits = clampLimits({
    timeoutMs: req.limits?.timeoutMs ?? DEFAULT_LIMITS.timeoutMs,
    cpuMs: req.limits?.cpuMs ?? DEFAULT_LIMITS.cpuMs,
    rssBytes: req.limits?.rssBytes ?? DEFAULT_LIMITS.rssBytes,
    stdoutCap: req.limits?.stdoutCap ?? DEFAULT_LIMITS.stdoutCap,
    stderrCap: req.limits?.stderrCap ?? DEFAULT_LIMITS.stderrCap,
  });
  const startMs = Date.now();
  const deadline = startMs + limits.timeoutMs;
  const cpuBudgetUs = limits.cpuMs * 1000;
  const cpuStart = process.cpuUsage();
  const SIGXCPU = 24;
  const mem = new EmuMemory(limits.rssBytes);
  mem.deadlineMs = deadline;

  const stackSize = req.stackBytes ?? 256 * 1024;
  const stackBase = 0x30000000;
  const maxCopyBytes = Math.min(limits.rssBytes, 16 * 1024 * 1024);

  const plannedSpans: { start: number; end: number; pOffset: number; pVaddr: number; pFilesz: number; pFlags: number; idx: number }[] = [];
  let totalMapped = stackSize;
  let totalCopy = 0;
  for (let i = 0; i < phnum; i++) {
    if (Date.now() >= deadline) {
      return { ...emptyProfReply(AARCH64_ARCH.id, "arm64-emu", "timeout", "deadline exceeded while parsing ELF"), outcome: "timeout" };
    }
    const off = phoff + i * 56;
    if (readU32Le(elf, off) !== 1) continue;
    const pFlags = readU32Le(elf, off + 4);
    if ((pFlags & 0x3) === 0x3) {
      return emptyProfReply(AARCH64_ARCH.id, "arm64-emu", "elf-wx-segment", "ELF segment is both writable and executable");
    }
    const pOffset = readU64LeSafe(elf, off + 8);
    const pVaddr = readU64LeSafe(elf, off + 16) + loadBias;
    const pFilesz = readU64LeSafe(elf, off + 32);
    const pMemsz = readU64LeSafe(elf, off + 40);
    if (pMemsz === 0) continue;
    if (pFilesz > pMemsz || pOffset + pFilesz > elf.length) {
      return emptyProfReply(AARCH64_ARCH.id, "arm64-emu", "elf-bad-segment", "segment exceeds ELF bounds");
    }
    const pageStart = Math.floor(pVaddr / EMU_PAGE_SIZE) * EMU_PAGE_SIZE;
    const pageOff = pVaddr - pageStart;
    const mapSize = Math.ceil((pageOff + pMemsz) / EMU_PAGE_SIZE) * EMU_PAGE_SIZE;
    const pageEnd = pageStart + mapSize;
    if (mapSize <= 0 || !Number.isSafeInteger(pageEnd)) {
      return emptyProfReply(AARCH64_ARCH.id, "arm64-emu", "elf-bad-segment", "segment size overflow");
    }
    for (let j = 0; j < plannedSpans.length; j++) {
      const prev = plannedSpans[j]!;
      if (pageStart < prev.end && prev.start < pageEnd) {
        return emptyProfReply(AARCH64_ARCH.id, "arm64-emu", "elf-overlapping-segment", `PT_LOAD segment ${String(i)} overlaps segment ${String(prev.idx)}`);
      }
    }
    if (pageStart < stackBase + stackSize && stackBase < pageEnd) {
      return emptyProfReply(AARCH64_ARCH.id, "arm64-emu", "elf-overlapping-segment", "PT_LOAD segment overlaps stack region");
    }
    totalMapped += mapSize;
    totalCopy += pFilesz;
    if (totalMapped > limits.rssBytes || totalCopy > maxCopyBytes) {
      return emptyProfReply(AARCH64_ARCH.id, "arm64-emu", "rss-limit-exceeded", "ELF segments exceed --rss-bytes");
    }
    plannedSpans.push({ start: pageStart, end: pageEnd, pOffset, pVaddr, pFilesz, pFlags, idx: i });
  }

  const regions: GuestProfRegion[] = [];
  for (let i = 0; i < plannedSpans.length; i++) {
    if (Date.now() >= deadline) {
      return { ...emptyProfReply(AARCH64_ARCH.id, "arm64-emu", "timeout", "deadline exceeded while loading ELF"), outcome: "timeout" };
    }
    const seg = plannedSpans[i]!;
    const mapSize = seg.end - seg.start;
    const pageOff = seg.pVaddr - seg.start;
    const perm = ((seg.pFlags & 4) !== 0 ? PERM_R : 0) | ((seg.pFlags & 2) !== 0 ? PERM_W : 0) | ((seg.pFlags & 1) !== 0 ? PERM_X : 0);
    if (!mem.mapPages(seg.start, mapSize, perm, true)) {
      if (mem.timedOut) {
        return { ...emptyProfReply(AARCH64_ARCH.id, "arm64-emu", "timeout", "deadline exceeded while loading ELF"), outcome: "timeout" };
      }
      return emptyProfReply(AARCH64_ARCH.id, "arm64-emu", "rss-limit-exceeded", "ELF segments exceed --rss-bytes");
    }
    if (seg.pFilesz > 0) mem.loadBytes(seg.pVaddr, elf, seg.pOffset, seg.pFilesz);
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
    if (mem.timedOut) {
      return { ...emptyProfReply(AARCH64_ARCH.id, "arm64-emu", "timeout", "deadline exceeded while mapping stack"), outcome: "timeout" };
    }
    return emptyProfReply(AARCH64_ARCH.id, "arm64-emu", "rss-limit-exceeded", "stack exceeds --rss-bytes");
  }
  regions.push({ name: "stack", base: formatHexAddr(stackBase), size: stackSize, fileOffset: 0, read: true, write: true, exec: false });

  const spInit = populateArm64InitialStack(mem, stackBase, stackSize, req.argv ?? []);

  const parsedSc = parseDeclaredArm64Syscalls(effectiveSyscalls);
  if (parsedSc.ok === false) {
    return emptyProfReply(AARCH64_ARCH.id, "arm64-emu", parsedSc.error, parsedSc.detail);
  }
  const scEnv = new Arm64SyscallEnv(parsedSc.numbers, req.stdin ?? new Uint8Array(0), limits.stdoutCap, limits.stderrCap, null, null);
  scEnv.wallDeadlineMs = deadline;

  const cpu = new Arm64Cpu();
  cpu.setPc(entry);
  cpu.setRegAddr(31, spInit, true);

  const sampleEvery = req.sampleEvery ?? 16;
  const maxSamples = req.maxSamples ?? 16384;
  const samples: PerfSample[] = [];
  let instructions = 0;
  let outcome: GuestProfReply["outcome"] = "timeout";
  let exitCode = 0;
  let signal = 0;
  let seccompSyscall: number | null = null;
  let seccompSyscallName: string | null = null;
  const MAX_INSNS = 5_000_000;

  for (let iter = 0; iter < MAX_INSNS; iter++) {
    if ((iter & 0x3ff) === 0) {
      if (Date.now() >= deadline) {
        outcome = "timeout";
        break;
      }
      if (cpuBudgetUs > 0) {
        const spent = process.cpuUsage(cpuStart);
        if (spent.user + spent.system >= cpuBudgetUs) {
          outcome = "timeout";
          signal = SIGXCPU;
          break;
        }
      }
    }
    const curPc = cpu.getPc();
    if (instructions % sampleEvery === 0 && samples.length < maxSamples) {
      samples.push({ ip: curPc, ipText: formatHexAddr(curPc), period: sampleEvery, event: "emu-pc-sample" });
    }
    const res = stepCpu(cpu, mem);
    instructions += 1;
    if (res === STEP_OK) continue;
    if (res === STEP_SVC) {
      const nr = cpu.xLo[8]! >>> 0;
      const scRes = scEnv.handleSyscall(cpu, mem);
      if (scRes === SYS_RESULT_SECCOMP) {
        outcome = "seccomp";
        signal = SIGSYS;
        seccompSyscall = nr;
        seccompSyscallName = "syscall_" + String(nr);
        break;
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
        break;
      }
      continue;
    }
    if (res === STEP_FAULT || res === STEP_ILL || res === STEP_BRK) {
      outcome = "fault";
      signal = cpu.faultSignal || 11;
      break;
    }
  }

  return {
    ok: outcome === "returned",
    error: "",
    detail: "",
    arch: AARCH64_ARCH.id,
    backend: "arm64-emu",
    pmuMode: "emu-pc-sample",
    outcome,
    exitCode,
    signal,
    seccompSyscall,
    seccompSyscallName,
    elapsedNs: Math.max(1, (Date.now() - startMs) * 1_000_000),
    counters: { cycles: instructions, instructions, branchMisses: 0 },
    loadBias: formatHexAddr(loadBias),
    entry: formatHexAddr(entry),
    stdoutHex: scEnv.getStdoutHex(),
    stderrHex: scEnv.getStderrHex(),
    regions,
    samples,
    hotIps: aggregateHotIps(samples),
  };
}

const MODULE_URL: string = import.meta.url;

function buildRoot(): string {
  const path: string = MODULE_URL.startsWith("file://") ? MODULE_URL.slice("file://".length) : MODULE_URL;
  return dirname(dirname(dirname(stripDriveLetterSlash(path, process.platform === "win32"))));
}

export function guestProfBinaryPath(): string {
  const baseDir = dirname(process.execPath);
  const candidates = [
    join(baseDir, "guest-prof"),
    join(buildRoot(), "dist", "guest-prof"),
  ];
  for (let i = 0; i < candidates.length; i++) {
    const c = candidates[i]!;
    try {
      if (lstatSync(c).isFile()) return c;
    } catch {
      // ignore missing
    }
  }
  return "";
}

function parseNativeGuestProfJson(text: string, arch: string): GuestProfReply {
  const parsed = parseJson(text.trim());
  if (parsed.ok === false) {
    return emptyProfReply(arch, "guest-prof", "guest-prof-bad-json", parsed.message);
  }
  const root = asObj(parsed.value);
  if (root === null) {
    return emptyProfReply(arch, "guest-prof", "guest-prof-bad-json", "reply root is not an object");
  }
  const errStr = asString(objGet(root, "error"));
  if (errStr !== null && errStr.length > 0) {
    return emptyProfReply(arch, "guest-prof", errStr, asString(objGet(root, "detail")) ?? "");
  }

  const regions: GuestProfRegion[] = [];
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

  const samples: PerfSample[] = [];
  const sArr = asArr(objGet(root, "samples"));
  if (sArr !== null) {
    for (let i = 0; i < sArr.length; i++) {
      const so = asObj(sArr[i] ?? null);
      if (so === null) continue;
      const ip = parseHexAddr(asString(objGet(so, "ip")));
      const period = asSafeInt(objGet(so, "period")) ?? 1;
      if (ip !== null) {
        samples.push({ ip, ipText: formatHexAddr(ip), period, event: "guest-prof-sample" });
      }
    }
  }

  const cntObj = asObj(objGet(root, "counters"));
  const counters: GuestProfCounters = {
    cycles: cntObj !== null ? (asSafeInt(objGet(cntObj, "cycles")) ?? 0) : 0,
    instructions: cntObj !== null ? (asSafeInt(objGet(cntObj, "instructions")) ?? 0) : 0,
    branchMisses: cntObj !== null ? (asSafeInt(objGet(cntObj, "branchMisses")) ?? 0) : 0,
  };

  const pmuRaw = asString(objGet(root, "pmuMode"));
  const pmuMode: GuestProfReply["pmuMode"] =
    pmuRaw === "hw-perf" || pmuRaw === "sw-perf" ? pmuRaw : "ptrace-timer";
  const outcomeRaw = asString(objGet(root, "outcome"));
  const outcome: GuestProfReply["outcome"] =
    outcomeRaw === "returned" || outcomeRaw === "seccomp" || outcomeRaw === "timeout" || outcomeRaw === "fault"
      ? outcomeRaw
      : "setup";

  return {
    ok: asBool(objGet(root, "ok")) === true,
    error: "",
    detail: "",
    arch: asString(objGet(root, "arch")) ?? arch,
    backend: "guest-prof",
    pmuMode,
    outcome,
    exitCode: asSafeInt(objGet(root, "exitCode")) ?? 0,
    signal: asSafeInt(objGet(root, "signal")) ?? 0,
    seccompSyscall: asSafeInt(objGet(root, "seccompSyscall")),
    seccompSyscallName: asString(objGet(root, "seccompSyscallName")),
    elapsedNs: asSafeInt(objGet(root, "elapsedNs")) ?? 0,
    counters,
    loadBias: asString(objGet(root, "loadBias")) ?? "0x0",
    entry: asString(objGet(root, "entry")) ?? "0x0",
    stdoutHex: asString(objGet(root, "stdoutHex")) ?? "",
    stderrHex: asString(objGet(root, "stderrHex")) ?? "",
    regions,
    samples,
    hotIps: aggregateHotIps(samples),
  };
}

/** Runs an isolated profiling session on an ELF64 image with exact `resolveExecutionPolicy` parity. */
export function runGuestProf(req: GuestProfRequest): GuestProfReply {
  const arch: "linux-x86_64" | "linux-aarch64" = req.targetArch ?? (DEFAULT_ARCH.id as "linux-x86_64" | "linux-aarch64");
  const useArm64Emu = arch === "linux-aarch64" && isArm64EmuBackend(arch);
  const backend: "guest-prof" | "arm64-emu" = useArm64Emu ? "arm64-emu" : "guest-prof";

  const valid = validateGuestProfRequest(req);
  if (!valid.ok) return emptyProfReply(arch, backend, valid.error, valid.detail);

  let effectiveSyscalls = req.allowSyscalls ?? "elf-static";
  if (req.provedSyscalls !== undefined) {
    const policy = resolveGuestProfPolicy({
      arch,
      runner: useArm64Emu ? "arm64-emu" : "guest-exec",
      provedSyscalls: req.provedSyscalls,
      operatorGrants: req.operatorGrants,
      explicitAllowSyscalls: req.explicitAllowSyscalls,
      pinnedTls: req.pinnedTls,
    });
    if (policy.ok === false) {
      return emptyProfReply(arch, backend, policy.code, policy.message, policy.missingGrants);
    }
    effectiveSyscalls = policy.effectiveSyscalls.join(",");
  }

  if (useArm64Emu) {
    return runArm64ProfileEmu(req, effectiveSyscalls);
  }

  if (!platformSupportsGuest(process.platform)) {
    return emptyProfReply(
      arch,
      "guest-prof",
      "unsupported-host",
      `guest-prof requires Linux and is not available on ${process.platform}`,
    );
  }

  const bin = guestProfBinaryPath();
  if (bin === "") {
    return emptyProfReply(
      arch,
      "guest-prof",
      "guest-prof-missing",
      "dist/guest-prof is not built (run `pnpm run build:guest` on Linux)",
    );
  }

  const runDir = mkdtempSync(join(tmpdir(), "zerolang-prof-"));
  try {
    const elfPath = join(runDir, "guest.elf");
    const stdinPath = join(runDir, "stdin.bin");
    writeFileSync(elfPath, req.elf);
    writeFileSync(stdinPath, req.stdin ?? new Uint8Array(0));
    const mergedLimits = clampLimits({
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
      "--sample-hz", String(req.sampleHz ?? 1000),
      "--max-samples", String(req.maxSamples ?? 16384),
    ];
    if (req.stackBytes !== undefined) args.push("--stack-bytes", String(req.stackBytes));
    if (req.argv !== undefined) {
      for (let i = 0; i < req.argv.length; i++) args.push("--arg", req.argv[i]!);
    }
    const launch = helperLaunch(bin, args, runDir);
    const launcherTimeoutMs: number = mergedLimits.timeoutMs + 5000;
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
        return emptyProfReply(arch, "guest-prof", "timeout", "guest-prof launcher timeout exceeded", undefined, "timeout");
      }
      return emptyProfReply(arch, "guest-prof", "guest-prof-spawn", msg);
    }
    const outText: string = (spawned.stdout ?? "").trim();
    if (outText.length === 0) {
      if (spawned.signal === "SIGKILL" || spawned.signal === "SIGTERM") {
        return emptyProfReply(arch, "guest-prof", "timeout", "guest-prof launcher killed after timeout", undefined, "timeout");
      }
      return emptyProfReply(
        arch,
        "guest-prof",
        "guest-prof-empty",
        `guest-prof exited ${String(spawned.status)} with no JSON output`,
      );
    }
    return parseNativeGuestProfJson(outText, arch);
  } finally {
    rmSync(runDir, { recursive: true, force: true });
  }
}
