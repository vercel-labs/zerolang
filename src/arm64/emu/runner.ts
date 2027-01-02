/**
 * Pure-TypeScript AArch64 leaf and static ELF64 runners for `zero`.
 *
 * Produces exact `GuestRun` / `RunReply` values matching `native/guest-exec.c` and
 * `native/guest-arch-arm64.h`, so `run-leaf`, `trace-leaf`, `run-elf`, `fuzz`, `test`,
 * `write`, and `catalog verify` run `linux-aarch64` machine code on any host OS or CPU.
 */
import { existsSync, statSync } from "node:fs";

import { AARCH64_ARCH } from "../../arch/descriptor.ts";
import {
  emptyRun,
  type GuestDebugPeek,
  type GuestDebugPeekResult,
  type GuestFault,
  type GuestFixture,
  type GuestHwHit,
  type GuestHwSlot,
  type GuestLimitsEcho,
  type GuestRegion,
  type GuestRun,
  type TraceStep,
} from "../../host/protocol.ts";
import { formatAddr, formatHex64, i64ToDecimal } from "./arith.ts";
import { stepCpu } from "./cpu.ts";
import {
  EmuMemory,
  EMU_PAGE_SIZE,
  PERM_NONE,
  PERM_R,
  PERM_W,
  PERM_X,
  SIGBUS,
  SIGSEGV,
} from "./memory.ts";
import { Arm64Cpu, SIGILL, SIGTRAP, STEP_BRK, STEP_FAULT, STEP_ILL, STEP_OK, STEP_SVC } from "./state.ts";
import {
  Arm64SyscallEnv,
  SIGSYS,
  SYS_RESULT_EXIT,
  SYS_RESULT_SECCOMP,
  SYS_RESULT_SIGNAL,
  SYS_RESULT_TIMEOUT,
  parseDeclaredArm64Syscalls,
} from "./syscall.ts";

const CODE_BASE: number = 0x10000000;
const RETURN_SENTINEL: number = 0x18000000;
const INPUT_BASE: number = 0x20000000;
const STACK_BASE: number = 0x30000000;
const PIE_LOAD_BASE: number = 0x60000000;
const LEAF_STACK_SIZE: number = 64 * 1024;
const LEAF_MAX_CODE: number = 65536;
const LEAF_MAX_INPUT: number = 4096;
const MAX_HW_HITS: number = 256;
const MAX_TRACE_STEPS: number = 65536;
const TIMEOUT_CHECK_MASK: number = 0xfff;
const SIGKILL: number = 9;

export type EmuWatchpoint = {
  addr: number;
  len: number;
  access: "w" | "rw" | "r";
};

export type EmuLimits = {
  timeoutMs: number;
  cpuMs: number;
  rssBytes: number;
  stdoutCap: number;
  stderrCap: number;
};

export type Arm64CoverageSink = {
  onEntry: (offset: number) => void;
  onInsn: (offset: number) => void;
  onBranch: (offset: number, taken: boolean) => void;
  /** Optional notification invoked when runtime mprotect/self-modification taints an executable page. */
  onCodeTampered?: () => void;
};

export type EmuForeignRoRegion = {
  va: number;
  bytes: Uint8Array;
};

export type EmuU64Arg = {
  lo: number;
  hi: number;
};

export type EmuForeignLeafOptions = {
  abiId: "aapcs64" | "go-internal" | "go-abi0";
  signatureId: "buf-len-to-u64" | "bytes-slice-to-u64" | "string-to-u64" | "u64-to-u64";
  callerStackBytes: number;
  u64Arg?: EmuU64Arg;
  codeVa: number;
  roRegions: readonly EmuForeignRoRegion[];
};

export type EmuLeafOptions = {
  code: Uint8Array;
  stdin: Uint8Array;
  limits: EmuLimits;
  trace: boolean;
  maxSteps: number;
  requireNamespaces: boolean;
  breakOffsets?: readonly number[];
  watchpoints?: readonly EmuWatchpoint[];
  peeks?: readonly GuestDebugPeek[];
  stackWords?: number;
  stackBytes?: number;
  verified: boolean;
  coverage?: Arm64CoverageSink | null;
  foreign?: EmuForeignLeafOptions | null;
  codeVa?: number;
  codePrefix?: Uint8Array;
  roRegions?: readonly EmuForeignRoRegion[];
  regs?: Record<string, string>;
  vecs?: Record<string, string>;
  readVecs?: boolean;
  rwInput?: boolean;
  dumpInput?: boolean;
  maxInput?: number;
  leafSyscalls?: readonly string[];
  fixtureDir?: string | null;
};

export type EmuElfOptions = {
  elf: Uint8Array;
  argv: readonly string[];
  stdin: Uint8Array;
  fixtureDir: string | null;
  outputDir?: string | null;
  allowSyscalls: string;
  limits: EmuLimits;
  maxCode: number;
  maxInput: number;
  stackBytes: number;
  requireNamespaces: boolean;
  breakOffsets?: readonly number[];
  watchpoints?: readonly EmuWatchpoint[];
  coverage?: Arm64CoverageSink | null;
  /** Optional head/tail canary bytes placed around writable non-exec PT_LOAD segment slack. */
  canaryHead?: Uint8Array | null;
  canaryTail?: Uint8Array | null;
};

export type EmuReply = {
  run: GuestRun;
  error: string;
  detail: string;
  verified: boolean;
  inputAfter?: Uint8Array | null;
};

function parseArm64EntryRegIndex(name: string): number {
  if (name.length < 2 || name.length > 3) return -1;
  const c0 = name.charCodeAt(0);
  if (c0 !== 0x78 && c0 !== 0x77) return -1; // 'x' or 'w'
  const rest = name.slice(1);
  if (!/^(?:0|[1-9][0-9]?)$/.test(rest)) return -1;
  const idx = Number.parseInt(rest, 10);
  return idx >= 0 && idx <= 28 ? idx : -1;
}

function parseHexU64Words(hexDigits: string): { lo: number; hi: number } | null {
  if (hexDigits.length === 0 || hexDigits.length > 16) return null;
  for (let i = 0; i < hexDigits.length; i++) {
    const ch = hexDigits.charCodeAt(i);
    const isHex = (ch >= 0x30 && ch <= 0x39) || (ch >= 0x61 && ch <= 0x66) || (ch >= 0x41 && ch <= 0x46);
    if (!isHex) return null;
  }
  const padded = hexDigits.padStart(16, "0");
  const hi = Number.parseInt(padded.slice(0, 8), 16) >>> 0;
  const lo = Number.parseInt(padded.slice(8, 16), 16) >>> 0;
  return { lo, hi };
}

function parseDecU64Words(raw: string): { lo: number; hi: number } | null {
  if (raw.length === 0 || raw.length > 20) return null;
  let lo = 0;
  let hi = 0;
  for (let i = 0; i < raw.length; i++) {
    const d = raw.charCodeAt(i) - 0x30;
    if (d < 0 || d > 9) return null;
    // Multiply (hi:lo) by 10 + d using exact 16-bit limbs (no BigInt).
    const a0 = lo & 0xffff;
    const a1 = (lo >>> 16) & 0xffff;
    const a2 = hi & 0xffff;
    const a3 = (hi >>> 16) & 0xffff;
    const r0 = a0 * 10 + d;
    const r1 = a1 * 10 + (r0 >>> 16);
    const r2 = a2 * 10 + (r1 >>> 16);
    const r3 = a3 * 10 + (r2 >>> 16);
    if ((r3 >>> 16) !== 0) return null;
    lo = (((r1 & 0xffff) << 16) | (r0 & 0xffff)) >>> 0;
    hi = (((r3 & 0xffff) << 16) | (r2 & 0xffff)) >>> 0;
  }
  return { lo, hi };
}

function parseArm64EntryRegValue(
  raw: string,
  inputAddr: number,
  inputLen: number,
): { lo: number; hi: number } | null {
  if (raw === "input") {
    return { lo: inputAddr >>> 0, hi: Math.floor(inputAddr / 4294967296) >>> 0 };
  }
  if (raw.startsWith("input+")) {
    const tail = raw.slice(6);
    let off = -1;
    if (tail.startsWith("0x") || tail.startsWith("0X")) {
      const w = parseHexU64Words(tail.slice(2));
      if (w === null || w.hi !== 0) return null;
      off = w.lo;
    } else {
      const w = parseDecU64Words(tail);
      if (w === null || w.hi !== 0) return null;
      off = w.lo;
    }
    if (off < 0 || off > inputLen) return null;
    const addr = inputAddr + off;
    return { lo: addr >>> 0, hi: Math.floor(addr / 4294967296) >>> 0 };
  }
  if (raw.startsWith("0x") || raw.startsWith("0X")) {
    return parseHexU64Words(raw.slice(2));
  }
  if (raw.startsWith("-")) {
    const pos = parseDecU64Words(raw.slice(1));
    if (pos === null) return null;
    const invLo = (~pos.lo) >>> 0;
    const invHi = (~pos.hi) >>> 0;
    const lo = (invLo + 1) >>> 0;
    const hi = (invHi + (lo === 0 ? 1 : 0)) >>> 0;
    return { lo, hi };
  }
  return parseDecU64Words(raw);
}

const SIGXCPU: number = 24;

function signalName(sig: number): string {
  if (sig === 1) return "SIGHUP";
  if (sig === SIGILL) return "SIGILL";
  if (sig === SIGTRAP) return "SIGTRAP";
  if (sig === 6) return "SIGABRT";
  if (sig === SIGBUS) return "SIGBUS";
  if (sig === 8) return "SIGFPE";
  if (sig === SIGKILL) return "SIGKILL";
  if (sig === SIGSEGV) return "SIGSEGV";
  if (sig === 13) return "SIGPIPE";
  if (sig === 15) return "SIGTERM";
  if (sig === 24) return "SIGXCPU";
  if (sig === SIGSYS) return "SIGSYS";
  return "SIG" + String(sig);
}

function roundPage(bytes: number): number {
  if (bytes <= 0) return EMU_PAGE_SIZE;
  return Math.ceil(bytes / EMU_PAGE_SIZE) * EMU_PAGE_SIZE;
}

function readU16Le(buf: Uint8Array, off: number): number {
  return ((buf[off] as number) | ((buf[off + 1] as number) << 8)) >>> 0;
}

function readU32Le(buf: Uint8Array, off: number): number {
  return (
    ((buf[off] as number) |
      ((buf[off + 1] as number) << 8) |
      ((buf[off + 2] as number) << 16) |
      ((buf[off + 3] as number) << 24)) >>>
    0
  );
}

function readU64Le(buf: Uint8Array, off: number): number | null {
  const lo: number = readU32Le(buf, off);
  const hi: number = readU32Le(buf, off + 4);
  if (hi > 0x1fffff) return null;
  const val: number = hi * 4294967296 + lo;
  return Number.isSafeInteger(val) ? val : null;
}

function makeFault(
  cpu: Arm64Cpu,
  mem: EmuMemory,
  signal: number,
  code: number,
  addr: number,
  offset: number | null,
): GuestFault {
  const sp: number = cpu.getRegAddr(31, true);
  return {
    signal,
    code,
    offset,
    rip: formatHex64(cpu.pcLo, cpu.pcHi),
    addr: formatAddr(addr < 0 ? 0 : addr),
    registers: cpu.snapshotRegisters(),
    stackDumpBase: formatHex64(cpu.xLo[31] as number, cpu.xHi[31] as number),
    stackDump: mem.dumpStackHex(sp),
  };
}

function errorReply(error: string, detail: string): EmuReply {
  return { run: emptyRun(), error, detail, verified: false };
}

function nowUs(): number {
  return Math.round(performance.now() * 1000);
}

type ArmedExecBreak = {
  slot: number;
  addr: number;
  offset: number;
};

/** Finds the image file offset for `pc` across mapped executable regions, or null. */
function elfOffsetOf(regions: readonly GuestRegion[], pc: number): number | null {
  for (let i = 0; i < regions.length; i++) {
    const r = regions[i] as GuestRegion;
    if (r.fileOffset === null) continue;
    const base: number = parseInt(r.base.slice(2), 16);
    if (pc >= base && pc < base + r.size) {
      return r.fileOffset + (pc - base);
    }
  }
  return null;
}

/** Runs one AArch64 leaf in the pure-TypeScript emulator. */
export function runArm64LeafEmu(opts: EmuLeafOptions): EmuReply {
  const startUs: number = nowUs();
  if (opts.code.length === 0) {
    return errorReply("code-empty", "leaf code is empty");
  }
  if (opts.code.length > LEAF_MAX_CODE) {
    return errorReply("code-too-large", "leaf code exceeds " + String(LEAF_MAX_CODE) + " bytes");
  }
  const maxInput: number = opts.maxInput !== undefined && opts.maxInput > LEAF_MAX_INPUT
    ? (opts.maxInput > 1048576 ? 1048576 : opts.maxInput)
    : LEAF_MAX_INPUT;
  if (opts.stdin.length > maxInput) {
    return errorReply("input-too-large", "input exceeds " + String(maxInput) + " bytes");
  }

  const breakOffsets: readonly number[] = opts.breakOffsets ?? [];
  const watchpoints: readonly EmuWatchpoint[] = opts.watchpoints ?? [];
  for (let i = 0; i < breakOffsets.length; i++) {
    const off: number = breakOffsets[i] as number;
    if (off < 0 || off >= opts.code.length) {
      return errorReply(
        "break-offset-outside-code",
        "offset " + String(off) + " is outside the " + String(opts.code.length) + "-byte leaf",
      );
    }
  }

  const mem = new EmuMemory(opts.limits.rssBytes);
  const foreign = opts.foreign ?? null;
  const layoutCodeVa = foreign !== null ? foreign.codeVa : (opts.codeVa ?? 0);
  const layoutRoRegions = foreign !== null ? foreign.roRegions : (opts.roRegions ?? []);
  let codeBase: number = CODE_BASE;
  let codeMapSize: number = roundPage(opts.code.length);
  if (layoutRoRegions.length > 0 || layoutCodeVa !== 0) {
    const codePageLo = Math.floor(layoutCodeVa / EMU_PAGE_SIZE) * EMU_PAGE_SIZE;
    const codePageHi = Math.ceil((layoutCodeVa + opts.code.length) / EMU_PAGE_SIZE) * EMU_PAGE_SIZE;
    let spanLo = codePageLo;
    let spanHi = codePageHi;
    const roRanges: { lo: number; hi: number; va: number; bytes: Uint8Array }[] = [];
    for (let r = 0; r < layoutRoRegions.length; r++) {
      const reg = layoutRoRegions[r] as EmuForeignRoRegion;
      if (reg.bytes.length === 0) continue;
      const rLo = Math.floor(reg.va / EMU_PAGE_SIZE) * EMU_PAGE_SIZE;
      const rHi = Math.ceil((reg.va + reg.bytes.length) / EMU_PAGE_SIZE) * EMU_PAGE_SIZE;
      if (rLo < codePageHi && codePageLo < rHi) {
        return errorReply("elf-layout", "rodata page overlaps leaf code page");
      }
      for (let q = 0; q < roRanges.length; q++) {
        const prev = roRanges[q] as { lo: number; hi: number; va: number; bytes: Uint8Array };
        if (rLo < prev.hi && prev.lo < rHi) {
          return errorReply("elf-layout", "rodata regions overlap in page range");
        }
      }
      if (rLo < spanLo) spanLo = rLo;
      if (rHi > spanHi) spanHi = rHi;
      roRanges.push({ lo: rLo, hi: rHi, va: reg.va, bytes: reg.bytes });
    }
    if (spanHi - spanLo > 0x06000000) {
      return errorReply("elf-layout", "foreign code/rodata span exceeds emulator address window");
    }
    const codePageMapped = CODE_BASE + (codePageLo - spanLo);
    codeMapSize = codePageHi - codePageLo;
    codeBase = CODE_BASE + (layoutCodeVa - spanLo);
    if (!mem.mapPages(codePageMapped, codeMapSize, PERM_R | PERM_X, true)) {
      return errorReply("rss-limit-exceeded", "leaf code exceeds rss limit");
    }
    mem.fillPattern(codePageMapped, codeMapSize, AARCH64_ARCH.trapPattern);
    if (opts.codePrefix !== undefined && opts.codePrefix.length > 0) {
      if (opts.codePrefix.length > codeBase - codePageMapped) {
        return errorReply("elf-layout", "codePrefix exceeds pre-entry code page offset");
      }
      mem.loadBytes(codeBase - opts.codePrefix.length, opts.codePrefix, 0, opts.codePrefix.length);
    }
    mem.loadBytes(codeBase, opts.code, 0, opts.code.length);
    mem.addRegionRecord("code", PERM_R | PERM_X, codePageMapped, codeMapSize, 0);
    for (let r = 0; r < roRanges.length; r++) {
      const rr = roRanges[r] as { lo: number; hi: number; va: number; bytes: Uint8Array };
      const rPageMapped = CODE_BASE + (rr.lo - spanLo);
      const rDataMapped = CODE_BASE + (rr.va - spanLo);
      const rLen = rr.hi - rr.lo;
      if (!mem.mapPages(rPageMapped, rLen, PERM_R, true)) {
        return errorReply("rss-limit-exceeded", "rodata exceeds rss limit");
      }
      mem.loadBytes(rDataMapped, rr.bytes, 0, rr.bytes.length);
      mem.addRegionRecord("rodata", PERM_R, rPageMapped, rLen, 0);
    }
  } else {
    if (!mem.mapPages(CODE_BASE, codeMapSize, PERM_R | PERM_X, true)) {
      return errorReply("rss-limit-exceeded", "leaf code exceeds rss limit");
    }
    mem.fillPattern(CODE_BASE, codeMapSize, AARCH64_ARCH.trapPattern);
    mem.loadBytes(CODE_BASE, opts.code, 0, opts.code.length);
    mem.addRegionRecord("code", PERM_R | PERM_X, CODE_BASE, codeMapSize, 0);
  }

  const inputPerm: number = opts.rwInput === true ? (PERM_R | PERM_W) : PERM_R;
  const inputMapSize: number = roundPage(opts.stdin.length);
  if (!mem.mapPages(INPUT_BASE, inputMapSize, inputPerm, true)) {
    return errorReply("rss-limit-exceeded", "leaf input exceeds rss limit");
  }
  const inputAddr: number = INPUT_BASE + inputMapSize - opts.stdin.length;
  if (opts.stdin.length > 0) {
    mem.loadBytes(inputAddr, opts.stdin, 0, opts.stdin.length);
  }
  mem.addRegionRecord("input", inputPerm, INPUT_BASE, inputMapSize, null);
  mem.mapPages(INPUT_BASE + inputMapSize, EMU_PAGE_SIZE, PERM_NONE, false);
  mem.addRegionRecord("input-guard", PERM_NONE, INPUT_BASE + inputMapSize, EMU_PAGE_SIZE, null);

  const stackSize: number =
    opts.stackBytes !== undefined
      ? roundPage(Math.max(16384, Math.min(67108864, Math.trunc(opts.stackBytes))))
      : LEAF_STACK_SIZE;
  const stackEnd: number = STACK_BASE + stackSize;
  mem.mapPages(STACK_BASE - EMU_PAGE_SIZE, EMU_PAGE_SIZE, PERM_NONE, false);
  mem.addRegionRecord("stack-guard", PERM_NONE, STACK_BASE - EMU_PAGE_SIZE, EMU_PAGE_SIZE, null);
  if (!mem.mapPages(STACK_BASE, stackSize, PERM_R | PERM_W, true)) {
    return errorReply("rss-limit-exceeded", "leaf stack exceeds rss limit");
  }
  mem.addRegionRecord("stack", PERM_R | PERM_W, STACK_BASE, stackSize, null);

  const hwSlots: GuestHwSlot[] = [];
  const execBreaks: ArmedExecBreak[] = [];
  for (let i = 0; i < breakOffsets.length; i++) {
    const off: number = breakOffsets[i] as number;
    const addr: number = codeBase + off;
    const slot: number = hwSlots.length;
    hwSlots.push({ slot, kind: "execute", addr: formatAddr(addr), len: 4, offset: off, hits: 0 });
    execBreaks.push({ slot, addr, offset: off });
  }
  for (let i = 0; i < watchpoints.length; i++) {
    const w = watchpoints[i] as EmuWatchpoint;
    const slot: number = hwSlots.length;
    const onRead: boolean = w.access === "rw" || w.access === "r";
    const kind: string = onRead ? "read-write" : "write";
    hwSlots.push({ slot, kind, addr: formatAddr(w.addr), len: w.len, offset: null, hits: 0 });
    mem.watchSlots.push({ slot, addr: w.addr, len: w.len, onRead });
  }

  const cpu = new Arm64Cpu();
  let entrySp: number = stackEnd;
  let abi0RetOff: number = -1;
  if (foreign !== null) {
    const prefix = foreign.abiId === "go-internal" || foreign.abiId === "go-abi0" ? 8 : 0;
    const reserve = Math.ceil((prefix + foreign.callerStackBytes) / 16) * 16;
    entrySp = stackEnd - reserve;
    if (foreign.abiId === "go-abi0") {
      const writeU64PairSlot = (addr: number, lo: number, hi: number): void => {
        const tmp = new Uint8Array(8);
        const uLo = lo >>> 0;
        const uHi = hi >>> 0;
        tmp[0] = uLo & 0xff;
        tmp[1] = (uLo >>> 8) & 0xff;
        tmp[2] = (uLo >>> 16) & 0xff;
        tmp[3] = (uLo >>> 24) & 0xff;
        tmp[4] = uHi & 0xff;
        tmp[5] = (uHi >>> 8) & 0xff;
        tmp[6] = (uHi >>> 16) & 0xff;
        tmp[7] = (uHi >>> 24) & 0xff;
        mem.loadBytes(addr, tmp, 0, 8);
      };
      const writeU64Slot = (addr: number, val: number): void => {
        writeU64PairSlot(addr, val >>> 0, Math.floor(val / 0x100000000) >>> 0);
      };
      if (foreign.signatureId === "u64-to-u64") {
        const arg = foreign.u64Arg;
        writeU64PairSlot(entrySp + 8, arg !== undefined ? arg.lo : 0, arg !== undefined ? arg.hi : 0);
        abi0RetOff = 16;
      } else if (foreign.signatureId === "bytes-slice-to-u64") {
        writeU64Slot(entrySp + 8, inputAddr);
        writeU64Slot(entrySp + 16, opts.stdin.length);
        writeU64Slot(entrySp + 24, opts.stdin.length);
        abi0RetOff = 32;
      } else {
        writeU64Slot(entrySp + 8, inputAddr);
        writeU64Slot(entrySp + 16, opts.stdin.length);
        abi0RetOff = 24;
      }
    } else if (foreign.signatureId === "u64-to-u64") {
      const arg = foreign.u64Arg;
      cpu.xLo[0] = arg !== undefined ? arg.lo >>> 0 : 0;
      cpu.xHi[0] = arg !== undefined ? arg.hi >>> 0 : 0;
    } else if (foreign.signatureId === "bytes-slice-to-u64") {
      cpu.setRegAddr(0, inputAddr, false);
      cpu.setRegAddr(1, opts.stdin.length, false);
      cpu.setRegAddr(2, opts.stdin.length, false);
    } else {
      cpu.setRegAddr(0, inputAddr, false);
      cpu.setRegAddr(1, opts.stdin.length, false);
    }
  } else {
    cpu.setRegAddr(0, inputAddr, false);
    cpu.setRegAddr(1, opts.stdin.length, false);
    if (opts.regs !== undefined) {
      const regNames = Object.keys(opts.regs);
      for (let i = 0; i < regNames.length; i++) {
        const name = regNames[i] as string;
        const idx = parseArm64EntryRegIndex(name);
        if (idx < 0) {
          return errorReply("bad-entry-reg", "unsupported AArch64 entry register: " + name);
        }
        const rawVal = opts.regs[name];
        if (typeof rawVal !== "string") {
          return errorReply("bad-entry-reg", "missing value for AArch64 entry register: " + name);
        }
        const words = parseArm64EntryRegValue(rawVal, inputAddr, opts.stdin.length);
        if (words === null) {
          return errorReply("bad-entry-reg", "invalid value for AArch64 entry register " + name + ": " + rawVal);
        }
        cpu.xLo[idx] = words.lo;
        cpu.xHi[idx] = name.charCodeAt(0) === 0x77 ? 0 : words.hi;
      }
    }
    if (opts.vecs !== undefined) {
      const vecNames = Object.keys(opts.vecs);
      for (let i = 0; i < vecNames.length; i++) {
        const name = vecNames[i] as string;
        if (name.length < 2 || name.charCodeAt(0) !== 0x76) {
          return errorReply("bad-entry-reg", "unsupported AArch64 vector register: " + name);
        }
        const idx = Number.parseInt(name.slice(1), 10);
        if (!Number.isInteger(idx) || idx < 0 || idx > 31 || "v" + String(idx) !== name) {
          return errorReply("bad-entry-reg", "unsupported AArch64 vector register: " + name);
        }
        const hex = opts.vecs[name];
        if (typeof hex !== "string" || hex.length !== 32 || !/^[0-9a-fA-F]{32}$/.test(hex)) {
          return errorReply("bad-entry-reg", "invalid 16-byte hex value for AArch64 vector register " + name);
        }
        const base = idx * 4;
        for (let w = 0; w < 4; w++) {
          const b0 = Number.parseInt(hex.slice(w * 8, w * 8 + 2), 16);
          const b1 = Number.parseInt(hex.slice(w * 8 + 2, w * 8 + 4), 16);
          const b2 = Number.parseInt(hex.slice(w * 8 + 4, w * 8 + 6), 16);
          const b3 = Number.parseInt(hex.slice(w * 8 + 6, w * 8 + 8), 16);
          cpu.v[base + w] = (b0 | (b1 << 8) | (b2 << 16) | (b3 << 24)) >>> 0;
        }
      }
    }
  }
  cpu.setRegAddr(30, RETURN_SENTINEL, false);
  cpu.setRegAddr(31, entrySp, true);
  cpu.setPc(codeBase);

  const trace: TraceStep[] = [];
  const hwHits: GuestHwHit[] = [];
  let hwHitsTruncated: boolean = false;
  const peekSpecs: readonly GuestDebugPeek[] = opts.peeks ?? [];
  const stackWordsReq: number = opts.stackWords !== undefined ? Math.max(0, Math.trunc(opts.stackWords)) : 0;
  const peeksOut: GuestDebugPeekResult[] = [];
  const stackWordsOut: string[] = [];
  let peeksCaptured: boolean = false;
  let stackWordsCaptured: boolean = false;
  const capturePeeksAndStack = (atReturn: boolean): void => {
    if (!peeksCaptured && peekSpecs.length > 0) {
      peeksCaptured = true;
      for (let i = 0; i < peekSpecs.length; i++) {
        const p = peekSpecs[i] as GuestDebugPeek;
        peeksOut.push({
          addr: formatAddr(p.addr),
          requested: p.len,
          bytesHex: mem.peekHex(p.addr, p.len),
        });
      }
    }
    if (!stackWordsCaptured && stackWordsReq > 0) {
      stackWordsCaptured = true;
      const curSp: number = cpu.getRegAddr(31, true);
      let readSp: number = curSp;
      let count: number = stackWordsReq;
      if (atReturn && curSp === stackEnd) {
        const maxWords: number = Math.floor(stackSize / 8);
        if (count > maxWords) count = maxWords;
        readSp = stackEnd - count * 8;
      }
      const words: string[] = mem.peekU64Words(readSp, count);
      for (let i = 0; i < words.length; i++) stackWordsOut.push(words[i] as string);
    }
  };
  const stepCap: number = opts.trace
    ? (opts.maxSteps > MAX_TRACE_STEPS ? MAX_TRACE_STEPS : (opts.maxSteps < 0 ? 0 : opts.maxSteps))
    : 0;
  const startMs: number = Date.now();
  const wallDeadlineMs: number = startMs + opts.limits.timeoutMs;
  const hasCpuLimit: boolean = opts.limits.cpuMs > 0 && opts.limits.cpuMs < opts.limits.timeoutMs;
  const cpuDeadlineMs: number = hasCpuLimit ? startMs + opts.limits.cpuMs : wallDeadlineMs;
  const deadlineMs: number = cpuDeadlineMs < wallDeadlineMs ? cpuDeadlineMs : wallDeadlineMs;

  let sysEnv: Arm64SyscallEnv | null = null;
  let declaredSyscallNames: string[] = ["read", "write", "exit_group", "rt_sigreturn"];
  if (opts.leafSyscalls !== undefined && opts.leafSyscalls.length > 0) {
    // Match native/guest-exec.c (`declare_leaf_case_syscalls`): keep the baseline leaf set
    // (`read`, `write`, `exit_group`, `rt_sigreturn`) and add the case's declared syscalls.
    const combined = [...declaredSyscallNames, ...opts.leafSyscalls];
    const parsedSys = parseDeclaredArm64Syscalls(combined.join(","));
    if (!parsedSys.ok) {
      return errorReply(parsedSys.error, parsedSys.detail);
    }
    declaredSyscallNames = parsedSys.names;
    sysEnv = new Arm64SyscallEnv(
      parsedSys.numbers,
      opts.stdin,
      opts.limits.stdoutCap,
      opts.limits.stderrCap,
      opts.fixtureDir ?? null,
      null,
    );
    sysEnv.wallDeadlineMs = wallDeadlineMs;
  }

  let totalSteps: number = 0;
  let outcome: GuestRun["outcome"] = "returned";
  let ok: boolean = true;
  let exit: number = 0;
  let sig: number | null = null;
  let sigName: string | null = null;
  let fault: GuestFault | null = null;
  const cov: Arm64CoverageSink | null = opts.coverage ?? null;
  if (cov !== null) {
    cov.onEntry(0);
  }

  try {
  while (true) {
    const pc: number = cpu.getPc();
    if (pc === RETURN_SENTINEL && cpu.lastInsnWasRet) {
      capturePeeksAndStack(true);
      outcome = "returned";
      ok = true;
      exit = 0;
      break;
    }

    // Check execute breakpoints before the instruction runs.
    if (execBreaks.length > 0) {
      for (let i = 0; i < execBreaks.length; i++) {
        const br = execBreaks[i] as ArmedExecBreak;
        if (br.addr === pc) {
          const slotRec = hwSlots[br.slot] as GuestHwSlot;
          slotRec.hits += 1;
          if (hwHits.length < MAX_HW_HITS) {
            hwHits.push({
              slot: br.slot,
              kind: "execute",
              hit: slotRec.hits,
              rip: formatAddr(pc),
              addr: formatAddr(br.addr),
              offset: br.offset,
              dr6: "0x0",
            });
          } else {
            hwHitsTruncated = true;
          }
          capturePeeksAndStack(false);
        }
      }
    }

    if (opts.trace) {
      if (trace.length >= stepCap) {
        capturePeeksAndStack(false);
        outcome = "step-limit";
        ok = false;
        exit = 128 + SIGKILL;
        sig = SIGKILL;
        sigName = signalName(SIGKILL);
        break;
      }
      const off: number = pc >= codeBase && pc < codeBase + opts.code.length ? pc - codeBase : -1;
      trace.push(cpu.snapshotTraceStep(off));
    }

    const st: number = stepCpu(cpu, mem);
    totalSteps += 1;
    if (cov !== null && (st === STEP_OK || st === STEP_SVC)) {
      if (pc >= codeBase && pc < codeBase + opts.code.length) {
        const execOff: number = pc - codeBase;
        cov.onInsn(execOff);
        if (cpu.lastBranchDecision >= 0) {
          cov.onBranch(execOff, cpu.lastBranchDecision === 1);
        }
      }
      if (cpu.lastCallTarget >= codeBase && cpu.lastCallTarget < codeBase + opts.code.length) {
        cov.onEntry(cpu.lastCallTarget - codeBase);
      }
    }

    // Drain any watchpoint hits triggered by this instruction (reported at post-instruction PC).
    if (mem.pendingWatches.length > 0) {
      const postPc: number = cpu.getPc();
      const postOff: number | null =
        postPc >= codeBase && postPc < codeBase + opts.code.length ? postPc - codeBase : null;
      for (let i = 0; i < mem.pendingWatches.length; i++) {
        const trig = mem.pendingWatches[i] as { slot: number; addr: number };
        const slotRec = hwSlots[trig.slot] as GuestHwSlot;
        slotRec.hits += 1;
        if (hwHits.length < MAX_HW_HITS) {
          hwHits.push({
            slot: trig.slot,
            kind: slotRec.kind,
            hit: slotRec.hits,
            rip: formatAddr(postPc),
            addr: formatAddr(trig.addr),
            offset: postOff,
            dr6: "0x0",
          });
        } else {
          hwHitsTruncated = true;
        }
      }
      capturePeeksAndStack(false);
      mem.pendingWatches.length = 0;
    }

    if (st === STEP_OK) {
      if ((totalSteps & TIMEOUT_CHECK_MASK) === 0) {
        const nowMs: number = Date.now();
        if (nowMs >= deadlineMs) {
          if (hasCpuLimit && nowMs < wallDeadlineMs) {
            outcome = "cpu-limit";
            ok = false;
            exit = 128 + SIGXCPU;
            sig = SIGXCPU;
            sigName = signalName(SIGXCPU);
          } else {
            outcome = "timeout";
            ok = false;
            exit = 128 + SIGKILL;
            sig = SIGKILL;
            sigName = signalName(SIGKILL);
          }
          break;
        }
      }
      continue;
    }

    const faultOff: number | null = pc >= codeBase && pc < codeBase + opts.code.length ? pc - codeBase : null;
    if (st === STEP_SVC) {
      if (sysEnv !== null) {
        const preSysNow: number = Date.now();
        if (preSysNow + sysEnv.blockedMs >= wallDeadlineMs || preSysNow >= deadlineMs) {
          outcome = hasCpuLimit && preSysNow + sysEnv.blockedMs < wallDeadlineMs ? "cpu-limit" : "timeout";
          ok = false;
          sig = outcome === "cpu-limit" ? SIGXCPU : SIGKILL;
          sigName = signalName(sig);
          exit = 128 + sig;
          break;
        }
        const sysRes: number = sysEnv.handleSyscall(cpu, mem);
        if (sysRes === SYS_RESULT_TIMEOUT) {
          outcome = "timeout";
          ok = false;
          sig = SIGKILL;
          sigName = signalName(SIGKILL);
          exit = 128 + SIGKILL;
          break;
        }
        const postSysNow: number = Date.now();
        if (mem.timedOut || postSysNow + sysEnv.blockedMs >= wallDeadlineMs || postSysNow >= deadlineMs) {
          if (hasCpuLimit && postSysNow + sysEnv.blockedMs < wallDeadlineMs) {
            outcome = "cpu-limit";
            ok = false;
            sig = SIGXCPU;
            sigName = signalName(SIGXCPU);
            exit = 128 + SIGXCPU;
          } else {
            outcome = "timeout";
            ok = false;
            sig = SIGKILL;
            sigName = signalName(SIGKILL);
            exit = 128 + SIGKILL;
          }
          break;
        }
        if (sysRes === SYS_RESULT_EXIT) {
          capturePeeksAndStack(false);
          outcome = "exited";
          ok = true;
          exit = sysEnv.exitCode;
          break;
        }
        if (sysRes === SYS_RESULT_SIGNAL) {
          capturePeeksAndStack(false);
          const kSig: number = sysEnv.killedSignal ?? SIGKILL;
          outcome = "fault";
          ok = false;
          sig = kSig;
          sigName = signalName(kSig);
          exit = 128 + kSig;
          fault = makeFault(cpu, mem, kSig, 0, pc, faultOff);
          break;
        }
        if (sysRes === SYS_RESULT_SECCOMP) {
          capturePeeksAndStack(false);
          outcome = "seccomp";
          ok = false;
          sig = SIGSYS;
          sigName = signalName(SIGSYS);
          exit = 128 + SIGSYS;
          fault = makeFault(cpu, mem, SIGSYS, 1, pc, faultOff);
          break;
        }
        continue;
      }
      capturePeeksAndStack(false);
      outcome = "seccomp";
      ok = false;
      sig = SIGSYS;
      sigName = signalName(SIGSYS);
      exit = 128 + SIGSYS;
      fault = makeFault(cpu, mem, SIGSYS, 1, pc, faultOff);
      break;
    }
    if (st === STEP_BRK) {
      capturePeeksAndStack(false);
      outcome = "trap";
      ok = false;
      sig = SIGTRAP;
      sigName = signalName(SIGTRAP);
      exit = 128 + SIGTRAP;
      fault = makeFault(cpu, mem, SIGTRAP, 1, pc, faultOff);
      break;
    }
    if (st === STEP_ILL) {
      capturePeeksAndStack(false);
      outcome = "fault";
      ok = false;
      sig = SIGILL;
      sigName = signalName(SIGILL);
      exit = 128 + SIGILL;
      fault = makeFault(cpu, mem, SIGILL, 1, pc, faultOff);
      break;
    }
    // STEP_FAULT
    capturePeeksAndStack(false);
    outcome = "fault";
    ok = false;
    sig = cpu.faultSignal;
    sigName = signalName(cpu.faultSignal);
    exit = 128 + cpu.faultSignal;
    fault = makeFault(cpu, mem, cpu.faultSignal, cpu.faultCode, cpu.faultAddr, faultOff);
    break;
  }
  } finally {
    if (sysEnv !== null) sysEnv.closeAll();
  }

  let x0Lo: number = cpu.xLo[0] as number;
  let x0Hi: number = cpu.xHi[0] as number;
  if (outcome === "returned" && abi0RetOff >= 0) {
    const lo = mem.readU32(entrySp + abi0RetOff);
    const hi = mem.readU32(entrySp + abi0RetOff + 4);
    if (lo !== null && hi !== null) {
      x0Lo = lo;
      x0Hi = hi;
    }
  }
  if (!peeksCaptured && peekSpecs.length > 0) {
    for (let i = 0; i < peekSpecs.length; i++) {
      const p = peekSpecs[i] as GuestDebugPeek;
      peeksOut.push({ addr: formatAddr(p.addr), requested: p.len, bytesHex: "" });
    }
  }
  const limitsEcho: GuestLimitsEcho = {
    timeoutMs: opts.limits.timeoutMs,
    cpuMs: opts.limits.cpuMs,
    rssBytes: opts.limits.rssBytes,
    stdoutCap: opts.limits.stdoutCap,
    stderrCap: opts.limits.stderrCap,
    maxCodeBytes: LEAF_MAX_CODE,
    maxInputBytes: LEAF_MAX_INPUT,
    stackBytes: stackSize,
  };

  const run: GuestRun = {
    ok,
    outcome,
    result: outcome === "returned" ? formatHex64(x0Lo, x0Hi) : "0x0",
    resultDec: outcome === "returned" ? i64ToDecimal(x0Lo, x0Hi) : "0",
    exit,
    stdout: sysEnv !== null ? sysEnv.getStdoutHex() : "",
    stderr: sysEnv !== null ? sysEnv.getStderrHex() : "",
    stdoutTruncated: sysEnv !== null ? sysEnv.stdoutTruncated : false,
    stderrTruncated: sysEnv !== null ? sysEnv.stderrTruncated : false,
    signal: sig,
    signalName: sigName,
    fault,
    mode: "leaf",
    entry: "0x0",
    argv: [],
    syscalls: { declared: declaredSyscallNames },
    fixture: opts.fixtureDir !== undefined && opts.fixtureDir !== null ? { path: "/fixture", readOnly: true, mounted: true } : null,
    output: null,
    regions: mem.regions,
    hwBreakpoints: hwSlots.length,
    hwSlots,
    hwHits,
    hwHitsTruncated,
    peeks: peeksOut,
    stackWords: stackWordsOut,
    isolation: {
      seccomp: true,
      namespaces: false,
      required: opts.requireNamespaces,
      root: true,
      fs: true,
    },
    addresses: {
      code: formatAddr(codeBase),
      input: formatAddr(inputAddr),
      stackTop: formatAddr(entrySp),
    },
    limits: limitsEcho,
    steps: opts.trace ? trace.length : 0,
    trace,
    wallUs: Math.max(0, nowUs() - startUs),
  };
  if (outcome === "returned") {
    const finalRegs = cpu.snapshotRegisters();
    finalRegs["x0"] = formatHex64(x0Lo, x0Hi);
    run.registers = finalRegs;
  }
  if (opts.readVecs === true && outcome === "returned") {
    const vectors: string[] = [];
    for (let vi = 0; vi < 32; vi++) {
      let hex = "";
      const base = vi * 4;
      for (let w = 0; w < 4; w++) {
        const word = (cpu.v[base + w] as number) >>> 0;
        for (let b = 0; b < 4; b++) {
          const byte = (word >>> (b * 8)) & 0xff;
          hex += (byte < 16 ? "0" : "") + byte.toString(16);
        }
      }
      vectors.push(hex);
    }
    run.vectors = vectors;
  }

  let inputAfter: Uint8Array | null = null;
  if (opts.dumpInput === true && outcome === "returned") {
    const out = new Uint8Array(opts.stdin.length);
    for (let i = 0; i < opts.stdin.length; i++) {
      const b = mem.readU8(inputAddr + i);
      out[i] = b !== null ? b : 0;
    }
    inputAfter = out;
  }

  return { run, error: "", detail: "", verified: opts.verified, inputAfter };
}

type ElfSegment = {
  fileOffset: number;
  vaddr: number;
  fileSize: number;
  memSize: number;
  flags: number;
  perms: number;
  mapBase: number;
  mapSize: number;
  mapFileOffset: number;
};

/** Runs one whole static Linux AArch64 ELF64 program in the pure-TypeScript emulator. */
export function runArm64ElfEmu(opts: EmuElfOptions): EmuReply {
  const startUs: number = nowUs();
  const elf: Uint8Array = opts.elf;
  if (elf.length < 64) {
    return errorReply("elf-header", "ELF image is shorter than 64 bytes");
  }
  if (elf[0] !== 0x7f || elf[1] !== 0x45 || elf[2] !== 0x4c || elf[3] !== 0x46) {
    return errorReply("elf-magic", "not an ELF image");
  }
  if (elf[4] !== 2 || elf[5] !== 1) {
    return errorReply("elf-class", "not a little-endian ELF64 image");
  }
  const eType: number = readU16Le(elf, 16);
  if (eType !== 2 && eType !== 3) {
    return errorReply("elf-type", "ELF image must be ET_EXEC or static PIE ET_DYN");
  }
  const eMachine: number = readU16Le(elf, 18);
  if (eMachine !== AARCH64_ARCH.elfMachine) {
    return errorReply("elf-machine", "expected EM_AARCH64 (183), got " + String(eMachine));
  }
  if (elf.length > opts.maxCode) {
    return errorReply("code-too-large", "ELF image exceeds --max-code");
  }
  if (opts.stdin.length > opts.maxInput) {
    return errorReply("input-too-large", "stdin exceeds --max-input");
  }

  const rawEntry: number | null = readU64Le(elf, 24);
  const phoff: number | null = readU64Le(elf, 32);
  const phentsize: number = readU16Le(elf, 54);
  const phnum: number = readU16Le(elf, 56);
  if (rawEntry === null || phoff === null || phentsize < 56 || phnum === 0 || phnum > 64) {
    return errorReply("elf-phdr", "invalid program header table");
  }
  if (phoff + phnum * phentsize > elf.length) {
    return errorReply("elf-phdr", "program header table runs past EOF");
  }

  const declared = parseDeclaredArm64Syscalls(opts.allowSyscalls);
  if (!declared.ok) {
    return errorReply(declared.error, declared.detail);
  }

  if (opts.fixtureDir !== null) {
    if (!existsSync(opts.fixtureDir) || !statSync(opts.fixtureDir).isDirectory()) {
      return errorReply("fixture-unreadable", opts.fixtureDir);
    }
  }
  const outputDir: string | null = opts.outputDir ?? null;
  if (outputDir !== null) {
    if (!existsSync(outputDir) || !statSync(outputDir).isDirectory()) {
      return errorReply("output-unreadable", outputDir);
    }
  }

  const loadBias: number = eType === 3 ? PIE_LOAD_BASE : 0;
  const entryVa: number = rawEntry + loadBias;
  const segments: ElfSegment[] = [];

  for (let i = 0; i < phnum; i++) {
    const at: number = phoff + i * phentsize;
    const pType: number = readU32Le(elf, at);
    if (pType === 3) {
      return errorReply("elf-dynamic", "PT_INTERP is not allowed; image must be static");
    }
    if (pType === 2) {
      return errorReply("elf-dynamic", "PT_DYNAMIC is not allowed; image must be static");
    }
    if (pType !== 1) continue; // PT_LOAD
    const pFlags: number = readU32Le(elf, at + 4);
    const pOffset: number | null = readU64Le(elf, at + 8);
    const pVaddr: number | null = readU64Le(elf, at + 16);
    const pFilesz: number | null = readU64Le(elf, at + 32);
    const pMemsz: number | null = readU64Le(elf, at + 40);
    if (pOffset === null || pVaddr === null || pFilesz === null || pMemsz === null) {
      return errorReply("elf-segment", "segment field overflows safe integer range");
    }
    if (pFilesz > pMemsz || pOffset + pFilesz > elf.length) {
      return errorReply("elf-segment", "PT_LOAD segment runs past EOF or filesz > memsz");
    }
    if ((pFlags & 2) !== 0 && (pFlags & 1) !== 0) {
      return errorReply("elf-wx", "PT_LOAD segment is both writable and executable");
    }
    if (pMemsz === 0) continue;
    const vaddr: number = pVaddr + loadBias;
    const pageDelta: number = vaddr & (EMU_PAGE_SIZE - 1);
    const mapBase: number = vaddr - pageDelta;
    const mapSize: number = Math.ceil((pageDelta + pMemsz) / EMU_PAGE_SIZE) * EMU_PAGE_SIZE;
    const mapFileOffset: number = pOffset >= pageDelta ? pOffset - pageDelta : pOffset;
    let perms: number = PERM_NONE;
    if ((pFlags & 4) !== 0) perms |= PERM_R;
    if ((pFlags & 2) !== 0) perms |= PERM_W;
    if ((pFlags & 1) !== 0) perms |= PERM_X;
    segments.push({
      fileOffset: pOffset,
      vaddr,
      fileSize: pFilesz,
      memSize: pMemsz,
      flags: pFlags,
      perms,
      mapBase,
      mapSize,
      mapFileOffset,
    });
  }

  if (segments.length === 0) {
    return errorReply("elf-segment", "ELF image has no PT_LOAD segments");
  }

  // Reject overlapping PT_LOAD virtual mappings or segments exceeding safe bounds.
  for (let i = 0; i < segments.length; i++) {
    const a = segments[i] as ElfSegment;
    if (a.mapBase < 0 || a.mapSize <= 0 || !Number.isSafeInteger(a.mapBase + a.mapSize)) {
      return errorReply("elf-segment", "PT_LOAD segment virtual address overflows");
    }
    for (let j = i + 1; j < segments.length; j++) {
      const b = segments[j] as ElfSegment;
      if (a.mapBase < b.mapBase + b.mapSize && b.mapBase < a.mapBase + a.mapSize) {
        return errorReply("elf-segment", "PT_LOAD segments overlap in virtual address space");
      }
    }
  }

  // Verify entry point sits inside an executable PT_LOAD segment.
  let entryMapped: boolean = false;
  for (let i = 0; i < segments.length; i++) {
    const s = segments[i] as ElfSegment;
    if ((s.perms & PERM_X) !== 0 && entryVa >= s.vaddr && entryVa < s.vaddr + s.memSize) {
      entryMapped = true;
      break;
    }
  }
  if (!entryMapped) {
    return errorReply("elf-entry", "entry point is outside executable PT_LOAD segments");
  }

  const breakOffsets: readonly number[] = opts.breakOffsets ?? [];
  const watchpoints: readonly EmuWatchpoint[] = opts.watchpoints ?? [];
  const hwSlots: GuestHwSlot[] = [];
  const execBreaks: ArmedExecBreak[] = [];

  for (let i = 0; i < breakOffsets.length; i++) {
    const off: number = breakOffsets[i] as number;
    let foundVa: number = -1;
    for (let s = 0; s < segments.length; s++) {
      const seg = segments[s] as ElfSegment;
      if ((seg.perms & PERM_X) !== 0 && off >= seg.fileOffset && off < seg.fileOffset + seg.fileSize) {
        foundVa = seg.vaddr + (off - seg.fileOffset);
        break;
      }
    }
    if (foundVa < 0) {
      return errorReply("break-offset-outside-code", "offset " + String(off) + " is not in an executable segment");
    }
    const slot: number = hwSlots.length;
    hwSlots.push({ slot, kind: "execute", addr: formatAddr(foundVa), len: 4, offset: off, hits: 0 });
    execBreaks.push({ slot, addr: foundVa, offset: off });
  }

  const mem = new EmuMemory(opts.limits.rssBytes);

  // Map every PT_LOAD segment and load its bytes.
  type EmuCanarySlot = {
    readonly addr: number;
    readonly len: number;
    readonly side: "underflow" | "overflow";
    readonly expected: Uint8Array;
    readonly expOff: number;
  };
  const canaryHead: Uint8Array | null = opts.canaryHead ?? null;
  const canaryTail: Uint8Array | null = opts.canaryTail ?? null;
  const canaryLen: number =
    canaryHead !== null && canaryTail !== null && canaryHead.length === canaryTail.length && canaryHead.length > 0
      ? canaryHead.length
      : 0;
  const canarySlots: EmuCanarySlot[] = [];

  let highestSegEnd: number = 0;
  for (let i = 0; i < segments.length; i++) {
    const seg = segments[i] as ElfSegment;
    if (!mem.mapPages(seg.mapBase, seg.mapSize, seg.perms, true)) {
      return errorReply("rss-limit-exceeded", "ELF segments exceed --rss-bytes");
    }
    if (seg.fileSize > 0) {
      mem.loadBytes(seg.vaddr, elf, seg.fileOffset, seg.fileSize);
    }
    if (canaryLen > 0 && (seg.perms & PERM_W) !== 0 && (seg.perms & PERM_X) === 0) {
      const pageDelta: number = seg.vaddr - seg.mapBase;
      if (pageDelta > 0) {
        const headLen: number = canaryLen < pageDelta ? canaryLen : pageDelta;
        const expOff: number = canaryLen - headLen;
        const addr: number = seg.vaddr - headLen;
        mem.loadBytes(addr, canaryHead!, expOff, headLen);
        canarySlots.push({ addr, len: headLen, side: "underflow", expected: canaryHead!, expOff });
      }
      const declaredEnd: number = seg.vaddr + seg.memSize;
      const mappedEnd: number = seg.mapBase + seg.mapSize;
      if (declaredEnd < mappedEnd) {
        const slack: number = mappedEnd - declaredEnd;
        const tailLen: number = canaryLen < slack ? canaryLen : slack;
        mem.loadBytes(declaredEnd, canaryTail!, 0, tailLen);
        canarySlots.push({ addr: declaredEnd, len: tailLen, side: "overflow", expected: canaryTail!, expOff: 0 });
      }
    }
    const name: string =
      (seg.perms & PERM_X) !== 0 ? "text" : ((seg.perms & PERM_W) !== 0 ? "data" : "rodata");
    mem.addRegionRecord(name, seg.perms, seg.mapBase, seg.mapSize, seg.mapFileOffset);
    if (seg.mapBase + seg.mapSize > highestSegEnd) {
      highestSegEnd = seg.mapBase + seg.mapSize;
    }
  }

  // Place brk above segments if segments collide with default brkBase.
  if (highestSegEnd + EMU_PAGE_SIZE > mem.brkBase) {
    mem.brkBase = Math.ceil((highestSegEnd + 2 * EMU_PAGE_SIZE) / EMU_PAGE_SIZE) * EMU_PAGE_SIZE;
    mem.brkCurrent = mem.brkBase;
    mem.brkLimit = mem.brkBase + 64 * 1024 * 1024;
  }

  // Map segment-guard pages immediately before and after each segment when unmapped.
  for (let i = 0; i < segments.length; i++) {
    const seg = segments[i] as ElfSegment;
    if (seg.mapBase >= 2 * EMU_PAGE_SIZE) {
      const before: number = seg.mapBase - EMU_PAGE_SIZE;
      if (!mem.hasPage(Math.floor(before / EMU_PAGE_SIZE))) {
        mem.mapPages(before, EMU_PAGE_SIZE, PERM_NONE, false);
        mem.addRegionRecord("segment-guard", PERM_NONE, before, EMU_PAGE_SIZE, null);
      }
    }
    const after: number = seg.mapBase + seg.mapSize;
    if (!mem.hasPage(Math.floor(after / EMU_PAGE_SIZE))) {
      mem.mapPages(after, EMU_PAGE_SIZE, PERM_NONE, false);
      mem.addRegionRecord("segment-guard", PERM_NONE, after, EMU_PAGE_SIZE, null);
    }
  }

  // Choose stack base that doesn't collide with any segment.
  const stackSize: number = roundPage(opts.stackBytes);
  let stackBase: number = STACK_BASE;
  for (let i = 0; i < segments.length; i++) {
    const seg = segments[i] as ElfSegment;
    if (stackBase - EMU_PAGE_SIZE < seg.mapBase + seg.mapSize && stackBase + stackSize > seg.mapBase) {
      stackBase = 0x70000000;
      break;
    }
  }
  mem.mapPages(stackBase - EMU_PAGE_SIZE, EMU_PAGE_SIZE, PERM_NONE, false);
  mem.addRegionRecord("stack-guard", PERM_NONE, stackBase - EMU_PAGE_SIZE, EMU_PAGE_SIZE, null);
  if (!mem.mapPages(stackBase, stackSize, PERM_R | PERM_W, true)) {
    return errorReply("rss-limit-exceeded", "stack exceeds --rss-bytes");
  }
  mem.addRegionRecord("stack", PERM_R | PERM_W, stackBase, stackSize, null);

  for (let i = 0; i < watchpoints.length; i++) {
    const w = watchpoints[i] as EmuWatchpoint;
    const slot: number = hwSlots.length;
    const onRead: boolean = w.access === "rw" || w.access === "r";
    const kind: string = onRead ? "read-write" : "write";
    hwSlots.push({ slot, kind, addr: formatAddr(w.addr), len: w.len, offset: null, hits: 0 });
    mem.watchSlots.push({ slot, addr: w.addr, len: w.len, onRead });
  }

  // Populate initial Linux ELF stack: strings at top, then 16-byte-aligned [argc, argv..., 0, envp=0, auxv...].
  const fullArgv: string[] = ["image", ...opts.argv];
  if (fullArgv.length > 256) {
    return errorReply("argv-too-large", "too many argv entries");
  }
  const enc = new TextEncoder();
  const nulByte = new Uint8Array(1);
  let sp: number = stackBase + stackSize;
  const argAddrs: number[] = [];
  for (let i = fullArgv.length - 1; i >= 0; i--) {
    const bytes: Uint8Array = enc.encode(fullArgv[i] as string);
    sp -= bytes.length + 1;
    if (sp < stackBase) {
      return errorReply("argv-too-large", "argv strings exceed guest stack size");
    }
    mem.loadBytes(sp, bytes, 0, bytes.length);
    mem.loadBytes(sp + bytes.length, nulByte, 0, 1);
    argAddrs.push(sp);
  }
  argAddrs.reverse();

  // Entries on stack (each 8 bytes): argc + argv[0..n-1] + NULL + envp NULL + AT_PAGESZ(6, 4096) + AT_NULL(0, 0)
  const wordsCount: number = 1 + fullArgv.length + 1 + 1 + 4;
  sp = Math.floor((sp - wordsCount * 8) / 16) * 16;
  if (sp < stackBase) {
    return errorReply("argv-too-large", "argv vector exceeds guest stack size");
  }
  const writeStackU64 = (addr: number, val: number): void => {
    const lo: number = val >>> 0;
    const hi: number = Math.floor(val / 4294967296) >>> 0;
    const raw = new Uint8Array(8);
    raw[0] = lo & 0xff; raw[1] = (lo >>> 8) & 0xff; raw[2] = (lo >>> 16) & 0xff; raw[3] = (lo >>> 24) & 0xff;
    raw[4] = hi & 0xff; raw[5] = (hi >>> 8) & 0xff; raw[6] = (hi >>> 16) & 0xff; raw[7] = (hi >>> 24) & 0xff;
    mem.loadBytes(addr, raw, 0, 8);
  };

  let cur: number = sp;
  writeStackU64(cur, fullArgv.length); cur += 8;
  for (let i = 0; i < argAddrs.length; i++) {
    writeStackU64(cur, argAddrs[i] as number); cur += 8;
  }
  writeStackU64(cur, 0); cur += 8; // argv terminator
  writeStackU64(cur, 0); cur += 8; // envp terminator
  writeStackU64(cur, 6); cur += 8; // AT_PAGESZ
  writeStackU64(cur, EMU_PAGE_SIZE); cur += 8;
  writeStackU64(cur, 0); cur += 8; // AT_NULL
  writeStackU64(cur, 0);

  const cpu = new Arm64Cpu();
  cpu.setRegAddr(31, sp, true);
  cpu.setPc(entryVa);

  const sysEnv = new Arm64SyscallEnv(
    declared.numbers,
    opts.stdin,
    opts.limits.stdoutCap,
    opts.limits.stderrCap,
    opts.fixtureDir,
    outputDir,
  );

  const hwHits: GuestHwHit[] = [];
  let hwHitsTruncated: boolean = false;
  const startMs: number = Date.now();
  const wallDeadlineMs: number = startMs + opts.limits.timeoutMs;
  sysEnv.wallDeadlineMs = wallDeadlineMs;
  const hasCpuLimit: boolean = opts.limits.cpuMs > 0 && opts.limits.cpuMs < opts.limits.timeoutMs;
  const cpuDeadlineMs: number = hasCpuLimit ? startMs + opts.limits.cpuMs : wallDeadlineMs;
  const deadlineMs: number = cpuDeadlineMs < wallDeadlineMs ? cpuDeadlineMs : wallDeadlineMs;
  mem.deadlineMs = deadlineMs;
  let totalSteps: number = 0;
  let outcome: GuestRun["outcome"] = "exited";
  let ok: boolean = true;
  let exit: number = 0;
  let sig: number | null = null;
  let sigName: string | null = null;
  let fault: GuestFault | null = null;
  const cov: Arm64CoverageSink | null = opts.coverage ?? null;

  try {
    if (cov !== null) {
      const entryOff: number | null = elfOffsetOf(mem.regions, cpu.getPc());
      if (entryOff !== null) {
        cov.onEntry(entryOff);
      }
    }
    while (true) {
      const pc: number = cpu.getPc();

      if (execBreaks.length > 0) {
        for (let i = 0; i < execBreaks.length; i++) {
          const br = execBreaks[i] as ArmedExecBreak;
          if (br.addr === pc) {
            const slotRec = hwSlots[br.slot] as GuestHwSlot;
            slotRec.hits += 1;
            if (hwHits.length < MAX_HW_HITS) {
              hwHits.push({
                slot: br.slot,
                kind: "execute",
                hit: slotRec.hits,
                rip: formatAddr(pc),
                addr: formatAddr(br.addr),
                offset: br.offset,
                dr6: "0x0",
              });
            } else {
              hwHitsTruncated = true;
            }
          }
        }
      }

      const preWord: number = cov !== null ? mem.peekInsnWord(pc) : -1;
      const st: number = stepCpu(cpu, mem);
      totalSteps += 1;
      if (cov !== null && (st === STEP_OK || st === STEP_SVC)) {
        const execOff: number | null = elfOffsetOf(mem.regions, pc);
        if (execOff !== null) {
          let bytesMatchOriginal = false;
          if (
            mem.isVerifiedExecPageIntact(pc) &&
            preWord >= 0 &&
            execOff >= 0 &&
            execOff + 4 <= opts.elf.length
          ) {
            const origWord: number =
              (((opts.elf[execOff] as number) |
                ((opts.elf[execOff + 1] as number) << 8) |
                ((opts.elf[execOff + 2] as number) << 16) |
                ((opts.elf[execOff + 3] as number) << 24)) >>>
                0);
            bytesMatchOriginal = preWord === origWord;
          }
          if (!bytesMatchOriginal) {
            mem.execCodeTampered = true;
            if (cov.onCodeTampered !== undefined) cov.onCodeTampered();
          } else {
            cov.onInsn(execOff);
            if (cpu.lastBranchDecision >= 0) {
              cov.onBranch(execOff, cpu.lastBranchDecision === 1);
            }
          }
        }
        if (cpu.lastCallTarget >= 0 && mem.isVerifiedExecPageIntact(cpu.lastCallTarget)) {
          const callOff: number | null = elfOffsetOf(mem.regions, cpu.lastCallTarget);
          if (callOff !== null) {
            cov.onEntry(callOff);
          }
        }
      }

      if (mem.pendingWatches.length > 0) {
        const postPc: number = cpu.getPc();
        const postOff: number | null = elfOffsetOf(mem.regions, postPc);
        for (let i = 0; i < mem.pendingWatches.length; i++) {
          const trig = mem.pendingWatches[i] as { slot: number; addr: number };
          const slotRec = hwSlots[trig.slot] as GuestHwSlot;
          slotRec.hits += 1;
          if (hwHits.length < MAX_HW_HITS) {
            hwHits.push({
              slot: trig.slot,
              kind: slotRec.kind,
              hit: slotRec.hits,
              rip: formatAddr(postPc),
              addr: formatAddr(trig.addr),
              offset: postOff,
              dr6: "0x0",
            });
          } else {
            hwHitsTruncated = true;
          }
        }
        mem.pendingWatches.length = 0;
      }

      if (st === STEP_OK) {
        if ((totalSteps & TIMEOUT_CHECK_MASK) === 0) {
          const nowMs: number = Date.now();
          if (nowMs + sysEnv.blockedMs >= wallDeadlineMs || nowMs >= deadlineMs) {
            if (hasCpuLimit && nowMs + sysEnv.blockedMs < wallDeadlineMs) {
              outcome = "cpu-limit";
              ok = false;
              sig = SIGXCPU;
              sigName = signalName(SIGXCPU);
              exit = 128 + SIGXCPU;
            } else {
              outcome = "timeout";
              ok = false;
              sig = SIGKILL;
              sigName = signalName(SIGKILL);
              exit = 128 + SIGKILL;
            }
            break;
          }
        }
        continue;
      }

      if (st === STEP_SVC) {
        const preSysNow: number = Date.now();
        if (preSysNow + sysEnv.blockedMs >= wallDeadlineMs || preSysNow >= deadlineMs) {
          if (hasCpuLimit && preSysNow + sysEnv.blockedMs < wallDeadlineMs) {
            outcome = "cpu-limit";
            ok = false;
            sig = SIGXCPU;
            sigName = signalName(SIGXCPU);
            exit = 128 + SIGXCPU;
          } else {
            outcome = "timeout";
            ok = false;
            sig = SIGKILL;
            sigName = signalName(SIGKILL);
            exit = 128 + SIGKILL;
          }
          break;
        }
        const sysRes: number = sysEnv.handleSyscall(cpu, mem);
        if (sysRes === SYS_RESULT_TIMEOUT) {
          outcome = "timeout";
          ok = false;
          sig = SIGKILL;
          sigName = signalName(SIGKILL);
          exit = 128 + SIGKILL;
          break;
        }
        const postSysNow: number = Date.now();
        if (mem.timedOut || postSysNow + sysEnv.blockedMs >= wallDeadlineMs || postSysNow >= deadlineMs) {
          if (hasCpuLimit && postSysNow + sysEnv.blockedMs < wallDeadlineMs) {
            outcome = "cpu-limit";
            ok = false;
            sig = SIGXCPU;
            sigName = signalName(SIGXCPU);
            exit = 128 + SIGXCPU;
          } else {
            outcome = "timeout";
            ok = false;
            sig = SIGKILL;
            sigName = signalName(SIGKILL);
            exit = 128 + SIGKILL;
          }
          break;
        }
        if (sysRes === SYS_RESULT_EXIT) {
          outcome = "exited";
          ok = true;
          exit = sysEnv.exitCode;
          break;
        }
        if (sysRes === SYS_RESULT_SIGNAL) {
          const kSig: number = sysEnv.killedSignal ?? SIGKILL;
          outcome = "fault";
          ok = false;
          sig = kSig;
          sigName = signalName(kSig);
          exit = 128 + kSig;
          cpu.setPc(pc);
          fault = makeFault(cpu, mem, kSig, 0, pc, elfOffsetOf(mem.regions, pc));
          break;
        }
        if (sysRes === SYS_RESULT_SECCOMP) {
          outcome = "seccomp";
          ok = false;
          sig = SIGSYS;
          sigName = signalName(SIGSYS);
          exit = 128 + SIGSYS;
          cpu.setPc(pc);
          fault = makeFault(cpu, mem, SIGSYS, 1, pc, elfOffsetOf(mem.regions, pc));
          break;
        }
        continue;
      }

      const faultOff: number | null = elfOffsetOf(mem.regions, pc);
      if (st === STEP_BRK) {
        outcome = "trap";
        ok = false;
        sig = SIGTRAP;
        sigName = signalName(SIGTRAP);
        exit = 128 + SIGTRAP;
        fault = makeFault(cpu, mem, SIGTRAP, 1, pc, faultOff);
        break;
      }
      if (st === STEP_ILL) {
        outcome = "fault";
        ok = false;
        sig = SIGILL;
        sigName = signalName(SIGILL);
        exit = 128 + SIGILL;
        fault = makeFault(cpu, mem, SIGILL, 1, pc, faultOff);
        break;
      }
      outcome = "fault";
      ok = false;
      sig = cpu.faultSignal;
      sigName = signalName(cpu.faultSignal);
      exit = 128 + cpu.faultSignal;
      fault = makeFault(cpu, mem, cpu.faultSignal, cpu.faultCode, cpu.faultAddr, faultOff);
      break;
    }
  } finally {
    sysEnv.closeAll();
  }

  const fixture: GuestFixture | null =
    opts.fixtureDir === null ? null : { path: "/fixture", readOnly: true, mounted: true };
  const output: GuestFixture | null =
    outputDir === null ? null : { path: "/output", readOnly: false, mounted: true };

  const limitsEcho: GuestLimitsEcho = {
    timeoutMs: opts.limits.timeoutMs,
    cpuMs: opts.limits.cpuMs,
    rssBytes: opts.limits.rssBytes,
    stdoutCap: opts.limits.stdoutCap,
    stderrCap: opts.limits.stderrCap,
    maxCodeBytes: opts.maxCode,
    maxInputBytes: opts.maxInput,
    stackBytes: stackSize,
  };

  const run: GuestRun = {
    ok,
    outcome,
    result: "0x0",
    resultDec: "0",
    exit,
    stdout: sysEnv.getStdoutHex(),
    stderr: sysEnv.getStderrHex(),
    stdoutTruncated: sysEnv.stdoutTruncated,
    stderrTruncated: sysEnv.stderrTruncated,
    signal: sig,
    signalName: sigName,
    fault,
    mode: "elf",
    entry: formatAddr(entryVa),
    argv: fullArgv,
    syscalls: { declared: declared.names },
    fixture,
    output,
    regions: mem.regions,
    hwBreakpoints: hwSlots.length,
    hwSlots,
    hwHits,
    hwHitsTruncated,
    isolation: {
      seccomp: true,
      namespaces: false,
      required: opts.requireNamespaces,
      root: true,
      fs: true,
    },
    addresses: {
      code: "0x0",
      input: "0x0",
      stackTop: formatAddr(stackBase + stackSize),
    },
    limits: limitsEcho,
    steps: 0,
    trace: [],
    wallUs: Math.max(0, nowUs() - startUs),
  };

  if (canarySlots.length > 0) {
    let hasUnderflow = false;
    let hasOverflow = false;
    let firstByteOffset = 0;
    let firstExpected = 0;
    let firstActual = 0;
    let recordedFirst = false;
    for (let s = 0; s < canarySlots.length; s++) {
      const slot = canarySlots[s]!;
      for (let b = 0; b < slot.len; b++) {
        const actual = mem.peekByte(slot.addr + b);
        const expected = slot.expected[slot.expOff + b]!;
        if (actual !== expected) {
          if (slot.side === "underflow") hasUnderflow = true;
          else hasOverflow = true;
          if (!recordedFirst) {
            recordedFirst = true;
            firstByteOffset = b;
            firstExpected = expected;
            firstActual = actual < 0 ? 0 : actual;
          }
        }
      }
    }
    if (hasUnderflow || hasOverflow) {
      run.canaryViolation = {
        side: hasUnderflow && hasOverflow ? "both" : hasUnderflow ? "underflow" : "overflow",
        byteOffset: firstByteOffset,
        expectedByte: firstExpected,
        actualByte: firstActual,
      };
    }
  }

  if (cov !== null && mem.execCodeTampered) {
    if (cov.onCodeTampered !== undefined) cov.onCodeTampered();
    return {
      run,
      error: "cov-code-modified",
      detail: "refusing coverage after runtime modification or mprotect re-protection of executable pages",
      verified: false,
    };
  }
  return { run, error: "", detail: "", verified: false };
}
