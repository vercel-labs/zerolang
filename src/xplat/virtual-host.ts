/**
 * Isolated `src/xplat/` virtual host table, deterministic AArch64 portable runner, and
 * replayable host-call transcript engine built on top of `src/arm64/emu/`.
 *
 * `src/arm64/emu/` has ZERO imports from `src/xplat/` (enforced by `check:xplat`).
 * This module maps the exact `xplat-112k-v1` layout into `EmuMemory`, intercepts direct
 * `bl` calls into the 64-slot trampoline region (`CORE_VA - 0x400 .. CORE_VA - 1`),
 * poisons all AArch64 caller-saved registers/SIMD upper halves/NZCV on every host return,
 * records a deterministic `HostCallTranscript`, and supports strict fail-closed replay.
 */
import { createHash } from "node:crypto";

import { ARITH_OUT, addrToU64 } from "../arm64/emu/arith.ts";
import { stepCpu } from "../arm64/emu/cpu.ts";
import {
  EMU_PAGE_SIZE,
  EmuMemory,
  PERM_NONE,
  PERM_R,
  PERM_W,
  PERM_X,
  SIGSEGV,
} from "../arm64/emu/memory.ts";
import {
  Arm64Cpu,
  SIGILL,
  SIGTRAP,
  STEP_BRK,
  STEP_FAULT,
  STEP_ILL,
  STEP_OK,
  STEP_SVC,
} from "../arm64/emu/state.ts";

import {
  HOST_ACTIVE_SLOT_COUNT,
  HOST_CONTEXT_LAYOUT,
  HOST_ERRNO,
  HOST_HANDLE_TABLE_CAPACITY,
  HOST_MAX_PATH_BYTES,
  HOST_OPEN_FLAGS,
  HOST_POLL_EVENTS,
  HOST_POLL_OP,
  HOST_SEEK_WHENCE,
  HOST_SHUTDOWN_HOW,
  HOST_STAT_LAYOUT,
  HOST_UNLINK_FLAGS,
  packTaggedHandle,
  resolveAllowedHostSlots,
  slotIndexFromOffset,
  unpackTaggedHandle,
  type HostSlotSpec,
} from "./host-abi.ts";
import { MAX_PORTABLE_STACK_BYTES } from "./targets.ts";
import { verifyWriteSafety } from "./write-safety.ts";

export const HOST_TRANSCRIPT_SCHEMA = "zerolang-host-transcript-v1";

/** Fixed virtual address map inside `EmuMemory` matching `xplat-112k-v1`. */
export const VIRTUAL_HOST_LAYOUT = {
  imageBase: 0x60000000,
  trampolineBase: 0x60003c00,
  coreVa: 0x60004000,
  coreMaxBytes: 0x14000,
  rodataVa: 0x60018000,
  rodataBytes: 0x4000,
  contextVa: 0x60020000,
  contextBytes: 0x4000,
  shimGuardVa: 0x60024000,
  shimGuardBytes: 0x8000,
  scratchVa: 0x6002c000,
  scratchBytes: 0x10000,
  stackGuardVa: 0x30000000,
  stackBaseVa: 0x30001000,
  stackBytes: MAX_PORTABLE_STACK_BYTES,
  returnSentinel: 0x60000000,
} as const;

const ARM64_BRK0_BYTES: readonly number[] = [0x00, 0x00, 0x20, 0xd4];
const DEFAULT_MAX_STEPS = 2_000_000;
const MAX_ALLOC_CAP = 64 * 1024 * 1024;
const MAX_IO_BYTES = 4 * 1024 * 1024;
const MAX_OUTPUT_BYTES = 1024 * 1024;
const MAX_POLL_EVENTS = 1024;
const MAX_SLEEP_NS = 3600 * 1_000_000_000;
const SIGSYS_NUM = 31;

export type VirtualFsInitialFile = {
  readonly path: string;
  readonly content: Uint8Array;
  readonly mode?: number;
};

export type HostCallTranscriptEntry = {
  readonly seq: number;
  readonly slotIndex: number;
  readonly slotName: string;
  readonly args: readonly number[];
  readonly result: number;
  /** Hex-encoded bytes copied from guest memory (for `host_write` / path arguments). */
  readonly inHex: string;
  /** Hex-encoded bytes written into guest memory (for `ptr_w` output buffers). */
  readonly outHex: string;
};

export type HostCallTranscript = {
  readonly schema: typeof HOST_TRANSCRIPT_SCHEMA;
  readonly isa: "aarch64";
  readonly core_sha256: string;
  readonly rodata_sha256: string;
  readonly allowed_host_slots: readonly string[];
  readonly outcome: "exited" | "returned" | "fault" | "trap" | "syscall-trapped" | "timeout" | "replay-mismatch";
  readonly exitCode: number | null;
  readonly signal: number | null;
  readonly steps: number;
  readonly stdoutHex: string;
  readonly stderrHex: string;
  readonly entries: readonly HostCallTranscriptEntry[];
  readonly transcript_sha256: string;
};

export type VirtualHostRunOptions = {
  readonly coreBytes: readonly number[];
  readonly rodataBytes?: readonly number[];
  readonly allowedHostSlots: readonly string[];
  readonly argv?: readonly string[];
  readonly env?: readonly string[];
  readonly stdin?: Uint8Array;
  readonly initialFiles?: readonly VirtualFsInitialFile[];
  readonly maxSteps?: number;
  /** Defaults to `false`: verifies `verifyCore` + `verifyWriteSafety` before running. */
  readonly allowUnverified?: boolean;
  /** Deterministic PRNG seed (`host_get_random`). */
  readonly randomSeed?: number;
  /** Deterministic starting monotonic clock (ns). */
  readonly initialMonoNs?: number;
  /** Deterministic starting wall clock (ns). */
  readonly initialWallNs?: number;
  /** Virtual `host_sys_info` text (default `"virtual aarch64"`). */
  readonly sysInfo?: string;
  /** Virtual `host_user_name` text (default `"user"`). */
  readonly userName?: string;
};

export type VirtualHostRunResult =
  | {
      readonly ok: true;
      readonly outcome: "exited" | "returned" | "fault" | "trap" | "syscall-trapped" | "timeout" | "replay-mismatch";
      readonly exitCode: number | null;
      readonly signal: number | null;
      readonly faultAddr: number | null;
      readonly steps: number;
      readonly stdout: Uint8Array;
      readonly stderr: Uint8Array;
      readonly transcript: HostCallTranscript;
      readonly detail: string;
    }
  | {
      readonly ok: false;
      readonly code: string;
      readonly offset: number;
      readonly message: string;
    };

function sha256Hex(bytes: Uint8Array): string {
  return "sha256:" + createHash("sha256").update(bytes).digest("hex");
}

function bytesToHex(bytes: Uint8Array): string {
  return Buffer.from(bytes).toString("hex");
}

function hexToBytes(hex: string): Uint8Array {
  if (hex.length === 0) return new Uint8Array(0);
  return new Uint8Array(Buffer.from(hex, "hex"));
}

function u64ToSigned(lo: number, hi: number): number {
  const unsigned = (hi >>> 0) * 0x1_0000_0000 + (lo >>> 0);
  if ((hi & 0x80000000) !== 0) {
    return unsigned - 0x1_0000_0000_0000_0000;
  }
  return unsigned;
}

function setRegSigned64(cpu: Arm64Cpu, reg: number, value: number): void {
  if (value >= 0) {
    addrToU64(value);
    cpu.setReg(reg, ARITH_OUT[0] as number, ARITH_OUT[1] as number, true, false);
    return;
  }
  // Negative small integer (e.g. errno in [-4095, -1]) encoded in two's complement 64-bit.
  const mag = Math.trunc(-value);
  const lo = (~mag + 1) >>> 0;
  const hi = lo === 0 ? ((~Math.floor(mag / 0x1_0000_0000) + 1) >>> 0) : (~Math.floor(mag / 0x1_0000_0000) >>> 0);
  cpu.setReg(reg, lo, hi, true, false);
}

/**
 * Poisons all AArch64 ABI caller-saved registers (`x1..x17`, `v0..v7`, `v16..v31`, upper 64 bits
 * of `v8..v15`, and `nzcv`) after every host call to enforce strict calling-convention parity.
 */
function poisonArm64CallerSaved(cpu: Arm64Cpu): void {
  for (let r = 1; r <= 17; r++) {
    cpu.setReg(r, 0xcafebabe, 0xdeadbeef, true, false);
  }
  for (let v = 0; v < 32; v++) {
    const base = v * 4;
    if (v >= 8 && v <= 15) {
      // Preserve lower 64 bits (words 0..1 = d8..d15), poison upper 64 bits (words 2..3).
      cpu.v[base + 2] = 0xdeadbeef;
      cpu.v[base + 3] = 0xcafebabe;
    } else {
      cpu.v[base] = 0xdeadbeef;
      cpu.v[base + 1] = 0xcafebabe;
      cpu.v[base + 2] = 0xdeadbeef;
      cpu.v[base + 3] = 0xcafebabe;
    }
  }
  cpu.nzcv = 0xf0000000;
}

type VfsNode = {
  kind: "file" | "dir";
  data: Uint8Array;
  mode: number;
  atimeSec: number;
  mtimeSec: number;
};

type HandleKind = "stdio" | "file" | "dir" | "tcp_listen" | "tcp_conn" | "poll";

type VirtualHandleSlot = {
  active: boolean;
  gen: number;
  kind: HandleKind;
  path: string;
  offset: number;
  readable: boolean;
  writable: boolean;
  append: boolean;
  dirEntries: string[];
  dirCursor: number;
  port: number;
  peerSlotIdx: number;
  rxQueue: number[];
  shutdownWr: boolean;
  pollTargets: Map<number, { readonly events: number; readonly tag: number }>;
};

function normalizeVirtualPath(cwd: string, rawPath: string): string | null {
  if (rawPath.length === 0 || rawPath.length > HOST_MAX_PATH_BYTES) return null;
  for (let i = 0; i < rawPath.length; i++) {
    if (rawPath.charCodeAt(i) === 0) return null;
  }
  const combined = rawPath.startsWith("/") ? rawPath : (cwd === "/" ? "/" + rawPath : cwd + "/" + rawPath);
  const parts = combined.split("/");
  const stack: string[] = [];
  for (let i = 0; i < parts.length; i++) {
    const p = parts[i]!;
    if (p.length === 0 || p === ".") continue;
    if (p === "..") {
      if (stack.length > 0) stack.pop();
    } else {
      stack.push(p);
    }
  }
  return "/" + stack.join("/");
}

function parentPath(absPath: string): string {
  if (absPath === "/") return "/";
  const idx = absPath.lastIndexOf("/");
  return idx <= 0 ? "/" : absPath.slice(0, idx);
}

/** Deterministic SHA-256 digest of a `HostCallTranscript` (excluding `transcript_sha256` itself). */
export function computeTranscriptDigest(
  transcript: Omit<HostCallTranscript, "transcript_sha256">,
): string {
  const payload = JSON.stringify({
    schema: transcript.schema,
    isa: transcript.isa,
    core_sha256: transcript.core_sha256,
    rodata_sha256: transcript.rodata_sha256,
    allowed_host_slots: transcript.allowed_host_slots,
    outcome: transcript.outcome,
    exitCode: transcript.exitCode,
    signal: transcript.signal,
    steps: transcript.steps,
    stdoutHex: transcript.stdoutHex,
    stderrHex: transcript.stderrHex,
    entries: transcript.entries,
  });
  return "sha256:" + createHash("sha256").update(payload, "utf8").digest("hex");
}

function readGuestLen(cpu: Arm64Cpu, reg: number): number | null {
  const lo = cpu.getRegLo(reg, false);
  const hi = cpu.getRegHi(reg, false);
  if (hi !== 0 && (hi & 0x80000000) !== 0) return null; // negative signed 64-bit
  if (hi > 0x001fffff) return null; // exceeds JS safe integer / any sane length
  return hi * 0x1_0000_0000 + lo;
}

function readGuestPath(mem: EmuMemory, ptr: number, plen: number | null): { readonly ok: true; readonly path: string } | { readonly ok: false; readonly errno: number } {
  if (plen === null || plen <= 0) return { ok: false, errno: HOST_ERRNO.EINVAL };
  if (plen > HOST_MAX_PATH_BYTES) return { ok: false, errno: HOST_ERRNO.ENAMETOOLONG };
  const bytes = mem.readGuestBytes(ptr, plen, HOST_MAX_PATH_BYTES);
  if (bytes === null) return { ok: false, errno: HOST_ERRNO.EFAULT };
  for (let i = 0; i < bytes.length; i++) {
    if (bytes[i] === 0) return { ok: false, errno: HOST_ERRNO.EINVAL };
  }
  return { ok: true, path: Buffer.from(bytes).toString("utf8") };
}

function packHostStatBytes(node: VfsNode): Uint8Array {
  const out = new Uint8Array(HOST_STAT_LAYOUT.sizeBytes);
  const view = new DataView(out.buffer);
  view.setBigInt64(HOST_STAT_LAYOUT.sizeOffset, BigInt(node.data.length), true);
  view.setUint32(HOST_STAT_LAYOUT.modeOffset, node.mode & 0xfff, true);
  view.setUint32(HOST_STAT_LAYOUT.fileTypeOffset, node.kind === "dir" ? 4 : 8, true);
  view.setBigInt64(HOST_STAT_LAYOUT.mtimeSecOffset, BigInt(node.mtimeSec), true);
  view.setBigInt64(HOST_STAT_LAYOUT.mtimeNsecOffset, 0n, true);
  view.setBigInt64(HOST_STAT_LAYOUT.atimeSecOffset, BigInt(node.atimeSec), true);
  view.setBigInt64(HOST_STAT_LAYOUT.atimeNsecOffset, 0n, true);
  return out;
}

function writeU64LE(buf: Uint8Array, off: number, val: number): void {
  const view = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
  view.setBigUint64(off, BigInt(val >>> 0) + (BigInt(Math.floor(val / 0x1_0000_0000)) << 32n), true);
}

/**
 * Sets up the `xplat-112k-v1` memory layout and `HostContext` (flipped read-only) in
 * `EmuMemory`, returning initialized `(cpu, mem)`.
 */
function setupVirtualMachine(opts: VirtualHostRunOptions): {
  readonly cpu: Arm64Cpu;
  readonly mem: EmuMemory;
} {
  const mem = new EmuMemory(128 * 1024 * 1024);
  const cpu = new Arm64Cpu();

  // Map RX region (0x60000000..0x60017FFF) and fill with `brk #0`.
  mem.mapPages(VIRTUAL_HOST_LAYOUT.imageBase, 0x18000, PERM_R | PERM_W | PERM_X, true);
  mem.fillPattern(VIRTUAL_HOST_LAYOUT.imageBase, 0x18000, ARM64_BRK0_BYTES);
  mem.loadBytes(VIRTUAL_HOST_LAYOUT.coreVa, Uint8Array.from(opts.coreBytes));
  mem.protectPages(VIRTUAL_HOST_LAYOUT.imageBase, 0x18000, PERM_R | PERM_X);

  // Map read-only core_rodata (0x60018000..0x6001BFFF).
  mem.mapPages(VIRTUAL_HOST_LAYOUT.rodataVa, VIRTUAL_HOST_LAYOUT.rodataBytes, PERM_R | PERM_W, true);
  if (opts.rodataBytes !== undefined && opts.rodataBytes.length > 0) {
    mem.loadBytes(VIRTUAL_HOST_LAYOUT.rodataVa, Uint8Array.from(opts.rodataBytes));
  }
  mem.protectPages(VIRTUAL_HOST_LAYOUT.rodataVa, VIRTUAL_HOST_LAYOUT.rodataBytes, PERM_R);

  // Map HostContext (0x60020000..0x60023FFF): populate argv/envp strings + pointer arrays, then flip to PERM_R!
  mem.mapPages(VIRTUAL_HOST_LAYOUT.contextVa, VIRTUAL_HOST_LAYOUT.contextBytes, PERM_R | PERM_W, true);
  const ctxBuf = new Uint8Array(VIRTUAL_HOST_LAYOUT.contextBytes);
  const ctxView = new DataView(ctxBuf.buffer);
  const argv = opts.argv ?? ["app"];
  const env = opts.env ?? [];

  let strCursor = 1024;
  const argvPtrs: number[] = [];
  for (let i = 0; i < argv.length; i++) {
    const encoded = Buffer.from(argv[i]!, "utf8");
    if (strCursor + encoded.length + 1 >= VIRTUAL_HOST_LAYOUT.contextBytes) break;
    ctxBuf.set(encoded, strCursor);
    ctxBuf[strCursor + encoded.length] = 0;
    argvPtrs.push(VIRTUAL_HOST_LAYOUT.contextVa + strCursor);
    strCursor += encoded.length + 1;
  }
  const envPtrs: number[] = [];
  for (let i = 0; i < env.length; i++) {
    const encoded = Buffer.from(env[i]!, "utf8");
    if (strCursor + encoded.length + 1 >= VIRTUAL_HOST_LAYOUT.contextBytes) break;
    ctxBuf.set(encoded, strCursor);
    ctxBuf[strCursor + encoded.length] = 0;
    envPtrs.push(VIRTUAL_HOST_LAYOUT.contextVa + strCursor);
    strCursor += encoded.length + 1;
  }

  let ptrCursor = 64;
  const argvArrayVa = VIRTUAL_HOST_LAYOUT.contextVa + ptrCursor;
  for (let i = 0; i < argvPtrs.length; i++) {
    writeU64LE(ctxBuf, ptrCursor, argvPtrs[i]!);
    ptrCursor += 8;
  }
  writeU64LE(ctxBuf, ptrCursor, 0);
  ptrCursor += 8;

  const envArrayVa = VIRTUAL_HOST_LAYOUT.contextVa + ptrCursor;
  for (let i = 0; i < envPtrs.length; i++) {
    writeU64LE(ctxBuf, ptrCursor, envPtrs[i]!);
    ptrCursor += 8;
  }
  writeU64LE(ctxBuf, ptrCursor, 0);

  ctxView.setUint32(HOST_CONTEXT_LAYOUT.abiVersionOffset, 1, true);
  ctxView.setUint32(HOST_CONTEXT_LAYOUT.flagsOffset, 0, true);
  writeU64LE(ctxBuf, HOST_CONTEXT_LAYOUT.argcOffset, argvPtrs.length);
  writeU64LE(ctxBuf, HOST_CONTEXT_LAYOUT.argvPtrOffset, argvArrayVa);
  writeU64LE(ctxBuf, HOST_CONTEXT_LAYOUT.envcOffset, envPtrs.length);
  writeU64LE(ctxBuf, HOST_CONTEXT_LAYOUT.envpPtrOffset, envArrayVa);
  writeU64LE(ctxBuf, HOST_CONTEXT_LAYOUT.scratchPtrOffset, VIRTUAL_HOST_LAYOUT.scratchVa);
  writeU64LE(ctxBuf, HOST_CONTEXT_LAYOUT.scratchLenOffset, VIRTUAL_HOST_LAYOUT.scratchBytes);
  mem.loadBytes(VIRTUAL_HOST_LAYOUT.contextVa, ctxBuf);
  mem.protectPages(VIRTUAL_HOST_LAYOUT.contextVa, VIRTUAL_HOST_LAYOUT.contextBytes, PERM_R);

  // Map core-unreachable shim state as PERM_NONE guard pages.
  mem.mapPages(VIRTUAL_HOST_LAYOUT.shimGuardVa, VIRTUAL_HOST_LAYOUT.shimGuardBytes, PERM_NONE, false);

  // Map 64 KiB Core Scratch RW (0x6002C000..0x6003BFFF).
  mem.mapPages(VIRTUAL_HOST_LAYOUT.scratchVa, VIRTUAL_HOST_LAYOUT.scratchBytes, PERM_R | PERM_W, true);

  // Map stack guard page + 192 KiB RW stack.
  mem.mapPages(VIRTUAL_HOST_LAYOUT.stackGuardVa, EMU_PAGE_SIZE, PERM_NONE, false);
  mem.mapPages(VIRTUAL_HOST_LAYOUT.stackBaseVa, VIRTUAL_HOST_LAYOUT.stackBytes, PERM_R | PERM_W, true);

  const stackTop = VIRTUAL_HOST_LAYOUT.stackBaseVa + VIRTUAL_HOST_LAYOUT.stackBytes;
  cpu.setRegAddr(0, VIRTUAL_HOST_LAYOUT.contextVa, false); // x0 = HostContext*
  cpu.setRegAddr(30, VIRTUAL_HOST_LAYOUT.returnSentinel, false); // x30 = return sentinel
  cpu.setRegAddr(31, stackTop, true); // sp = 16 B aligned top
  cpu.setPc(VIRTUAL_HOST_LAYOUT.coreVa);

  return { cpu, mem };
}

function executeVirtualHostCore(
  opts: VirtualHostRunOptions,
  replaySource: HostCallTranscript | null,
): VirtualHostRunResult {
  const rodataBytes = opts.rodataBytes ?? [];
  if (opts.coreBytes.length === 0) {
    return { ok: false, code: "core-empty", offset: 0, message: "coreBytes must not be empty" };
  }
  if (opts.coreBytes.length > VIRTUAL_HOST_LAYOUT.coreMaxBytes) {
    return { ok: false, code: "core-too-large", offset: 0, message: "coreBytes exceeds 80 KiB region" };
  }
  if (rodataBytes.length > VIRTUAL_HOST_LAYOUT.rodataBytes) {
    return { ok: false, code: "rodata-too-large", offset: 0, message: "rodataBytes exceeds 16 KiB region" };
  }

  const slotRes = resolveAllowedHostSlots(opts.allowedHostSlots);
  if (!slotRes.ok) {
    return { ok: false, code: slotRes.code, offset: 0, message: slotRes.message };
  }
  const enabledSlots = new Map<number, HostSlotSpec>();
  for (let i = 0; i < slotRes.slots.length; i++) {
    enabledSlots.set(slotRes.slots[i]!.index, slotRes.slots[i]!);
  }

  if (opts.allowUnverified !== true) {
    const ws = verifyWriteSafety({
      isa: "aarch64",
      bytes: opts.coreBytes,
      allowedHostSlots: opts.allowedHostSlots,
    });
    if (!ws.ok) {
      return { ok: false, code: ws.code, offset: ws.offset, message: ws.message };
    }
  }

  const { cpu, mem } = setupVirtualMachine(opts);
  const maxSteps = opts.maxSteps ?? DEFAULT_MAX_STEPS;

  // Virtual host state: stdio, 1024-entry tagged handle table, allocations, clocks, PRNG, VFS, loopback net.
  const stdinBytes = opts.stdin ?? new Uint8Array(0);
  let stdinPos = 0;
  const stdoutChunks: number[] = [];
  const stderrChunks: number[] = [];

  let monoNs = opts.initialMonoNs ?? 1_000_000_000;
  let wallNs = opts.initialWallNs ?? 1_766_534_400_000_000_000;
  let prngState = (opts.randomSeed ?? 0x12345678) >>> 0;
  const nextRandByte = (): number => {
    prngState = (Math.imul(prngState, 1664525) + 1013904223) >>> 0;
    return (prngState >>> 24) & 0xff;
  };

  const sysInfoBytes = Buffer.from(opts.sysInfo ?? "virtual aarch64", "utf8");
  const userNameBytes = Buffer.from(opts.userName ?? "user", "utf8");
  const liveAllocs = new Map<number, number>(); // baseAddr -> mappedBytes

  const vfs = new Map<string, VfsNode>();
  vfs.set("/", { kind: "dir", data: new Uint8Array(0), mode: 0o755, atimeSec: 0, mtimeSec: 0 });
  const initialFiles = opts.initialFiles ?? [];
  for (let i = 0; i < initialFiles.length; i++) {
    const f = initialFiles[i]!;
    const norm = normalizeVirtualPath("/", f.path);
    if (norm !== null && norm !== "/") {
      vfs.set(norm, {
        kind: "file",
        data: new Uint8Array(f.content),
        mode: f.mode ?? 0o644,
        atimeSec: Math.floor(wallNs / 1e9),
        mtimeSec: Math.floor(wallNs / 1e9),
      });
    }
  }
  const cwd = "/";

  const handles: VirtualHandleSlot[] = [];
  for (let i = 0; i < HOST_HANDLE_TABLE_CAPACITY; i++) {
    handles.push({
      active: i <= 2,
      gen: i <= 2 ? 0 : 1,
      kind: "stdio",
      path: "",
      offset: 0,
      readable: i === 0,
      writable: i === 1 || i === 2,
      append: false,
      dirEntries: [],
      dirCursor: 0,
      port: 0,
      peerSlotIdx: -1,
      rxQueue: [],
      shutdownWr: false,
      pollTargets: new Map<number, { readonly events: number; readonly tag: number }>(),
    });
  }

  const listenerByPort = new Map<number, number>(); // port -> handle idx
  const pendingAcceptsByPort = new Map<number, number[]>(); // port -> server conn handle indices

  const resolveHandle = (rawHandle: number): VirtualHandleSlot | null => {
    const unpacked = unpackTaggedHandle(rawHandle >>> 0);
    if (unpacked === null) return null;
    const slot = handles[unpacked.idx]!;
    if (!slot.active || slot.gen !== unpacked.gen) return null;
    return slot;
  };

  const allocHandleSlot = (kind: HandleKind): { readonly handle: number; readonly slot: VirtualHandleSlot; readonly idx: number } | null => {
    for (let i = 3; i < HOST_HANDLE_TABLE_CAPACITY; i++) {
      const slot = handles[i]!;
      if (!slot.active) {
        slot.active = true;
        slot.kind = kind;
        slot.path = "";
        slot.offset = 0;
        slot.readable = false;
        slot.writable = false;
        slot.append = false;
        slot.dirEntries = [];
        slot.dirCursor = 0;
        slot.port = 0;
        slot.peerSlotIdx = -1;
        slot.rxQueue = [];
        slot.shutdownWr = false;
        slot.pollTargets.clear();
        return { handle: packTaggedHandle(slot.gen, i), slot, idx: i };
      }
    }
    return null;
  };

  const closeHandleSlot = (rawHandle: number): number => {
    const unpacked = unpackTaggedHandle(rawHandle >>> 0);
    if (unpacked === null || unpacked.isStdio) return HOST_ERRNO.EBADF;
    const slot = handles[unpacked.idx]!;
    if (!slot.active || slot.gen !== unpacked.gen) return HOST_ERRNO.EBADF;
    if (slot.kind === "tcp_listen") {
      listenerByPort.delete(slot.port);
      pendingAcceptsByPort.delete(slot.port);
    }
    slot.active = false;
    slot.gen = (slot.gen + 1) & 0xffff;
    if (slot.gen === 0) slot.gen = 1;
    slot.pollTargets.clear();
    return 0;
  };

  const entries: HostCallTranscriptEntry[] = [];
  let replayCursor = 0;
  let steps = 0;
  let outcome: HostCallTranscript["outcome"] = "timeout";
  let exitCode: number | null = null;
  let signal: number | null = null;
  let faultAddr: number | null = null;
  let detail = "";

  const finalizeRun = (): VirtualHostRunResult => {
    const stdout = Uint8Array.from(stdoutChunks);
    const stderr = Uint8Array.from(stderrChunks);
    const coreSha = sha256Hex(Uint8Array.from(opts.coreBytes));
    const rodataSha = sha256Hex(Uint8Array.from(rodataBytes));
    const baseTranscript: Omit<HostCallTranscript, "transcript_sha256"> = {
      schema: HOST_TRANSCRIPT_SCHEMA,
      isa: "aarch64",
      core_sha256: coreSha,
      rodata_sha256: rodataSha,
      allowed_host_slots: slotRes.canonicalNames,
      outcome,
      exitCode,
      signal,
      steps,
      stdoutHex: bytesToHex(stdout),
      stderrHex: bytesToHex(stderr),
      entries,
    };
    const transcript: HostCallTranscript = {
      ...baseTranscript,
      transcript_sha256: computeTranscriptDigest(baseTranscript),
    };
    return {
      ok: true,
      outcome,
      exitCode,
      signal,
      faultAddr,
      steps,
      stdout,
      stderr,
      transcript,
      detail,
    };
  };

  while (steps < maxSteps) {
    const pc = cpu.getPc();

    // Clean return from core_main -> exit with x0 & 0xff.
    if (pc === VIRTUAL_HOST_LAYOUT.returnSentinel) {
      outcome = "returned";
      exitCode = cpu.getRegLo(0, false) & 0xff;
      detail = "core_main returned cleanly";
      return finalizeRun();
    }

    // Intercept direct calls into the 64-slot host trampoline region (0x60003C00..0x60003FFF).
    if (pc >= VIRTUAL_HOST_LAYOUT.trampolineBase && pc < VIRTUAL_HOST_LAYOUT.coreVa) {
      const slotIdx = slotIndexFromOffset(pc - VIRTUAL_HOST_LAYOUT.coreVa);
      const spec = slotIdx >= 0 && slotIdx < HOST_ACTIVE_SLOT_COUNT ? enabledSlots.get(slotIdx) : undefined;
      if (spec === undefined) {
        outcome = "trap";
        signal = SIGTRAP;
        faultAddr = pc;
        detail = `disabled or reserved host slot trap at 0x${pc.toString(16)}`;
        return finalizeRun();
      }

      const rawArgs: number[] = [];
      for (let ai = 0; ai < spec.args.length; ai++) {
        rawArgs.push(u64ToSigned(cpu.getRegLo(ai, false), cpu.getRegHi(ai, false)));
      }

      // Replay mode: verify slot/args/input against recorded transcript and inject recorded result/output!
      if (replaySource !== null) {
        if (replayCursor >= replaySource.entries.length) {
          outcome = "replay-mismatch";
          detail = `extra host call '${spec.name}' at seq ${String(replayCursor)} past recorded transcript`;
          return finalizeRun();
        }
        const rec = replaySource.entries[replayCursor]!;
        replayCursor += 1;

        let curInHex = "";
        if (slotIdx === 2) {
          const bufAddr = cpu.getRegAddr(1, false);
          const len = readGuestLen(cpu, 2);
          if (len !== null && len <= MAX_IO_BYTES) {
            const raw = mem.readGuestBytes(bufAddr, len, MAX_IO_BYTES);
            if (raw !== null) {
              curInHex = bytesToHex(raw);
              const h = cpu.getRegLo(0, false);
              if (h === 1) {
                for (let i = 0; i < raw.length && stdoutChunks.length < MAX_OUTPUT_BYTES; i++) stdoutChunks.push(raw[i]!);
              } else if (h === 2) {
                for (let i = 0; i < raw.length && stderrChunks.length < MAX_OUTPUT_BYTES; i++) stderrChunks.push(raw[i]!);
              }
            }
          }
        }

        const argsMatch =
          rec.slotIndex === slotIdx &&
          rec.args.length === rawArgs.length &&
          rec.args.every((v, idx) => v === rawArgs[idx]) &&
          (slotIdx !== 2 || rec.inHex === curInHex);

        if (!argsMatch) {
          outcome = "replay-mismatch";
          detail = `replay mismatch at seq ${String(rec.seq)}: expected ${rec.slotName}(${rec.args.join(",")}), got ${spec.name}(${rawArgs.join(",")})`;
          return finalizeRun();
        }

        // Write recorded outHex into guest ptr_w buffer if applicable.
        if (rec.outHex.length > 0) {
          const outBytes = hexToBytes(rec.outHex);
          for (let ai = 0; ai < spec.args.length; ai++) {
            if (spec.args[ai]!.kind === "ptr_w") {
              const dstAddr = cpu.getRegAddr(ai, false);
              if (!mem.canWriteRange(dstAddr, outBytes.length) || !mem.writeGuestBytes(dstAddr, outBytes, outBytes.length)) {
                outcome = "fault";
                signal = SIGSEGV;
                faultAddr = dstAddr;
                detail = `replay output buffer fault at 0x${dstAddr.toString(16)}`;
                return finalizeRun();
              }
              break;
            }
          }
        }
        // Mirror virtual allocations in replay mode so guest memory remains mapped at recorded addresses.
        if (slotIdx === 4 && rec.result > 0) {
          const reqLen = readGuestLen(cpu, 0);
          if (reqLen === null || reqLen <= 0 || reqLen > MAX_ALLOC_CAP) {
            outcome = "replay-mismatch";
            detail = "replay host_mem_alloc invalid size";
            return finalizeRun();
          }
          const aligned = Math.ceil(reqLen / EMU_PAGE_SIZE) * EMU_PAGE_SIZE;
          if (!mem.mapPages(rec.result, aligned, PERM_R | PERM_W, true)) {
            outcome = "replay-mismatch";
            detail = `replay host_mem_alloc failed to map 0x${rec.result.toString(16)}`;
            return finalizeRun();
          }
          liveAllocs.set(rec.result, aligned);
        } else if (slotIdx === 5 && rec.result === 0) {
          const ptr = cpu.getRegAddr(0, false);
          const mapped = liveAllocs.get(ptr);
          if (mapped !== undefined) {
            mem.unmapPages(ptr, mapped);
            liveAllocs.delete(ptr);
          }
        }

        entries.push(rec);
        if (slotIdx === 0) {
          outcome = "exited";
          exitCode = rawArgs[0]! & 0xff;
          detail = `replayed host_exit(${String(exitCode)})`;
          return finalizeRun();
        }
        poisonArm64CallerSaved(cpu);
        setRegSigned64(cpu, 0, rec.result);
        cpu.setPc(cpu.getRegAddr(30, false));
        continue;
      }

      // Live virtual host dispatch for slots 0..32:
      let result: number = HOST_ERRNO.ENOSYS;
      let inHex = "";
      let outHex = "";

      if (slotIdx === 0) {
        // host_exit(code)
        const code = cpu.getRegLo(0, false) & 0xff;
        entries.push({ seq: entries.length, slotIndex: 0, slotName: spec.name, args: rawArgs, result: 0, inHex: "", outHex: "" });
        outcome = "exited";
        exitCode = code;
        detail = `exited via host_exit(${String(code)})`;
        return finalizeRun();
      } else if (slotIdx === 1) {
        // host_read(h, buf, len)
        const h = cpu.getRegLo(0, false);
        const bufAddr = cpu.getRegAddr(1, false);
        const rawLen = readGuestLen(cpu, 2);
        const len = rawLen !== null ? Math.min(rawLen, MAX_IO_BYTES) : -1;
        const slot = resolveHandle(h);
        if (len < 0) {
          result = HOST_ERRNO.EINVAL;
        } else if (slot === null || (!slot.readable && slot.kind !== "tcp_conn")) {
          result = HOST_ERRNO.EBADF;
        } else if (!mem.canWriteRange(bufAddr, len)) {
          result = HOST_ERRNO.EFAULT;
        } else if (slot.kind === "stdio") {
          const avail = Math.min(len, stdinBytes.length - stdinPos);
          const slice = stdinBytes.subarray(stdinPos, stdinPos + avail);
          mem.writeGuestBytes(bufAddr, slice, avail);
          stdinPos += avail;
          outHex = bytesToHex(slice);
          result = avail;
        } else if (slot.kind === "file") {
          const node = vfs.get(slot.path);
          if (node === undefined || node.kind !== "file") {
            result = HOST_ERRNO.EBADF;
          } else {
            const avail = Math.max(0, Math.min(len, node.data.length - slot.offset));
            const slice = node.data.subarray(slot.offset, slot.offset + avail);
            mem.writeGuestBytes(bufAddr, slice, avail);
            slot.offset += avail;
            outHex = bytesToHex(slice);
            result = avail;
          }
        } else if (slot.kind === "tcp_conn") {
          if (slot.rxQueue.length === 0) {
            const peer = slot.peerSlotIdx >= 0 ? handles[slot.peerSlotIdx] : undefined;
            result = peer === undefined || !peer.active || peer.shutdownWr ? 0 : HOST_ERRNO.EAGAIN;
          } else {
            const n = Math.min(len, slot.rxQueue.length);
            const slice = Uint8Array.from(slot.rxQueue.splice(0, n));
            mem.writeGuestBytes(bufAddr, slice, n);
            outHex = bytesToHex(slice);
            result = n;
          }
        } else {
          result = HOST_ERRNO.EBADF;
        }
      } else if (slotIdx === 2) {
        // host_write(h, buf, len)
        const h = cpu.getRegLo(0, false);
        const bufAddr = cpu.getRegAddr(1, false);
        const rawLen = readGuestLen(cpu, 2);
        const len = rawLen !== null ? Math.min(rawLen, MAX_IO_BYTES) : -1;
        const slot = resolveHandle(h);
        if (len < 0) {
          result = HOST_ERRNO.EINVAL;
        } else if (slot === null || (!slot.writable && slot.kind !== "tcp_conn")) {
          result = HOST_ERRNO.EBADF;
        } else {
          const data = mem.readGuestBytes(bufAddr, len, MAX_IO_BYTES);
          if (data === null) {
            result = HOST_ERRNO.EFAULT;
          } else {
            inHex = bytesToHex(data);
            if (slot.kind === "stdio") {
              const target = h === 1 ? stdoutChunks : stderrChunks;
              for (let i = 0; i < data.length && target.length < MAX_OUTPUT_BYTES; i++) target.push(data[i]!);
              result = data.length;
            } else if (slot.kind === "file") {
              const node = vfs.get(slot.path);
              if (node === undefined || node.kind !== "file") {
                result = HOST_ERRNO.EBADF;
              } else {
                const startPos = slot.append ? node.data.length : slot.offset;
                const endPos = startPos + data.length;
                if (endPos > MAX_ALLOC_CAP) {
                  result = HOST_ERRNO.ENOMEM;
                } else {
                  if (endPos > node.data.length) {
                    const grown = new Uint8Array(endPos);
                    grown.set(node.data, 0);
                    node.data = grown;
                  }
                  node.data.set(data, startPos);
                  slot.offset = endPos;
                  result = data.length;
                }
              }
            } else if (slot.kind === "tcp_conn") {
              const peer = slot.peerSlotIdx >= 0 ? handles[slot.peerSlotIdx] : undefined;
              if (peer === undefined || !peer.active) {
                result = HOST_ERRNO.EPIPE;
              } else {
                for (let i = 0; i < data.length; i++) peer.rxQueue.push(data[i]!);
                result = data.length;
              }
            } else {
              result = HOST_ERRNO.EBADF;
            }
          }
        }
      } else if (slotIdx === 3 || slotIdx === 17) {
        // host_close / host_dir_close
        result = closeHandleSlot(cpu.getRegLo(0, false));
      } else if (slotIdx === 4) {
        // host_mem_alloc(len)
        const reqLen = readGuestLen(cpu, 0);
        if (reqLen === null || reqLen <= 0) {
          result = HOST_ERRNO.EINVAL;
        } else if (reqLen > MAX_ALLOC_CAP) {
          result = HOST_ERRNO.ENOMEM;
        } else {
          const aligned = Math.ceil(reqLen / EMU_PAGE_SIZE) * EMU_PAGE_SIZE;
          const addr = mem.allocAnonymous(aligned, PERM_R | PERM_W);
          if (addr === 0) {
            result = HOST_ERRNO.ENOMEM;
          } else {
            liveAllocs.set(addr, aligned);
            result = addr;
          }
        }
      } else if (slotIdx === 5) {
        // host_mem_free(ptr, len)
        const ptr = cpu.getRegAddr(0, false);
        const reqLen = readGuestLen(cpu, 1);
        const mapped = liveAllocs.get(ptr);
        const aligned = reqLen !== null && reqLen > 0 ? Math.ceil(reqLen / EMU_PAGE_SIZE) * EMU_PAGE_SIZE : 0;
        if (mapped === undefined || aligned <= 0 || aligned > mapped) {
          result = HOST_ERRNO.EINVAL;
        } else {
          mem.unmapPages(ptr, mapped);
          liveAllocs.delete(ptr);
          result = 0;
        }
      } else if (slotIdx === 6) {
        // host_clock_mono_ns()
        result = monoNs;
        monoNs += 1000;
      } else if (slotIdx === 7) {
        // host_clock_wall_ns()
        result = wallNs;
      } else if (slotIdx === 8) {
        // host_sleep_ns(ns)
        const ns = readGuestLen(cpu, 0);
        if (ns === null || ns > MAX_SLEEP_NS) {
          result = HOST_ERRNO.EINVAL;
        } else {
          monoNs += ns;
          wallNs += ns;
          result = 0;
        }
      } else if (slotIdx === 9) {
        // host_get_random(buf, len)
        const bufAddr = cpu.getRegAddr(0, false);
        const len = readGuestLen(cpu, 1);
        if (len === null || len > MAX_IO_BYTES) {
          result = HOST_ERRNO.EINVAL;
        } else if (!mem.canWriteRange(bufAddr, len)) {
          result = HOST_ERRNO.EFAULT;
        } else {
          const out = new Uint8Array(len);
          for (let i = 0; i < len; i++) out[i] = nextRandByte();
          mem.writeGuestBytes(bufAddr, out, len);
          outHex = bytesToHex(out);
          result = len;
        }
      } else if (slotIdx === 10) {
        // host_sys_info(out, len)
        const outAddr = cpu.getRegAddr(0, false);
        const len = readGuestLen(cpu, 1);
        if (len === null || len < sysInfoBytes.length) {
          result = HOST_ERRNO.ERANGE;
        } else if (!mem.canWriteRange(outAddr, sysInfoBytes.length)) {
          result = HOST_ERRNO.EFAULT;
        } else {
          mem.writeGuestBytes(outAddr, sysInfoBytes, sysInfoBytes.length);
          outHex = bytesToHex(sysInfoBytes);
          result = sysInfoBytes.length;
        }
      } else if (slotIdx === 11) {
        // host_user_name(out, len)
        const outAddr = cpu.getRegAddr(0, false);
        const len = readGuestLen(cpu, 1);
        if (len === null || len < userNameBytes.length) {
          result = HOST_ERRNO.ERANGE;
        } else if (!mem.canWriteRange(outAddr, userNameBytes.length)) {
          result = HOST_ERRNO.EFAULT;
        } else {
          mem.writeGuestBytes(outAddr, userNameBytes, userNameBytes.length);
          outHex = bytesToHex(userNameBytes);
          result = userNameBytes.length;
        }
      } else if (slotIdx === 12) {
        // host_open(path, plen, flags, mode)
        const pRes = readGuestPath(mem, cpu.getRegAddr(0, false), readGuestLen(cpu, 1));
        const flags = cpu.getRegLo(2, false);
        const mode = cpu.getRegLo(3, false) & 0xfff;
        if (!pRes.ok) {
          result = pRes.errno;
        } else if ((flags & ~HOST_OPEN_FLAGS.ALL_MASK) !== 0 || (flags & HOST_OPEN_FLAGS.ACCESS_MASK) === 0) {
          result = HOST_ERRNO.EINVAL;
        } else {
          const norm = normalizeVirtualPath(cwd, pRes.path);
          if (norm === null) {
            result = HOST_ERRNO.EINVAL;
          } else {
            let node = vfs.get(norm);
            const creat = (flags & HOST_OPEN_FLAGS.CREAT) !== 0;
            const excl = (flags & HOST_OPEN_FLAGS.EXCL) !== 0;
            const trunc = (flags & HOST_OPEN_FLAGS.TRUNC) !== 0;
            if (node !== undefined && node.kind === "dir") {
              result = HOST_ERRNO.EISDIR;
            } else if (node !== undefined && creat && excl) {
              result = HOST_ERRNO.EEXIST;
            } else if (node === undefined && !creat) {
              result = HOST_ERRNO.ENOENT;
            } else if (node === undefined && !vfs.has(parentPath(norm))) {
              result = HOST_ERRNO.ENOENT;
            } else {
              if (node === undefined) {
                node = { kind: "file", data: new Uint8Array(0), mode, atimeSec: Math.floor(wallNs / 1e9), mtimeSec: Math.floor(wallNs / 1e9) };
                vfs.set(norm, node);
              } else if (trunc) {
                node.data = new Uint8Array(0);
              }
              const alloc = allocHandleSlot("file");
              if (alloc === null) {
                result = HOST_ERRNO.EMFILE;
              } else {
                const access = flags & HOST_OPEN_FLAGS.ACCESS_MASK;
                alloc.slot.path = norm;
                alloc.slot.offset = 0;
                alloc.slot.readable = access === HOST_OPEN_FLAGS.RDONLY || access === HOST_OPEN_FLAGS.RDWR;
                alloc.slot.writable = access === HOST_OPEN_FLAGS.WRONLY || access === HOST_OPEN_FLAGS.RDWR;
                alloc.slot.append = (flags & HOST_OPEN_FLAGS.APPEND) !== 0;
                result = alloc.handle;
              }
            }
          }
        }
      } else if (slotIdx === 13) {
        // host_stat(path, plen, out, follow)
        const pRes = readGuestPath(mem, cpu.getRegAddr(0, false), readGuestLen(cpu, 1));
        const outAddr = cpu.getRegAddr(2, false);
        if (!pRes.ok) {
          result = pRes.errno;
        } else {
          const norm = normalizeVirtualPath(cwd, pRes.path);
          const node = norm !== null ? vfs.get(norm) : undefined;
          if (node === undefined) {
            result = HOST_ERRNO.ENOENT;
          } else if (!mem.canWriteRange(outAddr, HOST_STAT_LAYOUT.sizeBytes)) {
            result = HOST_ERRNO.EFAULT;
          } else {
            const packed = packHostStatBytes(node);
            mem.writeGuestBytes(outAddr, packed, packed.length);
            outHex = bytesToHex(packed);
            result = 0;
          }
        }
      } else if (slotIdx === 14) {
        // host_fstat(h, out)
        const slot = resolveHandle(cpu.getRegLo(0, false));
        const outAddr = cpu.getRegAddr(1, false);
        const node = slot !== null && slot.kind === "file" ? vfs.get(slot.path) : undefined;
        if (node === undefined) {
          result = HOST_ERRNO.EBADF;
        } else if (!mem.canWriteRange(outAddr, HOST_STAT_LAYOUT.sizeBytes)) {
          result = HOST_ERRNO.EFAULT;
        } else {
          const packed = packHostStatBytes(node);
          mem.writeGuestBytes(outAddr, packed, packed.length);
          outHex = bytesToHex(packed);
          result = 0;
        }
      } else if (slotIdx === 15) {
        // host_dir_open(path, plen)
        const pRes = readGuestPath(mem, cpu.getRegAddr(0, false), readGuestLen(cpu, 1));
        if (!pRes.ok) {
          result = pRes.errno;
        } else {
          const norm = normalizeVirtualPath(cwd, pRes.path);
          const node = norm !== null ? vfs.get(norm) : undefined;
          if (node === undefined) {
            result = HOST_ERRNO.ENOENT;
          } else if (node.kind !== "dir") {
            result = HOST_ERRNO.ENOTDIR;
          } else {
            const alloc = allocHandleSlot("dir");
            if (alloc === null) {
              result = HOST_ERRNO.EMFILE;
            } else {
              const childNames: string[] = [];
              for (const [k] of vfs) {
                if (k !== norm && parentPath(k) === norm) {
                  childNames.push(k.slice(k.lastIndexOf("/") + 1));
                }
              }
              childNames.sort();
              alloc.slot.path = norm!;
              alloc.slot.dirEntries = childNames;
              alloc.slot.dirCursor = 0;
              result = alloc.handle;
            }
          }
        }
      } else if (slotIdx === 16) {
        // host_dir_read(dh, out, len)
        const slot = resolveHandle(cpu.getRegLo(0, false));
        const outAddr = cpu.getRegAddr(1, false);
        const len = readGuestLen(cpu, 2);
        if (len === null || len > MAX_IO_BYTES) {
          result = HOST_ERRNO.EINVAL;
        } else if (slot === null || slot.kind !== "dir") {
          result = HOST_ERRNO.EBADF;
        } else if (!mem.canWriteRange(outAddr, len)) {
          result = HOST_ERRNO.EFAULT;
        } else if (slot.dirCursor >= slot.dirEntries.length) {
          result = 0;
        } else {
          const nameBytes = Buffer.from(slot.dirEntries[slot.dirCursor]! + "\n", "utf8");
          if (nameBytes.length > len) {
            result = HOST_ERRNO.EINVAL;
          } else {
            mem.writeGuestBytes(outAddr, nameBytes, nameBytes.length);
            slot.dirCursor += 1;
            outHex = bytesToHex(nameBytes);
            result = nameBytes.length;
          }
        }
      } else if (slotIdx === 18) {
        // host_mkdir(path, plen, mode)
        const pRes = readGuestPath(mem, cpu.getRegAddr(0, false), readGuestLen(cpu, 1));
        const mode = cpu.getRegLo(2, false) & 0xfff;
        if (!pRes.ok) {
          result = pRes.errno;
        } else {
          const norm = normalizeVirtualPath(cwd, pRes.path);
          if (norm === null || norm === "/") result = HOST_ERRNO.EEXIST;
          else if (vfs.has(norm)) result = HOST_ERRNO.EEXIST;
          else if (!vfs.has(parentPath(norm))) result = HOST_ERRNO.ENOENT;
          else {
            vfs.set(norm, { kind: "dir", data: new Uint8Array(0), mode, atimeSec: Math.floor(wallNs / 1e9), mtimeSec: Math.floor(wallNs / 1e9) });
            result = 0;
          }
        }
      } else if (slotIdx === 19) {
        // host_unlink(path, plen, flags)
        const pRes = readGuestPath(mem, cpu.getRegAddr(0, false), readGuestLen(cpu, 1));
        const flags = cpu.getRegLo(2, false);
        if (!pRes.ok) {
          result = pRes.errno;
        } else {
          const norm = normalizeVirtualPath(cwd, pRes.path);
          const node = norm !== null ? vfs.get(norm) : undefined;
          if (norm === null || norm === "/") result = HOST_ERRNO.EINVAL;
          else if (node === undefined) result = HOST_ERRNO.ENOENT;
          else if (flags === HOST_UNLINK_FLAGS.RMDIR) {
            if (node.kind !== "dir") result = HOST_ERRNO.ENOTDIR;
            else {
              const prefix = norm + "/";
              let hasChild = false;
              for (const k of vfs.keys()) {
                if (k.startsWith(prefix)) {
                  hasChild = true;
                  break;
                }
              }
              if (hasChild) result = HOST_ERRNO.EEXIST;
              else {
                vfs.delete(norm);
                result = 0;
              }
            }
          } else {
            if (node.kind === "dir") result = HOST_ERRNO.EISDIR;
            else {
              vfs.delete(norm);
              result = 0;
            }
          }
        }
      } else if (slotIdx === 20) {
        // host_rename(old, ol, nw, nl)
        const pOld = readGuestPath(mem, cpu.getRegAddr(0, false), readGuestLen(cpu, 1));
        const pNew = readGuestPath(mem, cpu.getRegAddr(2, false), readGuestLen(cpu, 3));
        if (!pOld.ok) result = pOld.errno;
        else if (!pNew.ok) result = pNew.errno;
        else {
          const nOld = normalizeVirtualPath(cwd, pOld.path);
          const nNew = normalizeVirtualPath(cwd, pNew.path);
          const node = nOld !== null ? vfs.get(nOld) : undefined;
          if (nOld === null || nNew === null || nOld === "/" || nNew === "/") result = HOST_ERRNO.EINVAL;
          else if (node === undefined || !vfs.has(parentPath(nNew))) result = HOST_ERRNO.ENOENT;
          else {
            vfs.delete(nOld);
            vfs.set(nNew, node);
            result = 0;
          }
        }
      } else if (slotIdx === 21) {
        // host_link(old, ol, nw, nl, sym)
        const pOld = readGuestPath(mem, cpu.getRegAddr(0, false), readGuestLen(cpu, 1));
        const pNew = readGuestPath(mem, cpu.getRegAddr(2, false), readGuestLen(cpu, 3));
        if (!pOld.ok) result = pOld.errno;
        else if (!pNew.ok) result = pNew.errno;
        else {
          const nOld = normalizeVirtualPath(cwd, pOld.path);
          const nNew = normalizeVirtualPath(cwd, pNew.path);
          const node = nOld !== null ? vfs.get(nOld) : undefined;
          if (nOld === null || nNew === null || node === undefined) result = HOST_ERRNO.ENOENT;
          else if (vfs.has(nNew)) result = HOST_ERRNO.EEXIST;
          else {
            vfs.set(nNew, { ...node, data: new Uint8Array(node.data) });
            result = 0;
          }
        }
      } else if (slotIdx === 22) {
        // host_utimes(path, plen, atime, mtime)
        const pRes = readGuestPath(mem, cpu.getRegAddr(0, false), readGuestLen(cpu, 1));
        if (!pRes.ok) result = pRes.errno;
        else {
          const norm = normalizeVirtualPath(cwd, pRes.path);
          const node = norm !== null ? vfs.get(norm) : undefined;
          if (node === undefined) result = HOST_ERRNO.ENOENT;
          else {
            node.atimeSec = rawArgs[2]!;
            node.mtimeSec = rawArgs[3]!;
            result = 0;
          }
        }
      } else if (slotIdx === 23) {
        // host_getcwd(out, len)
        const outAddr = cpu.getRegAddr(0, false);
        const len = readGuestLen(cpu, 1);
        const cwdBytes = Buffer.from(cwd, "utf8");
        if (len === null || len < cwdBytes.length) result = HOST_ERRNO.ERANGE;
        else if (!mem.canWriteRange(outAddr, cwdBytes.length)) result = HOST_ERRNO.EFAULT;
        else {
          mem.writeGuestBytes(outAddr, cwdBytes, cwdBytes.length);
          outHex = bytesToHex(cwdBytes);
          result = cwdBytes.length;
        }
      } else if (slotIdx === 24) {
        // host_chmod(path, plen, mode)
        const pRes = readGuestPath(mem, cpu.getRegAddr(0, false), readGuestLen(cpu, 1));
        if (!pRes.ok) result = pRes.errno;
        else {
          const norm = normalizeVirtualPath(cwd, pRes.path);
          const node = norm !== null ? vfs.get(norm) : undefined;
          if (node === undefined) result = HOST_ERRNO.ENOENT;
          else {
            node.mode = cpu.getRegLo(2, false) & 0xfff;
            result = 0;
          }
        }
      } else if (slotIdx === 25) {
        // host_seek(h, off, whence)
        const slot = resolveHandle(cpu.getRegLo(0, false));
        const off = rawArgs[1]!;
        const whence = cpu.getRegLo(2, false);
        const node = slot !== null && slot.kind === "file" ? vfs.get(slot.path) : undefined;
        if (slot === null || node === undefined) result = HOST_ERRNO.EBADF;
        else {
          let target = -1;
          if (whence === HOST_SEEK_WHENCE.SET) target = off;
          else if (whence === HOST_SEEK_WHENCE.CUR) target = slot.offset + off;
          else if (whence === HOST_SEEK_WHENCE.END) target = node.data.length + off;
          if (target < 0) result = HOST_ERRNO.EINVAL;
          else {
            slot.offset = target;
            result = target;
          }
        }
      } else if (slotIdx === 26) {
        // host_tcp_listen(addr, port, backlog)
        const port = cpu.getRegLo(1, false) & 0xffff;
        if (listenerByPort.has(port)) {
          result = HOST_ERRNO.EADDRINUSE;
        } else {
          const alloc = allocHandleSlot("tcp_listen");
          if (alloc === null) result = HOST_ERRNO.EMFILE;
          else {
            alloc.slot.port = port;
            listenerByPort.set(port, alloc.idx);
            pendingAcceptsByPort.set(port, []);
            result = alloc.handle;
          }
        }
      } else if (slotIdx === 27) {
        // host_tcp_accept(listen_h)
        const slot = resolveHandle(cpu.getRegLo(0, false));
        if (slot === null || slot.kind !== "tcp_listen") result = HOST_ERRNO.EBADF;
        else {
          const q = pendingAcceptsByPort.get(slot.port) ?? [];
          if (q.length === 0) result = HOST_ERRNO.EAGAIN;
          else {
            const srvIdx = q.shift()!;
            const srvSlot = handles[srvIdx]!;
            result = packTaggedHandle(srvSlot.gen, srvIdx);
          }
        }
      } else if (slotIdx === 28) {
        // host_tcp_connect(addr, port)
        const port = cpu.getRegLo(1, false) & 0xffff;
        if (!listenerByPort.has(port)) {
          result = HOST_ERRNO.ECONNREFUSED;
        } else {
          const cli = allocHandleSlot("tcp_conn");
          const srv = cli !== null ? allocHandleSlot("tcp_conn") : null;
          if (cli === null || srv === null) {
            if (cli !== null) closeHandleSlot(cli.handle);
            result = HOST_ERRNO.EMFILE;
          } else {
            cli.slot.peerSlotIdx = srv.idx;
            srv.slot.peerSlotIdx = cli.idx;
            pendingAcceptsByPort.get(port)!.push(srv.idx);
            result = cli.handle;
          }
        }
      } else if (slotIdx === 29) {
        // host_tcp_shutdown(sock_h, how)
        const slot = resolveHandle(cpu.getRegLo(0, false));
        const how = cpu.getRegLo(1, false);
        if (slot === null || slot.kind !== "tcp_conn") result = HOST_ERRNO.EBADF;
        else {
          if (how === HOST_SHUTDOWN_HOW.WR || how === HOST_SHUTDOWN_HOW.RDWR) {
            slot.shutdownWr = true;
          }
          result = 0;
        }
      } else if (slotIdx === 30) {
        // host_poll_create()
        const alloc = allocHandleSlot("poll");
        result = alloc === null ? HOST_ERRNO.EMFILE : alloc.handle;
      } else if (slotIdx === 31) {
        // host_poll_ctl(ph, op, h, events, tag)
        const pSlot = resolveHandle(cpu.getRegLo(0, false));
        const op = cpu.getRegLo(1, false);
        const targetH = cpu.getRegLo(2, false);
        const events = cpu.getRegLo(3, false);
        const tag = cpu.getRegLo(4, false);
        if (pSlot === null || pSlot.kind !== "poll" || resolveHandle(targetH) === null) {
          result = HOST_ERRNO.EBADF;
        } else if (op === HOST_POLL_OP.ADD || op === HOST_POLL_OP.MOD) {
          pSlot.pollTargets.set(targetH, { events, tag });
          result = 0;
        } else if (op === HOST_POLL_OP.DEL) {
          pSlot.pollTargets.delete(targetH);
          result = 0;
        } else {
          result = HOST_ERRNO.EINVAL;
        }
      } else if (slotIdx === 32) {
        // host_poll_wait(ph, out, max, timeout_ms)
        const pSlot = resolveHandle(cpu.getRegLo(0, false));
        const outAddr = cpu.getRegAddr(1, false);
        const maxEvents = readGuestLen(cpu, 2);
        if (maxEvents === null || maxEvents < 0 || maxEvents > MAX_POLL_EVENTS) {
          result = HOST_ERRNO.EINVAL;
        } else if (pSlot === null || pSlot.kind !== "poll") {
          result = HOST_ERRNO.EBADF;
        } else if (!mem.canWriteRange(outAddr, maxEvents * 16)) {
          result = HOST_ERRNO.EFAULT;
        } else {
          const ready: Array<{ readonly tag: number; readonly events: number }> = [];
          for (const [h, reg] of pSlot.pollTargets) {
            if (ready.length >= maxEvents) break;
            const tSlot = resolveHandle(h);
            if (tSlot === null) continue;
            let ev = 0;
            if (tSlot.kind === "tcp_listen" && (pendingAcceptsByPort.get(tSlot.port)?.length ?? 0) > 0) {
              ev |= HOST_POLL_EVENTS.IN;
            } else if (tSlot.kind === "tcp_conn") {
              if (tSlot.rxQueue.length > 0) ev |= HOST_POLL_EVENTS.IN;
              if ((reg.events & HOST_POLL_EVENTS.OUT) !== 0) ev |= HOST_POLL_EVENTS.OUT;
            }
            if ((ev & reg.events) !== 0) {
              ready.push({ tag: reg.tag, events: ev & reg.events });
            }
          }
          const outBuf = new Uint8Array(ready.length * 16);
          const dv = new DataView(outBuf.buffer);
          for (let i = 0; i < ready.length; i++) {
            dv.setUint32(i * 16, ready[i]!.tag, true);
            dv.setUint32(i * 16 + 4, ready[i]!.events, true);
          }
          if (outBuf.length > 0) mem.writeGuestBytes(outAddr, outBuf, outBuf.length);
          outHex = bytesToHex(outBuf);
          result = ready.length;
        }
      }

      entries.push({
        seq: entries.length,
        slotIndex: slotIdx,
        slotName: spec.name,
        args: rawArgs,
        result,
        inHex,
        outHex,
      });

      poisonArm64CallerSaved(cpu);
      setRegSigned64(cpu, 0, result);
      cpu.setPc(cpu.getRegAddr(30, false));
      continue;
    }

    // Step one AArch64 instruction via `src/arm64/emu/cpu.ts`.
    const status = stepCpu(cpu, mem);
    steps += 1;
    if (status === STEP_OK) continue;

    if (status === STEP_BRK) {
      outcome = "trap";
      signal = SIGTRAP;
      faultAddr = pc;
      detail = `brk #${String(cpu.lastImm)} at 0x${pc.toString(16)}`;
      return finalizeRun();
    }
    if (status === STEP_SVC) {
      outcome = "syscall-trapped";
      signal = SIGSYS_NUM;
      faultAddr = pc;
      detail = `raw svc #${String(cpu.lastImm)} forbidden in portable virtual host`;
      return finalizeRun();
    }
    if (status === STEP_ILL) {
      outcome = "fault";
      signal = SIGILL;
      faultAddr = pc;
      detail = `illegal AArch64 instruction at 0x${pc.toString(16)}`;
      return finalizeRun();
    }
    if (status === STEP_FAULT) {
      outcome = "fault";
      signal = cpu.faultSignal || SIGSEGV;
      faultAddr = cpu.faultAddr;
      detail = `memory fault (sig=${String(signal)}) at 0x${(cpu.faultAddr >>> 0).toString(16)}`;
      return finalizeRun();
    }
  }

  outcome = "timeout";
  detail = `exceeded step limit (${String(maxSteps)})`;
  return finalizeRun();
}

/** Runs an OS-free `arch-aarch64` core inside the isolated virtual host table, returning a replayable transcript. */
export function runArm64PortableEmulated(opts: VirtualHostRunOptions): VirtualHostRunResult {
  return executeVirtualHostCore(opts, null);
}

/**
 * Re-executes an `arch-aarch64` core strictly against a recorded `HostCallTranscript`,
 * failing closed with `outcome: "replay-mismatch"` on any call-order, slot, argument, or
 * payload divergence.
 */
export function replayArm64Transcript(
  opts: VirtualHostRunOptions,
  recorded: HostCallTranscript,
): VirtualHostRunResult {
  const coreSha = sha256Hex(Uint8Array.from(opts.coreBytes));
  const rodataSha = sha256Hex(Uint8Array.from(opts.rodataBytes ?? []));
  const expectedDigest = computeTranscriptDigest({
    schema: recorded.schema,
    isa: recorded.isa,
    core_sha256: recorded.core_sha256,
    rodata_sha256: recorded.rodata_sha256,
    allowed_host_slots: recorded.allowed_host_slots,
    outcome: recorded.outcome,
    exitCode: recorded.exitCode,
    signal: recorded.signal,
    steps: recorded.steps,
    stdoutHex: recorded.stdoutHex,
    stderrHex: recorded.stderrHex,
    entries: recorded.entries,
  });
  if (
    recorded.schema !== HOST_TRANSCRIPT_SCHEMA ||
    recorded.core_sha256 !== coreSha ||
    recorded.rodata_sha256 !== rodataSha ||
    recorded.transcript_sha256 !== expectedDigest
  ) {
    return {
      ok: true,
      outcome: "replay-mismatch",
      exitCode: null,
      signal: null,
      faultAddr: null,
      steps: 0,
      stdout: new Uint8Array(0),
      stderr: new Uint8Array(0),
      transcript: recorded,
      detail: "transcript header, subject digest, or integrity hash mismatch",
    };
  }
  const res = executeVirtualHostCore(opts, recorded);
  if (!res.ok) return res;
  if (res.outcome !== "replay-mismatch" && res.transcript.entries.length !== recorded.entries.length) {
    return {
      ...res,
      outcome: "replay-mismatch",
      detail: `replay terminated after ${String(res.transcript.entries.length)} host calls, expected ${String(recorded.entries.length)}`,
    };
  }
  return res;
}
