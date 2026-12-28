/**
 * Isolated `src/xplat/` virtual host table, deterministic AArch64 portable runner, and
 * replayable host-call transcript engine built on top of `src/arm64/emu/`.
 *
 * `src/arm64/emu/` has ZERO imports from `src/xplat/` (enforced by `check:xplat`).
 * This module maps the exact `xplat-112k-v1` layout into `EmuMemory`, intercepts direct
 * `bl` calls into the 64-slot trampoline region (`CORE_VA - 0x400 .. CORE_VA - 1`),
 * poisons all AArch64 caller-saved registers/SIMD upper halves/NZCV on every host return,
 * records a bounded deterministic `HostCallTranscript`, and supports strict fail-closed replay.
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
  HOST_CONTEXT_EXTENSION_RESERVE_BYTES,
  HOST_CONTEXT_LAYOUT,
  HOST_ERRNO,
  HOST_HANDLE_MAX_GENERATION,
  HOST_HANDLE_TABLE_CAPACITY,
  HOST_MAX_PATH_BYTES,
  HOST_OPEN_FLAGS,
  HOST_POLL_EVENTS,
  HOST_POLL_OP,
  HOST_SEEK_WHENCE,
  HOST_SHUTDOWN_HOW,
  HOST_STAT_LAYOUT,
  HOST_UNLINK_FLAGS,
  nextHandleGeneration,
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
const REPLAY_ALLOC_MIN_VA = 0x40000000;
const REPLAY_ALLOC_MAX_VA = 0x70000000;
const MAX_IO_BYTES = 4 * 1024 * 1024;
const MAX_OUTPUT_BYTES = 1024 * 1024;
const MAX_POLL_EVENTS = 1024;
const MAX_SLEEP_NS = 3600 * 1_000_000_000;
const MAX_VFS_CHUNK_SIZE = 4096;
const DEFAULT_MAX_VFS_BYTES = 8 * 1024 * 1024;
const MAX_VFS_FILE_LOGICAL_SIZE = 64 * 1024 * 1024;
const MAX_VFS_INODES = 4096;
const MAX_TCP_RX_BYTES = 256 * 1024;
const DEFAULT_MAX_TRANSCRIPT_ENTRIES = 16_384;
const DEFAULT_MAX_TRANSCRIPT_BYTES = 2 * 1024 * 1024;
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
  /** Hex-encoded bytes copied from guest memory (for `host_write` and all `ptr_r` arguments). */
  readonly inHex: string;
  /** Hex-encoded bytes written into guest memory (for `ptr_w` output buffers). */
  readonly outHex: string;
};

export type VirtualHostOutcome =
  | "exited"
  | "returned"
  | "fault"
  | "trap"
  | "syscall-trapped"
  | "timeout"
  | "transcript-cap"
  | "replay-mismatch";

export type HostCallTranscript = {
  readonly schema: typeof HOST_TRANSCRIPT_SCHEMA;
  readonly isa: "aarch64";
  readonly core_sha256: string;
  readonly rodata_sha256: string;
  readonly allowed_host_slots: readonly string[];
  readonly argv: readonly string[];
  readonly env: readonly string[];
  readonly outcome: VirtualHostOutcome;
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
  /** Hard ceiling on allocated VFS backing bytes (default 8 MiB). */
  readonly maxVfsBytes?: number;
  /** Optional starting handle generation (`1..0xFFFF`, default `1`) for retirement testing. */
  readonly initialHandleGen?: number;
  /** Hard ceiling on transcript entry count (default 16,384). */
  readonly maxTranscriptEntries?: number;
  /** Hard ceiling on total transcript payload bytes (default 2 MiB). */
  readonly maxTranscriptBytes?: number;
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
  /**
   * Guest memory regions to copy out when the run ends, so a caller can inspect what the
   * guest rendered rather than only what it wrote to stdout. Read-only observation: the
   * regions never affect the run, the transcript, or the replay digest.
   */
  readonly snapshotRegions?: readonly VirtualMemorySnapshotRegion[];
};

/** A guest memory range to copy out after a run, in the same order the result reports them. */
export type VirtualMemorySnapshotRegion = {
  readonly va: number;
  readonly length: number;
};

export type VirtualHostRunResult =
  | {
      readonly ok: true;
      readonly outcome: VirtualHostOutcome;
      readonly exitCode: number | null;
      readonly signal: number | null;
      readonly faultAddr: number | null;
      readonly steps: number;
      readonly stdout: Uint8Array;
      readonly stderr: Uint8Array;
      readonly transcript: HostCallTranscript;
      readonly detail: string;
      /** One entry per `snapshotRegions` entry, in that order; empty when a region is unreadable. */
      readonly snapshots?: readonly Uint8Array[];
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

/**
 * Exact signed two's-complement conversion from `(lo, hi)` 32-bit words without losing
 * precision on negative values in `[-2^53, -1]` (avoids double rounding around `2^64`).
 */
function u64ToSigned(lo: number, hi: number): number {
  const uLo = lo >>> 0;
  const uHi = hi >>> 0;
  if ((uHi & 0x80000000) === 0) {
    return uHi * 0x1_0000_0000 + uLo;
  }
  return (uHi | 0) * 0x1_0000_0000 + uLo;
}

function setRegSigned64(cpu: Arm64Cpu, reg: number, value: number): void {
  if (value >= 0) {
    addrToU64(value);
    cpu.setReg(reg, ARITH_OUT[0] as number, ARITH_OUT[1] as number, true, false);
    return;
  }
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

/**
 * Sparse inode-backed virtual filesystem node.
 *
 * File bytes are stored lazily in 4 KiB chunks (`chunks: Map<chunkIdx, Uint8Array>`),
 * so sparse seeks never allocate hole pages and hard links share the same inode (`nlink`)
 * without copying file data. Open handles hold a direct `inode` reference (`openRefs`),
 * preserving POSIX open-after-rename and open-after-unlink semantics.
 */
type VfsInode = {
  readonly id: number;
  readonly kind: "file" | "dir";
  readonly chunks: Map<number, Uint8Array>;
  size: number;
  mode: number;
  atimeSec: number;
  mtimeSec: number;
  nlink: number;
  openRefs: number;
};

type HandleKind = "stdio" | "file" | "dir" | "tcp_listen" | "tcp_conn" | "poll";

type VirtualHandleSlot = {
  active: boolean;
  retired: boolean;
  gen: number;
  kind: HandleKind;
  inode: VfsInode | null;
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
    argv: transcript.argv,
    env: transcript.env,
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
  if (hi !== 0 && (hi & 0x80000000) !== 0) return null;
  if (hi > 0x001fffff) return null;
  return hi * 0x1_0000_0000 + lo;
}

function readGuestPath(
  mem: EmuMemory,
  ptr: number,
  plen: number | null,
): { readonly ok: true; readonly path: string } | { readonly ok: false; readonly errno: number } {
  if (plen === null || plen <= 0) return { ok: false, errno: HOST_ERRNO.EINVAL };
  if (plen > HOST_MAX_PATH_BYTES) return { ok: false, errno: HOST_ERRNO.ENAMETOOLONG };
  const bytes = mem.readGuestBytes(ptr, plen, HOST_MAX_PATH_BYTES);
  if (bytes === null) return { ok: false, errno: HOST_ERRNO.EFAULT };
  for (let i = 0; i < bytes.length; i++) {
    if (bytes[i] === 0) return { ok: false, errno: HOST_ERRNO.EINVAL };
  }
  return { ok: true, path: Buffer.from(bytes).toString("utf8") };
}

/**
 * Captures all pointed-to `ptr_r` input slices for a host call in a canonical hex encoding
 * used identically by live recording and strict replay verification.
 */
function captureHostInputHex(
  spec: HostSlotSpec,
  cpu: Arm64Cpu,
  mem: EmuMemory,
): string {
  const chunks: Uint8Array[] = [];
  for (let ai = 0; ai < spec.args.length; ai++) {
    const arg = spec.args[ai]!;
    if (arg.kind !== "ptr_r") continue;
    const addr = cpu.getRegAddr(ai, false);
    let byteLen = arg.fixedBytes;
    if (arg.lenArgIndex >= 0) {
      const lenVal = readGuestLen(cpu, arg.lenArgIndex);
      if (lenVal === null) continue;
      byteLen = Math.min(lenVal, MAX_IO_BYTES);
    }
    if (byteLen <= 0) continue;
    const slice = mem.readGuestBytes(addr, byteLen, MAX_IO_BYTES);
    if (slice === null) continue;
    if (spec.index === 2 && spec.args.length === 3) {
      // Single buffer `host_write`: record raw bytes directly.
      return bytesToHex(slice);
    }
    const header = new Uint8Array(8);
    const dv = new DataView(header.buffer);
    dv.setUint32(0, ai, true);
    dv.setUint32(4, slice.length, true);
    chunks.push(header);
    chunks.push(slice);
  }
  if (chunks.length === 0) return "";
  let total = 0;
  for (let i = 0; i < chunks.length; i++) total += chunks[i]!.length;
  const combined = new Uint8Array(total);
  let pos = 0;
  for (let i = 0; i < chunks.length; i++) {
    combined.set(chunks[i]!, pos);
    pos += chunks[i]!.length;
  }
  return bytesToHex(combined);
}

/**
 * Deterministic upper bound on the `outHex` payload bytes a host call can record, computed
 * strictly from `(spec, cpu)` before dispatch so live execution and replay enforce the exact
 * same pre-dispatch `maxTranscriptBytes` boundary (zero trust in `recorded.outcome`).
 */
function estimateMaxOutputBytes(spec: HostSlotSpec, cpu: Arm64Cpu): number {
  let total = 0;
  for (let ai = 0; ai < spec.args.length; ai++) {
    const arg = spec.args[ai]!;
    if (arg.kind !== "ptr_w") continue;
    if (arg.lenArgIndex >= 0) {
      const lenVal = readGuestLen(cpu, arg.lenArgIndex);
      if (lenVal === null || lenVal <= 0) continue;
      if (arg.fixedBytes > 0) {
        total += Math.min(lenVal, MAX_POLL_EVENTS) * arg.fixedBytes;
      } else {
        total += Math.min(lenVal, MAX_IO_BYTES);
      }
    } else if (arg.fixedBytes > 0) {
      total += arg.fixedBytes;
    }
  }
  return total;
}

function packHostStatBytes(node: VfsInode): Uint8Array {
  const out = new Uint8Array(HOST_STAT_LAYOUT.sizeBytes);
  const view = new DataView(out.buffer);
  view.setBigInt64(HOST_STAT_LAYOUT.sizeOffset, BigInt(node.size), true);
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
 * `EmuMemory`, dynamically sizing the pointer arrays so they never collide with strings,
 * and failing closed with `context-overflow` if `argv`/`env` exceed the 16 KiB region.
 */
function setupVirtualMachine(opts: VirtualHostRunOptions):
  | { readonly ok: true; readonly cpu: Arm64Cpu; readonly mem: EmuMemory }
  | { readonly ok: false; readonly code: string; readonly message: string } {
  const argv = opts.argv ?? ["app"];
  const env = opts.env ?? [];

  const ptrSectionBytes = (argv.length + 1 + env.length + 1) * 8;
  const strStart = ((HOST_CONTEXT_EXTENSION_RESERVE_BYTES + ptrSectionBytes + 15) & ~15) >>> 0;

  const encodedArgv: Buffer[] = [];
  let totalStrBytes = 0;
  for (let i = 0; i < argv.length; i++) {
    const b = Buffer.from(argv[i]!, "utf8");
    encodedArgv.push(b);
    totalStrBytes += b.length + 1;
  }
  const encodedEnv: Buffer[] = [];
  for (let i = 0; i < env.length; i++) {
    const b = Buffer.from(env[i]!, "utf8");
    encodedEnv.push(b);
    totalStrBytes += b.length + 1;
  }
  if (strStart + totalStrBytes > VIRTUAL_HOST_LAYOUT.contextBytes) {
    return {
      ok: false,
      code: "context-overflow",
      message: `argv/env (${String(strStart + totalStrBytes)} B) exceeds ${String(VIRTUAL_HOST_LAYOUT.contextBytes)} B HostContext region`,
    };
  }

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

  // Map HostContext (0x60020000..0x60023FFF): write pointer tables in [64..strStart) and strings in [strStart..), then flip PERM_R!
  mem.mapPages(VIRTUAL_HOST_LAYOUT.contextVa, VIRTUAL_HOST_LAYOUT.contextBytes, PERM_R | PERM_W, true);
  const ctxBuf = new Uint8Array(VIRTUAL_HOST_LAYOUT.contextBytes);
  const ctxView = new DataView(ctxBuf.buffer);

  let strCursor = strStart;
  const argvPtrs: number[] = [];
  for (let i = 0; i < encodedArgv.length; i++) {
    const b = encodedArgv[i]!;
    ctxBuf.set(b, strCursor);
    ctxBuf[strCursor + b.length] = 0;
    argvPtrs.push(VIRTUAL_HOST_LAYOUT.contextVa + strCursor);
    strCursor += b.length + 1;
  }
  const envPtrs: number[] = [];
  for (let i = 0; i < encodedEnv.length; i++) {
    const b = encodedEnv[i]!;
    ctxBuf.set(b, strCursor);
    ctxBuf[strCursor + b.length] = 0;
    envPtrs.push(VIRTUAL_HOST_LAYOUT.contextVa + strCursor);
    strCursor += b.length + 1;
  }

  let ptrCursor = HOST_CONTEXT_EXTENSION_RESERVE_BYTES;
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
  cpu.setRegAddr(0, VIRTUAL_HOST_LAYOUT.contextVa, false);
  cpu.setRegAddr(30, VIRTUAL_HOST_LAYOUT.returnSentinel, false);
  cpu.setRegAddr(31, stackTop, true);
  cpu.setPc(VIRTUAL_HOST_LAYOUT.coreVa);

  return { ok: true, cpu, mem };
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

  const setup = setupVirtualMachine(opts);
  if (!setup.ok) {
    return { ok: false, code: setup.code, offset: 0, message: setup.message };
  }
  const { cpu, mem } = setup;

  const maxSteps = opts.maxSteps ?? DEFAULT_MAX_STEPS;
  const maxVfsBytes = Math.min(opts.maxVfsBytes ?? DEFAULT_MAX_VFS_BYTES, DEFAULT_MAX_VFS_BYTES * 8);
  const maxTranscriptEntries = Math.min(
    opts.maxTranscriptEntries ?? DEFAULT_MAX_TRANSCRIPT_ENTRIES,
    DEFAULT_MAX_TRANSCRIPT_ENTRIES,
  );
  const maxTranscriptBytes = Math.min(
    opts.maxTranscriptBytes ?? DEFAULT_MAX_TRANSCRIPT_BYTES,
    DEFAULT_MAX_TRANSCRIPT_BYTES,
  );

  // Virtual host state: stdio, 1024-entry tagged handle table, allocations, clocks, PRNG, sparse inode VFS, loopback net.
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

  // Sparse inode-backed VFS with total allocated backing-byte accounting.
  let nextInodeId = 1;
  let vfsAllocatedBytes = 0;
  let vfsLiveInodes = 0;
  const vfs = new Map<string, VfsInode>();

  const createInode = (kind: "file" | "dir", mode: number): VfsInode | null => {
    if (vfsLiveInodes >= MAX_VFS_INODES) return null;
    vfsLiveInodes += 1;
    const nowSec = Math.floor(wallNs / 1e9);
    const id = nextInodeId;
    nextInodeId += 1;
    return {
      id,
      kind,
      chunks: new Map<number, Uint8Array>(),
      size: 0,
      mode,
      atimeSec: nowSec,
      mtimeSec: nowSec,
      nlink: 1,
      openRefs: 0,
    };
  };

  const reclaimInodeIfUnreferenced = (inode: VfsInode): void => {
    if (inode.nlink > 0 || inode.openRefs > 0) return;
    vfsAllocatedBytes -= inode.chunks.size * MAX_VFS_CHUNK_SIZE;
    if (vfsAllocatedBytes < 0) vfsAllocatedBytes = 0;
    inode.chunks.clear();
    inode.size = 0;
    vfsLiveInodes -= 1;
  };

  const truncateInode = (inode: VfsInode): void => {
    vfsAllocatedBytes -= inode.chunks.size * MAX_VFS_CHUNK_SIZE;
    if (vfsAllocatedBytes < 0) vfsAllocatedBytes = 0;
    inode.chunks.clear();
    inode.size = 0;
  };

  const writeInodeSparse = (inode: VfsInode, startPos: number, data: Uint8Array): number => {
    const endPos = startPos + data.length;
    if (startPos < 0 || endPos > MAX_VFS_FILE_LOGICAL_SIZE) return HOST_ERRNO.ENOMEM;
    // Pre-check how many brand-new 4 KiB sparse chunks are needed before mutating.
    let newChunksNeeded = 0;
    const firstChunk = Math.floor(startPos / MAX_VFS_CHUNK_SIZE);
    const lastChunk = data.length === 0 ? firstChunk - 1 : Math.floor((endPos - 1) / MAX_VFS_CHUNK_SIZE);
    for (let c = firstChunk; c <= lastChunk; c++) {
      if (!inode.chunks.has(c)) newChunksNeeded += 1;
    }
    if (vfsAllocatedBytes + newChunksNeeded * MAX_VFS_CHUNK_SIZE > maxVfsBytes) {
      return HOST_ERRNO.ENOMEM;
    }
    let srcPos = 0;
    let cur = startPos;
    while (srcPos < data.length) {
      const cIdx = Math.floor(cur / MAX_VFS_CHUNK_SIZE);
      const cOff = cur - cIdx * MAX_VFS_CHUNK_SIZE;
      const take = Math.min(data.length - srcPos, MAX_VFS_CHUNK_SIZE - cOff);
      let page = inode.chunks.get(cIdx);
      if (page === undefined) {
        page = new Uint8Array(MAX_VFS_CHUNK_SIZE);
        inode.chunks.set(cIdx, page);
        vfsAllocatedBytes += MAX_VFS_CHUNK_SIZE;
      }
      page.set(data.subarray(srcPos, srcPos + take), cOff);
      srcPos += take;
      cur += take;
    }
    if (endPos > inode.size) inode.size = endPos;
    return data.length;
  };

  const readInodeSparse = (inode: VfsInode, startPos: number, len: number): Uint8Array => {
    const avail = Math.max(0, Math.min(len, inode.size - startPos));
    const out = new Uint8Array(avail);
    let dstPos = 0;
    let cur = startPos;
    while (dstPos < avail) {
      const cIdx = Math.floor(cur / MAX_VFS_CHUNK_SIZE);
      const cOff = cur - cIdx * MAX_VFS_CHUNK_SIZE;
      const take = Math.min(avail - dstPos, MAX_VFS_CHUNK_SIZE - cOff);
      const page = inode.chunks.get(cIdx);
      if (page !== undefined) {
        out.set(page.subarray(cOff, cOff + take), dstPos);
      }
      // Sparse hole stays zero-filled in `out`.
      dstPos += take;
      cur += take;
    }
    return out;
  };

  const rootInode = createInode("dir", 0o755)!;
  vfs.set("/", rootInode);
  const initialFiles = opts.initialFiles ?? [];
  for (let i = 0; i < initialFiles.length; i++) {
    const f = initialFiles[i]!;
    const norm = normalizeVirtualPath("/", f.path);
    if (norm === null || norm === "/") {
      return { ok: false, code: "vfs-init-invalid-path", offset: 0, message: `invalid initialFiles path '${f.path}'` };
    }
    const node = createInode("file", f.mode ?? 0o644);
    if (node === null) {
      return { ok: false, code: "vfs-init-overflow", offset: 0, message: `initialFiles exceeded max VFS inode limit (${String(MAX_VFS_INODES)})` };
    }
    const written = writeInodeSparse(node, 0, f.content);
    if (written < 0) {
      return {
        ok: false,
        code: "vfs-init-overflow",
        offset: 0,
        message: `initialFiles '${f.path}' (${String(f.content.length)} B) exceeded VFS backing-byte budget (${String(maxVfsBytes)} B)`,
      };
    }
    vfs.set(norm, node);
  }
  const cwd = "/";

  const initialGen =
    opts.initialHandleGen !== undefined &&
    Number.isInteger(opts.initialHandleGen) &&
    opts.initialHandleGen >= 1 &&
    opts.initialHandleGen <= HOST_HANDLE_MAX_GENERATION
      ? opts.initialHandleGen
      : 1;

  const handles: VirtualHandleSlot[] = [];
  for (let i = 0; i < HOST_HANDLE_TABLE_CAPACITY; i++) {
    handles.push({
      active: i <= 2,
      retired: false,
      gen: i <= 2 ? 0 : initialGen,
      kind: "stdio",
      inode: null,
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

  const listenerByPort = new Map<number, number>();
  const pendingAcceptsByPort = new Map<number, number[]>();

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
      if (!slot.active && !slot.retired) {
        slot.active = true;
        slot.kind = kind;
        slot.inode = null;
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

  const closeHandleSlot = (rawHandle: number, mode: "close" | "dir_close"): number => {
    const uHandle = rawHandle >>> 0;
    const unpacked = unpackTaggedHandle(uHandle);
    if (unpacked === null || unpacked.isStdio) return HOST_ERRNO.EBADF;
    const slot = handles[unpacked.idx]!;
    if (!slot.active || slot.retired || slot.gen !== unpacked.gen) return HOST_ERRNO.EBADF;
    if (mode === "dir_close") {
      if (slot.kind !== "dir") return HOST_ERRNO.EBADF;
    } else {
      if (slot.kind === "dir" || slot.kind === "stdio") return HOST_ERRNO.EBADF;
    }
    if (slot.kind === "tcp_listen") {
      listenerByPort.delete(slot.port);
      pendingAcceptsByPort.delete(slot.port);
    }
    if (slot.kind === "tcp_listen" || slot.kind === "tcp_conn") {
      for (let pi = 3; pi < HOST_HANDLE_TABLE_CAPACITY; pi++) {
        const pSlot = handles[pi]!;
        if (pSlot.active && pSlot.kind === "poll") {
          pSlot.pollTargets.delete(uHandle);
        }
      }
    }
    if (slot.inode !== null) {
      slot.inode.openRefs -= 1;
      reclaimInodeIfUnreferenced(slot.inode);
      slot.inode = null;
    }
    slot.active = false;
    const nextGen = nextHandleGeneration(slot.gen);
    if (nextGen === null) {
      slot.retired = true;
    } else {
      slot.gen = nextGen;
    }
    slot.rxQueue = [];
    slot.pollTargets.clear();
    return 0;
  };

  const entries: HostCallTranscriptEntry[] = [];
  let transcriptBytes = 0;
  let replayCursor = 0;
  let steps = 0;
  let outcome: VirtualHostOutcome = "timeout";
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
      argv: opts.argv !== undefined ? [...opts.argv] : ["app"],
      env: opts.env !== undefined ? [...opts.env] : [],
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
      ...(opts.snapshotRegions === undefined
        ? {}
        : { snapshots: opts.snapshotRegions.map((r) => mem.readGuestBytes(r.va, r.length) ?? new Uint8Array(0)) }),
    };
  };

  const appendTranscriptEntry = (entry: HostCallTranscriptEntry): boolean => {
    const addedBytes = Math.ceil((entry.inHex.length + entry.outHex.length) / 2) + 64;
    if (entries.length + 1 > maxTranscriptEntries || transcriptBytes + addedBytes > maxTranscriptBytes) {
      outcome = "transcript-cap";
      detail = `exceeded transcript cap (entries=${String(entries.length + 1)}/${String(maxTranscriptEntries)}, bytes=${String(transcriptBytes + addedBytes)}/${String(maxTranscriptBytes)})`;
      return false;
    }
    entries.push(entry);
    transcriptBytes += addedBytes;
    return true;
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
      // Every host dispatch counts against `maxSteps` so self-returning x30 loops always terminate cleanly.
      steps += 1;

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
      const capturedInHex = captureHostInputHex(spec, cpu, mem);

      // Check transcript entry & total byte caps (input + worst-case `ptr_w` output) BEFORE executing
      // any host side effects or dispatch, so live runs and replay independently hit `transcript-cap`
      // at the exact same call for both `inHex`- and `outHex`-bounded recordings.
      const preDispatchAddedBytes = Math.ceil(capturedInHex.length / 2) + estimateMaxOutputBytes(spec, cpu) + 64;
      if (entries.length + 1 > maxTranscriptEntries || transcriptBytes + preDispatchAddedBytes > maxTranscriptBytes) {
        outcome = "transcript-cap";
        detail = `exceeded transcript cap (entries=${String(entries.length + 1)}/${String(maxTranscriptEntries)}, bytes=${String(transcriptBytes + preDispatchAddedBytes)}/${String(maxTranscriptBytes)})`;
        return finalizeRun();
      }

      // Replay mode: verify slot, arguments, AND all pointed-to `ptr_r` input bytes against recording.
      // Note: if replay independently hit `maxTranscriptEntries` or `maxTranscriptBytes` above, it has
      // already returned `transcript-cap`; reaching `replayCursor >= entries.length` here means the
      // configured budgets still allow more calls, so any truncated transcript MUST fail closed.
      if (replaySource !== null) {
        if (replayCursor >= replaySource.entries.length) {
          outcome = "replay-mismatch";
          detail = `extra host call '${spec.name}' at seq ${String(replayCursor)} past recorded transcript`;
          return finalizeRun();
        }
        const rec = replaySource.entries[replayCursor]!;
        replayCursor += 1;

        if (slotIdx === 2 && capturedInHex.length > 0) {
          const raw = hexToBytes(capturedInHex);
          const h = cpu.getRegLo(0, false);
          if (h === 1) {
            for (let i = 0; i < raw.length && stdoutChunks.length < MAX_OUTPUT_BYTES; i++) stdoutChunks.push(raw[i]!);
          } else if (h === 2) {
            for (let i = 0; i < raw.length && stderrChunks.length < MAX_OUTPUT_BYTES; i++) stderrChunks.push(raw[i]!);
          }
        }

        const argsMatch =
          rec.slotIndex === slotIdx &&
          rec.args.length === rawArgs.length &&
          rec.args.every((v, idx) => v === rawArgs[idx]) &&
          rec.inHex === capturedInHex;

        if (!argsMatch) {
          outcome = "replay-mismatch";
          detail = `replay mismatch at seq ${String(rec.seq)}: expected ${rec.slotName}(${rec.args.join(",")}) in=${rec.inHex.slice(0, 32)}, got ${spec.name}(${rawArgs.join(",")}) in=${capturedInHex.slice(0, 32)}`;
          return finalizeRun();
        }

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
        if (slotIdx === 4 && rec.result >= 0) {
          const reqLen = readGuestLen(cpu, 0);
          if (reqLen === null || reqLen <= 0 || reqLen > MAX_ALLOC_CAP) {
            outcome = "replay-mismatch";
            detail = "replay host_mem_alloc invalid size";
            return finalizeRun();
          }
          const aligned = Math.ceil(reqLen / EMU_PAGE_SIZE) * EMU_PAGE_SIZE;
          if (
            !Number.isSafeInteger(rec.result) ||
            rec.result < REPLAY_ALLOC_MIN_VA ||
            rec.result % EMU_PAGE_SIZE !== 0 ||
            !Number.isSafeInteger(rec.result + aligned) ||
            rec.result + aligned > REPLAY_ALLOC_MAX_VA ||
            !mem.mapFreshPages(rec.result, aligned, PERM_R | PERM_W, true)
          ) {
            outcome = "replay-mismatch";
            detail = `replay host_mem_alloc refused invalid or overlapping range 0x${rec.result.toString(16)} (${String(aligned)} B)`;
            return finalizeRun();
          }
          liveAllocs.set(rec.result, aligned);
        } else if (slotIdx === 5 && rec.result === 0) {
          const ptr = cpu.getRegAddr(0, false);
          const reqLen = readGuestLen(cpu, 1);
          const mapped = liveAllocs.get(ptr);
          const aligned = reqLen !== null && reqLen > 0 ? Math.ceil(reqLen / EMU_PAGE_SIZE) * EMU_PAGE_SIZE : 0;
          if (mapped === undefined || aligned <= 0 || aligned > mapped) {
            outcome = "replay-mismatch";
            detail = `replay host_mem_free invalid live allocation 0x${ptr.toString(16)}`;
            return finalizeRun();
          }
          mem.unmapPages(ptr, mapped);
          liveAllocs.delete(ptr);
        }

        if (!appendTranscriptEntry(rec)) return finalizeRun();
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
      let outHex = "";

      if (slotIdx === 0) {
        const code = cpu.getRegLo(0, false) & 0xff;
        if (
          !appendTranscriptEntry({
            seq: entries.length,
            slotIndex: 0,
            slotName: spec.name,
            args: rawArgs,
            result: 0,
            inHex: capturedInHex,
            outHex: "",
          })
        ) {
          return finalizeRun();
        }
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
          const node = slot.inode;
          if (node === null || node.kind !== "file") {
            result = HOST_ERRNO.EBADF;
          } else {
            const slice = readInodeSparse(node, slot.offset, len);
            mem.writeGuestBytes(bufAddr, slice, slice.length);
            slot.offset += slice.length;
            outHex = bytesToHex(slice);
            result = slice.length;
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
          } else if (slot.kind === "stdio") {
            const target = h === 1 ? stdoutChunks : stderrChunks;
            for (let i = 0; i < data.length && target.length < MAX_OUTPUT_BYTES; i++) target.push(data[i]!);
            result = data.length;
          } else if (slot.kind === "file") {
            const node = slot.inode;
            if (node === null || node.kind !== "file") {
              result = HOST_ERRNO.EBADF;
            } else {
              const startPos = slot.append ? node.size : slot.offset;
              const written = writeInodeSparse(node, startPos, data);
              if (written < 0) {
                result = written;
              } else {
                slot.offset = startPos + written;
                result = written;
              }
            }
          } else if (slot.kind === "tcp_conn") {
            const peer = slot.peerSlotIdx >= 0 ? handles[slot.peerSlotIdx] : undefined;
            if (peer === undefined || !peer.active) {
              result = HOST_ERRNO.EPIPE;
            } else if (peer.rxQueue.length + data.length > MAX_TCP_RX_BYTES) {
              result = HOST_ERRNO.EAGAIN;
            } else {
              for (let i = 0; i < data.length; i++) peer.rxQueue.push(data[i]!);
              result = data.length;
            }
          } else {
            result = HOST_ERRNO.EBADF;
          }
        }
      } else if (slotIdx === 3) {
        result = closeHandleSlot(cpu.getRegLo(0, false), "close");
      } else if (slotIdx === 17) {
        result = closeHandleSlot(cpu.getRegLo(0, false), "dir_close");
      } else if (slotIdx === 4) {
        // host_mem_alloc(len): `allocAnonymous` returns `-1` (<= 0) on budget exhaustion -> canonical `-ENOMEM`.
        const reqLen = readGuestLen(cpu, 0);
        if (reqLen === null || reqLen <= 0) {
          result = HOST_ERRNO.EINVAL;
        } else if (reqLen > MAX_ALLOC_CAP) {
          result = HOST_ERRNO.ENOMEM;
        } else {
          const aligned = Math.ceil(reqLen / EMU_PAGE_SIZE) * EMU_PAGE_SIZE;
          const addr = mem.allocAnonymous(aligned, PERM_R | PERM_W);
          if (addr <= 0) {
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
        result = monoNs;
        monoNs += 1000;
      } else if (slotIdx === 7) {
        result = wallNs;
      } else if (slotIdx === 8) {
        const ns = readGuestLen(cpu, 0);
        if (ns === null || ns > MAX_SLEEP_NS) {
          result = HOST_ERRNO.EINVAL;
        } else {
          monoNs += ns;
          wallNs += ns;
          result = 0;
        }
      } else if (slotIdx === 9) {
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
              let created = false;
              if (node === undefined) {
                const fresh = createInode("file", mode);
                if (fresh === null) {
                  result = HOST_ERRNO.ENOMEM;
                } else {
                  node = fresh;
                  vfs.set(norm, node);
                  created = true;
                }
              } else if (trunc) {
                truncateInode(node);
              }
              if (node !== undefined) {
                const alloc = allocHandleSlot("file");
                if (alloc === null) {
                  if (created) {
                    vfs.delete(norm);
                    node.nlink = 0;
                    reclaimInodeIfUnreferenced(node);
                  }
                  result = HOST_ERRNO.EMFILE;
                } else {
                  const access = flags & HOST_OPEN_FLAGS.ACCESS_MASK;
                  alloc.slot.inode = node;
                  node.openRefs += 1;
                  alloc.slot.offset = 0;
                  alloc.slot.readable = access === HOST_OPEN_FLAGS.RDONLY || access === HOST_OPEN_FLAGS.RDWR;
                  alloc.slot.writable = access === HOST_OPEN_FLAGS.WRONLY || access === HOST_OPEN_FLAGS.RDWR;
                  alloc.slot.append = (flags & HOST_OPEN_FLAGS.APPEND) !== 0;
                  result = alloc.handle;
                }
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
        // host_fstat(h, out) — reads directly from handle's inode (works even after rename/unlink!)
        const slot = resolveHandle(cpu.getRegLo(0, false));
        const outAddr = cpu.getRegAddr(1, false);
        const node = slot !== null && slot.kind === "file" ? slot.inode : null;
        if (node === null) {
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
          if (node === undefined || norm === null) {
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
              alloc.slot.inode = node;
              node.openRefs += 1;
              alloc.slot.dirEntries = childNames;
              alloc.slot.dirCursor = 0;
              result = alloc.handle;
            }
          }
        }
      } else if (slotIdx === 16) {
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
            const dirNode = createInode("dir", mode);
            if (dirNode === null) {
              result = HOST_ERRNO.ENOMEM;
            } else {
              vfs.set(norm, dirNode);
              result = 0;
            }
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
                node.nlink -= 1;
                reclaimInodeIfUnreferenced(node);
                result = 0;
              }
            }
          } else {
            if (node.kind === "dir") result = HOST_ERRNO.EISDIR;
            else {
              vfs.delete(norm);
              node.nlink -= 1;
              reclaimInodeIfUnreferenced(node);
              result = 0;
            }
          }
        }
      } else if (slotIdx === 20) {
        // host_rename(old, ol, nw, nl) — preserves inode identity for open handles!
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
            const displaced = vfs.get(nNew);
            if (displaced !== undefined && displaced !== node) {
              displaced.nlink -= 1;
              reclaimInodeIfUnreferenced(displaced);
            }
            vfs.delete(nOld);
            vfs.set(nNew, node);
            result = 0;
          }
        }
      } else if (slotIdx === 21) {
        // host_link(old, ol, nw, nl, sym) — hard-links share the same VfsInode (zero byte copy!).
        const pOld = readGuestPath(mem, cpu.getRegAddr(0, false), readGuestLen(cpu, 1));
        const pNew = readGuestPath(mem, cpu.getRegAddr(2, false), readGuestLen(cpu, 3));
        if (!pOld.ok) result = pOld.errno;
        else if (!pNew.ok) result = pNew.errno;
        else {
          const nOld = normalizeVirtualPath(cwd, pOld.path);
          const nNew = normalizeVirtualPath(cwd, pNew.path);
          const node = nOld !== null ? vfs.get(nOld) : undefined;
          if (nOld === null || nNew === null || node === undefined || !vfs.has(parentPath(nNew))) result = HOST_ERRNO.ENOENT;
          else if (vfs.has(nNew)) result = HOST_ERRNO.EEXIST;
          else if (node.kind === "dir") result = HOST_ERRNO.EISDIR;
          else {
            node.nlink += 1;
            vfs.set(nNew, node);
            result = 0;
          }
        }
      } else if (slotIdx === 22) {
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
        // host_seek(h, off, whence) — uses exact signed 64-bit `off` and handle's inode!
        const slot = resolveHandle(cpu.getRegLo(0, false));
        const off = rawArgs[1]!;
        const whence = cpu.getRegLo(2, false);
        const node = slot !== null && slot.kind === "file" ? slot.inode : null;
        if (slot === null || node === null) result = HOST_ERRNO.EBADF;
        else {
          let target = -1;
          if (whence === HOST_SEEK_WHENCE.SET) target = off;
          else if (whence === HOST_SEEK_WHENCE.CUR) target = slot.offset + off;
          else if (whence === HOST_SEEK_WHENCE.END) target = node.size + off;
          if (target < 0 || target > MAX_VFS_FILE_LOGICAL_SIZE) result = HOST_ERRNO.EINVAL;
          else {
            slot.offset = target;
            result = target;
          }
        }
      } else if (slotIdx === 26) {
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
        const port = cpu.getRegLo(1, false) & 0xffff;
        if (!listenerByPort.has(port)) {
          result = HOST_ERRNO.ECONNREFUSED;
        } else {
          const cli = allocHandleSlot("tcp_conn");
          const srv = cli !== null ? allocHandleSlot("tcp_conn") : null;
          if (cli === null || srv === null) {
            if (cli !== null) closeHandleSlot(cli.handle, "close");
            result = HOST_ERRNO.EMFILE;
          } else {
            cli.slot.peerSlotIdx = srv.idx;
            srv.slot.peerSlotIdx = cli.idx;
            pendingAcceptsByPort.get(port)!.push(srv.idx);
            result = cli.handle;
          }
        }
      } else if (slotIdx === 29) {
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
        const alloc = allocHandleSlot("poll");
        result = alloc === null ? HOST_ERRNO.EMFILE : alloc.handle;
      } else if (slotIdx === 31) {
        const pSlot = resolveHandle(cpu.getRegLo(0, false));
        const op = cpu.getRegLo(1, false);
        const targetH = cpu.getRegLo(2, false);
        const events = cpu.getRegLo(3, false);
        const tag = cpu.getRegLo(4, false);
        const targetSlot = resolveHandle(targetH);
        const pollableTarget = targetSlot !== null && (targetSlot.kind === "tcp_listen" || targetSlot.kind === "tcp_conn");
        if (pSlot === null || pSlot.kind !== "poll" || !pollableTarget) {
          result = HOST_ERRNO.EBADF;
        } else if (op === HOST_POLL_OP.ADD || op === HOST_POLL_OP.MOD) {
          pSlot.pollTargets.set(targetH >>> 0, { events, tag });
          result = 0;
        } else if (op === HOST_POLL_OP.DEL) {
          pSlot.pollTargets.delete(targetH >>> 0);
          result = 0;
        } else {
          result = HOST_ERRNO.EINVAL;
        }
      } else if (slotIdx === 32) {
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

      if (
        !appendTranscriptEntry({
          seq: entries.length,
          slotIndex: slotIdx,
          slotName: spec.name,
          args: rawArgs,
          result,
          inHex: capturedInHex,
          outHex,
        })
      ) {
        return finalizeRun();
      }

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
 * failing closed with `outcome: "replay-mismatch"` on any call-order, slot, argument,
 * pointed-to input payload, entry-count, or final execution-state divergence.
 */
export function replayArm64Transcript(
  opts: VirtualHostRunOptions,
  recorded: HostCallTranscript,
): VirtualHostRunResult {
  const coreSha = sha256Hex(Uint8Array.from(opts.coreBytes));
  const rodataSha = sha256Hex(Uint8Array.from(opts.rodataBytes ?? []));
  const effectiveArgv: readonly string[] = opts.argv !== undefined ? [...opts.argv] : ["app"];
  const effectiveEnv: readonly string[] = opts.env !== undefined ? [...opts.env] : [];
  const strArrEq = (a: readonly string[] | null | undefined, b: readonly string[]): boolean => {
    if (a === null || a === undefined || !Array.isArray(a) || a.length !== b.length) return false;
    for (let i = 0; i < b.length; i++) {
      if (a[i] !== b[i]) return false;
    }
    return true;
  };
  const expectedDigest = computeTranscriptDigest({
    schema: recorded.schema,
    isa: recorded.isa,
    core_sha256: recorded.core_sha256,
    rodata_sha256: recorded.rodata_sha256,
    allowed_host_slots: recorded.allowed_host_slots,
    argv: recorded.argv,
    env: recorded.env,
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
    !strArrEq(recorded.argv, effectiveArgv) ||
    !strArrEq(recorded.env, effectiveEnv) ||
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
  if (
    res.outcome !== "replay-mismatch" &&
    (res.transcript.entries.length !== recorded.entries.length ||
      res.outcome !== recorded.outcome ||
      res.exitCode !== recorded.exitCode ||
      res.signal !== recorded.signal ||
      res.transcript.stdoutHex !== recorded.stdoutHex ||
      res.transcript.stderrHex !== recorded.stderrHex)
  ) {
    return {
      ...res,
      outcome: "replay-mismatch",
      detail: `replay final state mismatch (got outcome=${res.outcome}, exit=${String(res.exitCode)}, signal=${String(res.signal)}, calls=${String(res.transcript.entries.length)}; expected outcome=${recorded.outcome}, exit=${String(recorded.exitCode)}, signal=${String(recorded.signal)}, calls=${String(recorded.entries.length)})`,
    };
  }
  return res;
}
