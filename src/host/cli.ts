/**
 * `run-leaf`, `trace-leaf`, and `run-elf`: the host side of the evaluator's command line.
 *
 * Each takes program bytes, feeds the input, and prints one JSON verdict. `trace-leaf` also
 * prints the instruction trace, and, when given a prediction file, the first place the
 * prediction and the machine disagree.
 *
 * Bytes run only after the verifier accepts them. A leaf the verifier rejects is refused
 * before it reaches the host, because isolation is the second boundary and not the first.
 * A whole image is verified first against the project that describes it, by the same
 * verifier `zero verify-elf` runs, and an image it refuses never reaches the host.
 * `--unverified` is the explicit escape for lab work on rejected bytes, and every report
 * says whether verification happened.
 *
 * Exit status: 0 when the guest returned or exited cleanly, 1 when the bytes were refused
 * by the verifier or the run produced any other verdict (a fault, a trap, a killed
 * syscall, a limit), 2 when the command itself could not run. A non-zero status reports a
 * verdict, and the JSON is still printed.
 */
import { closeSync, constants, fstatSync, lstatSync, openSync, readFileSync, readSync } from "node:fs";

import {
  isPermanentlyForbiddenSyscall,
  resolveExecutionPolicy,
  type OperatorGrantId,
  type RunnerBackendKind,
} from "../verify/syscall-catalog.ts";
import { deriveProvedSyscallSummary } from "../verify/syscalls.ts";
import { resolveOutputModeFromFlags } from "../cli/output-mode.ts";
import { AARCH64_ARCH, DEFAULT_ARCH, archById } from "../arch/descriptor.ts";
import { defaultProfileForArch, profileByIdForArch } from "../arch/dispatch.ts";
import {
  clampLimits,
  DEFAULT_LIMITS,
  DEFAULT_SYSCALLS,
  ELF_CEILING_MAX_CODE,
  ELF_CEILING_MAX_INPUT,
  ELF_DEFAULT_MAX_CODE,
  ELF_DEFAULT_MAX_INPUT,
  ELF_DEFAULT_STACK,
  isArm64EmuBackend,
  isElfCoverageBackendAvailable,
  MAX_DEBUG_SLOTS,
  runElf,
  runGuest,
  type ElfMode,
  type ForeignRunLeafContext,
  type ForeignU64Arg,
  type GuestLimits,
  type Watchpoint,
} from "./guest-exec.ts";
import {
  MAX_DEBUG_PEEKS,
  parseGuestDebugPeekSpec,
  parseGuestDebugStackBytes,
  parseGuestDebugStackWords,
  type GuestDebugPeek,
  type GuestDebugPeekResult,
} from "./guest-debug.ts";
import {
  MAX_FOREIGN_ELF_BYTES,
  buildSymbolSubjectAndProvenance,
  parseForeignElf,
  readForeignElfFileBounded,
  resolveElfSymbol,
} from "../foreign/elf-symbols.ts";
import { resolveForeignAbiContext, type ForeignSignatureId } from "../foreign/abi.ts";
import type { ElfSymbolProvenance } from "../foreign/subject.ts";
import { parseHexInput, type WordOrder } from "../verify/parse-hex.ts";
import {
  hexToBytes,
  leafResultMatchesExpected,
  parseExpectedLeafInt,
  parseSuite,
  type ExpectedLeafInt,
} from "./runner.ts";
import { CoverageAccumulator, writeCovRawToDir } from "../coverage/collect.ts";
import { buildProjectCoverageMap } from "../coverage/map.ts";
import { loadProject, testsDigest } from "../project/project.ts";
import { digestBytes } from "../receipt/receipt.ts";
import { runForeignSymbolFuzz, runFuzz, type FuzzOptions } from "../fuzz/runner.ts";
import { runProjectFuzz } from "../fuzz/project-fuzz.ts";
import { MAX_WASM_SOURCE_BYTES, readWasmFileBounded, readWasmTextFileBounded } from "../wasm/interp/io.ts";
import {
  DEFAULT_LIMITS as WASM_DEFAULT_LIMITS,
  MAX_DECODE_MODULE_BYTES,
  WASM_HARD_MAX_MEMORY_BYTES,
} from "../wasm/interp/index.ts";
import {
  DEFAULT_WASM_FUZZ_ITERATIONS,
  DEFAULT_WASM_FUZZ_MAX_INPUT,
  DEFAULT_WASM_FUZZ_SEED,
  DEFAULT_WASM_FUZZ_SHOW,
  runWasmFuzz,
} from "../wasm/fuzz.ts";
import { parseWasmFeaturesFlags } from "../wasm/types.ts";
import { parseHexSource } from "../verify/parse-hex.ts";
import {
  lineAtOffset,
  MAX_GAP_FILL,
  measureParsedHexWithGaps,
  parseHexWithGapsFromSource,
  type ByteSourceMap,
} from "../verify/source-map.ts";
import { toHex } from "../verify/bytes.ts";
import { MAX_BSS_BYTES_USAGE, parseMaxBssBytes } from "../verify/elf.ts";
import { verifyElfAgainstProject, type ElfProjectVerdict } from "../verify/elf-project.ts";
import { imageOffsetOf, triageRun, type FaultClass, type GuestRegion } from "./fault-class.ts";
import {
  ARM64_TRACE_REGISTERS,
  TRACE_REGISTERS,
  type Failure,
  type GuestAddresses,
  type GuestFault,
  type GuestFixture,
  type GuestHwHit,
  type GuestHwSlot,
  type GuestIsolation,
  type GuestLimitsEcho,
  type GuestRun,
  type MemoryEnforcementMode,
  type TraceStep,
} from "./protocol.ts";
import { sourceForOffset, type SourceContext } from "./source-json.ts";
import { diffTrace, parsePrediction, type PredictedStep, type TraceDiff } from "./trace-diff.ts";
import { parseHexWithMap } from "../verify/source-map.ts";

const EXIT_OK: number = 0;
const EXIT_FAIL: number = 1;
const EXIT_USAGE: number = 2;

const USAGE: readonly string[] = [
  "  run-leaf   --code FILE | --code-hex HEX  [--target linux-x86_64|linux-aarch64] [--stdin FILE | --stdin-hex HEX]",
  "              [--stack-bytes N] [--peek ADDR:LEN] [--stack-words N]",
  "              [--timeout-ms N] [--cpu-ms N] [--rss-bytes N] [--timings] [--json]",
  "  trace-leaf like run-leaf, plus [--max-steps N] and [--predict FILE]",
  "  Both take [--break-offset OFF] and [--watch-addr ADDR:LEN:RW] up to four slots.",
  "  Both verify the bytes first and refuse a leaf the verifier rejects.",
  "  --unverified runs rejected bytes for lab work and says so in the report.",
  "  A run needs unprivileged namespaces; --allow-no-namespaces is the lab opt-out for",
  "  a host that cannot provide them, and the report records which way it went.",
];

/** The slots a request names, which one command line flag adds to. */
type DebugSlots = { breakOffsets: number[]; watchpoints: Watchpoint[] };

/** Parses a lossless unsigned 64-bit integer in decimal or `0x` hex across `[0, 2^64 - 1]` without BigInt. */
function parseU64Arg(text: string): ForeignU64Arg | null {
  if (text.length === 0) return null;
  const isHex = text.startsWith("0x") || text.startsWith("0X");
  const digits = isHex ? text.slice(2) : text;
  if (digits.length === 0) return null;
  let w0 = 0;
  let w1 = 0;
  let w2 = 0;
  let w3 = 0;
  const base = isHex ? 16 : 10;
  for (let i = 0; i < digits.length; i++) {
    const c = digits.charCodeAt(i);
    let d = -1;
    if (c >= 48 && c <= 57) d = c - 48;
    else if (isHex && c >= 97 && c <= 102) d = c - 87;
    else if (isHex && c >= 65 && c <= 70) d = c - 55;
    if (d < 0) return null;
    let acc = w0 * base + d;
    w0 = acc & 0xffff;
    let carry = acc >>> 16;
    acc = w1 * base + carry;
    w1 = acc & 0xffff;
    carry = acc >>> 16;
    acc = w2 * base + carry;
    w2 = acc & 0xffff;
    carry = acc >>> 16;
    acc = w3 * base + carry;
    w3 = acc & 0xffff;
    carry = acc >>> 16;
    if (carry !== 0) return null;
  }
  const lo = ((w1 << 16) | w0) >>> 0;
  const hi = ((w3 << 16) | w2) >>> 0;
  const hex =
    hi !== 0
      ? "0x" + hi.toString(16) + lo.toString(16).padStart(8, "0")
      : "0x" + lo.toString(16);
  return { lo, hi, hex };
}

/** A number a caller wrote: decimal, or hexadecimal with a `0x` prefix, or null. */
function parseNumber(text: string): number | null {
  const hex: boolean = text.startsWith("0x") || text.startsWith("0X");
  const digits: string = hex ? text.slice(2) : text;
  if (digits.length === 0) return null;
  for (let i = 0; i < digits.length; i++) {
    const code: number = digits.charCodeAt(i);
    const digit: boolean = code >= 48 && code <= 57;
    const letter: boolean = code >= 97 && code <= 102;
    const capital: boolean = code >= 65 && code <= 70;
    if (hex ? !digit && !letter && !capital : !digit) return null;
  }
  return hex ? parseInt(digits, 16) : parseInt(digits, 10);
}

/**
 * `addr:len:rw`: the address, the number of bytes it covers, and the access that trips it.
 * The processor has a write watchpoint and a read-or-write watchpoint, and no watchpoint
 * that trips on a read alone, so `r` arms the read-or-write one.
 */
export function parseWatch(text: string): Watchpoint | null {
  const parts: string[] = text.split(":");
  if (parts.length !== 3) return null;
  const addr: number | null = parseNumber(parts[0] as string);
  const len: number | null = parseNumber(parts[1] as string);
  if (addr === null || len === null) return null;
  if (len !== 1 && len !== 2 && len !== 4 && len !== 8) return null;
  const access: string = parts[2] as string;
  if (access === "w" || access === "write") return { addr, len, access: "w" };
  if (access === "rw") return { addr, len, access: "rw" };
  if (access === "r" || access === "read") return { addr, len, access: "r" };
  return null;
}

/**
 * Add one debug slot from a flag, or return the refusal. The fifth slot is refused here
 * rather than dropped, because a breakpoint that silently is not there would make the
 * report describe a run that did not happen.
 */
function debugFlag(flag: string, value: string, slots: DebugSlots): Failure | null {
  if (slots.breakOffsets.length + slots.watchpoints.length >= MAX_DEBUG_SLOTS) {
    return {
      error: "too-many-debug-slots",
      detail: "a run has " + String(MAX_DEBUG_SLOTS) + " slots, and " + flag + " adds another",
    };
  }
  if (flag === "--break-offset") {
    const offset: number | null = parseNumber(value);
    if (offset === null) return { error: "usage", detail: flag + " " + value + " is not a number" };
    slots.breakOffsets.push(offset);
    return null;
  }
  const watch: Watchpoint | null = parseWatch(value);
  if (watch === null) return { error: "usage", detail: flag + " " + value + " is not addr:len:rw" };
  if (watch.addr % watch.len !== 0) {
    return { error: "watch-address-unaligned", detail: value + " is not aligned to " + String(watch.len) };
  }
  slots.watchpoints.push(watch);
  return null;
}

export const MAX_BATCH_LEAF_CASES = 64;
const MAX_LEAF_TEXT_FILE_BYTES = 256 * 1024;

export type LeafCaseSpec = {
  name: string;
  stdinHex: string;
  stdin: Uint8Array;
  expected: ExpectedLeafInt | null;
  expectedText: string | null;
};

export type Options = {
  code: Uint8Array | null;
  stdin: Uint8Array;
  cases: LeafCaseSpec[];
  limits: GuestLimits;
  maxSteps: number;
  predict: PredictedStep[] | null;
  timings: boolean;
  unverified: boolean;
  /** A hex source whose lines name the leaf's bytes, for the source JSON, or null. */
  sourcePath: string | null;
  /* True unless --allow-no-namespaces: the isolation boundary is not optional by default. */
  requireNamespaces: boolean;
  /** Offsets in the leaf's bytes to stop at before the instruction runs. */
  breakOffsets: number[];
  /** Addresses to watch for an access. */
  watchpoints: Watchpoint[];
  /** Bounded read-only memory peek specs (`--peek <addr:len>`, up to 16, <=256 B each). */
  peeks: GuestDebugPeek[];
  /** Number of 64-bit stack words to read from SP (`--stack-words <n>`, 0..64), or null. */
  stackWords: number | null;
  /** Guest stack size in bytes (`--stack-bytes <n>`, 16384..67108864), or null for default. */
  stackBytes: number | null;
  /** Target Linux architecture (`linux-x86_64` or `linux-aarch64`), or empty when unspecified. */
  targetArch: string;
  /** Optional ISA profile ID (`--profile`), or empty when using target default. */
  profileId: string;
  /** Opt-in virtual address space ceiling decoupled from `--rss-bytes` via cgroup v2. */
  maxVirtualBytes: number;
  /** Opt-in weaker advisory RSS polling fallback when delegated cgroup v2 is unavailable. */
  allowAdvisoryRss: boolean;
  /** Optional delegated cgroup v2 parent directory override under `/sys/fs/cgroup`. */
  cgroupRoot: string;
  /** Opt-in foreign-symbol execution context (`--elf --symbol`), or null for `.hex` runs. */
  foreign: ForeignRunLeafContext | null;
  /** Emit concise single-line summary JSON (`--compact`, `ZERO_OUTPUT=compact`, or agent env). */
  compact: boolean;
  /** True only when `--compact` was explicitly passed on the command line. */
  explicitCompact: boolean;
};

export type OptionsReply = {
  options: Options | null;
  error: string;
  detail: string;
};

/** One hardware stop with the source line it landed on, when the caller named a source. */
export type HitOutput = GuestHwHit & { source: SourceContext | null };

/**
 * Every stop a run's slots took, each with the source line the instruction landed on. A hit
 * outside the bytes the caller named has no source line; a hit with no source named has none
 * either.
 */
function hitsWithSource(hits: readonly GuestHwHit[], sourcePath: string | null): HitOutput[] {
  const out: HitOutput[] = [];
  for (const hit of hits) {
    out.push({
      slot: hit.slot,
      kind: hit.kind,
      hit: hit.hit,
      rip: hit.rip,
      addr: hit.addr,
      offset: hit.offset,
      dr6: hit.dr6,
      source: sourcePath === null || hit.offset === null ? null : sourceAt(sourcePath, hit.offset),
    });
  }
  return out;
}

type Output = {
  ok: boolean;
  outcome: string;
  result: string;
  resultDec: string;
  exit: number;
  stdout: string;
  stderr: string;
  stdoutTruncated: boolean;
  stderrTruncated: boolean;
  signal: number | null;
  signalName: string | null;
  fault: GuestFault | null;
  isolation: GuestIsolation;
  addresses: GuestAddresses;
  limits: GuestLimitsEcho;
  steps: number;
  trace: TraceStep[];
  diff: TraceDiff | null;
  mode: string;
  entry: string;
  argv: string[];
  syscalls: { declared: string[] };
  regions: GuestRegion[];
  /** The class of the fault, and the region its address fell in; two nulls when it passed. */
  faultClass: FaultClass | null;
  faultRegion: GuestRegion | null;
  /** The source line the fault or the refusal landed on, or null without --source. */
  source: SourceContext | null;
  /** The armed hardware slots, and every stop they took, with their source lines. */
  hwBreakpoints: number;
  hwSlots: GuestHwSlot[];
  hwHits: HitOutput[];
  hwHitsTruncated: boolean;
  /** Bounded read-only memory peeks (`--peek <addr:len>`), empty when none requested. */
  peeks: GuestDebugPeekResult[];
  /** 64-bit stack words read from SP (`--stack-words <n>`), empty when none requested. */
  stackWords: string[];
  verified: boolean;
  wallUs: number;
  memoryEnforcement?: MemoryEnforcementMode;
  elf_symbol?: ElfSymbolProvenance;
};

/** One JSON line on stderr, the same shape every other command uses for a refusal. */
function printError(code: string, detail: string, status: number): number {
  process.stderr.write(JSON.stringify({ ok: false, error: code, detail, usage: USAGE }) + "\n");
  return status;
}

export type BoundedSeedRead =
  | { ok: true; bytes: number[] }
  | { ok: false; kind: "unreadable" | "non-regular" }
  | { ok: false; kind: "too-large"; size: number };

const O_NONBLOCK_FLAG: number = process.platform === "win32" ? 0 : constants.O_NONBLOCK;
const O_NOFOLLOW_FLAG: number = process.platform === "win32" ? 0 : constants.O_NOFOLLOW;
const SEED_OPEN_FLAGS: number = constants.O_RDONLY | O_NONBLOCK_FLAG | O_NOFOLLOW_FLAG;
const BOUNDED_OPEN_FLAGS: number = constants.O_RDONLY | O_NONBLOCK_FLAG;

type BoundedBytesRead =
  | { ok: true; bytes: Uint8Array }
  | { ok: false; kind: "unreadable" | "non-regular" }
  | { ok: false; kind: "too-large"; size: number };

function clampWhole(value: number, min: number, max: number): number {
  if (!Number.isFinite(value)) return min;
  const whole: number = Math.trunc(value);
  if (whole < min) return min;
  if (whole > max) return max;
  return whole;
}

/**
 * Opens a file non-blocking, verifies it is a regular file, checks `fstat` size before
 * allocating, and reads at most `maxBytes + 1` bytes.
 */
function readRegularBytesBounded(path: string, maxBytes: number): BoundedBytesRead {
  let fd = -1;
  try {
    fd = openSync(path, BOUNDED_OPEN_FLAGS);
  } catch {
    return { ok: false, kind: "unreadable" };
  }
  try {
    const stat = fstatSync(fd);
    if (stat.isFile() === false) {
      return { ok: false, kind: "non-regular" };
    }
    if (stat.size > maxBytes) {
      return { ok: false, kind: "too-large", size: stat.size };
    }
    const limit: number = maxBytes + 1;
    const chunkCap: number = limit < 65536 ? limit : 65536;
    const chunk = Buffer.alloc(chunkCap);
    const chunks: Uint8Array[] = [];
    let total = 0;
    while (total < limit) {
      const remaining: number = limit - total;
      const want: number = remaining < chunkCap ? remaining : chunkCap;
      const n: number = readSync(fd, chunk, 0, want, null);
      if (n <= 0) break;
      const copy = new Uint8Array(n);
      for (let i = 0; i < n; i++) copy[i] = chunk[i] as number;
      chunks.push(copy);
      total += n;
    }
    if (total > maxBytes) {
      return { ok: false, kind: "too-large", size: total };
    }
    const out = new Uint8Array(total);
    let at = 0;
    for (let i = 0; i < chunks.length; i++) {
      const part = chunks[i] as Uint8Array;
      out.set(part, at);
      at += part.length;
    }
    return { ok: true, bytes: out };
  } catch {
    return { ok: false, kind: "unreadable" };
  } finally {
    closeSync(fd);
  }
}

/**
 * Opens a seed file without following symlinks or blocking on special files, refuses any
 * non-regular file, and reads at most `maxBytes + 1` bytes.
 */
export function readRegularFileBounded(
  path: string,
  maxBytes: number,
  noFollowFlag: number = O_NOFOLLOW_FLAG,
): BoundedSeedRead {
  if (noFollowFlag === 0) {
    try {
      if (lstatSync(path).isSymbolicLink()) {
        return { ok: false, kind: "unreadable" };
      }
    } catch {
      return { ok: false, kind: "unreadable" };
    }
  }
  let fd = -1;
  const openFlags: number =
    noFollowFlag === O_NOFOLLOW_FLAG ? SEED_OPEN_FLAGS : BOUNDED_OPEN_FLAGS | noFollowFlag;
  try {
    fd = openSync(path, openFlags);
  } catch {
    return { ok: false, kind: "unreadable" };
  }
  try {
    const stat = fstatSync(fd);
    if (stat.isFile() === false) {
      return { ok: false, kind: "non-regular" };
    }
    if (stat.size > maxBytes) {
      return { ok: false, kind: "too-large", size: stat.size };
    }
    const limit: number = maxBytes + 1;
    const chunkCap: number = limit < 65536 ? limit : 65536;
    const chunk = Buffer.alloc(chunkCap);
    const out: number[] = [];
    while (out.length < limit) {
      const remaining: number = limit - out.length;
      const want: number = remaining < chunkCap ? remaining : chunkCap;
      const n: number = readSync(fd, chunk, 0, want, null);
      if (n <= 0) break;
      for (let i = 0; i < n; i++) {
        out.push(chunk[i] as number);
      }
    }
    if (out.length > maxBytes) {
      return { ok: false, kind: "too-large", size: out.length };
    }
    return { ok: true, bytes: out };
  } catch {
    return { ok: false, kind: "unreadable" };
  } finally {
    closeSync(fd);
  }
}

function readBytes(path: string): Uint8Array | null {
  try {
    return readFileSync(path);
  } catch {
    return null;
  }
}

function readText(path: string): string | null {
  const bytes: Uint8Array | null = readBytes(path);
  return bytes === null ? null : new TextDecoder("utf-8").decode(bytes);
}

function hexNibble(code: number): number {
  if (code >= 48 && code <= 57) return code - 48;
  if (code >= 65 && code <= 70) return code - 55;
  if (code >= 97 && code <= 102) return code - 87;
  return -1;
}

function hexBytes(text: string): Uint8Array | null {
  const cleaned: string = text.replace(/[\t\n\r ]+/g, "");
  if (cleaned.length % 2 !== 0) return null;
  const out: Uint8Array = new Uint8Array(cleaned.length / 2);
  for (let i = 0; i < out.length; i++) {
    const hi: number = hexNibble(cleaned.charCodeAt(i * 2));
    const lo: number = hexNibble(cleaned.charCodeAt(i * 2 + 1));
    if (hi < 0 || lo < 0) return null;
    out[i] = (hi << 4) | lo;
  }
  return out;
}

function parseCaseSpec(spec: string, idx: number): { ok: true; item: LeafCaseSpec } | { ok: false; detail: string } {
  const eq = spec.indexOf("=");
  const hexPart = (eq >= 0 ? spec.slice(0, eq) : spec).trim();
  const expPart = eq >= 0 ? spec.slice(eq + 1).trim() : null;
  const stdin = hexBytes(hexPart);
  if (stdin === null) {
    return { ok: false, detail: "--case " + spec + " has invalid stdin hex" };
  }
  let expected: ExpectedLeafInt | null = null;
  if (expPart !== null) {
    expected = parseExpectedLeafInt(expPart);
    if (expected === null) {
      return { ok: false, detail: "--case " + spec + " expected value must be a 64-bit signed or unsigned decimal integer" };
    }
  }
  return {
    ok: true,
    item: {
      name: "case_" + String(idx),
      stdinHex: hexPart,
      stdin,
      expected,
      expectedText: expPart,
    },
  };
}

export function parseArgs(args: readonly string[]): OptionsReply {
  const options: Options = {
    code: null,
    stdin: new Uint8Array(0),
    cases: [],
    limits: {
      timeoutMs: DEFAULT_LIMITS.timeoutMs,
      cpuMs: DEFAULT_LIMITS.cpuMs,
      rssBytes: DEFAULT_LIMITS.rssBytes,
      stdoutCap: DEFAULT_LIMITS.stdoutCap,
      stderrCap: DEFAULT_LIMITS.stderrCap,
    },
    maxSteps: 4096,
    predict: null,
    timings: false,
    unverified: false,
    sourcePath: null,
    requireNamespaces: true,
    breakOffsets: [],
    watchpoints: [],
    peeks: [],
    stackWords: null,
    stackBytes: null,
    targetArch: "",
    profileId: "",
    maxVirtualBytes: 0,
    allowAdvisoryRss: false,
    cgroupRoot: "",
    foreign: null,
    compact: false,
    explicitCompact: false,
  };
  let compactFlag = false;
  let noCompactFlag = false;
  let elfPath: string | null = null;
  let symbolName: string | null = null;
  let symbolVa: number | null = null;
  let abiArg: string | null = null;
  let signatureArg: string | null = null;
  let callerStackBytesArg = 0;
  let callerStackBytesGiven = false;
  let maxLeafBytesArg: number | undefined = undefined;
  let u64Arg: ForeignU64Arg | undefined = undefined;
  let codeFlagGiven = false;
  let hexFilePath: string | null = null;
  let hexFileWordOrder: WordOrder = "bytes";
  let stdinFlagGiven = false;
  let casesFilePath: string | null = null;
  for (let i = 1; i < args.length; i++) {
    const flag: string = args[i] as string;
    if (flag === "--json") continue;
    if (flag === "--timings") {
      options.timings = true;
      continue;
    }
    if (flag === "--unverified") {
      options.unverified = true;
      continue;
    }
    if (flag === "--allow-no-namespaces") {
      options.requireNamespaces = false;
      continue;
    }
    if (flag === "--allow-advisory-rss") {
      options.allowAdvisoryRss = true;
      continue;
    }
    if (flag === "--compact") {
      compactFlag = true;
      continue;
    }
    if (flag === "--no-compact") {
      noCompactFlag = true;
      continue;
    }
    const value: string | undefined = args[i + 1];
    if (value === undefined) return { options: null, error: "usage", detail: flag + " needs a value" };
    if (flag === "--code") {
      if (codeFlagGiven) return { options: null, error: "usage", detail: "pass only one of --code, --code-hex, or --file" };
      const bytes: Uint8Array | null = readBytes(value);
      if (bytes === null) return { options: null, error: "code-unreadable", detail: value };
      options.code = bytes;
      codeFlagGiven = true;
    } else if (flag === "--code-hex") {
      if (codeFlagGiven) return { options: null, error: "usage", detail: "pass only one of --code, --code-hex, or --file" };
      const bytes: Uint8Array | null = hexBytes(value);
      if (bytes === null) return { options: null, error: "code-unreadable", detail: "--code-hex is not hex" };
      options.code = bytes;
      codeFlagGiven = true;
    } else if (flag === "--file") {
      if (codeFlagGiven) return { options: null, error: "usage", detail: "pass only one of --code, --code-hex, or --file" };
      const read = readWasmTextFileBounded(value, MAX_LEAF_TEXT_FILE_BYTES);
      if (read.ok === false) {
        return {
          options: null,
          error: "code-unreadable",
          detail: read.kind === "too-large" ? value + " exceeds size cap" : read.detail,
        };
      }
      const parsedHex = parseHexInput(read.text);
      if (parsedHex.ok === false) {
        return { options: null, error: "usage", detail: "invalid hex in " + value + ": " + parsedHex.error.message };
      }
      options.code = Uint8Array.from(parsedHex.bytes);
      hexFilePath = value;
      hexFileWordOrder = parsedHex.wordOrder;
      codeFlagGiven = true;
    } else if (flag === "--case") {
      if (options.cases.length >= MAX_BATCH_LEAF_CASES) {
        return { options: null, error: "usage", detail: "at most " + String(MAX_BATCH_LEAF_CASES) + " --case entries are allowed" };
      }
      const parsedCase = parseCaseSpec(value, options.cases.length + 1);
      if (parsedCase.ok === false) return { options: null, error: "usage", detail: parsedCase.detail };
      options.cases.push(parsedCase.item);
    } else if (flag === "--cases") {
      if (casesFilePath !== null) return { options: null, error: "usage", detail: "pass --cases at most once" };
      casesFilePath = value;
    } else if (flag === "--elf") {
      elfPath = value;
    } else if (flag === "--symbol") {
      symbolName = value;
    } else if (flag === "--symbol-va") {
      const parsedVa = parseNumber(value);
      if (parsedVa === null || !Number.isSafeInteger(parsedVa)) {
        return { options: null, error: "usage", detail: "invalid --symbol-va " + value };
      }
      symbolVa = parsedVa;
    } else if (flag === "--abi") {
      abiArg = value;
    } else if (flag === "--signature") {
      signatureArg = value;
    } else if (flag === "--caller-stack-bytes") {
      const parsedCs = parseNumber(value);
      if (parsedCs === null || !Number.isSafeInteger(parsedCs)) {
        return { options: null, error: "invalid-caller-stack-bytes", detail: "invalid --caller-stack-bytes " + value };
      }
      callerStackBytesArg = parsedCs;
      callerStackBytesGiven = true;
    } else if (flag === "--max-leaf-bytes") {
      const parsedMax = parseNumber(value);
      if (parsedMax === null || !Number.isSafeInteger(parsedMax) || parsedMax < 1 || parsedMax > 65536) {
        return { options: null, error: "usage", detail: "--max-leaf-bytes must be an integer between 1 and 65536" };
      }
      maxLeafBytesArg = parsedMax;
    } else if (flag === "--u64-arg") {
      const parsedU64 = parseU64Arg(value);
      if (parsedU64 === null) {
        return { options: null, error: "usage", detail: "invalid --u64-arg " + value };
      }
      u64Arg = parsedU64;
    } else if (flag === "--stdin") {
      const bytes: Uint8Array | null = readBytes(value);
      if (bytes === null) return { options: null, error: "stdin-unreadable", detail: value };
      options.stdin = bytes;
      stdinFlagGiven = true;
    } else if (flag === "--stdin-hex") {
      const bytes: Uint8Array | null = hexBytes(value);
      if (bytes === null) return { options: null, error: "stdin-unreadable", detail: "--stdin-hex is not hex" };
      options.stdin = bytes;
      stdinFlagGiven = true;
    } else if (flag === "--timeout-ms") {
      options.limits.timeoutMs = Number(value);
    } else if (flag === "--cpu-ms") {
      options.limits.cpuMs = Number(value);
    } else if (flag === "--rss-bytes") {
      options.limits.rssBytes = Number(value);
    } else if (flag === "--max-virtual-bytes") {
      const count: number | null = readByteLimit(value, MAX_VIRTUAL_BYTES);
      if (count === null) {
        return { options: null, error: "usage", detail: "--max-virtual-bytes must be a positive integer up to 16 GiB" };
      }
      options.maxVirtualBytes = count;
    } else if (flag === "--cgroup-root") {
      options.cgroupRoot = value;
    } else if (flag === "--stdout-cap") {
      options.limits.stdoutCap = Number(value);
    } else if (flag === "--max-steps") {
      options.maxSteps = Number(value);
    } else if (flag === "--source") {
      if (readText(value) === null) return { options: null, error: "source-unreadable", detail: value };
      options.sourcePath = value;
    } else if (flag === "--predict") {
      const text: string | null = readText(value);
      const steps: PredictedStep[] | null = text === null ? null : parsePrediction(text);
      if (steps === null) return { options: null, error: "predict-invalid", detail: value };
      options.predict = steps;
    } else if (flag === "--target") {
      if (archById(value) === null) {
        return { options: null, error: "usage", detail: "unknown --target " + value };
      }
      options.targetArch = value;
    } else if (flag === "--profile") {
      options.profileId = value;
    } else if (flag === "--break-offset" || flag === "--watch-addr") {
      const refused: Failure | null = debugFlag(flag, value, options);
      if (refused !== null) return { options: null, error: refused.error, detail: refused.detail };
    } else if (flag === "--peek") {
      if (options.peeks.length >= MAX_DEBUG_PEEKS) {
        return { options: null, error: "usage", detail: "at most " + String(MAX_DEBUG_PEEKS) + " --peek requests are allowed" };
      }
      const parsedPeek = parseGuestDebugPeekSpec(value);
      if (!parsedPeek.ok) return { options: null, error: parsedPeek.code, detail: parsedPeek.message };
      options.peeks.push(parsedPeek.peek);
    } else if (flag === "--stack-words") {
      const parsedSw = parseGuestDebugStackWords(value);
      if (!parsedSw.ok) return { options: null, error: "usage", detail: parsedSw.message };
      options.stackWords = parsedSw.stackWords;
    } else if (flag === "--stack-bytes") {
      const parsedSb = parseGuestDebugStackBytes(value);
      if (!parsedSb.ok) return { options: null, error: "usage", detail: parsedSb.message };
      options.stackBytes = parsedSb.stackBytes;
    } else {
      return { options: null, error: "usage", detail: flag };
    }
    i++;
  }
  if (elfPath === null && (symbolName !== null || symbolVa !== null)) {
    return { options: null, error: "usage", detail: "--symbol and --symbol-va require --elf <path>" };
  }
  if (elfPath !== null && codeFlagGiven) {
    return { options: null, error: "usage", detail: "pass either --elf or --code/--code-hex, not both" };
  }
  if (elfPath !== null) {
    if (symbolName === null || symbolName.length === 0) {
      return { options: null, error: "usage", detail: "--elf requires --symbol <name>" };
    }
    const elfRead = readForeignElfFileBounded(elfPath, MAX_FOREIGN_ELF_BYTES);
    if (elfRead.ok === false) {
      return {
        options: null,
        error: elfRead.kind === "too-large" ? "elf-too-large" : "elf-unreadable",
        detail:
          elfRead.kind === "too-large"
            ? `ELF file ${elfPath} is ${String(elfRead.size)} bytes, past the ${String(MAX_FOREIGN_ELF_BYTES)}-byte limit`
            : elfRead.detail,
      };
    }
    const parsedElf = parseForeignElf(elfRead.bytes);
    if (parsedElf.ok === false) {
      return { options: null, error: parsedElf.code, detail: parsedElf.message };
    }
    if (options.targetArch !== "" && options.targetArch !== parsedElf.elf.target) {
      return {
        options: null,
        error: "usage",
        detail: `--target "${options.targetArch}" does not match ELF target "${parsedElf.elf.target}"`,
      };
    }
    options.targetArch = parsedElf.elf.target;
    const symRes = resolveElfSymbol(elfRead.bytes, parsedElf.elf, symbolName, symbolVa);
    if (symRes.ok === false) {
      return { options: null, error: symRes.code, detail: symRes.message };
    }
    const arch = archById(parsedElf.elf.target) ?? DEFAULT_ARCH;
    const profile =
      options.profileId !== ""
        ? profileByIdForArch(arch, options.profileId)
        : defaultProfileForArch(arch);
    if (profile === null) {
      return {
        options: null,
        error: "unknown-profile",
        detail: `unknown ISA profile ${options.profileId} for target ${parsedElf.elf.target}`,
      };
    }
    const defaultForeignAbi = parsedElf.elf.target === "linux-aarch64" ? "aapcs64" : "sysv";
    const resolvedAbi = resolveForeignAbiContext({
      abi: abiArg ?? defaultForeignAbi,
      target: parsedElf.elf.target,
      signature: signatureArg ?? "buf-len-to-u64",
      callerStackBytes: callerStackBytesArg,
      profile,
      hasExplicitContract: false,
    });
    if (resolvedAbi.ok === false) {
      return { options: null, error: resolvedAbi.code, detail: resolvedAbi.message };
    }
    const sigId: ForeignSignatureId = resolvedAbi.signatureId ?? "buf-len-to-u64";
    const { subject, provenance } = buildSymbolSubjectAndProvenance(symRes.resolved, {
      profileId: profile.id,
      abiId: resolvedAbi.spec.id,
      signatureId: sigId,
      callerStackBytes: resolvedAbi.callerStackBytes,
    });
    options.code = Uint8Array.from(symRes.resolved.codeBytes);
    options.foreign = {
      resolvedSymbol: symRes.resolved,
      abiId: resolvedAbi.spec.id,
      signatureId: sigId,
      callerStackBytes: resolvedAbi.callerStackBytes,
      u64Arg,
      abiCtx: resolvedAbi.verifyCtx,
      subject,
      provenance,
      maxLeafBytes: maxLeafBytesArg,
    };
  } else if (
    abiArg !== null ||
    signatureArg !== null ||
    callerStackBytesGiven ||
    maxLeafBytesArg !== undefined ||
    u64Arg !== undefined
  ) {
    return {
      options: null,
      error: "usage",
      detail: "--abi, --signature, --caller-stack-bytes, --max-leaf-bytes, and --u64-arg require --elf <path> --symbol <name>",
    };
  }
  if (hexFilePath !== null) {
    if (hexFileWordOrder === "le32" && options.targetArch !== AARCH64_ARCH.id) {
      return { options: null, error: "usage", detail: "word-order: le32 requires --target linux-aarch64" };
    }
    if (options.sourcePath === null) {
      options.sourcePath = hexFilePath;
    }
  }
  if (casesFilePath !== null) {
    const read = readWasmTextFileBounded(casesFilePath, MAX_LEAF_TEXT_FILE_BYTES);
    if (read.ok === false) {
      return {
        options: null,
        error: "usage",
        detail: read.kind === "too-large" ? casesFilePath + " exceeds size cap" : read.detail,
      };
    }
    const suiteReply = parseSuite(read.text);
    if (suiteReply.suite === null) return { options: null, error: "usage", detail: "invalid --cases file: " + suiteReply.detail };
    if (suiteReply.suite.cases.length === 0) {
      return { options: null, error: "usage", detail: "--cases file must contain at least one case" };
    }
    if (options.cases.length + suiteReply.suite.cases.length > MAX_BATCH_LEAF_CASES) {
      return { options: null, error: "usage", detail: "at most " + String(MAX_BATCH_LEAF_CASES) + " total cases are allowed" };
    }
    for (const tc of suiteReply.suite.cases) {
      const stdinArr = hexToBytes(tc.stdin_hex);
      if (stdinArr === null) {
        return { options: null, error: "usage", detail: "case " + tc.name + " has invalid stdin_hex" };
      }
      const exp = parseExpectedLeafInt(tc.stdout);
      if (exp === null) {
        return { options: null, error: "usage", detail: "case " + tc.name + " stdout must be a 64-bit decimal integer" };
      }
      options.cases.push({
        name: tc.name,
        stdinHex: tc.stdin_hex,
        stdin: Uint8Array.from(stdinArr),
        expected: exp,
        expectedText: tc.stdout.trim(),
      });
    }
  }
  if (options.cases.length > 0) {
    if (stdinFlagGiven) {
      return { options: null, error: "usage", detail: "--case/--cases cannot be combined with --stdin or --stdin-hex" };
    }
    if (options.foreign !== null) {
      return { options: null, error: "usage", detail: "--case/--cases cannot be combined with --elf --symbol" };
    }
    if (
      options.breakOffsets.length > 0 ||
      options.watchpoints.length > 0 ||
      options.predict !== null ||
      options.peeks.length > 0 ||
      options.stackWords !== null
    ) {
      return {
        options: null,
        error: "usage",
        detail: "--case/--cases cannot be combined with --break-offset, --watch-addr, --peek, --stack-words, or --predict",
      };
    }
  }
  const outMode = resolveOutputModeFromFlags(compactFlag, noCompactFlag);
  if (outMode.ok === false) {
    return { options: null, error: "usage", detail: outMode.detail };
  }
  const hasDebugReport =
    options.breakOffsets.length > 0 ||
    options.watchpoints.length > 0 ||
    options.predict !== null ||
    options.peeks.length > 0 ||
    options.stackWords !== null;
  if (outMode.explicitCompact && hasDebugReport) {
    return {
      options: null,
      error: "usage",
      detail: "--compact cannot be combined with --break-offset, --watch-addr, --peek, --stack-words, or --predict",
    };
  }
  options.explicitCompact = outMode.explicitCompact;
  options.compact = outMode.compact && !hasDebugReport;
  if (options.code === null) {
    return { options: null, error: "usage", detail: "--code FILE, --code-hex HEX, or --elf FILE --symbol NAME is required" };
  }
  return { options, error: "", detail: "" };
}

function emit(
  run: GuestRun,
  diff: TraceDiff | null,
  timings: boolean,
  verified: boolean,
  source: SourceContext | null,
  hits: HitOutput[],
  elfSymbol: ElfSymbolProvenance | null = null,
  compact = false,
): void {
  const triage = triageRun(run);
  if (compact && run.trace.length === 0 && diff === null) {
    if (run.ok) {
      if (elfSymbol !== null) {
        process.stdout.write(
          JSON.stringify({
            ok: true,
            outcome: run.outcome,
            result: run.result,
            resultDec: run.resultDec,
            exit: run.exit,
            verified,
            elf_symbol: elfSymbol,
          }) + "\n",
        );
      } else {
        process.stdout.write(
          JSON.stringify({
            ok: true,
            outcome: run.outcome,
            result: run.result,
            resultDec: run.resultDec,
            exit: run.exit,
            verified,
          }) + "\n",
        );
      }
      return;
    }
    process.stdout.write(
      JSON.stringify({
        ok: false,
        outcome: run.outcome,
        result: run.result,
        resultDec: run.resultDec,
        exit: run.exit,
        signal: run.signal,
        signalName: run.signalName,
        faultClass: triage.faultClass,
        faultRegion: triage.faultRegion,
        faultOffset: run.fault === null ? null : run.fault.offset,
        source,
        verified,
      }) + "\n",
    );
    return;
  }
  const out: Output = {
    ok: run.ok,
    outcome: run.outcome,
    result: run.result,
    resultDec: run.resultDec,
    exit: run.exit,
    stdout: run.stdout,
    stderr: run.stderr,
    stdoutTruncated: run.stdoutTruncated,
    stderrTruncated: run.stderrTruncated,
    signal: run.signal,
    signalName: run.signalName,
    fault: run.fault,
    isolation: run.isolation,
    addresses: run.addresses,
    limits: run.limits,
    steps: run.steps,
    trace: run.trace,
    diff,
    mode: run.mode,
    entry: run.entry,
    argv: run.argv,
    syscalls: run.syscalls,
    regions: run.regions,
    faultClass: triage.faultClass,
    faultRegion: triage.faultRegion,
    source,
    hwBreakpoints: run.hwBreakpoints,
    hwSlots: run.hwSlots,
    hwHits: hits,
    hwHitsTruncated: run.hwHitsTruncated,
    peeks: run.peeks ?? [],
    stackWords: run.stackWords ?? [],
    verified,
    /* The one field that differs between two runs of the same bytes; opt-in only, so a
     * Node run and a shipped-binary run print identical bytes by default. */
    wallUs: timings ? run.wallUs : 0,
  };
  if (run.memoryEnforcement !== undefined) {
    out.memoryEnforcement = run.memoryEnforcement;
  }
  if (elfSymbol !== null) {
    out.elf_symbol = elfSymbol;
  }
  process.stdout.write(JSON.stringify(out) + "\n");
}

function runLeafBatch(options: Options, code: Uint8Array): number {
  const results: {
    name: string;
    stdin_hex: string;
    ok: boolean;
    outcome: string;
    result: string;
    resultDec: string;
    expected: string | null;
    exit: number;
    faultClass: FaultClass | null;
  }[] = [];
  let passed = 0;
  let allHaveExpected = true;
  let verified = false;
  for (let i = 0; i < options.cases.length; i++) {
    const c = options.cases[i] as LeafCaseSpec;
    if (c.expected === null) allHaveExpected = false;
    const reply = runGuest({
      code,
      stdin: c.stdin,
      limits: options.limits,
      trace: false,
      maxSteps: options.maxSteps,
      unverified: options.unverified,
      requireNamespaces: options.requireNamespaces,
      breakOffsets: [],
      watchpoints: [],
      stackBytes: options.stackBytes !== null ? options.stackBytes : undefined,
      targetArch: options.targetArch === "" ? undefined : options.targetArch,
      profileId: options.profileId === "" ? undefined : options.profileId,
      maxVirtualBytes: options.maxVirtualBytes > 0 ? options.maxVirtualBytes : undefined,
      allowAdvisoryRss: options.allowAdvisoryRss ? true : undefined,
      cgroupRoot: options.cgroupRoot !== "" ? options.cgroupRoot : undefined,
    });
    if (reply.error === "unverified") {
      const verdict = reply.verification;
      const vCode = verdict === null ? "unverified" : verdict.code;
      const message = verdict === null ? reply.detail : verdict.message;
      process.stdout.write(JSON.stringify({ ok: false, error: "unverified", code: vCode, message }) + "\n");
      return EXIT_FAIL;
    }
    if (reply.error !== "") return printError(reply.error, reply.detail, EXIT_USAGE);
    verified = reply.verified;
    const run = reply.run;
    const triage = triageRun(run);
    const matched =
      c.expected === null
        ? run.ok
        : run.ok && leafResultMatchesExpected(run.outcome, run.result, run.resultDec, c.expected);
    if (matched) passed += 1;
    results.push({
      name: c.name,
      stdin_hex: c.stdinHex,
      ok: matched,
      outcome: run.outcome,
      result: run.result,
      resultDec: run.resultDec,
      expected: c.expectedText,
      exit: run.exit,
      faultClass: triage.faultClass,
    });
  }
  const allOk = passed === results.length;
  if (options.compact) {
    if (allOk) {
      if (allHaveExpected) {
        process.stdout.write(
          JSON.stringify({ ok: true, verified, cases: results.length, passed }) + "\n",
        );
      } else {
        const compactResults: { name: string; stdin_hex: string; result: string; resultDec: string }[] = [];
        for (const r of results) {
          compactResults.push({ name: r.name, stdin_hex: r.stdin_hex, result: r.result, resultDec: r.resultDec });
        }
        process.stdout.write(
          JSON.stringify({ ok: true, verified, cases: results.length, passed, results: compactResults }) + "\n",
        );
      }
      return EXIT_OK;
    }
    const failed: {
      name: string;
      stdin_hex: string;
      expected: string | null;
      outcome: string;
      result: string;
      resultDec: string;
      faultClass: FaultClass | null;
    }[] = [];
    for (const r of results) {
      if (!r.ok && failed.length < 10) {
        failed.push({
          name: r.name,
          stdin_hex: r.stdin_hex,
          expected: r.expected,
          outcome: r.outcome,
          result: r.result,
          resultDec: r.resultDec,
          faultClass: r.faultClass,
        });
      }
    }
    process.stdout.write(
      JSON.stringify({ ok: false, verified, cases: results.length, passed, failed }) + "\n",
    );
    return EXIT_FAIL;
  }
  process.stdout.write(
    JSON.stringify({ ok: allOk, verified, cases: results.length, passed, failed: results.length - passed, results }) + "\n",
  );
  return allOk ? EXIT_OK : EXIT_FAIL;
}

function runLeaf(args: readonly string[], trace: boolean): number {
  const parsed: OptionsReply = parseArgs(args);
  if (parsed.options === null) return printError(parsed.error, parsed.detail, EXIT_USAGE);
  const options: Options = parsed.options;
  if (trace && options.explicitCompact) {
    return printError("usage", "--compact is not supported on trace-leaf", EXIT_USAGE);
  }
  if (trace && options.cases.length > 0) {
    return printError("usage", "--case/--cases is not supported on trace-leaf", EXIT_USAGE);
  }
  const effectiveCompact = trace ? false : options.compact;
  const code: Uint8Array = options.code as Uint8Array;
  if (options.cases.length > 0) {
    return runLeafBatch(options, code);
  }
  const reply = runGuest({
    code,
    stdin: options.stdin,
    limits: options.limits,
    trace,
    maxSteps: options.maxSteps,
    unverified: options.unverified,
    requireNamespaces: options.requireNamespaces,
    breakOffsets: options.breakOffsets,
    watchpoints: options.watchpoints,
    peeks: options.peeks.length > 0 ? options.peeks : undefined,
    stackWords: options.stackWords !== null ? options.stackWords : undefined,
    stackBytes: options.stackBytes !== null ? options.stackBytes : undefined,
    targetArch: options.targetArch === "" ? undefined : options.targetArch,
    profileId: options.profileId === "" ? undefined : options.profileId,
    maxVirtualBytes: options.maxVirtualBytes > 0 ? options.maxVirtualBytes : undefined,
    allowAdvisoryRss: options.allowAdvisoryRss ? true : undefined,
    cgroupRoot: options.cgroupRoot !== "" ? options.cgroupRoot : undefined,
    foreign: options.foreign ?? undefined,
  });
  if (reply.error === "unverified") {
    const verdict = reply.verification;
    const code = verdict === null ? "unverified" : verdict.code;
    const message = verdict === null ? reply.detail : verdict.message;
    if (options.foreign !== null) {
      process.stdout.write(
        JSON.stringify({
          ok: false,
          error: "unverified",
          code,
          message,
          elf_symbol: options.foreign.provenance,
        }) + "\n",
      );
    } else {
      process.stdout.write(
        JSON.stringify({
          ok: false,
          error: "unverified",
          code,
          message,
        }) + "\n",
      );
    }
    return EXIT_FAIL;
  }
  if (reply.error !== "") return printError(reply.error, reply.detail, EXIT_USAGE);
  const run: GuestRun = reply.run;
  let diff: TraceDiff | null = null;
  if (options.predict !== null) {
    const traceRegs = options.targetArch === AARCH64_ARCH.id ? ARM64_TRACE_REGISTERS : TRACE_REGISTERS;
    diff = diffTrace(options.predict, run.trace, traceRegs);
  }
  const source: SourceContext | null =
    options.sourcePath === null ? null : sourceAt(options.sourcePath, run.fault === null ? null : run.fault.offset);
  emit(
    run,
    diff,
    options.timings,
    reply.verified,
    source,
    hitsWithSource(run.hwHits, options.sourcePath),
    options.foreign === null ? null : options.foreign.provenance,
    effectiveCompact,
  );
  if (diff !== null && !diff.ok) return EXIT_FAIL;
  return run.ok ? EXIT_OK : EXIT_FAIL;
}

/** Dispatch for the evaluator's command line; null when the command is not ours. */
export function hostCommand(command: string, args: readonly string[]): number | null {
  if (command === "run-leaf") return runLeaf(args, false);
  if (command === "trace-leaf") return runLeaf(args, true);
  if (command === "run-elf") return runElfCommand(args);
  if (command === "fuzz") return fuzzCommand(args);
  return null;
}

/* ---- run-elf --------------------------------------------------------- */

/** One whole-program report, printed as one JSON line. */
type ElfOutput = {
  ok: boolean;
  outcome: string;
  mode: string;
  entry: string;
  result: string;
  resultDec: string;
  exit: number;
  stdout: string;
  stderr: string;
  stdoutTruncated: boolean;
  stderrTruncated: boolean;
  signal: number | null;
  signalName: string | null;
  fault: GuestFault | null;
  faultClass: FaultClass | null;
  faultRegion: GuestRegion | null;
  argv: string[];
  syscalls: { declared: string[] };
  fixture: GuestFixture | null;
  output: GuestFixture | null;
  regions: GuestRegion[];
  isolation: GuestIsolation;
  addresses: GuestAddresses;
  limits: GuestLimitsEcho;
  hwBreakpoints: number;
  hwSlots: GuestHwSlot[];
  hwHits: HitOutput[];
  hwHitsTruncated: boolean;
  verified: boolean;
  unverified_execution: boolean;
  wallUs: number;
  memoryEnforcement?: MemoryEnforcementMode;
  source: SourceContext | null;
};

const ELF_USAGE: readonly string[] = [
  "  run-elf --elf FILE [--project DIR] [--layout auto|envelope|standalone]",
  "          [--argv VALUE]... [--stdin FILE | --stdin-hex HEX]",
  "          [--fixture-dir DIR] [--output-dir DIR]",
  "          [--net none|loopback|loopback-port=G[:H]] [--max-fds N] [--ready-file FILE] [--ready-timeout-ms N]",
  "          [--grant core-ext|ipc|threads|fs-rw|net] [--allow-syscalls LIST|elf-static] [--source FILE]",
  "          [--max-bss-bytes N] [--max-code N] [--max-input N] [--stack-bytes N]",
  "          [--timeout-ms N] [--cpu-ms N] [--rss-bytes N] [--stdout-cap N] [--timings] [--json]",
  "          [--break-offset OFF] [--watch-addr ADDR:LEN:RW], up to four slots",
  "  The image is a static ELF64 executable, and every PT_LOAD segment is mapped at the",
  "  address its own header names. Nothing is translated or relocated; an image that",
  "  would need that is refused before it runs.",
  "  The image is verified against the project --project names, and an image the verifier",
  "  refuses never runs. A run with no --project is refused before it starts. --unsafe-skip-verify",
  "  (deprecated alias: --unverified) runs an image with no verification, for lab work, and says so in the report.",
  "  --source names a hex source for the image's bytes, so a fault can report the line,",
  "  the label, and the author comment it landed on. --fixture-dir is mounted read-only",
  "  at /fixture and --output-dir is mounted read-write at /output. A break offset and",
  "  a hit are named in the image, the same coordinate as --source.",
];

export type ElfOptions = {
  elf: Uint8Array | null;
  argv: string[];
  stdin: Uint8Array;
  fixtureDir: string | null;
  outputDir: string | null;
  net: string;
  maxFds: number | null;
  readyFile: string | null;
  readyTimeoutMs: number | null;
  layout: "auto" | "envelope" | "standalone";
  allowSyscalls: string;
  allowSyscallsExplicit: boolean;
  grants: OperatorGrantId[];
  limits: GuestLimits;
  maxCode: number;
  maxInput: number;
  stackBytes: number;
  timings: boolean;
  requireNamespaces: boolean;
  /** The project the image is verified against, or null to use the one beside the image. */
  projectDir: string | null;
  /** True when the caller skips verification, which the report then says. */
  unverified: boolean;
  /** The hex source whose lines name the image's bytes, or null. */
  sourcePath: string | null;
  /** Image offsets to stop at before the instruction runs. */
  breakOffsets: number[];
  /** Addresses to watch for an access. */
  watchpoints: Watchpoint[];
  /** Opt-in ELF admission mode (`strict` default, or `static-pie`). */
  elfMode: ElfMode;
  guardHeap: boolean;
  /** Opt-in upper bound on non-executable zero-filled BSS segment size (`--max-bss-bytes`). */
  maxBssBytes?: number;
  /** Opt-in virtual address space ceiling decoupled from `--rss-bytes` via cgroup v2. */
  maxVirtualBytes: number;
  /** Opt-in weaker advisory RSS polling fallback when delegated cgroup v2 is unavailable. */
  allowAdvisoryRss: boolean;
  /** Optional delegated cgroup v2 parent directory override under `/sys/fs/cgroup`. */
  cgroupRoot: string;
  /** Emit concise single-line summary JSON (`--compact`). */
  compact: boolean;
};

export type ElfOptionsReply = {
  options: ElfOptions | null;
  error: string;
  detail: string;
};

export function parseElfArgs(args: readonly string[]): ElfOptionsReply {
  const options: ElfOptions = {
    elf: null,
    argv: [],
    stdin: new Uint8Array(0),
    fixtureDir: null,
    outputDir: null,
    net: "none",
    maxFds: null,
    readyFile: null,
    readyTimeoutMs: null,
    layout: "auto",
    allowSyscalls: DEFAULT_SYSCALLS,
    allowSyscallsExplicit: false,
    grants: [],
    limits: {
      timeoutMs: DEFAULT_LIMITS.timeoutMs,
      cpuMs: DEFAULT_LIMITS.cpuMs,
      rssBytes: DEFAULT_LIMITS.rssBytes,
      stdoutCap: DEFAULT_LIMITS.stdoutCap,
      stderrCap: DEFAULT_LIMITS.stderrCap,
    },
    maxCode: ELF_DEFAULT_MAX_CODE,
    maxInput: ELF_DEFAULT_MAX_INPUT,
    stackBytes: ELF_DEFAULT_STACK,
    timings: false,
    requireNamespaces: true,
    projectDir: null,
    unverified: false,
    sourcePath: null,
    breakOffsets: [],
    watchpoints: [],
    elfMode: "strict",
    guardHeap: false,
    maxVirtualBytes: 0,
    allowAdvisoryRss: false,
    cgroupRoot: "",
    compact: false,
  };
  let compactFlag = false;
  let noCompactFlag = false;
  let elfPath: string | null = null;
  let stdinPath: string | null = null;
  let stdinHexGiven: boolean = false;
  for (let i = 1; i < args.length; i++) {
    const flag: string = args[i] as string;
    if (flag === "--json") continue;
    if (flag === "--timings") {
      options.timings = true;
      continue;
    }
    if (flag === "--unverified" || flag === "--unsafe-skip-verify") {
      options.unverified = true;
      continue;
    }
    if (flag === "--allow-no-namespaces") {
      options.requireNamespaces = false;
      continue;
    }
    if (flag === "--guard-heap") {
      options.guardHeap = true;
      continue;
    }
    if (flag === "--allow-advisory-rss") {
      options.allowAdvisoryRss = true;
      continue;
    }
    if (flag === "--compact") {
      compactFlag = true;
      continue;
    }
    if (flag === "--no-compact") {
      noCompactFlag = true;
      continue;
    }
    const value: string | undefined = args[i + 1];
    if (value === undefined) return { options: null, error: "usage", detail: flag + " needs a value" };
    if (flag === "--elf") {
      elfPath = value;
    } else if (flag === "--elf-mode") {
      if (value !== "strict" && value !== "static-pie" && value !== "dynamic-pie") {
        return { options: null, error: "usage", detail: "unknown --elf-mode " + value + " (expected strict, static-pie, or dynamic-pie)" };
      }
      options.elfMode = value;
    } else if (flag === "--project") {
      options.projectDir = value;
    } else if (flag === "--argv") {
      options.argv.push(value);
    } else if (flag === "--stdin") {
      stdinPath = value;
      stdinHexGiven = false;
    } else if (flag === "--stdin-hex") {
      const bytes: Uint8Array | null = hexBytes(value);
      if (bytes === null) return { options: null, error: "stdin-unreadable", detail: "--stdin-hex is not hex" };
      options.stdin = bytes;
      stdinPath = null;
      stdinHexGiven = true;
    } else if (flag === "--fixture-dir") {
      options.fixtureDir = value;
    } else if (flag === "--output-dir") {
      options.outputDir = value;
    } else if (flag === "--net") {
      const okNet =
        value === "none" ||
        value === "loopback" ||
        /^loopback-port=[1-9][0-9]{0,4}(:[0-9]{1,5})?$/.test(value);
      if (!okNet) {
        return {
          options: null,
          error: "usage",
          detail: "--net must be none, loopback, or loopback-port=<guest_port>[:<host_port>]",
        };
      }
      options.net = value;
    } else if (flag === "--max-fds") {
      const parsedFds = Number(value);
      if (!Number.isInteger(parsedFds) || parsedFds < 8 || parsedFds > 1024) {
        return { options: null, error: "usage", detail: "--max-fds must be an integer in [8, 1024]" };
      }
      options.maxFds = parsedFds;
    } else if (flag === "--ready-file") {
      options.readyFile = value;
    } else if (flag === "--ready-timeout-ms") {
      const parsedMs = Number(value);
      if (!Number.isInteger(parsedMs) || parsedMs < 50 || parsedMs > 120_000) {
        return { options: null, error: "usage", detail: "--ready-timeout-ms must be an integer in [50, 120000]" };
      }
      options.readyTimeoutMs = parsedMs;
    } else if (flag === "--layout") {
      if (value !== "auto" && value !== "envelope" && value !== "standalone") {
        return { options: null, error: "usage", detail: "--layout must be auto, envelope, or standalone" };
      }
      options.layout = value;
    } else if (flag === "--allow-syscalls") {
      options.allowSyscalls = value;
      options.allowSyscallsExplicit = true;
    } else if (flag === "--grant") {
      const tokens = value.split(/[,\s]+/);
      let added = 0;
      for (let ti = 0; ti < tokens.length; ti++) {
        const tok = tokens[ti]!.trim();
        if (tok === "") continue;
        if (tok !== "core-ext" && tok !== "ipc" && tok !== "threads" && tok !== "fs-rw" && tok !== "net") {
          return {
            options: null,
            error: "usage",
            detail: "unsupported --grant '" + tok + "' (expected core-ext, ipc, threads, fs-rw, or net)",
          };
        }
        if (options.grants.indexOf(tok) < 0) options.grants.push(tok);
        added += 1;
      }
      if (added === 0) {
        return { options: null, error: "usage", detail: "--grant requires one of: core-ext, ipc, threads, fs-rw, net" };
      }
    } else if (flag === "--source") {
      if (readText(value) === null) return { options: null, error: "source-unreadable", detail: value };
      options.sourcePath = value;
    } else if (flag === "--max-bss-bytes") {
      const parsedBss = parseMaxBssBytes(value);
      if (parsedBss === null) {
        return { options: null, error: "usage", detail: MAX_BSS_BYTES_USAGE };
      }
      options.maxBssBytes = parsedBss;
    } else if (flag === "--max-code") {
      options.maxCode = Number(value);
    } else if (flag === "--max-input") {
      options.maxInput = Number(value);
    } else if (flag === "--stack-bytes") {
      options.stackBytes = Number(value);
    } else if (flag === "--timeout-ms") {
      options.limits.timeoutMs = Number(value);
    } else if (flag === "--cpu-ms") {
      options.limits.cpuMs = Number(value);
    } else if (flag === "--rss-bytes") {
      options.limits.rssBytes = Number(value);
    } else if (flag === "--max-virtual-bytes") {
      const count: number | null = readByteLimit(value, MAX_VIRTUAL_BYTES);
      if (count === null) {
        return { options: null, error: "usage", detail: "--max-virtual-bytes must be a positive integer up to 16 GiB" };
      }
      options.maxVirtualBytes = count;
    } else if (flag === "--cgroup-root") {
      options.cgroupRoot = value;
    } else if (flag === "--stdout-cap") {
      options.limits.stdoutCap = Number(value);
    } else if (flag === "--break-offset" || flag === "--watch-addr") {
      const refused: Failure | null = debugFlag(flag, value, options);
      if (refused !== null) return { options: null, error: refused.error, detail: refused.detail };
    } else {
      return { options: null, error: "usage", detail: flag };
    }
    i++;
  }
  if (options.projectDir !== null && options.unverified) {
    return {
      options: null,
      error: "usage",
      detail: "--project verifies the image against a project, and --unsafe-skip-verify (--unverified) runs it without verification. Pass one, not both",
    };
  }
  const elfOutMode = resolveOutputModeFromFlags(compactFlag, noCompactFlag);
  if (elfOutMode.ok === false) {
    return { options: null, error: "usage", detail: elfOutMode.detail };
  }
  const elfHasDebug = options.breakOffsets.length > 0 || options.watchpoints.length > 0;
  if (elfOutMode.explicitCompact && elfHasDebug) {
    return {
      options: null,
      error: "usage",
      detail: "--compact cannot be combined with --break-offset or --watch-addr",
    };
  }
  options.compact = elfOutMode.compact && !elfHasDebug;
  if (elfPath === null) return { options: null, error: "usage", detail: "--elf FILE is required" };
  const effectiveMaxCode: number = clampWhole(options.maxCode, 1, ELF_CEILING_MAX_CODE);
  const elfRead = readRegularBytesBounded(elfPath, effectiveMaxCode);
  if (elfRead.ok === false) {
    if (elfRead.kind === "too-large") {
      return {
        options: null,
        error: "elf-too-large",
        detail: elfPath + " is " + String(elfRead.size) + " bytes, above --max-code " + String(effectiveMaxCode),
      };
    }
    return { options: null, error: "elf-unreadable", detail: elfPath };
  }
  options.elf = elfRead.bytes;
  if (stdinPath !== null) {
    const effectiveMaxInput: number = clampWhole(options.maxInput, 0, ELF_CEILING_MAX_INPUT);
    const stdinRead = readRegularBytesBounded(stdinPath, effectiveMaxInput);
    if (stdinRead.ok === false) {
      if (stdinRead.kind === "too-large") {
        return {
          options: null,
          error: "input-too-large",
          detail: stdinPath + " is " + String(stdinRead.size) + " bytes, above --max-input " + String(effectiveMaxInput),
        };
      }
      return { options: null, error: "stdin-unreadable", detail: stdinPath };
    }
    options.stdin = stdinRead.bytes;
  } else if (stdinHexGiven) {
    const effectiveMaxInput: number = clampWhole(options.maxInput, 0, ELF_CEILING_MAX_INPUT);
    if (options.stdin.length > effectiveMaxInput) {
      return {
        options: null,
        error: "input-too-large",
        detail: "--stdin-hex is " + String(options.stdin.length) + " bytes, above --max-input " + String(effectiveMaxInput),
      };
    }
  }
  return { options, error: "", detail: "" };
}

function runElfCommand(args: readonly string[]): number {
  const parsed: ElfOptionsReply = parseElfArgs(args);
  if (parsed.options === null) {
    process.stderr.write(JSON.stringify({ ok: false, error: parsed.error, detail: parsed.detail, usage: ELF_USAGE }) + "\n");
    const image: boolean = parsed.error === "elf-too-large" || parsed.error === "input-too-large";
    return image ? EXIT_FAIL : EXIT_USAGE;
  }
  const options: ElfOptions = parsed.options;
  const NAMED_SYSCALL_PROFILES: readonly string[] = [
    "elf-static",
    "leaf",
    "runtime-libc",
    "runtime-libc-threads",
    "runtime-go",
    "runtime-rust",
  ];
  let effectiveAllowSyscalls: string = options.allowSyscalls;
  let explicitCustomList: string[] | undefined = undefined;
  if (options.allowSyscallsExplicit && NAMED_SYSCALL_PROFILES.indexOf(options.allowSyscalls) < 0) {
    const tokens = options.allowSyscalls.split(/[,\s]+/);
    explicitCustomList = [];
    for (let i = 0; i < tokens.length; i++) {
      const tok = tokens[i]!.trim();
      if (tok === "") continue;
      if (isPermanentlyForbiddenSyscall(tok)) {
        process.stderr.write(
          JSON.stringify({
            ok: false,
            error: "syscall-permanently-forbidden",
            detail: 'syscall "' + tok + '" is permanently forbidden',
            usage: ELF_USAGE,
          }) + "\n",
        );
        return EXIT_FAIL;
      }
      explicitCustomList.push(tok);
    }
  }

  if (options.net !== "none" && options.maxFds !== null && options.maxFds > 32) {
    process.stderr.write(
      JSON.stringify({
        ok: false,
        error: "bad-limit",
        detail: "--max-fds must be <= 32 when --net is active",
        usage: ELF_USAGE,
      }) + "\n",
    );
    return EXIT_USAGE;
  }
  if (options.net !== "none" && !options.requireNamespaces) {
    process.stderr.write(
      JSON.stringify({
        ok: false,
        error: "net-requires-namespaces",
        detail: "--net requires unprivileged namespaces and cannot be combined with --allow-no-namespaces",
        usage: ELF_USAGE,
      }) + "\n",
    );
    return EXIT_USAGE;
  }

  let verified: boolean = false;
  const projectDir: string | null = options.projectDir;
  if (!options.unverified) {
    if (projectDir === null) {
      process.stderr.write(
        JSON.stringify({
          ok: false,
          error: "no-project",
          detail:
            "run-elf verifies the image against a project before it runs one, and no --project was given. " +
            "Pass --project <dir>, or --unverified to run an image with no project.",
          usage: ELF_USAGE,
        }) + "\n",
      );
      return EXIT_USAGE;
    }
    /* The same verification `zero verify-elf` runs, with the same layout and the same
     * project, so its refusal is the refusal an author would see from that command. The
     * project is named by the caller and never read from beside the image: an image must
     * not supply the ranges that decide whether it passes. */
    const image: number[] = Array.from(options.elf as Uint8Array);
    const loadedPre = loadProject(projectDir);
    const resolvedLayout: "envelope" | "standalone" | undefined =
      options.layout !== "auto"
        ? options.layout
        : loadedPre.ok &&
            loadedPre.project.file.abi === "zerolang-func-v2" &&
            loadedPre.project.file.ranges.length > 0
          ? "standalone"
          : undefined;
    const verdict: ElfProjectVerdict = verifyElfAgainstProject(image, projectDir, {
      maxBssBytes: options.maxBssBytes,
      layout: resolvedLayout,
    });
    if (verdict.status === "usage") {
      process.stderr.write(JSON.stringify({ ok: false, error: "usage", detail: verdict.message, usage: ELF_USAGE }) + "\n");
      return EXIT_USAGE;
    }
    if (verdict.status === "refused") {
      process.stdout.write(JSON.stringify(verdict.report, null, 2) + "\n");
      return EXIT_FAIL;
    }
    if (verdict.status === "project") {
      process.stdout.write(JSON.stringify({ ok: false, code: verdict.code, message: verdict.message }, null, 2) + "\n");
      return EXIT_FAIL;
    }
    verified = true;

    const loadedForPolicy = loadProject(projectDir);
    const targetArch: "linux-x86_64" | "linux-aarch64" =
      loadedForPolicy.ok && loadedForPolicy.project.file.target === "linux-aarch64"
        ? "linux-aarch64"
        : "linux-x86_64";
    const runnerKind: RunnerBackendKind = isArm64EmuBackend(targetArch) ? "arm64-emu" : "guest-exec";
    const provedSummary = deriveProvedSyscallSummary(verdict.report.syscalls);
    const operatorGrants: OperatorGrantId[] = options.grants.slice();
    if (options.fixtureDir !== null && operatorGrants.indexOf("fs-ro") < 0) {
      operatorGrants.push("fs-ro");
    }
    if (options.outputDir !== null && operatorGrants.indexOf("fs-rw") < 0) {
      operatorGrants.push("fs-rw");
    }
    if (options.net !== "none" && operatorGrants.indexOf("net") < 0) {
      operatorGrants.push("net");
    }
    const policy = resolveExecutionPolicy({
      command: "run-elf",
      arch: targetArch,
      runner: runnerKind,
      provedSyscalls: provedSummary.proved_syscalls,
      operatorGrants,
      explicitAllowSyscalls: explicitCustomList ?? null,
    });
    if (policy.ok === false) {
      process.stderr.write(
        JSON.stringify({
          ok: false,
          error: policy.code,
          detail: policy.message,
          missingGrants: policy.missingGrants,
        }) + "\n",
      );
      return EXIT_FAIL;
    }
    if (explicitCustomList !== undefined) {
      effectiveAllowSyscalls = policy.effectiveSyscalls.join(",");
    } else if (!options.allowSyscallsExplicit && operatorGrants.length > 0 && policy.effectiveSyscalls.length > 0) {
      effectiveAllowSyscalls = policy.effectiveSyscalls.join(",");
    }
  }
  const scriptCovDir: string =
    verified && projectDir !== null && process.env["ZERO_COVERAGE_DIR"] !== undefined
      ? (process.env["ZERO_COVERAGE_DIR"] as string).trim()
      : "";
  let scriptCovAcc: CoverageAccumulator | null = null;
  let scriptCovProjectTarget = "";
  let scriptCovTestsDigest: string | null = null;
  let scriptCovUseArm64Emu = false;
  if (scriptCovDir.length > 0 && projectDir !== null) {
    const loadedProj = loadProject(projectDir);
    if (loadedProj.ok && isElfCoverageBackendAvailable(loadedProj.project.file.target)) {
      const builtMap = buildProjectCoverageMap(loadedProj.project, {
        maxBssBytes: options.maxBssBytes,
      });
      const executedElfDigest = digestBytes(Array.from(options.elf as Uint8Array));
      if (builtMap.ok && executedElfDigest === builtMap.map.image_sha256) {
        scriptCovAcc = new CoverageAccumulator(builtMap.map);
        scriptCovAcc.beginCase();
        scriptCovProjectTarget = loadedProj.project.file.target;
        scriptCovTestsDigest = testsDigest(loadedProj.project);
        scriptCovUseArm64Emu = isArm64EmuBackend(scriptCovProjectTarget);
      }
    }
  }

  if (options.guardHeap && options.elfMode !== "dynamic-pie") {
    process.stderr.write(
      JSON.stringify({
        ok: false,
        error: "usage",
        detail: "--guard-heap requires --elf-mode dynamic-pie",
        usage: ELF_USAGE,
      }) + "\n",
    );
    return EXIT_USAGE;
  }

  const reply = runElf({
    elf: options.elf as Uint8Array,
    elfMode: options.elfMode === "static-pie" || options.elfMode === "dynamic-pie" ? options.elfMode : undefined,
    guardHeap: options.guardHeap,
    maxVirtualBytes: options.maxVirtualBytes > 0 ? options.maxVirtualBytes : undefined,
    allowAdvisoryRss: options.allowAdvisoryRss ? true : undefined,
    cgroupRoot: options.cgroupRoot !== "" ? options.cgroupRoot : undefined,
    argv: options.argv,
    stdin: options.stdin,
    fixtureDir: options.fixtureDir,
    outputDir: options.outputDir,
    net: options.net !== "none" ? options.net : undefined,
    maxFds: options.maxFds ?? undefined,
    readyFile: options.readyFile ?? undefined,
    readyTimeoutMs: options.readyTimeoutMs ?? undefined,
    unverified: !verified,
    allowSyscalls:
      options.elfMode === "dynamic-pie" && effectiveAllowSyscalls === DEFAULT_SYSCALLS
        ? "runtime-libc"
        : effectiveAllowSyscalls,
    limits: options.limits,
    maxCode: options.maxCode,
    maxInput: options.maxInput,
    stackBytes: options.stackBytes,
    requireNamespaces: options.requireNamespaces,
    breakOffsets: options.breakOffsets,
    watchpoints: options.watchpoints,
    coverage: scriptCovAcc !== null && scriptCovUseArm64Emu ? scriptCovAcc.makeArm64ElfSink() : null,
    collectCoverage: scriptCovAcc !== null && !scriptCovUseArm64Emu,
  });
  if (reply.error !== "") {
    /* An image the helper could not read or lay out is a refusal of the image, which is
     * exit 1; a host that cannot run anything is exit 2. */
    const image: boolean =
      reply.error.indexOf("elf-") === 0 ||
      reply.error === "fixture-unavailable" ||
      reply.error === "output-unavailable" ||
      reply.error === "rss-limit-exceeded" ||
      reply.error === "unknown-syscall";
    process.stderr.write(JSON.stringify({ ok: false, error: reply.error, detail: reply.detail, usage: ELF_USAGE }) + "\n");
    return image ? EXIT_FAIL : EXIT_USAGE;
  }
  const run: GuestRun = reply.run;
  if (scriptCovAcc !== null && scriptCovDir.length > 0 && (run.outcome === "exited" || run.outcome === "returned")) {
    let truncated = false;
    if (!scriptCovUseArm64Emu && run.coverage !== undefined) {
      if (run.coverage.truncated) truncated = true;
      scriptCovAcc.recordNativeElfCoverage(run.coverage);
    }
    if (!truncated) {
      scriptCovAcc.commitCase("test");
      const covFile = scriptCovAcc.finalize({
        provenance: "script",
        sliceOffset: 0,
        sliceLength: (options.elf as Uint8Array).length,
        wasmFuncIndex: null,
        exclusionsDigest: null,
        manifest: {
          tests_digest: scriptCovTestsDigest,
          expected_cases: 1,
          completed_cases: 1,
          expected_shards: 1,
          completed_shards: 1,
          all_cases_passed: run.ok,
          complete: true,
          truncated: false,
          tool_version: "0.15.0",
          backend: scriptCovUseArm64Emu
            ? "arm64-emu-script"
            : scriptCovProjectTarget === "linux-aarch64"
              ? "guest-exec-arm64-script"
              : "guest-exec-x64-script",
        },
        evaluatorKey: null,
      });
      try {
        writeCovRawToDir(scriptCovDir, covFile, null);
      } catch {
        // Never break a verified run-elf reply on best-effort script counter persistence
      }
    }
  }
  const triage = triageRun(run);
  const faultClass: FaultClass | null = triage.faultClass;
  const source: SourceContext | null =
    options.sourcePath === null ? null : sourceAt(options.sourcePath, imageOffsetOf(run));
  if (options.compact) {
    if (run.ok) {
      process.stdout.write(
        JSON.stringify({
          ok: true,
          outcome: run.outcome,
          exit: run.exit,
          stdout: run.stdout,
          stderr: run.stderr,
          stdoutTruncated: run.stdoutTruncated,
          stderrTruncated: run.stderrTruncated,
          verified,
        }) + "\n",
      );
    } else {
      process.stdout.write(
        JSON.stringify({
          ok: false,
          outcome: run.outcome,
          exit: run.exit,
          signal: run.signal,
          signalName: run.signalName,
          faultClass,
          faultRegion: triage.faultRegion,
          faultOffset: run.fault === null ? null : run.fault.offset,
          stdout: run.stdout,
          stderr: run.stderr,
          stdoutTruncated: run.stdoutTruncated,
          stderrTruncated: run.stderrTruncated,
          source,
          verified,
          unverified_execution: !verified,
        }) + "\n",
      );
    }
    return run.ok ? EXIT_OK : EXIT_FAIL;
  }
  const out: ElfOutput = {
    ok: run.ok,
    outcome: run.outcome,
    mode: run.mode,
    entry: run.entry,
    result: run.result,
    resultDec: run.resultDec,
    exit: run.exit,
    stdout: run.stdout,
    stderr: run.stderr,
    stdoutTruncated: run.stdoutTruncated,
    stderrTruncated: run.stderrTruncated,
    signal: run.signal,
    signalName: run.signalName,
    fault: run.fault,
    faultClass,
    faultRegion: triage.faultRegion,
    argv: run.argv,
    syscalls: run.syscalls,
    fixture: run.fixture,
    output: run.output,
    regions: run.regions,
    isolation: run.isolation,
    addresses: run.addresses,
    limits: run.limits,
    hwBreakpoints: run.hwBreakpoints,
    hwSlots: run.hwSlots,
    hwHits: hitsWithSource(run.hwHits, options.sourcePath),
    hwHitsTruncated: run.hwHitsTruncated,
    /* Whether the verifier accepted the image before it ran. False under --unsafe-skip-verify / --unverified. */
    verified,
    unverified_execution: !verified,
    wallUs: options.timings ? run.wallUs : 0,
    source,
  };
  if (run.memoryEnforcement !== undefined) {
    out.memoryEnforcement = run.memoryEnforcement;
  }
  process.stdout.write(JSON.stringify(out) + "\n");
  return run.ok ? EXIT_OK : EXIT_FAIL;
}

/**
 * The source JSON for one offset in a hex source. A file that will not read, or a source
 * that will not parse, reports an empty context at offset 0 rather than a guess; the
 * command reports the unreadable path as a usage error before it gets here.
 */
function sourceAt(path: string, offset: number | null): SourceContext {
  const text: string | null = readText(path);
  const empty: SourceContext = {
    file: path,
    line: null,
    label: null,
    rangeId: null,
    offset: offset === null ? 0 : offset,
    authorComment: "",
    contextLines: [],
    fromLabelLine: false,
  };
  if (text === null) return empty;
  const parsed = parseHexWithMap(text, path);
  if (parsed.ok === false) return empty;
  if (offset === null) return empty;
  return sourceForOffset(parsed.map, offset);
}

/**
 * The report `zero fuzz` prints: one JSON line, the same way every other command prints
 * its verdict. A usage error or a host that cannot run is a JSON line on stderr with the
 * exit status 2. A command line that names something the fuzzer will not fuzz (a source
 * that will not parse, a source that does not describe the image) is a JSON line on
 * stdout with the exit status 1, the way the other commands refuse an input.
 */
function hasWasmFuzzFlag(args: readonly string[]): boolean {
  for (let i = 0; i < args.length; i++) {
    const a = args[i] as string;
    if (a === "--wasm" || a.startsWith("--wasm=")) return true;
  }
  return false;
}

function wasmFuzzCommand(args: readonly string[]): number {
  let wasmPath = "";
  let exportName: string | null = null;
  let sourcePath: string | null = null;
  let seed = DEFAULT_WASM_FUZZ_SEED;
  let iterations = DEFAULT_WASM_FUZZ_ITERATIONS;
  let maxInput = DEFAULT_WASM_FUZZ_MAX_INPUT;
  let show = DEFAULT_WASM_FUZZ_SHOW;
  let shrink = true;
  let fuel = WASM_DEFAULT_LIMITS.fuel;
  let timeoutMs = WASM_DEFAULT_LIMITS.timeoutMs;
  let maxMemoryBytes = WASM_DEFAULT_LIMITS.maxMemoryBytes;
  let maxCallDepth = WASM_DEFAULT_LIMITS.maxCallDepth;
  const seedPaths: string[] = [];
  const wasmFeatureArgs: string[] = [];
  const argv: string[] = [];
  let fixtureDir: string | null = null;
  let wasiTestSeed: number | null = null;
  let crashOnExhaustion = false;
  const assertStdoutContains: string[] = [];
  const assertStdoutNotContains: string[] = [];
  let assertExit: number | null = null;

  const failUsage = (detail: string): number => {
    process.stderr.write(JSON.stringify({ ok: false, error: "usage", detail, usage: FUZZ_USAGE }) + "\n");
    return EXIT_USAGE;
  };

  for (let i = 1; i < args.length; i++) {
    const raw = args[i] as string;
    const eq = raw.indexOf("=");
    const flag = eq > 0 && raw.startsWith("--") ? raw.slice(0, eq) : raw;
    const takeVal = (): string | null => {
      if (eq > 0 && raw.startsWith("--")) return raw.slice(eq + 1);
      if (i + 1 >= args.length) return null;
      i += 1;
      return args[i] as string;
    };
    if (flag === "--json") continue;
    if (flag === "--no-shrink") {
      shrink = false;
    } else if (flag === "--wasm") {
      const v = takeVal();
      if (v === null || v === "") return failUsage("--wasm requires a path");
      wasmPath = v;
    } else if (flag === "--invoke") {
      const v = takeVal();
      if (v === null || v === "") return failUsage("--invoke requires an export name");
      exportName = v;
    } else if (flag === "--source") {
      const v = takeVal();
      if (v === null || v === "") return failUsage("--source requires a path");
      sourcePath = v;
    } else if (flag === "--stdin-seed") {
      const v = takeVal();
      if (v === null || v === "") return failUsage("--stdin-seed requires a path");
      seedPaths.push(v);
    } else if (flag === "--iterations") {
      const v = takeVal();
      const n = v === null ? null : parseNumber(v);
      if (n === null || n < 1) return failUsage("--iterations must be >= 1");
      iterations = n;
    } else if (flag === "--seed") {
      const v = takeVal();
      const n = v === null ? null : parseNumber(v);
      if (n === null) return failUsage("--seed must be a non-negative integer");
      seed = n;
    } else if (flag === "--max-input") {
      const v = takeVal();
      const n = v === null ? null : parseNumber(v);
      if (n === null || n < 0) return failUsage("--max-input must be a non-negative integer");
      maxInput = n;
    } else if (flag === "--show") {
      const v = takeVal();
      const n = v === null ? null : parseNumber(v);
      if (n === null || n < 0) return failUsage("--show must be a non-negative integer");
      show = n;
    } else if (flag === "--fuel") {
      const v = takeVal();
      const n = v === null ? null : parseNumber(v);
      if (n === null) return failUsage("--fuel must be a non-negative integer");
      fuel = n;
    } else if (flag === "--timeout-ms") {
      const v = takeVal();
      const n = v === null ? null : parseNumber(v);
      if (n === null) return failUsage("--timeout-ms must be a non-negative integer");
      timeoutMs = n;
    } else if (flag === "--max-memory") {
      const v = takeVal();
      const n = v === null ? null : parseNumber(v);
      if (n === null || n > WASM_HARD_MAX_MEMORY_BYTES) {
        return failUsage(`--max-memory must be a non-negative integer <= ${String(WASM_HARD_MAX_MEMORY_BYTES)}`);
      }
      maxMemoryBytes = n;
    } else if (flag === "--max-depth") {
      const v = takeVal();
      const n = v === null ? null : parseNumber(v);
      if (n === null || n < 1) return failUsage("--max-depth must be >= 1");
      maxCallDepth = n;
    } else if (flag === "--wasm-features") {
      const v = takeVal();
      if (v === null) return failUsage("--wasm-features requires a feature list (e.g. tail-call)");
      wasmFeatureArgs.push(v);
    } else if (flag === "--fixture-dir") {
      const v = takeVal();
      if (v === null || v === "") return failUsage("--fixture-dir requires a directory path");
      fixtureDir = v;
    } else if (flag === "--argv") {
      const v = takeVal();
      if (v === null) return failUsage("--argv requires a value");
      argv.push(v);
    } else if (flag === "--wasi-test-seed") {
      const v = takeVal();
      const n = v === null ? null : parseNumber(v);
      if (n === null) return failUsage("--wasi-test-seed must be a non-negative integer");
      wasiTestSeed = n;
    } else if (flag === "--crash-on-exhaustion") {
      crashOnExhaustion = true;
    } else if (flag === "--assert-stdout-contains") {
      const v = takeVal();
      if (v === null || v.length === 0 || v.length > 256) {
        return failUsage("--assert-stdout-contains must be 1..256 bytes");
      }
      if (assertStdoutContains.length >= 16) return failUsage("at most 16 --assert-stdout-contains flags allowed");
      assertStdoutContains.push(v);
    } else if (flag === "--assert-stdout-not-contains") {
      const v = takeVal();
      if (v === null || v.length === 0 || v.length > 256) {
        return failUsage("--assert-stdout-not-contains must be 1..256 bytes");
      }
      if (assertStdoutNotContains.length >= 16) return failUsage("at most 16 --assert-stdout-not-contains flags allowed");
      assertStdoutNotContains.push(v);
    } else if (flag === "--assert-exit") {
      const v = takeVal();
      const n = v === null ? null : parseNumber(v);
      if (n === null || n < 0 || n > 255) return failUsage("--assert-exit must be an integer between 0 and 255");
      assertExit = n;
    } else {
      return failUsage("unknown flag " + flag);
    }
  }

  const parsedFeatures = parseWasmFeaturesFlags(wasmFeatureArgs);
  if (parsedFeatures.ok === false) {
    return failUsage(parsedFeatures.message);
  }
  const wasmFeatures = parsedFeatures.features;

  if (wasmPath === "") {
    return failUsage("fuzz --wasm needs a .wasm file path");
  }

  const read = readWasmFileBounded(wasmPath, MAX_DECODE_MODULE_BYTES);
  if (read.ok === false) {
    if (read.kind === "too-large") {
      process.stdout.write(JSON.stringify({ ok: false, code: "decode-error", message: "module exceeds decode byte limit" }) + "\n");
      return EXIT_FAIL;
    }
    return failUsage(read.detail);
  }

  const seeds: number[][] = [];
  for (let i = 0; i < seedPaths.length; i++) {
    const sp = seedPaths[i] as string;
    const sRead = readWasmFileBounded(sp, maxInput > 0 ? maxInput : 65536);
    if (sRead.ok === false) {
      return failUsage(sRead.kind === "too-large" ? sp + " exceeds --max-input" : sRead.detail);
    }
    const arr: number[] = [];
    for (let j = 0; j < sRead.bytes.length; j++) arr.push(sRead.bytes[j] as number);
    seeds.push(arr);
  }

  let sourceMap: ByteSourceMap | null = null;
  if (sourcePath !== null) {
    const srcRead = readWasmTextFileBounded(sourcePath, MAX_WASM_SOURCE_BYTES);
    if (srcRead.ok === false) {
      if (srcRead.kind === "too-large") {
        return failUsage(
          sourcePath + " is " + String(srcRead.size) + " bytes, past the " + String(MAX_WASM_SOURCE_BYTES) + "-byte source limit",
        );
      }
      return failUsage(srcRead.detail);
    }
    const parsed = parseHexWithMap(srcRead.text, sourcePath);
    if (parsed.ok === false) {
      process.stdout.write(JSON.stringify({ ok: false, code: parsed.error.code, message: parsed.error.message, line: parsed.error.line }) + "\n");
      return EXIT_FAIL;
    }
    sourceMap = parsed.map;
  }

  const result = runWasmFuzz({
    wasmBytes: read.bytes,
    filePath: wasmPath,
    exportName,
    sourcePath,
    sourceMap,
    features: wasmFeatures,
    seed,
    iterations,
    seeds,
    maxInput,
    show,
    shrink,
    fuel,
    timeoutMs,
    maxMemoryBytes,
    maxCallDepth,
    argv: argv.length > 0 ? argv : undefined,
    fixtureDir,
    wasiTestSeed,
    crashOnExhaustion,
    oracle:
      assertStdoutContains.length > 0 || assertStdoutNotContains.length > 0 || assertExit !== null
        ? { assertStdoutContains, assertStdoutNotContains, assertExit }
        : null,
  });
  if (result.kind === "refusal") {
    const refusal: { ok: boolean; code: string; message: string; line?: number } = {
      ok: false,
      code: result.code,
      message: result.detail,
    };
    if (result.line !== undefined) refusal.line = result.line;
    process.stdout.write(JSON.stringify(refusal) + "\n");
    return result.status;
  }
  process.stdout.write(JSON.stringify(result.report) + "\n");
  return result.report.ok ? EXIT_OK : EXIT_FAIL;
}

function hasProjectFuzzFlag(args: readonly string[]): boolean {
  for (let i = 1; i < args.length; i++) {
    if (args[i] === "--project") return true;
  }
  return false;
}

function projectFuzzCommand(args: readonly string[]): number {
  let projectDir: string | null = null;
  let iterations: number | null = null;
  let seed: number | null = null;
  let maxInput: number | null = null;
  let allowSyscalls: string | null = null;
  let requireNamespaces = true;
  let timeoutMs: number | null = null;
  let cpuMs: number | null = null;
  let rssBytes: number | null = null;
  let exportName: string | null = null;
  let wantCoverage = false;
  let coverageDir: string | null = null;
  let maxBssBytes: number | undefined = undefined;

  for (let i = 1; i < args.length; i++) {
    const flag = args[i] as string;
    if (flag === "--json") continue;
    if (flag === "--allow-no-namespaces") {
      requireNamespaces = false;
      continue;
    }
    if (flag === "--coverage") {
      wantCoverage = true;
      continue;
    }
    const value = args[i + 1];
    if (value === undefined) {
      process.stderr.write(JSON.stringify({ ok: false, error: "usage", detail: flag + " needs a value", usage: FUZZ_USAGE }) + "\n");
      return EXIT_USAGE;
    }
    if (flag === "--project") {
      projectDir = value;
    } else if (flag === "--iterations") {
      const n = readCount(value);
      if (n === null || n < 1) {
        process.stderr.write(JSON.stringify({ ok: false, error: "usage", detail: "--iterations must be a positive integer", usage: FUZZ_USAGE }) + "\n");
        return EXIT_USAGE;
      }
      iterations = n;
    } else if (flag === "--seed") {
      const n = readCount(value);
      if (n === null) {
        process.stderr.write(JSON.stringify({ ok: false, error: "usage", detail: "--seed must be a non-negative integer", usage: FUZZ_USAGE }) + "\n");
        return EXIT_USAGE;
      }
      seed = n;
    } else if (flag === "--max-input") {
      const n = readCount(value);
      if (n === null) {
        process.stderr.write(JSON.stringify({ ok: false, error: "usage", detail: "--max-input must be a non-negative integer", usage: FUZZ_USAGE }) + "\n");
        return EXIT_USAGE;
      }
      maxInput = n;
    } else if (flag === "--allow-syscalls") {
      allowSyscalls = value;
    } else if (flag === "--invoke") {
      exportName = value;
    } else if (flag === "--timeout-ms") {
      const n = readCount(value);
      if (n === null || n < 1) {
        process.stderr.write(JSON.stringify({ ok: false, error: "usage", detail: "--timeout-ms must be a positive integer", usage: FUZZ_USAGE }) + "\n");
        return EXIT_USAGE;
      }
      timeoutMs = n;
    } else if (flag === "--cpu-ms") {
      const n = readCount(value);
      if (n === null || n < 1) {
        process.stderr.write(JSON.stringify({ ok: false, error: "usage", detail: "--cpu-ms must be a positive integer", usage: FUZZ_USAGE }) + "\n");
        return EXIT_USAGE;
      }
      cpuMs = n;
    } else if (flag === "--rss-bytes") {
      const n = readCount(value);
      if (n === null || n < 1) {
        process.stderr.write(JSON.stringify({ ok: false, error: "usage", detail: "--rss-bytes must be a positive integer", usage: FUZZ_USAGE }) + "\n");
        return EXIT_USAGE;
      }
      rssBytes = n;
    } else if (flag === "--coverage-dir") {
      coverageDir = value;
      wantCoverage = true;
    } else if (flag === "--max-bss-bytes") {
      const parsedBss = parseMaxBssBytes(value);
      if (parsedBss === null) {
        process.stderr.write(JSON.stringify({ ok: false, error: "usage", detail: MAX_BSS_BYTES_USAGE, usage: FUZZ_USAGE }) + "\n");
        return EXIT_USAGE;
      }
      maxBssBytes = parsedBss;
    } else {
      process.stderr.write(JSON.stringify({ ok: false, error: "usage", detail: flag, usage: FUZZ_USAGE }) + "\n");
      return EXIT_USAGE;
    }
    i++;
  }
  if (projectDir === null) {
    process.stderr.write(JSON.stringify({ ok: false, error: "usage", detail: "--project DIR is required", usage: FUZZ_USAGE }) + "\n");
    return EXIT_USAGE;
  }
  const result = runProjectFuzz({
    projectDir,
    iterations,
    seed,
    maxInput,
    allowSyscalls,
    requireNamespaces,
    timeoutMs,
    cpuMs,
    rssBytes,
    exportName,
    coverage: wantCoverage,
    coverageDir,
    maxBssBytes,
  });
  if (result.kind === "refusal") {
    if (result.status === EXIT_USAGE) {
      process.stderr.write(JSON.stringify({ ok: false, error: result.code, detail: result.detail, usage: FUZZ_USAGE }) + "\n");
      return result.status;
    }
    process.stdout.write(JSON.stringify({ ok: false, code: result.code, message: result.detail }) + "\n");
    return result.status;
  }
  process.stdout.write(JSON.stringify(result.report) + "\n");
  return result.report.ok ? EXIT_OK : EXIT_FAIL;
}

function hasSymbolFuzzFlag(args: readonly string[]): boolean {
  for (let i = 0; i < args.length; i++) {
    const a = args[i] as string;
    if (a === "--symbol" || a.startsWith("--symbol=")) return true;
  }
  return false;
}

function parseHexOrDecAddr(raw: string): number | null {
  const s = raw.trim();
  if (s.startsWith("0x") || s.startsWith("0X")) {
    const hex = s.slice(2);
    if (hex.length === 0 || hex.length > 13 || !/^[0-9a-fA-F]+$/.test(hex)) return null;
    const n = parseInt(hex, 16);
    return Number.isSafeInteger(n) && n >= 0 ? n : null;
  }
  return readCount(s);
}

const FOREIGN_FUZZ_MAX_ITERATIONS = 100_000;
const FOREIGN_FUZZ_MAX_SEEDS = 64;
const FOREIGN_FUZZ_MAX_SHOW = 4096;
const FOREIGN_FUZZ_MAX_TIMEOUT_MS = 600_000;
const FOREIGN_FUZZ_MAX_RSS_BYTES = 1024 * 1024 * 1024;
const FOREIGN_FUZZ_MAX_STDOUT_CAP = 16 * 1024 * 1024;

function foreignSymbolFuzzCommand(args: readonly string[]): number {
  let elfPath: string | null = null;
  let symbol: string | null = null;
  let symbolVa: number | null = null;
  let target: string | null = null;
  let profile: string | null = null;
  let abi: string | null = null;
  let signature: string | null = null;
  let callerStackBytes = 0;
  let maxLeafBytes: number | null = null;
  let iterations: number = FUZZ_ITERATIONS;
  let seed = 1;
  let maxInput = 4096;
  let show: number = FUZZ_SHOW;
  let shrink = true;
  let requireNamespaces = true;
  const seedPaths: string[] = [];
  const limits: GuestLimits = {
    timeoutMs: FUZZ_TIMEOUT_MS,
    cpuMs: FUZZ_CPU_MS,
    rssBytes: DEFAULT_LIMITS.rssBytes,
    stdoutCap: DEFAULT_LIMITS.stdoutCap,
    stderrCap: DEFAULT_LIMITS.stderrCap,
  };

  for (let i = 1; i < args.length; i++) {
    const rawFlag: string = args[i] as string;
    if (rawFlag === "--json") continue;
    if (rawFlag === "--no-shrink") {
      shrink = false;
      continue;
    }
    if (rawFlag === "--allow-no-namespaces") {
      requireNamespaces = false;
      continue;
    }
    let flag: string = rawFlag;
    let value: string;
    const eqIdx = rawFlag.indexOf("=");
    if (rawFlag.startsWith("--") && eqIdx > 2) {
      flag = rawFlag.slice(0, eqIdx);
      value = rawFlag.slice(eqIdx + 1);
    } else {
      if (i + 1 >= args.length) {
        process.stderr.write(JSON.stringify({ ok: false, error: "usage", detail: flag + " needs a value", usage: FUZZ_USAGE }) + "\n");
        return EXIT_USAGE;
      }
      value = args[++i] as string;
    }
    if (flag === "--elf") {
      elfPath = value;
    } else if (flag === "--symbol") {
      symbol = value;
    } else if (flag === "--symbol-va") {
      const parsedVa = parseHexOrDecAddr(value);
      if (parsedVa === null) {
        process.stderr.write(JSON.stringify({ ok: false, error: "usage", detail: "invalid --symbol-va " + value, usage: FUZZ_USAGE }) + "\n");
        return EXIT_USAGE;
      }
      symbolVa = parsedVa;
    } else if (flag === "--target") {
      target = value;
    } else if (flag === "--profile") {
      profile = value;
    } else if (flag === "--abi") {
      abi = value;
    } else if (flag === "--signature") {
      signature = value;
    } else if (flag === "--caller-stack-bytes") {
      const n = readCount(value);
      if (n === null || n > 4096 || n % 8 !== 0) {
        process.stderr.write(JSON.stringify({ ok: false, error: "invalid-caller-stack-bytes", detail: "invalid --caller-stack-bytes " + value, usage: FUZZ_USAGE }) + "\n");
        return EXIT_USAGE;
      }
      callerStackBytes = n;
    } else if (flag === "--max-leaf-bytes") {
      const n = readCount(value);
      if (n === null || n < 1 || n > 65536) {
        process.stderr.write(JSON.stringify({ ok: false, error: "usage", detail: "--max-leaf-bytes must be an integer between 1 and 65536", usage: FUZZ_USAGE }) + "\n");
        return EXIT_USAGE;
      }
      maxLeafBytes = n;
    } else if (flag === "--iterations") {
      const n = readCount(value);
      if (n === null || n < 1 || n > FOREIGN_FUZZ_MAX_ITERATIONS) {
        process.stderr.write(JSON.stringify({ ok: false, error: "usage", detail: `--iterations must be in [1, ${String(FOREIGN_FUZZ_MAX_ITERATIONS)}]`, usage: FUZZ_USAGE }) + "\n");
        return EXIT_USAGE;
      }
      iterations = n;
    } else if (flag === "--seed") {
      const n = readCount(value);
      if (n === null) {
        process.stderr.write(JSON.stringify({ ok: false, error: "usage", detail: "--seed must be a non-negative integer", usage: FUZZ_USAGE }) + "\n");
        return EXIT_USAGE;
      }
      seed = n;
    } else if (flag === "--max-input") {
      const n = readCount(value);
      if (n === null || n > ELF_DEFAULT_MAX_INPUT) {
        process.stderr.write(JSON.stringify({ ok: false, error: "usage", detail: `--max-input must be in [0, ${String(ELF_DEFAULT_MAX_INPUT)}]`, usage: FUZZ_USAGE }) + "\n");
        return EXIT_USAGE;
      }
      maxInput = n;
    } else if (flag === "--show") {
      const n = readCount(value);
      if (n === null || n > FOREIGN_FUZZ_MAX_SHOW) {
        process.stderr.write(JSON.stringify({ ok: false, error: "usage", detail: `--show must be in [0, ${String(FOREIGN_FUZZ_MAX_SHOW)}]`, usage: FUZZ_USAGE }) + "\n");
        return EXIT_USAGE;
      }
      show = n;
    } else if (flag === "--stdin-seed") {
      if (value.length === 0 || value.indexOf("\0") >= 0) {
        process.stderr.write(JSON.stringify({ ok: false, error: "usage", detail: "invalid --stdin-seed path", usage: FUZZ_USAGE }) + "\n");
        return EXIT_USAGE;
      }
      if (seedPaths.length >= FOREIGN_FUZZ_MAX_SEEDS) {
        process.stderr.write(JSON.stringify({ ok: false, error: "usage", detail: `at most ${String(FOREIGN_FUZZ_MAX_SEEDS)} --stdin-seed flags are allowed`, usage: FUZZ_USAGE }) + "\n");
        return EXIT_USAGE;
      }
      seedPaths.push(value);
    } else if (flag === "--timeout-ms") {
      const n = readCount(value);
      if (n === null || n < 1 || n > FOREIGN_FUZZ_MAX_TIMEOUT_MS) {
        process.stderr.write(JSON.stringify({ ok: false, error: "usage", detail: `--timeout-ms must be in [1, ${String(FOREIGN_FUZZ_MAX_TIMEOUT_MS)}]`, usage: FUZZ_USAGE }) + "\n");
        return EXIT_USAGE;
      }
      limits.timeoutMs = n;
    } else if (flag === "--cpu-ms") {
      const n = readCount(value);
      if (n === null || n < 1 || n > FOREIGN_FUZZ_MAX_TIMEOUT_MS) {
        process.stderr.write(JSON.stringify({ ok: false, error: "usage", detail: `--cpu-ms must be in [1, ${String(FOREIGN_FUZZ_MAX_TIMEOUT_MS)}]`, usage: FUZZ_USAGE }) + "\n");
        return EXIT_USAGE;
      }
      limits.cpuMs = n;
    } else if (flag === "--rss-bytes") {
      const n = readByteLimit(value, FOREIGN_FUZZ_MAX_RSS_BYTES);
      if (n === null) {
        process.stderr.write(JSON.stringify({ ok: false, error: "usage", detail: `--rss-bytes must be in [1, ${String(FOREIGN_FUZZ_MAX_RSS_BYTES)}]`, usage: FUZZ_USAGE }) + "\n");
        return EXIT_USAGE;
      }
      limits.rssBytes = n;
    } else if (flag === "--stdout-cap") {
      const n = readCount(value);
      if (n === null || n > FOREIGN_FUZZ_MAX_STDOUT_CAP) {
        process.stderr.write(JSON.stringify({ ok: false, error: "usage", detail: `--stdout-cap must be in [0, ${String(FOREIGN_FUZZ_MAX_STDOUT_CAP)}]`, usage: FUZZ_USAGE }) + "\n");
        return EXIT_USAGE;
      }
      limits.stdoutCap = n;
    } else {
      process.stderr.write(JSON.stringify({ ok: false, error: "usage", detail: "unknown flag " + flag, usage: FUZZ_USAGE }) + "\n");
      return EXIT_USAGE;
    }
  }

  if (elfPath === null || elfPath.length === 0 || elfPath.indexOf("\0") >= 0) {
    process.stderr.write(JSON.stringify({ ok: false, error: "usage", detail: "fuzz --symbol requires --elf FILE", usage: FUZZ_USAGE }) + "\n");
    return EXIT_USAGE;
  }
  if (symbol === null || symbol.length === 0 || symbol.length > 4096 || symbol.indexOf("\0") >= 0) {
    process.stderr.write(JSON.stringify({ ok: false, error: "usage", detail: "--symbol requires a valid symbol name (1..4096 bytes)", usage: FUZZ_USAGE }) + "\n");
    return EXIT_USAGE;
  }

  const seeds: number[][] = [];
  for (let sIdx = 0; sIdx < seedPaths.length; sIdx++) {
    const sp = seedPaths[sIdx] as string;
    const readSeed = readRegularFileBounded(sp, maxInput);
    if (readSeed.ok === false) {
      if (readSeed.kind === "too-large") {
        process.stderr.write(JSON.stringify({ ok: false, error: "input-too-large", detail: sp, usage: FUZZ_USAGE }) + "\n");
        return EXIT_FAIL;
      }
      process.stderr.write(JSON.stringify({ ok: false, error: "seed-unreadable", detail: sp, usage: FUZZ_USAGE }) + "\n");
      return EXIT_USAGE;
    }
    seeds.push(Array.from(readSeed.bytes));
  }

  const readElf = readForeignElfFileBounded(elfPath, MAX_FOREIGN_ELF_BYTES);
  if (readElf.ok === false) {
    if (readElf.kind === "too-large") {
      process.stderr.write(JSON.stringify({ ok: false, error: "elf-too-large", detail: elfPath, usage: FUZZ_USAGE }) + "\n");
      return EXIT_FAIL;
    }
    process.stderr.write(JSON.stringify({ ok: false, error: "elf-unreadable", detail: readElf.detail, usage: FUZZ_USAGE }) + "\n");
    return EXIT_USAGE;
  }

  const result = runForeignSymbolFuzz({
    elf: readElf.bytes,
    elfPath,
    symbol,
    symbolVa,
    target,
    profile,
    abi,
    signature,
    callerStackBytes,
    maxLeafBytes,
    limits,
    maxInput,
    requireNamespaces,
    seed,
    iterations,
    seeds,
    show,
    shrink,
  });
  if (result.kind === "refusal") {
    if (result.status === EXIT_USAGE) {
      process.stderr.write(JSON.stringify({ ok: false, error: result.error, detail: result.detail, usage: FUZZ_USAGE }) + "\n");
    } else {
      process.stdout.write(JSON.stringify({ ok: false, error: result.error, detail: result.detail }) + "\n");
    }
    return result.status;
  }
  process.stdout.write(JSON.stringify(result.report) + "\n");
  return result.report.ok ? EXIT_OK : EXIT_FAIL;
}

function fuzzCommand(args: readonly string[]): number {
  if (hasProjectFuzzFlag(args)) {
    if (hasSymbolFuzzFlag(args)) {
      process.stderr.write(JSON.stringify({ ok: false, error: "usage", detail: "--symbol cannot be combined with --project", usage: FUZZ_USAGE }) + "\n");
      return EXIT_USAGE;
    }
    return projectFuzzCommand(args);
  }
  if (hasWasmFuzzFlag(args)) {
    if (hasSymbolFuzzFlag(args)) {
      process.stderr.write(JSON.stringify({ ok: false, error: "usage", detail: "--symbol cannot be combined with --wasm", usage: FUZZ_USAGE }) + "\n");
      return EXIT_USAGE;
    }
    return wasmFuzzCommand(args);
  }
  if (hasSymbolFuzzFlag(args)) {
    return foreignSymbolFuzzCommand(args);
  }
  const parsed: FuzzOptionsReply = parseFuzzArgs(args);
  if (parsed.options === null) {
    if (parsed.status === EXIT_USAGE || parsed.error === "elf-too-large") {
      process.stderr.write(JSON.stringify({ ok: false, error: parsed.error, detail: parsed.detail, usage: FUZZ_USAGE }) + "\n");
      return parsed.status;
    }
    process.stdout.write(JSON.stringify({ ok: false, code: parsed.error, message: parsed.detail, line: parsed.line }) + "\n");
    return parsed.status;
  }
  const result = runFuzz(parsed.options);
  if (result.kind === "refusal") {
    process.stderr.write(
      JSON.stringify({ ok: false, error: result.error, detail: result.detail, usage: FUZZ_USAGE }) + "\n",
    );
    return result.status;
  }
  process.stdout.write(JSON.stringify(result.report) + "\n");
  return result.report.ok ? EXIT_OK : EXIT_FAIL;
}

const FUZZ_USAGE: readonly string[] = [
  "  fuzz --elf FILE [--source FILE] [--stdin-seed FILE] [--argv VALUE]...",
  "       [--fuzz-argv] [--fuzz-file NAME]",
  "       [--iterations N] [--seed N] [--max-input N] [--show N] [--no-shrink]",
  "       [--allow-syscalls LIST|elf-static] [--fixture-dir DIR]",
  "       [--timeout-ms N] [--cpu-ms N] [--rss-bytes N] [--stdout-cap N]",
  "       [--max-bss-bytes N] [--max-code N] [--stack-bytes N] [--allow-no-namespaces] [--json]",
  "  The image runs once per case, each time with different bytes on stdin, and the case",
  "  loop is reproducible from --seed. A run that faults is a crash: its faulting",
  "  instruction is mapped to the image offset and then to the line of --source, and the",
  "  input that reaches it is shrunk towards the shortest one that reaches the same fault.",
  "  With --fuzz-file the guest sees the generated file at /fixture/NAME, or at the caller's",
  "  own path when the host gives the run no root, and argv carries that path.",
  "  Exit status is 0 when no case faulted and more than half of cases completed cleanly,",
  "  1 when a case faulted or too few cases completed target execution, 2 when the command",
  "  or the host could not run.",
];

/** The fuzzer's own defaults: what a case may spend, and how many cases a run makes. */
const FUZZ_ITERATIONS: number = 200;
const FUZZ_SHOW: number = 64;
const FUZZ_TIMEOUT_MS: number = 1000;
const FUZZ_CPU_MS: number = 500;

export type FuzzOptionsReply = {
  options: FuzzOptions | null;
  /** The refusal code, or "" when nothing is refused. */
  error: string;
  detail: string;
  /** The source line a source refusal names, or 0. */
  line: number;
  /** The exit status a refused command line takes. */
  status: number;
};

/** A command line the caller has to correct: exit 2, JSON on stderr. */
function fuzzUsage(detail: string): FuzzOptionsReply {
  return { options: null, error: "usage", detail, line: 0, status: EXIT_USAGE };
}

/** A path the command names that will not read: also a usage error. */
function fuzzUnreadable(code: string, detail: string): FuzzOptionsReply {
  return { options: null, error: code, detail, line: 0, status: EXIT_USAGE };
}

/** Input the fuzzer refuses to run on: exit 1, JSON on stdout. */
function fuzzRefusal(code: string, detail: string, line: number): FuzzOptionsReply {
  return { options: null, error: code, detail, line, status: EXIT_FAIL };
}

const MAX_VIRTUAL_BYTES = 16 * 1024 * 1024 * 1024;

/** A positive decimal byte limit in `[1, max]`, or null. Supports multi-GiB limits up to 16 GiB. */
function readByteLimit(text: string, max: number): number | null {
  if (/^[0-9]{1,15}$/.test(text) === false) return null;
  const value: number = parseInt(text, 10);
  if (!Number.isSafeInteger(value) || value < 1 || value > max) return null;
  return value;
}

/** A non-negative decimal count, or null. */
function readCount(text: string): number | null {
  if (/^[0-9]{1,9}$/.test(text) === false) return null;
  const value: number = parseInt(text, 10);
  return Number.isSafeInteger(value) ? value : null;
}

/**
 * The command line of `zero fuzz`. A source that will not parse is refused before the
 * first case runs, because a fuzz run whose crashes name no line answers half the question.
 */
export function parseFuzzArgs(args: readonly string[]): FuzzOptionsReply {
  const options: FuzzOptions = {
    elf: new Uint8Array(0),
    elfPath: "",
    sourcePath: null,
    sourceMap: null,
    argv: [],
    fixtureDir: null,
    allowSyscalls: DEFAULT_SYSCALLS,
    limits: {
      timeoutMs: FUZZ_TIMEOUT_MS,
      cpuMs: FUZZ_CPU_MS,
      rssBytes: DEFAULT_LIMITS.rssBytes,
      stdoutCap: DEFAULT_LIMITS.stdoutCap,
      stderrCap: DEFAULT_LIMITS.stderrCap,
    },
    maxCode: ELF_DEFAULT_MAX_CODE,
    maxInput: 4096,
    stackBytes: ELF_DEFAULT_STACK,
    requireNamespaces: true,
    seed: 1,
    iterations: FUZZ_ITERATIONS,
    seeds: [],
    show: FUZZ_SHOW,
    shrink: true,
    fuzzArgv: false,
    fuzzFile: null,
  };
  let elfPath: string | null = null;
  let seedPath: string | null = null;
  let explicitAllowSyscalls = false;

  for (let i = 1; i < args.length; i++) {
    const flag: string = args[i] as string;
    if (flag === "--json") continue;
    if (flag === "--no-shrink") {
      options.shrink = false;
      continue;
    }
    if (flag === "--fuzz-argv") {
      options.fuzzArgv = true;
      continue;
    }
    if (flag === "--allow-advisory-rss") {
      options.allowAdvisoryRss = true;
      continue;
    }
    if (flag === "--allow-no-namespaces") {
      options.requireNamespaces = false;
      continue;
    }
    if (flag === "--guard-heap") {
      options.guardHeap = true;
      continue;
    }
    if (flag === "--guided") {
      options.guided = true;
      continue;
    }
    const value: string | undefined = args[i + 1];
    if (value === undefined) {
      return fuzzUsage(flag + " needs a value");
    }
    if (flag === "--elf") {
      elfPath = value;
      options.elfPath = value;
    } else if (flag === "--source") {
      if (readText(value) === null) {
        return fuzzUnreadable("source-unreadable", value);
      }
      options.sourcePath = value;
    } else if (flag === "--stdin-seed") {
      seedPath = value;
    } else if (flag === "--argv") {
      options.argv.push(value);
    } else if (flag === "--fixture-dir") {
      options.fixtureDir = value;
    } else if (flag === "--fuzz-file") {
      if (
        value.length === 0 ||
        value.length > 64 ||
        value === "." ||
        value === ".." ||
        value.indexOf("/") >= 0 ||
        value.indexOf("\\") >= 0 ||
        value.indexOf("\0") >= 0
      ) {
        return fuzzUsage("--fuzz-file must be a plain filename without path separators");
      }
      options.fuzzFile = value;
    } else if (flag === "--allow-syscalls") {
      options.allowSyscalls = value;
      explicitAllowSyscalls = true;
    } else if (flag === "--assert-stdout-contains") {
      if (value.length === 0 || value.length > 256) {
        return fuzzUsage("--assert-stdout-contains must be 1..256 bytes");
      }
      if (options.oracle === undefined || options.oracle === null) {
        options.oracle = { assertStdoutContains: [], assertStdoutNotContains: [], assertExit: null };
      }
      const list = options.oracle.assertStdoutContains as string[];
      if (list.length >= 16) return fuzzUsage("at most 16 --assert-stdout-contains flags allowed");
      list.push(value);
    } else if (flag === "--assert-stdout-not-contains") {
      if (value.length === 0 || value.length > 256) {
        return fuzzUsage("--assert-stdout-not-contains must be 1..256 bytes");
      }
      if (options.oracle === undefined || options.oracle === null) {
        options.oracle = { assertStdoutContains: [], assertStdoutNotContains: [], assertExit: null };
      }
      const list = options.oracle.assertStdoutNotContains as string[];
      if (list.length >= 16) return fuzzUsage("at most 16 --assert-stdout-not-contains flags allowed");
      list.push(value);
    } else if (flag === "--assert-exit") {
      const count: number | null = readCount(value);
      if (count === null || count < 0 || count > 255) {
        return fuzzUsage("--assert-exit must be an integer between 0 and 255");
      }
      if (options.oracle === undefined || options.oracle === null) {
        options.oracle = { assertStdoutContains: [], assertStdoutNotContains: [], assertExit: null };
      }
      options.oracle.assertExit = count;
    } else if (flag === "--elf-mode") {
      if (value !== "strict" && value !== "static-pie" && value !== "dynamic-pie") {
        return fuzzUsage("unknown --elf-mode " + value + " (expected strict, static-pie, or dynamic-pie)");
      }
      options.elfMode = value;
    } else if (flag === "--iterations") {
      const count: number | null = readCount(value);
      if (count === null || count < 1) {
        return fuzzUsage("--iterations must be a positive integer");
      }
      options.iterations = count;
    } else if (flag === "--seed") {
      const count: number | null = readCount(value);
      if (count === null) {
        return fuzzUsage("--seed must be a non-negative integer");
      }
      options.seed = count;
    } else if (flag === "--show") {
      const count: number | null = readCount(value);
      if (count === null) {
        return fuzzUsage("--show must be a non-negative integer");
      }
      options.show = count;
    } else if (flag === "--max-input") {
      const count: number | null = readCount(value);
      if (count === null) {
        return fuzzUsage("--max-input must be a non-negative integer");
      }
      options.maxInput = count;
    } else if (flag === "--max-bss-bytes") {
      if (parseMaxBssBytes(value) === null) {
        return fuzzUsage(MAX_BSS_BYTES_USAGE);
      }
    } else if (flag === "--max-code") {
      const count: number | null = readCount(value);
      if (count === null) {
        return fuzzUsage("--max-code must be a non-negative integer");
      }
      options.maxCode = count;
    } else if (flag === "--stack-bytes") {
      const count: number | null = readCount(value);
      if (count === null) {
        return fuzzUsage("--stack-bytes must be a non-negative integer");
      }
      options.stackBytes = count;
    } else if (flag === "--timeout-ms") {
      options.limits.timeoutMs = Number(value);
    } else if (flag === "--cpu-ms") {
      options.limits.cpuMs = Number(value);
    } else if (flag === "--rss-bytes") {
      options.limits.rssBytes = Number(value);
    } else if (flag === "--max-virtual-bytes") {
      const count: number | null = readByteLimit(value, MAX_VIRTUAL_BYTES);
      if (count === null) {
        return fuzzUsage("--max-virtual-bytes must be a positive integer up to 16 GiB");
      }
      options.maxVirtualBytes = count;
    } else if (flag === "--canary-bytes") {
      const count: number | null = readCount(value);
      if (count === null || count < 8 || count > 64) {
        return fuzzUsage("--canary-bytes must be an integer between 8 and 64");
      }
      options.canaryBytes = count;
    } else if (flag === "--cgroup-root") {
      options.cgroupRoot = value;
    } else if (flag === "--stdout-cap") {
      options.limits.stdoutCap = Number(value);
    } else {
      return fuzzUsage(flag);
    }
    i++;
  }

  if (elfPath === null) {
    return fuzzUsage("--elf FILE is required");
  }
  const effectiveMaxCode: number = clampWhole(options.maxCode, 1, ELF_CEILING_MAX_CODE);
  const elfRead = readRegularBytesBounded(elfPath, effectiveMaxCode);
  if (elfRead.ok === false) {
    if (elfRead.kind === "too-large") {
      return {
        options: null,
        error: "elf-too-large",
        detail: elfPath + " is " + String(elfRead.size) + " bytes, above --max-code " + String(effectiveMaxCode),
        line: 0,
        status: EXIT_FAIL,
      };
    }
    return fuzzUnreadable("elf-unreadable", elfPath);
  }
  options.elf = elfRead.bytes;
  if (options.elfMode === "dynamic-pie" && !explicitAllowSyscalls) {
    options.allowSyscalls = "runtime-libc";
  }
  if (options.guardHeap === true && options.elfMode !== "dynamic-pie") {
    return fuzzUsage("--guard-heap requires --elf-mode dynamic-pie");
  }
  if (options.canaryBytes !== undefined && options.guided !== true) {
    return fuzzUsage("--canary-bytes requires --guided");
  }
  options.limits = clampLimits(options.limits);
  /* The generator must not build an input the helper would refuse. */
  if (options.maxInput > ELF_CEILING_MAX_INPUT) {
    options.maxInput = ELF_CEILING_MAX_INPUT;
  }

  if (seedPath !== null) {
    const seedRead = readRegularFileBounded(seedPath, options.maxInput);
    if (seedRead.ok === false) {
      if (seedRead.kind === "too-large") {
        return fuzzUsage(
          seedPath + " is " + String(seedRead.size) + " bytes, above --max-input " + String(options.maxInput),
        );
      }
      if (seedRead.kind === "non-regular") {
        return fuzzUnreadable("stdin-unreadable", seedPath + " is not a regular file");
      }
      return fuzzUnreadable("stdin-unreadable", seedPath);
    }
    options.seeds = [seedRead.bytes];
  }

  if (options.sourcePath !== null) {
    const text: string | null = readText(options.sourcePath);
    if (text === null) {
      return fuzzRefusal("source-unreadable", options.sourcePath, 0);
    }
    const parsedSource = parseHexSource(text);
    if (parsedSource.ok === false) {
      return fuzzRefusal(parsedSource.error.code, parsedSource.error.message, parsedSource.error.line);
    }
    const measured = measureParsedHexWithGaps(parsedSource.source, MAX_GAP_FILL);
    if (measured.ok === false) {
      return fuzzRefusal(measured.error.code, measured.error.message, measured.error.line);
    }
    /* A source may stop before the end of the image, as a hand-authored one does when a
       data pack is appended to the program after it. It may not run past the image: a line
       there would name bytes the image does not have. */
    if (measured.totalBytes > options.elf.length) {
      return fuzzRefusal(
        "source-length-mismatch",
        "the source holds " + String(measured.totalBytes) + " bytes, and the image holds " + String(options.elf.length),
        0,
      );
    }
    const parsed = parseHexWithGapsFromSource(parsedSource.source, options.sourcePath, options.elf.length);
    if (parsed.ok === false) {
      return fuzzRefusal(parsed.error.code, parsed.error.message, parsed.error.line);
    }
    /* A crash names a line only when the line and the image hold the same byte, so the
       bytes the source describes are compared with the image's own. The first difference
       is refused with the line that carries it. */
    const first: number = firstByteDifference(parsed.map.bytes, options.elf);
    if (first >= 0) {
      const line = lineAtOffset(parsed.map, first);
      return fuzzRefusal(
        "source-image-mismatch",
        "offset " + String(first) + ": the source holds " + toHex([parsed.map.bytes[first] as number]) +
          ", the image holds " + toHex([options.elf[first] as number]),
        line === null ? 0 : line.line,
      );
    }
    options.sourceMap = parsed.map;
  }

  return { options, error: "", detail: "", status: EXIT_OK, line: 0 };
}


/**
 * The first offset where the source's bytes and the image's differ, or -1 when the source
 * agrees with the whole stretch of the image it describes. Only the bytes the source
 * describes are compared, because a source may stop before the end of the image.
 */
function firstByteDifference(source: readonly number[], image: Uint8Array): number {
  const limit: number = source.length < image.length ? source.length : image.length;
  for (let i = 0; i < limit; i++) {
    if ((source[i] as number) !== (image[i] as number)) return i;
  }
  return -1;
}
