/**
 * Running `guest-exec`, the isolation helper in `native/`.
 *
 * The helper is a separate program because seccomp-bpf, ptrace, and namespaces are
 * kernel interfaces, and the evaluator is TypeScript that ships as a native binary. The
 * helper maps and calls the bytes. It never reads, writes, or rewrites an instruction.
 *
 * Where the helper lives: next to the running evaluator, or in the build directory of the
 * module that ships it. Both locations are anchored to the evaluator itself. The working
 * directory is deliberately not a candidate, because a project under evaluation can
 * create `dist/guest-exec`, and the evaluator must never run a program that project
 * placed. When no candidate exists, the run fails closed.
 */
import { spawn, spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { existsSync, lstatSync, mkdirSync, mkdtempSync, readFileSync, renameSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";

import { AARCH64_ARCH, DEFAULT_ARCH, archById } from "../arch/descriptor.ts";
import { defaultProfileForArch, profileByIdForArch } from "../arch/dispatch.ts";
import { runArm64ElfEmu, runArm64LeafEmu, type Arm64CoverageSink } from "../arm64/emu/index.ts";
import { removeDirRecursiveWithRetry } from "../fs-cleanup.ts";
import { verifyLeafWithStates, type VerifyResult } from "../verify/index.ts";
import type { ForeignAbiVerifyContext } from "../verify/domain.ts";
import type { JumpTableContext } from "../verify/jump-tables.ts";
import { maxRequiredCpuLevel, type CpuLevel } from "../verify/isa-policy.ts";
import { buildSymbolSubjectAndProvenance, type ResolvedElfSymbol } from "../foreign/elf-symbols.ts";
import { isGuestExecForeignSignature, type ForeignAbiId, type ForeignSignatureId } from "../foreign/abi.ts";
import type { ElfSymbolProvenance, ForeignSymbolSubject } from "../foreign/subject.ts";
import {
  emptyRun,
  MAX_DEBUG_PEEKS,
  MAX_DEBUG_PEEK_BYTES,
  MAX_DEBUG_STACK_BYTES,
  MAX_DEBUG_STACK_WORDS,
  MIN_DEBUG_STACK_BYTES,
  parseGuestError,
  parseGuestRun,
  type Failure,
  type GuestDebugPeek,
  type GuestRun,
} from "./protocol.ts";
import {
  guestCompiler,
  guestEnvironment,
  toWslPath,
  wslExecutable,
  wslGuestRefusal,
  wslInvocation,
  wslLaunchDirectory,
  wslUntrustedHostFailure,
  WSL_EXECUTABLE,
} from "./wsl.ts";

/**
 * The `build:guest` script in package.json, as a shell line for the message that tells an
 * operator how to build the helper. The build itself never uses a shell: it creates the
 * directory and then runs clang with an argument vector. On a Windows host the build runs
 * in the guest, so the line names the guest's own directory.
 */
export const GUEST_BUILD_COMMAND: string =
  "mkdir -p dist && clang -std=c11 -O2 -Wall -Wextra -Werror -o dist/guest-exec native/guest-exec.c";

/** clang's argument vector for building the helper into `output`, without a shell. */
function guestBuildArgs(output: string): string[] {
  return ["-std=c11", "-O2", "-Wall", "-Wextra", "-Werror", "-o", output, "native/guest-exec.c"];
}

/** Whether a host platform can run `guest-exec` (natively on Linux, or through WSL2 on Windows). */
export function platformSupportsGuest(platform: string = process.platform): boolean {
  return platform === "linux" || platform === "win32";
}

/** Clear refusal detail for hosts where the Linux `guest-exec` helper cannot run. */
export function unsupportedHostDetail(platform: string = process.platform): string {
  return (
    "guest-exec requires Linux and is not available on " +
    platform +
    " (native x86-64 guest execution requires Linux or Windows with WSL2; verification, --target linux-aarch64, and WebAssembly commands run on this host)"
  );
}

/**
 * The line that builds the helper on this host, for a message that says how to get one. On
 * Windows the guest compiles it, from the same file with the same flags, in the guest's name
 * for the repository root.
 */
export function guestBuildCommand(platform: string = process.platform): string {
  if (platform !== "win32") return GUEST_BUILD_COMMAND;
  const args: string[] = guestBuildArgs("dist/guest-exec");
  let line: string = "cd " + toWslPath(buildRoot()) + " && mkdir -p dist && clang";
  for (const arg of args) line += " " + arg;
  return line;
}

/**
 * The name the guest opens for a host path. On a Windows host the guest is WSL2, which sees
 * the same file under `/mnt/<drive>/...`; on every other host the guest sees the path.
 */
function guestPath(path: string): string {
  if (process.platform !== "win32") return path;
  return toWslPath(path);
}

export type GuestLimits = {
  /** Wall clock, enforced by the helper's parent. */
  timeoutMs: number;
  /** CPU time, enforced by RLIMIT_CPU. */
  cpuMs: number;
  /** Address space above the helper's own mappings. */
  rssBytes: number;
  stdoutCap: number;
  stderrCap: number;
};

export const DEFAULT_LIMITS: GuestLimits = {
  timeoutMs: 2000,
  cpuMs: 1000,
  rssBytes: 16 * 1024 * 1024,
  stdoutCap: 65536,
  stderrCap: 65536,
};

/** The largest value of each limit the host will honour, whatever a caller asks for. */
export const LIMIT_CEILING: GuestLimits = {
  timeoutMs: 60_000,
  cpuMs: 60_000,
  rssBytes: 1024 * 1024 * 1024,
  stdoutCap: 64 * 1024 * 1024,
  stderrCap: 1024 * 1024,
};

function clamp(value: number, min: number, max: number): number {
  if (!Number.isFinite(value)) return min;
  const whole: number = Math.trunc(value);
  if (whole < min) return min;
  if (whole > max) return max;
  return whole;
}

/**
 * Clamp every limit into the range the host will honour. A limit comes from a caller, and
 * in the runner that caller is a project's own test file, so nonsense resolves to the most
 * restrictive value the field allows instead of an unbounded run.
 */
export function clampLimits(limits: GuestLimits): GuestLimits {
  return {
    timeoutMs: clamp(limits.timeoutMs, 1, LIMIT_CEILING.timeoutMs),
    cpuMs: clamp(limits.cpuMs, 1, LIMIT_CEILING.cpuMs),
    rssBytes: clamp(limits.rssBytes, 1024 * 1024, LIMIT_CEILING.rssBytes),
    stdoutCap: clamp(limits.stdoutCap, 0, LIMIT_CEILING.stdoutCap),
    stderrCap: clamp(limits.stderrCap, 0, LIMIT_CEILING.stderrCap),
  };
}

/**
 * One hardware watchpoint: an address, the number of bytes it covers, and the access that
 * trips it. The processor has a write watchpoint and a read-or-write watchpoint, and no
 * watchpoint that trips on a read alone, so `r` arms the read-or-write one.
 */
export type Watchpoint = {
  addr: number;
  /** 1, 2, 4, or 8 bytes, which the address has to be aligned to. */
  len: number;
  access: "w" | "r" | "rw";
};

/** The processor has four debug-address registers, so a run has four slots in all. */
export const MAX_DEBUG_SLOTS: number = DEFAULT_ARCH.hwDebugSlots;

/** `addr:len:access`, the form the helper reads: hexadecimal address, decimal length. */
export function watchSpec(watch: Watchpoint): string {
  const address: string = watch.addr < 0 ? "0" : "0x" + watch.addr.toString(16);
  return address + ":" + String(watch.len) + ":" + watch.access;
}

/** The helper arguments for the slots a request names, in the order it named them. */
export function debugArguments(
  breakOffsets: readonly number[] | undefined,
  watchpoints: readonly Watchpoint[] | undefined,
): string[] {
  const args: string[] = [];
  if (breakOffsets !== undefined) {
    for (const offset of breakOffsets) {
      args.push("--break-offset");
      args.push(offset < 0 ? "0" : "0x" + offset.toString(16));
    }
  }
  if (watchpoints !== undefined) {
    for (const watch of watchpoints) {
      args.push("--watch-addr");
      args.push(watchSpec(watch));
    }
  }
  return args;
}

/**
 * A refusal for a request that names more slots than the processor has. The fifth slot is
 * refused here rather than dropped: a breakpoint the caller asked for that silently is not
 * there would make a report say something about a run that did not happen.
 */
export function debugRefusal(
  breakOffsets: readonly number[] | undefined,
  watchpoints: readonly Watchpoint[] | undefined,
): Failure {
  const count: number =
    (breakOffsets === undefined ? 0 : breakOffsets.length) +
    (watchpoints === undefined ? 0 : watchpoints.length);
  if (count <= MAX_DEBUG_SLOTS) return { error: "", detail: "" };
  return {
    error: "too-many-debug-slots",
    detail: String(count) + " slots named, and the processor has " + String(MAX_DEBUG_SLOTS),
  };
}

export type ForeignU64Arg = {
  lo: number;
  hi: number;
  hex: string;
};

export type ForeignRunLeafContext = {
  resolvedSymbol: ResolvedElfSymbol;
  abiId: ForeignAbiId;
  signatureId: ForeignSignatureId;
  callerStackBytes: number;
  u64Arg?: ForeignU64Arg;
  abiCtx: ForeignAbiVerifyContext;
  maxLeafBytes?: number;
  subject: ForeignSymbolSubject;
  provenance: ElfSymbolProvenance;
};

export type GuestRequest = {
  code: Uint8Array;
  stdin: Uint8Array;
  limits: GuestLimits;
  trace: boolean;
  maxSteps: number;
  /**
   * Hardware slots to arm, at most four together with `watchpoints`: an image offset to
   * stop at before its instruction runs, or an address to watch for an access. A run that
   * names none arms nothing and clears the debug registers.
   */
  breakOffsets?: readonly number[];
  /** Addresses to watch, in the same four slots as `breakOffsets`. */
  watchpoints?: readonly Watchpoint[];
  /** Bounded read-only memory peeks (`--peek <addr:len>`, up to 16, <=256 B each). */
  peeks?: readonly GuestDebugPeek[];
  /** Number of 64-bit stack words to read from SP (`--stack-words <n>`, 0..64). */
  stackWords?: number;
  /** Guest stack size in bytes (`--stack-bytes <n>`, 16384..67108864). */
  stackBytes?: number;
  /**
   * Lab callers only. A run verifies its bytes first, and this is the one way to skip that,
   * which makes the report say `verified: false` so a reader can tell the two apart.
   */
  unverified: boolean;
  /**
   * Whether the run needs its namespaces. This is true everywhere except an explicit lab
   * opt-out: a host that cannot provide unprivileged user, mount, net, ipc, uts, and pid
   * namespaces has no isolated guest, so the run is refused instead of running weakly, and
   * the reply records both what was asked for and what the host could do.
   */
  requireNamespaces: boolean;
  /**
   * Target architecture the leaf bytes were verified for (e.g. `linux-x86_64`). Passed to
   * `guest-exec --arch` so a helper built for a different native architecture refuses to
   * execute verified bytes instead of running them under the wrong ISA. Defaults to
   * `DEFAULT_ARCH.id` whenever `unverified` is false.
   */
  targetArch?: string;
  /** Optional ISA profile ID used to verify the leaf (defaults to the target's leaf profile). */
  profileId?: string;
  /** Opt-in virtual address space ceiling decoupled from `--rss-bytes` via cgroup v2. */
  maxVirtualBytes?: number;
  /** Opt-in weaker advisory RSS polling fallback when delegated cgroup v2 is unavailable. */
  allowAdvisoryRss?: boolean;
  /** Optional delegated cgroup v2 parent directory override under `/sys/fs/cgroup`. */
  cgroupRoot?: string;
  /** Optional fixed virtual load address for a leaf (`--code-va`), used to sweep code alignment offsets without modifying bytes. */
  codeVa?: number;
  /** Optional preceding ELF bytes on the same code page `[codeVa - codePrefix.length, codeVa)` (`--code-prefix`). */
  codePrefix?: Uint8Array;
  /** Optional read-only ELF data regions mapped alongside `codeVa` (`--rodata`) without engaging `--foreign-abi` trampolines. */
  roRegions?: readonly { readonly va: number; readonly bytes: Uint8Array }[];
  /** Opt-in foreign-symbol execution context (undefined for default `.hex` leaves). */
  foreign?: ForeignRunLeafContext;
  /** Internal staged code-prefix temp file for `guestArguments` (populated by `runGuest`). */
  codePrefixFile?: string;
  /** Internal staged RODATA temp files for `guestArguments` (populated by `runGuest`). */
  foreignRoFiles?: readonly { va: number; path: string }[];
  /** Optional required host CPU level passed through `--require-isa` to `guest-exec`. */
  requireIsa?: CpuLevel;
  /** Optional required host CPU feature names/mask passed through `--require-features` to `guest-exec`. */
  requireFeatures?: readonly string[];
  /** Optional input-size ceiling passed through `--max-input` to `guest-exec`. */
  maxInput?: number;
  /**
   * Several calls into one process, each naming its own entry registers. Descriptor and futex
   * state carries between them, which is what a case that closes or shares a descriptor needs.
   */
  calls?: readonly Readonly<Record<string, string>>[];
  /** A directory the child mounts read-only at /fixture inside the guest's root. */
  fixtureDir?: string;
  /** Bytes the parent puts in the pipe the routine reads at fd 3, as hex. The pipe closes after
   *  them, so the routine sees exactly these bytes and then end of file. An empty string is a
   *  pipe that is empty and already closed. */
  pipeIn?: string;
  /** Keep the read end of the pipe the routine writes at fd 4, and report what it wrote. */
  pipeOut?: boolean;
  /** How much of it to keep: one byte past what the case expects, so a longer write is visible
   *  without letting a case make the reply large. */
  pipeOutCap?: number;
  /**
   * Syscalls a leaf case adds to the leaf's own set, passed through `--allow-syscalls`. The
   * helper keeps read, write, exit_group and rt_sigreturn whatever is named here, and refuses
   * a name outside the set a case may declare.
   */
  leafSyscalls?: readonly string[];
  /**
   * Pin where the input lands, for a case whose own bytes point into the image. The helper
   * fails the run rather than moving the mapping, so the pointers cannot go stale.
   */
  inputAddr?: number;
  /** Initial vector registers, by `xmm0`..`xmm15`, each 32 hex characters. */
  vecs?: Record<string, string>;
  /** True to report the vector registers the stub stored after the call. */
  readVecs?: boolean;
  /**
   * Entry registers for a catalog case, in helper syntax: `rdi=0x2a,rsi=...`. The default
   * run sets rdi to the input buffer and rsi to its length, so naming registers is how a
   * routine whose contract is not the one-buffer leaf ABI is entered. `rsp` and `rip` are
   * refused by the helper, and the flag is refused for an AArch64 target.
   */
  regs?: Readonly<Record<string, string>>;
  /**
   * Map the input region writable so a routine with a write parameter can store into it.
   * The default read-only input is what every verifier receipt was written against, so
   * this is explicit and never implied.
   */
  rwInput?: boolean;
  /**
   * Capture the input region after the run, which is how a case compares its post images.
   * Only a leaf run may ask for it.
   */
  dumpInput?: boolean;

  /** Optional out-of-band coverage sink (honored by the built-in AArch64 emulator). */
  coverage?: Arm64CoverageSink | null;
  /** When true, request compact leaf coverage counters from native `guest-exec --coverage`. */
  collectCoverage?: boolean;
  /** Deterministic per-run step budget for `guest-exec --max-coverage-steps`. */
  maxCoverageSteps?: number;
};

/** A run reply always carries a run. When `error` is empty, that run is the verdict. */
export type RunReply = {
  run: GuestRun;
  error: string;
  detail: string;
  /** True only when the verifier accepted these bytes in this call. */
  verified: boolean;
  /** The verifier's report when it refused the bytes, otherwise null. */
  verification: VerifyResult | null;
  /** The input region after the run when the request asked for it (`dumpInput`). */
  inputAfter?: Uint8Array | null;
};

/* The module's own URL, fixed at build time. Reading it through a typed constant keeps
 * `scriptc --strict` on the static path. */
const MODULE_URL: string = import.meta.url;

/**
 * A `file:///C:/...` URL keeps the slash before the drive letter once the scheme is
 * removed, and `C:/...` is the path. Only a Windows host reads it that way; a POSIX path
 * that starts with `/a:` is a directory name.
 */
export function stripDriveLetterSlash(path: string, windows: boolean): string {
  if (windows === false || path.length < 3 || path.charAt(0) !== "/" || path.charAt(2) !== ":") {
    return path;
  }
  const letter: string = path.charAt(1);
  if ((letter >= "a" && letter <= "z") || (letter >= "A" && letter <= "Z")) {
    return path.slice(1);
  }
  return path;
}

/** The directory this module was built from, which is the repository root in a checkout. */
function buildRoot(): string {
  const path: string = MODULE_URL.startsWith("file://") ? MODULE_URL.slice("file://".length) : MODULE_URL;
  return dirname(dirname(dirname(stripDriveLetterSlash(path, process.platform === "win32"))));
}

/**
 * Release asset filename for the Linux `guest-exec` binary on this host architecture,
 * or `""` when no platform-suffixed release asset applies.
 */
export function guestReleaseAssetName(
  platform: string = process.platform,
  arch: string = process.arch,
): string {
  if (platform !== "linux") return "";
  if (arch === "x64") return "guest-exec-linux-x64";
  if (arch === "arm64") return "guest-exec-linux-arm64";
  return "";
}

/**
 * The places the helper may live, most trusted first: beside the running evaluator (under its
 * canonical name or platform release-asset name), then the build directory of this module.
 * Neither depends on the working directory.
 */
export function helperCandidates(
  execPath: string = process.execPath,
  platform: string = process.platform,
  arch: string = process.arch,
): string[] {
  const name: string = DEFAULT_ARCH.guestHelperName;
  const execDir: string = dirname(execPath);
  const out: string[] = [join(execDir, name)];
  const releaseAsset: string = guestReleaseAssetName(platform, arch);
  if (releaseAsset !== "" && releaseAsset !== name) {
    out.push(join(execDir, releaseAsset));
  }
  out.push(join(buildRoot(), "dist", name));
  return out;
}

/**
 * The first candidate that is a regular file, or an empty string. This never falls back to a
 * guess, and it does not follow a symbolic link: a link can be repointed after it is trusted.
 */
export function resolveHelper(candidates: readonly string[]): string {
  for (const candidate of candidates) {
    try {
      if (lstatSync(candidate).isFile()) return candidate;
    } catch {
      // Missing or unreadable, so this candidate does not count.
    }
  }
  return "";
}

export function guestBinaryPath(): string {
  return resolveHelper(helperCandidates());
}

export function guestBinaryExists(): boolean {
  return guestBinaryPath() !== "";
}

/**
 * Compile the helper from `native/guest-exec.c`. This builds the isolation helper, never the
 * bytes of a leaf, and it runs clang directly: no shell parses a command line, so nothing in
 * the environment or the working directory can change what gets executed.
 *
 * The build writes a staged file beside the target and renames it into place. clang creates
 * its output by truncating and rewriting it, and a run that starts on a file in that state
 * is refused by the kernel (EACCES or ETXTBSY), so a rebuild would otherwise break any run
 * that overlaps it. A rename is atomic: a run opens either the whole old helper or the whole
 * new one.
 */
export function buildGuest(platform: string = process.platform): Failure {
  if (!platformSupportsGuest(platform)) {
    return {
      error: "guest-build",
      detail: "native/guest-exec.c requires Linux kernel headers and cannot be built on " + platform,
    };
  }
  const root: string = buildRoot();
  const dist: string = join(root, "dist");
  try {
    mkdirSync(dist, { recursive: true });
  } catch (error) {
    return { error: "guest-build", detail: (error as Error).message };
  }

  const target: string = join(dist, "guest-exec");
  const staged: string = join(dist, "guest-exec.build-" + String(process.pid));
  /* A failed build must not leave the staged file behind, so every path out of this
   * function past staging removes it. */
  const built: Failure = platform === "win32" ? buildInGuest(root, staged) : buildOnHost(root, staged);
  if (built.error !== "") {
    rmSync(staged, { force: true });
    return built;
  }
  try {
    renameSync(staged, target);
  } catch (error) {
    rmSync(staged, { force: true });
    return { error: "guest-build", detail: (error as Error).message };
  }
  return { error: "", detail: "" };
}

/** The helper's build on the host that runs the guest, as clang's own argument vector. */
function buildOnHost(root: string, staged: string): Failure {
  const result = spawnSync("clang", guestBuildArgs(staged), {
    cwd: root,
    encoding: "utf8",
    timeout: 120_000,
  });
  if (result.error !== undefined) return { error: "guest-build", detail: "clang is not on PATH" };
  if (result.status !== 0) return { error: "guest-build", detail: (result.stderr ?? "").trim() };
  return { error: "", detail: "" };
}

/**
 * The helper's build on a Windows host, which has no Linux compiler of its own: the guest
 * compiles it, from the same file with the same flags, at the guest's name for the staged
 * output. clang is tried first and gcc second.
 */
function buildInGuest(root: string, staged: string): Failure {
  const refusal: Failure = wslGuestRefusal();
  if (refusal.error !== "") return refusal;
  const compiler: string = guestCompiler();
  if (compiler === "") {
    return {
      error: "guest-build",
      detail: "the WSL2 distribution has neither clang nor gcc (install one with: sudo apt install clang)",
    };
  }
  const executable: string = wslExecutable(process.env);
  if (executable === "") return wslUntrustedHostFailure();
  const argv: string[] = wslInvocation(compiler, guestBuildArgs(toWslPath(staged)), root);
  const result = spawnSync(executable, argv, {
    cwd: wslLaunchDirectory(),
    encoding: "utf8",
    timeout: 120_000,
    env: guestEnvironment(process.env),
    windowsHide: true,
  });
  if (result.error !== undefined) {
    return { error: "guest-build", detail: WSL_EXECUTABLE + " could not be run" };
  }
  if (result.status !== 0) return { error: "guest-build", detail: (result.stderr ?? "").trim() };
  return { error: "", detail: "" };
}

function hex(bytes: Uint8Array): string {
  let out: string = "";
  for (const byte of bytes) out += byte.toString(16).padStart(2, "0");
  return out;
}

export function guestInputHex(input: Uint8Array): string {
  return hex(input);
}

/**
 * Run one set of program bytes with the given input and return the helper's verdict.
 * The bytes and the input go through a fresh private directory that is removed before
 * this returns, whatever happened.
 */
/** The reply for a host with no helper: a verdict that says the run never started. */
export function missingHelperReply(
  candidates: readonly string[],
  platform: string = process.platform,
): RunReply {
  if (!platformSupportsGuest(platform)) {
    return {
      run: emptyRun(),
      error: "guest-exec-missing",
      detail: unsupportedHostDetail(platform),
      verified: false,
      verification: null,
    };
  }
  return {
    run: emptyRun(),
    error: "guest-exec-missing",
    detail: "no helper at " + candidates.join(" or ") + " (build it with: " + guestBuildCommand(platform) + ")",
    verified: false,
    verification: null,
  };
}

/** Target architecture passed to `guest-exec --arch`, or empty for untargeted unverified lab runs. */
function effectiveLeafArch(req: GuestRequest): string {
  if (req.targetArch !== undefined && req.targetArch !== "") return req.targetArch;
  return req.unverified ? "" : DEFAULT_ARCH.id;
}

/**
 * The argument vector for one helper run. Split out so a test can assert what the host
 * asks the helper for without starting a process, and so the namespace requirement has
 * exactly one spelling.
 */
export function guestArguments(req: GuestRequest, codePath: string, stdinPath: string): string[] {
  const limits: GuestLimits = clampLimits(req.limits);
  const codeSha256: string = createHash("sha256").update(req.code).digest("hex");
  const args: string[] = [
    "--code",
    guestPath(codePath),
    "--expected-code-sha256",
    codeSha256,
    "--stdin",
    guestPath(stdinPath),
    "--timeout-ms",
    String(limits.timeoutMs),
    "--cpu-ms",
    String(limits.cpuMs),
    "--rss-bytes",
    String(limits.rssBytes),
    "--stdout-cap",
    String(limits.stdoutCap),
    "--stderr-cap",
    String(limits.stderrCap),
    req.requireNamespaces ? "--require-namespaces" : "--allow-no-namespaces",
  ];
  const arch: string = effectiveLeafArch(req);
  if (arch !== "") {
    args.push("--arch");
    args.push(arch);
  }
  if (req.requireIsa !== undefined) {
    args.push("--require-isa");
    args.push(req.requireIsa);
  }
  if (req.requireFeatures !== undefined && req.requireFeatures.length > 0) {
    args.push("--require-features");
    args.push(req.requireFeatures.join(","));
  }
  if (req.unverified) {
    args.push("--unverified");
  }
  if (req.trace) {
    args.push("--trace");
    args.push("--max-steps");
    args.push(String(req.maxSteps));
  }
  if (req.collectCoverage === true) {
    args.push("--coverage");
    if (req.maxCoverageSteps !== undefined && req.maxCoverageSteps > 0) {
      args.push("--max-coverage-steps");
      args.push(String(Math.trunc(req.maxCoverageSteps)));
    }
  }
  if (req.vecs !== undefined) {
    const named: string[] = [];
    for (const [reg, value] of Object.entries(req.vecs)) named.push(reg + "=" + value);
    if (named.length > 0) {
      args.push("--vecs");
      args.push(named.join(","));
    }
  }
  if (req.readVecs === true) args.push("--read-vecs");
  if (req.maxInput !== undefined) {
    args.push("--max-input");
    args.push(String(req.maxInput));
  }
  if (req.inputAddr !== undefined) {
    args.push("--input-addr");
    args.push("0x" + req.inputAddr.toString(16));
  }
  if (req.calls !== undefined && req.calls.length > 0) {
    args.push("--calls");
    args.push(String(req.calls.length));
    for (const one of req.calls) {
      const names = Object.keys(one);
      /* A call with no registers is sent as the helper's empty row, `-`, which keeps the
         defaults a first call gets. */
      if (names.length === 0) {
        args.push("--regs");
        args.push("-");
        continue;
      }
      const pairs: string[] = [];
      for (const name of names) pairs.push(name + "=" + String(one[name]));
      args.push("--regs");
      args.push(pairs.join(","));
    }
  }
  if (req.maxVirtualBytes !== undefined && req.maxVirtualBytes > 0) {
    args.push("--max-virtual-bytes", String(Math.floor(req.maxVirtualBytes)));
  }
  if (req.allowAdvisoryRss === true) {
    args.push("--allow-advisory-rss");
  }
  if (req.cgroupRoot !== undefined && req.cgroupRoot.length > 0) {
    args.push("--cgroup-root", req.cgroupRoot);
  }
  if (req.foreign === undefined && req.codeVa !== undefined && Number.isSafeInteger(req.codeVa) && req.codeVa >= 0) {
    args.push("--code-va", "0x" + req.codeVa.toString(16));
  }
  if (req.foreign === undefined && req.codePrefixFile !== undefined && req.codePrefixFile.length > 0) {
    args.push("--code-prefix", guestPath(req.codePrefixFile));
  }
  if (req.foreign === undefined && req.foreignRoFiles !== undefined) {
    for (let r = 0; r < req.foreignRoFiles.length; r++) {
      const rf = req.foreignRoFiles[r] as { va: number; path: string };
      args.push("--rodata", "0x" + rf.va.toString(16) + ":" + guestPath(rf.path));
    }
  }
  if (req.foreign !== undefined) {
    const f = req.foreign;
    const nativeAbi =
      f.abiId === "zerolang-leaf-v1"
        ? (f.resolvedSymbol.target === "linux-aarch64" ? "aapcs64" : "sysv")
        : f.abiId;
    args.push("--foreign-abi", nativeAbi);
    args.push("--foreign-sig", f.signatureId);
    if (f.callerStackBytes > 0) {
      args.push("--caller-stack-bytes", String(f.callerStackBytes));
    }
    if (f.u64Arg !== undefined) {
      args.push("--u64-arg", f.u64Arg.hex);
    }
    args.push("--code-va", "0x" + f.resolvedSymbol.vaddr.toString(16));
    if (req.foreignRoFiles !== undefined) {
      for (let r = 0; r < req.foreignRoFiles.length; r++) {
        const rf = req.foreignRoFiles[r] as { va: number; path: string };
        args.push("--rodata", "0x" + rf.va.toString(16) + ":" + guestPath(rf.path));
      }
    }
  }
  if (req.fixtureDir !== undefined && req.fixtureDir.length > 0) {
    args.push("--fixture-dir");
    /* On a Windows host the guest is WSL2 and sees the same directory under /mnt/<drive>, so the
     * name handed to the helper is the guest's, not the host's. */
    args.push(guestPath(req.fixtureDir));
  }
  if (req.pipeIn !== undefined && req.pipeIn.length > 0) {
    args.push("--pipe-in");
    args.push(req.pipeIn);
  } else if (req.pipeIn !== undefined) {
    args.push("--pipe-in-none");
  }
  if (req.pipeOut === true) args.push("--pipe-out");
  if (req.pipeOut === true && req.pipeOutCap !== undefined) {
    args.push("--pipe-out-cap");
    args.push(String(req.pipeOutCap));
  }
  if (req.leafSyscalls !== undefined && req.leafSyscalls.length > 0) {
    args.push("--allow-syscalls");
    args.push(req.leafSyscalls.join(","));
  }
  if (req.regs !== undefined) {
    const pairs: string[] = [];
    for (const name of Object.keys(req.regs)) pairs.push(name + "=" + String(req.regs[name]));
    args.push("--regs");
    args.push(pairs.join(","));
  }
  if (req.rwInput === true) args.push("--rw-input");
  if (req.dumpInput === true) {
    args.push("--dump-input");
    args.push(guestPath(dumpInputPath(stdinPath)));
  }
  for (const arg of debugArguments(req.breakOffsets, req.watchpoints)) args.push(arg);
  if (req.stackBytes !== undefined) {
    args.push("--stack-bytes", String(Math.trunc(req.stackBytes)));
  }
  if (req.peeks !== undefined) {
    for (let i = 0; i < req.peeks.length; i++) {
      const p = req.peeks[i] as GuestDebugPeek;
      args.push("--peek", "0x" + p.addr.toString(16) + ":" + String(p.len));
    }
  }
  if (req.stackWords !== undefined) {
    args.push("--stack-words", String(Math.trunc(req.stackWords)));
  }
  return args;
}

/**
 * Where the helper writes the input region back when a request asks for a dump. The run
 * directory is a host path, so a Windows caller's backslashes and a POSIX caller's slashes
 * both have to be preserved: the helper is handed the guest form of this same path.
 */
export function dumpInputPath(stdinPath: string): string {
  const slash = stdinPath.lastIndexOf("/");
  const backslash = stdinPath.lastIndexOf("\\");
  const cut = slash > backslash ? slash : backslash;
  if (cut < 0) return "input-after.bin";
  return stdinPath.slice(0, cut + 1) + "input-after.bin";
}

function isNativeArm64Linux(): boolean {
  return process.platform === "linux" && process.arch === "arm64";
}

function isArm64Elf(elf: Uint8Array): boolean {
  if (elf.length < 20) return false;
  if (elf[0] !== 0x7f || elf[1] !== 0x45 || elf[2] !== 0x4c || elf[3] !== 0x46) return false;
  if (elf[4] !== 2 || elf[5] !== 1) return false;
  return readU16Le(elf, 18) === AARCH64_ARCH.elfMachine;
}

const MAX_GUEST_LEAF_CODE_BYTES = 65536;

export function shouldUseArm64LeafEmu(
  archId: string,
  nativeArm64Linux: boolean,
  hasBinary: boolean,
  req: Pick<GuestRequest, "regs" | "vecs" | "readVecs" | "rwInput" | "dumpInput">,
): boolean {
  if (archId !== AARCH64_ARCH.id) return false;
  if (!nativeArm64Linux || !hasBinary) return true;
  // The native Linux arm64 C helper explicitly refuses `--regs`, `--vec`, and `--read-vecs`;
  // route single-call v2 case requests to the built-in AArch64 emulator even when native
  // `guest-exec` is installed.
  return (
    req.regs !== undefined ||
    (req.vecs !== undefined && Object.keys(req.vecs).length > 0) ||
    req.readVecs === true ||
    req.rwInput === true ||
    req.dumpInput === true
  );
}

export function runGuest(req: GuestRequest): RunReply {
  const refusal: Failure = debugRefusal(req.breakOffsets, req.watchpoints);
  if (refusal.error !== "") {
    return { run: emptyRun(), error: refusal.error, detail: refusal.detail, verified: false, verification: null };
  }
  if (req.peeks !== undefined) {
    if (req.peeks.length > MAX_DEBUG_PEEKS) {
      return {
        run: emptyRun(),
        error: "usage",
        detail: "at most " + String(MAX_DEBUG_PEEKS) + " --peek requests are allowed",
        verified: false,
        verification: null,
      };
    }
    for (let i = 0; i < req.peeks.length; i++) {
      const p = req.peeks[i] as GuestDebugPeek;
      if (!Number.isSafeInteger(p.addr) || p.addr < 0 || !Number.isSafeInteger(p.len) || p.len < 1) {
        return {
          run: emptyRun(),
          error: "usage",
          detail: "invalid --peek spec",
          verified: false,
          verification: null,
        };
      }
      if (p.len > MAX_DEBUG_PEEK_BYTES) {
        return {
          run: emptyRun(),
          error: "peek-too-large",
          detail: "peek length " + String(p.len) + " exceeds ceiling of " + String(MAX_DEBUG_PEEK_BYTES) + " bytes",
          verified: false,
          verification: null,
        };
      }
    }
  }
  if (
    req.stackWords !== undefined &&
    (!Number.isSafeInteger(req.stackWords) || req.stackWords < 0 || req.stackWords > MAX_DEBUG_STACK_WORDS)
  ) {
    return {
      run: emptyRun(),
      error: "usage",
      detail: "stackWords " + String(req.stackWords) + " must be in [0, " + String(MAX_DEBUG_STACK_WORDS) + "]",
      verified: false,
      verification: null,
    };
  }
  if (
    req.stackBytes !== undefined &&
    (!Number.isSafeInteger(req.stackBytes) ||
      req.stackBytes < MIN_DEBUG_STACK_BYTES ||
      req.stackBytes > MAX_DEBUG_STACK_BYTES)
  ) {
    return {
      run: emptyRun(),
      error: "usage",
      detail:
        "stackBytes " +
        String(req.stackBytes) +
        " must be in [" +
        String(MIN_DEBUG_STACK_BYTES) +
        ", " +
        String(MAX_DEBUG_STACK_BYTES) +
        "]",
      verified: false,
      verification: null,
    };
  }
  const limits: GuestLimits = clampLimits(req.limits);
  /* Verification is the first boundary, and it sits here so that every caller gets it:
   * the command line, the literal suite runner, and anything built on either. */
  const archId: string = effectiveLeafArch(req);
  let verification: VerifyResult | null = null;
  let computedRequireIsa: CpuLevel | undefined = req.requireIsa;
  if (!req.unverified) {
    const arch = archById(archId);
    if (arch === null) {
      return {
        run: emptyRun(),
        error: "arch-mismatch",
        detail: "no leaf verifier for target " + archId,
        verified: false,
        verification: null,
      };
    }
    const baseProfile =
      req.profileId !== undefined && req.profileId !== ""
        ? profileByIdForArch(arch, req.profileId)
        : defaultProfileForArch(arch);
    if (baseProfile === null) {
      return {
        run: emptyRun(),
        error: "unknown-profile",
        detail: "unknown ISA profile " + String(req.profileId) + " for target " + archId,
        verified: false,
        verification: null,
      };
    }
    let profile = baseProfile;
    if (req.foreign?.maxLeafBytes !== undefined) {
      const cap = req.foreign.maxLeafBytes;
      if (!Number.isSafeInteger(cap) || cap < 1 || cap > 65536) {
        return {
          run: emptyRun(),
          error: "usage",
          detail: "foreign maxLeafBytes must be an integer between 1 and 65536",
          verified: false,
          verification: null,
        };
      }
      profile = { ...baseProfile, maxLeafBytes: cap };
    }
    if (req.code.length > profile.maxLeafBytes) {
      const label = profile.id === "zerolang-leaf-v1" ? "the v1 maximum" : "profile " + profile.id + " maximum";
      const message = "leaf is " + String(req.code.length) + " bytes; " + label + " is " + String(profile.maxLeafBytes);
      return {
        run: emptyRun(),
        error: "unverified",
        detail: "capacity-overflow: " + message,
        verified: false,
        verification: {
          ok: false,
          code: "capacity-overflow",
          message,
          leaf: {
            bytes: req.code.length,
            sha256: "",
            hex: "",
            profile: profile.id,
          },
          facts: null,
          instructions: [],
          oracle: { used: false, name: null, checked: 0 },
          offset: 0,
          bytesHex: null,
          violatedInvariant: "leaf size",
          waived: [],
          disagreements: [],
          sourceTargets: null,
          sourceLine: null,
          intendedLabel: null,
          intendedOffset: null,
          actualTarget: null,
        },
      };
    }
    let foreignJumpTableCtx: JumpTableContext | null = null;
    let foreignAbiCtx: ForeignAbiVerifyContext | null = null;
    if (req.foreign !== undefined) {
      const f = req.foreign;
      if (!isGuestExecForeignSignature(f.signatureId)) {
        return {
          run: emptyRun(),
          error: "unsupported-foreign-signature",
          detail: `foreign signature "${f.signatureId}" requires multiple/writable buffers and is not supported by single-stdin guest-exec leaf runs`,
          verified: false,
          verification: null,
        };
      }
      const recomputed = buildSymbolSubjectAndProvenance(f.resolvedSymbol, {
        profileId: profile.id,
        abiId: f.abiId,
        signatureId: f.signatureId,
        callerStackBytes: f.callerStackBytes,
      });
      if (recomputed.subject.verification_subject_digest !== f.subject.verification_subject_digest) {
        return {
          run: emptyRun(),
          error: "subject-digest-mismatch",
          detail: "ForeignSymbolSubject verification_subject_digest drifted before host execution",
          verified: false,
          verification: null,
        };
      }
      foreignJumpTableCtx = {
        codeVa: f.resolvedSymbol.vaddr,
        roRegions: f.resolvedSymbol.roRegions,
        // Both native guest-exec and the built-in AArch64 emulator relocate foreign leaf
        // symbols to a fresh runtime base while preserving relative VAs, so absolute-VA
        // jump tables (`abs64`) are invalid even when the source ELF is ET_EXEC.
        isPie: true,
      };
      foreignAbiCtx = f.abiCtx;
    }
    const verifiedRun = verifyLeafWithStates(
      Array.from(req.code),
      profile,
      null,
      null,
      null,
      "bytes",
      null,
      foreignJumpTableCtx,
      foreignAbiCtx,
    );
    verification = verifiedRun.result;
    if (!verifiedRun.ok) {
      return {
        run: emptyRun(),
        error: "unverified",
        detail: verification.code + ": " + verification.message,
        verified: false,
        verification,
      };
    }
    computedRequireIsa = maxRequiredCpuLevel(verifiedRun.insns, archId);
  } else if (req.code.length > MAX_GUEST_LEAF_CODE_BYTES) {
    return {
      run: emptyRun(),
      error: "code-too-large",
      detail: "leaf code exceeds maximum guest limit (" + String(MAX_GUEST_LEAF_CODE_BYTES) + " bytes)",
      verified: false,
      verification: null,
    };
  }
  const binary: string = guestBinaryPath();
  if (shouldUseArm64LeafEmu(archId, isNativeArm64Linux(), binary !== "", req)) {
    /* The emulator runs single-call leaves with optional entry registers, vector registers,
     * and writable/dumped input buffers, while multi-call, pipe, and fixed-address modes stay
     * refused fail-closed instead of being silently dropped. */
    if (
      (req.calls !== undefined && req.calls.length > 0) ||
      req.pipeIn !== undefined ||
      req.pipeOut === true ||
      req.inputAddr !== undefined
    ) {
      return {
        run: emptyRun(),
        error: "case-mode-unsupported",
        detail: "the built-in AArch64 emulator has no multi-call, pipe, or fixed-address mode",
        verified: false,
        verification: null,
      };
    }
    if (req.foreign !== undefined && !isGuestExecForeignSignature(req.foreign.signatureId)) {
      return {
        run: emptyRun(),
        error: "unsupported-foreign-signature",
        detail: `foreign signature "${req.foreign.signatureId}" requires multiple/writable buffers and is not supported by single-stdin arm64-emu leaf runs`,
        verified: false,
        verification: null,
      };
    }
    const emuForeign =
      req.foreign !== undefined && isGuestExecForeignSignature(req.foreign.signatureId)
        ? {
            abiId: (req.foreign.abiId === "zerolang-leaf-v1" ? "aapcs64" : req.foreign.abiId) as
              | "aapcs64"
              | "go-internal"
              | "go-abi0",
            signatureId: req.foreign.signatureId,
            callerStackBytes: req.foreign.callerStackBytes,
            u64Arg: req.foreign.u64Arg !== undefined ? { lo: req.foreign.u64Arg.lo, hi: req.foreign.u64Arg.hi } : undefined,
            codeVa: req.foreign.resolvedSymbol.vaddr,
            roRegions: req.foreign.resolvedSymbol.roRegions.map((reg) => ({
              va: reg.va,
              bytes: reg.bytes instanceof Uint8Array ? reg.bytes : Uint8Array.from(reg.bytes),
            })),
          }
        : null;
    const emu = runArm64LeafEmu({
      code: req.code,
      stdin: req.stdin,
      limits,
      trace: req.trace,
      maxSteps: req.maxSteps,
      requireNamespaces: req.requireNamespaces,
      breakOffsets: req.breakOffsets,
      watchpoints: req.watchpoints,
      peeks: req.peeks,
      stackWords: req.stackWords,
      stackBytes: req.stackBytes,
      verified: verification !== null,
      coverage: req.coverage ?? null,
      foreign: emuForeign,
      codeVa: req.codeVa,
      codePrefix: req.codePrefix,
      roRegions: req.roRegions,
      regs: req.regs,
      vecs: req.vecs,
      readVecs: req.readVecs,
      rwInput: req.rwInput,
      dumpInput: req.dumpInput,
      maxInput: req.maxInput,
      leafSyscalls: req.leafSyscalls,
      fixtureDir: req.fixtureDir ?? null,
    });
    return {
      run: emu.run,
      error: emu.error,
      detail: emu.detail,
      verified: emu.verified,
      verification: null,
      inputAfter: emu.inputAfter ?? null,
    };
  }
  const wantCov = (req.coverage !== undefined && req.coverage !== null) || req.collectCoverage === true;
  if (wantCov) {
    if (!isNativeGuestCoverageBackend(archId, process.platform, process.arch, binary !== "")) {
      return {
        run: emptyRun(),
        error: "cov-backend-unavailable",
        detail:
          "native leaf coverage collection requires matching Linux x86_64 or aarch64 guest-exec (target " +
          archId +
          ", host " +
          process.platform +
          "/" +
          process.arch +
          ")",
        verified: false,
        verification: null,
      };
    }
  }
  if (!platformSupportsGuest() || binary === "") return missingHelperReply(helperCandidates());
  const dir: string = mkdtempSync(join(tmpdir(), "zerolang-guest-"));
  const codePath: string = join(dir, "code.bin");
  const stdinPath: string = join(dir, "stdin.bin");
  writeFileSync(codePath, req.code);
  writeFileSync(stdinPath, req.stdin);
  const foreignRoFiles: { va: number; path: string }[] = [];
  const rawRoRegions =
    req.foreign !== undefined
      ? req.foreign.resolvedSymbol.roRegions
      : req.roRegions !== undefined
        ? req.roRegions
        : [];
  for (let r = 0; r < rawRoRegions.length; r++) {
    const reg = rawRoRegions[r]!;
    if (reg.bytes.length === 0) continue;
    const roPath = join(dir, "rodata-" + String(r) + ".bin");
    const buf = reg.bytes instanceof Uint8Array ? reg.bytes : Uint8Array.from(reg.bytes);
    writeFileSync(roPath, buf);
    foreignRoFiles.push({ va: reg.va, path: roPath });
  }

  let codePrefixFile: string | undefined = undefined;
  if (req.foreign === undefined && req.codePrefix !== undefined && req.codePrefix.length > 0) {
    codePrefixFile = join(dir, "code-prefix.bin");
    writeFileSync(codePrefixFile, req.codePrefix);
  }

  const launchReq: GuestRequest = {
    ...req,
    requireIsa: computedRequireIsa !== undefined ? computedRequireIsa : req.requireIsa,
    collectCoverage: wantCov ? true : req.collectCoverage,
    codePrefixFile,
    foreignRoFiles: foreignRoFiles.length > 0 ? foreignRoFiles : undefined,
  };
  const args: string[] = guestArguments(launchReq, codePath, stdinPath);
  const helperTimeoutMs = wantCov && limits.timeoutMs < 35_000 ? 35_000 : limits.timeoutMs;
  const reply: RunReply = spawnHelper(binary, args, dir, helperTimeoutMs, limits.stdoutCap, limits.stderrCap);
  let inputAfter: Uint8Array | null = null;
  if (req.dumpInput === true && reply.error === "") {
    const dumped: string = dumpInputPath(stdinPath);
    if (existsSync(dumped)) inputAfter = new Uint8Array(readFileSync(dumped));
  }
  removeDirRecursiveWithRetry(dir);
  if (reply.error !== "") return reply;
  return { run: reply.run, error: "", detail: "", verified: verification !== null, verification: null, inputAfter };
}

/**
 * Buffer ceiling for the helper's JSON reply: room for hex-encoded stdout and stderr plus
 * the 32 MiB headroom needed for a 65,536-step execution trace and report metadata.
 */
export function helperMaxBuffer(stdoutCap: number, stderrCap: number = DEFAULT_LIMITS.stderrCap): number {
  return stdoutCap * 2 + stderrCap * 2 + 32 * 1024 * 1024;
}

/** One launch of the helper: the command, its argument vector, its directory, and its environment. */
export type HelperLaunch = {
  command: string;
  argv: readonly string[];
  cwd: string;
  env: Record<string, string>;
  /** Non-empty when this host cannot start the helper at all. */
  refusal: Failure;
};

/**
 * How this host starts one run of the helper.
 *
 * A host that runs the guest directly starts the helper with an empty environment, so nothing
 * outside the argument vector can change what runs. A Windows host has no Linux kernel to run
 * it on, so it starts WSL2 and names the guest's run directory with `--cd`, because the
 * process's own working directory has to stay a Windows path for `wsl.exe` to start. It also
 * passes the Windows environment `wsl.exe` itself needs. Paths among the arguments are
 * already in guest form, because the argument builders did that.
 */
export function helperLaunch(
  binary: string,
  args: readonly string[],
  cwd: string,
  platform: string = process.platform,
): HelperLaunch {
  if (platform === "linux") {
    return { command: binary, argv: args, cwd, env: {}, refusal: { error: "", detail: "" } };
  }
  if (platform !== "win32") {
    return {
      command: "",
      argv: [],
      cwd: "",
      env: {},
      refusal: { error: "guest-exec-missing", detail: unsupportedHostDetail(platform) },
    };
  }
  const refusal: Failure = wslGuestRefusal();
  if (refusal.error !== "") return { command: "", argv: [], cwd: "", env: {}, refusal };
  return windowsHelperLaunch(binary, args, cwd, process.env);
}

/**
 * One Windows launch of the helper, from the environment the process was started with.
 *
 * The command is the absolute path of `wsl.exe` under the Windows directory, never the bare name,
 * which Windows resolves from the working directory first: a project that ships its own `wsl.exe`
 * would otherwise be the program that starts the guest, running as the user and outside the guest
 * isolation. The environment is the launch allowlist with `WSLENV` cleared, so nothing the host
 * carries crosses into the helper.
 */
export function windowsHelperLaunch(
  binary: string,
  args: readonly string[],
  cwd: string,
  env: Record<string, string | undefined>,
): HelperLaunch {
  const executable: string = wslExecutable(env, "win32");
  if (executable === "") return { command: "", argv: [], cwd: "", env: {}, refusal: wslUntrustedHostFailure() };
  return {
    command: executable,
    argv: wslInvocation(binary, args, cwd),
    cwd,
    env: guestEnvironment(env),
    refusal: { error: "", detail: "" },
  };
}

/**
 * One run of the helper, with the bytes and the input in a private directory that is
 * removed afterwards whatever happened. A reply that is not a verdict and not an error
 * reply is `guest-nonsense`: the helper's own output is the only thing that can be.
 */
function spawnHelper(
  binary: string,
  args: readonly string[],
  cwd: string,
  timeoutMs: number,
  stdoutCap: number,
  stderrCap: number,
): RunReply {
  const maxBuffer: number = helperMaxBuffer(stdoutCap, stderrCap);
  const launch: HelperLaunch = helperLaunch(binary, args, cwd);
  if (launch.refusal.error !== "") {
    return {
      run: emptyRun(),
      error: launch.refusal.error,
      detail: launch.refusal.detail,
      verified: false,
      verification: null,
    };
  }
  const result = spawnSync(launch.command, launch.argv, {
    cwd: launch.cwd,
    encoding: "utf8",
    timeout: timeoutMs + 10_000,
    maxBuffer,
    env: launch.env,
  });
  if (result.error !== undefined) {
    return { run: emptyRun(), error: "guest-spawn", detail: binary + " could not be run", verified: false, verification: null };
  }
  const stdout: string = result.stdout ?? "";
  const run: GuestRun | null = parseGuestRun(stdout);
  if (run !== null) return { run, error: "", detail: "", verified: false, verification: null };
  const reported: Failure | null = parseGuestError(stdout);
  if (reported !== null) {
    return { run: emptyRun(), error: reported.error, detail: reported.detail, verified: false, verification: null };
  }
  return { run: emptyRun(), error: "guest-nonsense", detail: stdout.slice(0, 400), verified: false, verification: null };
}

/* ---- whole programs -------------------------------------------------- */

/**
 * One whole-program run: a static ELF64 image, run at the addresses its own headers name.
 *
 * There is no verifier for a whole program in this phase, and the reply says so with
 * `verified: false`: the leaf verifier proves a 128-byte leaf, and pretending it proved a
 * whole program would be a false statement about the bytes that ran. What the run does
 * guarantee is the boundary: the segments are mapped where the image puts them, no byte
 * is translated or relocated, and every syscall has to be declared.
 */
export type ElfMode = "strict" | "static-pie" | "dynamic-pie";

export type ElfRequest = {
  elf: Uint8Array;
  /** Opt-in ELF admission mode (`"strict"` default, or `"static-pie"` / `"dynamic-pie"`). */
  elfMode?: ElfMode;
  /** Opt-in guard-page / PROT_NONE-on-free quarantine allocator for dynamic-PIE binaries. */
  guardHeap?: boolean;
  /** Opt-in virtual address space ceiling decoupled from `--rss-bytes` via cgroup v2. */
  maxVirtualBytes?: number;
  /** Opt-in weaker advisory RSS polling fallback when delegated cgroup v2 is unavailable. */
  allowAdvisoryRss?: boolean;
  /** Optional delegated cgroup v2 parent directory override under `/sys/fs/cgroup`. */
  cgroupRoot?: string;
  /** Arguments after argv[0], which is always `image`. */
  argv: readonly string[];
  stdin: Uint8Array;
  /** A directory the guest may read at `/fixture`, or null. */
  fixtureDir: string | null;
  /** A directory the guest may read and write at `/output`, or null. */
  outputDir?: string | null;
  /** A profile name (`elf-static`, `leaf`) or a comma-separated list of syscall names. */
  allowSyscalls: string;
  limits: GuestLimits;
  maxCode: number;
  maxInput: number;
  stackBytes: number;
  requireNamespaces: boolean;
  /** Image offsets to stop at before their instruction runs; four slots with the watches. */
  breakOffsets?: readonly number[];
  /** Addresses to watch for an access, in the same four slots as `breakOffsets`. */
  watchpoints?: readonly Watchpoint[];
  /** Optional required host CPU level passed through `--require-isa`. */
  requireIsa?: CpuLevel;
  /** Optional required host CPU feature names passed through `--require-features`. */
  requireFeatures?: readonly string[];
  /** True for unverified standalone ELF runs. */
  unverified?: boolean;
  /** Optional out-of-band coverage sink (honored by the built-in AArch64 emulator). */
  coverage?: Arm64CoverageSink | null;
  /** When true, request compact whole-ELF coverage counters from native `guest-exec --elf --coverage`. */
  collectCoverage?: boolean;
  /** Optional network mode (`none`, `loopback`, or `loopback-port=<guest>[:<host>]`). */
  net?: string;
  /** Optional RLIMIT_NOFILE cap (default 8, clamped [8, 1024]). */
  maxFds?: number;
  /** Optional readiness pipe descriptor (3..1023) for `loopback-port=...`. */
  readyFd?: number;
  /** Optional readiness event file path for `loopback-port=...`. */
  readyFile?: string;
  /** Optional guest-listening readiness timeout in ms for `loopback-port=...`. */
  readyTimeoutMs?: number;
  /** Deterministic per-run step budget for `guest-exec --max-coverage-steps`. */
  maxCoverageSteps?: number;
  /** Optional head/tail canary bytes armed around writable non-exec PT_LOAD segment slack. */
  canaryHead?: Uint8Array | null;
  canaryTail?: Uint8Array | null;
};

export type ElfReadyEvent =
  | { readonly event: "ready"; readonly hostPort: number; readonly guestPort: number; readonly guestListening: true }
  | { readonly event: "failed"; readonly outcome: string; readonly error: string };

export type ElfSession = {
  readonly ready: Promise<ElfReadyEvent>;
  readonly done: Promise<RunReply>;
  stop(): void;
};

/** Returns true when `targetArch` executes on the built-in AArch64 emulator on this host. */
export function isArm64EmuBackend(targetArch: string): boolean {
  return targetArch === AARCH64_ARCH.id && (!isNativeArm64Linux() || guestBinaryPath() === "");
}

/**
 * Returns true when native Linux `guest-exec --coverage` can collect leaf coverage for
 * `targetArch` on the specified host platform and CPU architecture.
 */
export function isNativeGuestCoverageBackend(
  targetArch: string,
  platform: string = process.platform,
  hostArch: string = process.arch,
  hasHelper: boolean = guestBinaryPath() !== "",
  wslReady: boolean = platform === "win32" && wslGuestRefusal().error === "",
): boolean {
  /* The helper is a Linux program. On Windows it runs under WSL, where it is the same binary
   * with the same coverage counters, so a working WSL helper is a supported backend and the
   * request must reach the launcher rather than be refused here. Both the helper and the WSL
   * probe have to be there: either one alone is a host that cannot run it. */
  const linux = platform === "linux" ? hasHelper : platform === "win32" ? hasHelper && wslReady : false;
  if (!linux) return false;
  if (targetArch === DEFAULT_ARCH.id && hostArch === "x64") return true;
  if (targetArch === AARCH64_ARCH.id && hostArch === "arm64") return true;
  return false;
}

/** Returns true when leaf coverage collection is available for `targetArch` on this host. */
export function isLeafCoverageBackendAvailable(targetArch: string): boolean {
  if (isArm64EmuBackend(targetArch)) return true;
  return isNativeGuestCoverageBackend(targetArch);
}
/** Returns true when whole-ELF coverage collection is available for `targetArch` on this host. */
export function isElfCoverageBackendAvailable(targetArch: string): boolean {
  if (isArm64EmuBackend(targetArch)) return true;
  return isNativeGuestCoverageBackend(targetArch);
}
/** A whole program is larger than a leaf, so it starts with a larger ceiling. */
export const ELF_DEFAULT_MAX_CODE: number = 16 * 1024 * 1024;
export const ELF_DEFAULT_MAX_INPUT: number = 1024 * 1024;
export const ELF_DEFAULT_STACK: number = 64 * 1024;
export const ELF_CEILING_MAX_CODE: number = 64 * 1024 * 1024;
export const ELF_CEILING_MAX_INPUT: number = 64 * 1024 * 1024;
export const ELF_CEILING_STACK: number = 64 * 1024 * 1024;
export const DEFAULT_SYSCALLS: string = "elf-static";

/** The argument vector for one whole-program run, without a shell in between. */
export function elfArguments(req: ElfRequest, elfPath: string, stdinPath: string): string[] {
  const limits: GuestLimits = clampLimits(req.limits);
  const elfSha256: string = createHash("sha256").update(req.elf).digest("hex");
  const args: string[] = [
    "--elf",
    guestPath(elfPath),
    "--expected-code-sha256",
    elfSha256,
    "--stdin",
    guestPath(stdinPath),
    "--timeout-ms",
    String(limits.timeoutMs),
    "--cpu-ms",
    String(limits.cpuMs),
    "--rss-bytes",
    String(limits.rssBytes),
    "--stdout-cap",
    String(limits.stdoutCap),
    "--stderr-cap",
    String(limits.stderrCap),
    "--max-code",
    String(clamp(req.maxCode, 1, ELF_CEILING_MAX_CODE)),
    "--max-input",
    String(clamp(req.maxInput, 0, ELF_CEILING_MAX_INPUT)),
    "--stack-bytes",
    String(clamp(req.stackBytes, 16 * 1024, ELF_CEILING_STACK)),
    "--allow-syscalls",
    req.allowSyscalls,
    req.requireNamespaces ? "--require-namespaces" : "--allow-no-namespaces",
  ];
  if (req.elfMode === "static-pie" || req.elfMode === "dynamic-pie") {
    args.push("--elf-mode", req.elfMode);
  }
  if (req.guardHeap === true) {
    args.push("--guard-heap");
  }
  if (req.maxVirtualBytes !== undefined && req.maxVirtualBytes > 0) {
    args.push("--max-virtual-bytes", String(Math.floor(req.maxVirtualBytes)));
  }
  if (req.allowAdvisoryRss === true) {
    args.push("--allow-advisory-rss");
  }
  if (req.cgroupRoot !== undefined && req.cgroupRoot.length > 0) {
    args.push("--cgroup-root", req.cgroupRoot);
  }
  if (req.requireIsa !== undefined) {
    args.push("--require-isa", req.requireIsa);
  }
  if (req.requireFeatures !== undefined && req.requireFeatures.length > 0) {
    args.push("--require-features", req.requireFeatures.join(","));
  }
  if (req.unverified === true) {
    args.push("--unverified");
  }
  if (req.collectCoverage === true) {
    args.push("--coverage");
    if (req.maxCoverageSteps !== undefined) {
      args.push("--max-coverage-steps", String(clamp(req.maxCoverageSteps, 1, 100_000_000)));
    }
  }
  if (
    req.canaryHead !== undefined &&
    req.canaryHead !== null &&
    req.canaryTail !== undefined &&
    req.canaryTail !== null &&
    req.canaryHead.length > 0 &&
    req.canaryHead.length === req.canaryTail.length
  ) {
    let headHex = "";
    let tailHex = "";
    for (let i = 0; i < req.canaryHead.length; i++) {
      headHex += (req.canaryHead[i] as number).toString(16).padStart(2, "0");
      tailHex += (req.canaryTail[i] as number).toString(16).padStart(2, "0");
    }
    args.push("--canary-head-hex", headHex, "--canary-tail-hex", tailHex);
  }
  /* One argument per flag, in the order the caller gave them. */
  for (const value of req.argv) args.push("--argv", value);
  for (const arg of debugArguments(req.breakOffsets, req.watchpoints)) args.push(arg);
  /* The helper runs in the run's private directory, so a relative path would name
   * something else there, and on a Windows host the guest opens the converted name. */
  if (req.fixtureDir !== null) args.push("--fixture-dir", guestPath(resolve(req.fixtureDir)));
  if (req.outputDir !== undefined && req.outputDir !== null) {
    args.push("--output-dir", guestPath(resolve(req.outputDir)));
  }
  if (req.net !== undefined && req.net !== "" && req.net !== "none") {
    args.push("--net", req.net);
  }
  if (req.maxFds !== undefined) {
    args.push("--max-fds", String(clamp(Math.floor(req.maxFds), 8, 1024)));
  }
  if (req.readyFd !== undefined && req.readyFd >= 3) {
    args.push("--ready-fd", String(Math.floor(req.readyFd)));
  }
  if (req.readyFile !== undefined && req.readyFile !== "") {
    args.push("--ready-file", guestPath(resolve(req.readyFile)));
  }
  if (req.readyTimeoutMs !== undefined && req.readyTimeoutMs > 0) {
    args.push("--ready-timeout-ms", String(clamp(Math.floor(req.readyTimeoutMs), 50, 120_000)));
  }
  return args;
}

function readU16Le(bytes: Uint8Array, at: number): number {
  return (bytes[at] as number) + (bytes[at + 1] as number) * 0x100;
}

function readU32Le(bytes: Uint8Array, at: number): number {
  return (
    (bytes[at] as number) +
    (bytes[at + 1] as number) * 0x100 +
    (bytes[at + 2] as number) * 0x10000 +
    (bytes[at + 3] as number) * 0x1000000
  );
}

function readU64Le(bytes: Uint8Array, at: number): number | null {
  const low: number = readU32Le(bytes, at);
  const high: number = readU32Le(bytes, at + 4);
  if (high > 0x1fffff) return null;
  const val: number = high * 4294967296 + low;
  return Number.isSafeInteger(val) ? val : null;
}

function roundPage(bytes: number): number {
  const page: number = DEFAULT_ARCH.pageBytes;
  return Math.ceil(bytes / page) * page;
}

/**
 * Checks whether an ELF64 image's static PT_LOAD mappings plus stack already exceed the
 * configured `--rss-bytes` budget, returning a clear refusal before spawning the helper.
 * Non-ELF or malformed inputs return null so the loader reports its own structural error.
 */
export function elfRssProblem(elf: Uint8Array, stackBytes: number, rssBytes: number): Failure | null {
  if (elf.length < 64) return null;
  if (elf[0] !== 0x7f || elf[1] !== 0x45 || elf[2] !== 0x4c || elf[3] !== 0x46) return null;
  if (elf[4] !== 2 || elf[5] !== 1) return null;
  const phoff: number | null = readU64Le(elf, 32);
  const phentsize: number = readU16Le(elf, 54);
  const phnum: number = readU16Le(elf, 56);
  if (phoff === null || phentsize < 56 || phnum === 0 || phnum > 64) return null;
  if (phoff + phnum * phentsize > elf.length) return null;

  let needed: number = roundPage(stackBytes);
  for (let i = 0; i < phnum; i++) {
    const at: number = phoff + i * phentsize;
    if (readU32Le(elf, at) !== 1) continue; // PT_LOAD
    const vaddr: number | null = readU64Le(elf, at + 16);
    const memsz: number | null = readU64Le(elf, at + 40);
    if (vaddr === null || memsz === null || memsz === 0) continue;
    const pageOff: number = vaddr & 0xfff;
    needed += roundPage(pageOff + memsz);
  }
  if (needed > rssBytes) {
    return {
      error: "rss-limit-exceeded",
      detail:
        "ELF segments and stack require " +
        String(needed) +
        " bytes, which exceeds --rss-bytes " +
        String(rssBytes) +
        "; raise --rss-bytes to at least " +
        String(needed),
    };
  }
  return null;
}

export function runElf(req: ElfRequest): RunReply {
  const refusal: Failure = debugRefusal(req.breakOffsets, req.watchpoints);
  if (refusal.error !== "") {
    return { run: emptyRun(), error: refusal.error, detail: refusal.detail, verified: false, verification: null };
  }
  const limits: GuestLimits = clampLimits(req.limits);
  const clampedCode: number = clamp(req.maxCode, 1, ELF_CEILING_MAX_CODE);
  const clampedInput: number = clamp(req.maxInput, 0, ELF_CEILING_MAX_INPUT);
  if (req.elf.length > clampedCode) {
    return {
      run: emptyRun(),
      error: "elf-too-large",
      detail: "ELF image is " + String(req.elf.length) + " bytes, above --max-code " + String(clampedCode),
      verified: false,
      verification: null,
    };
  }
  if (req.stdin.length > clampedInput) {
    return {
      run: emptyRun(),
      error: "input-too-large",
      detail: "stdin is " + String(req.stdin.length) + " bytes, above --max-input " + String(clampedInput),
      verified: false,
      verification: null,
    };
  }
  const clampedStack: number = clamp(req.stackBytes, 16 * 1024, ELF_CEILING_STACK);
  const maxVirtualSpan: number =
    req.maxVirtualBytes !== undefined && req.maxVirtualBytes > limits.rssBytes
      ? clamp(req.maxVirtualBytes, limits.rssBytes, 16 * 1024 * 1024 * 1024)
      : limits.rssBytes;
  const rssProblem: Failure | null = elfRssProblem(req.elf, clampedStack, maxVirtualSpan);
  if (rssProblem !== null) {
    return { run: emptyRun(), error: rssProblem.error, detail: rssProblem.detail, verified: false, verification: null };
  }
  const binary: string = guestBinaryPath();
  if (isArm64Elf(req.elf) && (!isNativeArm64Linux() || binary === "")) {
    const emuMaxCode: number = clamp(req.maxCode, 4096, ELF_CEILING_MAX_CODE);
    const emu = runArm64ElfEmu({
      elf: req.elf,
      argv: req.argv,
      stdin: req.stdin,
      fixtureDir: req.fixtureDir,
      outputDir: req.outputDir,
      allowSyscalls: req.allowSyscalls,
      limits,
      maxCode: emuMaxCode,
      maxInput: clampedInput,
      stackBytes: clampedStack,
      requireNamespaces: req.requireNamespaces,
      breakOffsets: req.breakOffsets,
      watchpoints: req.watchpoints,
      coverage: req.coverage ?? null,
      canaryHead: req.canaryHead ?? null,
      canaryTail: req.canaryTail ?? null,
    });
    return { run: emu.run, error: emu.error, detail: emu.detail, verified: false, verification: null };
  }
  const wantCov = (req.coverage !== undefined && req.coverage !== null) || req.collectCoverage === true;
  if (wantCov) {
    const elfTarget = isArm64Elf(req.elf) ? AARCH64_ARCH.id : DEFAULT_ARCH.id;
    if (!isNativeGuestCoverageBackend(elfTarget, process.platform, process.arch, binary !== "")) {
      return {
        run: emptyRun(),
        error: "cov-backend-unavailable",
        detail: "whole-ELF coverage collection requires matching Linux x86_64 or aarch64 guest-exec (target " + elfTarget + ")",
        verified: false,
        verification: null,
      };
    }
  }
  if (!platformSupportsGuest() || binary === "") return missingHelperReply(helperCandidates());
  const dir: string = mkdtempSync(join(tmpdir(), "zerolang-elf-"));
  const elfPath: string = join(dir, "image.elf");
  const stdinPath: string = join(dir, "stdin.bin");
  writeFileSync(elfPath, req.elf);
  writeFileSync(stdinPath, req.stdin);
  const launchReq: ElfRequest = wantCov ? { ...req, collectCoverage: true } : req;
  const args: string[] = elfArguments(launchReq, elfPath, stdinPath);
  const helperTimeoutMs = wantCov && limits.timeoutMs < 35_000 ? 35_000 : limits.timeoutMs;
  const reply: RunReply = spawnHelper(
    binary,
    args,
    dir,
    helperTimeoutMs,
    limits.stdoutCap,
    limits.stderrCap,
  );
  removeDirRecursiveWithRetry(dir);
  return reply;
}

function parseReadyLine(line: string): ElfReadyEvent | null {
  try {
    const obj: unknown = JSON.parse(line);
    if (typeof obj !== "object" || obj === null) return null;
    const rec = obj as Record<string, unknown>;
    if (
      rec["event"] === "ready" &&
      typeof rec["hostPort"] === "number" &&
      typeof rec["guestPort"] === "number" &&
      rec["guestListening"] === true
    ) {
      return {
        event: "ready",
        hostPort: rec["hostPort"],
        guestPort: rec["guestPort"],
        guestListening: true,
      };
    }
    if (rec["event"] === "failed" && typeof rec["outcome"] === "string" && typeof rec["error"] === "string") {
      return { event: "failed", outcome: rec["outcome"], error: rec["error"] };
    }
  } catch {
    return null;
  }
  return null;
}

/**
 * Spawns a whole-ELF guest session asynchronously with `--ready-file` so callers can await real
 * guest `TCP_LISTEN` readiness, issue live loopback TCP requests, and stop or await completion.
 */
export function spawnElfSession(req: ElfRequest): ElfSession {
  const failSession = (error: string, detail: string): ElfSession => {
    const reply: RunReply = { run: emptyRun(), error, detail, verified: false, verification: null };
    return {
      ready: Promise.resolve({ event: "failed", outcome: "setup", error: detail || error }),
      done: Promise.resolve(reply),
      stop(): void {},
    };
  };
  const refusal: Failure = debugRefusal(req.breakOffsets, req.watchpoints);
  if (refusal.error !== "") return failSession(refusal.error, refusal.detail);
  const limits: GuestLimits = clampLimits(req.limits);
  const clampedCode: number = clamp(req.maxCode, 1, ELF_CEILING_MAX_CODE);
  const clampedInput: number = clamp(req.maxInput, 0, ELF_CEILING_MAX_INPUT);
  if (req.elf.length > clampedCode) {
    return failSession("elf-too-large", "ELF image exceeds --max-code");
  }
  if (req.stdin.length > clampedInput) {
    return failSession("input-too-large", "stdin exceeds --max-input");
  }
  const binary: string = guestBinaryPath();
  if (!platformSupportsGuest() || binary === "") {
    const miss = missingHelperReply(helperCandidates());
    return failSession(miss.error, miss.detail);
  }
  const dir: string = mkdtempSync(join(tmpdir(), "zerolang-elf-sess-"));
  const elfPath: string = join(dir, "image.elf");
  const stdinPath: string = join(dir, "stdin.bin");
  const readyPath: string = join(dir, "ready.json");
  writeFileSync(elfPath, req.elf);
  writeFileSync(stdinPath, req.stdin);
  const useReadyFile = req.net !== undefined && req.net.startsWith("loopback-port=");
  const launchReq: ElfRequest = useReadyFile ? { ...req, readyFile: readyPath } : req;
  const args: string[] = elfArguments(launchReq, elfPath, stdinPath);
  const launch: HelperLaunch = helperLaunch(binary, args, dir);
  if (launch.refusal.error !== "") {
    removeDirRecursiveWithRetry(dir);
    return failSession(launch.refusal.error, launch.refusal.detail);
  }

  const child = spawn(launch.command, launch.argv, {
    cwd: launch.cwd,
    env: launch.env,
    stdio: ["ignore", "pipe", "pipe"],
  });

  let readySettled = false;
  let readyPoll: ReturnType<typeof setInterval> | null = null;
  let resolveReady: (ev: ElfReadyEvent) => void = () => {};
  const ready = new Promise<ElfReadyEvent>((resolveFn) => {
    resolveReady = resolveFn;
  });
  const finishReady = (ev: ElfReadyEvent): void => {
    if (readySettled) return;
    readySettled = true;
    if (readyPoll !== null) {
      clearInterval(readyPoll);
      readyPoll = null;
    }
    resolveReady(ev);
  };

  const checkReadyFile = (): void => {
    if (readySettled || !existsSync(readyPath)) return;
    try {
      const content = readFileSync(readyPath, "utf8");
      const nl = content.indexOf("\n");
      if (nl >= 0) {
        const parsed = parseReadyLine(content.slice(0, nl).trim());
        if (parsed !== null) finishReady(parsed);
      }
    } catch {
      // retry on next tick
    }
  };

  if (useReadyFile) {
    readyPoll = setInterval(checkReadyFile, 10);
    readyPoll.unref();
  } else {
    finishReady({ event: "failed", outcome: "setup", error: "session has no loopback-port relay" });
  }

  let stdoutStr = "";
  if (child.stdout !== null) {
    child.stdout.on("data", (chunk: Uint8Array) => {
      stdoutStr += Buffer.from(chunk).toString("utf8");
    });
  }
  if (child.stderr !== null) {
    child.stderr.on("data", () => {});
  }

  let stopped = false;
  const done = new Promise<RunReply>((resolveDone) => {
    child.on("error", () => {
      removeDirRecursiveWithRetry(dir);
      finishReady({ event: "failed", outcome: "setup", error: "guest-spawn failed" });
      resolveDone({ run: emptyRun(), error: "guest-spawn", detail: binary + " could not be run", verified: false, verification: null });
    });
    child.on("close", () => {
      checkReadyFile();
      removeDirRecursiveWithRetry(dir);
      const run: GuestRun | null = parseGuestRun(stdoutStr);
      if (run !== null) {
        finishReady({ event: "failed", outcome: run.outcome, error: "guest exited before ready" });
        resolveDone({ run, error: "", detail: "", verified: false, verification: null });
        return;
      }
      const reported: Failure | null = parseGuestError(stdoutStr);
      if (reported !== null) {
        finishReady({ event: "failed", outcome: "setup", error: reported.detail || reported.error });
        resolveDone({ run: emptyRun(), error: reported.error, detail: reported.detail, verified: false, verification: null });
        return;
      }
      finishReady({ event: "failed", outcome: stopped ? "stopped" : "exited", error: "guest stopped" });
      resolveDone({ run: emptyRun(), error: stopped ? "stopped" : "guest-nonsense", detail: stdoutStr.slice(0, 400), verified: false, verification: null });
    });
  });

  const stop = (): void => {
    if (stopped) return;
    stopped = true;
    try {
      child.kill("SIGTERM");
    } catch {
      // ignore if already exited
    }
    const timer = setTimeout(() => {
      try {
        child.kill("SIGKILL");
      } catch {
        // ignore if already exited
      }
    }, 250);
    timer.unref();
  };

  return { ready, done, stop };
}
