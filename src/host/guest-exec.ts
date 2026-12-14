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
import { spawnSync } from "node:child_process";
import { lstatSync, mkdirSync, mkdtempSync, renameSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";

import { verifyLeaf, type VerifyResult } from "../verify/index.ts";
import { emptyRun, parseGuestError, parseGuestRun, type Failure, type GuestRun } from "./protocol.ts";

/**
 * The `build:guest` script in package.json, as a shell line for the message that tells an
 * operator how to build the helper. The build itself never uses a shell: it creates the
 * directory and then runs clang with an argument vector.
 */
export const GUEST_BUILD_COMMAND: string =
  "mkdir -p dist && clang -std=c11 -O2 -Wall -Wextra -Werror -o dist/guest-exec native/guest-exec.c";

/** The clang argument vector that builds the helper into `output`, without a shell. */
function guestBuildArgs(output: string): string[] {
  return ["-std=c11", "-O2", "-Wall", "-Wextra", "-Werror", "-o", output, "native/guest-exec.c"];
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
  rssBytes: 256 * 1024 * 1024,
  stdoutCap: 1024 * 1024,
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

export type GuestRequest = {
  code: Uint8Array;
  stdin: Uint8Array;
  limits: GuestLimits;
  trace: boolean;
  maxSteps: number;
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
};

/* The module's own URL, fixed at build time. Reading it through a typed constant keeps
 * `scriptc --strict` on the static path. */
const MODULE_URL: string = import.meta.url;

/** The directory this module was built from, which is the repository root in a checkout. */
function buildRoot(): string {
  let path: string = MODULE_URL.startsWith("file://") ? MODULE_URL.slice("file://".length) : MODULE_URL;
  if (path.length >= 3 && path[0] === "/" && path[2] === ":") {
    path = path.slice(1);
  }
  return dirname(dirname(dirname(path)));
}

/**
 * The places the helper may live, most trusted first: beside the running evaluator, then
 * the build directory of this module. Neither depends on the working directory.
 */
export function helperCandidates(): string[] {
  return [join(dirname(process.execPath), "guest-exec"), join(buildRoot(), "dist", "guest-exec")];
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
/** Converts a Windows drive path (`C:\a\b`) to its WSL mount path (`/mnt/c/a/b`). */
export function toWslPath(winPath: string): string {
  const normalized: string = winPath.replace(/\\/g, "/");
  if (normalized.length >= 2 && normalized[1] === ":") {
    return "/mnt/" + (normalized[0] as string).toLowerCase() + normalized.slice(2);
  }
  return normalized;
}

function wslEnv(): NodeJS.ProcessEnv | undefined {
  return process.env.SYSTEMROOT !== undefined ? { SYSTEMROOT: process.env.SYSTEMROOT } : undefined;
}

export function buildGuest(): Failure {
  const root: string = buildRoot();
  const dist: string = join(root, "dist");
  mkdirSync(dist, { recursive: true });
  const target: string = join(dist, "guest-exec");
  const staged: string = join(dist, "guest-exec.build-" + String(process.pid));
  let result =
    process.platform === "win32"
      ? spawnSync("wsl.exe", ["-e", "clang", ...guestBuildArgs(toWslPath(staged))], {
          cwd: root,
          encoding: "utf8",
          timeout: 120_000,
          env: wslEnv(),
        })
      : spawnSync("clang", guestBuildArgs(staged), {
          cwd: root,
          encoding: "utf8",
          timeout: 120_000,
        });
  if (process.platform === "win32" && (result.error !== undefined || result.status !== 0)) {
    result = spawnSync("wsl.exe", ["-e", "gcc", ...guestBuildArgs(toWslPath(staged))], {
      cwd: root,
      encoding: "utf8",
      timeout: 120_000,
      env: wslEnv(),
    });
  }
  if (result.error !== undefined) {
    rmSync(staged, { force: true });
    return {
      error: "guest-build",
      detail: process.platform === "win32" ? "wsl.exe is not available" : "clang is not on PATH",
    };
  }
  if (result.status !== 0) {
    rmSync(staged, { force: true });
    return { error: "guest-build", detail: (result.stderr ?? "").trim() };
  }
  try {
    renameSync(staged, target);
  } catch (error) {
    rmSync(staged, { force: true });
    return { error: "guest-build", detail: String(error) };
  }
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
export function missingHelperReply(candidates: readonly string[]): RunReply {
  return {
    run: emptyRun(),
    error: "guest-exec-missing",
    detail: "no helper at " + candidates.join(" or ") + " (build it with: " + GUEST_BUILD_COMMAND + ")",
    verified: false,
    verification: null,
  };
}

/**
 * The argument vector for one helper run. Split out so a test can assert what the host
 * asks the helper for without starting a process, and so the namespace requirement has
 * exactly one spelling.
 */
export function guestArguments(req: GuestRequest, codePath: string, stdinPath: string): string[] {
  const limits: GuestLimits = clampLimits(req.limits);
  const args: string[] = [
    "--code",
    codePath,
    "--stdin",
    stdinPath,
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
  if (req.trace) {
    args.push("--trace");
    args.push("--max-steps");
    args.push(String(req.maxSteps));
  }
  return args;
}

export function runGuest(req: GuestRequest): RunReply {
  /* Verification is the first boundary, and it sits here so that every caller gets it:
   * the command line, the literal suite runner, and anything built on either. */
  let verification: VerifyResult | null = null;
  if (!req.unverified) {
    verification = verifyLeaf(Array.from(req.code));
    if (!verification.ok) {
      return {
        run: emptyRun(),
        error: "unverified",
        detail: verification.code + ": " + verification.message,
        verified: false,
        verification,
      };
    }
  }
  const binary: string = guestBinaryPath();
  if (binary === "") return missingHelperReply(helperCandidates());
  const dir: string = mkdtempSync(join(tmpdir(), "zerolang-guest-"));
  const codePath: string = join(dir, "code.bin");
  const stdinPath: string = join(dir, "stdin.bin");
  writeFileSync(codePath, req.code);
  writeFileSync(stdinPath, req.stdin);

  const limits: GuestLimits = clampLimits(req.limits);
  const isWin: boolean = process.platform === "win32";
  const args: string[] = guestArguments(
    req,
    isWin ? toWslPath(codePath) : codePath,
    isWin ? toWslPath(stdinPath) : stdinPath,
  );

  const result = isWin
    ? spawnSync("wsl.exe", ["-e", toWslPath(binary), ...args], {
        cwd: tmpdir(),
        encoding: "utf8",
        timeout: limits.timeoutMs + 10_000,
        maxBuffer: 32 * 1024 * 1024,
        env: wslEnv(),
      })
    : spawnSync(binary, args, {
        cwd: dir,
        encoding: "utf8",
        timeout: limits.timeoutMs + 10_000,
        maxBuffer: 32 * 1024 * 1024,
        env: {},
      });
  rmSync(dir, { recursive: true, force: true, maxRetries: 5, retryDelay: 50 });

  if (result.error !== undefined) {
    return { run: emptyRun(), error: "guest-spawn", detail: binary + " could not be run", verified: false, verification: null };
  }
  const stdout: string = result.stdout ?? "";
  const run: GuestRun | null = parseGuestRun(stdout);
  if (run !== null) return { run, error: "", detail: "", verified: verification !== null, verification: null };
  const reported: Failure | null = parseGuestError(stdout);
  if (reported !== null) {
    return { run: emptyRun(), error: reported.error, detail: reported.detail, verified: false, verification: null };
  }
  return { run: emptyRun(), error: "guest-nonsense", detail: stdout.slice(0, 400), verified: false, verification: null };
}
