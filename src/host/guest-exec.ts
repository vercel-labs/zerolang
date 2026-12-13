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
import { existsSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";

import { emptyRun, parseGuestError, parseGuestRun, type Failure, type GuestRun } from "./protocol.ts";

/**
 * The build command, matching the `build:guest` script in package.json. The test suite
 * runs this exact string, so the two cannot drift.
 */
export const GUEST_BUILD_COMMAND: string =
  "mkdir -p dist && clang -std=c11 -O2 -Wall -Wextra -Werror -o dist/guest-exec native/guest-exec.c";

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

export type GuestRequest = {
  code: Uint8Array;
  stdin: Uint8Array;
  limits: GuestLimits;
  trace: boolean;
  maxSteps: number;
};

/** A run reply always carries a run. When `error` is empty, that run is the verdict. */
export type RunReply = {
  run: GuestRun;
  error: string;
  detail: string;
};

/* The module's own URL, fixed at build time. Reading it through a typed constant keeps
 * `scriptc --strict` on the static path. */
const MODULE_URL: string = import.meta.url;

/** The directory this module was built from, which is the repository root in a checkout. */
function buildRoot(): string {
  const path: string = MODULE_URL.startsWith("file://") ? MODULE_URL.slice("file://".length) : MODULE_URL;
  return dirname(dirname(dirname(path)));
}

/**
 * The places the helper may live, most trusted first: beside the running evaluator, then
 * the build directory of this module. Neither depends on the working directory.
 */
export function helperCandidates(): string[] {
  return [join(dirname(process.execPath), "guest-exec"), join(buildRoot(), "dist", "guest-exec")];
}

/** The first candidate that exists, or an empty string. This never falls back to a guess. */
export function resolveHelper(candidates: readonly string[]): string {
  for (const candidate of candidates) {
    if (existsSync(candidate)) return candidate;
  }
  return "";
}

export function guestBinaryPath(): string {
  return resolveHelper(helperCandidates());
}

export function guestBinaryExists(): boolean {
  return guestBinaryPath() !== "";
}

/** Compile the helper from `native/guest-exec.c`. This builds the isolation helper,
 * never the bytes of a leaf. */
export function buildGuest(): Failure {
  const result = spawnSync("sh", ["-c", GUEST_BUILD_COMMAND], {
    cwd: buildRoot(),
    encoding: "utf8",
    timeout: 120_000,
  });
  if (result.error !== undefined) return { error: "guest-build", detail: "clang is not on PATH" };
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
export function runGuest(req: GuestRequest, candidates: readonly string[] = helperCandidates()): RunReply {
  const binary: string = resolveHelper(candidates);
  if (binary === "") {
    return {
      run: emptyRun(),
      error: "guest-exec-missing",
      detail: "no helper at " + candidates.join(" or ") + " (build it with: " + GUEST_BUILD_COMMAND + ")",
    };
  }
  const dir: string = mkdtempSync(join(tmpdir(), "zerolang-guest-"));
  const codePath: string = join(dir, "code.bin");
  const stdinPath: string = join(dir, "stdin.bin");
  writeFileSync(codePath, req.code);
  writeFileSync(stdinPath, req.stdin);

  const args: string[] = [
    "--code",
    codePath,
    "--stdin",
    stdinPath,
    "--timeout-ms",
    String(req.limits.timeoutMs),
    "--cpu-ms",
    String(req.limits.cpuMs),
    "--rss-bytes",
    String(req.limits.rssBytes),
    "--stdout-cap",
    String(req.limits.stdoutCap),
    "--stderr-cap",
    String(req.limits.stderrCap),
  ];
  if (req.trace) {
    args.push("--trace");
    args.push("--max-steps");
    args.push(String(req.maxSteps));
  }

  const result = spawnSync(binary, args, {
    cwd: dir,
    encoding: "utf8",
    timeout: req.limits.timeoutMs + 10_000,
    maxBuffer: 32 * 1024 * 1024,
    env: {},
  });
  rmSync(dir, { recursive: true, force: true });

  if (result.error !== undefined) {
    return { run: emptyRun(), error: "guest-spawn", detail: binary + " could not be run" };
  }
  const stdout: string = result.stdout ?? "";
  const run: GuestRun | null = parseGuestRun(stdout);
  if (run !== null) return { run, error: "", detail: "" };
  const reported: Failure | null = parseGuestError(stdout);
  if (reported !== null) return { run: emptyRun(), error: reported.error, detail: reported.detail };
  return { run: emptyRun(), error: "guest-nonsense", detail: stdout.slice(0, 400) };
}
