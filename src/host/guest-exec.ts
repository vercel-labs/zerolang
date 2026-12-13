/**
 * Running `guest-exec`, the isolation helper in `native/`.
 *
 * The helper is a separate program because seccomp-bpf, ptrace, and namespaces are
 * kernel interfaces, and the evaluator is TypeScript that ships as a native binary. The
 * helper maps and calls the bytes. It never reads, writes, or rewrites an instruction.
 *
 * The helper lives next to the evaluator it belongs to. It is looked up at
 * `dist/guest-exec` under the working directory (the repository layout, and what the
 * test suite uses) and then next to the running executable (the installed layout). The
 * order is fixed, so the Node build and the shipped binary resolve the same file.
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

export function guestBinaryPath(): string {
  const beside: string = join(dirname(process.execPath), "guest-exec");
  const repo: string = join(process.cwd(), "dist", "guest-exec");
  if (existsSync(repo)) return repo;
  if (existsSync(beside)) return beside;
  return repo;
}

export function guestBinaryExists(): boolean {
  return existsSync(guestBinaryPath());
}

/** Compile the helper from `native/guest-exec.c`. This builds the isolation helper,
 * never the bytes of a leaf. */
export function buildGuest(): Failure {
  const result = spawnSync("sh", ["-c", GUEST_BUILD_COMMAND], {
    cwd: process.cwd(),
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
export function runGuest(req: GuestRequest): RunReply {
  const binary: string = guestBinaryPath();
  if (!existsSync(binary)) {
    return {
      run: emptyRun(),
      error: "guest-exec-missing",
      detail: binary + " (build it with: " + GUEST_BUILD_COMMAND + ")",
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
