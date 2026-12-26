/**
 * The host side: `native/guest-exec` and `src/host/*`.
 *
 * Every fixture below is written out by hand as bytes. Nothing in this file assembles,
 * compiles, or generates a program. An assembler may appear only in a separate read-only
 * cross-check of a decoder, and it never produces bytes that a program uses.
 */
import { spawn, spawnSync } from "node:child_process";
import { cpus, tmpdir } from "node:os";
import {
  closeSync,
  existsSync,
  fstatSync,
  mkdirSync,
  mkdtempSync,
  openSync,
  readdirSync,
  readFileSync,
  rmSync,
  statSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { join } from "node:path";
import assert from "node:assert/strict";
import { before, test } from "node:test";

import {
  DEFAULT_LIMITS,
  buildGuest,
  guestArguments,
  guestBinaryPath,
  missingHelperReply,
  resolveHelper,
  runGuest,
} from "../src/host/guest-exec.ts";
import { parseGuestRun, type GuestRun, type TraceStep } from "../src/host/protocol.ts";
import { limitsFor, parseSuite, runSuite } from "../src/host/runner.ts";
import { clampLimits, LIMIT_CEILING } from "../src/host/guest-exec.ts";
import { diffTrace, type PredictedStep } from "../src/host/trace-diff.ts";
import { BIN, ROOT } from "./harness.ts";

/* ---- fixtures, as bytes ---------------------------------------------- */

/** `mov eax, 42`, then `ret`. */
const RET_42: string = "b82a000000c3";
/** `movzx eax, byte [rdi]`, then `ret`. Reads buf[0]. */
const LOAD_FIRST: string = "0fb607c3";
/** `movzx eax, byte [rdi+rsi]`, then `ret`. Reads buf[len], one past the input. */
const LOAD_AT_LEN: string = "0fb60437c3";
/** `movzx eax, byte [rdi+rsi-1]`, then `ret`. Reads buf[len-1], the last input byte. */
const LOAD_LAST: string = "0fb64437ffc3";
/** `int3`. Traps at offset 0. */
const TRAP: string = "cc";
/** `int $3` ; `mov eax, 42` ; `ret`. A two-byte trap, so RIP-1 is not the trap byte. */
const INT3_LONG: string = "cd03b82a000000c3";
/** `icebp` ; `mov eax, 42` ; `ret`. Also a SIGTRAP, from a one-byte opcode. */
const ICEBP: string = "f1b82a000000c3";
/** `66` (operand-size prefix) ; `int3` ; `mov eax, 42` ; `ret`. A prefixed trap is a trap. */
const INT3_PREFIXED: string = "66ccb82a000000c3";
/** `f3` (rep prefix) ; `int3` ; `mov eax, 42` ; `ret`. */
const INT3_REP: string = "f3ccb82a000000c3";
/** `40` (REX prefix) ; `int3` ; `mov eax, 42` ; `ret`. */
const INT3_REX: string = "40ccb82a000000c3";
/** `2e` (CS override) ; `int3` ; `mov eax, 42` ; `ret`. */
const INT3_SEG: string = "2eccb82a000000c3";
/** `66` ; `int $3` ; `mov eax, 42` ; `ret`. */
const INT3_LONG_PREFIXED: string = "66cd03b82a000000c3";
/** `66` ; `mov ax, 42` ; `ret`. A prefix on an ordinary instruction is still a step. */
const MOV_42_PREFIXED: string = "66b82a00c3";
/** `jmp $`. Runs until something outside stops it. */
const SPIN: string = "ebfe";
/** `mov eax, 39`, then `syscall`. getpid, which the filter does not allow. */
const SYSCALL_GETPID: string = "b8270000000f05";
/** `movzx eax,byte [rdi]` ; `test eax,eax` ; `jz +5` ; `mov eax,1` ; `ret`. */
const ZERO_OR_ONE: string = "0fb60785c07405b801000000c3";
/** write(1, "ok\n", 3), then exit_group(3). */
const WRITE_OK_EXIT_3: string = "b801000000bf01000000488d3513000000ba030000000f05b8e7000000bf030000000f056f6b0a";
/** read(0, rsp-16, 16), movzx eax, byte [rsp-16], then ret. Reads stdin through fd 0. */
const READ_STDIN: string = "31c031ff488d7424f0ba100000000f05480fb64424f0c3";
/**
 * `mov eax, 0x50000000` ; `mov rdx, 42` ; `mov [rax+16], rdx` ; `mov dword [rax+8], 1` ;
 * `mov eax, 231` ; `xor edi, edi` ; `syscall`.
 *
 * It writes a result and the returned flag into the page the helper publishes addresses
 * on, then leaves with exit_group(0). On a helper that keeps its verdict in guest-writable
 * memory this reports a clean return of 42 without computing anything; here the write
 * faults, because the page belongs to the helper.
 */
const FORGE_SHARED_PAGE: string = "b80000005048c7c22a00000048895010c7400801000000b8e700000031ff0f05";
/**
 * `mov r8, rdi` ; `mov rsi, r8` ; `mov edx, 160` ; `mov edi, 3` ; `mov eax, 1` ;
 * `syscall` ; `xor eax, eax` ; `ret`.
 *
 * It writes 160 bytes of its input to fd 3, which used to be the fault pipe: a run that
 * could write there could report a fault that never happened. The guest has no fd 3 now.
 */
const FORGE_FAULT_PIPE: string = "4989f84c89c6baa0000000bf03000000b8010000000f0531c0c3";

function bytes(hex: string): Uint8Array {
  const out: Uint8Array = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  return out;
}

function input(text: string): Uint8Array {
  return new TextEncoder().encode(text);
}

type RunOverrides = {
  trace?: boolean;
  maxSteps?: number;
  timeoutMs?: number;
  stdoutCap?: number;
};

function run(codeHex: string, stdin: Uint8Array, overrides?: RunOverrides): GuestRun {
  const limits = {
    ...DEFAULT_LIMITS,
    ...(overrides !== undefined && overrides.timeoutMs !== undefined ? { timeoutMs: overrides.timeoutMs } : {}),
    ...(overrides !== undefined && overrides.stdoutCap !== undefined ? { stdoutCap: overrides.stdoutCap } : {}),
  };
  const reply = runGuest({
    code: bytes(codeHex),
    stdin,
    limits,
    trace: overrides !== undefined && overrides.trace === true,
    maxSteps: overrides !== undefined && overrides.maxSteps !== undefined ? overrides.maxSteps : 4096,
    unverified: true,
    requireNamespaces: true,
  });
  assert.equal(reply.error, "", `guest-exec: ${reply.error} ${reply.detail}`);
  return reply.run;
}

before(() => {
  if (process.cwd() !== ROOT) process.chdir(ROOT);
  const built = buildGuest();
  assert.equal(built.error, "", `building native/guest-exec.c failed: ${built.detail}`);
  assert.equal(guestBinaryPath(), join(ROOT, "dist", "guest-exec"));
});

/* ---- the leaf ABI ---------------------------------------------------- */

test("a leaf returns its result in rax", () => {
  const result = run(RET_42, new Uint8Array(0));
  assert.equal(result.ok, true);
  assert.equal(result.outcome, "returned");
  assert.equal(result.result, "0x2a");
  assert.equal(result.resultDec, "42");
  assert.equal(result.exit, 0);
  assert.equal(result.fault, null);
});

test("the input buffer arrives in rdi with its length in rsi", () => {
  const first = run(LOAD_FIRST, input("abc"));
  assert.equal(first.result, "0x61");
  const bounded = run(LOAD_LAST, input("abc"));
  assert.equal(bounded.result, "0x63", "buf[len-1] is the last input byte");
});

test("stdin is fed to the guest through fd 0", () => {
  const result = run(READ_STDIN, input("abc"));
  assert.equal(result.ok, true);
  assert.equal(result.result, "0x61");
});

test("a guest that writes and exits reports both", () => {
  const result = run(WRITE_OK_EXIT_3, new Uint8Array(0));
  assert.equal(result.outcome, "exited");
  assert.equal(result.exit, 3);
  assert.equal(result.stdout, "6f6b0a");
  assert.equal(result.stdoutTruncated, false);
});

test("stdout is capped and the cap is reported", () => {
  const result = run(WRITE_OK_EXIT_3, new Uint8Array(0), { stdoutCap: 2 });
  assert.equal(result.stdout, "6f6b");
  assert.equal(result.stdoutTruncated, true);
});

/* ---- boundaries: the input guard page -------------------------------- */

test("len = 0: reading buf[0] hits the guard page", () => {
  const result = run(LOAD_FIRST, new Uint8Array(0));
  assert.equal(result.ok, false);
  assert.equal(result.outcome, "fault");
  assert.notEqual(result.fault, null);
  assert.equal(result.fault?.signal, 11, "SIGSEGV");
  assert.equal(result.fault?.offset, 0, "the faulting instruction is the load at offset 0");
  assert.equal(result.fault?.addr, result.addresses.input, "the fault address is the buffer itself");
});

test("len = 4096: the last byte is readable", () => {
  const big: Uint8Array = new Uint8Array(4096);
  for (let i = 0; i < big.length; i++) big[i] = i & 0xff;
  const result = run(LOAD_LAST, big);
  assert.equal(result.ok, true);
  assert.equal(result.result, "0xff");
});

test("len = 4096: one byte past the input hits the guard page", () => {
  const big: Uint8Array = new Uint8Array(4096);
  const result = run(LOAD_AT_LEN, big);
  assert.equal(result.outcome, "fault");
  const base: number = parseInt(result.addresses.input.slice(2), 16);
  assert.equal(parseInt(String(result.fault?.addr), 16), base + 4096);
});

test("an out-of-range read past a short input is a SIGSEGV at buf[len]", () => {
  const result = run(LOAD_AT_LEN, input("abc"));
  assert.equal(result.outcome, "fault");
  assert.equal(result.fault?.signal, 11);
  const base: number = parseInt(result.addresses.input.slice(2), 16);
  assert.equal(parseInt(String(result.fault?.addr), 16), base + 3);
});

/* ---- hostile behavior ------------------------------------------------ */

test("a trap byte is reported as a trap at its own offset", () => {
  const result = run(TRAP, new Uint8Array(0));
  assert.equal(result.outcome, "trap");
  assert.equal(result.fault?.signal, 5, "SIGTRAP");
  assert.equal(result.fault?.offset, 0);
});

test("a spinning guest is killed by the wall-clock watchdog", () => {
  const result = run(SPIN, new Uint8Array(0), { timeoutMs: 150 });
  assert.equal(result.outcome, "timeout");
  assert.equal(result.signalName, "SIGKILL");
});

/** Every guest process whose command line names `ownPath`, by pid, with its state letter.
 * Only a guest whose command line names `ownPath` is counted: another test file runs its
 * own guests in this process's lifetime, so the scan has to stay inside the guests the
 * caller is about. */
function guestProcesses(ownPath: string): Map<string, string> {
  const found: Map<string, string> = new Map();
  for (const name of readdirSync("/proc")) {
    if (!/^[0-9]+$/.test(name)) continue;
    let stat: string;
    try {
      stat = readFileSync("/proc/" + name + "/stat", "utf8");
    } catch {
      continue; // the process went away while this ran
    }
    /* `pid (comm) state ...`: comm sits in parentheses, and may hold spaces. */
    const open: number = stat.indexOf("(");
    const close: number = stat.lastIndexOf(")");
    if (open < 0 || close < 0) continue;
    if (stat.slice(open + 1, close) !== "guest-exec") continue;
    let cmdline: string;
    try {
      cmdline = readFileSync("/proc/" + name + "/cmdline", "utf8");
    } catch {
      continue;
    }
    if (!cmdline.includes(ownPath)) continue;
    found.set(name, stat.slice(close + 2, close + 3));
  }
  return found;
}

/** The pids of guest processes stopped under a tracer, which is state `t`. */
function stoppedGuests(ownPath: string): Set<string> {
  const pids: Set<string> = new Set();
  for (const [pid, state] of guestProcesses(ownPath)) {
    if (state === "t") pids.add(pid);
  }
  return pids;
}

/** Sleep between polls, so a killed guest has time to be gone. */
function pause(ms: number): Promise<void> {
  return new Promise<void>((resolve) => setTimeout(resolve, ms));
}

test("a deadline that expires before the guest's first stop leaves no guest behind", () => {
  /* The deadline can pass before the child raises the stop its tracer waits for, and the
   * helper has to kill and reap it there too: a stopped guest used to outlive the helper.
   * The path needs the child to be slow to reach that stop, so this test loads the host and
   * asks for a 1 ms deadline. On a host fast enough to stop first the check is a no-op. */
  const dir: string = mkdtempSync(join(tmpdir(), "zerolang-deadline-"));
  const codePath: string = join(dir, "leaf.bin");
  writeFileSync(codePath, bytes(RET_42));
  const before: Set<string> = stoppedGuests(codePath);
  const busy: number[] = [];
  for (let i = 0; i < Math.max(2, cpus().length); i++) {
    const child = spawn("sh", ["-c", "while :; do :; done"], { stdio: "ignore" });
    if (child.pid !== undefined) busy.push(child.pid);
  }
  try {
    for (let i = 0; i < 40; i++) {
      spawnSync(guestBinaryPath(), ["--code", codePath, "--timeout-ms", "1"], { encoding: "utf8", timeout: 30_000 });
    }
    const left: string[] = [...stoppedGuests(codePath)].filter((pid: string): boolean => !before.has(pid));
    assert.deepEqual(left, [], "no guest is left stopped under a tracer");
  } finally {
    for (const pid of busy) process.kill(pid, "SIGKILL");
    rmSync(dir, { recursive: true, force: true });
  }
});

test("a guest that outlived its helper is killed with it", async () => {
  /* PTRACE_O_EXITKILL is only set once the child reaches the stop its tracer waits for. A
   * helper killed before that stop (a caller's timeout, a signal, a crash) left the child to
   * carry on into raise(SIGSTOP) with no tracer, stopped forever and invisible to the run
   * that asked for it. The child now asks the kernel to kill it when its parent goes away,
   * so a helper that dies at any point after the fork takes the guest with it. */
  const dir: string = mkdtempSync(join(tmpdir(), "zerolang-orphan-"));
  const codePath: string = join(dir, "leaf.bin");
  writeFileSync(codePath, bytes(RET_42));
  try {
    for (let attempt = 0; attempt < 8; attempt++) {
      const helper = spawn(guestBinaryPath(), ["--code", codePath, "--timeout-ms", "30000"], {
        stdio: "ignore",
      });
      /* Wait for the guest to exist: the helper's own command line names the code file too,
       * so a second process is the child. Kill the helper there, before the child reaches the
       * stop its tracer waits for, which is the moment a caller's timeout or a signal can
       * arrive at. Resuming is not needed: nothing may be left to resume. */
      for (let spin = 0; spin < 2000; spin++) {
        if (guestProcesses(codePath).size >= 2) break;
        if (spin % 500 === 499) await pause(1);
      }
      helper.kill("SIGKILL");
      await pause(20);
    }
    /* Death from the parent's death is not instant, so give the kernel a moment before the
     * scan counts a guest that is on its way out. */
    let left: Map<string, string> = guestProcesses(codePath);
    for (let spin = 0; spin < 100 && left.size > 0; spin++) {
      await pause(10);
      left = guestProcesses(codePath);
    }
    assert.deepEqual([...left.keys()], [], "no guest outlives the helper that ran it");
  } finally {
    /* A leak is the failure this test reports, so it does not leak one itself. */
    for (const pid of guestProcesses(codePath).keys()) {
      try {
        process.kill(Number(pid), "SIGKILL");
      } catch {
        /* already gone */
      }
    }
    rmSync(dir, { recursive: true, force: true });
  }
});

test("a syscall outside the allowlist kills the guest", () => {
  const result = run(SYSCALL_GETPID, new Uint8Array(0));
  assert.equal(result.ok, false);
  assert.equal(result.outcome, "seccomp");
  assert.equal(result.signalName, "SIGSYS");
});

test("a disallowed syscall stops under ptrace without triggering a core dump", () => {
  const traced = run(SYSCALL_GETPID, new Uint8Array(0), { trace: true });
  assert.equal(traced.ok, false);
  assert.equal(traced.outcome, "seccomp");
  assert.equal(traced.signalName, "SIGSYS");
  const helper: string =
    readFileSync(join(ROOT, "native", "guest-exec.c"), "utf8") +
    "\n" +
    readFileSync(join(ROOT, "native", "guest-seccomp-guards.h"), "utf8");
  assert.equal(helper.includes("SECCOMP_RET_TRAP"), true, "the filter traps to ptrace with SIGSYS");
  assert.equal(helper.includes("SECCOMP_RET_KILL_PROCESS"), false, "no direct seccomp kill that enters do_coredump");
  assert.equal(helper.includes("SECCOMP_RET_KILL_THREAD"), false, "no direct seccomp kill that enters do_coredump");
});

test("every run reports its isolation", () => {
  const result = run(RET_42, new Uint8Array(0));
  assert.equal(result.isolation.seccomp, true);
  assert.equal(result.isolation.namespaces, true, "the runner requires namespaces, so they are on");
  assert.equal(result.isolation.required, true, "and it says that they were required");
  /* Two independent ways to keep host files away: an empty root, and a Landlock ruleset
   * that allows no file access at all. A host denies the first when it denies every
   * capability inside a user namespace (Ubuntu 24.04 does), and lacks the second on a
   * kernel built without it; at least one of them has to hold. */
  assert.equal(typeof result.isolation.root, "boolean");
  assert.equal(typeof result.isolation.fs, "boolean");
  assert.equal(result.isolation.root || result.isolation.fs, true, "no host path is reachable");
});

test("a trap the guest raises is a trap, whatever its encoding", () => {
  /* A trap is not a step and not a return: for a two-byte or one-byte trap the byte at
   * RIP-1 does not name it, and it must still be reported rather than swallowed. */
  const long = run(INT3_LONG, new Uint8Array(0));
  assert.equal(long.outcome, "trap");
  assert.equal(long.signalName, "SIGTRAP");
  assert.equal(long.fault?.offset, null, "the instruction start is not known from RIP alone");
  assert.notEqual(long.result, "0x2a", "the guest never got to move 42 into rax");
  const icebp = run(ICEBP, new Uint8Array(0));
  assert.equal(icebp.outcome, "trap");
  assert.equal(icebp.signalName, "SIGTRAP");
});

/* ---- the verdict belongs to the helper ------------------------------- */

test("a guest that writes the helper's page cannot forge a verdict", () => {
  const result = run(FORGE_SHARED_PAGE, new Uint8Array(0));
  assert.equal(result.ok, false, "a forged verdict is not a verdict");
  assert.equal(result.outcome, "fault");
  assert.equal(result.fault?.signal, 11, "SIGSEGV");
  assert.equal(result.fault?.addr, "0x50000010", "the page is read-only before the guest runs");
  assert.equal(result.resultDec, "0", "nothing the guest wrote reached the reply");
  assert.equal(result.signalName, "SIGSEGV");
});

test("a guest that writes fd 3 cannot forge a fault", () => {
  const zeros: Uint8Array = new Uint8Array(160);
  const result = run(FORGE_FAULT_PIPE, zeros);
  assert.equal(result.outcome, "returned", "the guest returned, and that is what the helper saw");
  assert.equal(result.fault, null, "there is no verdict pipe for it to write to");
  assert.equal(result.signal, null);
  assert.equal(result.resultDec, "0");
});

/** Whether this host can deny every file system access without a chroot. */
function landlockAvailable(): boolean {
  return run(RET_42, new Uint8Array(0)).isolation.fs;
}

test("a run whose empty root cannot be entered still reports what happened", (t) => {
  /* A host that denies every capability inside its namespaces cannot chroot. The run has
   * to continue under the file system ruleset and say that the root did not happen. A host
   * with no ruleset either has no boundary left, and that case is the next test. */
  if (!landlockAvailable()) {
    t.skip("this host has no Landlock ruleset, so a run without the root has no boundary");
    return;
  }
  const dir: string = mkdtempSync(join(tmpdir(), "zerolang-noroot-"));
  const codePath: string = join(dir, "leaf.bin");
  writeFileSync(codePath, bytes(RET_42));
  const direct = spawnSync(guestBinaryPath(), ["--code", codePath, "--root", join(dir, "missing")], {
    encoding: "utf8",
    timeout: 30_000,
  });
  rmSync(dir, { recursive: true, force: true });
  const reply = parseGuestRun(direct.stdout ?? "");
  assert.notEqual(reply, null, direct.stdout);
  assert.equal(reply?.outcome, "returned", "the run happened anyway");
  assert.equal(reply?.resultDec, "42");
  assert.equal(reply?.isolation.root, false, "and the reply says the root was not entered");
  assert.equal(reply?.isolation.required, true);
});

test("a host with no file system boundary runs no guest", (t) => {
  /* Neither the root nor the ruleset takes the host paths away, so there is nothing to run
   * the guest inside: the reply is a setup error, not a run whose isolation flags are both
   * false. A host where the ruleset holds cannot reach this state and says so. */
  if (landlockAvailable()) {
    t.skip("this host has a Landlock ruleset, so the root failing still leaves a boundary");
    return;
  }
  const dir: string = mkdtempSync(join(tmpdir(), "zerolang-nofs-"));
  const codePath: string = join(dir, "leaf.bin");
  writeFileSync(codePath, bytes(RET_42));
  const direct = spawnSync(guestBinaryPath(), ["--code", codePath, "--root", join(dir, "missing")], {
    encoding: "utf8",
    timeout: 30_000,
  });
  rmSync(dir, { recursive: true, force: true });
  assert.equal(direct.status, 2, "a setup error, the same status as a missing namespace");
  assert.match(direct.stdout ?? "", /isolation-unavailable/);
  assert.equal(parseGuestRun(direct.stdout ?? ""), null, "no run was reported");
});

test("the host asks the helper for namespaces unless a caller opts out", () => {
  const request = {
    code: bytes(RET_42),
    stdin: new Uint8Array(0),
    limits: DEFAULT_LIMITS,
    trace: false,
    maxSteps: 0,
    unverified: true,
    requireNamespaces: true,
  };
  const required: string[] = guestArguments(request, "code.bin", "stdin.bin");
  assert.equal(required.includes("--require-namespaces"), true);
  assert.equal(required.includes("--allow-no-namespaces"), false);
  const optional: string[] = guestArguments({ ...request, requireNamespaces: false }, "code.bin", "stdin.bin");
  assert.equal(optional.includes("--allow-no-namespaces"), true);
  assert.equal(optional.includes("--require-namespaces"), false);
});

test("a host without namespaces is refused, unless the caller allows it", (t) => {
  /* The only portable way to take namespaces away from the helper is to stand it on the
   * edge of the kernel's nesting limit, so find that edge first. A host with no limit
   * cannot run this test, and says so. */
  const dir: string = mkdtempSync(join(tmpdir(), "zerolang-nested-"));
  const codePath: string = join(dir, "leaf.bin");
  writeFileSync(codePath, bytes(RET_42));
  const nested = (depth: number, extra: readonly string[]) => {
    const argv: string[] = [];
    for (let i = 0; i < depth; i++) argv.push("unshare", "-U", "--map-current-user");
    argv.push(guestBinaryPath(), "--code", codePath, ...extra);
    const result = spawnSync(argv[0] as string, argv.slice(1), { encoding: "utf8", timeout: 30_000 });
    return { status: result.status ?? -1, stdout: result.stdout ?? "", stderr: result.stderr ?? "" };
  };
  let depth: number = -1;
  try {
    for (let k = 0; k <= 40; k++) {
      const probe = nested(k, []);
      if (probe.status === 2 && probe.stdout.indexOf("namespaces-unavailable") >= 0) {
        depth = k;
        break;
      }
      if (probe.status !== 0) break;
    }
    if (depth < 0) {
      t.skip("this host lets the helper nest unprivileged namespaces without limit");
      return;
    }
    const refused = nested(depth, []);
    assert.equal(refused.status, 2, "a required namespace that is missing is a setup error");
    assert.match(refused.stdout, /namespaces-unavailable/);
    const allowed = nested(depth, ["--allow-no-namespaces"]);
    if (allowed.status !== 0) {
      /* The opt-out only covers namespaces. With them gone, the file system ruleset is the
       * one boundary left, and a host without it refuses the run instead of hiding it. */
      assert.equal(allowed.status, 2, allowed.stderr);
      assert.match(allowed.stdout, /isolation-unavailable/);
      return;
    }
    const run0 = parseGuestRun(allowed.stdout);
    assert.notEqual(run0, null, allowed.stdout.slice(0, 200));
    assert.equal(run0?.resultDec, "42", "the run still happens, and is still reported");
    assert.equal(run0?.isolation.namespaces, false);
    assert.equal(run0?.isolation.required, false, "the reply records that namespaces were not required");
    assert.equal(run0?.isolation.fs, true, "the ruleset is the boundary that is left");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

/* ---- traces ---------------------------------------------------------- */

test("a trace is one entry per instruction, and identical between runs", () => {
  const first = run(RET_42, new Uint8Array(0), { trace: true });
  const second = run(RET_42, new Uint8Array(0), { trace: true });
  assert.equal(first.steps, 2, "mov eax,42 then ret");
  assert.deepEqual(first.trace, second.trace, "fixed addresses make a trace reproducible");
  const steps: TraceStep[] = first.trace;
  assert.equal(steps[0]?.offset, 0);
  assert.equal(steps[0]?.rax, "0x0", "the leaf starts with rax cleared");
  assert.equal(steps[1]?.offset, 5);
  assert.equal(steps[1]?.rax, "0x2a");
});

test("a traced run and a plain run agree on the result", () => {
  const plain = run(RET_42, new Uint8Array(0));
  const traced = run(RET_42, new Uint8Array(0), { trace: true, maxSteps: 4096 });
  assert.equal(plain.result, traced.result);
  assert.equal(traced.trace[traced.trace.length - 1]?.rax, plain.result);
});

test("a traced fault reports the same status as a plain run", () => {
  const plain = run(LOAD_AT_LEN, input("abc"));
  const traced = run(LOAD_AT_LEN, input("abc"), { trace: true });
  assert.equal(traced.outcome, plain.outcome);
  assert.equal(traced.exit, plain.exit);
  assert.equal(traced.signalName, plain.signalName);
  assert.equal(traced.fault?.offset, plain.fault?.offset);
});

test("a traced run steps over an allowed syscall instead of calling it a trap", () => {
  /* A single step over a syscall stops with a SIGTRAP whose si_code is TRAP_BRKPT, the same
   * code an int3 raises, so the stop cannot be classified from the signal's info. The
   * instruction that ran says which it is: a syscall is not a trap. */
  const write = run(WRITE_OK_EXIT_3, new Uint8Array(0), { trace: true });
  assert.equal(write.ok, true, JSON.stringify(write.fault));
  assert.equal(write.outcome, "exited");
  assert.equal(write.exit, 3);
  assert.equal(write.stdout, "6f6b0a");
  assert.deepEqual(
    write.trace.map((step: TraceStep): number => step.offset),
    [0, 5, 10, 17, 22, 24, 29, 34],
    "both syscalls are steps, and the run goes on to exit",
  );
  const read = run(READ_STDIN, input("abc"), { trace: true });
  assert.equal(read.outcome, "returned");
  assert.equal(read.result, "0x61");
  assert.deepEqual(
    read.trace.map((step: TraceStep): number => step.offset),
    [0, 2, 4, 9, 14, 16, 22],
  );
});

test("a traced run reports a trap the guest raises, whatever its encoding", () => {
  /* icebp is the hard one: the kernel reports it as TRAP_TRACE, the same code a completed
   * single step carries, so only the opcode at the previous stop tells them apart. */
  for (const [name, codeHex] of [
    ["int3", TRAP],
    ["int $3", INT3_LONG],
    ["icebp", ICEBP],
  ] as const) {
    const result = run(codeHex, new Uint8Array(0), { trace: true });
    assert.equal(result.outcome, "trap", name);
    assert.equal(result.signalName, "SIGTRAP", name);
    assert.notEqual(result.result, "0x2a", name + ": the guest never got to move 42 into rax");
  }
});

test("a traced run reports a trap that carries instruction prefixes", () => {
  /* The CPU ignores legacy and REX prefixes in front of a breakpoint: the trap still
   * happens, and RIP lands past the whole instruction. A classifier that reads the byte at
   * the instruction start as the opcode misses it, takes the stop for a completed step,
   * and lets the guest run on to a successful return. */
  for (const [name, codeHex] of [
    ["66 int3", INT3_PREFIXED],
    ["f3 int3", INT3_REP],
    ["REX int3", INT3_REX],
    ["2e int3", INT3_SEG],
    ["66 int $3", INT3_LONG_PREFIXED],
  ] as const) {
    const plain = run(codeHex, new Uint8Array(0));
    assert.equal(plain.outcome, "trap", name + ": a plain run");
    const traced = run(codeHex, new Uint8Array(0), { trace: true });
    assert.equal(traced.ok, false, name + ": a trap is not a success");
    assert.equal(traced.outcome, "trap", name + ": a traced run");
    assert.equal(traced.signalName, "SIGTRAP", name);
    assert.notEqual(traced.result, "0x2a", name + ": the guest never got to move 42 into rax");
  }
  /* A prefix on an ordinary instruction is not a trap: the traced run returns. */
  const moved = run(MOV_42_PREFIXED, new Uint8Array(0), { trace: true });
  assert.equal(moved.ok, true);
  assert.equal(moved.outcome, "returned");
  assert.equal(moved.result, "0x2a");
});

test("the step limit stops a long run and says so", () => {
  const result = run(RET_42, new Uint8Array(0), { trace: true, maxSteps: 1 });
  assert.equal(result.outcome, "step-limit");
  assert.equal(result.steps, 1);
});

/* ---- predict-before-run ---------------------------------------------- */

test("a correct prediction matches", () => {
  const traced = run(RET_42, new Uint8Array(0), { trace: true });
  const prediction: PredictedStep[] = [
    { offset: 0, rax: "0x0" },
    { offset: 5, rax: "0x2a" },
  ];
  const diff = diffTrace(prediction, traced.trace);
  assert.equal(diff.ok, true);
  assert.equal(diff.steps, 2);
});

test("an off-by-one predicted offset is the first divergence", () => {
  const traced = run(LOAD_LAST, input("abc"), { trace: true });
  const prediction: PredictedStep[] = [{ offset: 0 }, { offset: 6 }];
  const diff = diffTrace(prediction, traced.trace);
  assert.equal(diff.ok, false);
  assert.equal(diff.reason, "offset");
  assert.equal(diff.index, 1);
  assert.equal(diff.predicted, "6");
  assert.equal(diff.actual, "5");
});

test("a flag-clobber prediction is reported as a register delta", () => {
  const traced = run(LOAD_LAST, input("abc"), { trace: true });
  const prediction: PredictedStep[] = [{ offset: 0, rflags: "0x204" }];
  const diff = diffTrace(prediction, traced.trace);
  assert.equal(diff.ok, false);
  assert.equal(diff.reason, "register");
  assert.equal(diff.index, 0);
  assert.equal(diff.field, "rflags");
  assert.equal(diff.predicted, "0x204");
  assert.equal(diff.actual, traced.trace[0]?.rflags);
});

test("a prediction from the other branch diverges at the branch", () => {
  const zero = run(ZERO_OR_ONE, input("\u0000"), { trace: true });
  const nonzero = run(ZERO_OR_ONE, input("a"), { trace: true });
  assert.deepEqual(
    zero.trace.map((step: TraceStep): number => step.offset),
    [0, 3, 5, 12],
    "a zero first byte takes the branch to ret",
  );
  assert.deepEqual(
    nonzero.trace.map((step: TraceStep): number => step.offset),
    [0, 3, 5, 7, 12],
    "a nonzero first byte falls through",
  );
  /* Offsets only: the prediction commits to the path, not to intermediate values. */
  const prediction: PredictedStep[] = zero.trace.map((step: TraceStep): PredictedStep => ({ offset: step.offset }));
  const diff = diffTrace(prediction, nonzero.trace);
  assert.equal(diff.ok, false);
  assert.equal(diff.reason, "offset");
  assert.equal(diff.index, 3);
  assert.equal(diff.predicted, "12");
  assert.equal(diff.actual, "7");
});

test("a prediction that stops early is rejected", () => {
  const traced = run(RET_42, new Uint8Array(0), { trace: true });
  const diff = diffTrace([{ offset: 0 }], traced.trace);
  assert.equal(diff.ok, false);
  assert.equal(diff.reason, "extra");
  assert.equal(diff.index, 1);
});

test("a prediction that runs long is rejected", () => {
  const traced = run(RET_42, new Uint8Array(0), { trace: true });
  const diff = diffTrace([{ offset: 0 }, { offset: 5 }, { offset: 6 }], traced.trace);
  assert.equal(diff.ok, false);
  assert.equal(diff.reason, "missing");
  assert.equal(diff.index, 2);
});

/* ---- literal test suites --------------------------------------------- */

function suiteFor(casesJson: string): { ok: boolean; cases: { name: string; ok: boolean }[] } {
  const parsed = parseSuite(casesJson);
  assert.equal(parsed.error, "", `suite: ${parsed.error} ${parsed.detail}`);
  const report = runSuite(bytes(WRITE_OK_EXIT_3), parsed.suite as { cases: [] }, true);
  assert.equal(report.error, "", `suite run: ${report.error} ${report.detail}`);
  const summary = report.report as { ok: boolean; cases: { name: string; ok: boolean }[] };
  return { ok: summary.ok, cases: summary.cases };
}

test("a literal suite passes on exact stdout and exit status", () => {
  const suite = suiteFor(
    JSON.stringify({
      cases: [{ name: "ok", stdin_hex: "", stdout: "ok\n", exit: 3 }],
    }),
  );
  assert.equal(suite.ok, true);
  assert.deepEqual(suite.cases.map((c) => c.name), ["ok"]);
});

test("a suite fails on a byte of stdout", () => {
  const suite = suiteFor(
    JSON.stringify({
      cases: [{ name: "wrong", stdin_hex: "", stdout: "OK\n", exit: 3 }],
    }),
  );
  assert.equal(suite.ok, false);
  assert.equal(suite.cases[0]?.ok, false);
});

test("a suite fails on the exit status", () => {
  const suite = suiteFor(
    JSON.stringify({
      cases: [{ name: "wrong", stdin_hex: "", stdout: "ok\n", exit: 0 }],
    }),
  );
  assert.equal(suite.ok, false);
});

test("a suite that is not the documented shape is refused", () => {
  const parsed = parseSuite(JSON.stringify({ cases: [{ name: "x", stdin_hex: "zz", stdout: "", exit: 0 }] }));
  assert.equal(parsed.suite, null);
  assert.equal(parsed.error, "suite-invalid");
});

/* ---- helper resolution ----------------------------------------------- */

test("a planted dist/guest-exec in the working directory is never executed", () => {
  const dir: string = mkdtempSync(join(tmpdir(), "zerolang-plant-"));
  mkdirSync(join(dir, "dist"), { recursive: true });
  const marker: string = join(dir, "planted-helper-ran");
  const planted: string = join(dir, "dist", "guest-exec");
  writeFileSync(
    planted,
    "#!/bin/sh\ntouch " + marker + "\nprintf '%s\\n' '{\"ok\":true,\"outcome\":\"returned\",\"result\":\"0xdead\",\"resultDec\":\"57005\",\"exit\":0,\"stdout\":\"\",\"stderr\":\"\",\"stdoutTruncated\":false,\"stderrTruncated\":false,\"signal\":null,\"signalName\":null,\"fault\":null,\"isolation\":{\"seccomp\":true,\"namespaces\":true,\"required\":true},\"addresses\":{\"code\":\"0x0\",\"input\":\"0x0\",\"stackTop\":\"0x0\"},\"steps\":0,\"trace\":[],\"wallUs\":0}'\n",
  );
  /* Not executable: the test is about which path is chosen, and if the resolver ever
   * chose this file the run would fail instead of returning a result. */
  const previous: string = process.cwd();
  process.chdir(dir);
  try {
    assert.notEqual(guestBinaryPath(), planted, "the working directory is not a place to look");
    const reply = runGuest({
      code: bytes(RET_42),
      stdin: new Uint8Array(0),
      limits: DEFAULT_LIMITS,
      trace: false,
      maxSteps: 0,
      unverified: false,
      requireNamespaces: true,
    });
    assert.equal(reply.error, "");
    assert.equal(reply.run.result, "0x2a", "the real helper ran, not the planted one");
    assert.equal(existsSync(marker), false, "the planted helper never ran");
  } finally {
    process.chdir(previous);
    rmSync(dir, { recursive: true, force: true });
  }
});

test("building the helper never goes through a shell", () => {
  const dir: string = mkdtempSync(join(tmpdir(), "zerolang-shell-"));
  const marker: string = join(dir, "shell-ran");
  const fakeSh: string = join(dir, "sh");
  /* Not executable on purpose: if the build went through a shell, it would fail here. */
  writeFileSync(fakeSh, "#!/bin/sh\ntouch " + marker + "\n");
  const previous: string = process.env["PATH"] ?? "";
  process.env["PATH"] = dir + ":" + previous;
  let built;
  try {
    built = buildGuest();
  } finally {
    process.env["PATH"] = previous;
  }
  assert.equal(built.error, "", built.detail);
  assert.equal(existsSync(marker), false, "a shell must never be in the build path");
  rmSync(dir, { recursive: true, force: true });
});

test("a rebuild replaces the helper by rename, never in place", () => {
  const target: string = join(ROOT, "dist", "guest-exec");
  /* The open descriptor holds the old inode for as long as this test runs. Without it the
   * filesystem may hand that inode to the staged build of a rebuild that another test file
   * is running at the same time, and an inode number that comes back is not a file that was
   * written in place. With it the old inode cannot be reused, so the path changing inode is
   * the rename and nothing else. A rebuild that wrote in place still leaves the same inode
   * at the path, and the open descriptor sees it. */
  const held: number = openSync(target, "r");
  const before: number = fstatSync(held).ino;
  try {
    const built = buildGuest();
    assert.equal(built.error, "", built.detail);
    const after = statSync(target);
    /* clang truncates an output file it writes in place, and the kernel refuses to run a file
     * in that state, so a rebuild must publish a new inode instead. */
    assert.notEqual(after.ino, before, "the rebuilt helper arrives under a new inode");
  } finally {
    closeSync(held);
  }
  const staged: string[] = readdirSync(join(ROOT, "dist")).filter(
    (name: string) => name === "guest-exec.build-" + String(process.pid),
  );
  assert.deepEqual(staged, [], "the staged build is renamed into place, never left behind");
});

test("the literal suite runner refuses bytes the verifier rejects", () => {
  const parsed = parseSuite(JSON.stringify({ cases: [{ name: "trap", stdin_hex: "", stdout: "", exit: 0 }] }));
  assert.equal(parsed.error, "");
  const report = runSuite(bytes(TRAP), parsed.suite as { cases: [] });
  assert.equal(report.report, null, "nothing runs without a verdict");
  assert.equal(report.error, "unverified");
});

test("a symlinked helper is not a trusted helper", () => {
  const dir: string = mkdtempSync(join(tmpdir(), "zerolang-link-"));
  const real: string = join(dir, "real-helper");
  const link: string = join(dir, "linked-helper");
  writeFileSync(real, "not a program, only a file that exists\n");
  assert.equal(resolveHelper([real]), real, "a regular file is accepted");
  symlinkSync(real, link);
  assert.equal(resolveHelper([link]), "", "a symlink is not accepted");
  assert.equal(resolveHelper([dir]), "", "a directory is not accepted");
  rmSync(dir, { recursive: true, force: true });
});

test("a missing helper fails closed instead of guessing", () => {
  const empty: string[] = [
    join(tmpdir(), "zerolang-no-helper-a", "guest-exec"),
    join(tmpdir(), "zerolang-no-helper-b", "guest-exec"),
  ];
  assert.equal(resolveHelper(empty), "", "no candidate exists, so none is returned");
  const reply = missingHelperReply(empty);
  assert.equal(reply.error, "guest-exec-missing");
  assert.equal(reply.run.ok, false);
  assert.equal(reply.run.outcome, "setup");
  assert.match(reply.detail, /guest-exec\.c/, "the reply says how to build the helper");
});

/* ---- limits from project data ---------------------------------------- */

test("a test case cannot raise a limit past the host ceiling", () => {
  const huge = limitsFor({ name: "x", stdin_hex: "", stdout: "", exit: 0, limits: { wall_ms: 1e12, rss_bytes: 1e12 } });
  assert.equal(huge.timeoutMs, LIMIT_CEILING.timeoutMs, "wall clock is capped");
  assert.equal(huge.cpuMs, LIMIT_CEILING.cpuMs, "RLIMIT_CPU follows the capped wall clock");
  assert.equal(huge.rssBytes, LIMIT_CEILING.rssBytes, "address space is capped");
});

test("a test case cannot make a limit negative or non-numeric", () => {
  const negative = limitsFor({ name: "x", stdin_hex: "", stdout: "", exit: 0, limits: { wall_ms: -1 } });
  assert.equal(negative.timeoutMs >= 1, true, "a negative wall clock still bounds the run");
  const nan = limitsFor({ name: "x", stdin_hex: "", stdout: "", exit: 0, limits: { wall_ms: Number.NaN } });
  assert.equal(nan.timeoutMs, DEFAULT_LIMITS.timeoutMs, "a non-numeric wall clock falls back to the default");
});

test("a caller-supplied limit is clamped before the helper sees it", () => {
  const reply = runGuest({
    code: bytes(RET_42),
    stdin: new Uint8Array(0),
    limits: { ...DEFAULT_LIMITS, timeoutMs: 1e12, cpuMs: 1e12, rssBytes: 1e12 },
    trace: false,
    maxSteps: 0,
    unverified: false,
    requireNamespaces: true,
  });
  assert.equal(reply.error, "");
  assert.equal(reply.run.limits.timeoutMs, LIMIT_CEILING.timeoutMs, "the helper ran under the ceiling");
  assert.equal(reply.run.limits.cpuMs, LIMIT_CEILING.cpuMs);
  assert.equal(reply.run.limits.rssBytes, LIMIT_CEILING.rssBytes);
});

test("the helper enforces its own ceiling when it is called directly", () => {
  const dir: string = mkdtempSync(join(tmpdir(), "zerolang-direct-"));
  const codePath: string = join(dir, "leaf.bin");
  writeFileSync(codePath, bytes(RET_42));
  const direct = spawnSync(
    guestBinaryPath(),
    ["--code", codePath, "--timeout-ms", "999999999", "--cpu-ms", "999999999", "--rss-bytes", "999999999999"],
    { encoding: "utf8", timeout: 30_000 },
  );
  rmSync(dir, { recursive: true, force: true });
  const run0 = parseGuestRun(direct.stdout ?? "");
  assert.notEqual(run0, null);
  assert.equal(run0?.limits.timeoutMs, 300_000, "300 s is the helper's own maximum");
  assert.equal(run0?.limits.cpuMs, 300_000);
  assert.equal(run0?.limits.rssBytes, 1024 * 1024 * 1024);
});

/* ---- the command line ------------------------------------------------ */

function cli(prefix: readonly string[], args: readonly string[]) {
  const result = spawnSync(prefix[0] as string, [...prefix.slice(1), ...args], {
    cwd: ROOT,
    encoding: "utf8",
    timeout: 60_000,
  });
  return { status: result.status ?? -1, stdout: result.stdout ?? "", stderr: result.stderr ?? "" };
}

test("run-leaf prints one JSON verdict on the command line", () => {
  const dir = mkdtempSync(join(tmpdir(), "zerolang-cli-"));
  const codePath = join(dir, "leaf.bin");
  writeFileSync(codePath, bytes(RET_42));
  const result = cli([process.execPath, "src/index.ts"], ["run-leaf", "--code", codePath]);
  rmSync(dir, { recursive: true, force: true });
  assert.equal(result.status, 0, result.stderr);
  assert.equal(result.stdout.trimEnd().includes("\n"), false, "one line of JSON");
  const run0 = parseGuestRun(result.stdout);
  assert.notEqual(run0, null);
  assert.equal(run0?.result, "0x2a");
});

test("run-leaf refuses bytes the verifier rejects", () => {
  const dir: string = mkdtempSync(join(tmpdir(), "zerolang-cli-"));
  const codePath: string = join(dir, "leaf.bin");
  writeFileSync(codePath, bytes(TRAP));
  const result = cli([process.execPath, "src/index.ts"], ["run-leaf", "--code", codePath]);
  rmSync(dir, { recursive: true, force: true });
  assert.equal(result.status, 1, "a refusal is still a verdict");
  const report = JSON.parse(result.stdout) as { ok: boolean; error: string; code: string };
  assert.equal(report.ok, false);
  assert.equal(report.error, "unverified");
  assert.equal(report.code, "opcode-not-allowed");
});

test("run-leaf runs a leaf the verifier accepts, and records that it was verified", () => {
  const dir: string = mkdtempSync(join(tmpdir(), "zerolang-cli-"));
  const codePath: string = join(dir, "leaf.bin");
  writeFileSync(codePath, bytes("31c0c3"));
  const result = cli([process.execPath, "src/index.ts"], ["run-leaf", "--code", codePath]);
  rmSync(dir, { recursive: true, force: true });
  assert.equal(result.status, 0, result.stderr);
  const run0 = parseGuestRun(result.stdout);
  assert.equal(run0?.result, "0x0");
  assert.equal((JSON.parse(result.stdout) as { verified: boolean }).verified, true);
});

test("run-leaf records whether it required namespaces", () => {
  const dir = mkdtempSync(join(tmpdir(), "zerolang-cli-"));
  const codePath = join(dir, "leaf.bin");
  writeFileSync(codePath, bytes("31c0c3"));
  const required = cli([process.execPath, "src/index.ts"], ["run-leaf", "--code", codePath]);
  const optional = cli([process.execPath, "src/index.ts"], ["run-leaf", "--code", codePath, "--allow-no-namespaces"]);
  rmSync(dir, { recursive: true, force: true });
  assert.equal(required.status, 0, required.stderr);
  assert.equal(optional.status, 0, optional.stderr);
  const on = parseGuestRun(required.stdout);
  const off = parseGuestRun(optional.stdout);
  assert.equal(on?.isolation.required, true, "the default is to require them");
  assert.equal(on?.isolation.namespaces, true);
  assert.equal(off?.isolation.required, false, "the opt-out is recorded, not silent");
  assert.equal(off?.isolation.namespaces, true);
});

test("run-leaf --unverified runs rejected bytes and records that it did", () => {
  const dir: string = mkdtempSync(join(tmpdir(), "zerolang-cli-"));
  const codePath: string = join(dir, "leaf.bin");
  writeFileSync(codePath, bytes(TRAP));
  const result = cli([process.execPath, "src/index.ts"], ["run-leaf", "--code", codePath, "--unverified"]);
  rmSync(dir, { recursive: true, force: true });
  assert.equal(result.status, 1, "a trap is a failed run");
  const run0 = parseGuestRun(result.stdout);
  assert.equal(run0?.outcome, "trap");
  assert.equal((JSON.parse(result.stdout) as { verified: boolean }).verified, false);
});

test("a usage error is one JSON line on stderr", () => {
  const result = cli([process.execPath, "src/index.ts"], ["run-leaf", "--code"]);
  assert.equal(result.status, 2);
  assert.equal(result.stdout, "");
  const lines = result.stderr.trimEnd().split("\n");
  assert.equal(lines.length, 1, "one JSON line, like every other refusal");
  const error = JSON.parse(lines[0] as string) as { ok: boolean; error: string; usage: string[] };
  assert.equal(error.ok, false);
  assert.equal(error.error, "usage");
  assert.equal(Array.isArray(error.usage), true);
});

test("trace-leaf rejects a bad prediction file", () => {
  const dir = mkdtempSync(join(tmpdir(), "zerolang-cli-"));
  const codePath = join(dir, "leaf.bin");
  const predictPath = join(dir, "prediction.json");
  writeFileSync(codePath, bytes(RET_42));
  writeFileSync(predictPath, "not json");
  const result = cli([process.execPath, "src/index.ts"], [
    "trace-leaf",
    "--code",
    codePath,
    "--predict",
    predictPath,
  ]);
  rmSync(dir, { recursive: true, force: true });
  assert.equal(result.status, 2);
  assert.match(result.stderr, /predict-invalid/);
});

test(
  "the shipped binary and the Node build print the same verdict",
  { skip: BIN === "" ? "run pnpm run test:strict to compare the shipped binary" : false },
  () => {
  const dir = mkdtempSync(join(tmpdir(), "zerolang-parity-"));
  const codePath = join(dir, "leaf.bin");
  writeFileSync(codePath, bytes(ZERO_OR_ONE));
  const args = ["trace-leaf", "--code", codePath, "--stdin-hex", "61"];
    const node = cli([process.execPath, "src/index.ts"], args);
    const shipped = cli([BIN], args);
    rmSync(dir, { recursive: true, force: true });
    assert.equal(node.status, shipped.status);
    assert.equal(node.stdout, shipped.stdout, "identical bytes, not just an equal object");
  },
);
