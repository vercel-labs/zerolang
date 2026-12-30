import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { ROOT } from "./harness.ts";

import {
  DEFAULT_LIMITS,
  dumpInputPath,
  guestArguments,
  guestBinaryPath,
  runGuest,
  shouldUseArm64LeafEmu,
  type GuestRequest,
} from "../src/host/guest-exec.ts";

function leaf(code: readonly number[], extra: Partial<GuestRequest> = {}): GuestRequest {
  return {
    code: Uint8Array.from(code),
    stdin: Uint8Array.from([0, 0, 0, 0, 0, 0, 0, 0]),
    limits: DEFAULT_LIMITS,
    trace: false,
    maxSteps: 0,
    unverified: true,
    requireNamespaces: true,
    targetArch: "linux-x86_64",
    ...extra,
  };
}

function runOrSkip(req: GuestRequest): ReturnType<typeof runGuest> | null {
  const reply = runGuest(req);
  if (reply.error === "guest-exec-missing" || reply.error === "windows-not-wsl2" || reply.error === "wsl-not-wsl2") return null;
  return reply;
}

// mov rax, rdi ; ret
const RETURN_RDI = [0x48, 0x89, 0xf8, 0xc3];
// mov rax, rsi ; ret
const RETURN_RSI = [0x48, 0x89, 0xf0, 0xc3];
// mov qword [rdi], 0x2a ; ret
const STORE_42 = [0x48, 0xc7, 0x07, 0x2a, 0x00, 0x00, 0x00, 0xc3];

test("guest arguments carry entry registers, a writable input, and a dump path", () => {
  const args = guestArguments(leaf(RETURN_RDI, { regs: { rdi: "0x2a", rsi: "7" }, rwInput: true, dumpInput: true }), "/tmp/code.bin", "/tmp/x/stdin.bin");
  const regsAt = args.indexOf("--regs");
  assert.ok(regsAt >= 0);
  assert.equal(args[regsAt + 1], "rdi=0x2a,rsi=7");
  assert.ok(args.includes("--rw-input"));
  const dumpAt = args.indexOf("--dump-input");
  assert.ok(dumpAt >= 0);
  assert.equal(args[dumpAt + 1], "/tmp/x/input-after.bin");
  assert.equal(dumpInputPath("/tmp/x/stdin.bin"), "/tmp/x/input-after.bin");

  const plain = guestArguments(leaf(RETURN_RDI), "/tmp/code.bin", "/tmp/x/stdin.bin");
  assert.equal(plain.includes("--regs"), false, "a run that names no registers asks for none");
  assert.equal(plain.includes("--rw-input"), false, "the input stays read-only unless asked");
  assert.equal(plain.includes("--dump-input"), false);
});

test("entry registers enter a routine the one-buffer leaf ABI cannot address", () => {
  const plain = runOrSkip(leaf(RETURN_RDI));
  if (plain === null) return;
  assert.equal(plain.error, "", plain.error);
  assert.equal(plain.run.outcome, "returned");
  assert.ok(Number.parseInt(String(plain.run.result), 16) > 0, "the default leaf enters with rdi at the input buffer");

  const overridden = runOrSkip(leaf(RETURN_RDI, { regs: { rdi: "0x2a" } }));
  if (overridden === null) return;
  assert.equal(overridden.error, "", overridden.error);
  assert.equal(Number.parseInt(String(overridden.run.result), 16), 42);

  const rsi = runOrSkip(leaf(RETURN_RSI, { regs: { rsi: "7" } }));
  if (rsi === null) return;
  assert.equal(rsi.error, "", rsi.error);
  assert.equal(Number.parseInt(String(rsi.run.result), 16), 7);
});

test("entry registers refuse the stack, the instruction pointer, and unknown names", () => {
  const cases: { regs: Record<string, string>; code: string }[] = [
    { regs: { rsp: "0x1" }, code: "reg-not-overridable" },
    { regs: { rip: "0x1" }, code: "reg-not-overridable" },
    { regs: { rbx: "0x1" }, code: "reg-unknown" },
  ];
  for (const one of cases) {
    const reply = runOrSkip(leaf(RETURN_RDI, { regs: one.regs }));
    if (reply === null) return;
    assert.equal(reply.error, one.code, JSON.stringify(one.regs));
  }
});

test("a writable input accepts a store and the dump returns the post image", () => {
  const reply = runOrSkip(leaf(STORE_42, { rwInput: true, dumpInput: true }));
  if (reply === null) return;
  assert.equal(reply.error, "", reply.error);
  assert.equal(reply.run.outcome, "returned");
  assert.ok(reply.inputAfter !== undefined && reply.inputAfter !== null);
  assert.deepEqual(Array.from(reply.inputAfter ?? []), [0x2a, 0, 0, 0, 0, 0, 0, 0]);
});

test("a run that faults keeps its structured verdict even when a dump was requested", () => {
  const reply = runOrSkip(leaf(STORE_42, { dumpInput: true }));
  if (reply === null) return;
  assert.equal(reply.run.outcome, "fault", "the fault is still reported");
  assert.equal(reply.inputAfter ?? null, null, "a run that never returned has no post image");
});

test("dump paths keep the separator of the host run directory", () => {
  assert.equal(dumpInputPath("/tmp/x/stdin.bin"), "/tmp/x/input-after.bin");
  assert.equal(dumpInputPath("C:\\Users\\agent\\run\\stdin.bin"), "C:\\Users\\agent\\run\\input-after.bin");
  assert.equal(dumpInputPath("stdin.bin"), "input-after.bin");
});

test("the built-in AArch64 emulator honors entry regs and rwInput/dumpInput and fails closed on invalid regs or syscalls", () => {
  // ret
  const armRet = [0xc0, 0x03, 0x5f, 0xd6];
  const withRegs = runGuest({
    ...leaf(armRet),
    targetArch: "linux-aarch64",
    unverified: true,
    regs: { x0: "0x2a" },
  });
  assert.equal(withRegs.error, "");
  assert.equal(withRegs.run.outcome, "returned");
  assert.equal(withRegs.run.result, "0x2a");

  // movz w2, #0x42 ; strb w2, [x0] ; ret
  const armStore42 = [0x42, 0x08, 0x80, 0x52, 0x02, 0x00, 0x00, 0x39, 0xc0, 0x03, 0x5f, 0xd6];
  const roFault = runGuest({
    ...leaf(armStore42),
    targetArch: "linux-aarch64",
    unverified: true,
    regs: { x0: "input+0x0" },
  });
  assert.equal(roFault.error, "");
  assert.equal(roFault.run.outcome, "fault");

  const rwDump = runGuest({
    ...leaf(armStore42),
    targetArch: "linux-aarch64",
    unverified: true,
    regs: { x0: "input+0x0" },
    rwInput: true,
    dumpInput: true,
  });
  assert.equal(rwDump.error, "");
  assert.equal(rwDump.run.outcome, "returned");
  assert.ok(rwDump.inputAfter instanceof Uint8Array);
  assert.equal(rwDump.inputAfter?.[0], 0x42);

  // Invalid register name and unsupported syscall mode still fail closed.
  const badReg = runGuest({
    ...leaf(armRet),
    targetArch: "linux-aarch64",
    unverified: true,
    regs: { x30: "1" },
  });
  assert.equal(badReg.error, "bad-entry-reg");

  // Declared leafSyscalls run in the built-in AArch64 emulator while undeclared syscalls trap with seccomp.
  const armClose = [0x28, 0x07, 0x80, 0xd2, 0x01, 0x00, 0x00, 0xd4, 0xc0, 0x03, 0x5f, 0xd6]; // movz x8, #57 (close); svc #0; ret
  const withSyscall = runGuest({
    ...leaf(armClose),
    targetArch: "linux-aarch64",
    unverified: true,
    regs: { x0: "9999" },
    leafSyscalls: ["close"],
  });
  assert.equal(withSyscall.error, "");
  assert.equal(withSyscall.run.outcome, "returned");
  assert.equal(withSyscall.run.resultDec, "-9");

  const withoutSyscall = runGuest({
    ...leaf(armClose),
    targetArch: "linux-aarch64",
    unverified: true,
    regs: { x0: "9999" },
    leafSyscalls: ["getcwd"],
  });
  assert.equal(withoutSyscall.run.outcome, "seccomp");

  // Baseline leaf syscalls (`write`, `read`, `exit_group`, `rt_sigreturn`) stay permitted when extra leafSyscalls are declared.
  const armWriteZero = [0x08, 0x08, 0x80, 0xd2, 0x01, 0x00, 0x00, 0xd4, 0xc0, 0x03, 0x5f, 0xd6]; // movz x8, #64 (write); svc #0; ret
  const baselineKept = runGuest({
    ...leaf(armWriteZero),
    targetArch: "linux-aarch64",
    unverified: true,
    regs: { x0: "1", x1: "input+0", x2: "0" },
    leafSyscalls: ["close"],
  });
  assert.equal(baselineKept.error, "");
  assert.equal(baselineKept.run.outcome, "returned");
  assert.equal(baselineKept.run.resultDec, "0");

  // Post-syscall timeout check: a leaf whose final nanosleep exceeds timeoutMs must report timeout, not returned.
  // movz x8, #101 (nanosleep); svc #0; ret
  const armNanosleep = [0xa8, 0x0c, 0x80, 0xd2, 0x01, 0x00, 0x00, 0xd4, 0xc0, 0x03, 0x5f, 0xd6];
  const ts200ms = new Uint8Array(16);
  new DataView(ts200ms.buffer).setBigUint64(8, 200_000_000n, true); // 200ms
  const sleepTimeout = runGuest({
    ...leaf(armNanosleep),
    stdin: ts200ms,
    limits: { ...DEFAULT_LIMITS, timeoutMs: 25, cpuMs: 25 },
    targetArch: "linux-aarch64",
    unverified: true,
    regs: { x0: "input+0", x1: "0" },
    leafSyscalls: ["nanosleep"],
  });
  assert.equal(sleepTimeout.run.outcome, "timeout");

  // Routing check: on native Linux arm64 with guest-exec installed, v2 case options still
  // route to the built-in AArch64 emulator because the native arm64 C helper refuses --regs.
  assert.equal(shouldUseArm64LeafEmu("linux-aarch64", true, true, { regs: { x0: "1" } }), true);
  assert.equal(shouldUseArm64LeafEmu("linux-aarch64", true, true, { vecs: { v0: "00".repeat(16) } }), true);
  assert.equal(shouldUseArm64LeafEmu("linux-aarch64", true, true, { readVecs: true }), true);
  assert.equal(shouldUseArm64LeafEmu("linux-aarch64", true, true, { rwInput: true }), true);
  assert.equal(shouldUseArm64LeafEmu("linux-aarch64", true, true, { dumpInput: true }), true);
  assert.equal(shouldUseArm64LeafEmu("linux-aarch64", true, true, { vecs: {} }), false);
  assert.equal(shouldUseArm64LeafEmu("linux-aarch64", true, true, {}), false);
  assert.equal(shouldUseArm64LeafEmu("linux-aarch64", false, true, {}), true);
  assert.equal(shouldUseArm64LeafEmu("linux-x86_64", true, true, { regs: { rdi: "1" } }), false);
});

test("the default input stays read-only, so a store faults without the flag", () => {
  const reply = runOrSkip(leaf(STORE_42));
  if (reply === null) return;
  assert.equal(reply.run.outcome, "fault", "the helper must not quietly writable-map the leaf input");
  assert.notEqual(reply.run.signal, null);
});

// movaps xmm0, xmm1 ; ret
const COPY_XMM1 = [0x0f, 0x28, 0xc1, 0xc3];

test("a vector readback as the last argument is a flag, not a missing value", () => {
  const args = guestArguments(leaf(COPY_XMM1, { readVecs: true }), "/tmp/code.bin", "/tmp/x/stdin.bin");
  assert.equal(args[args.length - 1], "--read-vecs");
  const reply = runOrSkip(leaf(COPY_XMM1, { readVecs: true }));
  if (reply === null) return;
  assert.equal(reply.error, "", reply.detail);
  assert.notEqual(reply.run.vectors, undefined);
  assert.equal(reply.run.vectors?.length, 16);
});

test("a readback reports the guest's registers, not the entry table", () => {
  const value = "01000000000000000000000000000000";
  const reply = runOrSkip(leaf(COPY_XMM1, { vecs: { xmm1: value }, readVecs: true }));
  if (reply === null) return;
  assert.equal(reply.error, "", reply.detail);
  assert.equal(reply.run.vectors?.[0], value, "xmm0 is the guest's copy of xmm1");
  assert.equal(reply.run.vectors?.[1], value);
});

test("a readback without entry vectors still reports what the guest left", () => {
  const reply = runOrSkip(leaf(COPY_XMM1, { readVecs: true }));
  if (reply === null) return;
  assert.equal(reply.error, "", reply.detail);
  assert.equal(reply.run.vectors?.length, 16);
  assert.match(reply.run.vectors?.[0] ?? "", /^[0-9a-f]{32}$/);
});

// mov eax, 9 (mmap) with a 4 KiB anonymous mapping requested, then ret.
const MMAP_4K = [
  0xb8, 0x09, 0x00, 0x00, 0x00, 0x31, 0xff, 0xbe, 0x00, 0x10, 0x00, 0x00,
  0xba, 0x03, 0x00, 0x00, 0x00, 0x41, 0xba, 0x22, 0x00, 0x00, 0x00, 0x49,
  0xc7, 0xc0, 0xff, 0xff, 0xff, 0xff, 0x45, 0x31, 0xc9, 0x0f, 0x05, 0xc3,
];

test("a leaf stays sealed unless the case names a syscall it may use", () => {
  const sealed = runOrSkip(leaf(MMAP_4K));
  if (sealed === null) return;
  assert.equal(sealed.run.outcome, "seccomp", "a leaf that names nothing cannot map memory");

  const allowed = runOrSkip(leaf(MMAP_4K, { leafSyscalls: ["mmap"] }));
  if (allowed === null) return;
  assert.equal(allowed.error, "");
  assert.equal(allowed.run.outcome, "returned");
  assert.notEqual(allowed.run.result, "0x0");
});

test("a leaf case cannot declare a syscall outside the set it is allowed", () => {
  const refused = runOrSkip(leaf(MMAP_4K, { leafSyscalls: ["execve"] }));
  if (refused === null) return;
  assert.notEqual(refused.error, "", "the run is refused before the guest starts");
  assert.match(refused.error + refused.detail, /leaf-syscall|execve/);
});

// mov eax, 3 (close) ; mov edi, 1 ; syscall ; ret
const CLOSE_STDOUT = [0xb8, 0x03, 0x00, 0x00, 0x00, 0xbf, 0x01, 0x00, 0x00, 0x00, 0x0f, 0x05, 0xc3];

/* clone(CLONE_VM|CLONE_FS|CLONE_FILES|CLONE_SIGHAND|CLONE_THREAD = 0x10f00, rsp-0x200) ;
 * the child leaves through exit, the parent returns the thread id. A leaf declaring clone is
 * asking for a thread, and the supervisor has to treat the new task as one: the failure this
 * pins is a leaf whose clone was allowed by the filter and killed by the supervisor, which
 * surfaced as a seccomp ending with no syscall named. */
const CLONE_A_THREAD = [
  0x48, 0xc7, 0xc7, 0x00, 0x0f, 0x01, 0x00,
  0x48, 0x89, 0xe6,
  0x48, 0x81, 0xee, 0x00, 0x02, 0x00, 0x00,
  0x31, 0xd2,
  0x45, 0x31, 0xd2,
  0x45, 0x31, 0xc0,
  0xb8, 0x38, 0x00, 0x00, 0x00,
  0x0f, 0x05,
  0x48, 0x85, 0xc0,
  0x74, 0x0a,
  0xc3,
  ...Array.from({ length: 9 }, () => 0x90),
  0xb8, 0x3c, 0x00, 0x00, 0x00,
  0x31, 0xff,
  0x0f, 0x05,
];

// mov eax, 39 (getpid) ; syscall ; ret -- a call a leaf case may not declare.
const CALL_GETPID = [0xb8, 0x27, 0x00, 0x00, 0x00, 0x0f, 0x05, 0xc3];

test("a refused syscall is named in the reply", () => {
  const reply = runOrSkip(leaf(CALL_GETPID, { leafSyscalls: [] }));
  if (reply === null) return;
  assert.equal(reply.run.outcome, "seccomp", "the call is refused");
  const named = reply.run.seccomp?.syscallNr;
  assert.equal(named, 39, "and the reply says which call: " + String(named));
});

/* clone(0x10f00, rsp-0x200) ; the caller then blocks in FUTEX_WAIT for a word nobody wakes, and
 * the thread runs `body`. Two shapes are built from this: the thread calling a syscall the case
 * did not declare, and the thread looping for ever. */
function cloneAndThread(body: readonly number[], caller: readonly number[]): number[] {
  const head = [
    0x48, 0xc7, 0xc7, 0x00, 0x0f, 0x01, 0x00,
    0x48, 0x89, 0xe6,
    0x48, 0x81, 0xee, 0x00, 0x02, 0x00, 0x00,
    0x31, 0xd2,
    0x45, 0x31, 0xd2,
    0x45, 0x31, 0xc0,
    0xb8, 0x38, 0x00, 0x00, 0x00,
    0x0f, 0x05,
    0x48, 0x85, 0xc0,
  ];
  const jump = head.length;
  const target = jump + 2 + caller.length;
  return [...head, 0x74, target - (jump + 2), ...caller, ...body];
}

/* mov qword [rsp], 0 ; mov rdi, rsp ; xor esi, esi ; xor edx, edx ; mov eax, 202 ; syscall ; ret
 * The caller waits on its own stack word, which nobody wakes: it executes nothing while the
 * thread runs, so any step the run reports came from the thread. */
const WAIT_FOREVER = [
  0x48, 0xc7, 0x04, 0x24, 0x00, 0x00, 0x00, 0x00,
  0x48, 0x89, 0xe7,
  0x31, 0xf6,
  0x31, 0xd2,
  0xb8, 0xca, 0x00, 0x00, 0x00,
  0x0f, 0x05,
  0xc3,
];

/* mov rdi, 0x20001ffc ; xor esi, esi ; xor edx, edx ; mov eax, 202 ; syscall ; ret
 * FUTEX_WAIT on the input word, which holds zero, expecting zero: nobody ever wakes it, so a
 * two-call run is ended by its deadline with the first call's value already recorded. That must
 * stay a fault: the flag that says "a call returned" is set by the first call and says nothing
 * about whether the last one answered. */
const FUTEX_WAIT_FOREVER = [
  0x48, 0xc7, 0xc7, 0xfc, 0x1f, 0x00, 0x20,
  0x31, 0xf6,
  0x31, 0xd2,
  0xb8, 0xca, 0x00, 0x00, 0x00,
  0x0f, 0x05,
  0xc3,
];

// mov eax, 39 (getpid) ; syscall -- a call the case does not declare.
const THREAD_CALLS_GETPID = [0xb8, 0x27, 0x00, 0x00, 0x00, 0x0f, 0x05];

test("a syscall a thread is refused is named in the reply", () => {
  const reply = runOrSkip(
    leaf(cloneAndThread(THREAD_CALLS_GETPID, WAIT_FOREVER), {
      leafSyscalls: ["clone", "futex", "exit"],
    }),
  );
  if (reply === null) return;
  assert.equal(reply.run.outcome, "seccomp", "the thread's call is refused");
  assert.equal(reply.run.seccomp?.syscallNr, 39, "and the reply names it: " + String(reply.run.seccomp?.syscallNr));
});

test("a thread's instructions reach the coverage counters", () => {
  /* The thread runs the case's own bytes, so a leaf run has to map its instruction back to an
   * offset in the bundle. When it did not, every thread instruction counted for nothing: coverage
   * showed a run that never left the caller, and the coverage budget went unspent. */
  const reply = runOrSkip(
    leaf(cloneAndThread([0xeb, 0xfe], WAIT_FOREVER), {
      leafSyscalls: ["clone", "futex", "exit"],
      collectCoverage: true,
      maxCoverageSteps: 20,
      limits: { ...DEFAULT_LIMITS, timeoutMs: 800 },
    }),
  );
  if (reply === null) return;
  const cov = reply.run.coverage;
  assert.notEqual(cov, null, "the run reports coverage");
  assert.ok((cov?.steps ?? 0) >= 20, "the thread spent the coverage budget: " + String(cov?.steps));
  assert.equal(cov?.truncated, true, "which is reported rather than hidden");
  /* One entry per instruction offset the run touched, as [offset, count]: the thread's own loop
   * has to appear, at the offset the bundle's image gives it. */
  const pairs = cov?.insns ?? [];
  assert.ok(pairs.length > 1, "instructions are recorded: " + String(pairs.length));
  assert.equal(pairs.every(([offset, count]) => offset >= 0 && count > 0), true, "each with an offset and a count");
});

test("a thread's instructions count against the step budget", () => {
  /* jmp $ in the thread: an endless loop of one instruction. With a trace and a budget of 50,
   * the run must stop at the budget rather than run the caller's deadline out. */
  const reply = runOrSkip(
    leaf(cloneAndThread([0xeb, 0xfe], WAIT_FOREVER), {
      leafSyscalls: ["clone", "futex", "exit"],
      trace: true,
      maxSteps: 50,
    }),
  );
  if (reply === null) return;
  assert.equal(reply.run.outcome, "step-limit", "the budget stops it: " + String(reply.run.outcome));
  assert.equal((reply.run.trace ?? []).length, 50, "and the trace holds the steps it took");
});

test("a leaf that declares clone gets a thread, run after run", () => {
  const first = runOrSkip(leaf(CLONE_A_THREAD, { leafSyscalls: ["clone", "exit"] }));
  if (first === null) return;
  assert.equal(first.run.outcome, "returned", "the caller returns the thread id");
  assert.ok(Number(first.run.result) > 0, "the id is a real thread: " + String(first.run.result));
  /* A thread is a second task the supervisor has to start and reap, so one answer is not
   * evidence: forty runs in a row must all answer the same way. */
  for (let i = 0; i < 40; i++) {
    const again = runOrSkip(leaf(CLONE_A_THREAD, { leafSyscalls: ["clone", "exit"] }));
    if (again === null) return;
    assert.equal(again.run.outcome, "returned", "run " + String(i + 2) + " returned a thread id");
    assert.ok(Number(again.run.result) > 0);
  }
});

test("a two-call run killed in its second call is a fault, not a return", () => {
  const reply = runOrSkip(
    leaf(FUTEX_WAIT_FOREVER, {
      leafSyscalls: ["futex"],
      rwInput: true,
      /* The deadline belongs in limits, beside the other bounds: a timeout on the request itself
       * is not part of the shape and never reached the helper. */
      limits: { ...DEFAULT_LIMITS, timeoutMs: 400 },
      calls: [{}, {}],
    }),
  );
  if (reply === null) return;
  assert.equal(reply.run.outcome, "timeout", "the last call never answered: " + JSON.stringify(reply.run.outcome));
  assert.equal(reply.run.ok, false, "and the run does not report ok");
});

/* inc byte [0x20001ffc] ; cmp byte [0x20001ffc], 1 ; je ret ; mov eax, 231 ; syscall ; ret
 * The first call answers through the stub and the second leaves through exit_group instead. The
 * run therefore has a returned flag from call one and no answer from call two, which is exactly
 * the shape a `--calls` run has when its last call is killed: it must not report a return. */
const RETURN_THEN_EXIT = [
  0x48, 0xfe, 0x04, 0x25, 0xfc, 0x1f, 0x00, 0x20,
  0x80, 0x3c, 0x25, 0xfc, 0x1f, 0x00, 0x20, 0x01,
  0x74, 0x07,
  0xb8, 0xe7, 0x00, 0x00, 0x00,
  0x0f, 0x05,
  0xc3,
];

test("a run whose last call exits instead of returning is not a return", () => {
  const reply = runOrSkip(
    leaf(RETURN_THEN_EXIT, { leafSyscalls: ["exit_group"], rwInput: true, calls: [{}, {}] }),
  );
  if (reply === null) return;
  assert.deepEqual(reply.run.calls, ["0x0"], "only the first call answered");
  assert.equal(reply.run.outcome !== "returned", true, "the second call never returned: " + String(reply.run.outcome));
  assert.equal(reply.run.ok, false, "and the run does not report ok");
});

test("a re-entrant run keeps descriptor state between its calls", () => {
  const once = runOrSkip(leaf(CLOSE_STDOUT, { leafSyscalls: ["close"] }));
  if (once === null) return;
  assert.equal(once.run.result, "0x0", "the first close of the pipe succeeds");

  const twice = runOrSkip(
    leaf(CLOSE_STDOUT, { leafSyscalls: ["close"], calls: [{ rdi: "1" }, { rdi: "1" }] }),
  );
  if (twice === null) return;
  assert.equal(twice.error, "");
  assert.deepEqual(twice.run.calls, ["0x0", "0xfffffffffffffff7"], "the second close sees the descriptor gone");
});


test("the first call runs with the first row's registers, not the last", () => {
  /* Row 0 closes the pipe, row 1 names a descriptor that was never open. A run that let the
   * last row overwrite the first would report the error for both calls. */
  const reply = runOrSkip(
    leaf(CLOSE_STDOUT, { leafSyscalls: ["close"], calls: [{ rdi: "1" }, { rdi: "9999" }] }),
  );
  if (reply === null) return;
  assert.equal(reply.error, "");
  assert.deepEqual(reply.run.calls, ["0x0", "0xfffffffffffffff7"]);
});

test("the AArch64 emulator refuses a multi-call run instead of running one call", () => {
  const reply = runOrSkip(
    leaf(CLOSE_STDOUT, { targetArch: "linux-aarch64", calls: [{ x0: "1" }, { x0: "1" }] }),
  );
  if (reply === null) return;
  assert.equal(reply.error, "case-mode-unsupported");
  assert.match(reply.detail, /multi-call/);
});

test("a later call does not inherit registers the case never named", () => {
  /* The second call names only rdi. If registers carried over, rsi would still hold the first
   * call's value; instead it is the input length, the same default a first call gets. */
  const reply = runOrSkip(
    leaf([0x48, 0x89, 0xf0, 0xc3], { calls: [{ rdi: "1", rsi: "0x1234" }, { rdi: "1" }] }),
  );
  if (reply === null) return;
  assert.equal(reply.error, "");
  assert.deepEqual(reply.run.calls, ["0x1234", "0x8"], "the second call sees the default length, not the first call's value");
});

test("the refusal of multi-call runs on another architecture is not compiled away", () => {
  /* The check that refuses --calls where the entry-register helpers do not exist has to sit
   * outside the positive guard, or it disappears on exactly the architecture it is for. This
   * reads the helper's source because the test host can only run one of the two builds. */
  const source = readFileSync(join(ROOT, "native/guest-exec.c"), "utf8");
  const negative = source.indexOf("#if !GUEST_SUPPORTS_ENTRY_REGS");
  const refusal = source.indexOf('"calls-unsupported"');
  const positive = source.indexOf("#if GUEST_SUPPORTS_ENTRY_REGS", negative + 1);
  assert.ok(negative >= 0 && refusal > negative, "the refusal sits inside the negative guard");
  assert.ok(positive === -1 || refusal < positive, "the refusal is not inside the positive guard");
  const between = source.slice(negative, source.indexOf("#endif", negative));
  assert.match(between, /calls-unsupported/, "the negative guard is the one that holds the refusal");
});

test("the instruction budget counts across every call of a run", () => {
  /* The leaf is four instructions, so a six-instruction budget covers one call and not two. */
  const two = runOrSkip(
    leaf(CLOSE_STDOUT, { leafSyscalls: ["close"], calls: [{ rdi: "1" }, { rdi: "1" }], trace: true, maxSteps: 6 }),
  );
  if (two === null) return;
  assert.equal(two.run.outcome, "step-limit", "the second call spends the same budget as the first");

  const one = runOrSkip(leaf(CLOSE_STDOUT, { leafSyscalls: ["close"], trace: true, maxSteps: 6 }));
  if (one === null) return;
  assert.equal(one.run.outcome, "returned", "a single call fits the same budget");
});

test("coverage counts the instructions of every call", () => {
  const single = runOrSkip(leaf(CLOSE_STDOUT, { leafSyscalls: ["close"], collectCoverage: true }));
  if (single === null) return;
  const oneCall = single.run.coverage?.steps ?? 0;
  assert.equal(oneCall, 4, "the leaf is four instructions");

  const both = runOrSkip(
    leaf(CLOSE_STDOUT, { leafSyscalls: ["close"], calls: [{ rdi: "1" }, { rdi: "1" }], collectCoverage: true }),
  );
  if (both === null) return;
  assert.equal(both.error, "");
  assert.equal(both.run.coverage?.steps, oneCall * 2, "coverage counts both calls, not only the first");
});

test("a traced run single-steps through every call", () => {
  const single = runOrSkip(leaf(CLOSE_STDOUT, { leafSyscalls: ["close"], trace: true, maxSteps: 4096 }));
  if (single === null) return;
  const oneCall = single.run.trace?.length ?? 0;
  assert.equal(oneCall, 4, "the leaf is four instructions");

  const both = runOrSkip(
    leaf(CLOSE_STDOUT, { leafSyscalls: ["close"], calls: [{ rdi: "1" }, { rdi: "1" }], trace: true, maxSteps: 4096 }),
  );
  if (both === null) return;
  assert.equal(both.error, "");
  assert.equal(both.run.trace?.length, oneCall * 2, "both calls are traced, not only the first");
});

/* Attempts to create 128 distinct empty files ("faa".."fhp") in the sandbox root via
 * openat(AT_FDCWD, path, O_CREAT|O_WRONLY, 0600) + close(fd), returning the count created. */
const CREATE_128_EMPTY_FILES = [
  0x48, 0x83, 0xec, 0x10,                         // sub rsp, 16
  0x45, 0x31, 0xc0,                               // xor r8d, r8d
  0x45, 0x31, 0xc9,                               // xor r9d, r9d
  0xc6, 0x04, 0x24, 0x66,                         // mov byte [rsp], 'f'
  0xc6, 0x44, 0x24, 0x03, 0x00,                   // mov byte [rsp+3], 0
  // loop:
  0x44, 0x89, 0xc0,                               // mov eax, r8d
  0xc1, 0xe8, 0x04,                               // shr eax, 4
  0x04, 0x61,                                     // add al, 'a'
  0x88, 0x44, 0x24, 0x01,                         // mov [rsp+1], al
  0x44, 0x89, 0xc0,                               // mov eax, r8d
  0x83, 0xe0, 0x0f,                               // and eax, 0x0f
  0x04, 0x61,                                     // add al, 'a'
  0x88, 0x44, 0x24, 0x02,                         // mov [rsp+2], al
  0x48, 0xc7, 0xc7, 0x9c, 0xff, 0xff, 0xff,       // mov rdi, -100 (AT_FDCWD)
  0x48, 0x89, 0xe6,                               // mov rsi, rsp
  0xba, 0x41, 0x00, 0x00, 0x00,                   // mov edx, 0x41 (O_CREAT|O_WRONLY)
  0x41, 0xba, 0x80, 0x01, 0x00, 0x00,             // mov r10d, 0600
  0xb8, 0x01, 0x01, 0x00, 0x00,                   // mov eax, 257 (SYS_openat)
  0x0f, 0x05,                                     // syscall
  0x48, 0x85, 0xc0,                               // test rax, rax
  0x78, 0x0d,                                     // js +13
  0x48, 0x89, 0xc7,                               // mov rdi, rax
  0xb8, 0x03, 0x00, 0x00, 0x00,                   // mov eax, 3 (SYS_close)
  0x0f, 0x05,                                     // syscall
  0x41, 0xff, 0xc1,                               // inc r9d
  0x41, 0xff, 0xc0,                               // inc r8d
  0x41, 0x81, 0xf8, 0x80, 0x00, 0x00, 0x00,       // cmp r8d, 128
  0x7c, 0xae,                                     // jl loop (-82)
  0x4c, 0x89, 0xc8,                               // mov rax, r9
  0x48, 0x83, 0xc4, 0x10,                         // add rsp, 16
  0xc3,                                           // ret
];

test("sandbox root caps file creation and cleans up completely after openat+close", () => {
  const reply = runOrSkip(leaf(CREATE_128_EMPTY_FILES, { leafSyscalls: ["openat", "close"] }));
  if (reply === null) return;
  assert.equal(reply.error, "");
  assert.equal(reply.run.outcome, "returned");
  const created = Number.parseInt(String(reply.run.result), 16);
  assert.ok(created < 64, `sandbox root must cap empty file creation below 64, got ${String(created)}`);

  if (process.platform !== "linux") return;

  /* Verify root cleanup in an isolated TMPDIR so concurrent guest runs never race, and verify
   * that a host-backed --root directory (without a tmpfs mount) rejects openat(O_CREAT) when
   * Landlock is absent. */
  const privateTmp = mkdtempSync(join(tmpdir(), "zerolang-roottest-"));
  const hostRoot = mkdtempSync(join(tmpdir(), "zerolang-hostroot-"));
  const codeDir = mkdtempSync(join(tmpdir(), "zerolang-code-"));
  try {
    const codePath = join(codeDir, "create.bin");
    writeFileSync(codePath, Uint8Array.from(CREATE_128_EMPTY_FILES));

    const isolated = spawnSync(
      guestBinaryPath(),
      ["--code", codePath, "--allow-syscalls", "openat,close"],
      { encoding: "utf8", timeout: 15_000, env: { ...process.env, TMPDIR: privateTmp } },
    );
    assert.equal(isolated.status, 0, isolated.stdout + isolated.stderr);
    assert.deepEqual(
      readdirSync(privateTmp),
      [],
      "cleanup must remove the sandbox root even when files were created",
    );

    const direct = spawnSync(
      guestBinaryPath(),
      ["--code", codePath, "--root", hostRoot, "--allow-syscalls", "openat,close"],
      { encoding: "utf8", timeout: 15_000 },
    );
    assert.equal(direct.status, 0, direct.stdout + direct.stderr);
    assert.deepEqual(readdirSync(hostRoot), [], "guest must not create files in a host-backed root");
  } finally {
    rmSync(privateTmp, { recursive: true, force: true });
    rmSync(hostRoot, { recursive: true, force: true });
    rmSync(codeDir, { recursive: true, force: true });
  }
});

/* On call 2 (rdi == 2), locates guest_trap_on_return (`cc b8 e7 00`) starting from [rsp],
 * calls mprotect(RWX), and rewrites the bytes after `int3` to loop back to `int3` 70 times
 * before calling exit_group(0). */
const REWRITE_RETURN_STUB = [
  0x48, 0x83, 0xff, 0x02,                         // cmp rdi, 2
  0x74, 0x06,                                     // je +6
  0xb8, 0x11, 0x00, 0x00, 0x00,                   // mov eax, 0x11
  0xc3,                                           // ret
  0x4c, 0x8b, 0x04, 0x24,                         // mov r8, [rsp]
  0xb9, 0x00, 0x01, 0x00, 0x00,                   // mov ecx, 256
  0x41, 0x81, 0x38, 0xcc, 0xb8, 0xe7, 0x00,       // cmp dword [r8], 0x00e7b8cc
  0x74, 0x08,                                     // je +8
  0x49, 0xff, 0xc0,                               // inc r8
  0xff, 0xc9,                                     // dec ecx
  0x75, 0xf0,                                     // jnz -16
  0xc3,                                           // ret
  0x4c, 0x89, 0xc7,                               // mov rdi, r8
  0x48, 0x81, 0xe7, 0x00, 0xf0, 0xff, 0xff,       // and rdi, ~0xfff
  0xbe, 0x00, 0x20, 0x00, 0x00,                   // mov esi, 0x2000
  0xba, 0x07, 0x00, 0x00, 0x00,                   // mov edx, 7
  0xb8, 0x0a, 0x00, 0x00, 0x00,                   // mov eax, 10 (mprotect)
  0x0f, 0x05,                                     // syscall
  0x48, 0xb8, 0xff, 0xc9, 0x75, 0xfb, 0xb8, 0xe7, 0x00, 0x00, // mov rax, 0x0000e7b8fb75c9ff
  0x49, 0x89, 0x40, 0x01,                         // mov [r8 + 1], rax
  0x41, 0xc7, 0x40, 0x08, 0x00, 0x00, 0x0f, 0x05, // mov dword [r8 + 8], 0x050f0000
  0xb9, 0x46, 0x00, 0x00, 0x00,                   // mov ecx, 70
  0x31, 0xff,                                     // xor edi, edi
  0xb8, 0x22, 0x00, 0x00, 0x00,                   // mov eax, 0x22
  0xc3,                                           // ret
];

test("extra return traps from a rewritten return stub fault and never overflow call results", () => {
  const reply = runOrSkip(
    leaf(REWRITE_RETURN_STUB, {
      leafSyscalls: ["mprotect"],
      calls: [{ rdi: "1" }, { rdi: "2" }],
    }),
  );
  if (reply === null) return;
  assert.equal(reply.error, "");
  assert.equal(reply.run.ok, false, "extra return traps must not report a clean return");
  assert.equal(reply.run.outcome, "seccomp", "mprotect(RWX) on the return stub is stopped by the mandatory PROT_EXEC seccomp guard");
  assert.ok((reply.run.calls?.length ?? 0) <= 2, "call results must not exceed the requested call count");
  assert.ok((reply.run.calls?.length ?? 0) <= 64, "call results must never exceed MAX_CALLS");

  const single = runOrSkip(
    leaf(REWRITE_RETURN_STUB, {
      leafSyscalls: ["mprotect"],
      regs: { rdi: "2" },
    }),
  );
  if (single === null) return;
  assert.equal(single.error, "");
  assert.equal(single.run.ok, false, "extra return traps in single-call mode must also fail");
  assert.equal(single.run.outcome, "seccomp");
});

// mov rsi, rdi ; mov eax, 1 ; mov edi, 4 ; mov edx, 4 ; syscall ; ret
const WRITE_FOUR_TO_PIPE = [
  0x48, 0x89, 0xfe, 0xb8, 0x01, 0x00, 0x00, 0x00, 0xbf, 0x04, 0x00, 0x00, 0x00, 0xba, 0x04, 0x00, 0x00, 0x00, 0x0f,
  0x05, 0xc3,
];

test("a case pipe carries bytes in and reports what was written out", () => {
  const reply = runOrSkip(leaf(WRITE_FOUR_TO_PIPE, { leafSyscalls: ["write"], pipeOut: true }));
  if (reply === null) return;
  assert.equal(reply.error, "");
  assert.equal(reply.run.result, "0x4", "four bytes accepted");
  assert.equal(reply.run.pipeOut, "00000000", "the pipe reports what the routine wrote");
});

test("a case's input pipe holds its bytes and then reports end of file", () => {
  const readLeaf = [
    0x48, 0x89, 0xfe, 0xb8, 0x00, 0x00, 0x00, 0x00, 0xbf, 0x03, 0x00, 0x00, 0x00, 0xba, 0x04, 0x00, 0x00, 0x00, 0x0f,
    0x05, 0xc3,
  ];
  const reply = runOrSkip(leaf(readLeaf, { leafSyscalls: ["read"], pipeIn: "deadbeef", rwInput: true }));
  if (reply === null) return;
  assert.equal(reply.run.result, "0x4", "the routine reads what the case put in the pipe");
});

// mov rdx, rsi ; mov rsi, rdi ; mov eax, 1 ; mov edi, 4 ; syscall ; ret -- writes the leaf's own
// input buffer to fd 4, the descriptor a case only has when it asks for an output pipe
const PROBE_FD4 = [
  0x48, 0x89, 0xf2, 0x48, 0x89, 0xfe, 0xb8, 0x01, 0x00, 0x00, 0x00, 0xbf, 0x04, 0x00, 0x00, 0x00,
  0x0f, 0x05, 0xc3,
];

test("a guest has no descriptor but the ones its case was given", () => {
  const bare = runOrSkip(leaf(PROBE_FD4, { leafSyscalls: ["write"] }));
  if (bare === null) return;
  assert.equal(bare.run.result, "0xfffffffffffffff7", "fd 4 is closed when no output pipe was asked for");
  const piped = runOrSkip(leaf(PROBE_FD4, { leafSyscalls: ["write"], pipeOut: true }));
  if (piped === null) return;
  assert.equal(piped.run.result, "0x8", "fd 4 is the case's own pipe when it asks for one");
});

// fcntl(4, F_SETFL, 0) ; spin forever -- the descriptor a guest must never reach
const CLEAR_NOBLOCK_THEN_SPIN = [
  0xb8, 0x48, 0x00, 0x00, 0x00, 0xbf, 0x04, 0x00, 0x00, 0x00, 0xbe, 0x04, 0x00, 0x00, 0x00, 0x31, 0xd2,
  0x0f, 0x05, 0xeb, 0xfe,
];

test("a guest that stalls still meets its deadline, whatever it does to fd 4", () => {
  const started = Date.now();
  const reply = runOrSkip(leaf(CLEAR_NOBLOCK_THEN_SPIN, { leafSyscalls: ["fcntl"], limits: { ...DEFAULT_LIMITS, timeoutMs: 1200 } }));
  if (reply === null) return;
  const elapsed = Date.now() - started;
  assert.equal(reply.error, "");
  assert.notEqual(reply.run.outcome, "returned", "the run did not return on its own");
  assert.ok(elapsed < 5000, `the run took ${String(elapsed)} ms`);
});

// fcntl(1, F_SETFL, 0) ; loop: write(1, input, its length) ; jmp loop -- a guest that clears the
// non-blocking flag on its own output and then floods it
const CLEAR_NOBLOCK_AND_FLOOD = [
  0x49, 0x89, 0xf8, 0x49, 0x89, 0xf1, 0xb8, 0x48, 0x00, 0x00, 0x00, 0xbf, 0x01, 0x00, 0x00, 0x00,
  0xbe, 0x04, 0x00, 0x00, 0x00, 0x31, 0xd2, 0x0f, 0x05,
  0xb8, 0x01, 0x00, 0x00, 0x00, 0xbf, 0x01, 0x00, 0x00, 0x00, 0x4c, 0x89, 0xc6, 0x4c, 0x89, 0xca,
  0x0f, 0x05, 0xeb, 0xec,
];

test("a guest that floods its own output keeps its cap and its deadline", () => {
  const started = Date.now();
  const reply = runOrSkip(leaf(CLEAR_NOBLOCK_AND_FLOOD, { leafSyscalls: ["write", "fcntl"], limits: { ...DEFAULT_LIMITS, timeoutMs: 1200 } }));
  if (reply === null) return;
  const elapsed = Date.now() - started;
  assert.equal(reply.error, "");
  assert.notEqual(reply.run.outcome, "returned", "the run did not return on its own");
  assert.equal(reply.run.stdout.length, 65536 * 2, "the capture stopped at the limit");
  assert.ok(elapsed < 5000, `the run took ${String(elapsed)} ms`);
});
