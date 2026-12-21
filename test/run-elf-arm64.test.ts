/**
 * Native Linux aarch64 (arm64) execution in `guest-exec` and `zero run-elf`.
 *
 * Exercises static EM_AARCH64 ELF64 loading, syscall filtering, isolation boundaries
 * (`--fixture-dir`, `--output-dir`, namespaces, seccomp), fault triage and crash-to-hex-line
 * `--source` mapping, hardware breakpoints/watchpoints, and raw leaf tracing.
 *
 * Skips cleanly on non-Linux or non-arm64 hosts.
 */
import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { after, before, test } from "node:test";

import { triageRun, type FaultTriage } from "../src/host/fault-class.ts";
import {
  DEFAULT_LIMITS,
  buildGuest,
  guestArguments,
  guestBinaryPath,
  runElf,
  runGuest,
  type ElfRequest,
} from "../src/host/guest-exec.ts";
import type { GuestRun } from "../src/host/protocol.ts";
import {
  CODE_OFFSET,
  CODE_VA,
  COUNT_NEWLINES_LEAF,
  DATA_VA,
  HELLO_CODE,
  HELLO_MESSAGE,
  WRAPPED_COUNT,
  WRAPPED_LENGTH,
  WRAPPED_WRITE,
  arm64Elf,
  bytesHex,
  hexBytes,
} from "./emu/arm64-fixture.ts";
import { ROOT, runCli } from "./harness.ts";

const NATIVE_ARM64_LINUX: boolean = process.platform === "linux" && process.arch === "arm64";
const SKIP_REASON: string = "native Linux arm64 guest tests require linux/arm64";

function arm64Test(name: string, fn: () => void): void {
  if (!NATIVE_ARM64_LINUX) test(name, { skip: SKIP_REASON }, fn);
  else test(name, fn);
}

/* ---- hand-written AArch64 static ELF code sequences ---------------------- */

/** `mov x0, #42` ; `mov x8, #94 (exit_group)` ; `svc #0` */
const EXIT_42: string = "400580d2 c80b80d2 010000d4";

/** `write(1, 0x402000, 3)` ; `exit_group(0)` */
const WRITE_DATA: string =
  "200080d2 010084d2 0108a0f2 620080d2 080880d2 010000d4 000080d2 c80b80d2 010000d4";

/** `ldr x0, [sp]` (argc) ; `mov x8, #94` ; `svc #0` */
const EXIT_ARGC: string = "e00340f9 c80b80d2 010000d4";

/** `sub sp, sp, #16` ; `read(0, sp, 1)` ; `ldrb w0, [sp]` ; `exit_group(w0)` */
const READ_STDIN_EXIT: string =
  "ff4300d1 000080d2 e1030091 220080d2 e80780d2 010000d4 e0034039 c80b80d2 010000d4";

/** `openat(AT_FDCWD=-100, argv[1], O_RDONLY=0, 0)` ; `exit_group(fd)` */
const OPEN_ARGV1_RDONLY: string =
  "600c8092 e10b40f9 020080d2 030080d2 080780d2 010000d4 c80b80d2 010000d4";

/** `openat(AT_FDCWD=-100, argv[1], O_WRONLY=1, 0)` ; `exit_group(fd)` */
const OPEN_ARGV1_WRONLY: string =
  "600c8092 e10b40f9 220080d2 030080d2 080780d2 010000d4 c80b80d2 010000d4";

/** `openat(-100, argv[1], O_WRONLY|O_CREAT|O_TRUNC=0x241, 0644)` ; `write(fd, 0x402000, 3)` ; `close(fd)` ; `exit_group(0)` */
const CREATE_WRITE_ARGV1: string =
  "600c8092 e10b40f9 224880d2 833480d2 080780d2 010000d4 e90300aa " +
  "010084d2 0108a0f2 620080d2 080880d2 010000d4 e00309aa 280780d2 010000d4 000080d2 c80b80d2 010000d4";

/** `getpid()` (`x8=172`) ; `exit_group(0)` */
const GETPID: string = "881580d2 010000d4 000080d2 c80b80d2 010000d4";

/** `mov x0, #0` ; `ldr x0, [x0]` — faults with SIGSEGV (`null-near-deref`) at code offset 4 */
const READ_NULL: string = "000080d2 000040f9";

/** `movz x0, #0x1000` ; `movk x0, #0x40, lsl #16` ; `str w0, [x0]` — faults (`code-write-wx`) at code offset 8 */
const WRITE_CODE: string = "000082d2 0008a0f2 000000b9";

/** `movz x9, #0x1, lsl #16` (64 KiB) ; `sub sp, sp, x9` ; `str xzr, [sp]` — hits `stack-guard` at code offset 8 */
const HIT_STACK_GUARD: string = "2900a0d2 ff6329cb ff0300f9";

/** `sub sp, sp, #8` ; `ldr x0, [sp]` — faults with SIGBUS (SP alignment) at code offset 4 */
const UNALIGNED_SP: string = "ff2300d1 e00340f9";

/** `nop` ; `udf #0` — faults with SIGILL at code offset 4 */
const ILLEGAL_UDF: string = "1f2003d5 00000000";

/** `nop` ; `brk #0` — stops as `trap` (SIGTRAP) at code offset 4 */
const TRAP_BRK: string = "1f2003d5 000020d4";

/** Writes `w1 = 3, 2, 1` to `[0x402000]` in a 3-iteration loop (store at code offset 0x0c), then exits 0. */
const LOOP_3_WRITES: string =
  "000084d2 0008a0f2 610080d2 010000b9 210400f1 c1ffff54 000080d2 c80b80d2 010000d4";

/** 8-byte store `str x1, [x0]` at `[0x402000]` (offset 0x0c) overlapping `[0x402004, 0x402008)`, then exits 0. */
const OVERLAP_STORE_8B: string =
  "000084d2 0008a0f2 a10a80d2 010000f9 000080d2 c80b80d2 010000d4";

let scratch: string = "";

function request(elf: Uint8Array, overrides?: Partial<ElfRequest>): ElfRequest {
  return {
    elf,
    argv: [],
    stdin: new Uint8Array(0),
    fixtureDir: null,
    outputDir: null,
    allowSyscalls: "elf-static",
    limits: DEFAULT_LIMITS,
    maxCode: 16 * 1024 * 1024,
    maxInput: 1024 * 1024,
    stackBytes: 64 * 1024,
    requireNamespaces: true,
    ...overrides,
  };
}

function run(image: Uint8Array, overrides?: Partial<ElfRequest>): GuestRun & FaultTriage {
  const reply = runElf(request(image, overrides));
  assert.equal(reply.error, "", `guest-exec --elf: ${reply.error} ${reply.detail}`);
  return { ...reply.run, ...triageRun(reply.run) };
}

function writeAnnotatedSource(name: string, image: Uint8Array, annotations: Record<number, string>): string {
  const lines: string[] = [];
  for (let offset = 0; offset < image.length; offset += 16) {
    const bytes: string[] = [];
    for (let i = offset; i < Math.min(offset + 16, image.length); i++) {
      bytes.push((image[i] as number).toString(16).padStart(2, "0"));
    }
    const note: string = annotations[offset] ?? "";
    lines.push(bytes.join(" ") + note);
  }
  const path: string = join(scratch, name);
  writeFileSync(path, lines.join("\n") + "\n");
  return path;
}

if (NATIVE_ARM64_LINUX) {
  before(() => {
    if (process.cwd() !== ROOT) process.chdir(ROOT);
    const built = buildGuest();
    assert.equal(built.error, "", `building native/guest-exec.c failed: ${built.detail}`);
    assert.equal(guestBinaryPath(), join(ROOT, "dist", "guest-exec"));
    scratch = mkdtempSync(join(tmpdir(), "zerolang-arm64-elf-"));
  });

  after(() => {
    if (scratch !== "") rmSync(scratch, { recursive: true, force: true });
  });
}

/* ---- loading, execution, I/O, and isolation ------------------------------ */

arm64Test("arm64 guest-exec runs static EM_AARCH64 ELFs and reports exit status and stdout", () => {
  const exited = run(arm64Elf({ codeHex: EXIT_42 }));
  assert.equal(exited.mode, "elf");
  assert.equal(exited.ok, true);
  assert.equal(exited.outcome, "exited");
  assert.equal(exited.exit, 42);
  assert.equal(exited.fault, null);

  const hello = run(arm64Elf({ codeHex: HELLO_CODE, dataHex: bytesHex(new TextEncoder().encode(HELLO_MESSAGE)) }));
  assert.equal(hello.outcome, "exited");
  assert.equal(hello.exit, 0);
  assert.equal(hello.stdout, bytesHex(new TextEncoder().encode(HELLO_MESSAGE)));

  /* Wrapped arm64 leaves execute natively with identical exit statuses. */
  assert.equal(run(arm64Elf({ codeHex: WRAPPED_LENGTH.codeHex, dataHex: WRAPPED_LENGTH.dataHex })).exit, 10);
  assert.equal(run(arm64Elf({ codeHex: WRAPPED_COUNT.codeHex, dataHex: WRAPPED_COUNT.dataHex })).exit, 3);
  assert.equal(
    run(arm64Elf({ codeHex: WRAPPED_WRITE.codeHex, dataHex: WRAPPED_WRITE.dataHex, dataWrite: true })).exit,
    5,
  );
});

arm64Test("arm64 guest-exec maps PT_LOAD segments at exact VAs and preserves binary stdout", () => {
  const result = run(arm64Elf({ codeHex: WRITE_DATA, dataHex: "00 80 ff" }));
  assert.equal(result.outcome, "exited");
  assert.equal(result.exit, 0);
  assert.equal(result.stdout, "0080ff");
  const at = (va: number) => result.regions.find((r) => parseInt(r.base, 16) === va);
  assert.equal(at(CODE_VA)?.name, "text");
  assert.equal(at(CODE_VA)?.perms, "rx");
  assert.equal(at(DATA_VA)?.perms, "r");
  assert.equal(result.entry, "0x" + CODE_VA.toString(16));
});

arm64Test("arm64 guest-exec passes --argv and --stdin to the static ELF", () => {
  const argcRun = run(arm64Elf({ codeHex: EXIT_ARGC }), { argv: ["one", "two", "three"] });
  assert.equal(argcRun.outcome, "exited");
  assert.equal(argcRun.exit, 4);
  assert.deepEqual(argcRun.argv, ["image", "one", "two", "three"]);

  const stdinRun = run(arm64Elf({ codeHex: READ_STDIN_EXIT }), { stdin: new TextEncoder().encode("Z") });
  assert.equal(stdinRun.outcome, "exited");
  assert.equal(stdinRun.exit, 90);
});

arm64Test("arm64 guest-exec enforces --fixture-dir read-only and --output-dir read-write boundaries", () => {
  const fixture: string = join(scratch, "fixtures");
  const output: string = join(scratch, "output");
  mkdirSync(fixture, { recursive: true });
  mkdirSync(output, { recursive: true });
  writeFileSync(join(fixture, "in.txt"), "fixture\n");

  const probe = run(arm64Elf({ codeHex: EXIT_42 }), { fixtureDir: fixture, outputDir: output });
  const fixPath: string = probe.fixture?.path ?? "";
  const outPath: string = probe.output?.path ?? "";
  assert.ok(fixPath.length > 0);
  assert.ok(outPath.length > 0);

  const opened = run(arm64Elf({ codeHex: OPEN_ARGV1_RDONLY }), { argv: [fixPath + "/in.txt"], fixtureDir: fixture });
  assert.equal(opened.outcome, "exited");
  assert.equal(opened.exit, 3);

  const deniedWrite = run(arm64Elf({ codeHex: OPEN_ARGV1_WRONLY }), { argv: [fixPath + "/in.txt"], fixtureDir: fixture });
  assert.equal(deniedWrite.outcome, "exited");
  assert.notEqual(deniedWrite.exit, 3);

  const deniedEtc = run(arm64Elf({ codeHex: OPEN_ARGV1_RDONLY }), { argv: ["/etc/passwd"], fixtureDir: fixture });
  assert.equal(deniedEtc.outcome, "exited");
  assert.notEqual(deniedEtc.exit, 3);

  const created = run(arm64Elf({ codeHex: CREATE_WRITE_ARGV1, dataHex: "6f 6b 0a" }), {
    argv: [outPath + "/out.txt"],
    outputDir: output,
  });
  assert.equal(created.outcome, "exited");
  assert.equal(created.exit, 0);
  assert.equal(readFileSync(join(output, "out.txt"), "utf8"), "ok\n");
});

arm64Test("arm64 guest-exec enforces seccomp-bpf allowlist and refuses wrong ELF machine", () => {
  const refused = run(arm64Elf({ codeHex: GETPID }));
  assert.equal(refused.outcome, "seccomp");
  assert.equal(refused.signalName, "SIGSYS");

  const allowed = run(arm64Elf({ codeHex: GETPID }), { allowSyscalls: "getpid,exit_group" });
  assert.equal(allowed.outcome, "exited");
  assert.equal(allowed.exit, 0);

  const badSyscall = runElf(request(arm64Elf({ codeHex: EXIT_42 }), { allowSyscalls: "read,teleport" }));
  assert.equal(badSyscall.error, "unknown-syscall");

  /* An x86-64 ELF (e_machine = 62) must be refused on arm64 before execution. */
  const x64Machine = new Uint8Array(arm64Elf({ codeHex: EXIT_42 }));
  x64Machine[18] = 62;
  x64Machine[19] = 0;
  const wrongArch = runElf(request(x64Machine));
  assert.equal(wrongArch.error, "elf-machine");
});

/* ---- crash triage and crash-to-hex-line mapping -------------------------- */

arm64Test("arm64 faults classify null-near-deref, code-write-wx, stack-guard-overflow, SIGBUS, SIGILL, and trap", () => {
  const nullDeref = run(arm64Elf({ codeHex: READ_NULL }));
  assert.equal(nullDeref.outcome, "fault");
  assert.equal(nullDeref.signalName, "SIGSEGV");
  assert.equal(nullDeref.faultClass, "null-near-deref");
  assert.equal(nullDeref.fault?.rip, "0x401004");
  assert.equal(nullDeref.fault?.addr, "0x0");
  assert.equal(nullDeref.fault?.stackDump.length, 128);
  assert.equal(nullDeref.fault?.stackDumpBase, nullDeref.fault?.registers.sp);

  const codeWrite = run(arm64Elf({ codeHex: WRITE_CODE }));
  assert.equal(codeWrite.outcome, "fault");
  assert.equal(codeWrite.faultClass, "code-write-wx");
  assert.equal(codeWrite.faultRegion?.name, "text");
  assert.equal(codeWrite.fault?.rip, "0x401008");

  const guard = run(arm64Elf({ codeHex: HIT_STACK_GUARD }));
  assert.equal(guard.outcome, "fault");
  assert.equal(guard.faultClass, "stack-guard-overflow");
  assert.equal(guard.faultRegion?.name, "stack-guard");
  assert.equal(guard.fault?.rip, "0x401008");

  const bus = run(arm64Elf({ codeHex: UNALIGNED_SP }));
  assert.equal(bus.outcome, "fault");
  assert.equal(bus.signalName, "SIGBUS");
  assert.equal(bus.fault?.rip, "0x401004");

  const ill = run(arm64Elf({ codeHex: ILLEGAL_UDF }));
  assert.equal(ill.outcome, "fault");
  assert.equal(ill.signalName, "SIGILL");
  assert.equal(ill.faultClass, null);
  assert.equal(ill.fault?.rip, "0x401004");

  const trap = run(arm64Elf({ codeHex: TRAP_BRK }));
  assert.equal(trap.outcome, "trap");
  assert.equal(trap.signalName, "SIGTRAP");
  assert.equal(trap.fault?.rip, "0x401004");
});

arm64Test("zero run-elf --source maps arm64 crashes and traps to exact hex source lines", () => {
  const cases: Array<{ name: string; codeHex: string; expectedOutcome: string; expectedOffset: number; comment: string }> = [
    { name: "null", codeHex: READ_NULL, expectedOutcome: "fault", expectedOffset: CODE_OFFSET + 4, comment: "deref null" },
    { name: "wx", codeHex: WRITE_CODE, expectedOutcome: "fault", expectedOffset: CODE_OFFSET + 8, comment: "write text" },
    { name: "guard", codeHex: HIT_STACK_GUARD, expectedOutcome: "fault", expectedOffset: CODE_OFFSET + 8, comment: "hit stack guard" },
    { name: "bus", codeHex: UNALIGNED_SP, expectedOutcome: "fault", expectedOffset: CODE_OFFSET + 4, comment: "unaligned sp" },
    { name: "ill", codeHex: ILLEGAL_UDF, expectedOutcome: "fault", expectedOffset: CODE_OFFSET + 4, comment: "illegal udf" },
    { name: "brk", codeHex: TRAP_BRK, expectedOutcome: "trap", expectedOffset: CODE_OFFSET + 4, comment: "brk trap" },
  ];

  for (const item of cases) {
    const image: Uint8Array = arm64Elf({ codeHex: item.codeHex });
    const elfPath: string = join(scratch, item.name + ".elf");
    writeFileSync(elfPath, image);
    const sourcePath: string = writeAnnotatedSource(item.name + ".hex", image, {
      [CODE_OFFSET]: " ; entry: " + item.comment,
    });

    const res = runCli(["run-elf", "--unverified", "--elf", elfPath, "--source", sourcePath, "--json"]);
    assert.equal(res.status, 1, item.name + ": expected exit 1");
    const parsed = JSON.parse(res.stdout) as {
      outcome: string;
      source: {
        file: string;
        line: number;
        label: string | null;
        offset: number;
        authorComment: string;
        contextLines: { line: number; text: string }[];
      };
    };
    assert.equal(parsed.outcome, item.expectedOutcome, item.name + ": outcome");
    assert.equal(parsed.source.file, sourcePath);
    assert.equal(parsed.source.offset, item.expectedOffset, item.name + ": source offset");
    assert.equal(parsed.source.line, Math.floor(item.expectedOffset / 16) + 1, item.name + ": source line");
    assert.equal(parsed.source.label, "entry", item.name + ": label");
    assert.equal(parsed.source.authorComment, item.comment, item.name + ": authorComment");
    assert.ok(parsed.source.contextLines.length > 0, item.name + ": contextLines");
  }
});

/* ---- hardware breakpoints, watchpoints, and leaf tracing ----------------- */

arm64Test("zero run-elf maps arm64 hardware breakpoint and watchpoint hits to hex source lines", () => {
  const image: Uint8Array = arm64Elf({ codeHex: LOOP_3_WRITES, dataHex: "00000000", dataWrite: true });
  const elfPath: string = join(scratch, "loop.elf");
  writeFileSync(elfPath, image);
  const sourcePath: string = writeAnnotatedSource("loop.hex", image, {
    [CODE_OFFSET]: " ; loop_body: write data word three times",
  });

  const res = runCli([
    "run-elf", "--unverified",
    "--elf",
    elfPath,
    "--source",
    sourcePath,
    "--break-offset",
    "0x" + (CODE_OFFSET + 0x0c).toString(16),
    "--watch-addr",
    "0x" + DATA_VA.toString(16) + ":4:w",
    "--json",
  ]);
  assert.equal(res.status, 0, res.stdout + res.stderr);
  const report = JSON.parse(res.stdout) as {
    ok: boolean;
    outcome: string;
    hwBreakpoints: number;
    hwSlots: Array<{ slot: number; kind: string; hits: number }>;
    hwHits: Array<{ slot: number; kind: string; offset: number | null; source: { line: number; label: string | null } | null }>;
  };
  assert.equal(report.ok, true);
  assert.equal(report.outcome, "exited");
  assert.equal(report.hwBreakpoints, 2);
  assert.equal(report.hwSlots[0]?.kind, "execute");
  assert.equal(report.hwSlots[0]?.hits, 3);
  assert.equal(report.hwSlots[1]?.kind, "write");
  assert.equal(report.hwSlots[1]?.hits, 3);
  assert.equal(report.hwHits.length, 6);
  for (const hit of report.hwHits) {
    assert.equal(hit.offset, CODE_OFFSET + 0x0c);
    assert.equal(hit.source?.line, CODE_OFFSET / 16 + 1);
    assert.equal(hit.source?.label, "loop_body");
  }
});

arm64Test("arm64 leaf execution and PTRACE_SINGLESTEP trace agree with hardware breakpoints", () => {
  const input: Uint8Array = new TextEncoder().encode("a\nbb\nccc\nd");
  const plain = runGuest({
    code: hexBytes(COUNT_NEWLINES_LEAF),
    stdin: input,
    limits: DEFAULT_LIMITS,
    trace: true,
    maxSteps: 200,
    unverified: true,
    requireNamespaces: true,
  });
  assert.equal(plain.error, "", plain.detail);
  assert.equal(plain.run.outcome, "returned");
  assert.equal(plain.run.resultDec, "3");
  assert.ok(plain.run.steps > 0);
  assert.equal(plain.run.trace.length, plain.run.steps);

  const withBp = runGuest({
    code: hexBytes(COUNT_NEWLINES_LEAF),
    stdin: input,
    limits: DEFAULT_LIMITS,
    trace: true,
    maxSteps: 200,
    unverified: true,
    requireNamespaces: true,
    breakOffsets: [0x14],
  });
  assert.equal(withBp.error, "", withBp.detail);
  assert.equal(withBp.run.outcome, "returned");
  assert.equal(withBp.run.resultDec, "3");
  assert.equal(withBp.run.hwHits.length, 3);
  assert.deepEqual(withBp.run.trace, plain.run.trace);
});

test("native/guest-arch-arm64.h never writes a guest byte and queries runtime page size", () => {
  const archArm64: string = readFileSync(join(ROOT, "native", "guest-arch-arm64.h"), "utf8");
  assert.equal(archArm64.includes("PTRACE_POKETEXT"), false, "the arm64 arch header never writes a guest byte");
  assert.equal(archArm64.includes("sysconf(_SC_PAGESIZE)"), true, "arm64 guest queries runtime kernel page size");
});

test("verified leaf requests pass --arch and refuse unsupported verifier targets", () => {
  const verifiedArgs: string[] = guestArguments(
    {
      code: new Uint8Array([0x31, 0xc0, 0xc3]),
      stdin: new Uint8Array(0),
      limits: DEFAULT_LIMITS,
      trace: false,
      maxSteps: 0,
      unverified: false,
      requireNamespaces: true,
    },
    "code.bin",
    "stdin.bin",
  );
  const archFlag: number = verifiedArgs.indexOf("--arch");
  assert.ok(archFlag >= 0, "verified leaf request passes --arch to guest-exec");
  assert.equal(verifiedArgs[archFlag + 1], "linux-x86_64");

  const unverifiedArgs: string[] = guestArguments(
    {
      code: new Uint8Array([0xc0, 0x03, 0x5f, 0xd6]),
      stdin: new Uint8Array(0),
      limits: DEFAULT_LIMITS,
      trace: false,
      maxSteps: 0,
      unverified: true,
      requireNamespaces: true,
    },
    "code.bin",
    "stdin.bin",
  );
  assert.equal(unverifiedArgs.includes("--arch"), false, "untargeted unverified lab run omits --arch");

  const unknownTarget = runGuest({
    code: new Uint8Array([0xc0, 0x03, 0x5f, 0xd6]),
    stdin: new Uint8Array(0),
    limits: DEFAULT_LIMITS,
    trace: false,
    maxSteps: 0,
    unverified: false,
    requireNamespaces: true,
    targetArch: "linux-unknown",
  });
  assert.equal(unknownTarget.error, "arch-mismatch");
  assert.equal(unknownTarget.verified, false);
});

arm64Test("verified x86-64 leaves are refused on an arm64 helper across runGuest, run-leaf, and project test", () => {
  const x64RetZero: Uint8Array = new Uint8Array([0x31, 0xc0, 0xc3]);

  const direct = runGuest({
    code: x64RetZero,
    stdin: new Uint8Array(0),
    limits: DEFAULT_LIMITS,
    trace: false,
    maxSteps: 0,
    unverified: false,
    requireNamespaces: true,
  });
  assert.equal(direct.error, "arch-mismatch");
  assert.equal(direct.verified, false);

  const cliRes = runCli(["run-leaf", "--code-hex", "31c0c3", "--json"]);
  assert.equal(cliRes.status, 2);
  const err = JSON.parse(cliRes.stderr) as { ok: boolean; error: string; detail: string };
  assert.equal(err.ok, false);
  assert.equal(err.error, "arch-mismatch");
  assert.match(err.detail, /linux-x86_64/);
  assert.match(err.detail, /linux-aarch64/);

  /* Project creation and `zero test` with public cases also enforce the target-arch boundary
   * and refuse with host-unavailable instead of running x86-64 bytes as arm64. */
  const projDir: string = join(scratch, "x64-proj");
  const testsPath: string = join(scratch, "tests.json");
  writeFileSync(testsPath, JSON.stringify({ cases: [{ name: "zero", stdin_hex: "", stdout: "0\n", exit: 0 }] }));
  const projRes = runCli([
    "create",
    projDir,
    "--range",
    "main:0:64",
    "--leaf",
    "31 c0 c3",
    "--tests-file",
    testsPath,
    "--json",
  ]);
  assert.equal(projRes.status, 1, projRes.stdout + projRes.stderr);
  const projJson = JSON.parse(projRes.stdout) as { ok: boolean; code: string; message: string };
  assert.equal(projJson.ok, false);
  assert.equal(projJson.code, "host-unavailable");
  assert.match(projJson.message, /arch-mismatch/);

  /* Create without public cases, then add public cases and run `zero test`: refused with
   * host-unavailable (exit 1) rather than running x86-64 bytes on arm64. */
  const projDir2: string = join(scratch, "x64-proj-test");
  const createdNoCases = runCli([
    "create",
    projDir2,
    "--range",
    "main:0:64",
    "--leaf",
    "31 c0 c3",
    "--json",
  ]);
  assert.equal(createdNoCases.status, 0, createdNoCases.stdout + createdNoCases.stderr);
  rmSync(join(projDir2, "current.json"));
  writeFileSync(
    join(projDir2, "tests", "public.json"),
    JSON.stringify({ cases: [{ name: "zero", stdin_hex: "", stdout: "0\n", exit: 0 }] }),
  );
  const testRes = runCli(["test", "--project", projDir2, "--json"]);
  assert.equal(testRes.status, 1, testRes.stdout + testRes.stderr);
  const testJson = JSON.parse(testRes.stdout) as { ok: boolean; code: string; message: string };
  assert.equal(testJson.ok, false);
  assert.equal(testJson.code, "host-unavailable");
  assert.match(testJson.message, /arch-mismatch/);
});

arm64Test("an arm64 execute breakpoint on an ELF brk instruction reports the trap without looping", () => {
  const image: Uint8Array = arm64Elf({ codeHex: TRAP_BRK });
  const elfPath: string = join(scratch, "brk-bp.elf");
  writeFileSync(elfPath, image);
  const sourcePath: string = writeAnnotatedSource("brk-bp.hex", image, {
    [CODE_OFFSET]: " ; trap_entry: brk trap under breakpoint",
  });

  const res = runCli([
    "run-elf", "--unverified",
    "--elf",
    elfPath,
    "--source",
    sourcePath,
    "--break-offset",
    "0x" + (CODE_OFFSET + 4).toString(16),
    "--timeout-ms",
    "1000",
    "--json",
  ]);
  assert.equal(res.status, 1, res.stdout + res.stderr);
  const report = JSON.parse(res.stdout) as {
    outcome: string;
    signalName: string | null;
    hwSlots: Array<{ hits: number }>;
    hwHits: Array<{ kind: string; offset: number | null }>;
    source: { offset: number; line: number; label: string | null };
  };
  assert.equal(report.outcome, "trap");
  assert.equal(report.signalName, "SIGTRAP");
  assert.equal(report.hwSlots[0]?.hits, 1);
  assert.equal(report.hwHits.length, 1);
  assert.equal(report.hwHits[0]?.kind, "execute");
  assert.equal(report.hwHits[0]?.offset, CODE_OFFSET + 4);
  assert.equal(report.source.offset, CODE_OFFSET + 4);
  assert.equal(report.source.label, "trap_entry");
});

arm64Test("an arm64 wide store overlapping a watched range reports a watchpoint hit instead of a trap", () => {
  /* 8-byte store to 0x402000 overlaps the 4-byte watchpoint at 0x402004..0x402008; hardware
   * reports si_addr = 0x402000 (below the watched range). */
  const image: Uint8Array = arm64Elf({ codeHex: OVERLAP_STORE_8B, dataHex: "0000000000000000", dataWrite: true });
  const result = run(image, {
    watchpoints: [{ addr: DATA_VA + 4, len: 4, access: "w" }],
  });
  assert.equal(result.ok, true);
  assert.equal(result.outcome, "exited");
  assert.equal(result.exit, 0);
  assert.equal(result.hwBreakpoints, 1);
  assert.equal(result.hwSlots[0]?.hits, 1);
  assert.equal(result.hwHits.length, 1);
  assert.equal(result.hwHits[0]?.kind, "write");
  assert.equal(result.hwHits[0]?.offset, CODE_OFFSET + 0x0c);
});
