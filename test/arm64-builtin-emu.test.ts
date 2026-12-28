/**
 * Built-in pure-TypeScript AArch64 (`linux-aarch64`) emulator tests.
 *
 * Exercises `run-leaf`, `trace-leaf`, `run-elf`, `fuzz`, `create`/`write`/`test`,
 * fault classification, breakpoints/watchpoints, syscall allowlists, `/fixture` and
 * `/output` confinement, scalar ALU/bitfield/multiply/divide, and scalar FP/NEON
 * under both Node and the `scriptc --strict` binary on any host architecture or OS.
 */
import assert from "node:assert/strict";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { after, before, test } from "node:test";

import {
  CODE_OFFSET,
  COUNT_NEWLINES_LEAF,
  DATA_VA,
  HELLO_CODE,
  HELLO_MESSAGE,
  LENGTH_LEAF,
  SPIN_LEAF,
  SVC_LEAF,
  WRAPPED_COUNT,
  WRAPPED_LENGTH,
  arm64Elf,
  hexBytes,
} from "./emu/arm64-fixture.ts";
import { runCli } from "./harness.ts";

/** `mov x0, #42` ; `mov x8, #94 (exit_group)` ; `svc #0` */
const EXIT_42: string = "400580d2 c80b80d2 010000d4";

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

/** `mov x0, #0` ; `ldr x0, [x0]` — SIGSEGV `null-near-deref` at offset 4 */
const READ_NULL: string = "000080d2 000040f9";

/** `movz x0, #0x1000` ; `movk x0, #0x40, lsl #16` ; `str w0, [x0]` — SIGSEGV `code-write-wx` at offset 8 */
const WRITE_CODE: string = "000082d2 0008a0f2 000000b9";

/** `movz x9, #0x1, lsl #16` (64 KiB) ; `sub sp, sp, x9` ; `str xzr, [sp]` — SIGSEGV `stack-guard-overflow` at offset 8 */
const HIT_STACK_GUARD: string = "2900a0d2 ff6329cb ff0300f9";

/** `sub sp, sp, #8` ; `ldr x0, [sp]` — SIGBUS at offset 4 */
const UNALIGNED_SP: string = "ff2300d1 e00340f9";

/** `brk #0` — SIGTRAP at offset 0 */
const TRAP_BRK: string = "000020d4";

/** `sub sp, sp, #16`; `read(0, sp, 1)`; `cbz x0, +16 (exit)`; `ldrb w1, [sp]`; `cmp w1, #0x42 ('B')`; `b.ne +8`; `mov x2, #0`; `ldr x2, [x2]`; `mov x0, #0`; `mov x8, #94`; `svc #0` */
const CRASH_ON_B: string =
  "ff4300d1 000080d2 e1030091 220080d2 e80780d2 010000d4 " +
  "c00000b4 e1034039 3f080171 61000054 020080d2 420040f9 " +
  "000080d2 c80b80d2 010000d4";

/** Writes a static PIE (`ET_DYN`) arm64 ELF64 image with entry at 0x1000. */
function arm64PieElf(codeHex: string): Uint8Array {
  const code = hexBytes(codeHex);
  const out = new Uint8Array(0x1000 + code.length);
  out[0] = 0x7f; out[1] = 0x45; out[2] = 0x4c; out[3] = 0x46;
  out[4] = 2; out[5] = 1; out[6] = 1;
  const view = new DataView(out.buffer);
  view.setUint16(16, 3, true); // ET_DYN
  view.setUint16(18, 183, true); // EM_AARCH64
  view.setUint32(20, 1, true);
  view.setUint32(24, 0x1000, true); // e_entry
  view.setUint32(32, 64, true); // e_phoff
  view.setUint16(52, 64, true);
  view.setUint16(54, 56, true);
  view.setUint16(56, 2, true);
  // PH0: PT_LOAD R 0..0x200 at 0x0
  view.setUint32(64, 1, true);
  view.setUint32(68, 4, true);
  view.setUint32(96, 0x200, true);
  view.setUint32(104, 0x200, true);
  view.setUint32(112, 0x1000, true);
  // PH1: PT_LOAD RX 0x1000.. at 0x1000
  const p1 = 64 + 56;
  view.setUint32(p1, 1, true);
  view.setUint32(p1 + 4, 5, true);
  view.setUint32(p1 + 8, 0x1000, true);
  view.setUint32(p1 + 16, 0x1000, true);
  view.setUint32(p1 + 24, 0x1000, true);
  view.setUint32(p1 + 32, code.length, true);
  view.setUint32(p1 + 40, code.length, true);
  view.setUint32(p1 + 48, 0x1000, true);
  out.set(code, 0x1000);
  return out;
}

function compactHex(text: string): string {
  return text.replace(/\s+/g, "");
}

let scratch: string = "";

before(() => {
  scratch = mkdtempSync(join(tmpdir(), "zerolang-arm64-emu-"));
});

after(() => {
  if (scratch !== "") rmSync(scratch, { recursive: true, force: true });
});

test("run-leaf --target linux-aarch64 verifies and executes leaves", () => {
  const r1 = runCli([
    "run-leaf",
    "--target", "linux-aarch64",
    "--code-hex", compactHex(LENGTH_LEAF),
    "--stdin-hex", "6162636465",
    "--json",
  ]);
  assert.equal(r1.status, 0, r1.stdout + r1.stderr);
  const j1 = JSON.parse(r1.stdout) as { ok: boolean; outcome: string; verified: boolean; resultDec: string };
  assert.equal(j1.ok, true);
  assert.equal(j1.outcome, "returned");
  assert.equal(j1.verified, true);
  assert.equal(j1.resultDec, "5");

  const r2 = runCli([
    "run-leaf",
    "--target", "linux-aarch64",
    "--code-hex", compactHex(COUNT_NEWLINES_LEAF),
    "--stdin-hex", "610a62620a6363630a64",
    "--json",
  ]);
  assert.equal(r2.status, 0, r2.stdout + r2.stderr);
  const j2 = JSON.parse(r2.stdout) as { ok: boolean; outcome: string; verified: boolean; resultDec: string };
  assert.equal(j2.ok, true);
  assert.equal(j2.verified, true);
  assert.equal(j2.resultDec, "3");
});

test("run-leaf --target linux-aarch64 refuses disallowed leaves and reports unverified faults", () => {
  // Refused by verifier before execution.
  const refused = runCli([
    "run-leaf",
    "--target", "linux-aarch64",
    "--code-hex", compactHex(SVC_LEAF),
    "--json",
  ]);
  assert.equal(refused.status, 1);
  const rj = JSON.parse(refused.stdout) as { ok: boolean; error: string; code: string };
  assert.equal(rj.ok, false);
  assert.equal(rj.error, "unverified");
  assert.equal(rj.code, "opcode-not-allowed");

  // Unknown target exits 2.
  const badTarget = runCli(["run-leaf", "--target", "linux-riscv64", "--code-hex", "c0035fd6"]);
  assert.equal(badTarget.status, 2);

  // Unverified svc #0 -> seccomp / SIGSYS.
  const seccomp = runCli([
    "run-leaf",
    "--target", "linux-aarch64",
    "--unverified",
    "--code-hex", compactHex(SVC_LEAF),
    "--json",
  ]);
  assert.equal(seccomp.status, 1);
  const sj = JSON.parse(seccomp.stdout) as { outcome: string; signalName: string; verified: boolean };
  assert.equal(sj.outcome, "seccomp");
  assert.equal(sj.signalName, "SIGSYS");
  assert.equal(sj.verified, false);

  // Unverified brk #0 -> trap / SIGTRAP.
  const trap = runCli([
    "run-leaf",
    "--target", "linux-aarch64",
    "--unverified",
    "--code-hex", compactHex(TRAP_BRK),
    "--json",
  ]);
  assert.equal(trap.status, 1);
  const tj = JSON.parse(trap.stdout) as { outcome: string; signalName: string };
  assert.equal(tj.outcome, "trap");
  assert.equal(tj.signalName, "SIGTRAP");

  // Unverified null deref -> fault / SIGSEGV / null-near-deref at offset 4.
  const nullDeref = runCli([
    "run-leaf",
    "--target", "linux-aarch64",
    "--unverified",
    "--code-hex", compactHex(READ_NULL),
    "--json",
  ]);
  assert.equal(nullDeref.status, 1);
  const nj = JSON.parse(nullDeref.stdout) as {
    outcome: string;
    signalName: string;
    faultClass: string;
    fault: { offset: number };
  };
  assert.equal(nj.outcome, "fault");
  assert.equal(nj.signalName, "SIGSEGV");
  assert.equal(nj.faultClass, "null-near-deref");
  assert.equal(nj.fault.offset, 4);

  // Unverified input OOB read past end -> input-oob-past-end (`ldrb w2, [x0, x1]`).
  const oob = runCli([
    "run-leaf",
    "--target", "linux-aarch64",
    "--unverified",
    "--code-hex", "02686138c0035fd6",
    "--stdin-hex", "4142",
    "--json",
  ]);
  assert.equal(oob.status, 1);
  const oj = JSON.parse(oob.stdout) as { outcome: string; faultClass: string };
  assert.equal(oj.outcome, "fault");
  assert.equal(oj.faultClass, "input-oob-past-end");

  // Unverified write to read-only input -> input-write-readonly (`strb w1, [x0]`).
  const ro = runCli([
    "run-leaf",
    "--target", "linux-aarch64",
    "--unverified",
    "--code-hex", "01000039c0035fd6",
    "--stdin-hex", "4142",
    "--json",
  ]);
  assert.equal(ro.status, 1);
  const roj = JSON.parse(ro.stdout) as { outcome: string; faultClass: string };
  assert.equal(roj.outcome, "fault");
  assert.equal(roj.faultClass, "input-write-readonly");

  // Unaligned SP -> SIGBUS.
  const bus = runCli([
    "run-leaf",
    "--target", "linux-aarch64",
    "--unverified",
    "--code-hex", compactHex(UNALIGNED_SP),
    "--json",
  ]);
  assert.equal(bus.status, 1);
  const bj = JSON.parse(bus.stdout) as { outcome: string; signalName: string };
  assert.equal(bj.outcome, "fault");
  assert.equal(bj.signalName, "SIGBUS");

  // Illegal instruction 0x00000000 -> SIGILL.
  const ill = runCli([
    "run-leaf",
    "--target", "linux-aarch64",
    "--unverified",
    "--code-hex", "00000000",
    "--json",
  ]);
  assert.equal(ill.status, 1);
  const ij = JSON.parse(ill.stdout) as { outcome: string; signalName: string };
  assert.equal(ij.outcome, "fault");
  assert.equal(ij.signalName, "SIGILL");
});

test("trace-leaf --target linux-aarch64 traces registers, checks --predict, and enforces --max-steps", () => {
  const predOk = join(scratch, "pred-ok.json");
  writeFileSync(
    predOk,
    JSON.stringify({
      steps: [
        { offset: 0, x1: "0x4" },
        { offset: 4, x0: "0x4" },
      ],
    }),
  );
  const rOk = runCli([
    "trace-leaf",
    "--target", "linux-aarch64",
    "--code-hex", compactHex(LENGTH_LEAF),
    "--stdin-hex", "01020304",
    "--predict", predOk,
    "--json",
  ]);
  assert.equal(rOk.status, 0, rOk.stdout + rOk.stderr);
  const jOk = JSON.parse(rOk.stdout) as {
    ok: boolean;
    steps: number;
    trace: { offset: number; x0: string; x1: string }[];
    diff: { ok: boolean };
  };
  assert.equal(jOk.ok, true);
  assert.equal(jOk.steps, 2);
  assert.equal(jOk.trace[0]?.offset, 0);
  assert.equal(jOk.trace[1]?.x0, "0x4");
  assert.equal(jOk.diff.ok, true);

  const predBad = join(scratch, "pred-bad.json");
  writeFileSync(
    predBad,
    JSON.stringify({
      steps: [
        { offset: 0, x1: "0x4" },
        { offset: 4, x0: "0x99" },
      ],
    }),
  );
  const rBad = runCli([
    "trace-leaf",
    "--target", "linux-aarch64",
    "--code-hex", compactHex(LENGTH_LEAF),
    "--stdin-hex", "01020304",
    "--predict", predBad,
    "--json",
  ]);
  assert.equal(rBad.status, 1);
  const jBad = JSON.parse(rBad.stdout) as { diff: { ok: boolean; reason: string; field: string } };
  assert.equal(jBad.diff.ok, false);
  assert.equal(jBad.diff.reason, "register");
  assert.equal(jBad.diff.field, "x0");

  // Step limit stops infinite loop `b .`
  const spin = runCli([
    "trace-leaf",
    "--target", "linux-aarch64",
    "--unverified",
    "--code-hex", compactHex(SPIN_LEAF),
    "--max-steps", "16",
    "--json",
  ]);
  assert.equal(spin.status, 1);
  const spj = JSON.parse(spin.stdout) as { outcome: string; steps: number };
  assert.equal(spj.outcome, "step-limit");
  assert.equal(spj.steps, 16);
});

test("breakpoints and watchpoints work on arm64 leaves", () => {
  // Break at offset 4 (`ret`) in LENGTH_LEAF.
  const bp = runCli([
    "run-leaf",
    "--target", "linux-aarch64",
    "--code-hex", compactHex(LENGTH_LEAF),
    "--stdin-hex", "616263",
    "--break-offset", "4",
    "--json",
  ]);
  assert.equal(bp.status, 0, bp.stdout + bp.stderr);
  const bpj = JSON.parse(bp.stdout) as {
    ok: boolean;
    resultDec: string;
    hwBreakpoints: number;
    hwSlots: { hits: number; offset: number }[];
    hwHits: { offset: number; kind: string }[];
  };
  assert.equal(bpj.ok, true);
  assert.equal(bpj.resultDec, "3");
  assert.equal(bpj.hwBreakpoints, 1);
  assert.equal(bpj.hwSlots[0]?.hits, 1);
  assert.equal(bpj.hwHits[0]?.offset, 4);

  // Breakpoint outside code refused with exit 2.
  const badBp = runCli([
    "run-leaf",
    "--target", "linux-aarch64",
    "--code-hex", compactHex(LENGTH_LEAF),
    "--break-offset", "64",
    "--json",
  ]);
  assert.equal(badBp.status, 2);

  // Watchpoint on stack slot (`0x3000fff0`, 8 bytes, write): `sub sp, sp, #16; str x1, [sp]; add sp, sp, #16; mov x0, x1; ret`
  const stackStore = "ff4300d1 e10300f9 ff430091 e00301aa c0035fd6";
  const wp = runCli([
    "run-leaf",
    "--target", "linux-aarch64",
    "--unverified",
    "--code-hex", compactHex(stackStore),
    "--stdin-hex", "6162",
    "--watch-addr", "0x3000fff0:8:w",
    "--json",
  ]);
  assert.equal(wp.status, 0, wp.stdout + wp.stderr);
  const wpj = JSON.parse(wp.stdout) as {
    ok: boolean;
    hwSlots: { hits: number; kind: string }[];
    hwHits: { offset: number; kind: string }[];
  };
  assert.equal(wpj.ok, true);
  assert.equal(wpj.hwSlots[0]?.hits, 1);
  assert.equal(wpj.hwHits[0]?.kind, "write");
  assert.equal(wpj.hwHits[0]?.offset, 8);
});

test("run-elf executes static ET_EXEC and ET_DYN EM_AARCH64 binaries with syscalls and isolation", () => {
  const helloPath = join(scratch, "hello.elf");
  writeFileSync(
    helloPath,
    arm64Elf({ codeHex: HELLO_CODE, dataHex: Buffer.from(HELLO_MESSAGE).toString("hex") }),
  );
  const rh = runCli(["run-elf", "--unverified", "--elf", helloPath, "--json"]);
  assert.equal(rh.status, 0, rh.stdout + rh.stderr);
  const jh = JSON.parse(rh.stdout) as { ok: boolean; outcome: string; exit: number; stdout: string };
  assert.equal(jh.ok, true);
  assert.equal(jh.outcome, "exited");
  assert.equal(jh.exit, 0);
  assert.equal(Buffer.from(jh.stdout, "hex").toString("utf8"), "hello\n");

  const countPath = join(scratch, "count.elf");
  writeFileSync(countPath, arm64Elf({ codeHex: WRAPPED_COUNT.codeHex, dataHex: WRAPPED_COUNT.dataHex }));
  const rc = runCli(["run-elf", "--unverified", "--elf", countPath, "--json"]);
  assert.equal(rc.status, 0, rc.stdout + rc.stderr);
  assert.equal((JSON.parse(rc.stdout) as { exit: number }).exit, 3);

  const argcPath = join(scratch, "argc.elf");
  writeFileSync(argcPath, arm64Elf({ codeHex: EXIT_ARGC }));
  const ra = runCli(["run-elf", "--unverified", "--elf", argcPath, "--argv", "one", "--argv", "two", "--json"]);
  assert.equal(ra.status, 0, ra.stdout + ra.stderr);
  assert.equal((JSON.parse(ra.stdout) as { exit: number }).exit, 3);

  const stdinPath = join(scratch, "stdin.elf");
  writeFileSync(stdinPath, arm64Elf({ codeHex: READ_STDIN_EXIT }));
  const rs = runCli(["run-elf", "--unverified", "--elf", stdinPath, "--stdin-hex", "2a", "--json"]);
  assert.equal(rs.status, 0, rs.stdout + rs.stderr);
  assert.equal((JSON.parse(rs.stdout) as { exit: number }).exit, 42);

  // Static PIE ET_DYN ELF64
  const piePath = join(scratch, "pie42.elf");
  writeFileSync(piePath, arm64PieElf(EXIT_42));
  const rp = runCli(["run-elf", "--unverified", "--elf", piePath, "--json"]);
  assert.equal(rp.status, 0, rp.stdout + rp.stderr);
  assert.equal((JSON.parse(rp.stdout) as { exit: number }).exit, 42);

  // Syscall allowlist: getpid denied under default elf-static, allowed when declared
  const pidPath = join(scratch, "getpid.elf");
  writeFileSync(pidPath, arm64Elf({ codeHex: GETPID }));
  const rDenied = runCli(["run-elf", "--unverified", "--elf", pidPath, "--json"]);
  assert.equal(rDenied.status, 1);
  assert.equal((JSON.parse(rDenied.stdout) as { outcome: string; signalName: string }).outcome, "seccomp");
  const rAllowed = runCli(["run-elf", "--unverified", "--elf", pidPath, "--allow-syscalls", "getpid,exit_group", "--json"]);
  assert.equal(rAllowed.status, 0, rAllowed.stdout + rAllowed.stderr);
  assert.equal((JSON.parse(rAllowed.stdout) as { ok: boolean }).ok, true);

  // Fixture (read-only) and output (read-write) isolation
  const fixDir = join(scratch, "fix");
  const outDir = join(scratch, "out");
  mkdirSync(fixDir, { recursive: true });
  mkdirSync(outDir, { recursive: true });
  writeFileSync(join(fixDir, "data.txt"), "abc");

  const openRoPath = join(scratch, "open-ro.elf");
  writeFileSync(openRoPath, arm64Elf({ codeHex: OPEN_ARGV1_RDONLY }));
  const rFixRo = runCli(["run-elf", "--unverified", "--elf", openRoPath, "--fixture-dir", fixDir, "--argv", "/fixture/data.txt", "--json"]);
  assert.equal(rFixRo.status, 0, rFixRo.stdout + rFixRo.stderr);
  assert.equal((JSON.parse(rFixRo.stdout) as { exit: number }).exit, 3); // fd 3

  // Host path outside /fixture is invisible (-ENOENT -> 254 as exit & 0xff)
  const rEscape = runCli(["run-elf", "--unverified", "--elf", openRoPath, "--fixture-dir", fixDir, "--argv", "/etc/passwd", "--json"]);
  assert.equal(rEscape.status, 0);
  assert.equal((JSON.parse(rEscape.stdout) as { exit: number }).exit, 254);

  // Writing into /fixture is refused (-EROFS -> 226 as exit & 0xff)
  const openWoPath = join(scratch, "open-wo.elf");
  writeFileSync(openWoPath, arm64Elf({ codeHex: OPEN_ARGV1_WRONLY }));
  const rFixWo = runCli(["run-elf", "--unverified", "--elf", openWoPath, "--fixture-dir", fixDir, "--argv", "/fixture/data.txt", "--json"]);
  assert.equal(rFixWo.status, 0);
  assert.equal((JSON.parse(rFixWo.stdout) as { exit: number }).exit, 226);

  // Writing into /output creates the file with exact bytes
  const createOutPath = join(scratch, "create-out.elf");
  writeFileSync(createOutPath, arm64Elf({ codeHex: CREATE_WRITE_ARGV1, dataHex: "6f6b21" }));
  const rOut = runCli(["run-elf", "--unverified", "--elf", createOutPath, "--output-dir", outDir, "--argv", "/output/out.txt", "--json"]);
  assert.equal(rOut.status, 0, rOut.stdout + rOut.stderr);
  assert.equal(readFileSync(join(outDir, "out.txt"), "utf8"), "ok!");
});

test("run-elf triages arm64 memory faults accurately", () => {
  const cases: { name: string; code: string; wantClass: string; wantOff: number }[] = [
    { name: "null", code: READ_NULL, wantClass: "null-near-deref", wantOff: CODE_OFFSET + 4 },
    { name: "wx", code: WRITE_CODE, wantClass: "code-write-wx", wantOff: CODE_OFFSET + 8 },
    { name: "stack", code: HIT_STACK_GUARD, wantClass: "stack-guard-overflow", wantOff: CODE_OFFSET + 8 },
  ];
  for (const c of cases) {
    const p = join(scratch, `fault-${c.name}.elf`);
    writeFileSync(p, arm64Elf({ codeHex: c.code }));
    const res = runCli(["run-elf", "--unverified", "--elf", p, "--json"]);
    assert.equal(res.status, 1);
    const j = JSON.parse(res.stdout) as { outcome: string; faultClass: string; fault: { offset: number } };
    assert.equal(j.outcome, "fault", c.name);
    assert.equal(j.faultClass, c.wantClass, c.name);
    assert.equal(j.fault.offset, c.wantOff, c.name);
  }
});

test("fuzz runs against arm64 ELF images and finds crashes", () => {
  const cleanPath = join(scratch, "fuzz-clean.elf");
  writeFileSync(cleanPath, arm64Elf({ codeHex: WRAPPED_LENGTH.codeHex, dataHex: WRAPPED_LENGTH.dataHex }));
  const rClean = runCli(["fuzz", "--elf", cleanPath, "--iterations", "10", "--seed", "7", "--json"]);
  assert.equal(rClean.status, 0, rClean.stdout + rClean.stderr);
  const jClean = JSON.parse(rClean.stdout) as { ok: boolean; cases: number; faults: unknown[] };
  assert.equal(jClean.ok, true);
  assert.equal(jClean.cases, 10);
  assert.equal(jClean.faults.length, 0);

  const crashPath = join(scratch, "fuzz-crash.elf");
  writeFileSync(crashPath, arm64Elf({ codeHex: CRASH_ON_B }));
  const seedPath = join(scratch, "seed-b.bin");
  writeFileSync(seedPath, "B");
  const rCrash = runCli([
    "fuzz",
    "--elf", crashPath,
    "--stdin-seed", seedPath,
    "--iterations", "5",
    "--seed", "1",
    "--json",
  ]);
  assert.equal(rCrash.status, 1, rCrash.stdout + rCrash.stderr);
  const jCrash = JSON.parse(rCrash.stdout) as { ok: boolean; faults: { faultClass: string }[] };
  assert.equal(jCrash.ok, false);
  assert.ok(jCrash.faults.length >= 1);
  assert.equal(jCrash.faults[0]?.faultClass, "null-near-deref");
});

test("project create, write, and test execute linux-aarch64 public test cases", () => {
  const projDir = join(scratch, "arm64-proj");
  const testsPass = join(scratch, "pass.json");
  writeFileSync(
    testsPass,
    JSON.stringify({
      cases: [
        { name: "empty", stdin_hex: "", stdout: "0\n", exit: 0 },
        { name: "three", stdin_hex: "610a62620a6363630a64", stdout: "3\n", exit: 0 },
      ],
    }),
  );

  const created = runCli([
    "create",
    projDir,
    "--target", "linux-aarch64",
    "--range", "leaf_main:0:128",
    "--leaf", COUNT_NEWLINES_LEAF,
    "--tests-file", testsPass,
  ]);
  assert.equal(created.status, 0, created.stdout + created.stderr);

  const tested = runCli(["test", "--project", projDir]);
  assert.equal(tested.status, 0, tested.stdout + tested.stderr);
  const tj = JSON.parse(tested.stdout) as { ok: boolean; executed: boolean; recorded_cases: number };
  assert.equal(tj.ok, true);
  assert.equal(tj.executed, true);
  assert.equal(tj.recorded_cases, 2);

  // Replacing tests on an authored root is refused as frozen criteria.
  const testsFail = join(scratch, "fail.json");
  writeFileSync(
    testsFail,
    JSON.stringify({
      cases: [{ name: "wrong", stdin_hex: "610a", stdout: "99\n", exit: 0 }],
    }),
  );
  const frozenAttempt = runCli([
    "write",
    "--project", projDir,
    "--range", "leaf_main",
    "--leaf-hex", COUNT_NEWLINES_LEAF,
    "--tests-file", testsFail,
  ]);
  assert.equal(frozenAttempt.status, 1);
  const fj = JSON.parse(frozenAttempt.stdout) as { ok: boolean; code: string };
  assert.equal(fj.ok, false);
  assert.equal(fj.code, "criteria-frozen");

  // Writing a leaf that fails the frozen public cases is refused with case-failed.
  const WRONG_LEAF = "60 0c 80 d2 c0 03 5f d6"; // mov x0, #99; ret
  const writtenFail = runCli([
    "write",
    "--project", projDir,
    "--range", "leaf_main",
    "--leaf-hex", WRONG_LEAF,
  ]);
  assert.equal(writtenFail.status, 1);
  const wj = JSON.parse(writtenFail.stdout) as { ok: boolean; code: string };
  assert.equal(wj.ok, false);
  assert.equal(wj.code, "case-failed");
});

test("scalar ALU, bitfields, multiply/divide, and FP/NEON instructions execute accurately", () => {
  // Compute: x0 = ((len * 7) / 2) + clz(0x00ff0000) + ubfx(0xabcd, 4, 8)
  // For len=10: (70 / 2) = 35; clz(0x00ff0000 on w2 = 8); ubfx(0xabcd, 4, 8) = 0xbc = 188 -> 35 + 8 + 188 = 231
  //   mov x2, #7                -> e2 00 80 d2
  //   mul x0, x1, x2            -> 20 7c 02 9b
  //   lsr x0, x0, #1            -> 00 fc 41 d3  (ubfm x0, x0, #1, #63)
  //   mov w2, #0x00ff, lsl #16  -> e2 1f a0 52
  //   clz w2, w2                -> 42 10 c0 5a
  //   add x0, x0, x2            -> 00 00 02 8b
  //   mov w3, #0xabcd           -> a3 79 95 52
  //   ubfx w3, w3, #4, #8       -> 63 2c 04 53  (ubfm w3, w3, #4, #11)
  //   add x0, x0, x3            -> 00 00 03 8b
  //   ret                       -> c0 03 5f d6
  const aluHex = "e20080d2 207c029b 00fc41d3 e21fa052 4210c05a 0000028b a3799552 632c0453 0000038b c0035fd6";
  const rAlu = runCli([
    "run-leaf",
    "--target", "linux-aarch64",
    "--code-hex", compactHex(aluHex),
    "--stdin-hex", "00010203040506070809",
    "--json",
  ]);
  assert.equal(rAlu.status, 0, rAlu.stdout + rAlu.stderr);
  assert.equal((JSON.parse(rAlu.stdout) as { resultDec: string }).resultDec, "231");

  // Scalar FP: scvtf d0, x1; fmov d1, #2.5 (imm8=0x04 -> 2.5? Wait: #2.0 is imm8=0x00, #3.0 is imm8=0x08 -> 10.0 * 3.0 = 30.0); fmul d0, d0, d1; fcvtzs x0, d0; ret
  //   scvtf d0, x1              -> 20 00 62 9e
  //   fmov  d1, #3.0            -> 01 10 61 1e  (imm8 = 0x08 -> sign=0, exp=0b10000000000=1024 -> 2^1 * 1.5 = 3.0)
  //   fmul  d0, d0, d1          -> 00 08 61 1e
  //   fcvtzs x0, d0             -> 00 00 78 9e
  //   ret                       -> c0 03 5f d6
  const fpHex = "2000629e 0110611e 0008611e 0000789e c0035fd6";
  const rFp = runCli([
    "run-leaf",
    "--target", "linux-aarch64",
    "--unverified",
    "--code-hex", compactHex(fpHex),
    "--stdin-hex", "00010203040506070809",
    "--json",
  ]);
  assert.equal(rFp.status, 0, rFp.stdout + rFp.stderr);
  assert.equal((JSON.parse(rFp.stdout) as { resultDec: string }).resultDec, "30");

  // NEON vector: dup v0.4s, w1 (4 lanes of 10); add v0.4s, v0.4s, v0.4s (4 lanes of 20); addv s0, v0.4s (80); fmov w0, s0; ret
  //   dup  v0.4s, w1            -> 20 0c 04 4e
  //   add  v0.4s, v0.4s, v0.4s  -> 00 84 a0 4e
  //   addv s0, v0.4s            -> 00 b8 b1 4e
  //   fmov w0, s0               -> 00 00 26 1e
  //   ret                       -> c0 03 5f d6
  const neonHex = "200c044e 0084a04e 00b8b14e 0000261e c0035fd6";
  const rNeon = runCli([
    "run-leaf",
    "--target", "linux-aarch64",
    "--unverified",
    "--code-hex", compactHex(neonHex),
    "--stdin-hex", "00010203040506070809",
    "--json",
  ]);
  assert.equal(rNeon.status, 0, rNeon.stdout + rNeon.stderr);
  assert.equal((JSON.parse(rNeon.stdout) as { resultDec: string }).resultDec, "80");

  // NEON widening ops: load 16 bytes from [x0] into v1, test uxtl/uxtl2/sxtl/ushll/sshll/shll/uaddl/saddl/uaddw/saddw
  // Input bytes (16 bytes): [0xff, 0x01, 0x80, 0x02, 0x03, 0x04, 0x05, 0x06,  0xfe, 0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70]
  //   ldr   q1, [x0]               -> 01 00 c0 3d
  //   uxtl  v2.8h, v1.8b           -> 22 a4 08 2f  (lane 0 = 0x00ff = 255)
  //   sxtl  v3.8h, v1.8b           -> 23 a4 08 0f  (lane 0 = 0xffff = -1)
  //   uaddw2 v2.8h, v2.8h, v1.16b  -> 42 10 21 6e  (lane 0 = 255 + 0xfe = 509 = 0x01fd)
  //   saddw v2.8h, v2.8h, v1.8b    -> 42 10 21 0e  (lane 0 = 509 + (-1) = 508)
  //   shll  v4.4s, v2.4h, #16      -> 44 38 61 2e  (lane 0 = 508 << 16 = 0x01fc0000)
  //   ushr  v4.4s, v4.4s, #16      -> 84 04 30 6f  (lane 0 = 508)
  //   uaddl v5.2d, v4.2s, v4.2s    -> 85 00 a4 2e  (lane 0 = 1016)
  //   sshll v6.4s, v3.4h, #2       -> 66 a4 12 0f  (lane 0 = (-1) << 2 = -4)
  //   saddw v5.2d, v5.2d, v6.2s    -> a5 10 a6 0e  (lane 0 = 1016 + (-4) = 1012)
  //   umov  x0, v5.d[0]            -> a0 3c 08 4e
  //   ret                          -> c0 03 5f d6
  const widenHex =
    "0100c03d 22a4082f 23a4080f 4210216e 4210210e 4438612e 8404306f 8500a42e 66a4120f a510a60e a03c084e c0035fd6";
  const rWiden = runCli([
    "run-leaf",
    "--target", "linux-aarch64",
    "--unverified",
    "--code-hex", compactHex(widenHex),
    "--stdin-hex", "ff01800203040506fe10203040506070",
    "--json",
  ]);
  assert.equal(rWiden.status, 0, rWiden.stdout + rWiden.stderr);
  assert.equal((JSON.parse(rWiden.stdout) as { resultDec: string }).resultDec, "1012");

  // Verified movz x2, #0, lsl #48 counter loop executes and returns x1 (10)
  //   movz x2, #0, lsl #48         -> 02 00 e0 d2
  //   cbz  x1, +16                 -> 81 00 00 b4
  //   add  x2, x2, #1              -> 42 04 00 91
  //   cmp  x2, x1                  -> 5f 00 01 eb
  //   b.lo -8                      -> c3 ff ff 54
  //   mov  x0, x2                  -> e0 03 02 aa
  //   ret                          -> c0 03 5f d6
  const movz48Hex = "0200e0d2 810000b4 42040091 5f0001eb c3ffff54 e00302aa c0035fd6";
  const rMovz48 = runCli([
    "run-leaf",
    "--target", "linux-aarch64",
    "--profile", "zerolang-neon-arm64-v1",
    "--code-hex", compactHex(movz48Hex),
    "--stdin-hex", "00010203040506070809",
    "--json",
  ]);
  assert.equal(rMovz48.status, 0, rMovz48.stdout + rMovz48.stderr);
  assert.equal((JSON.parse(rMovz48.stdout) as { resultDec: string }).resultDec, "10");

  // Unused DATA_VA sanity check to keep import used cleanly
  assert.equal(DATA_VA, 0x402000);
});

test("security regressions: symlinks in any path component, huge PROT_NONE mmap/munmap/mprotect, and huge unmapped write/writev", () => {
  // 1. Dangling symlink in /output, intermediate symlink in /output, and symlink in /fixture must all be rejected.
  const secFix = join(scratch, "sec-fix");
  const secOut = join(scratch, "sec-out");
  const secRealSub = join(secOut, "real-sub");
  const outsideTarget = join(scratch, "outside-must-not-exist.txt");
  mkdirSync(secFix, { recursive: true });
  mkdirSync(secRealSub, { recursive: true });
  writeFileSync(join(secFix, "real.txt"), "secret");
  symlinkSync(join(secFix, "real.txt"), join(secFix, "link.txt"));
  symlinkSync(outsideTarget, join(secOut, "dangling.txt"));
  symlinkSync(secRealSub, join(secOut, "sub-link"));

  const createOutPath = join(scratch, "sec-create.elf");
  writeFileSync(createOutPath, arm64Elf({ codeHex: CREATE_WRITE_ARGV1, dataHex: "6f6b21" }));

  // Dangling symlink pointing outside /output must not create outsideTarget.
  const rDangling = runCli([
    "run-elf", "--unverified", "--elf", createOutPath, "--output-dir", secOut, "--argv", "/output/dangling.txt", "--json",
  ]);
  assert.equal(rDangling.status, 0, rDangling.stdout + rDangling.stderr);
  assert.equal(existsSync(outsideTarget), false, "dangling symlink must never create file outside /output");

  // Intermediate symlink component inside /output must be rejected (file must not be created).
  const rSubLink = runCli([
    "run-elf", "--unverified", "--elf", createOutPath, "--output-dir", secOut, "--argv", "/output/sub-link/new.txt", "--json",
  ]);
  assert.equal(rSubLink.status, 0, rSubLink.stdout + rSubLink.stderr);
  assert.equal(existsSync(join(secRealSub, "new.txt")), false, "symlink in intermediate path component must be rejected");

  // Symlink inside /fixture (even pointing inside /fixture) must be rejected (openat returns negative errno).
  const openRoPath = join(scratch, "sec-open-ro.elf");
  writeFileSync(openRoPath, arm64Elf({ codeHex: OPEN_ARGV1_RDONLY }));
  const rFixLink = runCli([
    "run-elf", "--unverified", "--elf", openRoPath, "--fixture-dir", secFix, "--argv", "/fixture/link.txt", "--json",
  ]);
  assert.equal(rFixLink.status, 0, rFixLink.stdout + rFixLink.stderr);
  const fixLinkExit = (JSON.parse(rFixLink.stdout) as { exit: number }).exit;
  assert.ok(fixLinkExit >= 128, `expected negative errno exit byte for symlink in /fixture, got ${String(fixLinkExit)}`);

  // 2. Huge PROT_NONE MAP_FIXED mmap (16 GiB) must fail fast with -ENOMEM (-12 -> exit 244), not loop.
  //   movz x0, #0x4000, lsl #16   -> 00 00 a8 d2  (0x40000000)
  //   movz x1, #0x0004, lsl #32   -> 81 00 c0 d2  (16 GiB)
  //   movz x2, #0                 -> 02 00 80 d2  (PROT_NONE)
  //   movz x3, #0x32              -> 43 06 80 d2  (MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED)
  //   movn x4, #0                 -> 04 00 80 92  (-1)
  //   movz x5, #0                 -> 05 00 80 d2  (0)
  //   movz x8, #222               -> c8 1b 80 d2  (SYS_mmap)
  //   svc  #0                     -> 01 00 00 d4
  //   movz x8, #94                -> c8 0b 80 d2  (SYS_exit_group)
  //   svc  #0                     -> 01 00 00 d4
  const HUGE_PROT_NONE_MMAP =
    "0000a8d2 8100c0d2 020080d2 430680d2 04008092 050080d2 c81b80d2 010000d4 c80b80d2 010000d4";
  const mmapPath = join(scratch, "sec-mmap.elf");
  writeFileSync(mmapPath, arm64Elf({ codeHex: HUGE_PROT_NONE_MMAP }));
  const rMmap = runCli(["run-elf", "--unverified", "--elf", mmapPath, "--timeout-ms", "1500", "--json"]);
  assert.equal(rMmap.status, 0, rMmap.stdout + rMmap.stderr);
  const jMmap = JSON.parse(rMmap.stdout) as { outcome: string; exit: number };
  assert.equal(jMmap.outcome, "exited");
  assert.equal(jMmap.exit, 244); // -ENOMEM (-12 & 0xff)

  // 3. Huge write(1, 0x0, 1 GiB) against unmapped memory must fail fast with -EFAULT (-14 -> exit 242).
  //   movz x0, #1                 -> 20 00 80 d2
  //   movz x1, #0                 -> 01 00 80 d2
  //   movz x2, #0x4000, lsl #16   -> 02 00 a8 d2  (1 GiB)
  //   movz x8, #64                -> 08 08 80 d2  (SYS_write)
  //   svc  #0                     -> 01 00 00 d4
  //   movz x8, #94                -> c8 0b 80 d2  (SYS_exit_group)
  //   svc  #0                     -> 01 00 00 d4
  const HUGE_WRITE_UNMAPPED =
    "200080d2 010080d2 0200a8d2 080880d2 010000d4 c80b80d2 010000d4";
  const writePath = join(scratch, "sec-write.elf");
  writeFileSync(writePath, arm64Elf({ codeHex: HUGE_WRITE_UNMAPPED }));
  const rWrite = runCli(["run-elf", "--unverified", "--elf", writePath, "--json"]);
  assert.equal(rWrite.status, 0, rWrite.stdout + rWrite.stderr);
  const jWrite = JSON.parse(rWrite.stdout) as { outcome: string; exit: number };
  assert.equal(jWrite.outcome, "exited");
  assert.equal(jWrite.exit, 242); // -EFAULT (-14 & 0xff)

  // Huge munmap (16 GiB -> returns 0 fast) and huge mprotect (16 GiB -> returns -ENOMEM = 244 fast).
  //   movz x0, #0x4000, lsl #16   -> 00 00 a8 d2
  //   movz x1, #0x0004, lsl #32   -> 81 00 c0 d2
  //   movz x8, #215               -> e8 1a 80 d2  (SYS_munmap)
  //   svc  #0                     -> 01 00 00 d4
  //   movz x0, #0x4000, lsl #16   -> 00 00 a8 d2
  //   movz x1, #0x0004, lsl #32   -> 81 00 c0 d2
  //   movz x2, #1                 -> 22 00 80 d2  (PROT_READ)
  //   movz x8, #226               -> 48 1c 80 d2  (SYS_mprotect)
  //   svc  #0                     -> 01 00 00 d4
  //   movz x8, #94                -> c8 0b 80 d2  (SYS_exit_group)
  //   svc  #0                     -> 01 00 00 d4
  const HUGE_MUNMAP_MPROTECT =
    "0000a8d2 8100c0d2 e81a80d2 010000d4 0000a8d2 8100c0d2 220080d2 481c80d2 010000d4 c80b80d2 010000d4";
  const mpPath = join(scratch, "sec-mp.elf");
  writeFileSync(mpPath, arm64Elf({ codeHex: HUGE_MUNMAP_MPROTECT }));
  const rMp = runCli(["run-elf", "--unverified", "--elf", mpPath, "--timeout-ms", "1500", "--json"]);
  assert.equal(rMp.status, 0, rMp.stdout + rMp.stderr);
  assert.equal((JSON.parse(rMp.stdout) as { exit: number }).exit, 244); // -ENOMEM

  // Huge writev(1, sp, 1) with iov = { base: 0x0, len: 1 GiB } -> -EFAULT (242) fast.
  //   sub  sp, sp, #16            -> ff 43 00 d1
  //   str  xzr, [sp]              -> ff 03 00 f9  (iov_base = 0)
  //   movz x9, #0x4000, lsl #16   -> 09 00 a8 d2  (1 GiB)
  //   str  x9, [sp, #8]           -> e9 07 00 f9  (iov_len = 1 GiB)
  //   movz x0, #1                 -> 20 00 80 d2
  //   add  x1, sp, #0             -> e1 03 00 91
  //   movz x2, #1                 -> 22 00 80 d2
  //   movz x8, #66                -> 48 08 80 d2  (SYS_writev)
  //   svc  #0                     -> 01 00 00 d4
  //   movz x8, #94                -> c8 0b 80 d2  (SYS_exit_group)
  //   svc  #0                     -> 01 00 00 d4
  const HUGE_WRITEV_UNMAPPED =
    "ff4300d1 ff0300f9 0900a8d2 e90700f9 200080d2 e1030091 220080d2 480880d2 010000d4 c80b80d2 010000d4";
  const wvPath = join(scratch, "sec-writev.elf");
  writeFileSync(wvPath, arm64Elf({ codeHex: HUGE_WRITEV_UNMAPPED }));
  const rWv = runCli(["run-elf", "--unverified", "--elf", wvPath, "--json"]);
  assert.equal(rWv.status, 0, rWv.stdout + rWv.stderr);
  assert.equal((JSON.parse(rWv.stdout) as { exit: number }).exit, 242); // -EFAULT
});

test("NEON ld1/st1 multiple-structure and scalar FP fmadd/fmsub/fnmadd/fnmsub execute accurately", () => {
  // 1. LD1 {v0.8b}, [x0] (0x0c407000) + ST1 {v0.8b}, [sp] (0x0c0073e0) + LD1 {v1.8b}, [sp], #8 (0x0cdf73e1) + ADDV b0, v1.8b + UMOV w0, v0.b[0]
  // Input: [1, 2, 3, 4, 5, 6, 7, 8] -> sum = 36.
  //   sub  sp, sp, #16            -> ff 43 00 d1
  //   ld1  {v0.8b}, [x0]          -> 00 70 40 0c
  //   st1  {v0.8b}, [sp]          -> e0 73 00 0c
  //   ld1  {v1.8b}, [sp], #8      -> e1 73 df 0c  (post-index sp += 8)
  //   add  sp, sp, #8             -> ff 23 00 91  (restore sp to 16-byte aligned entry)
  //   addv b0, v1.8b              -> 20 b8 31 0e
  //   umov w0, v0.b[0]            -> 00 3c 01 0e
  //   ret                         -> c0 03 5f d6
  const ld1Hex = "ff4300d1 0070400c e073000c e173df0c ff230091 20b8310e 003c010e c0035fd6";
  const rLd1 = runCli([
    "run-leaf",
    "--target", "linux-aarch64",
    "--unverified",
    "--code-hex", compactHex(ld1Hex),
    "--stdin-hex", "0102030405060708",
    "--json",
  ]);
  assert.equal(rLd1.status, 0, rLd1.stdout + rLd1.stderr);
  assert.equal((JSON.parse(rLd1.stdout) as { resultDec: string }).resultDec, "36");

  // 2. Scalar FP 3-source: fmadd d0, d1, d2, d3 -> 3.0 + 10.0 * 2.0 = 23.0; fmsub d0, d1, d2, d0 -> 23.0 - 20.0 = 3.0;
  //    fnmadd d0, d1, d2, d0 -> -(3.0 + 20.0) = -23.0; fnmsub d0, d1, d2, d0 -> -(-23.0 - 20.0) = 43.0
  //   scvtf  d1, x1               -> 21 00 62 9e  (d1 = 10.0)
  //   fmov   d2, #2.0             -> 02 10 60 1e  (imm8 = 0x00 -> 2.0)
  //   fmov   d3, #3.0             -> 03 10 61 1e  (imm8 = 0x08 -> 3.0)
  //   fmadd  d0, d1, d2, d3       -> 20 0c 42 1f  (ftype=1, o1=0, rm=2, o0=0, ra=3, rn=1, rd=0)
  //   fmsub  d0, d1, d2, d0       -> 20 80 42 1f  (ftype=1, o1=0, rm=2, o0=1, ra=0, rn=1, rd=0)
  //   fnmadd d0, d1, d2, d0       -> 20 00 62 1f  (ftype=1, o1=1, rm=2, o0=0, ra=0, rn=1, rd=0)
  //   fnmsub d0, d1, d2, d0       -> 20 80 62 1f  (ftype=1, o1=1, rm=2, o0=1, ra=0, rn=1, rd=0)
  //   fcvtzs x0, d0               -> 00 00 78 9e
  //   ret                         -> c0 03 5f d6
  const fmaHex = "2100629e 0210601e 0310611e 200c421f 2080421f 2000621f 2080621f 0000789e c0035fd6";
  const rFma = runCli([
    "run-leaf",
    "--target", "linux-aarch64",
    "--unverified",
    "--code-hex", compactHex(fmaHex),
    "--stdin-hex", "00010203040506070809",
    "--json",
  ]);
  assert.equal(rFma.status, 0, rFma.stdout + rFma.stderr);
  assert.equal((JSON.parse(rFma.stdout) as { resultDec: string }).resultDec, "43");

  // 3. NEON 32-bit SSHR/USHR by immediate #32: sshr(-5, 32) -> -1 (0xffffffff), ushr(7, 32) -> 0.
  //    Sum w0 = 0xffffffff + 0 = 0xffffffff (4294967295 zero-extended in x0); buggy >> 32 / >>> 32 would give 2.
  const shr32Hex =
    "82008012 400c044e 0004204f e3008052 610c044e 2104206f 0000261e 2400261e 0000040b c0035fd6";
  const rShr32 = runCli([
    "run-leaf",
    "--target", "linux-aarch64",
    "--unverified",
    "--code-hex", compactHex(shr32Hex),
    "--stdin-hex", "",
    "--json",
  ]);
  assert.equal(rShr32.status, 0, rShr32.stdout + rShr32.stderr);
  assert.equal((JSON.parse(rShr32.stdout) as { resultDec: string }).resultDec, "4294967295");
});

test("tight mmap and 4 MiB write syscall loops stop near --timeout-ms", () => {
  // 1. Tight 3-instruction mmap(0, 256 MiB, RW, ANON) loop with --timeout-ms 100.
  const MMAP_LOOP =
    "0100a2d2 620080d2 430480d2 04008092 050080d2 c81b80d2 000080d2 010000d4 feffff17";
  const mmapLoopPath = join(scratch, "sec-mmap-loop.elf");
  writeFileSync(mmapLoopPath, arm64Elf({ codeHex: MMAP_LOOP }));
  const t0 = performance.now();
  const rMmapLoop = runCli([
    "run-elf", "--unverified", "--elf", mmapLoopPath, "--rss-bytes", "300000000", "--timeout-ms", "100", "--timings", "--json",
  ]);
  const wallMmapMs = performance.now() - t0;
  assert.equal(rMmapLoop.status, 1, rMmapLoop.stdout + rMmapLoop.stderr);
  const jMmapLoop = JSON.parse(rMmapLoop.stdout) as { outcome: string; wallUs: number };
  assert.equal(jMmapLoop.outcome, "timeout");
  assert.ok(jMmapLoop.wallUs < 1_000_000, `mmap loop ran ${String(jMmapLoop.wallUs)} us (> 1s for 100ms timeout)`);
  assert.ok(wallMmapMs < 5_000, `mmap loop CLI took ${String(Math.round(wallMmapMs))} ms`);

  // 2. Map a 4 MiB RW buffer, then run a tight 3-instruction write(1, buf, 4 MiB) loop with --timeout-ms 100.
  const WRITE_4M_LOOP =
    "000080d2 0108a0d2 620080d2 430480d2 04008092 050080d2 c81b80d2 010000d4 " +
    "e90300aa e10309aa 0208a0d2 080880d2 200080d2 010000d4 feffff17";
  const writeLoopPath = join(scratch, "sec-write4m-loop.elf");
  writeFileSync(writeLoopPath, arm64Elf({ codeHex: WRITE_4M_LOOP }));
  const t1 = performance.now();
  const rWriteLoop = runCli([
    "run-elf", "--unverified", "--elf", writeLoopPath, "--timeout-ms", "100", "--timings", "--json",
  ]);
  const wallWriteMs = performance.now() - t1;
  assert.equal(rWriteLoop.status, 1, rWriteLoop.stdout + rWriteLoop.stderr);
  const jWriteLoop = JSON.parse(rWriteLoop.stdout) as { outcome: string; wallUs: number };
  assert.equal(jWriteLoop.outcome, "timeout");
  assert.ok(jWriteLoop.wallUs < 1_000_000, `4 MiB write loop ran ${String(jWriteLoop.wallUs)} us (> 1s for 100ms timeout)`);
  assert.ok(wallWriteMs < 5_000, `4 MiB write loop CLI took ${String(Math.round(wallWriteMs))} ms`);
});

test("PAC retaa and retab execute in verified leaves and fail closed when unpaired", () => {
  // Positive 1: `paciasp; mov x0, x1; add x0, x0, #1; retaa`
  const retaaHex = "3f2303d5 e00301aa 00040091 ff0b5fd6";
  const rIa = runCli([
    "run-leaf",
    "--target", "linux-aarch64",
    "--code-hex", compactHex(retaaHex),
    "--stdin-hex", "616263",
    "--json",
  ]);
  assert.equal(rIa.status, 0, rIa.stdout + rIa.stderr);
  const jIa = JSON.parse(rIa.stdout) as { outcome: string; resultDec: string; verified: boolean };
  assert.equal(jIa.outcome, "returned");
  assert.equal(jIa.verified, true);
  assert.equal(jIa.resultDec, "4");

  // Positive 2: `pacibsp; mov x0, x1; retab`
  const retabHex = "7f2303d5 e00301aa ff0f5fd6";
  const rIb = runCli([
    "run-leaf",
    "--target", "linux-aarch64",
    "--code-hex", compactHex(retabHex),
    "--stdin-hex", "6162636465",
    "--json",
  ]);
  assert.equal(rIb.status, 0, rIb.stdout + rIb.stderr);
  const jIb = JSON.parse(rIb.stdout) as { outcome: string; resultDec: string; verified: boolean };
  assert.equal(jIb.outcome, "returned");
  assert.equal(jIb.verified, true);
  assert.equal(jIb.resultDec, "5");

  // Negative: unpaired `retaa` without `paciasp` is refused before execution.
  const badHex = "e00301aa ff0b5fd6";
  const rBad = runCli([
    "run-leaf",
    "--target", "linux-aarch64",
    "--code-hex", compactHex(badHex),
    "--stdin-hex", "",
    "--json",
  ]);
  assert.equal(rBad.status, 1);
  const jBad = JSON.parse(rBad.stdout) as { ok: boolean; error: string; code: string };
  assert.equal(jBad.ok, false);
  assert.equal(jBad.error, "unverified");
  assert.equal(jBad.code, "pac-mismatch");
});

test("arm64 emulator handles futex wait/wake and prctl PR_SET_NO_NEW_PRIVS", () => {
  // 1. FUTEX_WAIT value mismatch -> -EAGAIN (-11 => exit 245)
  const FUTEX_WAIT_MISMATCH =
    "ff4300d1 e9008052 e90300b9 e0030091 010080d2 220180d2 030080d2 480c80d2 010000d4 c80b80d2 010000d4";
  const fwPath = join(scratch, "futex-wait-mismatch.elf");
  writeFileSync(fwPath, arm64Elf({ codeHex: FUTEX_WAIT_MISMATCH }));
  const rFw = runCli(["run-elf", "--unverified", "--elf", fwPath, "--allow-syscalls", "futex,exit_group", "--json"]);
  assert.equal(rFw.status, 0, rFw.stdout + rFw.stderr);
  assert.equal((JSON.parse(rFw.stdout) as { exit: number }).exit, 245);

  // 2. FUTEX_WAKE on valid stack word -> 0
  const FUTEX_WAKE_OK =
    "ff4300d1 ff0300b9 e0030091 210080d2 220080d2 480c80d2 010000d4 c80b80d2 010000d4";
  const fwkPath = join(scratch, "futex-wake-ok.elf");
  writeFileSync(fwkPath, arm64Elf({ codeHex: FUTEX_WAKE_OK }));
  const rFwk = runCli(["run-elf", "--unverified", "--elf", fwkPath, "--allow-syscalls", "futex,exit_group", "--json"]);
  assert.equal(rFwk.status, 0, rFwk.stdout + rFwk.stderr);
  assert.equal((JSON.parse(rFwk.stdout) as { exit: number }).exit, 0);

  // 3. Negative: FUTEX_WAIT on unaligned address (sp + 1) -> -EINVAL (-22 => exit 234)
  const FUTEX_UNALIGNED =
    "ff4300d1 e0070091 010080d2 020080d2 030080d2 480c80d2 010000d4 c80b80d2 010000d4";
  const fuPath = join(scratch, "futex-unaligned.elf");
  writeFileSync(fuPath, arm64Elf({ codeHex: FUTEX_UNALIGNED }));
  const rFu = runCli(["run-elf", "--unverified", "--elf", fuPath, "--allow-syscalls", "futex,exit_group", "--json"]);
  assert.equal(rFu.status, 0, rFu.stdout + rFu.stderr);
  assert.equal((JSON.parse(rFu.stdout) as { exit: number }).exit, 234);

  // 3b. Matching FUTEX_WAIT with NULL timeout -> blocks until runner timeout (never returns to guest)
  const FUTEX_WAIT_MATCH_INF =
    "ff4300d1 e9008052 e90300b9 e0030091 010080d2 e20080d2 030080d2 480c80d2 010000d4 000080d2 c80b80d2 010000d4";
  const fwInfPath = join(scratch, "futex-wait-match-inf.elf");
  writeFileSync(fwInfPath, arm64Elf({ codeHex: FUTEX_WAIT_MATCH_INF }));
  const rFwInf = runCli(["run-elf", "--unverified", "--elf", fwInfPath, "--allow-syscalls", "futex,exit_group", "--timeout-ms", "50", "--json"]);
  assert.equal(rFwInf.status, 1, rFwInf.stdout + rFwInf.stderr);
  const jFwInf = JSON.parse(rFwInf.stdout) as { ok: boolean; outcome: string; exit: number };
  assert.equal(jFwInf.ok, false);
  assert.equal(jFwInf.outcome, "timeout");
  assert.equal(jFwInf.exit, 137);

  // 3c. Matching FUTEX_WAIT with 10s timeout under 50ms runner timeout -> runner times out before guest timeout path
  const FUTEX_WAIT_MATCH_LONG =
    "ff8300d1 e9008052 e90300b9 490180d2 e90b00f9 ff0f00f9 e0030091 010080d2 e20080d2 e3430091 480c80d2 010000d4 000080d2 c80b80d2 010000d4";
  const fwLongPath = join(scratch, "futex-wait-match-long.elf");
  writeFileSync(fwLongPath, arm64Elf({ codeHex: FUTEX_WAIT_MATCH_LONG }));
  const rFwLong = runCli(["run-elf", "--unverified", "--elf", fwLongPath, "--allow-syscalls", "futex,exit_group", "--timeout-ms", "50", "--json"]);
  assert.equal(rFwLong.status, 1, rFwLong.stdout + rFwLong.stderr);
  const jFwLong = JSON.parse(rFwLong.stdout) as { ok: boolean; outcome: string; exit: number };
  assert.equal(jFwLong.ok, false);
  assert.equal(jFwLong.outcome, "timeout");
  assert.equal(jFwLong.exit, 137);

  // 3d. Matching FUTEX_WAIT with 0s/0ns timeout -> -ETIMEDOUT (-110 => exit 146)
  const FUTEX_WAIT_MATCH_ZERO =
    "ff8300d1 e9008052 e90300b9 ff0b00f9 ff0f00f9 e0030091 010080d2 e20080d2 e3430091 480c80d2 010000d4 c80b80d2 010000d4";
  const fwZeroPath = join(scratch, "futex-wait-match-zero.elf");
  writeFileSync(fwZeroPath, arm64Elf({ codeHex: FUTEX_WAIT_MATCH_ZERO }));
  const rFwZero = runCli(["run-elf", "--unverified", "--elf", fwZeroPath, "--allow-syscalls", "futex,exit_group", "--json"]);
  assert.equal(rFwZero.status, 0, rFwZero.stdout + rFwZero.stderr);
  assert.equal((JSON.parse(rFwZero.stdout) as { exit: number }).exit, 146);

  // 3e. Negative: FUTEX_WAIT with negative tv_sec (-1) -> -EINVAL (-22 => exit 234)
  const FUTEX_WAIT_BAD_TS =
    "ff8300d1 e9008052 e90300b9 09008092 e90b00f9 ff0f00f9 e0030091 010080d2 e20080d2 e3430091 480c80d2 010000d4 c80b80d2 010000d4";
  const fwBadTsPath = join(scratch, "futex-wait-bad-ts.elf");
  writeFileSync(fwBadTsPath, arm64Elf({ codeHex: FUTEX_WAIT_BAD_TS }));
  const rFwBadTs = runCli(["run-elf", "--unverified", "--elf", fwBadTsPath, "--allow-syscalls", "futex,exit_group", "--json"]);
  assert.equal(rFwBadTs.status, 0, rFwBadTs.stdout + rFwBadTs.stderr);
  assert.equal((JSON.parse(rFwBadTs.stdout) as { exit: number }).exit, 234);

  // 3f. Finite matching FUTEX_WAIT (1s under 5s timeout) advances clock_gettime by >= 1s
  const FUTEX_WAIT_ADVANCES_CLOCK =
    "ffc300d1 e9008052 e90300b9 200080d2 e1430091 280e80d2 010000d4 ea0b40f9 " +
    "290080d2 e91300f9 ff1700f9 e0030091 010080d2 e20080d2 e3830091 480c80d2 " +
    "010000d4 200080d2 e1430091 280e80d2 010000d4 eb0b40f9 60010acb c80b80d2 010000d4";
  const fwClkPath = join(scratch, "futex-wait-clock.elf");
  writeFileSync(fwClkPath, arm64Elf({ codeHex: FUTEX_WAIT_ADVANCES_CLOCK }));
  const rFwClk = runCli([
    "run-elf", "--unverified", "--elf", fwClkPath,
    "--allow-syscalls", "clock_gettime,futex,exit_group",
    "--timeout-ms", "5000", "--json",
  ]);
  assert.equal(rFwClk.status, 0, rFwClk.stdout + rFwClk.stderr);
  const jFwClk = JSON.parse(rFwClk.stdout) as { ok: boolean; exit: number };
  assert.equal(jFwClk.ok, true);
  assert.ok(jFwClk.exit >= 1 && jFwClk.exit <= 3, `expected clock_gettime delta >= 1s, got ${String(jFwClk.exit)}`);

  // 4. prctl(PR_SET_NO_NEW_PRIVS=38, 1, 0, 0, 0) -> 0 when allowed, seccomp when undeclared
  const PRCTL_NNP =
    "c00480d2 210080d2 020080d2 030080d2 040080d2 e81480d2 010000d4 c80b80d2 010000d4";
  const prPath = join(scratch, "prctl-nnp.elf");
  writeFileSync(prPath, arm64Elf({ codeHex: PRCTL_NNP }));
  const rPrOk = runCli(["run-elf", "--unverified", "--elf", prPath, "--allow-syscalls", "prctl,exit_group", "--json"]);
  assert.equal(rPrOk.status, 0, rPrOk.stdout + rPrOk.stderr);
  assert.equal((JSON.parse(rPrOk.stdout) as { exit: number }).exit, 0);
  const rPrSec = runCli(["run-elf", "--unverified", "--elf", prPath, "--allow-syscalls", "exit_group", "--json"]);
  assert.equal(rPrSec.status, 1);
  assert.equal((JSON.parse(rPrSec.stdout) as { outcome: string }).outcome, "seccomp");
});

test("zero test runs public cases under zerolang-neon-arm64-v1 profile", () => {
  const projDir = join(scratch, "neon-project-test");
  const testsPath = join(scratch, "neon-public.json");
  writeFileSync(
    testsPath,
    JSON.stringify({
      cases: [
        { name: "empty", stdin_hex: "", stdout: "0\n", exit: 0 },
        { name: "four-bytes", stdin_hex: "61626364", stdout: "4\n", exit: 0 },
      ],
    }),
  );
  // NEON leaf: `movi v0.16b, #0; mov x0, x1; ret` (requires zerolang-neon-arm64-v1, rejected by leaf-arm64-v1)
  const neonLeaf = "00 e4 00 4f e0 03 01 aa c0 03 5f d6";
  const created = runCli([
    "create",
    projDir,
    "--target", "linux-aarch64",
    "--template", "elf64-pie-neon-arm64",
    "--leaf", neonLeaf,
    "--tests-file", testsPath,
  ]);
  assert.equal(created.status, 0, created.stdout + created.stderr);

  const tested = runCli(["test", "--project", projDir]);
  assert.equal(tested.status, 0, tested.stdout + tested.stderr);
  const body = JSON.parse(tested.stdout) as { ok: boolean; executed: boolean; cases: { name: string; ok: boolean }[] };
  assert.equal(body.ok, true);
  assert.equal(body.executed, true);
  assert.equal(body.cases.length, 2);
  assert.equal(body.cases[0]?.ok, true);
  assert.equal(body.cases[1]?.ok, true);
});
