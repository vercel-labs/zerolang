/**
 * Hardware breakpoints and watchpoints: `DR0`-`DR3` and `DR7`, armed from the command line.
 *
 * Every program here is written out by hand in `elf-fixture.ts`, header bytes included.
 * Nothing assembles or generates an instruction. A slot is a debug register, never a
 * breakpoint opcode in a guest byte, so the bytes that run are the bytes the caller gave.
 */
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import assert from "node:assert/strict";
import { after, before, test } from "node:test";

import {
  DEFAULT_LIMITS,
  buildGuest,
  elfArguments,
  guestArguments,
  guestBinaryPath,
  runElf,
  type ElfRequest,
  type GuestRequest,
  type Watchpoint,
} from "../src/host/guest-exec.ts";
import type { GuestRun } from "../src/host/protocol.ts";
import { ROOT, runCli } from "./harness.ts";
import {
  CODE_OFFSET,
  CODE_VA,
  DATA_VA,
  LOAD_DATA_BYTE,
  LOOP_STORE,
  STORE_DATA_BYTE,
  elfImage,
  type ImageOptions,
} from "./elf-fixture.ts";

let scratch: string = "";

function elfFile(name: string, bytes: Uint8Array): string {
  const path: string = join(scratch, name);
  writeFileSync(path, bytes);
  return path;
}

function request(elf: Uint8Array, overrides?: Partial<ElfRequest>): ElfRequest {
  return {
    elf,
    argv: [],
    stdin: new Uint8Array(0),
    fixtureDir: null,
    allowSyscalls: "elf-static",
    limits: DEFAULT_LIMITS,
    maxCode: 16 * 1024 * 1024,
    maxInput: 1024 * 1024,
    stackBytes: 64 * 1024,
    requireNamespaces: true,
    ...overrides,
  };
}

function run(image: Uint8Array, overrides?: Partial<ElfRequest>): GuestRun {
  const reply = runElf(request(image, overrides));
  assert.equal(reply.error, "", `guest-exec --elf: ${reply.error} ${reply.detail}`);
  return reply.run;
}

/** The loop program, with a writable data segment for the watchpoint tests. */
function loopImage(options?: Partial<ImageOptions>): Uint8Array {
  return elfImage({ codeHex: LOOP_STORE, dataHex: "00", dataWrite: true, ...options });
}

/** The image as a hex source, eight bytes a line, with an annotation on named offsets. */
function hexSource(image: Uint8Array, notes: readonly { at: number; text: string }[]): string {
  const lines: string[] = [];
  for (let offset = 0; offset < image.length; offset += 8) {
    const chunk: string[] = [];
    for (let i = offset; i < Math.min(offset + 8, image.length); i++) {
      chunk.push((image[i] as number).toString(16).padStart(2, "0"));
    }
    let text: string = chunk.join(" ");
    for (const note of notes) {
      if (note.at === offset) text += " ; " + note.text;
    }
    lines.push(text);
  }
  return lines.join("\n") + "\n";
}

/** The line a hex source of eight-byte lines puts an image offset on. */
function lineOf(offset: number): number {
  return Math.floor(offset / 8) + 1;
}

before(() => {
  if (process.cwd() !== ROOT) process.chdir(ROOT);
  const built = buildGuest();
  assert.equal(built.error, "", `building native/guest-exec.c failed: ${built.detail}`);
  assert.equal(guestBinaryPath(), join(ROOT, "dist", "guest-exec"));
  scratch = mkdtempSync(join(tmpdir(), "zerolang-hw-"));
});

after(() => {
  if (scratch !== "") rmSync(scratch, { recursive: true, force: true });
});

/* ---- execute breakpoints --------------------------------------------- */

test("a break offset reports every time the guest reaches it, and the run goes on", () => {
  /* The loop body enters offset 2 three times and the store at 4 runs three times. A hit
   * changes neither the outcome nor the exit status. */
  const result = run(loopImage(), { breakOffsets: [CODE_OFFSET + 2] });
  assert.equal(result.outcome, "exited");
  assert.equal(result.exit, 3);
  assert.equal(result.hwBreakpoints, 1);
  assert.equal(result.hwSlots.length, 1);
  assert.equal(result.hwSlots[0]?.kind, "execute");
  assert.equal(result.hwSlots[0]?.offset, CODE_OFFSET + 2);
  assert.equal(result.hwSlots[0]?.len, 1);
  assert.equal(result.hwSlots[0]?.hits, 3);

  assert.equal(result.hwHits.length, 3);
  assert.equal(result.hwHitsTruncated, false);
  for (const hit of result.hwHits) {
    assert.equal(hit.slot, 0);
    assert.equal(hit.kind, "execute");
    /* An execute breakpoint stops before its instruction, so rip is the breakpoint. */
    assert.equal(hit.offset, CODE_OFFSET + 2);
    assert.equal(hit.rip, "0x" + (CODE_VA + 2).toString(16));
    /* DR6 names slot 0 in bit 0. */
    assert.equal(parseInt(hit.dr6, 16) & 0x1, 1);
  }
  assert.deepEqual(
    result.hwHits.map((hit) => hit.hit),
    [1, 2, 3],
  );
});

test("a run that names no slot arms nothing and reports the empty shape", () => {
  const result = run(loopImage());
  assert.equal(result.hwBreakpoints, 0);
  assert.deepEqual(result.hwSlots, []);
  assert.deepEqual(result.hwHits, []);
  assert.equal(result.hwHitsTruncated, false);
});

test("a hit is never taken for a guest trap, and a guest trap is never a hit", () => {
  /* inc ecx ; int3: the breakpoint at the first instruction fires once, and the int3 after
   * it is still the guest's own trap. DR6 is cleared at every stop, so the sticky bit from
   * the first hit cannot swallow the second stop. */
  const image: Uint8Array = elfImage({ codeHex: "ffc1cc" });
  const armed = run(image, { breakOffsets: [CODE_OFFSET] });
  assert.equal(armed.outcome, "trap");
  assert.equal(armed.exit, 128 + 5);
  assert.equal(armed.hwHits.length, 1);
  assert.equal(armed.hwHits[0]?.offset, CODE_OFFSET);

  const plain = run(image);
  assert.equal(plain.outcome, "trap");
  assert.equal(plain.hwHits.length, 0);
});

/* ---- watchpoints ----------------------------------------------------- */

test("a write watchpoint stops after the instruction that wrote the address", () => {
  const watch: Watchpoint = { addr: DATA_VA, len: 1, access: "w" };
  const result = run(loopImage(), { watchpoints: [watch] });
  assert.equal(result.outcome, "exited");
  assert.equal(result.exit, 3);
  assert.equal(result.hwBreakpoints, 1);
  assert.equal(result.hwSlots[0]?.kind, "write");
  assert.equal(result.hwSlots[0]?.offset, null);
  assert.equal(result.hwSlots[0]?.addr, "0x" + DATA_VA.toString(16));
  assert.equal(result.hwSlots[0]?.hits, 3);

  assert.equal(result.hwHits.length, 3);
  for (const hit of result.hwHits) {
    assert.equal(hit.kind, "write");
    assert.equal(hit.addr, "0x" + DATA_VA.toString(16));
    /* The store is seven bytes at offset 4, so the stop is at offset 11. */
    assert.equal(hit.offset, CODE_OFFSET + 11);
    assert.equal(parseInt(hit.dr6, 16) & 0x1, 1);
  }
});

test("a write watchpoint ignores a read, and the read-or-write one catches it", () => {
  const load: Uint8Array = elfImage({ codeHex: LOAD_DATA_BYTE, dataHex: "07", dataWrite: true });
  const written = run(load, { watchpoints: [{ addr: DATA_VA, len: 1, access: "w" }] });
  assert.equal(written.outcome, "exited");
  assert.equal(written.hwHits.length, 0, "a read does not trip a write watchpoint");

  const both = run(load, { watchpoints: [{ addr: DATA_VA, len: 1, access: "rw" }] });
  assert.equal(both.outcome, "exited");
  assert.equal(both.hwHits.length, 1);
  assert.equal(both.hwSlots[0]?.kind, "read-write");
});

test("a watchpoint nothing touches costs no stop, and a length covers its window", () => {
  const image: Uint8Array = elfImage({ codeHex: STORE_DATA_BYTE, dataHex: "0001020304050607", dataWrite: true });
  /* The store writes one byte at DATA_VA, inside an eight-byte window that starts there. */
  const covered = run(image, { watchpoints: [{ addr: DATA_VA, len: 8, access: "w" }] });
  assert.equal(covered.hwHits.length, 1);

  /* The next window starts past the byte the guest wrote. */
  const past = run(image, { watchpoints: [{ addr: DATA_VA + 8, len: 8, access: "w" }] });
  assert.equal(past.outcome, "exited");
  assert.equal(past.hwHits.length, 0);
});

test("all four slots arm together, breakpoints and watchpoints in one run", () => {
  const result = run(loopImage(), {
    breakOffsets: [CODE_OFFSET, CODE_OFFSET + 11],
    watchpoints: [
      { addr: DATA_VA, len: 1, access: "w" },
      { addr: DATA_VA, len: 8, access: "rw" },
    ],
  });
  assert.equal(result.hwBreakpoints, 4);
  assert.equal(result.hwSlots.length, 4);
  assert.deepEqual(
    result.hwSlots.map((slot) => slot.slot),
    [0, 1, 2, 3],
  );
  assert.deepEqual(
    result.hwSlots.map((slot) => slot.kind),
    ["execute", "execute", "write", "read-write"],
  );
  assert.equal(result.outcome, "exited");
  assert.equal(result.exit, 3);
});

/* ---- refusals -------------------------------------------------------- */

test("a fifth slot, an offset outside the code, and a straddling address are refused", () => {
  const image: Uint8Array = loopImage();
  const five = runElf(
    request(image, {
      breakOffsets: [CODE_OFFSET, CODE_OFFSET + 1, CODE_OFFSET + 2, CODE_OFFSET + 4, CODE_OFFSET + 5],
    }),
  );
  assert.equal(five.error, "too-many-debug-slots");

  const outside = runElf(request(image, { breakOffsets: [0x10] }));
  assert.equal(outside.error, "break-offset-outside-code");
  assert.match(outside.detail, /0x10/);

  /* The image file offset is the coordinate, so the code segment's own offset works and an
   * offset into the header does not. */
  const inHeader = runElf(request(image, { breakOffsets: [0] }));
  assert.equal(inHeader.error, "break-offset-outside-code");
});

test("the command line refuses a slot it cannot arm", () => {
  const image: Uint8Array = loopImage();
  const elfPath: string = elfFile("loop.elf", image);

  const unaligned = runCli(["run-elf", "--unverified", "--elf", elfPath, "--watch-addr", "0x402001:2:w", "--json"]);
  assert.equal(unaligned.status, 2);
  assert.equal((JSON.parse(unaligned.stderr) as { error: string }).error, "watch-address-unaligned");

  const mangled = runCli(["run-elf", "--unverified", "--elf", elfPath, "--watch-addr", "0x402000:3:w", "--json"]);
  assert.equal(mangled.status, 2);
  assert.equal((JSON.parse(mangled.stderr) as { error: string }).error, "usage");

  const outside = runCli(["run-elf", "--unverified", "--elf", elfPath, "--break-offset", "0x20", "--json"]);
  assert.equal(outside.status, 2);
  assert.equal((JSON.parse(outside.stderr) as { error: string }).error, "break-offset-outside-code");

  const five = runCli([
    "run-elf", "--unverified", "--elf", elfPath,
    "--break-offset", "0x1000", "--break-offset", "0x1001", "--break-offset", "0x1002",
    "--break-offset", "0x1003", "--break-offset", "0x1004", "--json",
  ]);
  assert.equal(five.status, 2);
  assert.equal((JSON.parse(five.stderr) as { error: string }).error, "too-many-debug-slots");

  /* A leaf has its own bytes as the coordinate, and an offset past them names nothing. */
  const leafOut = runCli(["run-leaf", "--code-hex", "31c0c3", "--break-offset", "4096", "--json"]);
  assert.equal(leafOut.status, 2);
  assert.equal((JSON.parse(leafOut.stderr) as { error: string }).error, "break-offset-outside-code");
});

/* ---- the source line of a hit ---------------------------------------- */

test("run-elf reports the hex source line each hit landed on", () => {
  const image: Uint8Array = loopImage();
  const elfPath: string = elfFile("sourced.elf", image);
  const sourcePath: string = join(scratch, "sourced.hex");
  writeFileSync(
    sourcePath,
    hexSource(image, [
      { at: CODE_OFFSET, text: "loop_head: the body runs three times" },
      { at: CODE_OFFSET + 8, text: "the counter" },
    ]),
  );

  const atHead = runCli([
    "run-elf", "--unverified", "--elf", elfPath, "--source", sourcePath, "--break-offset", "0x1000", "--json",
  ]);
  assert.equal(atHead.status, 0);
  const head = JSON.parse(atHead.stdout) as {
    hwHits: { offset: number; source: { line: number; label: string | null; authorComment: string } | null }[];
  };
  assert.equal(head.hwHits.length, 1);
  assert.equal(head.hwHits[0]?.offset, CODE_OFFSET);
  assert.equal(head.hwHits[0]?.source?.line, lineOf(CODE_OFFSET));
  assert.equal(head.hwHits[0]?.source?.label, "loop_head");
  assert.equal(head.hwHits[0]?.source?.authorComment, "the body runs three times");

  /* A watch hit's line is the instruction after the store, which is what rip names. */
  const watched = runCli([
    "run-elf", "--unverified", "--elf", elfPath, "--source", sourcePath, "--watch-addr", "0x402000:1:w", "--json",
  ]);
  assert.equal(watched.status, 0);
  const body = JSON.parse(watched.stdout) as {
    hwHits: { offset: number; source: { line: number; authorComment: string } | null }[];
  };
  assert.equal(body.hwHits.length, 3);
  assert.equal(body.hwHits[0]?.offset, CODE_OFFSET + 11);
  assert.equal(body.hwHits[0]?.source?.line, lineOf(CODE_OFFSET + 11));
  assert.equal(body.hwHits[0]?.source?.authorComment, "the counter");
});

test("trace-leaf reports the same hits and keeps one trace step per instruction", () => {
  const code: string = "31c031d231c9c3";
  const sourcePath: string = join(scratch, "sum.hex");
  writeFileSync(sourcePath, "; leaf: four instructions\n31 c0  ; xor eax, eax\n31 d2  ; xor edx, edx\n31 c9  ; xor ecx, ecx\nc3     ; ret\n");

  const plain = runCli(["trace-leaf", "--code-hex", code, "--max-steps", "16", "--json"]);
  assert.equal(plain.status, 0);
  const bare = JSON.parse(plain.stdout) as { steps: number; hwHits: unknown[] };

  const stopped = runCli([
    "trace-leaf", "--code-hex", code, "--max-steps", "16", "--source", sourcePath, "--break-offset", "2", "--json",
  ]);
  assert.equal(stopped.status, 0);
  const report = JSON.parse(stopped.stdout) as {
    steps: number;
    trace: { offset: number }[];
    hwHits: { offset: number; source: { line: number; authorComment: string } | null }[];
  };
  /* The breakpoint stop happens before its instruction runs, so it is not a step. */
  assert.equal(report.steps, bare.steps);
  assert.deepEqual(
    report.trace.map((step) => step.offset),
    [0, 2, 4, 6],
  );
  assert.equal(report.hwHits.length, 1);
  assert.equal(report.hwHits[0]?.offset, 2);
  assert.equal(report.hwHits[0]?.source?.line, 3);
  assert.equal(report.hwHits[0]?.source?.authorComment, "xor edx, edx");

  /* A leaf watchpoint on the stack's first slot catches the run's own entry push, and the
   * run still reports the thread unchanged. */
  const watched = runCli([
    "run-leaf", "--code-hex", code, "--watch-addr", "0x30010ff8:8:rw", "--json",
  ]);
  assert.equal(watched.status, 0);
  const stack = JSON.parse(watched.stdout) as { hwHits: { addr: string; kind: string }[] };
  assert.ok(stack.hwHits.length >= 1);
  assert.equal(stack.hwHits[0]?.addr, "0x30010ff8");
  assert.equal(stack.hwHits[0]?.kind, "read-write");
});

/* ---- what the host asks the helper for ------------------------------- */

test("every offset the host writes is one the helper reads", () => {
  /* The host writes an offset in hexadecimal, so offset 13 travels as `0xd`. A leading
   * digit that is a letter is still a digit, and offset 13 is the `add` in the loop body,
   * reached once per input byte. */
  const leaf: string = "31c04885f6741131d20fb60c174801c848ffc24839f272f1c3";
  const stopped = runCli([
    "run-leaf", "--code-hex", leaf, "--stdin-hex", "6162", "--break-offset", "13", "--json",
  ]);
  assert.equal(stopped.status, 0, stopped.stderr);
  const report = JSON.parse(stopped.stdout) as { hwHits: { offset: number }[] };
  assert.equal(report.hwHits.length, 2);
  for (const hit of report.hwHits) assert.equal(hit.offset, 13);

  /* A watch address whose leading digit is a letter takes the same path. An address in no
   * mapping still arms, and simply takes no stop. */
  const watched = runCli(["run-leaf", "--code-hex", leaf, "--watch-addr", "0xa000:1:w", "--json"]);
  assert.equal(watched.status, 0, watched.stderr);
  const armed = JSON.parse(watched.stdout) as { hwSlots: { addr: string }[]; hwHits: unknown[] };
  assert.equal(armed.hwSlots[0]?.addr, "0xa000");
  assert.equal(armed.hwHits.length, 0);

  /* Hexadecimal and decimal spellings of the same slot are the same run. */
  const spelled = runCli([
    "run-leaf", "--code-hex", leaf, "--stdin-hex", "6162", "--break-offset", "0xd", "--json",
  ]);
  assert.equal(spelled.status, 0, spelled.stderr);
  assert.equal((JSON.parse(spelled.stdout) as { hwHits: unknown[] }).hwHits.length, 2);
});

test("the host passes each slot to the helper in the order it was named", () => {
  const image: Uint8Array = loopImage();
  const elf = elfArguments(
    request(image, {
      breakOffsets: [0x1002],
      watchpoints: [
        { addr: DATA_VA, len: 1, access: "w" },
        { addr: DATA_VA, len: 8, access: "rw" },
      ],
    }),
    "image.elf",
    "stdin.bin",
  );
  assert.equal(elf[elf.indexOf("--break-offset") + 1], "0x1002");
  const watches: number = elf.filter((arg) => arg === "--watch-addr").length;
  assert.equal(watches, 2);
  assert.equal(elf[elf.indexOf("--watch-addr") + 1], "0x402000:1:w");
  assert.equal(elf.lastIndexOf("0x402000:8:rw") > 0, true);

  const leaf: GuestRequest = {
    code: new Uint8Array([0x31, 0xc0, 0xc3]),
    stdin: new Uint8Array(0),
    limits: DEFAULT_LIMITS,
    trace: false,
    maxSteps: 16,
    unverified: false,
    requireNamespaces: true,
    breakOffsets: [0],
  };
  const args: string[] = guestArguments(leaf, "code.bin", "stdin.bin");
  assert.equal(args[args.indexOf("--break-offset") + 1], "0x0");
  /* A request that names no slot asks for none. */
  const none: string[] = guestArguments({ ...leaf, breakOffsets: undefined }, "code.bin", "stdin.bin");
  assert.equal(none.includes("--break-offset"), false);
  assert.equal(none.includes("--watch-addr"), false);
});

test("the helper arms the slots from DR0-DR3 and reads DR6 at every stop", () => {
  /* The registers are the only way a slot exists: no byte of the guest is rewritten. */
  const helper: string = readFileSync(join(ROOT, "native", "guest-exec.c"), "utf8");
  const archX64: string = readFileSync(join(ROOT, "native", "guest-arch-x64.h"), "utf8");
  assert.equal(archX64.includes("u_debugreg[6]"), true, "the helper reads DR6");
  assert.equal(archX64.includes("u_debugreg[7]"), true, "the helper programs DR7");
  assert.equal(helper.includes("PTRACE_POKETEXT"), false, "the helper never writes a guest byte");
  assert.equal(archX64.includes("PTRACE_POKETEXT"), false, "the x64 arch header never writes a guest byte");
});
