/**
 * The arm64 emulator backend, checked from an x86-64 host.
 *
 * Two emulators are under test. Unicorn runs the hand-written leaves directly, and it is
 * also where a trace and the debug slots come from. `qemu-aarch64` runs the same leaves
 * wrapped in a static ELF64 image, and it runs one static hello, so the two emulators
 * execute identical leaf bytes and their results are compared against each other and
 * against the value each program was written to return.
 *
 * The suite skips, with the reason, when the host has no Unicorn or no `qemu-aarch64`.
 * Both are optional dev dependencies: nothing in `src/` imports this suite or the backend,
 * so neither reaches `dist/zero`.
 */
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { chmodSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";

import {
  COUNT_NEWLINES_LEAF,
  HELLO_CODE,
  HELLO_MESSAGE,
  LENGTH_LEAF,
  SPIN_LEAF,
  SVC_LEAF,
  WRAPPED_COUNT,
  WRAPPED_LENGTH,
  WRAPPED_WRITE,
  WRITE_HELLO_LEAF,
  arm64Elf,
  bytesHex,
  hexBytes,
} from "./emu/arm64-fixture.ts";
import {
  DEFAULT_LEAF_STEPS,
  DEFAULT_TIMEOUT_MS,
  EMU_BACKEND,
  emulatorsMissing,
  probeEmulators,
  runArm64Elf,
  runArm64Leaf,
  useSandboxForTest,
  type ElfRun,
  type LeafRun,
  type WatchSlot,
} from "./emu/arm64.ts";
import { ROOT } from "./harness.ts";

const PROBE = probeEmulators();
const MISSING: string = emulatorsMissing(PROBE);
const SKIP: boolean = MISSING !== "";
const SKIP_REASON: string = "the emulator backend needs " + MISSING;

/** Register a test, or skip it with the reason the host gave. */
function emuTest(name: string, fn: () => void): void {
  if (SKIP) test(name, { skip: SKIP_REASON }, fn);
  else test(name, fn);
}

/**
 * The input every leaf is given: 10 bytes, three of them newlines. The runner maps the
 * buffer at 0x20000 and the code at 0x10000, so a trace's addresses name those ranges.
 */
const INPUT: Uint8Array = new TextEncoder().encode("a\nbb\nccc\nd");
const DATA_BASE: number = 0x20000;
const CODE_BASE: number = 0x10000;

function leaf(
  codeHex: string,
  input: Uint8Array,
  extra?: { trace?: boolean; breaks?: number[]; watch?: WatchSlot[]; maxSteps?: number },
): LeafRun {
  return runArm64Leaf({
    code: hexBytes(codeHex),
    input,
    maxSteps: extra?.maxSteps ?? DEFAULT_LEAF_STEPS,
    timeoutMs: DEFAULT_TIMEOUT_MS,
    trace: extra?.trace === true,
    breaks: extra?.breaks,
    watch: extra?.watch,
  });
}

function elf(image: Uint8Array, timeoutMs: number = DEFAULT_TIMEOUT_MS): ElfRun {
  return runArm64Elf({ elf: image, timeoutMs });
}

/* ---- leaves under both emulators ----------------------------------------- */

emuTest("a leaf returns its length under Unicorn and qemu", () => {
  const underUnicorn: LeafRun = leaf(LENGTH_LEAF, INPUT);
  assert.equal(underUnicorn.backend, EMU_BACKEND);
  assert.equal(underUnicorn.emulator, "unicorn");
  assert.equal(underUnicorn.outcome, "returned");
  assert.equal(underUnicorn.ok, true);
  assert.equal(underUnicorn.resultDec, "10");
  assert.equal(underUnicorn.exit, 10);
  assert.notEqual(underUnicorn.sandbox, "", "every result names its sandbox");

  const underQemu: ElfRun = elf(arm64Elf({ codeHex: WRAPPED_LENGTH.codeHex, dataHex: WRAPPED_LENGTH.dataHex }));
  assert.equal(underQemu.backend, EMU_BACKEND);
  assert.equal(underQemu.emulator, "qemu-aarch64");
  assert.equal(underQemu.outcome, "exited");
  assert.equal(underQemu.exit, 10, "qemu reports the same result as the exit status");
});

emuTest("a leaf that counts newlines agrees under both emulators", () => {
  const underUnicorn: LeafRun = leaf(COUNT_NEWLINES_LEAF, INPUT);
  assert.equal(underUnicorn.outcome, "returned");
  assert.equal(underUnicorn.resultDec, "3");
  assert.ok(underUnicorn.steps > 0);

  const underQemu: ElfRun = elf(arm64Elf({ codeHex: WRAPPED_COUNT.codeHex, dataHex: WRAPPED_COUNT.dataHex }));
  assert.equal(underQemu.outcome, "exited");
  assert.equal(underQemu.exit, 3);
});

emuTest("a leaf that stores into its buffer agrees under both emulators", () => {
  const underUnicorn: LeafRun = leaf(WRITE_HELLO_LEAF, new Uint8Array(5));
  assert.equal(underUnicorn.outcome, "returned");
  assert.equal(underUnicorn.resultDec, "5");
  assert.equal(underUnicorn.memory, bytesHex(new TextEncoder().encode("hello")));

  const underQemu: ElfRun = elf(
    arm64Elf({ codeHex: WRAPPED_WRITE.codeHex, dataHex: WRAPPED_WRITE.dataHex, dataWrite: true }),
  );
  assert.equal(underQemu.outcome, "exited");
  assert.equal(underQemu.exit, 5);
});

emuTest("a static ELF hello prints its message under qemu", () => {
  const run: ElfRun = elf(
    arm64Elf({ codeHex: HELLO_CODE, dataHex: bytesHex(new TextEncoder().encode(HELLO_MESSAGE)) }),
  );
  assert.equal(run.outcome, "exited");
  assert.equal(run.exit, 0);
  assert.equal(run.stdout, bytesHex(new TextEncoder().encode(HELLO_MESSAGE)));
  assert.equal(run.stderr, "");
});

/* ---- trace --------------------------------------------------------------- */

emuTest("a trace names every executed instruction and the registers before it", () => {
  const run: LeafRun = leaf(COUNT_NEWLINES_LEAF, INPUT, { trace: true });
  assert.equal(run.outcome, "returned");
  assert.equal(run.trace.length, run.steps, "every step of the run is in the trace");
  assert.equal(run.trace[0]?.offset, 0);
  assert.equal(run.trace[0]?.pc, "0x" + CODE_BASE.toString(16));
  assert.equal(run.trace[0]?.x0, "0x" + DATA_BASE.toString(16));
  assert.equal(run.trace[0]?.x1, "0xa");

  /* The loop body runs once per byte, and the count runs once per newline: three times in
   * a ten-byte input that holds three. */
  let loads: number = 0;
  let increments: number = 0;
  for (const step of run.trace) {
    if (step.offset === 0x08) loads++;
    if (step.offset === 0x14) increments++;
  }
  assert.equal(loads, 10);
  assert.equal(increments, 3);

  const last = run.trace[run.trace.length - 1];
  assert.equal(last?.offset, 0x24, "the trace ends on the return");
  assert.equal(last?.x0, "0x3", "the count reached x0 before the return ran");
});

/* ---- debug slots --------------------------------------------------------- */

emuTest("a breakpoint stops before its instruction", () => {
  const run: LeafRun = leaf(COUNT_NEWLINES_LEAF, new TextEncoder().encode("a\n"), { breaks: [0x14] });
  assert.equal(run.outcome, "stopped");
  assert.equal(run.ok, true);
  assert.equal(run.stops.length, 1);
  const stop = run.stops[0];
  assert.equal(stop?.kind, "breakpoint");
  assert.equal(stop?.offset, 0x14);
  assert.equal(stop?.pc, "0x" + (CODE_BASE + 0x14).toString(16));
  /* The instruction at 0x14 is `add x2, x2, #1`, and the stop is before it ran: one byte
   * is left to read on the next pass and no byte has been counted yet. */
  assert.equal(stop?.registers.x1, "0x1");
  assert.equal(stop?.registers.x2, "0x0");
  assert.equal(stop?.registers.x3, "0xa");
});

emuTest("a watchpoint stops after the store that touched the byte", () => {
  const run: LeafRun = leaf(WRITE_HELLO_LEAF, new Uint8Array(5), {
    watch: [{ addr: DATA_BASE + 1, size: 1, access: "w" }],
  });
  assert.equal(run.outcome, "stopped");
  assert.equal(run.stops.length, 1);
  const stop = run.stops[0];
  assert.equal(stop?.kind, "watch-write");
  /* The four-byte store at 0x08 covered the watched byte, and the memory already holds
   * what it wrote: the stop follows the access, not precedes it. */
  assert.equal(stop?.addr, DATA_BASE);
  assert.equal(stop?.size, 4);
  assert.equal(stop?.offset, 0x08);
  assert.equal(run.memory.slice(0, 8), "68656c6c");
  assert.equal(run.memory.slice(8), "00", "the store after this one did not run");
});

/* ---- refusals ------------------------------------------------------------ */

emuTest("a leaf that never returns stops at the step limit", () => {
  const run: LeafRun = leaf(SPIN_LEAF, new Uint8Array(0), { maxSteps: 50 });
  assert.equal(run.outcome, "step-limit");
  assert.equal(run.ok, false);
  assert.equal(run.steps, 50);
});

emuTest("a syscall is a trap, not something the backend answers", () => {
  const run: LeafRun = leaf(SVC_LEAF, new Uint8Array(0));
  assert.equal(run.outcome, "trap");
  assert.equal(run.ok, false);
});

emuTest("a read outside the buffer is a fault", () => {
  /* `mov x9, #0x40000` ; `ldr x0, [x9]` ; `ret`, where 0x40000 is mapped by nothing. */
  const run: LeafRun = leaf("8900a0d2 200140f9 c0035fd6", new Uint8Array(0));
  assert.equal(run.outcome, "fault");
  assert.equal(run.ok, false);
  assert.match(run.detail, /UNMAPPED/);
});

emuTest("qemu refuses an image that is not an ELF", () => {
  const run: ElfRun = elf(new TextEncoder().encode("not an elf"));
  assert.equal(run.backend, EMU_BACKEND);
  assert.notEqual(run.exit, 0);
  assert.equal(run.stdout, "");
});

/* ---- the dependency stays out of the shipped binary ---------------------- */

emuTest("no source file imports the emulator backend", () => {
  const files: string[] = readdirSync(join(ROOT, "src"), { recursive: true, encoding: "utf8" }).filter(
    (name: string) => name.endsWith(".ts"),
  );
  assert.ok(files.length > 0, "the source tree was found");
  for (const name of files) {
    const text: string = readFileSync(join(ROOT, "src", name), "utf8");
    assert.equal(text.includes("emu/arm64"), false, name + " imports the emulator backend");
    assert.equal(text.includes("unicorn"), false, name + " mentions unicorn");
  }
});

test("a host with no user namespace refuses both runners instead of spawning an empty executable", () => {
  useSandboxForTest({ kind: "none", file: "", prefix: [] });
  try {
    const leafRun = leaf("d2800020", INPUT); // mov x0, #1
    assert.equal(leafRun.ok, false);
    assert.equal(leafRun.error, "sandbox-unavailable");
    assert.match(String(leafRun.detail), /user namespace/);

    const elfRun = runArm64Elf({ elf: new Uint8Array(64), timeoutMs: DEFAULT_TIMEOUT_MS });
    assert.equal(elfRun.ok, false);
    assert.equal(elfRun.error, "sandbox-unavailable");
    assert.match(String(elfRun.detail), /user namespace/);
  } finally {
    useSandboxForTest(null);
  }
});

/* ---- hardware cross-check regressions ------------------------------------ */

emuTest("initial NZCV is zero so entry flags match clean hardware state", () => {
  /* `cset x0, eq` (`e0 17 9f 9a`) ; `ret` (`c0 03 5f d6`). With NZCV = 0, Z is clear so
   * `cset x0, eq` must produce 0, not 1. */
  const run: LeafRun = leaf("e0179f9a c0035fd6", new Uint8Array(0), { trace: true });
  assert.equal(run.outcome, "returned");
  assert.equal(run.ok, true);
  assert.equal(run.result, "0x0");
  assert.equal(run.trace[0]?.nzcv, "0x0");
});

emuTest("the stack is non-executable so branching into stack bytes faults", () => {
  /* Write `movz x0, #42; ret` (`400580d2 c0035fd6`) onto the stack and branch to it:
   *   0000: ff 43 00 d1   sub  sp, sp, #16
   *   0004: 09 a8 80 d2   movz x9, #0x0540           (low16 of 0xd2800540 = movz x0,#42)
   *   0008: 09 50 ba f2   movk x9, #0xd280, lsl #16
   *   000c: 09 78 c0 f2   movk x9, #0x03c0, lsl #32  (low16 of 0xd65f03c0 = ret)
   *   0010: e9 cb fa f2   movk x9, #0xd65f, lsl #48
   *   0014: e9 03 00 f9   str  x9, [sp]
   *   0018: e9 03 00 91   mov  x9, sp
   *   001c: 20 01 1f d6   br   x9
   */
  const run: LeafRun = leaf(
    "ff4300d1 09a880d2 0950baf2 0978c0f2 e9cbfaf2 e90300f9 e9030091 20011fd6",
    new Uint8Array(0),
  );
  assert.equal(run.outcome, "fault");
  assert.equal(run.ok, false);
  assert.match(run.detail, /FETCH_PROT/);
});

emuTest("an unaligned SP load or store faults while unaligned SP arithmetic returns", () => {
  /* `sub sp, sp, #8` ; `ldr x0, [sp]` ; `add sp, sp, #8` ; `ret` */
  const faultRun: LeafRun = leaf("ff2300d1 e00340f9 ff230091 c0035fd6", new Uint8Array(0));
  assert.equal(faultRun.outcome, "fault");
  assert.equal(faultRun.ok, false);
  assert.match(faultRun.detail, /SP alignment/);

  /* `sub sp, sp, #8` ; `add sp, sp, #8` ; `ret` — SP is never dereferenced while unaligned. */
  const okRun: LeafRun = leaf("ff2300d1 ff230091 c0035fd6", new Uint8Array(0));
  assert.equal(okRun.outcome, "returned");
  assert.equal(okRun.ok, true);
});

emuTest("breakpoints stop before execution without inflating steps or traceTruncated", () => {
  const atZero: LeafRun = leaf(LENGTH_LEAF, INPUT, { breaks: [0], trace: true });
  assert.equal(atZero.outcome, "stopped");
  assert.equal(atZero.steps, 0);
  assert.equal(atZero.trace.length, 0);
  assert.equal(atZero.traceTruncated, false);

  const midLoop: LeafRun = leaf(COUNT_NEWLINES_LEAF, new TextEncoder().encode("a\n"), {
    breaks: [0x14],
    trace: true,
  });
  assert.equal(midLoop.outcome, "stopped");
  assert.equal(midLoop.steps, midLoop.trace.length);
  assert.equal(midLoop.traceTruncated, false);
});

emuTest("an internal Unicorn timeout reports timeout instead of step-limit", () => {
  const runnerPath: string = join(ROOT, "test", "emu", "unicorn-runner.py");
  const proc = spawnSync("python3", [runnerPath], {
    input: JSON.stringify({
      code: SPIN_LEAF,
      input: "",
      max_steps: 0,
      timeout_us: 50_000,
      trace: false,
      breaks: [],
      watch: [],
    }),
    encoding: "utf8",
    timeout: 5_000,
  });
  assert.equal(proc.status, 0);
  const parsed = JSON.parse(proc.stdout) as { ok: boolean; outcome: string };
  assert.equal(parsed.ok, false);
  assert.equal(parsed.outcome, "timeout");
});

emuTest("runArm64Elf preserves non-UTF-8 binary bytes on stdout", () => {
  const binaryHex: string = "00017f80feff";
  const run: ElfRun = elf(arm64Elf({ codeHex: HELLO_CODE, dataHex: binaryHex }));
  assert.equal(run.outcome, "exited");
  assert.equal(run.exit, 0);
  assert.equal(run.stdout, binaryHex);
});

const NATIVE_ARM64_LINUX: boolean = process.platform === "linux" && process.arch === "arm64";
if (NATIVE_ARM64_LINUX && !SKIP) {
  test("qemu-aarch64 ELF runs agree with native Linux arm64 execution", () => {
    const cases: Array<{ name: string; image: Uint8Array }> = [
      { name: "wrapped-length", image: arm64Elf({ codeHex: WRAPPED_LENGTH.codeHex, dataHex: WRAPPED_LENGTH.dataHex }) },
      { name: "wrapped-count", image: arm64Elf({ codeHex: WRAPPED_COUNT.codeHex, dataHex: WRAPPED_COUNT.dataHex }) },
      {
        name: "wrapped-write",
        image: arm64Elf({ codeHex: WRAPPED_WRITE.codeHex, dataHex: WRAPPED_WRITE.dataHex, dataWrite: true }),
      },
      {
        name: "hello",
        image: arm64Elf({ codeHex: HELLO_CODE, dataHex: bytesHex(new TextEncoder().encode(HELLO_MESSAGE)) }),
      },
      { name: "binary-stdout", image: arm64Elf({ codeHex: HELLO_CODE, dataHex: "00017f80feff" }) },
      { name: "exit-255", image: arm64Elf({ codeHex: "e01f80d2 a80b80d2 010000d4" }) },
      { name: "sigsegv", image: arm64Elf({ codeHex: "000080d2 000040f9" }) },
      { name: "sigill", image: arm64Elf({ codeHex: "00000000" }) },
      { name: "sigtrap", image: arm64Elf({ codeHex: "000020d4" }) },
    ];
    for (const item of cases) {
      const dir: string = mkdtempSync(join(tmpdir(), "zerolang-native-arm64-"));
      const binPath: string = join(dir, "image.elf");
      writeFileSync(binPath, item.image);
      chmodSync(binPath, 0o755);
      const nat = spawnSync("unshare", ["-Urn", "--", binPath], { timeout: DEFAULT_TIMEOUT_MS });
      rmSync(dir, { recursive: true, force: true });

      const emu: ElfRun = elf(item.image);
      const natStdout: string = bytesHex(nat.stdout ?? new Uint8Array(0));
      assert.equal(emu.stdout, natStdout, item.name + ": stdout mismatch");
      if (nat.signal !== null) {
        assert.equal(emu.outcome, "signal", item.name + ": expected signal");
      } else {
        assert.equal(emu.outcome, "exited", item.name + ": expected exited");
        assert.equal(emu.exit, nat.status, item.name + ": exit status mismatch");
      }
    }
  });
}
