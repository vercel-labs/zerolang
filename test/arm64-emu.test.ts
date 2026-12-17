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
import { readFileSync, readdirSync } from "node:fs";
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
