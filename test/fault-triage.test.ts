/**
 * Crash triage: the fault-address classifier and the additive source JSON.
 *
 * The classifier reads the faulting address and the region table the helper reported; the
 * lens reads the source text. Neither decodes an instruction.
 */
import assert from "node:assert/strict";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";

import { classifyFault, regionOf, type FaultInput } from "../src/host/fault-class.ts";
import { buildGuest } from "../src/host/guest-exec.ts";
import { sourceForOffset } from "../src/host/source-json.ts";
import { parseHexInput } from "../src/verify/parse-hex.ts";
import { parseHexWithMap } from "../src/verify/source-map.ts";
import { runCli } from "./harness.ts";

const TEXT = { name: "text", base: "0x1000", size: 0x1000, perms: "rx", fileOffset: null };
const INPUT = { name: "input", base: "0x4000", size: 0x10, perms: "r", fileOffset: null };
const INPUT_GUARD = { name: "input-guard", base: "0x4010", size: 0x1000, perms: "none", fileOffset: null };
const STACK = { name: "stack", base: "0x10000", size: 0x1000, perms: "rw", fileOffset: null };
const STACK_GUARD = { name: "stack-guard", base: "0xf000", size: 0x1000, perms: "none", fileOffset: null };

function fault(overrides: Partial<FaultInput>): FaultInput {
  return {
    outcome: "fault",
    signal: 11,
    addr: "0x9000",
    rip: "0x1010",
    registers: { rsp: "0x10500" },
    regions: [TEXT, INPUT, INPUT_GUARD, STACK, STACK_GUARD],
    ...overrides,
  };
}

test("a write the kernel refused inside a code region names the region", () => {
  assert.equal(classifyFault(fault({ addr: "0x1004" })), "code-write-wx");
});

test("a read into the guard page after the input names the input", () => {
  assert.equal(classifyFault(fault({ addr: "0x4010" })), "input-oob-past-end");
});

test("a write the kernel refused inside the read-only input names the input", () => {
  assert.equal(classifyFault(fault({ addr: "0x4002" })), "input-write-readonly");
});

test("an address in the stack guard page names the guard", () => {
  assert.equal(classifyFault(fault({ addr: "0xf004" })), "stack-guard-overflow");
});

test("an address below 4096 names a near-null dereference, ahead of the region table", () => {
  assert.equal(
    classifyFault(fault({ addr: "0x8", regions: [{ name: "text", base: "0x0", size: 0x10, perms: "rx", fileOffset: null }] })),
    "null-near-deref",
  );
});

test("an address that maps to nothing is unmapped", () => {
  assert.equal(classifyFault(fault({ addr: "0x9000" })), "unmapped");
});

test("the classifier reads the reported regions rather than computing a bound", () => {
  /* No guard was reported for this input, so the address after it is merely unmapped. */
  assert.equal(classifyFault(fault({ addr: "0x4010", regions: [TEXT, INPUT] })), "unmapped");
});

test("a run that did not fault carries no class", () => {
  assert.equal(classifyFault(fault({ outcome: "exited" })), null);
  assert.equal(classifyFault(fault({ outcome: "seccomp" })), null);
  assert.equal(classifyFault(fault({ outcome: "fault", signal: 4 })), null);
  assert.equal(classifyFault(fault({ outcome: "fault", signal: 8 })), null);
});

test("the region holding an address is reported so a reader can see where it landed", () => {
  assert.equal(regionOf([TEXT, INPUT], 0x1004)?.name, "text");
  assert.equal(regionOf([TEXT, INPUT], 0x2000), null);
  /* The highest byte of a region belongs to it; the byte after it does not. */
  assert.equal(regionOf([INPUT], 0x400f)?.name, "input");
  assert.equal(regionOf([INPUT], 0x4010), null);
});

/* ---- the source JSON -------------------------------------------------- */

const SOURCE: string =
  [
    "7f 45 4c 46 02 01 01    ; image: the ELF header",
    "",
    "b8 e7 00 00 00          ; _start: exit with the status in edi",
    "bf 2a 00 00 00          ;",
    "0f 05                   ;",
  ].join("\n") + "\n";

function mapOf(text: string, file: string) {
  const parsed = parseHexWithMap(text, file);
  if (parsed.ok === false) throw new Error("fixture does not parse");
  return parsed.map;
}

test("a source JSON names the line, the label, and the author comment for an offset", () => {
  const at = sourceForOffset(mapOf(SOURCE, "prog.hex"), 7);
  assert.equal(at.file, "prog.hex");
  assert.equal(at.line, 3);
  assert.equal(at.label, "_start");
  assert.equal(at.offset, 7);
  assert.equal(at.authorComment, "exit with the status in edi");
  assert.deepEqual(at.contextLines.map((line) => line.line), [2, 3, 4]);
  assert.equal(at.contextLines[0]?.text, "");
});

test("an offset with no line reports nulls instead of a guess", () => {
  const at = sourceForOffset(mapOf(SOURCE, "prog.hex"), 4096);
  assert.equal(at.line, null);
  assert.equal(at.label, null);
  assert.equal(at.authorComment, "");
  assert.deepEqual(at.contextLines, []);
});

test("an offset with no line reports nulls instead of a guess", () => {
  const at = sourceForOffset(mapOf(SOURCE, "prog.hex"), 4096);
  assert.equal(at.line, null);
  assert.equal(at.label, null);
  assert.equal(at.authorComment, "");
  assert.deepEqual(at.contextLines, []);
});

test("a label on a line of its own names the byte it sits before", () => {
  const at = sourceForOffset(mapOf(["7f 45 4c 46", "; entry:", "c3"].join("\n"), "p.hex"), 4);
  assert.equal(at.line, 3);
  assert.equal(at.label, "entry");
  assert.equal(at.fromLabelLine, true);
  assert.equal(at.authorComment, "");
});

test("the parse keeps bytes and framing independent of the source file name", () => {
  const parsed = parseHexInput(SOURCE);
  assert.equal(parsed.ok, true);
  if (parsed.ok === true) assert.equal(parsed.bytes.length, 19);
});

/* ---- the command line ------------------------------------------------ */

test("run-leaf prints the fault class, the region, and the stack window", () => {
  const built = buildGuest();
  assert.equal(built.error, "", `building native/guest-exec.c failed: ${built.detail}`);
  const dir: string = mkdtempSync(join(tmpdir(), "zerolang-leaf-"));
  const code: string = join(dir, "read-past-end.bin");
  /* movzx eax, byte [rdi+rsi] ; ret: reads buf[len], one past the input. */
  writeFileSync(code, Buffer.from("0fb60437c3", "hex"));
  const input: string = join(dir, "stdin.bin");
  writeFileSync(input, "ab");

  /* The verifier refuses this leaf (a read bounded by the input length can pass the input
   * size), so the lab opt-out is what lets it run: the report says so. */
  const faulted = runCli(["run-leaf", "--code", code, "--stdin", input, "--unverified", "--json"]);
  assert.equal(faulted.status, 1);
  const run = JSON.parse(faulted.stdout) as {
    outcome: string;
    faultClass: string;
    faultRegion: { name: string } | null;
    fault: { stackDump: string; stackDumpBase: string; registers: Record<string, string> };
    regions: { name: string; perms: string }[];
    mode: string;
    verified: boolean;
  };
  assert.equal(run.outcome, "fault");
  assert.equal(run.faultClass, "input-oob-past-end");
  assert.equal(run.faultRegion?.name, "input-guard");
  assert.equal(run.fault.stackDump.length, 128);
  assert.equal(run.fault.stackDumpBase, run.fault.registers.rsp);
  assert.equal(run.mode, "leaf");
  assert.equal(run.verified, false);
  assert.ok(run.regions.some((region) => region.name === "input-guard" && region.perms === "none"));
  rmSync(dir, { recursive: true, force: true });
});

test("run-leaf --source names the line a fault landed on", () => {
  const dir: string = mkdtempSync(join(tmpdir(), "zerolang-leaf-src-"));
  const code: string = join(dir, "read-past-end.bin");
  writeFileSync(code, Buffer.from("0fb60437c3", "hex"));
  const source: string = join(dir, "read-past-end.hex");
  writeFileSync(source, ["0000: 0f b6 04 37      ; past_end: read buf[len]", "0004: c3                ;"].join("\n") + "\n");

  const faulted = runCli(["run-leaf", "--code", code, "--source", source, "--unverified", "--json"]);
  assert.equal(faulted.status, 1);
  const run = JSON.parse(faulted.stdout) as { source: { file: string; line: number; label: string | null; authorComment: string } };
  assert.equal(run.source.file, source);
  assert.equal(run.source.line, 1);
  assert.equal(run.source.label, "past_end");
  assert.equal(run.source.authorComment, "read buf[len]");
  rmSync(dir, { recursive: true, force: true });
});

test("verify-leaf --file names the source line of a refusal", () => {
  const dir: string = mkdtempSync(join(tmpdir(), "zerolang-verify-src-"));
  const source: string = join(dir, "leaves-into-trap.hex");
  writeFileSync(source, ["31 c0            ; entry: zero the accumulator", "ff e0"].join("\n") + "\n");
  const refused = runCli(["verify-leaf", "--file", source]);
  assert.equal(refused.status, 1);
  const result = JSON.parse(refused.stdout) as {
    ok: boolean;
    source: { line: number | null; label: string | null; authorComment: string };
  };
  assert.equal(result.ok, false);
  assert.equal(result.source.line, 2);
  assert.equal(result.source.label, null);
  rmSync(dir, { recursive: true, force: true });
});
