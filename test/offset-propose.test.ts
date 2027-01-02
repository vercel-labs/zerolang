import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, readFileSync, readdirSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { AARCH64_ARCH, DEFAULT_ARCH } from "../src/arch/descriptor.ts";
import { parseHexInput } from "../src/verify/parse-hex.ts";
import { parseHexWithMap, type ByteSourceMap } from "../src/verify/source-map.ts";
import { offsetCommand, type OffsetFlag } from "../src/offset/cli.ts";
import {
  formatRelocatedSourceLines,
  proposeOffsets,
  restateDisplacementComment,
  type OffsetProposal,
  type OffsetProposalFailure,
  type RelocatedField,
} from "../src/offset/propose.ts";
import { runCli } from "./harness.ts";

/** The bytes of a hex string, where an empty string is zero bytes. */
function hex(text: string): number[] {
  if (text.trim() === "") {
    return [];
  }
  const parsed = parseHexInput(text);
  assert.equal(parsed.ok, true, parsed.ok === false ? parsed.error.message : "");
  return (parsed as { ok: true; bytes: number[] }).bytes;
}

function proposalOf(
  bytes: string,
  at: number,
  expected: string,
  replacement: string,
  outsideShifts: boolean = true,
): OffsetProposal {
  const result = proposeOffsets({
    bytes: hex(bytes),
    at,
    expected: hex(expected),
    replacement: hex(replacement),
    outside_shifts: outsideShifts,
  });
  assert.equal(result.ok, true, result.ok === false ? result.code + ": " + result.message : "");
  return (result as { ok: true; proposal: OffsetProposal }).proposal;
}

function refusalOf(
  bytes: string,
  at: number,
  expected: string,
  replacement: string,
): OffsetProposalFailure {
  const result = proposeOffsets({
    bytes: hex(bytes),
    at,
    expected: hex(expected),
    replacement: hex(replacement),
    outside_shifts: true,
  });
  assert.equal(result.ok, false, "the proposal should have been refused");
  return result as OffsetProposalFailure;
}

/**
 * `test rsi, rsi` / `jz +5` / `mov eax, 1` / `ret`. The jump reaches the `ret`, so
 * replacing the `mov` with two bytes moves the `ret` and breaks the jump.
 */
const SMALL = "48 85 f6 74 05 b8 01 00 00 00 c3";

/** The text a command in `src/offset/` prints, captured so a test can inspect it. */
function capture(command: () => number): { status: number; out: string } {
  const chunks: string[] = [];
  const stream = process.stdout as { write: (chunk: string) => boolean };
  const original = stream.write;
  stream.write = (chunk: string): boolean => {
    chunks.push(String(chunk));
    return true;
  };
  try {
    return { status: command(), out: chunks.join("") };
  } finally {
    stream.write = original;
  }
}

function proposalFlags(dir: string): OffsetFlag[] {
  return [
    { name: "project", value: dir },
    { name: "range", value: "leaf" },
    { name: "at", value: "5" },
    { name: "expected", value: "b8 01 00 00 00" },
    { name: "new", value: "31 c0" },
  ];
}

function fresh(): string {
  return mkdtempSync(join(tmpdir(), "zerolang-offset-"));
}

function json(result: { stdout: string }): Record<string, unknown> {
  return JSON.parse(result.stdout) as Record<string, unknown>;
}

test("a jcc rel8 gets the displacement that reaches its target after a shrink", () => {
  const proposal = proposalOf(SMALL, 5, "b8 01 00 00 00", "31 c0");

  assert.equal(proposal.delta, -3);
  assert.equal(proposal.proposed_hex, "48 85 f6 74 02 31 c0 c3");
  assert.deepEqual(proposal.relocated, [{
    insn_offset: 3,
    insn_offset_after: 3,
    kind: "jcc",
    offset: 4,
    length: 1,
    old_disp: 5,
    new_disp: 2,
    target: 10,
    // The target sits past the span, so the shrink moves it back by the same three bytes.
    target_after: 7,
    old_hex: "05",
    new_hex: "02",
  }]);
});

test("a jmp rel32 keeps its target when a later instruction shrinks", () => {
  const bytes = "31 c0 e9 03 00 00 00 90 90 90 c3";
  const proposal = proposalOf(bytes, 7, "90 90 90", "90");

  assert.equal(proposal.delta, -2);
  const [field] = proposal.relocated;
  assert.equal(field?.kind, "jmp");
  assert.equal(field?.old_disp, 3);
  assert.equal(field?.new_disp, 1);
  assert.equal(field?.new_hex, "01 00 00 00");
  assert.equal(proposal.proposed_hex, "31 c0 e9 01 00 00 00 90 c3");
});

test("a jcc rel32 keeps its target when bytes after the jump shrink", () => {
  const bytes = "31 c0 0f 84 08 00 00 00 90 90 90 90 90 90 90 90 c3";
  const proposal = proposalOf(bytes, 8, "90 90 90 90 90 90 90 90", "90 90");

  assert.equal(proposal.delta, -6);
  const [field] = proposal.relocated;
  assert.equal(field?.kind, "jcc");
  assert.equal(field?.old_disp, 8);
  assert.equal(field?.new_disp, 2);
  assert.equal(field?.offset, 4);
  assert.equal(field?.new_hex, "02 00 00 00");
});

test("a call rel32 keeps its internal target when the call itself does not move", () => {
  const bytes = "e8 06 00 00 00 b8 01 00 00 00 c3 c3";
  const proposal = proposalOf(bytes, 5, "b8 01 00 00 00", "31 c0");

  assert.equal(proposal.delta, -3);
  const [field] = proposal.relocated;
  assert.equal(field?.kind, "call");
  assert.equal(field?.target, 11);
  assert.equal(field?.new_disp, 3);
  assert.equal(proposal.proposed_hex, "e8 03 00 00 00 31 c0 c3 c3");
});

test("a call to a fixed external entry keeps its displacement", () => {
  // The call reaches 17 bytes before its own end, which is outside the window, so the
  // target does not move and the call, which is before the span, needs no new bytes.
  const bytes = "e8 ef ff ff ff b8 01 00 00 00 c3";
  const proposal = proposalOf(bytes, 5, "b8 01 00 00 00", "31 c0");

  assert.deepEqual(proposal.relocated, []);
  assert.equal(proposal.proposed_hex, "e8 ef ff ff ff 31 c0 c3");
});

test("an offset past a project range does not move with the edit", () => {
  // A range keeps its file offset, so a call that leaves the window stays where it is.
  // In a hex file the bytes past the window are part of the same run and do move.
  const bytes = "e8 fb 00 00 00 b8 01 00 00 00 c3";
  const inRange = proposalOf(bytes, 5, "b8 01 00 00 00", "31 c0", false);
  const inFile = proposalOf(bytes, 5, "b8 01 00 00 00", "31 c0", true);

  assert.deepEqual(inRange.relocated, []);
  assert.equal(inFile.relocated.length, 1);
  assert.equal(inFile.relocated[0]?.old_disp, 251);
  assert.equal(inFile.relocated[0]?.new_disp, 248);
});

test("a RIP-relative disp32 keeps its data address", () => {
  const bytes = "48 8b 05 06 00 00 00 b8 01 00 00 00 c3 2a 00 00 00 00 00 00 00";
  const proposal = proposalOf(bytes, 7, "b8 01 00 00 00", "31 c0");

  assert.equal(proposal.delta, -3);
  const [field] = proposal.relocated;
  assert.equal(field?.kind, "rip-relative");
  assert.equal(field?.offset, 3);
  assert.equal(field?.target, 13);
  assert.equal(field?.old_hex, "06 00 00 00");
  assert.equal(field?.new_hex, "03 00 00 00");
});

test("a RIP-relative disp32 with a trailing immediate keeps its data address", () => {
  // `mov dword [rip+6], 0x2a` is a ModRM instruction with an immediate after the
  // displacement, so the field is found from the ModRM byte, not from the instruction end.
  const bytes = "c7 05 06 00 00 00 2a 00 00 00 b8 01 00 00 00 c3 2a 00 00 00";
  const proposal = proposalOf(bytes, 10, "b8 01 00 00 00", "31 c0");

  assert.equal(proposal.delta, -3);
  const [field] = proposal.relocated;
  assert.equal(field?.kind, "rip-relative");
  assert.equal(field?.offset, 2);
  assert.equal(field?.target, 16);
  assert.equal(field?.new_disp, 3);
  assert.equal(field?.new_hex, "03 00 00 00");
});

test("a target inside the replaced span is refused", () => {
  const result = refusalOf("eb 02 90 b8 01 00 00 00 c3", 3, "b8 01 00 00 00", "31 c0");

  assert.equal(result.code, "target-inside-replaced-span");
  assert.equal(result.offset, 0);
});

test("a rel8 that would need 128 is refused instead of widened", () => {
  // The jump reaches offset 105 from offset 5. Growing the first instruction after the
  // jump by 28 bytes moves the target 28 bytes further and needs a 128-byte displacement.
  const filler = "31 c0 ".repeat(50);
  const bytes = "48 85 f6 74 64 " + filler + "c3";
  const tooFar = refusalOf(bytes, 5, "31 c0", "31 c0 ".repeat(15));
  const justFits = proposalOf(bytes, 5, "31 c0", "31 c0 ".repeat(14) + "90");

  assert.equal(tooFar.code, "rel8-overflow");
  assert.equal(tooFar.offset, 3);
  assert.equal(justFits.relocated[0]?.new_disp, 127);
});

test("an unaligned offset is refused", () => {
  const result = refusalOf(SMALL, 4, "05 b8 01 00", "31 c0");

  assert.equal(result.code, "unaligned-offset");
  assert.equal(result.offset, 4);
});

test("expected bytes that end inside an instruction are refused", () => {
  const result = refusalOf(SMALL, 5, "b8 01 00", "31 c0");

  assert.equal(result.code, "span-splits-instruction");
  assert.equal(result.offset, 5);
});

test("expected bytes that do not match the window are refused", () => {
  const result = refusalOf(SMALL, 5, "b8 02 00 00 00", "31 c0");

  assert.equal(result.code, "expected-mismatch");
  assert.equal(result.offset, 6);
});

test("a byte the first decoder refuses is refused", () => {
  const result = refusalOf("31 c0 06 c3", 0, "31 c0", "90");

  assert.equal(result.code, "opcode-not-allowed");
  assert.equal(result.offset, 2);
});

test("an empty replacement removes bytes and names the displacement that keeps the target", () => {
  const proposal = proposalOf(SMALL, 5, "b8 01 00 00 00", "");

  assert.equal(proposal.delta, -5);
  assert.equal(proposal.proposed_hex, "48 85 f6 74 00 c3");
  assert.equal(proposal.relocated[0]?.new_disp, 0);
});

test("an empty expected span inserts bytes", () => {
  const proposal = proposalOf(SMALL, 10, "", "31 c0");

  assert.equal(proposal.delta, 2);
  assert.equal(proposal.proposed_hex, "48 85 f6 74 07 b8 01 00 00 00 31 c0 c3");
  assert.equal(proposal.relocated[0]?.new_disp, 7);
});

test("removing the instruction a branch reaches is refused", () => {
  const result = refusalOf(SMALL, 10, "c3", "");

  assert.equal(result.code, "target-inside-replaced-span");
});

test("the diff shows the rows the edit drops and the rows it adds", () => {
  const proposal = proposalOf(SMALL, 5, "b8 01 00 00 00", "31 c0");
  const lines = proposal.diff.split("\n");

  assert.match(lines[0] as string, /^@@ -\d+,\d+ \+\d+,\d+ @@$/);
  assert.equal(lines.some((line) => line.startsWith("-")), true);
  assert.equal(lines.some((line) => line.startsWith("+")), true);
});

test("a replacement of the same length keeps every displacement", () => {
  const proposal = proposalOf(SMALL, 5, "b8 01 00 00 00", "b8 02 00 00 00");

  assert.equal(proposal.delta, 0);
  assert.deepEqual(proposal.relocated, []);
  assert.equal(proposal.proposed_hex, "48 85 f6 74 05 b8 02 00 00 00 c3");
});

test("offset propose on a project reports edits and leaves the app untouched", () => {
  const dir = fresh();
  const created = runCli(["create", dir, "--range", "leaf:0:128", "--leaf", SMALL]);
  assert.equal(created.status, 0, created.stdout + created.stderr);
  const before = readFileSync(join(dir, "app"));
  const revisionsBefore = readdirSync(join(dir, "revisions")).length;

  const result = runCli([
    "offset", "propose",
    "--project", dir,
    "--range", "leaf",
    "--at", "5",
    "--expected", "b8 01 00 00 00",
    "--new", "31 c0",
    "--json",
  ]);

  assert.equal(result.status, 0, result.stdout + result.stderr);
  const report = json(result);
  assert.equal(report.ok, true);
  assert.equal(report.reads_only, true);
  assert.equal(report.source, "project");
  assert.equal(report.range, "leaf");
  assert.equal(report.delta, -3);
  assert.equal(report.proposed_hex, "48 85 f6 74 02 31 c0 c3");
  // `zero write` is the command that sets a range's used length, so a length change names
  // the call that would apply it, and nothing is applied here.
  assert.deepEqual(report.suggested_commands, [
    "zero write --project " + dir + " --range leaf --leaf-hex \"48 85 f6 74 02 31 c0 c3\"",
  ]);
  assert.deepEqual(report.suggested_write, {
    project: dir,
    range: "leaf",
    leaf_hex: "48 85 f6 74 02 31 c0 c3",
    old_length: 5,
    new_length: 2,
  });
  assert.deepEqual(readFileSync(join(dir, "app")), before);
  assert.equal(readdirSync(join(dir, "revisions")).length, revisionsBefore);
});

test("offset propose on a project suggests one zero edit per equal-length change", () => {
  const dir = fresh();
  const created = runCli(["create", dir, "--range", "leaf:0:128", "--leaf", SMALL]);
  assert.equal(created.status, 0, created.stdout + created.stderr);

  const result = runCli([
    "offset", "propose",
    "--project", dir,
    "--range", "leaf",
    "--at", "5",
    "--expected", "b8 01 00 00 00",
    "--new", "b8 02 00 00 00",
    "--json",
  ]);

  assert.equal(result.status, 0, result.stdout + result.stderr);
  const report = json(result);
  const commands = report.suggested_commands as string[];
  assert.equal(commands.length, 1);
  assert.match(commands[0] as string, /^zero edit --project /);
  assert.match(commands[0] as string, /--offset 5 /);
});

test("offset propose reads a hex file and its code span", () => {
  const dir = fresh();
  const file = join(dir, "leaf.hex");
  writeFileSync(file, [
    "0000: 48 85 f6",
    "0003: 74 05",
    "0005: b8 01 00 00 00",
    "000a: c3",
    "",
  ].join("\n"));

  const result = runCli([
    "offset", "propose",
    "--file", file,
    "--at", "5",
    "--expected", "b8 01 00 00 00",
    "--new", "31 c0",
  ]);

  assert.equal(result.status, 0, result.stderr);
  assert.match(result.stdout, /offset propose: /);
  assert.match(result.stdout, /74 02 31 c0/);
});

test("offset propose refuses an offset in a data span of a hex file", () => {
  const dir = fresh();
  const file = join(dir, "leaf.hex");
  writeFileSync(file, [
    "0000: 31 c0",
    "0002: c3",
    "; data:",
    "0003: 2a 00 00 00",
    "",
  ].join("\n"));

  const result = runCli([
    "offset", "propose",
    "--file", file,
    "--at", "3",
    "--expected", "2a 00 00 00",
    "--new", "90 90 90 90",
  ]);

  assert.equal(result.status, 1);
  assert.equal(json(result).code, "unaligned-offset");
});

test("a refused proposal exits 1 and a malformed call exits 2", () => {
  const dir = fresh();
  const file = join(dir, "leaf.hex");
  writeFileSync(file, "0000: 48 85 f6 74 05 b8 01 00 00 00 c3\n");

  const refused = runCli([
    "offset", "propose",
    "--file", file,
    "--at", "4",
    "--expected", "01 00 00 00",
    "--new", "31 c0",
  ]);
  const usage = runCli(["offset", "propose", "--file", file, "--expected", "00", "--new", "00"]);

  assert.equal(refused.status, 1);
  assert.equal(json(refused).ok, false);
  assert.equal(usage.status, 2);
  assert.match(usage.stderr, /usage/);
});

test("a suggested command names only a command the build answers to", () => {
  const dir = fresh();
  const created = runCli(["create", dir, "--range", "leaf:0:128", "--leaf", SMALL]);
  assert.equal(created.status, 0, created.stdout + created.stderr);

  const without = capture(() =>
    offsetCommand({ sub: "propose", flags: proposalFlags(dir), json: false, commands: ["--version", "offset"] }),
  );
  const withWrite = capture(() =>
    offsetCommand({ sub: "propose", flags: proposalFlags(dir), json: false, commands: ["--version", "write"] }),
  );

  assert.equal(without.status, 0);
  assert.equal(without.out.includes("zero write"), false);
  assert.match(without.out, /no command in this build writes a range of a new length/);
  assert.match(without.out, /proposed bytes: 48 85 f6 74 02 31 c0 c3/);
  assert.match(withWrite.out, /^zero write --project /m);
});

test("an insertion at the end of a hex file is inside its last code span", () => {
  const dir = fresh();
  const file = join(dir, "leaf.hex");
  writeFileSync(file, [
    "0000: 48 85 f6",
    "0003: 74 05",
    "0005: b8 01 00 00 00",
    "000a: c3",
    "",
  ].join("\n"));

  const result = runCli([
    "offset", "propose",
    "--file", file,
    "--at", "11",
    "--expected", "",
    "--new", "31 c0",
    "--json",
  ]);

  assert.equal(result.status, 0, result.stdout + result.stderr);
  const report = json(result);
  assert.equal(report.delta, 2);
  assert.equal(report.proposed_hex, "48 85 f6 74 05 b8 01 00 00 00 c3 31 c0");

  const past = runCli([
    "offset", "propose",
    "--file", file,
    "--at", "12",
    "--expected", "",
    "--new", "31 c0",
  ]);
  assert.equal(past.status, 1);
  assert.equal(json(past).code, "offset-out-of-range");
});

test("unsafe range IDs and control-character project paths are rejected, and suggested commands quote metacharacters and emit argv", () => {
  const base = fresh();

  // Unsafe range IDs containing shell metacharacters, whitespace, traversal, or leading dashes are refused.
  for (const badRange of ["leaf;id", "leaf$(id)", "leaf name", "-leaf", "leaf/../sub", "leaf|id"]) {
    const dir = join(base, "bad-" + String(Math.random()).slice(2));
    const created = runCli(["create", dir, "--range", badRange + ":0:128", "--leaf", SMALL]);
    assert.equal(created.status, 1, `create should reject unsafe range id "${badRange}"`);
    assert.equal(json(created).code, "usage");
  }

  // Control characters (e.g. newline) in project path are rejected.
  const nlCreated = runCli(["create", join(base, "bad\npath"), "--range", "leaf:0:128", "--leaf", SMALL]);
  assert.equal(nlCreated.status, 2);

  // A project directory containing spaces, semicolons, quotes, and $(...) is quoted in
  // suggested_commands and passed literally in suggested_argv without a shell.
  const tricky = join(base, "proj; $(id) 'quoted'");
  const created = runCli(["create", tricky, "--range", "leaf:0:128", "--leaf", SMALL]);
  assert.equal(created.status, 0, created.stdout + created.stderr);

  const proposed = runCli([
    "offset", "propose",
    "--project", tricky,
    "--range", "leaf",
    "--at", "5",
    "--expected", "b8 01 00 00 00",
    "--new", "31 c0",
    "--json",
  ]);
  assert.equal(proposed.status, 0, proposed.stdout + proposed.stderr);
  const report = json(proposed);
  const expectedQuoted = "'" + tricky.replace(/'/g, "'\\''") + "'";
  assert.deepEqual(report.suggested_commands, [
    "zero write --project " + expectedQuoted + " --range leaf --leaf-hex \"48 85 f6 74 02 31 c0 c3\"",
  ]);
  const argvList = report.suggested_argv as string[][];
  assert.deepEqual(argvList, [
    ["zero", "write", "--project", tricky, "--range", "leaf", "--leaf-hex", "48 85 f6 74 02 31 c0 c3"],
  ]);

  // Running suggested_argv directly without a shell applies the write cleanly.
  const applied = runCli((argvList[0] as string[]).slice(1));
  assert.equal(applied.status, 0, applied.stdout + applied.stderr);
  assert.equal(json(applied).ok, true);

  // `zero new` also quotes tricky project directories in `next` and provides `next_argv`.
  const trickyNew = join(base, "new; $(id)");
  const createdNew = runCli(["new", trickyNew]);
  assert.equal(createdNew.status, 0, createdNew.stdout + createdNew.stderr);
  const newRep = json(createdNew);
  assert.equal(
    newRep.next,
    "zero write --project '" + trickyNew + "' --range leaf_main --leaf-file leaf.hex --intent-file intent.md --tests-file tests.json",
  );
  assert.deepEqual(newRep.next_argv, [
    "zero", "write", "--project", trickyNew, "--range", "leaf_main", "--leaf-file", "leaf.hex", "--intent-file", "intent.md", "--tests-file", "tests.json",
  ]);
});

test("linux-aarch64 offset propose relocates cbz, b.cond, b, bl, tbz, adr, and literal ldr", () => {
  // count-newlines arm64 leaf: insert 1 nop at offset 0x0c (`cmp w3, #0x0a`).
  // cbz at 0x04 (+0x1c -> +0x20: e1 00 00 b4 -> 01 01 00 b4) and back-edge b.ne at 0x1c (-0x14 -> -0x18: 61 ff ff 54 -> 41 ff ff 54) move;
  // inner forward b.ne at 0x10 (+0x08 -> +0x08) keeps its displacement.
  const countLeaf =
    "02 00 80 d2 e1 00 00 b4 03 14 40 38 7f 28 00 71 41 00 00 54 42 04 00 91 21 04 00 f1 61 ff ff 54 e0 03 02 aa c0 03 5f d6";
  const res = proposeOffsets(
    {
      bytes: hex(countLeaf),
      at: 0x0c,
      expected: hex("7f 28 00 71"),
      replacement: hex("1f 20 03 d5 7f 28 00 71"),
      outside_shifts: false,
    },
    AARCH64_ARCH,
  );
  assert.equal(res.ok, true, res.ok === false ? res.message : "");
  const prop = (res as { ok: true; proposal: OffsetProposal }).proposal;
  assert.equal(prop.delta, 4);
  assert.equal(prop.relocated.length, 2);
  assert.equal(prop.relocated[0]?.offset, 4);
  assert.equal(prop.relocated[0]?.old_disp, 28);
  assert.equal(prop.relocated[0]?.new_disp, 32);
  assert.equal(prop.relocated[0]?.old_hex, "e1 00 00 b4");
  assert.equal(prop.relocated[0]?.new_hex, "01 01 00 b4");
  assert.equal(prop.relocated[1]?.insn_offset, 28);
  assert.equal(prop.relocated[1]?.insn_offset_after, 32);
  assert.equal(prop.relocated[1]?.old_disp, -20);
  assert.equal(prop.relocated[1]?.new_disp, -24);
  assert.equal(prop.relocated[1]?.old_hex, "61 ff ff 54");
  assert.equal(prop.relocated[1]?.new_hex, "41 ff ff 54");

  // Single-instruction checks for b, bl, tbz, adr, and literal ldr (grow by +4 at offset 4).
  const cases: { name: string; insn: string; expectedNew: string }[] = [
    { name: "b", insn: "02 00 00 14", expectedNew: "03 00 00 14" },
    { name: "bl", insn: "02 00 00 94", expectedNew: "03 00 00 94" },
    { name: "tbz", insn: "41 00 00 36", expectedNew: "61 00 00 36" },
    { name: "adr", insn: "40 00 00 10", expectedNew: "60 00 00 10" },
    { name: "ldr-lit", insn: "40 00 00 58", expectedNew: "60 00 00 58" },
  ];
  for (const c of cases) {
    const r = proposeOffsets(
      {
        bytes: hex(c.insn + " 1f 20 03 d5 c0 03 5f d6"),
        at: 4,
        expected: hex("1f 20 03 d5"),
        replacement: hex("1f 20 03 d5 1f 20 03 d5"),
        outside_shifts: false,
      },
      AARCH64_ARCH,
    );
    assert.equal(r.ok, true, c.name + ": " + (r.ok === false ? r.message : ""));
    const p = (r as { ok: true; proposal: OffsetProposal }).proposal;
    assert.equal(p.relocated.length, 1, c.name);
    assert.equal(p.relocated[0]?.new_hex, c.expectedNew, c.name);
  }
});

test("linux-aarch64 offset propose works via CLI on --file and --project and refuses invalid edits", () => {
  // 1. CLI --file --target linux-aarch64
  const cliFile = runCli([
    "offset", "propose",
    "--target", "linux-aarch64",
    "--file", "test/fixtures/arm64/count-newlines.hex",
    "--at", "0x0c",
    "--expected", "7f 28 00 71",
    "--new", "1f 20 03 d5 7f 28 00 71",
    "--json",
  ]);
  assert.equal(cliFile.status, 0, cliFile.stdout + cliFile.stderr);
  const fj = json(cliFile);
  assert.equal(fj.ok, true);
  assert.equal((fj.relocated as unknown[]).length, 2);

  // 2. CLI --project on a linux-aarch64 project (read-only: app untouched, suggested_argv applies cleanly).
  const dir = fresh();
  const countLeaf =
    "02 00 80 d2 e1 00 00 b4 03 14 40 38 7f 28 00 71 41 00 00 54 42 04 00 91 21 04 00 f1 61 ff ff 54 e0 03 02 aa c0 03 5f d6";
  const created = runCli([
    "create", dir, "--target", "linux-aarch64", "--range", "leaf_main:0:128", "--leaf", countLeaf,
  ]);
  assert.equal(created.status, 0, created.stdout + created.stderr);
  const beforeApp = readFileSync(join(dir, "app"));

  const cliProj = runCli([
    "offset", "propose",
    "--project", dir,
    "--range", "leaf_main",
    "--at", "12",
    "--expected", "7f 28 00 71",
    "--new", "1f 20 03 d5 7f 28 00 71",
    "--json",
  ]);
  assert.equal(cliProj.status, 0, cliProj.stdout + cliProj.stderr);
  assert.deepEqual(readFileSync(join(dir, "app")), beforeApp, "offset propose must never modify app");
  const pj = json(cliProj);
  assert.equal(pj.ok, true);
  const argvList = pj.suggested_argv as string[][];
  assert.equal(argvList.length, 1);
  const applied = runCli((argvList[0] as string[]).slice(1));
  assert.equal(applied.status, 0, applied.stdout + applied.stderr);

  // 3. Negative: mismatched --target with --project exits 2.
  const mismatch = runCli([
    "offset", "propose",
    "--project", dir,
    "--range", "leaf_main",
    "--target", "linux-x86_64",
    "--at", "0",
    "--expected", "02 00 80 d2",
    "--new", "02 00 80 d2",
  ]);
  assert.equal(mismatch.status, 2);

  // 4. Negative: non-4-byte length change refused as unaligned-offset.
  const badAlign = proposeOffsets(
    {
      bytes: hex("e1 00 00 b4 1f 20 03 d5 c0 03 5f d6"),
      at: 4,
      expected: hex("1f 20 03 d5"),
      replacement: hex("1f 20"),
      outside_shifts: false,
    },
    AARCH64_ARCH,
  );
  assert.equal(badAlign.ok, false);
  assert.equal((badAlign as OffsetProposalFailure).code, "unaligned-offset");

  // 5. Negative: target inside replaced span refused.
  const inside = proposeOffsets(
    {
      bytes: hex(countLeaf),
      at: 8,
      expected: hex("03 14 40 38"),
      replacement: hex("03 14 40 38 1f 20 03 d5"),
      outside_shifts: false,
    },
    AARCH64_ARCH,
  );
  assert.equal(inside.ok, false);
  assert.equal((inside as OffsetProposalFailure).code, "target-inside-replaced-span");

  // 6. Negative: adrp is page-relative and refused as relocation-unsupported.
  const adrpFail = proposeOffsets(
    {
      bytes: hex("00 00 00 90 1f 20 03 d5 c0 03 5f d6"),
      at: 4,
      expected: hex("1f 20 03 d5"),
      replacement: hex("1f 20 03 d5 1f 20 03 d5"),
      outside_shifts: false,
    },
    AARCH64_ARCH,
  );
  assert.equal(adrpFail.ok, false);
  assert.equal((adrpFail as OffsetProposalFailure).code, "relocation-unsupported");

  // 7. Negative: tbz imm14 overflow past +32764 bytes refused as disp32-overflow (never widened).
  // tbz x1, #0, +32764 (`imm14 = 8191 = 0x1fff` -> `0x3603ffe1` -> `e1 ff 03 36`) followed by 8190 nops and ret.
  const nops: number[] = [0xe1, 0xff, 0x03, 0x36];
  for (let i = 0; i < 8190; i++) nops.push(0x1f, 0x20, 0x03, 0xd5);
  nops.push(0xc0, 0x03, 0x5f, 0xd6);
  const tbzOverflow = proposeOffsets(
    {
      bytes: nops,
      at: 4,
      expected: [0x1f, 0x20, 0x03, 0xd5],
      replacement: [0x1f, 0x20, 0x03, 0xd5, 0x1f, 0x20, 0x03, 0xd5],
      outside_shifts: false,
    },
    AARCH64_ARCH,
  );
  assert.equal(tbzOverflow.ok, false);
  assert.equal((tbzOverflow as OffsetProposalFailure).code, "disp32-overflow");
});

test("offset propose accepts matching --target wasm32-* on a wasm32 project and rejects mismatched targets", () => {
  const dir = fresh();
  mkdirSync(join(dir, "tests"), { recursive: true });
  writeFileSync(join(dir, "intent.md"), "# Intent\n");
  writeFileSync(join(dir, "tests", "public.json"), '{"cases":[]}\n');
  const app = Buffer.alloc(64, 0x00);
  app[0] = 0x41;
  app[1] = 0x01;
  app[2] = 0x0f;
  writeFileSync(join(dir, "app"), app);
  writeFileSync(
    join(dir, "project.json"),
    JSON.stringify({
      schema: "zerolang-project-v1",
      target: "wasm32-core",
      abi: "zerolang-wasm32-leaf-v1",
      ranges: [{ range_id: "fn0", file_offset: 0, capacity: 64, used_length: 3, allowed_edges: [] }],
    }),
  );

  const matching = runCli([
    "offset", "propose",
    "--project", dir,
    "--range", "fn0",
    "--target", "wasm32-core",
    "--at", "0",
    "--expected", "41 01",
    "--new", "41 01 01",
    "--json",
  ]);
  assert.equal(matching.status, 0, matching.stdout + matching.stderr);
  assert.equal(json(matching).ok, true);

  const genericWasm = runCli([
    "offset", "propose",
    "--project", dir,
    "--range", "fn0",
    "--target", "wasm32",
    "--at", "0",
    "--expected", "41 01",
    "--new", "41 01 01",
    "--json",
  ]);
  assert.equal(genericWasm.status, 0, genericWasm.stdout + genericWasm.stderr);
  assert.equal(json(genericWasm).ok, true);

  const omitted = runCli([
    "offset", "propose",
    "--project", dir,
    "--range", "fn0",
    "--at", "0",
    "--expected", "41 01",
    "--new", "41 01 01",
    "--json",
  ]);
  assert.equal(omitted.status, 0, omitted.stdout + omitted.stderr);
  assert.equal(json(omitted).ok, true);

  const mismatch = runCli([
    "offset", "propose",
    "--project", dir,
    "--range", "fn0",
    "--target", "linux-x86_64",
    "--at", "0",
    "--expected", "41 01",
    "--new", "41 01 01",
  ]);
  assert.equal(mismatch.status, 2);
});

test("restateDisplacementComment updates displacements and target offsets in author style while preserving labels and prose", () => {
  const jccField: RelocatedField = {
    insn_offset: 3,
    insn_offset_after: 3,
    kind: "jcc",
    offset: 4,
    length: 1,
    old_disp: 5,
    new_disp: 2,
    target: 10,
    target_after: 7,
    old_hex: "05",
    new_hex: "02",
  };
  assert.equal(restateDisplacementComment("jz +0x05", jccField, 0, 0), "jz +0x02");
  assert.equal(restateDisplacementComment("jz +5", jccField, 0, 0), "jz +2");
  assert.equal(restateDisplacementComment("jz short +0x05", jccField, 0, 0), "jz short +0x02");
  assert.equal(restateDisplacementComment("jz 000a", jccField, 0, 0), "jz 0007");
  assert.equal(restateDisplacementComment("jz 0x0a", jccField, 0, 0), "jz 0x07");
  assert.equal(restateDisplacementComment("jz 000a (done)", jccField, 0, 0), "jz 0007 (done)");
  assert.equal(restateDisplacementComment("jz done (-> 000a)", jccField, 0, 0), "jz done (-> 0007)");
  assert.equal(restateDisplacementComment("jz +0x05 (-> 000a)", jccField, 0, 0), "jz +0x02 (-> 0007)");
  assert.equal(restateDisplacementComment("check: jz +0x05 ; skip mov", jccField, 0, 0), "check: jz +0x02 ; skip mov");
  assert.equal(restateDisplacementComment("code: jz +0x05", jccField, 0, 0), "code: jz +0x02");
  assert.equal(restateDisplacementComment("jz done", jccField, 0, 0), "jz done");
  assert.equal(restateDisplacementComment("skip if zero", jccField, 0, 0), "skip if zero");
  // Non-zero ruler origin + data prefix offset: 0x1000 + 4 + 10 = 0x100e -> 0x100b.
  assert.equal(restateDisplacementComment("jz 100e", jccField, 0x1000, 4), "jz 100b");
  // Conservative negative: a comment whose displacement disagrees with old_disp is untouched.
  assert.equal(restateDisplacementComment("jz +0x09", jccField, 0, 0), "jz +0x09");

  const ripField: RelocatedField = {
    insn_offset: 0,
    insn_offset_after: 0,
    kind: "rip-relative",
    offset: 3,
    length: 4,
    old_disp: 6,
    new_disp: 3,
    target: 13,
    target_after: 10,
    old_hex: "06 00 00 00",
    new_hex: "03 00 00 00",
  };
  assert.equal(restateDisplacementComment("mov rax, [rip+0x06]", ripField, 0, 0), "mov rax, [rip+0x03]");
  assert.equal(restateDisplacementComment("mov rax, [rip + 6]", ripField, 0, 0), "mov rax, [rip + 3]");
  assert.equal(restateDisplacementComment("mov dword [rip+6], 0x2a", ripField, 0, 0), "mov dword [rip+3], 0x2a");
  assert.equal(restateDisplacementComment("mov rax, [rip+0x06] (-> 000d) ; const", ripField, 0, 0), "mov rax, [rip+0x03] (-> 000a) ; const");
  assert.equal(restateDisplacementComment("movq 0x06(%rip), %rax", ripField, 0, 0), "movq 0x03(%rip), %rax");

  // Sign flip in RIP-relative displacement (+6 -> -3).
  const ripNeg: RelocatedField = { ...ripField, new_disp: -3, target_after: 4, new_hex: "fd ff ff ff" };
  assert.equal(restateDisplacementComment("lea rsi, [rip + 0x06]", ripNeg, 0, 0), "lea rsi, [rip - 0x03]");

  // Implicit zero RIP-relative displacement (`[rip]` / `(%rip)`) restated when an insertion makes it nonzero.
  const ripZeroToPos: RelocatedField = {
    ...ripField,
    old_disp: 0,
    new_disp: 2,
    target: 7,
    target_after: 9,
    old_hex: "00 00 00 00",
    new_hex: "02 00 00 00",
  };
  assert.equal(restateDisplacementComment("mov rax, [rip]", ripZeroToPos, 0, 0), "mov rax, [rip+0x02]");
  assert.equal(restateDisplacementComment("mov dword [rip], 0x2a", ripZeroToPos, 0, 0), "mov dword [rip+0x02], 0x2a");
  assert.equal(restateDisplacementComment("movq (%rip), %rax", ripZeroToPos, 0, 0), "movq 0x02(%rip), %rax");
  // Symbol-prefixed `sym(%rip)` and stale `[rip]` when old_disp !== 0 are preserved untouched.
  assert.equal(restateDisplacementComment("movq sym(%rip), %rax", ripZeroToPos, 0, 0), "movq sym(%rip), %rax");
  assert.equal(restateDisplacementComment("mov rax, [rip]", ripField, 0, 0), "mov rax, [rip]");
  const ripZeroToNeg: RelocatedField = {
    ...ripZeroToPos,
    new_disp: -3,
    target_after: 4,
    new_hex: "fd ff ff ff",
  };
  assert.equal(restateDisplacementComment("lea rsi, [rip]", ripZeroToNeg, 0, 0), "lea rsi, [rip-0x03]");
  assert.equal(restateDisplacementComment("leaq (%rip), %rsi", ripZeroToNeg, 0, 0), "leaq -0x03(%rip), %rsi");

  // AArch64 branches and PC-relative operands.
  const armCbz: RelocatedField = {
    insn_offset: 4,
    insn_offset_after: 4,
    kind: "jcc",
    offset: 4,
    length: 4,
    old_disp: 28,
    new_disp: 32,
    target: 32,
    target_after: 36,
    old_hex: "e1 00 00 b4",
    new_hex: "01 01 00 b4",
  };
  assert.equal(restateDisplacementComment("cbz x1, +0x1c", armCbz, 0, 0, AARCH64_ARCH), "cbz x1, +0x20");
  assert.equal(restateDisplacementComment("cbz x1, 0020", armCbz, 0, 0, AARCH64_ARCH), "cbz x1, 0024");
  assert.equal(restateDisplacementComment("cbz x1, done (-> 0020)", armCbz, 0, 0, AARCH64_ARCH), "cbz x1, done (-> 0024)");
  assert.equal(restateDisplacementComment("cbz x1, done", armCbz, 0, 0, AARCH64_ARCH), "cbz x1, done");

  const armPcRel: RelocatedField = {
    insn_offset: 0,
    insn_offset_after: 0,
    kind: "pc-relative",
    offset: 0,
    length: 4,
    old_disp: 8,
    new_disp: 12,
    target: 8,
    target_after: 12,
    old_hex: "40 00 00 10",
    new_hex: "60 00 00 10",
  };
  assert.equal(restateDisplacementComment("adr x0, +0x08", armPcRel, 0, 0, AARCH64_ARCH), "adr x0, +0x0c");
  assert.equal(restateDisplacementComment("adr x0, 0008", armPcRel, 0, 0, AARCH64_ARCH), "adr x0, 000c");
  assert.equal(restateDisplacementComment("ldr x0, [pc, #0x08]", armPcRel, 0, 0, AARCH64_ARCH), "ldr x0, [pc, #0x0c]");
  const armPcZero: RelocatedField = { ...armPcRel, old_disp: 0, new_disp: 4, target: 0, target_after: 4 };
  assert.equal(restateDisplacementComment("ldr x0, [pc]", armPcZero, 0, 0, AARCH64_ARCH), "ldr x0, [pc, #0x04]");
});

test("formatRelocatedSourceLines aligns multiple relocated lines, preserves word-order, and handles packed lines", () => {
  // Two relocated instructions of different byte widths (2 bytes and 6 bytes) align their `;` column.
  const src = [
    "1000: 74 0c             ; jz +0x0c",
    "1002: 0f 84 06 00 00 00 ; je 100e",
    "1008: b8 01 00 00 00    ; mov eax, 1",
    "100d: 90                ; nop",
    "100e: c3                ; ret",
    "",
  ].join("\n");
  const parsed = parseHexWithMap(src, "multi.hex");
  assert.equal(parsed.ok, true);
  const map = (parsed as { ok: true; map: ByteSourceMap }).map;
  const prop = proposeOffsets({
    bytes: map.bytes,
    at: 8,
    expected: hex("b8 01 00 00 00"),
    replacement: hex("31 c0"),
    outside_shifts: true,
  }, DEFAULT_ARCH);
  assert.equal(prop.ok, true);
  const lines = formatRelocatedSourceLines(map, 0, (prop as { ok: true; proposal: OffsetProposal }).proposal, DEFAULT_ARCH);
  assert.deepEqual(lines, [
    "1000: 74 09             ; jz +0x09",
    "1002: 0f 84 03 00 00 00 ; je 100b",
  ]);

  // Packed multi-instruction line: mid-line relocated instruction does not borrow line 1's comment.
  const packed = parseHexWithMap("0000: 48 85 f6 74 05 b8 01 00 00 00 c3 ; test + jz + mov + ret\n", "packed.hex");
  assert.equal(packed.ok, true);
  const packedMap = (packed as { ok: true; map: ByteSourceMap }).map;
  const packedProp = proposeOffsets({
    bytes: packedMap.bytes,
    at: 5,
    expected: hex("b8 01 00 00 00"),
    replacement: hex("31 c0"),
    outside_shifts: true,
  }, DEFAULT_ARCH);
  assert.equal(packedProp.ok, true);
  assert.deepEqual(
    formatRelocatedSourceLines(packedMap, 0, (packedProp as { ok: true; proposal: OffsetProposal }).proposal, DEFAULT_ARCH),
    ["0003: 74 02"],
  );

  // `# word-order: le32` formats relocated arm64 instruction bytes as a 32-bit word.
  const le32Src = [
    "# word-order: le32",
    "0000: 14000002 ; b +0x08",
    "0004: d503201f ; nop",
    "0008: d65f03c0 ; ret",
    "",
  ].join("\n");
  const le32Parsed = parseHexWithMap(le32Src, "le32.hex");
  assert.equal(le32Parsed.ok, true);
  const le32Map = (le32Parsed as { ok: true; map: ByteSourceMap }).map;
  const le32Prop = proposeOffsets({
    bytes: le32Map.bytes,
    at: 4,
    expected: hex("1f 20 03 d5"),
    replacement: hex("1f 20 03 d5 1f 20 03 d5"),
    outside_shifts: true,
  }, AARCH64_ARCH);
  assert.equal(le32Prop.ok, true);
  assert.deepEqual(
    formatRelocatedSourceLines(le32Map, 0, (le32Prop as { ok: true; proposal: OffsetProposal }).proposal, AARCH64_ARCH),
    ["0000: 14000003 ; b +0x0c"],
  );
});

test("offset propose --file prints relocated source lines, suggests zero fmt --file, and stays read-only", () => {
  const dir = fresh();
  const file = join(dir, "leaf.hex");
  const original = [
    "0000: 48 85 f6          ; test rsi, rsi",
    "0003: 74 05             ; jz +0x05 (-> 000a)",
    "0005: b8 01 00 00 00    ; mov eax, 1",
    "000a: c3                ; done: ret",
    "",
  ].join("\n");
  writeFileSync(file, original);

  const plain = runCli([
    "offset", "propose",
    "--file", file,
    "--at", "5",
    "--expected", "b8 01 00 00 00",
    "--new", "31 c0",
  ]);
  assert.equal(plain.status, 0, plain.stdout + plain.stderr);
  assert.equal(readFileSync(file, "utf8"), original, "offset propose --file must never modify the file");
  assert.match(plain.stdout, /^0003: 74 02 ; jz \+0x02 \(-> 0007\)$/m);
  assert.match(plain.stdout, new RegExp("^zero fmt --file " + file.replace(/[.*+?^${}()|[\]\\]/g, "\\$&") + "$", "m"));

  // JSON and compact reports both include `zero fmt --file` in `suggested_commands` (and `suggested_argv` in full JSON).
  const fullJson = runCli([
    "offset", "propose",
    "--file", file,
    "--at", "5",
    "--expected", "b8 01 00 00 00",
    "--new", "31 c0",
    "--json",
  ]);
  assert.equal(fullJson.status, 0, fullJson.stdout + fullJson.stderr);
  const report = json(fullJson);
  assert.deepEqual(report.suggested_commands, ["zero fmt --file " + file]);
  assert.deepEqual(report.suggested_argv, [["zero", "fmt", "--file", file]]);

  const compactJson = runCli([
    "offset", "propose",
    "--file", file,
    "--at", "5",
    "--expected", "b8 01 00 00 00",
    "--new", "31 c0",
    "--compact",
  ]);
  assert.equal(compactJson.status, 0, compactJson.stdout + compactJson.stderr);
  assert.deepEqual(json(compactJson).suggested_commands, ["zero fmt --file " + file]);

  // End-to-end: apply the replacement and printed relocated source line, run the suggested `zero fmt`,
  // and verify `zero lint-offsets` and `zero lint` pass with zero problems.
  const relocatedLine = plain.stdout
    .split("\n")
    .find((line) => line.startsWith("0003: 74 02"));
  assert.equal(relocatedLine, "0003: 74 02 ; jz +0x02 (-> 0007)");
  writeFileSync(file, [
    "0000: 48 85 f6          ; test rsi, rsi",
    relocatedLine,
    "0005: 31 c0             ; xor eax, eax",
    "000a: c3                ; done: ret",
    "",
  ].join("\n"));

  const fmtArgv = (report.suggested_argv as string[][])[0] as string[];
  const formatted = runCli(fmtArgv.slice(1));
  assert.equal(formatted.status, 0, formatted.stdout + formatted.stderr);

  const offsetsOk = runCli(["lint-offsets", "--file", file, "--json"]);
  assert.equal(offsetsOk.status, 0, offsetsOk.stdout + offsetsOk.stderr);
  assert.deepEqual(json(offsetsOk).problems, []);

  const lintOk = runCli(["lint", "--file", file, "--json"]);
  assert.equal(lintOk.status, 0, lintOk.stdout + lintOk.stderr);
  assert.deepEqual(json(lintOk).problems, []);
});

test("offset propose --file quotes metacharacters, passes --target to zero fmt, and respects available commands", () => {
  const base = fresh();
  const trickyDir = join(base, "dir; $(id) 'quoted'");
  mkdirSync(trickyDir, { recursive: true });
  const trickyFile = join(trickyDir, "leaf.hex");
  writeFileSync(trickyFile, [
    "0000: 48 85 f6 ; test rsi, rsi",
    "0003: 74 05    ; jz +0x05",
    "0005: b8 01 00 00 00 ; mov eax, 1",
    "000a: c3       ; ret",
    "",
  ].join("\n"));

  const res = runCli([
    "offset", "propose",
    "--file", trickyFile,
    "--at", "5",
    "--expected", "b8 01 00 00 00",
    "--new", "31 c0",
    "--json",
  ]);
  assert.equal(res.status, 0, res.stdout + res.stderr);
  const rep = json(res);
  const expectedQuoted = "'" + trickyFile.replace(/'/g, "'\\''") + "'";
  assert.deepEqual(rep.suggested_commands, ["zero fmt --file " + expectedQuoted]);
  assert.deepEqual(rep.suggested_argv, [["zero", "fmt", "--file", trickyFile]]);

  // Running suggested_argv directly without a shell formats the file cleanly.
  const fmtRes = runCli(((rep.suggested_argv as string[][])[0] as string[]).slice(1));
  assert.equal(fmtRes.status, 0, fmtRes.stdout + fmtRes.stderr);

  // AArch64 --file prints both relocated arm64 source lines and suggests `zero fmt --file ... --target linux-aarch64`.
  const armPlain = runCli([
    "offset", "propose",
    "--target", "linux-aarch64",
    "--file", "test/fixtures/arm64/count-newlines.hex",
    "--at", "0x0c",
    "--expected", "7f 28 00 71",
    "--new", "1f 20 03 d5 7f 28 00 71",
  ]);
  assert.equal(armPlain.status, 0, armPlain.stdout + armPlain.stderr);
  assert.match(armPlain.stdout, /^0004: 01 01 00 b4 ; cbz x1, done$/m);
  assert.match(armPlain.stdout, /^0020: 41 ff ff 54 ; b\.ne loop$/m);
  assert.match(armPlain.stdout, /^zero fmt --file test\/fixtures\/arm64\/count-newlines\.hex --target linux-aarch64$/m);

  const armJson = runCli([
    "offset", "propose",
    "--target", "linux-aarch64",
    "--file", "test/fixtures/arm64/count-newlines.hex",
    "--at", "0x0c",
    "--expected", "7f 28 00 71",
    "--new", "1f 20 03 d5 7f 28 00 71",
    "--json",
  ]);
  assert.equal(armJson.status, 0, armJson.stdout + armJson.stderr);
  assert.deepEqual(json(armJson).suggested_commands, [
    "zero fmt --file test/fixtures/arm64/count-newlines.hex --target linux-aarch64",
  ]);
  assert.deepEqual(json(armJson).suggested_argv, [
    ["zero", "fmt", "--file", "test/fixtures/arm64/count-newlines.hex", "--target", "linux-aarch64"],
  ]);

  // Negative: when `fmt` is absent from `commands`, no `zero fmt` command is suggested.
  const withoutFmt = capture(() =>
    offsetCommand({
      sub: "propose",
      flags: [
        { name: "file", value: trickyFile },
        { name: "at", value: "5" },
        { name: "expected", value: "b8 01 00 00 00" },
        { name: "new", value: "31 c0" },
      ],
      json: false,
      commands: ["--version", "offset"],
    }),
  );
  assert.equal(withoutFmt.status, 0);
  assert.equal(withoutFmt.out.includes("zero fmt"), false);
  assert.match(withoutFmt.out, /^0003: 74 02 ; jz \+0x02$/m);
  assert.match(withoutFmt.out, /proposed bytes: 48 85 f6 74 02 31 c0 c3/);

  // Implicit zero RIP-relative displacement (`[rip]`) is restated when an insertion moves its target.
  const ripFile = join(base, "rip-zero.hex");
  writeFileSync(ripFile, [
    "0000: 48 8b 05 00 00 00 00 ; mov rax, [rip]",
    "0007: c3                   ; ret",
    "; data:",
    "0008: 2a 00 00 00 00 00 00 00",
    "",
  ].join("\n"));
  const ripRes = runCli([
    "offset", "propose",
    "--file", ripFile,
    "--at", "7",
    "--expected", "",
    "--new", "90 90",
  ]);
  assert.equal(ripRes.status, 0, ripRes.stdout + ripRes.stderr);
  assert.match(ripRes.stdout, /^0000: 48 8b 05 02 00 00 00 ; mov rax, \[rip\+0x02\]$/m);
});
