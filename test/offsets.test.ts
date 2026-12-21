import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, readdirSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { AARCH64_ARCH } from "../src/arch/descriptor.ts";
import { parseHexInput } from "../src/verify/parse-hex.ts";
import { parseHexWithMap, type ByteSourceMap } from "../src/verify/source-map.ts";
import { checkOffsets, type OffsetCheck, type OffsetProblem } from "../src/lint/offsets.ts";
import { ROOT, runCli } from "./harness.ts";

function mapOf(text: string, file: string = "prog.hex"): ByteSourceMap {
  const parsed = parseHexWithMap(text, file);
  assert.equal(parsed.ok, true, parsed.ok === false ? parsed.error.message : "");
  return (parsed as { ok: true; map: ByteSourceMap }).map;
}

function checked(text: string, base: number | null = null): OffsetCheck {
  return checkOffsets(mapOf(text), base);
}

function problemsOf(text: string, base: number | null = null): OffsetProblem[] {
  return checked(text, base).problems;
}

function codesOf(text: string, base: number | null = null): string[] {
  return problemsOf(text, base).map((problem) => problem.code);
}

/** A program whose rulers, hex targets, displacement comments and labels all agree. */
const MATCHING = [
  "0000: 53               ; push rbx",
  "0001: 48 85 f6         ; test rsi, rsi",
  "0004: 74 03            ; jz restore",
  "0006: 48 ff c3         ; inc rbx",
  "0009: 5b               ; restore: pop rbx",
  "000a: c3               ; ret",
  "",
].join("\n");

test("a source whose rulers and branch comments match the bytes has no problem", () => {
  const result = checked(MATCHING);

  assert.deepEqual(result.problems, []);
  assert.equal(result.lines > 0, true);
  assert.equal(result.rulers, 6);
  assert.equal(result.code_lines, 6);
  assert.equal(result.data_lines, 0);
  assert.equal(result.labels, 1);
  assert.equal(result.branches, 1);
  assert.equal(result.targets_checked, 1);
  assert.equal(result.base, 0);
  assert.equal(result.base_pinned, false);
});

test("a ruler one byte off its line is a ruler-mismatch naming the line and both offsets", () => {
  const text = ["0000: 31 c0          ; xor eax, eax", "0003: 48 85 f6       ; test rsi, rsi", ""].join("\n");
  const [problem, ...rest] = problemsOf(text);

  assert.deepEqual(rest, []);
  assert.equal(problem?.code, "ruler-mismatch");
  assert.equal(problem?.line, 2);
  assert.equal(problem?.offset, 2);
  assert.equal(problem?.ruler, "0003");
  assert.equal(problem?.expectedOffset, 2);
  assert.equal(problem?.message, "line 2: the ruler says 0003, but the line starts at 0002");
});

test("a ruler on a data line is checked like any other", () => {
  const text = ["0000: de ad be ef    ; data: a table", "0005: c3             ; ret", ""].join("\n");

  assert.deepEqual(codesOf(text), ["ruler-mismatch"]);
});

test("the first ruler sets the origin, so a source that starts higher is clean", () => {
  const text = [
    "1000: 74 02          ; jz 1004",
    "1002: 90             ; nop",
    "1003: 90             ; nop",
    "1004: c3             ; done: ret",
    "",
  ].join("\n");

  const result = checked(text);

  assert.deepEqual(result.problems, []);
  assert.equal(result.base, 0x1000);
  assert.equal(result.base_pinned, false);
});

test("a pinned base is the origin the rulers are measured from", () => {
  const text = [
    "1000: 74 02          ; jz 1004",
    "1002: 90             ; nop",
    "1003: 90             ; nop",
    "1004: c3             ; done: ret",
    "",
  ].join("\n");

  assert.deepEqual(checked(text, 0x1000).problems, []);
  const shifted = problemsOf(text, 0);
  assert.equal(shifted.filter((problem) => problem.code === "ruler-mismatch").length, 4);
  assert.deepEqual(shifted[0]?.expectedOffset, 0);
});

test("a source with no ruler and no branch comment has nothing to check", () => {
  const result = checked("eb 08\nc3\n");

  assert.deepEqual(result.problems, []);
  assert.equal(result.rulers, 0);
  assert.equal(result.base, 0);
});

test("a hex target comment is compared with the displacement the bytes hold", () => {
  const matching = [
    "0000: eb 07            ; jmp 0009",
    "0002: 90 90 90 90 90 90 90",
    "0009: c3               ; ret",
    "",
  ].join("\n");
  assert.deepEqual(problemsOf(matching), []);

  const short = matching.replace("eb 07", "eb 06");
  const [problem, ...rest] = problemsOf(short);
  assert.deepEqual(rest, []);
  assert.equal(problem?.code, "branch-target-mismatch");
  assert.equal(problem?.line, 1);
  assert.equal(problem?.offset, 0);
  assert.equal(problem?.intendedLabel, "0009");
  assert.equal(problem?.intendedOffset, 9);
  assert.equal(problem?.actualTarget, 8);
  assert.equal(problem?.message, "line 1: jmp 0009 names 0009, but the jmp at 0000 targets 0008");
});

test("a jcc rel32 and a call rel32 are read from their own widths", () => {
  const near = ["0000: 0f 84 04 00 00 00  ; je 000a", "0006: 90", "0007: 90", "0008: 90", "0009: 90", "000a: c3 ; ret", ""].join("\n");
  assert.deepEqual(problemsOf(near), []);

  const calling = ["0000: e8 05 00 00 00   ; call 000a", "0005: 90", "0006: 90", "0007: 90", "0008: 90", "0009: 90", "000a: c3 ; ret", ""].join("\n");
  assert.deepEqual(problemsOf(calling), []);

  const wrong = ["0000: 0f 84 03 00 00 00  ; je 000a", "0006: 90", "0007: 90", "0008: 90", "0009: 90", "000a: c3 ; ret", ""].join("\n");
  const [problem] = problemsOf(wrong);
  assert.equal(problem?.code, "branch-target-mismatch");
  assert.equal(problem?.message, "line 1: je 000a names 000a, but the jcc at 0000 targets 0009");
});

test("a written displacement is compared with the displacement the bytes hold", () => {
  const text = [
    "0000: 90",
    "0001: 90",
    "0002: 90",
    "0003: 90",
    "0004: 90",
    "0005: 90",
    "0006: eb f8            ; jmp -0x08 (-> 0000)",
    "0008: c3               ; ret",
    "",
  ].join("\n");
  assert.deepEqual(problemsOf(text), []);

  const drifting = text.replace("(-> 0000)", "(-> 0001)");
  const [problem, ...rest] = problemsOf(drifting);
  assert.deepEqual(rest, []);
  assert.equal(problem?.code, "branch-target-mismatch");
  assert.equal(problem?.intendedLabel, "0001");
  assert.equal(problem?.intendedOffset, 1);
  assert.equal(problem?.actualTarget, 0);
});

test("a label comment is compared with the label's offset", () => {
  assert.deepEqual(problemsOf(MATCHING), []);

  // The same source with the displacement one byte short: it lands on the `inc rbx`
  // instruction start, which no decode-free framing would otherwise notice.
  const short = MATCHING.replace("74 03", "74 02");
  const [problem, ...rest] = problemsOf(short);
  assert.deepEqual(rest, []);
  assert.equal(problem?.code, "branch-target-mismatch");
  assert.equal(problem?.intendedLabel, "restore");
  assert.equal(problem?.intendedOffset, 9);
  assert.equal(problem?.actualTarget, 8);
  assert.equal(problem?.message, "line 3: jz restore names 0009, but the jcc at 0004 targets 0008");
});

test("a label the source does not define is label-unknown", () => {
  const text = MATCHING.replace("jz restore", "jz nowhere");

  assert.deepEqual(codesOf(text), ["label-unknown"]);
});

test("a label defined at two offsets is label-duplicate", () => {
  const text = ["0000: c3               ; done: ret", "0001: c3               ; done: ret", ""].join("\n");
  const [problem, ...rest] = problemsOf(text);

  assert.deepEqual(rest, []);
  assert.equal(problem?.code, "label-duplicate");
  assert.equal(problem?.line, 2);
  assert.equal(problem?.offset, 1);
  assert.equal(problem?.message, "line 2: the label done is defined at 0000 and again at 0001");
});

test("a data span is not read for branch comments", () => {
  const text = ["0000: eb 02            ; data: jmp 0009", "0002: de ad", "0004: ; code:", "0004: c3               ; ret", ""].join("\n");
  const result = checked(text);

  assert.deepEqual(result.problems, []);
  assert.equal(result.data_lines, 2);
  assert.equal(result.branches, 0);
});

test("a comment that names another transfer than the bytes start is refused", () => {
  const text = [
    "0000: eb 08            ; call 000a",
    "0002: 90 90 90 90 90 90 90 90",
    "000a: c3 ; ret",
    "",
  ].join("\n");
  const [problem, ...rest] = problemsOf(text);

  assert.deepEqual(rest, []);
  assert.equal(problem?.code, "branch-target-mismatch");
  assert.equal(problem?.message, "line 1: the comment names call 000a, but the bytes at 0000 start a jmp");
});

test("a comment that names another transfer still reports the target it writes", () => {
  const text = [
    "0000: eb 08 ; call 0009",
    "0002: 90 90 90 90 90 90 90 90",
    "000a: c3 ; ret",
    "",
  ].join("\n");
  const [problem, ...rest] = problemsOf(text);

  assert.deepEqual(rest, []);
  assert.equal(problem?.code, "branch-target-mismatch");
  assert.equal(problem?.ruler, "0000");
  assert.equal(problem?.intendedLabel, "0009");
  assert.equal(problem?.intendedOffset, 9);
  assert.equal(problem?.actualTarget, 10);
});

test("a comment with no target, and a line that is not a branch, are left alone", () => {
  const text = [
    "0000: 90               ; nop",
    "0001: c3               ; ret",
    "0002: 74 02            ; jz",
    "0004: 48 ff c0         ; inc rax 0009",
    "",
  ].join("\n");

  assert.deepEqual(codesOf(text), []);
});

test("a truncated branch at the end of the source has no displacement to read", () => {
  assert.deepEqual(codesOf("0000: eb\n"), []);
});

test("a branch's next offset is the end of the branch, not the end of its line", () => {
  /* The line holds `jz` and two more bytes; the claim is about the branch alone, so the
   * target is 0009 and not 000b. */
  const trailing = [
    "0000: 53               ; push rbx",
    "0001: 48 85 f6         ; test rsi, rsi",
    "0004: 74 03 90 90      ; jz restore",
    "0008: 90               ; nop",
    "0009: 5b               ; restore: pop rbx",
    "000a: c3               ; ret",
    "",
  ].join("\n");
  assert.deepEqual(problemsOf(trailing), []);

  const wrong = trailing.replace("jz restore", "jz 000b");
  const [problem, ...rest] = problemsOf(wrong);
  assert.deepEqual(rest, []);
  assert.equal(problem?.code, "branch-target-mismatch");
  assert.equal(problem?.intendedOffset, 11);
  assert.equal(problem?.actualTarget, 9);
});

test("a branch whose displacement runs past its line is still checked", () => {
  /* The opcode is alone on its line and the displacement is the next line's byte. The
   * target is the branch's end plus that byte, 0009. */
  const split = [
    "0000: eb               ; jmp 0009",
    "0001: 07",
    "0002: 90 90 90 90 90 90 90",
    "0009: c3               ; ret",
    "",
  ].join("\n");
  assert.deepEqual(problemsOf(split), []);

  const wrong = split.replace("jmp 0009", "jmp 0005");
  const [problem, ...rest] = problemsOf(wrong);
  assert.deepEqual(rest, []);
  assert.equal(problem?.code, "branch-target-mismatch");
  assert.equal(problem?.intendedOffset, 5);
  assert.equal(problem?.actualTarget, 9);
});

test("a branch cut off by the end of the source has no displacement to read", () => {
  assert.deepEqual(codesOf("0000: eb ; jmp 0004\n"), []);
});

test("a ruler after a branch puts the branch and its label in one frame", () => {
  /* The first ruler is 1009 on the line at source offset 9, so the source starts at
   * 1000 and the branch reaches 1009. */
  const text = [
    "eb 07                  ; jmp 1009",
    "90 90 90 90 90 90 90",
    "1009: c3               ; ret",
    "",
  ].join("\n");
  const result = checked(text);

  assert.deepEqual(result.problems, []);
  assert.equal(result.base, 0x1000);

  const fileSpace = problemsOf(text.replace("jmp 1009", "jmp 0009"));
  assert.equal(fileSpace.length, 1);
  assert.equal(fileSpace[0]?.intendedOffset, 9);
  assert.equal(fileSpace[0]?.actualTarget, 0x1009);
});

test("a ruler that starts after bytes without one sets the origin for those bytes", () => {
  const text = ["31 c0", "1002: c3", ""].join("\n");
  const result = checked(text);

  assert.deepEqual(result.problems, []);
  assert.equal(result.base, 0x1000);
  assert.equal(result.rulers, 1);
});

test("the check reads the bytes parseHexInput returns and changes none of them", () => {
  const parsed = parseHexInput(MATCHING);
  assert.equal(parsed.ok, true);
  const map = mapOf(MATCHING);
  const before = map.bytes.slice();

  checkOffsets(map);

  assert.deepEqual(map.bytes, before);
  if (parsed.ok) {
    assert.deepEqual(map.bytes, parsed.bytes);
  }
});

test("every catalog hex file matches its rulers and branch comments", () => {
  const catalog = join(ROOT, "catalog");
  const files = readdirSync(catalog, { recursive: true })
    .map((entry) => String(entry))
    .filter((entry) => entry.endsWith(".hex"));
  assert.ok(files.length > 0, "catalog hex files found");

  const checkedRulers: string[] = [];
  for (const relative of files) {
    const text = readFileSync(join(catalog, relative), "utf8");
    const result = checkOffsets(mapOf(text, relative));
    assert.deepEqual(result.problems, [], relative);
    checkedRulers.push(relative);
  }
  assert.equal(checkedRulers.length, files.length);
});

test("the offsets module imports no decoder", () => {
  const source = readFileSync(join(ROOT, "src/lint/offsets.ts"), "utf8");
  const imports = source.split("\n").filter((line) => line.startsWith("import "));

  assert.equal(imports.length, 3, imports.join("\n"));
  for (const line of imports) {
    assert.match(line, /(source-map\.ts|arch\/descriptor\.ts|arch\/branch-bytes\.ts)/);
  }
  assert.equal(source.includes("decode-x64"), false);
  assert.equal(source.includes("oracle-x64"), false);
  assert.equal(source.includes("arch/dispatch"), false);
  for (const archFile of ["src/arch/descriptor.ts", "src/arch/branch-bytes.ts"]) {
    const text = readFileSync(join(ROOT, archFile), "utf8");
    assert.equal(text.includes("decode-x64"), false, archFile + " imports a decoder");
    assert.equal(text.includes("oracle-x64"), false, archFile + " imports an oracle");
    assert.equal(text.includes("arch/dispatch"), false, archFile + " imports arch/dispatch");
  }
});

test("lint-offsets reports a clean source with exit 0", () => {
  const dir = mkdtempSync(join(tmpdir(), "zerolang-offsets-"));
  const path = join(dir, "prog.hex");
  writeFileSync(path, MATCHING);

  const result = runCli(["lint-offsets", "--file", path]);

  assert.equal(result.status, 0, result.stdout + result.stderr);
  assert.equal(result.stderr, "");
  const report = JSON.parse(result.stdout) as { ok: boolean; code: string; file: string; problems: unknown[] };
  assert.equal(report.ok, true);
  assert.equal(report.code, "offsets-match");
  assert.equal(report.file, path);
  assert.deepEqual(report.problems, []);
  assert.equal(readFileSync(path, "utf8"), MATCHING);
});

test("lint-offsets refuses a drifted ruler with exit 1 and the first problem", () => {
  const dir = mkdtempSync(join(tmpdir(), "zerolang-offsets-"));
  const path = join(dir, "drift.hex");
  writeFileSync(path, MATCHING.replace("000a:", "000b:"));

  const result = runCli(["lint-offsets", "--file", path, "--json"]);

  assert.equal(result.status, 1, result.stdout + result.stderr);
  const report = JSON.parse(result.stdout) as { ok: boolean; code: string; problems: { line: number }[] };
  assert.equal(report.ok, false);
  assert.equal(report.code, "ruler-mismatch");
  assert.equal(report.problems.length > 0, true);
});

test("lint-offsets takes the ruler origin from --base", () => {
  const dir = mkdtempSync(join(tmpdir(), "zerolang-offsets-"));
  const path = join(dir, "high.hex");
  writeFileSync(path, ["1000: 90", "1001: c3", ""].join("\n"));

  assert.equal(runCli(["lint-offsets", "--file", path]).status, 0);
  assert.equal(runCli(["lint-offsets", "--file", path, "--base", "0x1000"]).status, 0);
  const shifted = runCli(["lint-offsets", "--file", path, "--base", "0x0"]);
  assert.equal(shifted.status, 1);
  assert.match(shifted.stdout, /ruler-mismatch/);
});

test("lint-offsets needs a readable file and a valid base", () => {
  const missing = runCli(["lint-offsets"]);
  assert.equal(missing.status, 2);
  assert.match(missing.stderr, /--file/);

  const absent = runCli(["lint-offsets", "--file", join(tmpdir(), "no-such-zerolang-file.hex")]);
  assert.equal(absent.status, 2);
  assert.match(absent.stderr, /cannot read/);

  const dir = mkdtempSync(join(tmpdir(), "zerolang-offsets-"));
  const path = join(dir, "prog.hex");
  writeFileSync(path, MATCHING);
  const badBase = runCli(["lint-offsets", "--file", path, "--base", "-1"]);
  assert.equal(badBase.status, 2);
  assert.match(badBase.stderr, /--base/);
});

test("lint-offsets refuses a source the hex parser refuses", () => {
  const dir = mkdtempSync(join(tmpdir(), "zerolang-offsets-"));
  const path = join(dir, "bad.hex");
  writeFileSync(path, "0000: 31 zz\n");

  const result = runCli(["lint-offsets", "--file", path]);

  assert.equal(result.status, 1);
  const report = JSON.parse(result.stdout) as { ok: boolean; code: string; line: number };
  assert.equal(report.ok, false);
  assert.equal(report.code, "bad-hex");
  assert.equal(report.line, 1);
});

test("--help lists lint-offsets", () => {
  const result = runCli(["--help", "--json"]);

  assert.equal(result.status, 0);
  const report = JSON.parse(result.stdout) as { commands: string[] };
  assert.equal(report.commands.includes("lint-offsets"), true);
});

test("checkOffsets validates AArch64 cbz/tbz targets with and without spaces after commas", () => {
  const good = [
    "0000: 41 00 00 b4  ; cbz x1,done",
    "0004: 21 00 00 36  ; tbz x1,#0,done",
    "; done:",
    "0008: c0 03 5f d6  ; ret",
    "",
  ].join("\n");
  const ok = checkOffsets(mapOf(good), null, AARCH64_ARCH);
  assert.deepEqual(ok.problems, []);
  assert.equal(ok.targets_checked, 2);

  const bad = [
    "0000: 41 00 00 b4  ; cbz x1,000c",
    "0004: 21 00 00 36  ; tbz x1,#0,000c",
    "; done:",
    "0008: c0 03 5f d6  ; ret",
    "",
  ].join("\n");
  const fail = checkOffsets(mapOf(bad), null, AARCH64_ARCH);
  assert.equal(fail.targets_checked, 2);
  assert.deepEqual(
    fail.problems.map((p) => p.code),
    ["branch-target-mismatch", "branch-target-mismatch"],
  );
});
