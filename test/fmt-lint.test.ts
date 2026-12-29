import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, readdirSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, relative } from "node:path";

import { formatArm64Source, lintArm64Source } from "../src/arm64/hex-tools.ts";
import { formatRepairSuggestion } from "../src/fmt/cli.ts";
import { formatSource, type FormatResult } from "../src/fmt/format.ts";
import { lintSource, type LintReport } from "../src/lint/lint.ts";
import { shellQuoteArg, shellQuoteArgOrNull } from "../src/project/project.ts";
import { parseHexInput } from "../src/verify/parse-hex.ts";
import { parseHexWithMap, type ByteSourceMap } from "../src/verify/source-map.ts";
import { formatWasmSource, lintWasmSource } from "../src/wasm/hex-tools.ts";
import { isWasm64Target, isWasmThreadsTarget } from "../src/wasm/targets.ts";
import { EMPTY_WASM_FEATURES, normalizeWasmFeatures, type WasmFeatureSet } from "../src/wasm/types.ts";
import { readCatalogContract, ROOT, runCli } from "./harness.ts";

function catalogWasmTarget(hexPath: string): string | null {
  const norm = hexPath.replaceAll("\\", "/");
  if (!norm.includes("/wasm32/") && !norm.includes("/wasm64/")) return null;
  const idx = norm.indexOf("/src/");
  const bundleDir = idx >= 0 ? norm.slice(0, idx) : dirname(hexPath);
  const parsed = readCatalogContract<{ target?: string }>(bundleDir);
  return parsed.target ?? "wasm32-core";
}

function catalogWasmFeatures(hexPath: string): WasmFeatureSet {
  const norm = hexPath.replaceAll("\\", "/");
  if (!norm.includes("/wasm32/") && !norm.includes("/wasm64/")) return EMPTY_WASM_FEATURES;
  const idx = norm.indexOf("/src/");
  const bundleDir = idx >= 0 ? norm.slice(0, idx) : dirname(hexPath);
  const parsed = readCatalogContract<{ wasm_features?: string[] }>(bundleDir);
  if (!Array.isArray(parsed.wasm_features) || parsed.wasm_features.length === 0) return EMPTY_WASM_FEATURES;
  return normalizeWasmFeatures({
    tailCall: parsed.wasm_features.includes("tail-call"),
    relaxedSimd: parsed.wasm_features.includes("relaxed-simd"),
  });
}

function mapOf(text: string, file: string = "prog.hex"): ByteSourceMap {
  const parsed = parseHexWithMap(text, file);
  assert.equal(parsed.ok, true, parsed.ok === false ? parsed.error.message : "");
  return (parsed as { ok: true; map: ByteSourceMap }).map;
}

function formatted(text: string, file: string = "prog.hex"): FormatResult {
  return formatSource(mapOf(text, file), text);
}

function linted(text: string, file: string = "prog.hex"): LintReport {
  const outcome = lintSource(mapOf(text, file), null);
  assert.equal(outcome.ok, true, outcome.ok === false ? outcome.message : "");
  return (outcome as { ok: true; report: LintReport }).report;
}

function codesOf(report: LintReport): string[] {
  return report.problems.map((problem) => problem.code);
}

function advisoryCodesOf(report: LintReport): string[] {
  return report.advisories.map((advisory) => advisory.code);
}

function bytesOf(text: string): number[] {
  const parsed = parseHexInput(text);
  assert.equal(parsed.ok, true, parsed.ok === false ? parsed.error.message : "");
  return (parsed as { ok: true; bytes: number[] }).bytes;
}

function tempFile(name: string, text: string): string {
  const dir = mkdtempSync(join(tmpdir(), "zerolang-fmt-"));
  const path = join(dir, name);
  writeFileSync(path, text, "utf8");
  return path;
}

/** A source with every formatting problem at once: rulers, case, spacing, and no final newline. */
const MESSY = [
  "31 c0 ; xor eax, eax",
  "0x2: 48 85 f6          ; test rsi, rsi",
  "0005:74 02; jz 0009",
  "",
  "0007: 	8a 07   ; mov al, byte [rdi]",
  "0009: c3",
].join("\n");

/** The same source in canonical form, at the column the widest byte field sets. */
const CANONICAL = [
  "0000: 31 c0    ; xor eax, eax",
  "0002: 48 85 f6 ; test rsi, rsi",
  "0005: 74 02    ; jz 0009",
  "",
  "0007: 8a 07    ; mov al, byte [rdi]",
  "0009: c3",
].join("\n");

/** A source whose code, data, and code spans are all correct as written. */
const WITH_DATA = [
  "0000: 31 c0             ; xor eax, eax",
  "0002: c3                ; ret",
  "; data:",
  "de ad be ef             ; a constant table, not instructions",
  "0007: 01 02             ; two more bytes",
  "; code:",
  "0009: 31 c0             ; xor eax, eax",
  "",
].join("\n");

test("fmt leaves every catalog bundle unchanged", () => {
  const files: string[] = [];
  const walk = (dir: string): void => {
    for (const entry of readdirSync(dir)) {
      const path = join(dir, entry);
      if (statSync(path).isDirectory()) {
        walk(path);
        continue;
      }
      if (entry.endsWith(".hex")) {
        files.push(path);
      }
    }
  };
  walk(join(ROOT, "catalog"));
  assert.equal(files.length >= 37, true, "every catalog bundle was checked");

  for (const path of files) {
    const name = relative(ROOT, path);
    const text = readFileSync(path, "utf8");
    const isArm64 = name.includes("/arm64/") || name.includes("\\arm64\\") || name.includes("/aarch64/") || name.includes("\\aarch64\\");
    const wasmTarget = catalogWasmTarget(path);
    const result = wasmTarget !== null
      ? formatWasmSource(mapOf(text, name), text, true, undefined, isWasm64Target(wasmTarget), isWasmThreadsTarget(wasmTarget), null, catalogWasmFeatures(path))
      : isArm64
        ? formatArm64Source(mapOf(text, name), text)
        : formatSource(mapOf(text, name), text);
    assert.equal(result.ok, true, name + ": " + (result.ok === false ? result.message : ""));
    assert.equal((result as { changed: boolean }).changed, false, name + " is already in canonical form");
  }
});

test("fmt is idempotent and byte-preserving on every documented example", () => {
  const blocks: { name: string; text: string }[] = [];
  const walk = (dir: string): void => {
    for (const entry of readdirSync(dir)) {
      if (entry === "node_modules" || entry === ".next") {
        continue;
      }
      const path = join(dir, entry);
      if (statSync(path).isDirectory()) {
        walk(path);
        continue;
      }
      if (dir === join(ROOT, "docs", "fixtures", "x86_64") && entry.endsWith(".hex")) {
        blocks.push({ name: relative(ROOT, path), text: readFileSync(path, "utf8") });
      }
      if (entry.endsWith(".md") || entry.endsWith(".mdx")) {
        for (const block of framedBlocks(readFileSync(path, "utf8"))) {
          blocks.push({ name: relative(ROOT, path) + " block", text: block });
        }
      }
    }
  };
  walk(join(ROOT, "docs"));
  for (const block of framedBlocks(readFileSync(join(ROOT, "README.md"), "utf8"))) {
    blocks.push({ name: "README.md block", text: block });
  }
  assert.equal(blocks.length >= 12, true, "the documented examples were checked");

  for (const { name, text } of blocks) {
    const result = formatSource(mapOf(text, name), text);
    assert.equal(result.ok, true, name + ": " + (result.ok === false ? result.message : ""));
    const once = result as { ok: true; text: string };
    assert.deepEqual(bytesOf(once.text), bytesOf(text), name + " keeps its bytes");

    const second = formatSource(mapOf(once.text, name), once.text);
    assert.equal(second.ok, true, name + ": " + (second.ok === false ? second.message : ""));
    assert.equal((second as { text: string }).text, once.text, name + " formats the same way twice");
  }
});

test("the fmt example in the CLI reference is the text fmt writes", () => {
  const doc = readFileSync(join(ROOT, "docs", "content", "docs", "cli", "verifier-and-catalog.mdx"), "utf8");
  const before = titledBlock(doc, "fmt-before.hex");
  const after = titledBlock(doc, "fmt-after.hex");

  const result = formatSource(mapOf(before, "fmt-before.hex"), before);
  assert.equal(result.ok, true, result.ok === false ? result.message : "");
  assert.equal((result as { text: string }).text, after);
});

/** The fenced block a page titles with `title="<name>"`, with its final newline. */
function titledBlock(page: string, name: string): string {
  const open = '```text title="' + name + '"';
  const start = page.indexOf(open);
  assert.equal(start >= 0, true, "the page has a block titled " + name);
  const body = start + open.length;
  const end = page.indexOf("\n```", body);
  assert.equal(end >= 0, true, "the block titled " + name + " is closed");
  return page.slice(body + 1, end) + "\n";
}

test("fmt rewrites a source that is not canonical and keeps its bytes", () => {
  const result = formatted(MESSY);

  assert.equal(result.ok, true, result.ok === false ? result.message : "");
  assert.equal((result as { text: string }).text, CANONICAL);
  assert.equal((result as { changed: boolean }).changed, true);
  assert.deepEqual(bytesOf((result as { text: string }).text), bytesOf(MESSY));
});

test("fmt is idempotent on a source it changed", () => {
  const first = formatted(MESSY) as { ok: true; text: string };

  const second = formatted(first.text);

  assert.equal(second.ok, true, second.ok === false ? second.message : "");
  assert.equal((second as { text: string }).text, first.text);
  assert.equal((second as { changed: boolean }).changed, false);
});

test("fmt keeps a ; data: span verbatim and still writes the code around it", () => {
  const source = WITH_DATA.replace("0009: 31 c0             ; xor eax, eax", "0009:31 c0 ; xor eax, eax");
  const result = formatted(source);

  assert.equal(result.ok, true, result.ok === false ? result.message : "");
  const lines = (result as { text: string }).text.split("\n");
  assert.equal(lines[2], "; data:");
  assert.equal(lines[3], "de ad be ef             ; a constant table, not instructions");
  assert.equal(lines[4], "0007: 01 02             ; two more bytes");
  assert.equal(lines[6], "0009: 31 c0 ; xor eax, eax");
});

test("fmt refuses bytes the decoder refuses, naming the line", () => {
  const result = formatted("0000: 31 c0\n0002: d6\n");

  assert.equal(result.ok, false);
  assert.equal((result as { code: string }).code, "opcode-not-allowed");
  assert.equal((result as { line: number | null }).line, 2);
});

test("fmt --check writes nothing, and a plain run writes the canonical form", () => {
  const path = tempFile("leaf.hex", MESSY);

  const checked = runCli(["fmt", "--file", path, "--check"]);
  assert.equal(checked.status, 1);
  assert.equal(checked.stderr, "");
  const refused = JSON.parse(checked.stdout) as { ok: boolean; code: string; check: boolean };
  assert.equal(refused.ok, false);
  assert.equal(refused.code, "not-formatted");
  assert.equal(refused.check, true);
  assert.equal(readFileSync(path, "utf8"), MESSY, "--check left the file alone");

  const written = runCli(["fmt", "--file", path]);
  assert.equal(written.status, 0);
  assert.equal(written.stderr, "");
  const report = JSON.parse(written.stdout) as { ok: boolean; code: string; changed: boolean; instructions: number };
  assert.equal(report.ok, true);
  assert.equal(report.code, "formatted");
  assert.equal(report.changed, true);
  assert.equal(report.instructions, 5);
  assert.equal(readFileSync(path, "utf8"), CANONICAL);

  const again = runCli(["fmt", "--file", path, "--check"]);
  assert.equal(again.status, 0);
  assert.equal((JSON.parse(again.stdout) as { code: string }).code, "format-ok");
});

test("fmt and lint refuse to run without --file", () => {
  for (const command of ["fmt", "lint"]) {
    const result = runCli([command]);
    assert.equal(result.status, 2, command + " needs --file");
    assert.equal(result.stdout, "");
    const error = JSON.parse(result.stderr) as { ok: boolean; code: string; message: string };
    assert.equal(error.ok, false);
    assert.equal(error.code, "usage");
    assert.equal(error.message, command + " needs --file <path>");
  }
});

test("lint finds no problem in every catalog bundle or in a canonical source", () => {
  const files: string[] = [];
  const walk = (dir: string): void => {
    for (const entry of readdirSync(dir)) {
      const path = join(dir, entry);
      if (statSync(path).isDirectory()) {
        walk(path);
        continue;
      }
      if (entry.endsWith(".hex")) {
        files.push(path);
      }
    }
  };
  walk(join(ROOT, "catalog"));
  assert.equal(files.length >= 37, true, "every catalog bundle was checked");

  for (const path of files) {
    const name = relative(ROOT, path);
    const text = readFileSync(path, "utf8");
    const isArm64 = name.includes("/arm64/") || name.includes("\\arm64\\") || name.includes("/aarch64/") || name.includes("\\aarch64\\");
    const wasmTarget = catalogWasmTarget(path);
    let report: LintReport;
    if (wasmTarget !== null) {
      const outcome = lintWasmSource(mapOf(text, name), null, true, isWasm64Target(wasmTarget), isWasmThreadsTarget(wasmTarget), catalogWasmFeatures(path));
      assert.equal(outcome.ok, true, outcome.ok === false ? outcome.message : "");
      report = (outcome as { ok: true; report: LintReport }).report;
    } else if (isArm64) {
      const outcome = lintArm64Source(mapOf(text, name), null);
      assert.equal(outcome.ok, true, outcome.ok === false ? outcome.message : "");
      report = (outcome as { ok: true; report: LintReport }).report;
    } else {
      report = linted(text, name);
    }
    assert.deepEqual(report.problems, [], name + " has no problem");
  }
  assert.deepEqual(linted(WITH_DATA).problems, []);
});

test("lint reports a comment that names another instruction than the bytes", () => {
  const mnemonic = linted("0000: 31 c0 ; sub eax, eax\n");
  assert.deepEqual(codesOf(mnemonic), ["comment-disagreement"]);
  assert.equal(mnemonic.problems[0]?.message, "line 1: the comment reads sub, but the bytes at 0000 decode to xor");
  assert.equal(mnemonic.problems[0]?.severity, "problem");

  const operand = linted("0000: 31 c0 ; xor ebx, ebx\n");
  assert.deepEqual(codesOf(operand), ["comment-disagreement"]);
  assert.equal(operand.problems[0]?.message, "line 1: the comment names rbx, but the xor at 0000 names rax");
});

test("lint leaves an author note alone", () => {
  for (const note of ["; loop head", "; restore the counter", "; jz done", "; ret"]) {
    const report = linted("0000: 90 " + note + "\n");
    assert.deepEqual(report.problems, [], note + " is prose, not an instruction claim");
  }
});

test("lint reports a high byte register the bytes do not use, in both directions", () => {
  const underRex = linted("0000: 40 b4 01 ; mov ah, 1\n");
  assert.deepEqual(codesOf(underRex), ["high-byte-trap"]);
  assert.equal(
    underRex.problems[0]?.message,
    "line 1: the comment names ah, but the mov at 0000 names spl; ah and spl are one encoding with and without a REX prefix",
  );

  const withoutRex = linted("0000: b4 01 ; mov spl, 1\n");
  assert.deepEqual(codesOf(withoutRex), ["high-byte-trap"]);

  assert.deepEqual(linted("0000: b4 01 ; mov ah, 1\n").problems, []);
  assert.deepEqual(linted("0000: 40 b4 01 ; mov spl, 1\n").problems, []);
});

test("lint reads a line's comment against the instruction that line starts", () => {
  // Two instructions on one line: the comment describes the first, and the second is not
  // compared against it.
  assert.deepEqual(linted("0000: 31 c0 90 ; xor eax, eax\n").problems, []);
});

test("lint reads sal and shl as one instruction, because they are one opcode", () => {
  assert.deepEqual(linted("0000: d1 e0 ; sal eax, 1\n0002: c3 ; ret\n").problems, []);
  assert.deepEqual(linted("0000: d1 e0 ; shl eax, 1\n0002: c3 ; ret\n").problems, []);
  assert.deepEqual(codesOf(linted("0000: d1 e0 ; shr eax, 1\n0002: c3 ; ret\n")), ["comment-disagreement"]);
});

test("lint reads a lock prefix before the instruction it modifies", () => {
  for (const line of [
    "0000: f0 01 08 ; lock add [rax], ecx\n",
    "0000: f0 48 01 08 ; lock add qword [rax], rcx\n",
    "0000: f0 ff 00 ; lock inc dword [rax]\n",
    "0000: f0 0f c1 08 ; lock xadd [rax], ecx\n",
  ]) {
    assert.deepEqual(linted(line).problems, [], line.trim() + " names the instruction the bytes hold");
  }

  // The word after the prefix is the instruction compared, and the operands after it.
  const other = linted("0000: f0 01 08 ; lock sub [rax], ecx\n");
  assert.deepEqual(codesOf(other), ["comment-disagreement"]);
  assert.equal(other.problems[0]?.message, "line 1: the comment reads sub, but the bytes at 0000 decode to add");
  assert.deepEqual(codesOf(linted("0000: f0 01 08 ; lock add [rax], edx\n")), ["comment-disagreement"]);

  // A prefix the bytes do not carry is the claimed name, so it is a disagreement.
  const unlocked = linted("0000: 01 08 ; lock add [rax], ecx\n");
  assert.deepEqual(codesOf(unlocked), ["comment-disagreement"]);
  assert.equal(unlocked.problems[0]?.message, "line 1: the comment reads lock, but the bytes at 0000 decode to add");

  // A comment that names only the prefix claims no instruction.
  assert.deepEqual(linted("0000: f0 01 08 ; lock\n").problems, []);
});

test("lint leaves a prose note that names a high byte register alone", () => {
  // The note names the register but claims no instruction, so there is nothing to compare.
  assert.deepEqual(linted("0000: 40 b4 01 ; keep ah clear\n").problems, []);
  assert.deepEqual(linted("0000: b4 01 ; spl is the low byte of rsp\n").problems, []);
  // The same words as an instruction claim are still a trap.
  assert.deepEqual(codesOf(linted("0000: 40 b4 01 ; mov ah, 1\n")), ["high-byte-trap"]);
});

test("lint reports a back edge at its file offset, after a data span and a base", () => {
  const aligned = linted([
    "; data:",
    "de ad be ef de ad be ef de ad be ef",
    "; code:",
    "100c: 31 c0 31 c0 ; two xors",
    "1010: 90 ; loop: nop",
    "1011: eb fd ; jmp loop",
    "",
  ].join("\n"));

  // The loop head is 1010, which starts a 16-byte block, so the aligned head is not reported.
  assert.equal(aligned.base, 0x1000);
  assert.deepEqual(advisoryCodesOf(aligned), []);

  const unaligned = linted([
    "; data:",
    "de ad be ef de ad be ef de ad be ef",
    "; code:",
    "100d: 90 ; loop: nop",
    "100e: eb fd ; jmp loop",
    "",
  ].join("\n"));

  assert.deepEqual(advisoryCodesOf(unaligned), ["loop-alignment"]);
  assert.equal(
    unaligned.advisories[0]?.message,
    "line 5: the back edge to 100d lands 13 bytes into a 16-byte block",
  );
});

test("lint reads a forward jmp as a forward jump, not a back edge", () => {
  const report = linted([
    "; data:",
    "de ad be ef de ad be ef de ad be ef",
    "; code:",
    "000c: e9 00 00 00 00 ; jmp 0011",
    "0011: c3 ; ret",
    "",
  ].join("\n"));

  assert.deepEqual(advisoryCodesOf(report), ["long-encoding"]);
  assert.equal(
    report.advisories[0]?.message,
    "line 4: jmp rel32 reaches its target with a displacement of +0x0; the 2-byte rel8 form reaches the same target",
  );
});

test("lint does not read comments inside a ; data: span", () => {
  const report = linted([
    "0000: 31 c0 ; xor eax, eax",
    "0002: c3 ; ret",
    "; data:",
    "de ad be ef ; sub eax, eax",
    "; code:",
    "0007: 31 c0 ; xor eax, eax",
    "",
  ].join("\n"));

  assert.deepEqual(report.problems, []);
  assert.equal(report.data_lines, 2);
});

test("lint reports a ruler and a branch target the way lint-offsets does", () => {
  const report = linted([
    "0000: 90 ; nop",
    "0001: 31 c0 ; xor eax, eax",
    "0003: 74 02 ; jz 0009",
    "0005: c3 ; ret",
    "",
  ].join("\n"));

  assert.deepEqual(codesOf(report), ["branch-target-mismatch"]);
  assert.equal(
    report.problems[0]?.message,
    "line 3: jz 0009 names 0009, but the jcc at 0003 targets 0007",
  );

  const ruler = linted("0000: 90 ; nop\n0002: c3 ; ret\n");
  assert.deepEqual(codesOf(ruler), ["ruler-mismatch"]);
});

test("lint reports long-encoding and loop-alignment as advisories that do not fail it", () => {
  const path = tempFile("loop.hex", [
    "0000: 90 ; nop",
    "0001: 31 c0 ; xor eax, eax",
    "0003: eb fc ; jmp 0001",
    "0005: e9 00 00 00 00 ; jmp 000a",
    "",
  ].join("\n"));

  const result = runCli(["lint", "--file", path]);
  assert.equal(result.status, 0, "an advisory does not fail the command");
  assert.equal(result.stderr, "");
  const report = JSON.parse(result.stdout) as { ok: boolean; code: string; advisories: { code: string }[] };
  assert.equal(report.ok, true);
  assert.equal(report.code, "lint-clean");
  assert.deepEqual(report.advisories.map((advisory) => advisory.code), ["loop-alignment", "long-encoding"]);
});

test("lint fails on a problem and names its code, message, and line", () => {
  const path = tempFile("bad.hex", "0000: 31 c0 ; sub eax, eax\n");

  const result = runCli(["lint", "--file", path]);
  assert.equal(result.status, 1);
  assert.equal(result.stderr, "");
  const report = JSON.parse(result.stdout) as { ok: boolean; code: string; message: string; problems: { line: number }[] };
  assert.equal(report.ok, false);
  assert.equal(report.code, "comment-disagreement");
  assert.equal(report.message, "line 1: the comment reads sub, but the bytes at 0000 decode to xor");
  assert.equal(report.problems.length, 1);
  assert.equal(report.problems[0]?.line, 1);
});

test("lint refuses bytes the decoder refuses", () => {
  const path = tempFile("bad.hex", "0000: d6\n");

  const result = runCli(["lint", "--file", path]);
  assert.equal(result.status, 1);
  const report = JSON.parse(result.stdout) as { ok: boolean; code: string };
  assert.equal(report.ok, false);
  assert.equal(report.code, "opcode-not-allowed");
});

test("lint takes --base the way lint-offsets does", () => {
  const path = tempFile("leaf.hex", "1000: 90 ; nop\n1001: c3 ; ret\n");

  const withBase = runCli(["lint", "--file", path, "--base", "0x1000"]);
  assert.equal(withBase.status, 0);
  assert.equal((JSON.parse(withBase.stdout) as { base: number }).base, 0x1000);

  const withoutBase = runCli(["lint", "--file", path]);
  assert.equal(withoutBase.status, 0);
  assert.equal((JSON.parse(withoutBase.stdout) as { base: number }).base, 0x1000);

  const bad = runCli(["lint", "--file", path, "--base", "ten"]);
  assert.equal(bad.status, 2);
  assert.equal((JSON.parse(bad.stderr) as { code: string }).code, "usage");
});

test("fmt --check quotes filenames with spaces or shell metacharacters in its repair suggestion", () => {
  const tricky = tempFile("bad $(id);echo 'pwn'.hex", "31 C0\nC3\n");
  const checked = runCli(["fmt", "--file", tricky, "--check"]);
  assert.equal(checked.status, 1, checked.stdout + checked.stderr);
  const report = JSON.parse(checked.stdout) as { ok: boolean; code: string; message: string };
  assert.equal(report.ok, false);
  assert.equal(report.code, "not-formatted");
  if (process.platform === "win32") {
    assert.equal(report.message, "the source is not in canonical form; re-run zero fmt without --check");
  } else {
    const expectedQuoted = "'" + tricky.replace(/'/g, "'\\''") + "'";
    assert.equal(
      report.message,
      "the source is not in canonical form; run zero fmt --file " + expectedQuoted,
    );
  }
});

test("fmt --check refuses runnable repair command for control chars and uses cmd-safe quoting on win32", () => {
  if (process.platform !== "win32") {
    const withNewline = tempFile("bad\ncalc.hex", "31 C0\nC3\n");
    const checked = runCli(["fmt", "--file", withNewline, "--check"]);
    assert.equal(checked.status, 1, checked.stdout + checked.stderr);
    const report = JSON.parse(checked.stdout) as { ok: boolean; code: string; message: string };
    assert.equal(report.ok, false);
    assert.equal(report.code, "not-formatted");
    assert.equal(report.message.includes("--file"), false, "must not print runnable command for control-char filename");
    assert.equal(report.message.includes("calc"), false, "must not echo injected payload");
  }

  // Safe Windows paths stay unquoted or double-quoted (never POSIX single-quoted).
  assert.equal(shellQuoteArgOrNull("C:\\work\\leaf.hex", "win32"), "C:\\work\\leaf.hex");
  assert.equal(shellQuoteArg("C:\\My Work\\leaf.hex", "win32"), '"C:\\My Work\\leaf.hex"');
  assert.equal(
    formatRepairSuggestion("C:\\My Work\\leaf.hex", null, "win32"),
    'the source is not in canonical form; run zero fmt --file "C:\\My Work\\leaf.hex"',
  );

  // Crafted Windows filenames with cmd.exe / PowerShell metacharacters or control chars refuse to emit a runnable command.
  const winPayloads = [
    "a&calc.exe.hex",
    "a'&calc&'.hex",
    "a|dir.hex",
    "a%COMSPEC%.hex",
    "a!PATH!.hex",
    'a" & calc.hex',
    "a$(id).hex",
    "a`calc`.hex",
    "a;calc.hex",
    "a\r\ncalc.hex",
    "C:\\My Dir\\",
  ];
  for (const name of winPayloads) {
    assert.equal(shellQuoteArgOrNull(name, "win32"), null, `win32 must refuse shell quoting for ${JSON.stringify(name)}`);
    const msg = formatRepairSuggestion(name, "linux-x86_64", "win32");
    assert.equal(msg, "the source is not in canonical form; re-run zero fmt without --check");
    assert.equal(msg.includes("--file"), false);
  }
});

/** The instruction-framed blocks in a markdown file, fenced out only by the `non-leaf` tag. */
function framedBlocks(text: string): string[] {
  const lines = text.split("\n");
  const blocks: string[] = [];
  let fenced = false;
  let skip = false;
  let current: string[] = [];
  const flush = (): void => {
    if (current.length > 0) {
      blocks.push(current.join("\n") + "\n");
    }
    current = [];
  };
  for (const line of lines) {
    const fence = /^```(.*)$/.exec(line.trim());
    if (fence !== null) {
      if (fenced) {
        flush();
        fenced = false;
        skip = false;
      } else {
        fenced = true;
        skip = /\b(?:non-leaf|elf)\b/.test(fence[1] as string);
      }
      continue;
    }
    if (fenced === false || skip) {
      continue;
    }
    if (/^[0-9a-f]{4}:\s+(?:[0-9a-f]{2}\s*)+?(?:;.*)?$/.test(line)) {
      current.push(line);
    } else {
      flush();
    }
  }
  flush();
  return blocks;
}
