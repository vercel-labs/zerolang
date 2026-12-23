import { test } from "node:test";
import assert from "node:assert/strict";
import { existsSync, mkdtempSync, symlinkSync, truncateSync, writeFileSync } from "node:fs";
import { spawnSync } from "node:child_process";
import { parseFuzzArgs } from "../src/host/cli.ts";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { caseInput, createRng, mutate, nextUint, shrinkInput, type Rng } from "../src/fuzz/inputs.ts";
import { evaluateFuzzVerdict } from "../src/fuzz/runner.ts";
import { CODE_OFFSET, CODE_VA, DATA_OFFSET, elfImage, OPEN_ARGV1_OR_UD2 } from "./elf-fixture.ts";
import { arm64Elf, CODE_OFFSET as ARM64_CODE_OFFSET } from "./emu/arm64-fixture.ts";
import { ROOT, runCli } from "./harness.ts";

/**
 * A program that reads up to 64 bytes of stdin into the writable data segment and then
 * looks at the first byte: when that byte is `0xff` it stores a byte into the read-only
 * code segment, which a write never faults on anything else. Nothing here emits an
 * instruction; every byte below is written out by hand.
 *
 *   offset 0  `xor eax, eax`                            31 c0
 *   offset 2  `xor edi, edi`                            31 ff
 *   offset 4  `mov esi, 0x402000`                       be 00 20 40 00
 *   offset 9  `mov edx, 64`                             ba 40 00 00 00
 *   offset 14 `syscall`                                 0f 05
 *   offset 16 `cmp byte [0x402000], 0xff`               80 3c 25 00 20 40 00 ff
 *   offset 24 `jne +8` (to offset 34)                   75 08
 *   offset 26 `mov byte [0x401000], 0`                  c6 04 25 00 10 40 00 00
 *   offset 34 `mov eax, 231`                            b8 e7 00 00 00
 *   offset 39 `xor edi, edi`                            31 ff
 *   offset 41 `syscall`                                 0f 05
 */
const SCAN_CODE: string =
  "31c031ffbe00204000ba400000000f05" +
  "803c2500204000ff" +
  "7508" +
  "c604250010400000" +
  "b8e7000000" +
  "31ff" +
  "0f05";

/** The offset of the store into the code segment, which is where the fault lands. */
const STORE_OFFSET: number = 26;

/** Hand-written notes for the instructions the tests name. */
const SCAN_NOTES: readonly { offset: number; text: string }[] = [
  { offset: 0, text: "xor eax, eax" },
  { offset: 2, text: "xor edi, edi" },
  { offset: 4, text: "mov esi, 0x402000" },
  { offset: 9, text: "mov edx, 64" },
  { offset: 14, text: "syscall" },
  { offset: 16, text: "cmp byte [0x402000], 0xff" },
  { offset: 24, text: "jne done" },
  { offset: 26, text: "mov byte [0x401000], 0" },
  { offset: 34, text: "mov eax, 231" },
  { offset: 39, text: "xor edi, edi" },
  { offset: 41, text: "syscall" },
];

/**
 * A hex source over the whole image, framed the way a hand-authored one is: the code
 * region starts a line wherever the author wrote a comment, and every other stretch is
 * cut every 16 bytes. The bytes are the image's own, printed as an offset ruler and pairs.
 */
function hexSource(image: Uint8Array, notes: readonly { offset: number; text: string }[]): string {
  const cuts: number[] = [];
  for (const note of notes) {
    if (note.offset > 0) cuts.push(note.offset);
  }
  const commentAt = new Map<number, string>();
  for (const note of notes) commentAt.set(note.offset, note.text);

  const lines: string[] = [];
  let at = 0;
  let segment = 0;
  while (at < image.length) {
    let stop: number = at + 16;
    if (segment < cuts.length && (cuts[segment] as number) < stop) stop = cuts[segment] as number;
    if (stop > image.length) stop = image.length;
    let hex: string = "";
    for (let i = at; i < stop; i++) hex += (image[i] as number).toString(16).padStart(2, "0") + " ";
    const note = commentAt.get(at);
    lines.push(at.toString(16).padStart(4, "0") + ": " + hex + (note === undefined ? "" : "; " + note));
    at = stop;
    while (segment < cuts.length && (cuts[segment] as number) <= at) segment += 1;
  }
  return lines.join("\n") + "\n";
}

/** The line the source puts `offset` on, counting from 1. */
function lineOf(source: string, offset: number): number {
  const lines = source.split("\n");
  for (let i = 0; i < lines.length; i++) {
    const text = (lines[i] as string).trim();
    if (text.startsWith(offset.toString(16).padStart(4, "0") + ":") === true) return i + 1;
  }
  return -1;
}

type Fault = {
  signal: number;
  signalName: string;
  faultClass: string;
  faultRegion: string | null;
  offset: number | null;
  rip: string;
  addr: string;
  source: { file: string; line: number | null; authorComment: string; offset: number } | null;
  input: string;
  inputLength: number;
  inputTruncated: boolean;
  iteration: number;
  occurrences: number;
};

type Report = {
  ok: boolean;
  code: string;
  message?: string;
  mode: string;
  iterations: number;
  cases: number;
  crashes: number;
  shrinkCases: number;
  seed: number;
  outcomes: { outcome: string; cases: number }[];
  faults: Fault[];
  verified: boolean;
};

/** The fixture image and its source, written once per test. */
function fixtures(): { dir: string; elf: string; hex: string; source: string; image: Uint8Array } {
  const dir = mkdtempSync(join(tmpdir(), "zerolang-fuzz-"));
  const image = elfImage({ codeHex: SCAN_CODE, dataHex: "00".repeat(64), dataWrite: true });
  const marks: { offset: number; text: string }[] = [];
  for (const note of SCAN_NOTES) marks.push({ offset: CODE_OFFSET + note.offset, text: note.text });
  const source = hexSource(image, marks);
  const elf = join(dir, "scan.elf");
  const hex = join(dir, "scan.hex");
  writeFileSync(elf, image);
  writeFileSync(hex, source);
  return { dir, elf, hex, source, image };
}

test("the generator replays from its seed and never depends on an earlier case", () => {
  const first: Rng = createRng(11);
  const second: Rng = createRng(11);
  for (let index = 0; index < 200; index++) {
    assert.deepEqual(caseInput(index, [], first, 64), caseInput(index, [], second, 64), String(index));
  }

  const other: Rng = createRng(12);
  const a: number[] = [];
  const b: number[] = [];
  for (let index = 0; index < 20; index++) a.push(...caseInput(index, [], createRng(11), 64));
  for (let index = 0; index < 20; index++) b.push(...caseInput(index, [], other, 64));
  assert.notDeepEqual(a, b, "a different seed makes different inputs");

  /* xorshift32 has no zero state, so seed 0 is replaced rather than standing still. */
  const zero: Rng = createRng(0);
  const one: number = nextUint(zero);
  const two: number = nextUint(zero);
  assert.notEqual(one, two);
});

test("case 0 is empty, the seeds follow it in order, and no case exceeds max-input", () => {
  const rng: Rng = createRng(3);
  const seeds: readonly (readonly number[])[] = [[7, 8, 9], [1]];
  assert.deepEqual(caseInput(0, seeds, rng, 32), []);
  assert.deepEqual(caseInput(1, seeds, rng, 32), [7, 8, 9]);
  assert.deepEqual(caseInput(2, seeds, rng, 32), [1]);

  const bounded: Rng = createRng(5);
  for (let index = 0; index < 400; index++) {
    const input = caseInput(index, seeds, bounded, 16);
    assert.ok(input.length <= 16, String(index) + " holds " + String(input.length) + " bytes");
    for (const byte of input) {
      assert.ok(byte >= 0 && byte <= 255, String(byte));
    }
  }
});

test("a mutation always changes the input and stays within max-input", () => {
  const rng: Rng = createRng(17);
  let input: number[] = [];
  for (let round = 0; round < 500; round++) {
    const next = mutate(input, rng, 24);
    assert.ok(next.length <= 24, String(next.length));
    assert.notDeepEqual(next, input, "round " + String(round));
    input = next;
  }
});

test("max-input 0 admits the empty input alone, so no case holds a byte", () => {
  const cases: Rng = createRng(5);
  for (let index = 0; index < 400; index++) {
    assert.deepEqual(caseInput(index, [], cases, 0), [], "case " + String(index));
  }
  const seeded: Rng = createRng(6);
  for (let index = 0; index < 400; index++) {
    assert.deepEqual(caseInput(index, [[7, 8]], seeded, 0), [], "seeded case " + String(index));
  }
  assert.deepEqual(mutate([], createRng(7), 0), []);
  assert.deepEqual(mutate([1, 2, 3], createRng(7), 0), []);
});

test("a mutation of an input above the bound stays within the bound", () => {
  const rng: Rng = createRng(19);
  for (let round = 0; round < 200; round++) {
    const next = mutate([1, 2, 3, 4, 5, 6, 7, 8], rng, 3);
    assert.ok(next.length <= 3, String(next.length));
  }
});

test("the shrinker keeps only the bytes the fault needs", () => {
  /* A fault that needs one byte, at the front. */
  const head = shrinkInput([9, 1, 2, 3, 4, 5, 6, 7], (candidate) => candidate.length > 0 && candidate[0] === 9, 512);
  assert.deepEqual(head.input, [9]);
  assert.ok(head.runs > 0);

  /* A fault that needs one byte, in the third position. */
  const third = shrinkInput([1, 2, 7, 4, 5, 6], (candidate) => candidate.length >= 3 && candidate[2] === 7, 512);
  assert.deepEqual(third.input, [1, 2, 7]);

  /* A fault every input reaches shrinks to nothing. */
  const none = shrinkInput([1, 2, 3, 4], () => true, 512);
  assert.deepEqual(none.input, []);

  /* The budget bounds the cases, and a fault nothing reaches keeps the input. */
  const spent = shrinkInput([1, 2, 3, 4], () => false, 2);
  assert.equal(spent.runs, 2);
  assert.deepEqual(spent.input, [1, 2, 3, 4]);
});

test("a command line without an image is a usage error on stderr", () => {
  const result = runCli(["fuzz"]);
  assert.equal(result.status, 2);
  assert.equal(result.stdout, "");
  const error = JSON.parse(result.stderr.trimEnd()) as { ok: boolean; error: string; detail: string };
  assert.equal(error.ok, false);
  assert.equal(error.error, "usage");
  assert.equal(error.detail, "--elf FILE is required");

  const unknown = runCli(["fuzz", "--elf", join(ROOT, "README.md"), "--bogus", "1"]);
  assert.equal(unknown.status, 2);
  assert.equal((JSON.parse(unknown.stderr.trimEnd()) as { error: string }).error, "usage");
});

test("a program that never faults fuzzes clean and exits 0", () => {
  const dir = mkdtempSync(join(tmpdir(), "zerolang-fuzz-clean-"));
  /* `mov eax, 231` ; `xor edi, edi` ; `syscall`: exit_group(0), whatever the input. */
  const image = elfImage({ codeHex: "b8e700000031ff0f05" });
  const elf = join(dir, "exit0.elf");
  writeFileSync(elf, image);

  const result = runCli(["fuzz", "--elf", elf, "--iterations", "12", "--seed", "4"]);
  assert.equal(result.status, 0, result.stderr);
  assert.equal(result.stderr, "");
  const report = JSON.parse(result.stdout.trimEnd()) as Report;
  assert.equal(report.ok, true);
  assert.equal(report.code, "fuzzed");
  assert.equal(report.mode, "elf");
  assert.equal(report.crashes, 0);
  assert.deepEqual(report.faults, []);
  assert.equal(report.verified, false);
  assert.equal(report.iterations, 12);
  assert.deepEqual(report.outcomes, [{ outcome: "exited", cases: 12 }]);
});

test("a crash names the line, the author comment, and the smallest input that reaches it", () => {
  const { elf, hex, source, image } = fixtures();
  const result = runCli(["fuzz", "--elf", elf, "--source", hex, "--iterations", "24", "--seed", "7"]);
  assert.equal(result.status, 1, result.stderr);
  assert.equal(result.stderr, "");
  const report = JSON.parse(result.stdout.trimEnd()) as Report;
  assert.equal(report.ok, false);
  assert.equal(report.code, "crash");
  assert.ok(report.crashes >= 1, "at least one crash");

  const fault = report.faults[0] as Fault;
  assert.equal(fault.signal, 11);
  assert.equal(fault.signalName, "SIGSEGV");
  assert.equal(fault.faultClass, "code-write-wx");
  assert.equal(fault.faultRegion, "text");
  assert.equal(fault.offset, CODE_OFFSET + STORE_OFFSET);
  assert.equal(fault.rip, "0x" + (CODE_VA + STORE_OFFSET).toString(16));
  assert.equal(fault.addr, "0x" + CODE_VA.toString(16));

  /* The source puts that offset on the line the author annotated. */
  assert.equal(fault.source?.line, lineOf(source, CODE_OFFSET + STORE_OFFSET));
  assert.equal(fault.source?.authorComment, "mov byte [0x401000], 0");
  assert.equal(fault.source?.file, hex);

  /* The fault needs the first input byte to be 0xff, and the shrinker finds exactly that. */
  assert.equal(fault.input, "ff");
  assert.equal(fault.inputLength, 1);
  assert.equal(fault.inputTruncated, false);

  /* The data segment the program reads into is part of the image the source describes. */
  assert.ok(image.length > DATA_OFFSET, "the image carries the data segment");
});

test("--fuzz-file gives the guest the path its own boundary names, not the host's", () => {
  if (process.platform !== "linux" || process.arch !== "x64") return;

  /* The program opens argv[1] and faults when the open failed, so a case only passes when
     the guest can read the generated file. `--allow-no-namespaces` permits a run without a
     root; it does not ask for one, and on a host that still gives a root the guest sees the
     file only under `/fixture`. Both invocations therefore run the same four cases clean. */
  const dir = mkdtempSync(join(tmpdir(), "zerolang-fuzz-guest-file-"));
  const elf = join(dir, "open-argv1.elf");
  writeFileSync(elf, elfImage({ codeHex: OPEN_ARGV1_OR_UD2 }));
  const variants: readonly (readonly string[])[] = [[], ["--allow-no-namespaces"]];
  for (const variant of variants) {
    const result = runCli(["fuzz", "--elf", elf, "--fuzz-file", "input.bin", ...variant, "--iterations", "4", "--seed", "4"]);
    assert.equal(result.status, 0, JSON.stringify(variant) + ": " + result.stdout + result.stderr);
    const report = JSON.parse(result.stdout.trimEnd()) as Report;
    assert.equal(report.code, "fuzzed", JSON.stringify(variant));
    assert.equal(report.crashes, 0, JSON.stringify(variant) + ": " + JSON.stringify(report.faults));
    assert.deepEqual(report.outcomes, [{ outcome: "exited", cases: 4 }], JSON.stringify(variant));
  }
});

test("the same seed prints the same report twice", () => {
  const { elf, hex } = fixtures();
  const args = ["fuzz", "--elf", elf, "--source", hex, "--iterations", "16", "--seed", "21"];
  const first = runCli(args);
  const second = runCli(args);
  assert.equal(first.status, 1);
  assert.equal(second.status, 1);
  assert.equal(first.stdout, second.stdout);
  assert.equal(first.stderr, second.stderr);
});

test("a source that does not describe the image is refused", () => {
  const { elf, dir, source } = fixtures();

  /* A source past the end of the image names bytes the image does not have. */
  const long = join(dir, "long.hex");
  writeFileSync(long, source + "90 90\n");
  const tooLong = runCli(["fuzz", "--elf", elf, "--source", long]);
  assert.equal(tooLong.status, 1);
  assert.equal(tooLong.stderr, "");
  const lengthRefusal = JSON.parse(tooLong.stdout.trimEnd()) as { ok: boolean; code: string };
  assert.equal(lengthRefusal.ok, false);
  assert.equal(lengthRefusal.code, "source-length-mismatch");

  /* A source whose bytes differ from the image's names a line that does not hold the
     faulting byte, so the first difference is refused with the line that carries it. */
  const other = join(dir, "other.hex");
  writeFileSync(other, "7f 45 4c 00\n");
  const differs = runCli(["fuzz", "--elf", elf, "--source", other]);
  assert.equal(differs.status, 1);
  const imageRefusal = JSON.parse(differs.stdout.trimEnd()) as { code: string; line: number };
  assert.equal(imageRefusal.code, "source-image-mismatch");
  assert.equal(imageRefusal.line, 1);

  /* A ruler that moves backwards claims bytes a line already wrote. */
  const backwards = join(dir, "backwards.hex");
  writeFileSync(backwards, "0000: 7f 45 4c 46\n0002: 90\n");
  const reversed = runCli(["fuzz", "--elf", elf, "--source", backwards]);
  assert.equal(reversed.status, 1);
  assert.equal((JSON.parse(reversed.stdout.trimEnd()) as { code: string }).code, "ruler-backwards");

  /* Hex that will not parse is the hex parser's refusal, unchanged. */
  const bad = join(dir, "bad.hex");
  writeFileSync(bad, "31 zz\n");
  const broken = runCli(["fuzz", "--elf", elf, "--source", bad]);
  assert.equal(broken.status, 1);
  assert.equal((JSON.parse(broken.stdout.trimEnd()) as { code: string }).code, "bad-hex");
});

test("a source that stops before the end of the image is read as a prefix", () => {
  const dir = mkdtempSync(join(tmpdir(), "zerolang-fuzz-prefix-"));
  const image = elfImage({ codeHex: "b8e700000031ff0f05" });
  const elf = join(dir, "exit0.elf");
  const prefix = join(dir, "prefix.hex");
  writeFileSync(elf, image);
  /* The ELF magic alone: the image's first four bytes, and no line past them. */
  writeFileSync(prefix, "0000: 7f 45 4c 46 ; data: ELF magic\n");
  const result = runCli(["fuzz", "--elf", elf, "--source", prefix, "--iterations", "3"]);
  assert.equal(result.status, 0, result.stderr);
  const report = JSON.parse(result.stdout.trimEnd()) as Report & { source: string };
  assert.equal(report.code, "fuzzed");
  assert.equal(report.source, prefix);
});

test("a source that skips ahead describes the image when the gap is the image's zeros", () => {
  const { elf, dir, source, hex } = fixtures();
  /* Drop every line between the end of the ELF headers and the code segment. The ruler
     on the code's first line names the file offset, and the bytes the source skips are
     the image's zeros, so the source still describes the same image. */
  const kept: string[] = [];
  for (const line of source.split("\n")) {
    const ruler = parseInt(line.slice(0, 4), 16);
    if (line.length > 0 && ruler >= 0x00f0 && ruler < CODE_OFFSET) continue;
    kept.push(line);
  }
  const gapped = join(dir, "gapped.hex");
  const gappedText = kept.join("\n");
  writeFileSync(gapped, gappedText);

  const full = runCli(["fuzz", "--elf", elf, "--source", hex, "--iterations", "40", "--seed", "7"]);
  const gap = runCli(["fuzz", "--elf", elf, "--source", gapped, "--iterations", "40", "--seed", "7"]);
  assert.equal(full.status, 1, full.stderr);
  assert.equal(gap.status, 1, gap.stderr);
  const fullReport = JSON.parse(full.stdout.trimEnd()) as Report;
  const gapReport = JSON.parse(gap.stdout.trimEnd()) as Report;
  assert.deepEqual(
    gapReport.faults.map((fault) => [fault.offset, fault.source?.authorComment]),
    fullReport.faults.map((fault) => [fault.offset, fault.source?.authorComment]),
    "the gap moves no offset and no comment",
  );
  /* The same offset is on a different line number, because the gapped source has fewer
     lines, and it is the line that holds that offset in that source. */
  const fault = gapReport.faults[0] as Fault;
  assert.equal(fault.source?.line, lineOf(gappedText, fault.offset ?? -1));
  assert.ok((fault.source?.line ?? 0) < (fullReport.faults[0]?.source?.line ?? 0));
});

test("a seed input is the first case after the empty one, and an oversized seed is refused", () => {
  const dir = mkdtempSync(join(tmpdir(), "zerolang-fuzz-seed-"));
  const image = elfImage({ codeHex: "b8e700000031ff0f05" });
  const elf = join(dir, "exit0.elf");
  const seed = join(dir, "seed.txt");
  writeFileSync(elf, image);
  writeFileSync(seed, "alpha\n");

  const result = runCli(["fuzz", "--elf", elf, "--stdin-seed", seed, "--iterations", "3", "--max-input", "64"]);
  assert.equal(result.status, 0, result.stderr);
  const report = JSON.parse(result.stdout.trimEnd()) as Report;
  assert.equal(report.cases, 3);
  assert.equal(report.ok, true);

  const huge = join(dir, "huge.txt");
  writeFileSync(huge, "x".repeat(65));
  const refused = runCli(["fuzz", "--elf", elf, "--stdin-seed", huge, "--max-input", "64"]);
  assert.equal(refused.status, 2);
  assert.match(refused.stderr, /above --max-input 64/);
});

test("an image the helper refuses is refused before any case runs", () => {
  const result = runCli(["fuzz", "--elf", join(ROOT, "README.md")]);
  assert.equal(result.status, 1);
  assert.equal(result.stdout, "");
  const error = JSON.parse(result.stderr.trimEnd()) as { ok: boolean; error: string };
  assert.equal(error.ok, false);
  assert.match(error.error, /^elf-/);
});

/* The files a crashing report names are the files the command was given, not copies. */
test("the report names the image and the source path as they were given", () => {
  const { elf, hex } = fixtures();
  const result = runCli(["fuzz", "--elf", elf, "--source", hex, "--iterations", "8", "--seed", "2"]);
  const report = JSON.parse(result.stdout.trimEnd()) as Report & { file: string; source: string };
  assert.equal(report.file, elf);
  assert.equal(report.source, hex);
});

test("fuzz refuses non-regular --stdin-seed files and symlinks to special files", () => {
  const dir = mkdtempSync(join(tmpdir(), "zerolang-fuzz-special-"));
  const image = elfImage({ codeHex: "b8e700000031ff0f05" });
  const elf = join(dir, "exit0.elf");
  writeFileSync(elf, image);

  /* A directory is not a regular file. */
  const dirRes = runCli(["fuzz", "--elf", elf, "--stdin-seed", dir, "--max-input", "64"]);
  assert.equal(dirRes.status, 2);
  assert.equal((JSON.parse(dirRes.stderr.trimEnd()) as { error: string }).error, "stdin-unreadable");

  /* A symlink to a character device must be refused without reading it. */
  if (process.platform !== "win32") {
    const devLink = join(dir, "zero-link");
    symlinkSync("/dev/zero", devLink);
    const linkRes = runCli(["fuzz", "--elf", elf, "--stdin-seed", devLink, "--max-input", "64"]);
    assert.equal(linkRes.status, 2);
    assert.equal((JSON.parse(linkRes.stderr.trimEnd()) as { error: string }).error, "stdin-unreadable");

    /* A FIFO must be refused without blocking. */
    const fifo = join(dir, "seed.fifo");
    const mkfifo = spawnSync("mkfifo", [fifo]);
    if (mkfifo.status === 0) {
      const fifoRes = runCli(["fuzz", "--elf", elf, "--stdin-seed", fifo, "--max-input", "64"]);
      assert.equal(fifoRes.status, 2);
      assert.equal((JSON.parse(fifoRes.stderr.trimEnd()) as { error: string }).error, "stdin-unreadable");

      const fifoLink = join(dir, "fifo-link");
      symlinkSync(fifo, fifoLink);
      const fifoLinkRes = runCli(["fuzz", "--elf", elf, "--stdin-seed", fifoLink, "--max-input", "64"]);
      assert.equal(fifoLinkRes.status, 2);
      assert.equal((JSON.parse(fifoLinkRes.stderr.trimEnd()) as { error: string }).error, "stdin-unreadable");
    }
  }
});

test("fuzz refuses a source whose cumulative ruler gaps exceed the cap without allocating", () => {
  const { elf, dir } = fixtures();
  const multiGap = join(dir, "multi-gap.hex");
  writeFileSync(
    multiGap,
    "00000000: 7f\n02800000: 00\n05000000: 00\n",
  );
  const res = runCli(["fuzz", "--elf", elf, "--source", multiGap]);
  assert.equal(res.status, 1);
  assert.equal((JSON.parse(res.stdout.trimEnd()) as { code: string }).code, "ruler-gap");

  /* A single gap under 64 MiB but larger than the image must still refuse as source-length-mismatch. */
  const bigGap = join(dir, "big-gap.hex");
  writeFileSync(bigGap, "00000000: 7f\n02000000: 00\n");
  const lenRes = runCli(["fuzz", "--elf", elf, "--source", bigGap]);
  assert.equal(lenRes.status, 1);
  assert.equal((JSON.parse(lenRes.stdout.trimEnd()) as { code: string }).code, "source-length-mismatch");
});

test("parseFuzzArgs checks --max-input before reading --stdin-seed and reads at most max+1", () => {
  const dir = mkdtempSync(join(tmpdir(), "zerolang-fuzz-bounded-"));
  const image = elfImage({ codeHex: "b8e700000031ff0f05" });
  const elf = join(dir, "exit0.elf");
  writeFileSync(elf, image);

  /* Exact boundary: 64 bytes with --max-input 64 is accepted. */
  const exact = join(dir, "exact.bin");
  writeFileSync(exact, "a".repeat(64));
  const okReply = parseFuzzArgs(["fuzz", "--elf", elf, "--stdin-seed", exact, "--max-input", "64"]);
  assert.equal(okReply.status, 0);
  assert.equal(okReply.options?.seeds.length, 1);
  assert.equal(okReply.options?.seeds[0]?.length, 64);

  /* Sparse 128 MiB file with --stdin-seed before --max-input 64 is refused via stat size. */
  const sparse = join(dir, "sparse.bin");
  writeFileSync(sparse, "");
  truncateSync(sparse, 128 * 1024 * 1024);
  const sparseReply = parseFuzzArgs(["fuzz", "--elf", elf, "--stdin-seed", sparse, "--max-input", "64"]);
  assert.equal(sparseReply.status, 2);
  assert.match(sparseReply.detail, /above --max-input 64/);

  /* Zero-stat regular file on Linux (/proc/self/status) stops at max+1 bytes. */
  if (process.platform === "linux" && existsSync("/proc/self/status")) {
    const procReply = parseFuzzArgs(["fuzz", "--elf", elf, "--stdin-seed", "/proc/self/status", "--max-input", "64"]);
    assert.equal(procReply.status, 2);
    assert.match(procReply.detail, /65 bytes, above --max-input 64/);
  }
});

test("fuzz refuses an ELF exceeding --max-code with elf-too-large and exit 1", () => {
  const dir = mkdtempSync(join(tmpdir(), "zerolang-fuzz-maxcode-"));
  const huge = join(dir, "huge.elf");
  writeFileSync(huge, "");
  truncateSync(huge, 128 * 1024 * 1024);

  const parsed = parseFuzzArgs(["fuzz", "--elf", huge, "--max-code", "4096"]);
  assert.equal(parsed.options, null);
  assert.equal(parsed.status, 1);
  assert.equal(parsed.error, "elf-too-large");

  const cli = runCli(["fuzz", "--elf", huge, "--max-code", "4096"]);
  assert.equal(cli.status, 1);
  assert.equal(cli.stdout, "");
  const body = JSON.parse(cli.stderr.trimEnd()) as { ok: boolean; error: string };
  assert.equal(body.ok, false);
  assert.equal(body.error, "elf-too-large");
});

test("fuzz --elf works on linux-aarch64 images with crash discovery, shrinking, triage, and source mapping", () => {
  // Hand-authored A64 program: reads up to 64 bytes from stdin into [sp..sp+64), checks byte 0 == 0x42 ('B'),
  // and if so dereferences null at offset +0x2c (`ldr x2, [x2]` with x2 = 0).
  const ARM64_CRASH_ON_B =
    "ff0301d1" + // 00: sub sp, sp, #64
    "000080d2" + // 04: movz x0, #0
    "e1030091" + // 08: add x1, sp, #0
    "020880d2" + // 0c: movz x2, #64
    "e80780d2" + // 10: movz x8, #63 (read)
    "010000d4" + // 14: svc #0
    "c00000b4" + // 18: cbz x0, +24 (to 0x30)
    "e1034039" + // 1c: ldrb w1, [sp]
    "3f080171" + // 20: cmp w1, #0x42
    "61000054" + // 24: b.ne +12 (to 0x30)
    "020080d2" + // 28: movz x2, #0
    "420040f9" + // 2c: ldr x2, [x2] ; null-near-deref
    "000080d2" + // 30: movz x0, #0
    "c80b80d2" + // 34: movz x8, #94 (exit_group)
    "010000d4";  // 38: svc #0
  const dir = mkdtempSync(join(tmpdir(), "zerolang-fuzz-arm64-elf-"));
  const image = arm64Elf({ codeHex: ARM64_CRASH_ON_B });
  const elf = join(dir, "arm64-crash.elf");
  const src = join(dir, "arm64-crash.hex");
  writeFileSync(elf, image);
  const faultImageOffset = ARM64_CODE_OFFSET + 0x2c;
  const sourceText = hexSource(image, [{ offset: faultImageOffset, text: "ldr x2, [x2]" }]);
  writeFileSync(src, sourceText);

  const seedFile = join(dir, "seed.bin");
  writeFileSync(seedFile, Buffer.from([0x42, 0x61, 0x62, 0x63, 0x64]));

  // Positive crash test with seed containing 0x42: finds fault, shrinks to 1 byte `42`, maps source line.
  const res = runCli([
    "fuzz",
    "--elf", elf,
    "--source", src,
    "--allow-syscalls", "read,exit_group",
    "--stdin-seed", seedFile,
    "--iterations", "10",
    "--seed", "1",
    "--json",
  ]);
  assert.equal(res.status, 1, res.stdout + res.stderr);
  const report = JSON.parse(res.stdout) as Report;
  assert.equal(report.ok, false);
  assert.equal(report.code, "crash");
  assert.equal(report.crashes, 1);
  const fault = report.faults[0] as Fault;
  assert.equal(fault.signalName, "SIGSEGV");
  assert.equal(fault.faultClass, "null-near-deref");
  assert.equal(fault.offset, faultImageOffset);
  assert.equal(fault.input, "42");
  assert.equal(fault.inputLength, 1);
  assert.equal(fault.source?.line, lineOf(sourceText, faultImageOffset));
  assert.equal(fault.source?.authorComment, "ldr x2, [x2]");

  // Clean run when no input triggers 0x42.
  const clean = runCli([
    "fuzz",
    "--elf", elf,
    "--allow-syscalls", "read,exit_group",
    "--iterations", "5",
    "--seed", "99",
    "--max-input", "0",
    "--json",
  ]);
  assert.equal(clean.status, 0, clean.stdout + clean.stderr);
  const cleanReport = JSON.parse(clean.stdout) as Report;
  assert.equal(cleanReport.ok, true);
  assert.equal(cleanReport.code, "fuzzed");
  assert.equal(cleanReport.crashes, 0);
});

test("fuzz --project runs linux-aarch64 projects with derived syscalls and clean exit", () => {
  const dir = mkdtempSync(join(tmpdir(), "zerolang-fuzz-arm64-proj-"));
  const projDir = join(dir, "proj");
  const created = runCli([
    "create",
    projDir,
    "--target", "linux-aarch64",
    "--template", "elf64-pie-arm64",
  ]);
  assert.equal(created.status, 0, created.stdout + created.stderr);

  const res = runCli([
    "fuzz",
    "--project", projDir,
    "--iterations", "12",
    "--seed", "7",
    "--max-input", "64",
    "--json",
  ]);
  assert.equal(res.status, 0, res.stdout + res.stderr);
  const report = JSON.parse(res.stdout) as {
    ok: boolean;
    code: string;
    target: string;
    mode: string;
    derived_syscalls: string[];
    fuzz: { ok: boolean; cases: number; crashes: number };
  };
  assert.equal(report.ok, true);
  assert.equal(report.code, "fuzzed");
  assert.equal(report.target, "linux-aarch64");
  assert.equal(report.mode, "elf");
  assert.deepEqual(report.derived_syscalls, ["read", "write", "exit_group", "rt_sigreturn"]);
  assert.equal(report.fuzz.ok, true);
  assert.equal(report.fuzz.cases, 12);
  assert.equal(report.fuzz.crashes, 0);
});

test("evaluateFuzzVerdict fails closed on seccomp kills, zero completions, and insufficient completions", () => {
  const allSeccomp = evaluateFuzzVerdict([{ outcome: "seccomp", cases: 3 }], 0);
  assert.equal(allSeccomp.ok, false);
  assert.equal(allSeccomp.code, "fuzz-no-execution");
  assert.match(allSeccomp.message ?? "", /all 3 of 3 cases were killed by seccomp/);
  assert.match(allSeccomp.message ?? "", /seccomp=3/);
  assert.match(allSeccomp.message ?? "", /--allow-syscalls/);

  const allSetup = evaluateFuzzVerdict([{ outcome: "setup", cases: 4 }], 0);
  assert.equal(allSetup.ok, false);
  assert.equal(allSetup.code, "fuzz-no-execution");
  assert.match(allSetup.message ?? "", /sandbox setup failure/);
  assert.match(allSetup.message ?? "", /setup=4/);

  const mixedSandbox = evaluateFuzzVerdict(
    [{ outcome: "seccomp", cases: 2 }, { outcome: "setup", cases: 1 }],
    0,
  );
  assert.equal(mixedSandbox.ok, false);
  assert.equal(mixedSandbox.code, "fuzz-no-execution");
  assert.match(mixedSandbox.message ?? "", /seccomp=2, setup=1/);

  const allTimeout = evaluateFuzzVerdict([{ outcome: "timeout", cases: 5 }], 0);
  assert.equal(allTimeout.ok, false);
  assert.equal(allTimeout.code, "fuzz-no-execution");
  assert.match(allTimeout.message ?? "", /0 of 5 cases completed target execution/);

  const empty = evaluateFuzzVerdict([], 0);
  assert.equal(empty.ok, false);
  assert.equal(empty.code, "fuzz-no-execution");

  const tie = evaluateFuzzVerdict(
    [{ outcome: "exited", cases: 2 }, { outcome: "seccomp", cases: 2 }],
    0,
  );
  assert.equal(tie.ok, false);
  assert.equal(tie.code, "fuzz-insufficient-runs");
  assert.match(tie.message ?? "", /only 2 of 4 cases completed/);
  assert.match(tie.message ?? "", /--allow-syscalls/);

  const minority = evaluateFuzzVerdict(
    [{ outcome: "exited", cases: 1 }, { outcome: "timeout", cases: 3 }],
    0,
  );
  assert.equal(minority.ok, false);
  assert.equal(minority.code, "fuzz-insufficient-runs");
  assert.match(minority.message ?? "", /only 1 of 4 cases completed/);

  const majority = evaluateFuzzVerdict(
    [{ outcome: "exited", cases: 3 }, { outcome: "seccomp", cases: 1 }],
    0,
  );
  assert.equal(majority.ok, true);
  assert.equal(majority.code, "fuzzed");
  assert.equal(majority.message, null);

  const singleReturned = evaluateFuzzVerdict([{ outcome: "returned", cases: 1 }], 0);
  assert.equal(singleReturned.ok, true);
  assert.equal(singleReturned.code, "fuzzed");
  assert.equal(singleReturned.message, null);

  const crashWins = evaluateFuzzVerdict(
    [{ outcome: "fault", cases: 1 }, { outcome: "seccomp", cases: 9 }],
    1,
  );
  assert.equal(crashWins.ok, false);
  assert.equal(crashWins.code, "crash");
  assert.equal(crashWins.message, null);
});

test("fuzz --elf fails closed when every run of an x86-64 static binary dies by seccomp (ppoll)", () => {
  if (process.platform !== "linux" || process.arch !== "x64") return;

  // Hand-authored x86-64 ET_EXEC calling disallowed syscall ppoll (__NR_ppoll = 271 = 0x10f).
  const X64_PPOLL_CODE =
    "31ff" +       // xor edi, edi
    "31f6" +       // xor esi, esi
    "31d2" +       // xor edx, edx
    "4531d2" +     // xor r10d, r10d
    "4531c0" +     // xor r8d, r8d
    "b80f010000" + // mov eax, 271 (ppoll)
    "0f05" +       // syscall
    "b8e7000000" + // mov eax, 231 (exit_group)
    "31ff" +       // xor edi, edi
    "0f05";        // syscall

  const dir = mkdtempSync(join(tmpdir(), "zerolang-fuzz-ppoll-"));
  const elf = join(dir, "ppoll.elf");
  writeFileSync(elf, elfImage({ codeHex: X64_PPOLL_CODE }));

  const res = runCli(["fuzz", "--elf", elf, "--iterations", "3", "--seed", "1"]);
  assert.equal(res.status, 1, res.stdout + res.stderr);
  assert.equal(res.stderr, "");
  const report = JSON.parse(res.stdout.trimEnd()) as Report;
  assert.equal(report.ok, false);
  assert.equal(report.code, "fuzz-no-execution");
  assert.equal(report.crashes, 0);
  assert.deepEqual(report.faults, []);
  assert.deepEqual(report.outcomes, [{ outcome: "seccomp", cases: 3 }]);
  assert.match(report.message ?? "", /seccomp/);
  assert.match(report.message ?? "", /seccomp=3/);
  assert.match(report.message ?? "", /--allow-syscalls/);
});

test("fuzz --elf fails closed on a disallowed syscall under default policy and passes when allowed", () => {
  if (process.platform !== "linux" || process.arch !== "x64") return;

  // Hand-authored x86-64 ET_EXEC calling getpid (__NR_getpid = 39 = 0x27), absent from elf-static.
  const X64_GETPID_CODE =
    "b827000000" + // mov eax, 39 (getpid)
    "0f05" +       // syscall
    "b8e7000000" + // mov eax, 231 (exit_group)
    "31ff" +       // xor edi, edi
    "0f05";        // syscall

  const dir = mkdtempSync(join(tmpdir(), "zerolang-fuzz-getpid-"));
  const elf = join(dir, "getpid.elf");
  writeFileSync(elf, elfImage({ codeHex: X64_GETPID_CODE }));

  const blocked = runCli(["fuzz", "--elf", elf, "--iterations", "3", "--seed", "1"]);
  assert.equal(blocked.status, 1, blocked.stdout + blocked.stderr);
  const blockedReport = JSON.parse(blocked.stdout.trimEnd()) as Report;
  assert.equal(blockedReport.ok, false);
  assert.equal(blockedReport.code, "fuzz-no-execution");
  assert.deepEqual(blockedReport.outcomes, [{ outcome: "seccomp", cases: 3 }]);

  const allowed = runCli([
    "fuzz",
    "--elf", elf,
    "--allow-syscalls", "getpid,exit_group",
    "--iterations", "3",
    "--seed", "1",
  ]);
  assert.equal(allowed.status, 0, allowed.stdout + allowed.stderr);
  const allowedReport = JSON.parse(allowed.stdout.trimEnd()) as Report;
  assert.equal(allowedReport.ok, true);
  assert.equal(allowedReport.code, "fuzzed");
  assert.equal(allowedReport.message, undefined);
  assert.deepEqual(allowedReport.outcomes, [{ outcome: "exited", cases: 3 }]);
});

test("fuzz --elf refuses ok when most cases die by seccomp and accepts when enough cases complete", () => {
  if (process.platform !== "linux" || process.arch !== "x64") return;

  // Exits cleanly on empty stdin (case 0) and calls disallowed ppoll on every non-empty input.
  const X64_PARTIAL_PPOLL_CODE =
    "31c031ffbe00204000ba400000000f05" + // read(0, 0x402000, 64)
    "85c0" +                             // test eax, eax
    "740d" +                             // jz +13 (to exit_group)
    "31ff31f631d2b80f0100000f05" +       // ppoll(0, 0, 0) -> seccomp
    "b8e700000031ff0f05";                // exit_group(0)

  const dir = mkdtempSync(join(tmpdir(), "zerolang-fuzz-partial-ppoll-"));
  const partialElf = join(dir, "partial-ppoll.elf");
  writeFileSync(
    partialElf,
    elfImage({ codeHex: X64_PARTIAL_PPOLL_CODE, dataHex: "00".repeat(64), dataWrite: true }),
  );

  const partial = runCli(["fuzz", "--elf", partialElf, "--iterations", "6", "--seed", "1"]);
  assert.equal(partial.status, 1, partial.stdout + partial.stderr);
  const partialReport = JSON.parse(partial.stdout.trimEnd()) as Report;
  assert.equal(partialReport.ok, false);
  assert.equal(partialReport.code, "fuzz-insufficient-runs");
  assert.equal(partialReport.crashes, 0);
  const exitedPartial = partialReport.outcomes.find((o) => o.outcome === "exited")?.cases ?? 0;
  const seccompPartial = partialReport.outcomes.find((o) => o.outcome === "seccomp")?.cases ?? 0;
  assert.ok(exitedPartial >= 1, "empty-input case 0 exits cleanly");
  assert.ok(seccompPartial >= exitedPartial, "at least half of runs died by seccomp");
  assert.match(partialReport.message ?? "", /more than half/);
  assert.match(partialReport.message ?? "", /seccomp=/);

  // Positive control: calls ppoll only when byte 0 is 0xff, while most runs exit cleanly.
  const X64_RARE_PPOLL_CODE =
    "31c031ffbe00204000ba400000000f05" + // read(0, 0x402000, 64)
    "85c0" +                             // test eax, eax
    "7417" +                             // jz +23 (to exit_group)
    "803c2500204000ff" +                 // cmp byte [0x402000], 0xff
    "750d" +                             // jne +13 (to exit_group)
    "31ff31f631d2b80f0100000f05" +       // ppoll(0, 0, 0) -> seccomp
    "b8e700000031ff0f05";                // exit_group(0)

  const rareElf = join(dir, "rare-ppoll.elf");
  writeFileSync(
    rareElf,
    elfImage({ codeHex: X64_RARE_PPOLL_CODE, dataHex: "00".repeat(64), dataWrite: true }),
  );

  const rare = runCli([
    "fuzz",
    "--elf", rareElf,
    "--iterations", "24",
    "--seed", "7",
  ]);
  assert.equal(rare.status, 0, rare.stdout + rare.stderr);
  const rareReport = JSON.parse(rare.stdout.trimEnd()) as Report;
  assert.equal(rareReport.ok, true);
  assert.equal(rareReport.code, "fuzzed");
  const exitedRare = rareReport.outcomes.find((o) => o.outcome === "exited")?.cases ?? 0;
  const seccompRare = rareReport.outcomes.find((o) => o.outcome === "seccomp")?.cases ?? 0;
  assert.ok(seccompRare >= 1, "at least one input triggers seccomp");
  assert.ok(exitedRare * 2 > 24, "more than half of runs completed cleanly");
});

test("fuzz --elf fails closed when every run ends in trap (no clean target completion)", () => {
  if (process.platform !== "linux" || process.arch !== "x64") return;

  const dir = mkdtempSync(join(tmpdir(), "zerolang-fuzz-trap-"));
  const elf = join(dir, "trap.elf");
  writeFileSync(elf, elfImage({ codeHex: "cc" }));

  const res = runCli(["fuzz", "--elf", elf, "--iterations", "3", "--seed", "1"]);
  assert.equal(res.status, 1, res.stdout + res.stderr);
  const report = JSON.parse(res.stdout.trimEnd()) as Report;
  assert.equal(report.ok, false);
  assert.equal(report.code, "fuzz-no-execution");
  assert.equal(report.crashes, 0);
  assert.deepEqual(report.outcomes, [{ outcome: "trap", cases: 3 }]);
  assert.match(report.message ?? "", /0 of 3 cases completed target execution/);
});

test("fuzz --elf fails closed on linux-aarch64 when every run dies by seccomp (ppoll)", () => {
  // Hand-authored A64 static ELF calling disallowed syscall ppoll (__NR_ppoll = 73).
  const ARM64_PPOLL_CODE =
    "000080d2" + // movz x0, #0
    "010080d2" + // movz x1, #0
    "020080d2" + // movz x2, #0
    "030080d2" + // movz x3, #0
    "040080d2" + // movz x4, #0
    "280980d2" + // movz x8, #73 (ppoll)
    "010000d4" + // svc #0
    "000080d2" + // movz x0, #0
    "c80b80d2" + // movz x8, #94 (exit_group)
    "010000d4";  // svc #0

  const dir = mkdtempSync(join(tmpdir(), "zerolang-fuzz-arm64-ppoll-"));
  const elf = join(dir, "arm64-ppoll.elf");
  writeFileSync(elf, arm64Elf({ codeHex: ARM64_PPOLL_CODE }));

  const res = runCli(["fuzz", "--elf", elf, "--iterations", "3", "--seed", "1", "--json"]);
  assert.equal(res.status, 1, res.stdout + res.stderr);
  assert.equal(res.stderr, "");
  const report = JSON.parse(res.stdout.trimEnd()) as Report;
  assert.equal(report.ok, false);
  assert.equal(report.code, "fuzz-no-execution");
  assert.equal(report.crashes, 0);
  assert.deepEqual(report.outcomes, [{ outcome: "seccomp", cases: 3 }]);
  assert.match(report.message ?? "", /seccomp/);
  assert.match(report.message ?? "", /seccomp=3/);
});

test("fuzz --project fails closed when --allow-syscalls blocks every project run via seccomp", () => {
  const dir = mkdtempSync(join(tmpdir(), "zerolang-fuzz-arm64-proj-seccomp-"));
  const projDir = join(dir, "proj");
  const created = runCli([
    "create",
    projDir,
    "--target", "linux-aarch64",
    "--template", "elf64-pie-arm64",
  ]);
  assert.equal(created.status, 0, created.stdout + created.stderr);

  const res = runCli([
    "fuzz",
    "--project", projDir,
    "--allow-syscalls", "exit_group",
    "--iterations", "3",
    "--seed", "1",
    "--json",
  ]);
  assert.equal(res.status, 1, res.stdout + res.stderr);
  const report = JSON.parse(res.stdout.trimEnd()) as {
    ok: boolean;
    code: string;
    message?: string;
    fuzz: Report;
  };
  assert.equal(report.ok, false);
  assert.equal(report.code, "fuzz-no-execution");
  assert.match(report.message ?? "", /seccomp/);
  assert.equal(report.fuzz.ok, false);
  assert.equal(report.fuzz.code, "fuzz-no-execution");
  assert.deepEqual(report.fuzz.outcomes, [{ outcome: "seccomp", cases: 3 }]);
});
