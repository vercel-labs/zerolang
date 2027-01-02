/**
 * `#` comments and declared word order in hex sources.
 *
 * The parser accepts one comment per line, introduced by `;` or `#`, and a source may
 * declare that its tokens are 32-bit words. A source that writes words without the
 * declaration is refused with a message that names the line, the word, and the fix.
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { runCli } from "./harness.ts";
import { formatArm64Source } from "../src/arm64/hex-tools.ts";
import { byteReversedWord } from "../src/verify/decode-arm64.ts";
import { commentIndex, parseHexInput, splitComment } from "../src/verify/parse-hex.ts";
import { parseHexWithGaps, parseHexWithMap } from "../src/verify/source-map.ts";

type Refusal = {
  ok: boolean;
  code?: string;
  message?: string;
  line?: number;
  sourceLine?: number;
  source?: { line: number } | null;
};

function json(text: string): Refusal {
  return JSON.parse(text) as Refusal;
}

function tempDir(): string {
  return mkdtempSync(join(tmpdir(), "zerolang-hex-format-"));
}

const LEAF_WORDS = "aa0103e0 d65f03c0";
const LEAF_BYTES = [0xe0, 0x03, 0x01, 0xaa, 0xc0, 0x03, 0x5f, 0xd6];

test("a `#` comment starts where `;` does and carries no bytes", () => {
  const semicolon = parseHexInput("0000: 31 c0  ; xor\n0002: c3");
  const hash = parseHexInput("0000: 31 c0  # xor\n0002: c3");
  assert.equal(hash.ok, true);
  assert.equal(semicolon.ok, true);
  if (hash.ok && semicolon.ok) {
    assert.deepEqual(hash.bytes, [0x31, 0xc0, 0xc3]);
    assert.deepEqual(hash.bytes, semicolon.bytes);
    assert.equal(hash.lines[0]?.annotation, "xor");
  }

  assert.equal(commentIndex("31 c0 # nop"), 6);
  assert.equal(commentIndex("31 c0 ; nop"), 6);
  assert.equal(commentIndex("# only a comment"), 0);
  assert.equal(commentIndex("31 c0"), -1);
  assert.deepEqual(splitComment("31 c0 # nop"), { body: "31 c0 ", comment: "nop" });

  // A `#` inside an annotation belongs to that annotation.
  const nested = parseHexInput("31 c0 ; load #1, x0");
  assert.equal(nested.ok, true);
  if (nested.ok) {
    assert.equal(nested.lines[0]?.annotation, "load #1, x0");
  }
});

test("a comment-only source is still empty, whichever marker it uses", () => {
  const hash = parseHexInput("# nothing here\n# at all\n");
  assert.equal(hash.ok, false);
  if (hash.ok === false) {
    assert.equal(hash.error.code, "empty-input");
  }
});

test("existing byte forms parse exactly as before", () => {
  const runTogether = parseHexInput("31c0c3");
  const spaced = parseHexInput("31 c0 c3");
  assert.equal(runTogether.ok, true);
  assert.equal(spaced.ok, true);
  if (runTogether.ok && spaced.ok) {
    assert.deepEqual(runTogether.bytes, [0x31, 0xc0, 0xc3]);
    assert.deepEqual(spaced.bytes, runTogether.bytes);
    assert.equal(runTogether.wordOrder, "bytes");
    assert.equal(runTogether.wordOrderLine, 0);
  }
  const odd = parseHexInput("3 1c0");
  assert.equal(odd.ok, false);
  if (odd.ok === false) {
    assert.equal(odd.error.code, "odd-digit");
  }
});

test("a `word-order: le32` declaration stores each 8-digit token little-endian", () => {
  const parsed = parseHexInput("# word-order: le32\n1e620002 1f420020 d65f03c0\n");
  assert.equal(parsed.ok, true);
  if (parsed.ok) {
    assert.equal(parsed.wordOrder, "le32");
    assert.equal(parsed.wordOrderLine, 1);
    assert.deepEqual(parsed.bytes, [0x02, 0x00, 0x62, 0x1e, 0x20, 0x00, 0x42, 0x1f, 0xc0, 0x03, 0x5f, 0xd6]);
  }

  // A 2-digit token is one byte, so a data table can sit beside word-form code.
  const mixed = parseHexInput("# word-order: le32\n0000: aa0103e0 ; mov\n0004: ff 00        ; data\n");
  assert.equal(mixed.ok, true);
  if (mixed.ok) {
    assert.deepEqual(mixed.bytes, [0xe0, 0x03, 0x01, 0xaa, 0xff, 0x00]);
  }

  // `word-order: bytes` is the default, written out.
  const declaredBytes = parseHexInput("# word-order: bytes\n31 c0\n");
  assert.equal(declaredBytes.ok, true);
  if (declaredBytes.ok) {
    assert.deepEqual(declaredBytes.bytes, [0x31, 0xc0]);
    assert.equal(declaredBytes.wordOrderLine, 1);
  }
});

test("word-order supports le16, le32, le64, and scoped switching while refusing unknown values", () => {
  const unknown = parseHexInput("# one\n# word-order: big\n31 c0\n");
  assert.equal(unknown.ok, false);
  if (unknown.ok === false) {
    assert.equal(unknown.error.code, "bad-word-order");
    assert.equal(unknown.error.line, 2);
    assert.match(unknown.error.message, /word-order: le32/);
  }

  // Scoped word-order switches from the declaration line forward.
  const scoped = parseHexInput(
    "# word-order: le32\n0000: 04030201\n# word-order: le16\n0004: 0605\n# word-order: le64\n0006: 0e0d0c0b0a090807\n# word-order: bytes\n000e: 31 c0\n",
  );
  assert.equal(scoped.ok, true, scoped.ok === false ? scoped.error.message : "");
  if (scoped.ok) {
    assert.deepEqual(
      scoped.bytes,
      [0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x31, 0xc0],
    );
  }

  const badWord = parseHexInput("# word-order: le32\n\nd503\n");
  assert.equal(badWord.ok, false);
  if (badWord.ok === false) {
    assert.equal(badWord.error.code, "bad-word");
    assert.equal(badWord.error.line, 3);
    assert.match(badWord.error.message, /8 hex digits/);
  }

  const badLe16 = parseHexInput("# word-order: le16\n01020304\n");
  assert.equal(badLe16.ok, false);
  if (badLe16.ok === false) {
    assert.equal(badLe16.error.code, "bad-word");
    assert.equal(badLe16.error.line, 2);
    assert.match(badLe16.error.message, /4 hex digits/);
  }

  const badLe64 = parseHexInput("# word-order: le64\n01020304\n");
  assert.equal(badLe64.ok, false);
  if (badLe64.ok === false) {
    assert.equal(badLe64.error.code, "bad-word");
    assert.equal(badLe64.error.line, 2);
    assert.match(badLe64.error.message, /16 hex digits/);
  }
});

test("the line map reads `#` comments and keeps the bytes of a gapped source", () => {
  const source = "# header\n0000: 31 c0  # xor\n0002: c3\n";
  const framed = parseHexWithMap(source, "leaf.hex");
  assert.equal(framed.ok, true);
  if (framed.ok) {
    assert.deepEqual(framed.map.bytes, [0x31, 0xc0, 0xc3]);
    assert.equal(framed.map.lines[1]?.line, 2);
    assert.equal(framed.map.lines[1]?.startByte, 0);
    assert.equal(framed.map.lines[1]?.comment, "xor");
  }

  const gapped = parseHexWithGaps("# word-order: le32\n0000: aa0103e0 # mov\n0008: 31 c0 # data\n", "x.hex");
  assert.equal(gapped.ok, true);
  if (gapped.ok) {
    assert.equal(gapped.map.bytes.length, 10);
    assert.deepEqual(gapped.map.bytes.slice(0, 4), [0xe0, 0x03, 0x01, 0xaa]);
    assert.deepEqual(gapped.map.bytes.slice(4, 8), [0, 0, 0, 0]);
    assert.deepEqual(gapped.map.bytes.slice(8), [0x31, 0xc0]);
  }
});

test("byteReversedWord names the written word and its memory bytes", () => {
  const reversed = byteReversedWord([0x1e, 0x62, 0x00, 0x02, 0x1f, 0x42, 0x00, 0x20, 0xd6, 0x5f, 0x03, 0xc0]);
  assert.notEqual(reversed, null);
  if (reversed !== null) {
    assert.equal(reversed.offset, 0);
    assert.equal(reversed.word, "1e620002");
    assert.equal(reversed.bytesHex, "02 00 62 1e");
  }
  const second = byteReversedWord([0x1e, 0x62, 0x00, 0x02, 0x1f, 0x42, 0x00, 0x20, 0xd6, 0x5f, 0x03, 0xc0], 5);
  assert.notEqual(second, null);
  if (second !== null) {
    assert.equal(second.offset, 4);
    assert.equal(second.word, "1f420020");
    assert.equal(second.bytesHex, "20 00 42 1f");
  }

  // A trailing partial word is not a word-order candidate.
  assert.equal(byteReversedWord([0x1e, 0x62, 0x00]), null);
  // A word that reads the same both ways says nothing about the order.
  assert.equal(byteReversedWord([0xd5, 0x00, 0x00, 0xd5]), null);
});

test("verify-leaf accepts a declared word source and refuses an undeclared one", () => {
  const dir = tempDir();
  const declared = join(dir, "declared.hex");
  writeFileSync(declared, "# move x0 to x1 and return\n# word-order: le32\n" + LEAF_WORDS + "\n");
  const accepted = runCli(["verify-leaf", "--target", "linux-aarch64", "--file", declared]);
  assert.equal(accepted.status, 0, accepted.stdout + accepted.stderr);
  const okReport = json(accepted.stdout);
  assert.equal(okReport.code, "verified");

  const undeclared = join(dir, "undeclared.hex");
  writeFileSync(undeclared, "# move x0 to x1 and return\n" + LEAF_WORDS + "\n");
  const refused = runCli(["verify-leaf", "--target", "linux-aarch64", "--file", undeclared]);
  assert.equal(refused.status, 1);
  const refusal = json(refused.stdout);
  assert.equal(refusal.code, "word-order");
  assert.equal(refusal.sourceLine, 2);
  assert.equal(refusal.source?.line, 2);
  assert.match(String(refusal.message), /line 2/);
  assert.match(String(refusal.message), /word-order: le32/);
});

test("a declared ocean-style program verifies under the NEON profile", () => {
  const dir = tempDir();
  const file = join(dir, "time.hex");
  writeFileSync(
    file,
    "# d0 simulation seconds, d1 display interval, w0 signed playback rate.\n" +
      "# Keep time continuous across zero and direction changes. Return d0.\n" +
      "# word-order: le32\n" +
      "1e620002 1f420020 d65f03c0\n",
  );
  const result = runCli([
    "verify-leaf",
    "--target",
    "linux-aarch64",
    "--profile",
    "zerolang-neon-arm64-v1",
    "--file",
    file,
  ]);
  assert.equal(result.status, 0, result.stdout + result.stderr);
  assert.equal(json(result.stdout).code, "verified");
});

test("arm64 fmt keeps the word form and its bytes", () => {
  const source = "# a leaf\n# word-order: le32\naa0103e0 d65f03c0\n";
  const parsed = parseHexWithMap(source, "leaf.hex");
  if (parsed.ok === false) {
    assert.fail(parsed.error.message);
    return;
  }
  const formatted = formatArm64Source(parsed.map, source);
  if (formatted.ok === false) {
    assert.fail(formatted.message);
    return;
  }
  assert.match(formatted.text, /0000: aa0103e0 d65f03c0/);
  assert.match(formatted.text, /; word-order: le32/);

  const again = parseHexWithMap(formatted.text, "leaf.hex");
  if (again.ok === false) {
    assert.fail(again.error.message);
    return;
  }
  assert.deepEqual(again.map.bytes, LEAF_BYTES);
});

test("zero fmt rewrites `#` comments with `;` and leaves the bytes alone", () => {
  const dir = tempDir();
  const file = join(dir, "leaf.hex");
  writeFileSync(file, "# word-order: le32\n# a leaf\naa0103e0 d65f03c0\n");
  const formatted = runCli(["fmt", "--target", "linux-aarch64", "--file", file]);
  assert.equal(formatted.status, 0, formatted.stdout + formatted.stderr);
  const written = readFileSync(file, "utf8");
  assert.match(written, /^; word-order: le32$/m);
  assert.match(written, /^; a leaf$/m);
  assert.match(written, /^0000: aa0103e0 d65f03c0$/m);

  const check = runCli(["fmt", "--target", "linux-aarch64", "--file", file, "--check"]);
  assert.equal(check.status, 0, check.stdout + check.stderr);
  assert.equal(json(check.stdout).code, "format-ok");

  const verified = runCli(["verify-leaf", "--target", "linux-aarch64", "--file", file]);
  assert.equal(verified.status, 0, verified.stdout + verified.stderr);
});

test("lint-offsets and pack read a `#` comment source", () => {
  const dir = tempDir();
  const file = join(dir, "leaf.hex");
  writeFileSync(file, "# a leaf\n# word-order: le32\naa0103e0 d65f03c0\n");
  const lint = runCli(["lint-offsets", "--target", "linux-aarch64", "--file", file]);
  assert.equal(lint.status, 0, lint.stdout + lint.stderr);
  assert.equal(json(lint.stdout).code, "offsets-match");

  const out = join(dir, "leaf.bin");
  const packed = runCli(["pack", "--file", file, "--out", out]);
  assert.equal(packed.status, 0, packed.stdout + packed.stderr);
  assert.deepEqual(Array.from(readFileSync(out)), LEAF_BYTES);
});
