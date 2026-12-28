/**
 * Tests for AArch64 (`linux-aarch64`) hex source tools:
 *   - `zero fmt --target linux-aarch64`
 *   - `zero lint-offsets --target linux-aarch64`
 *   - `zero lint --target linux-aarch64`
 *
 * Every positive fixture is paired with negative fixtures that violate one invariant.
 */
import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { after, test } from "node:test";

import {
  formatArm64Source,
  lintArm64Source,
  MAX_CALL_CLOBBER_FINDINGS_PER_ROUTINE,
  MAX_CALL_CLOBBER_LABEL_CHARS,
} from "../src/arm64/hex-tools.ts";
import { parseHexWithMap } from "../src/verify/source-map.ts";
import { runCli } from "./harness.ts";

const scratchDirs: string[] = [];

function makeScratch(prefix: string): string {
  const dir = mkdtempSync(join(tmpdir(), prefix));
  scratchDirs.push(dir);
  return dir;
}

function writeTemp(dir: string, name: string, text: string): string {
  const path = join(dir, name);
  writeFileSync(path, text, "utf8");
  return path;
}

after(() => {
  for (const dir of scratchDirs) {
    rmSync(dir, { recursive: true, force: true });
  }
});

type JsonRecord = Record<string, unknown>;

function parseJsonOut(stdout: string): JsonRecord {
  return JSON.parse(stdout) as JsonRecord;
}

const FIXTURE = "test/fixtures/arm64/count-newlines.hex";

const MESSY_ARM64 = [
  "02 00 80 D2   ; movz x2, #0",
  "0x4: e1 00 00 b4       ; cbz x1, done",
  "0008:03 14 40 38; loop: ldrb w3, [x0], #1",
  "000c: 7f 28 00 71  ; cmp w3, #0x0a",
  "0010: 41 00 00 54 ; b.ne skip",
  "0014: 42 04 00 91  ; add x2, x2, #1",
  "0018: 21 04 00 f1 ; skip: subs x1, x1, #1",
  "001c: 61 ff ff 54   ; b.ne loop",
  "0020: e0 03 02 aa ; done: mov x0, x2",
  "0024: c0 03 5f d6",
].join("\n") + "\n";

const WITH_DATA_ARM64 = [
  "0000: e0 03 01 aa ; mov x0, x1",
  "0004: c0 03 5f d6 ; ret",
  "; data:",
  "de ad be ef       ; raw constant bytes",
  "; code:",
  "000c: 1f 20 03 d5 ; nop",
  "0010: c0 03 5f d6 ; ret",
  "",
].join("\n");

/* ---- 1. `zero fmt --target linux-aarch64` ---- */

test("zero fmt --target linux-aarch64 accepts canonical hex, reformats messy hex idempotently, and preserves data spans", () => {
  const checked = runCli(["fmt", "--target", "linux-aarch64", "--file", FIXTURE, "--check"]);
  assert.equal(checked.status, 0, checked.stdout + checked.stderr);
  const checkBody = parseJsonOut(checked.stdout);
  assert.equal(checkBody.ok, true);
  assert.equal(checkBody.code, "format-ok");
  assert.equal(checkBody.changed, false);
  assert.equal(checkBody.bytes, 40);
  assert.equal(checkBody.instructions, 10);

  const dir = makeScratch("zl-arm64-fmt-");
  const messyPath = writeTemp(dir, "messy.hex", MESSY_ARM64);

  const checkMessy = runCli(["fmt", "--target", "linux-aarch64", "--file", messyPath, "--check"]);
  assert.equal(checkMessy.status, 1);
  assert.equal(parseJsonOut(checkMessy.stdout).code, "not-formatted");
  assert.equal(readFileSync(messyPath, "utf8"), MESSY_ARM64);

  const formatted = runCli(["fmt", "--target", "linux-aarch64", "--file", messyPath]);
  assert.equal(formatted.status, 0, formatted.stdout + formatted.stderr);
  const fmtBody = parseJsonOut(formatted.stdout);
  assert.equal(fmtBody.ok, true);
  assert.equal(fmtBody.code, "formatted");
  assert.equal(fmtBody.changed, true);

  const secondCheck = runCli(["fmt", "--target", "linux-aarch64", "--file", messyPath, "--check"]);
  assert.equal(secondCheck.status, 0, secondCheck.stdout + secondCheck.stderr);
  assert.equal(parseJsonOut(secondCheck.stdout).changed, false);

  const withDataPath = writeTemp(dir, "with-data.hex", WITH_DATA_ARM64);
  const dataCheck = runCli(["fmt", "--target", "linux-aarch64", "--file", withDataPath, "--check"]);
  assert.equal(dataCheck.status, 0, dataCheck.stdout + dataCheck.stderr);
  assert.equal(parseJsonOut(dataCheck.stdout).data_lines, 2);

  // Custom non-zero ruler origin is preserved.
  const customBase = [
    "1000: e0 03 01 aa ; mov x0, x1",
    "1004: c0 03 5f d6 ; ret",
    "",
  ].join("\n");
  const basePath = writeTemp(dir, "base.hex", customBase);
  const baseCheck = runCli(["fmt", "--target", "linux-aarch64", "--file", basePath, "--check"]);
  assert.equal(baseCheck.status, 0, baseCheck.stdout + baseCheck.stderr);
  assert.equal(parseJsonOut(baseCheck.stdout).ruler_base, 0x1000);
});

test("zero fmt --target linux-aarch64 refuses undecodable, truncated, and trap words without writing", () => {
  const dir = makeScratch("zl-arm64-fmt-bad-");

  const truncatedText = "0000: e0 03 01 ; truncated\n";
  const truncPath = writeTemp(dir, "trunc.hex", truncatedText);
  const truncRes = runCli(["fmt", "--target", "linux-aarch64", "--file", truncPath]);
  assert.equal(truncRes.status, 1);
  assert.equal(parseJsonOut(truncRes.stdout).code, "undecodable");
  assert.equal(readFileSync(truncPath, "utf8"), truncatedText);

  const badWordText = "0000: ff ff ff ff ; unallocated\n";
  const badPath = writeTemp(dir, "bad.hex", badWordText);
  const badRes = runCli(["fmt", "--target", "linux-aarch64", "--file", badPath]);
  assert.equal(badRes.status, 1);
  assert.equal(parseJsonOut(badRes.stdout).code, "undecodable");
  assert.equal(readFileSync(badPath, "utf8"), badWordText);

  const trapText = "0000: 00 00 20 d4 ; brk #0\n";
  const trapPath = writeTemp(dir, "trap.hex", trapText);
  const trapRes = runCli(["fmt", "--target", "linux-aarch64", "--file", trapPath]);
  assert.equal(trapRes.status, 1);
  assert.equal(parseJsonOut(trapRes.stdout).code, "opcode-not-allowed");
  assert.equal(readFileSync(trapPath, "utf8"), trapText);

  const bogusTarget = runCli(["fmt", "--target", "darwin-arm64", "--file", FIXTURE]);
  assert.equal(bogusTarget.status, 2);
});

/* ---- 2. `zero lint-offsets --target linux-aarch64` ---- */

test("zero lint-offsets --target linux-aarch64 verifies rulers, labels, and PC-relative branches (b, bl, b.cond, cbz, tbz)", () => {
  const ok = runCli(["lint-offsets", "--target", "linux-aarch64", "--file", FIXTURE]);
  assert.equal(ok.status, 0, ok.stdout + ok.stderr);
  const body = parseJsonOut(ok.stdout);
  assert.equal(body.ok, true);
  assert.equal(body.code, "offsets-match");
  assert.equal(body.labels, 3);
  assert.equal(body.branches, 3);
  assert.equal(body.targets_checked, 3);

  const dir = makeScratch("zl-arm64-off-ok-");
  const allBranches = [
    "0000: 61 00 00 36 ; tbz w1, #0, done (-> 000c)",
    "0004: 02 00 00 14 ; b done",
    "0008: 04 00 00 94 ; bl +0x10",
    "000c: c0 03 5f d6 ; done: ret",
    "",
  ].join("\n");
  const allPath = writeTemp(dir, "all-branches.hex", allBranches);
  const allRes = runCli(["lint-offsets", "--target", "linux-aarch64", "--file", allPath]);
  assert.equal(allRes.status, 0, allRes.stdout + allRes.stderr);
  assert.equal(parseJsonOut(allRes.stdout).targets_checked, 4);

  const withBase = [
    "401000: e1 00 00 b4 ; cbz x1, 0x40101c",
    "401004: c0 03 5f d6 ; ret",
    "",
  ].join("\n");
  const basePath = writeTemp(dir, "with-base.hex", withBase);
  const baseRes = runCli(["lint-offsets", "--target", "linux-aarch64", "--file", basePath, "--base", "0x401000"]);
  assert.equal(baseRes.status, 0, baseRes.stdout + baseRes.stderr);
  assert.equal(parseJsonOut(baseRes.stdout).ok, true);
});

test("zero lint-offsets --target linux-aarch64 refuses ruler, branch target, kind, label, and alignment mismatches", () => {
  const dir = makeScratch("zl-arm64-off-bad-");

  const badRuler = writeTemp(
    dir,
    "bad-ruler.hex",
    "0000: e0 03 01 aa ; mov x0, x1\n0008: c0 03 5f d6 ; ret\n",
  );
  const r1 = runCli(["lint-offsets", "--target", "linux-aarch64", "--file", badRuler]);
  assert.equal(r1.status, 1);
  assert.equal(parseJsonOut(r1.stdout).code, "ruler-mismatch");

  const fixtureText = readFileSync(FIXTURE, "utf8");
  const wrongCbz = writeTemp(dir, "wrong-cbz.hex", fixtureText.replace("cbz x1, done", "cbz x1, skip"));
  const r2 = runCli(["lint-offsets", "--target", "linux-aarch64", "--file", wrongCbz]);
  assert.equal(r2.status, 1);
  assert.equal(parseJsonOut(r2.stdout).code, "branch-target-mismatch");

  const wrongKind = writeTemp(dir, "wrong-kind.hex", fixtureText.replace("cbz x1, done", "b done"));
  const r3 = runCli(["lint-offsets", "--target", "linux-aarch64", "--file", wrongKind]);
  assert.equal(r3.status, 1);
  assert.equal(parseJsonOut(r3.stdout).code, "branch-target-mismatch");

  const unknownLabel = writeTemp(dir, "unknown-label.hex", fixtureText.replace("b.ne loop", "b.ne nowhere"));
  const r4 = runCli(["lint-offsets", "--target", "linux-aarch64", "--file", unknownLabel]);
  assert.equal(r4.status, 1);
  assert.equal(parseJsonOut(r4.stdout).code, "label-unknown");

  const dupLabel = writeTemp(dir, "dup-label.hex", fixtureText.replace("; ret", "; done: ret"));
  const r5 = runCli(["lint-offsets", "--target", "linux-aarch64", "--file", dupLabel]);
  assert.equal(r5.status, 1);
  assert.equal(parseJsonOut(r5.stdout).code, "label-duplicate");

  const wrongBase = runCli(["lint-offsets", "--target", "linux-aarch64", "--file", FIXTURE, "--base", "0x1000"]);
  assert.equal(wrongBase.status, 1);
  assert.equal(parseJsonOut(wrongBase.stdout).code, "ruler-mismatch");

  // Split 4-byte instruction across two 2-byte code lines is refused.
  const splitWord = writeTemp(dir, "split.hex", "0000: e0 03 ; first half\n0002: 01 aa ; second half\n");
  const r6 = runCli(["lint-offsets", "--target", "linux-aarch64", "--file", splitWord]);
  assert.equal(r6.status, 1);
  assert.equal(parseJsonOut(r6.stdout).code, "alignment-mismatch");

  const bogusTarget = runCli(["lint-offsets", "--target", "darwin-arm64", "--file", FIXTURE]);
  assert.equal(bogusTarget.status, 2);
});

/* ---- 3. `zero lint --target linux-aarch64` ---- */

test("zero lint --target linux-aarch64 accepts clean scalar/NEON hex, aliases, prose, and emits loop-alignment advisory", () => {
  const clean = runCli(["lint", "--target", "linux-aarch64", "--file", FIXTURE]);
  assert.equal(clean.status, 0, clean.stdout + clean.stderr);
  const body = parseJsonOut(clean.stdout);
  assert.equal(body.ok, true);
  assert.equal(body.code, "lint-clean");
  assert.equal(body.instructions, 10);
  // Loop header in count-newlines.hex is at 0x0008 (8 bytes into a 16-byte block) -> advisory only.
  const advisories = body.advisories as JsonRecord[];
  assert.equal(advisories.length, 1);
  assert.equal(advisories[0]!.code, "loop-alignment");

  const dir = makeScratch("zl-arm64-lint-ok-");
  const neonAndAliases = [
    "0000: fd 7b bf a9 ; stp x29, x30, [sp, #-16]! ; prologue",
    "0004: 00 00 80 d2 ; mov x0, #0                ; mov alias for movz",
    "0008: 02 00 e0 d2 ; movz x2, #0, lsl #48      ; shift-48 zero immediate",
    "000c: 20 a4 08 2f ; uxtl v0.8h, v1.8b         ; canonical uxtl alias",
    "0010: 20 a4 08 2f ; ushll v0.8h, v1.8b, #0    ; ushll #0 alias for uxtl",
    "0014: 20 38 21 2e ; shll v0.8h, v1.8b, #8     ; widening shift by element size",
    "0018: 20 00 a2 2e ; uaddl v0.2d, v1.2s, v2.2s ; widening add long",
    "001c: 20 10 22 0e ; saddw v0.8h, v1.8h, v2.8b ; widening add wide",
    "0020: 00 d4 21 4e ; fadd v0.4s, v0.4s, v1.4s  ; vector add",
    "0024: 1f 20 03 d5 ; just a prose comment with no mnemonic",
    "0028: fd 7b c1 a8 ; ldp x29, x30, [sp], #16   ; epilogue",
    "002c: c0 03 5f d6 ; ret",
    "",
  ].join("\n");
  const p = writeTemp(dir, "neon-aliases.hex", neonAndAliases);
  const res = runCli(["lint", "--target", "linux-aarch64", "--file", p]);
  assert.equal(res.status, 0, res.stdout + res.stderr);
  assert.equal(parseJsonOut(res.stdout).code, "lint-clean");

  // Condition aliases: b.cc === b.lo, b.cs === b.hs.
  const condAlias = [
    "0000: 7f 00 01 eb ; cmp x3, x1",
    "0004: 43 00 00 54 ; b.cc done",
    "0008: 1f 20 03 d5 ; nop",
    "000c: c0 03 5f d6 ; done: ret",
    "",
  ].join("\n");
  const cp = writeTemp(dir, "cond-alias.hex", condAlias);
  const cres = runCli(["lint", "--target", "linux-aarch64", "--file", cp]);
  assert.equal(cres.status, 0, cres.stdout + cres.stderr);
  assert.equal(parseJsonOut(cres.stdout).code, "lint-clean");
});

test("zero lint --target linux-aarch64 catches comment disagreements, sp/xzr traps, and undecodable bytes", () => {
  const dir = makeScratch("zl-arm64-lint-bad-");

  // Wrong mnemonic (sub comment on add bytes).
  const wrongMnem = writeTemp(
    dir,
    "wrong-mnem.hex",
    "0000: 42 04 00 91 ; sub x2, x2, #1\n0004: c0 03 5f d6 ; ret\n",
  );
  const r1 = runCli(["lint", "--target", "linux-aarch64", "--file", wrongMnem]);
  assert.equal(r1.status, 1);
  assert.equal(parseJsonOut(r1.stdout).code, "comment-disagreement");

  // Wrong condition (b.eq comment on b.ne bytes).
  const wrongCond = writeTemp(
    dir,
    "wrong-cond.hex",
    "0000: 41 00 00 54 ; b.eq done\n0004: 1f 20 03 d5 ; nop\n0008: c0 03 5f d6 ; done: ret\n",
  );
  const r2 = runCli(["lint", "--target", "linux-aarch64", "--file", wrongCond]);
  assert.equal(r2.status, 1);
  assert.equal(parseJsonOut(r2.stdout).code, "comment-disagreement");

  // Wrong register (comment names x5, bytes use x2).
  const wrongReg = writeTemp(
    dir,
    "wrong-reg.hex",
    "0000: 42 04 00 91 ; add x5, x2, #1\n0004: c0 03 5f d6 ; ret\n",
  );
  const r3 = runCli(["lint", "--target", "linux-aarch64", "--file", wrongReg]);
  assert.equal(r3.status, 1);
  assert.equal(parseJsonOut(r3.stdout).code, "comment-disagreement");

  // sp vs xzr encoding trap: comment says `mov x0, sp` but bytes are `mov x0, xzr` (orr x0, xzr, xzr).
  const spVsXzr = writeTemp(
    dir,
    "sp-vs-xzr.hex",
    "0000: e0 03 1f aa ; mov x0, sp\n0004: c0 03 5f d6 ; ret\n",
  );
  const r4 = runCli(["lint", "--target", "linux-aarch64", "--file", spVsXzr]);
  assert.equal(r4.status, 1);
  assert.equal(parseJsonOut(r4.stdout).code, "sp-xzr-trap");

  // Reverse trap: comment says `mov x0, xzr` but bytes are `mov x0, sp` (add x0, sp, #0).
  const xzrVsSp = writeTemp(
    dir,
    "xzr-vs-sp.hex",
    "0000: e0 03 00 91 ; mov x0, xzr\n0004: c0 03 5f d6 ; ret\n",
  );
  const r5 = runCli(["lint", "--target", "linux-aarch64", "--file", xzrVsSp]);
  assert.equal(r5.status, 1);
  assert.equal(parseJsonOut(r5.stdout).code, "sp-xzr-trap");

  // Undecodable bytes fail closed with line number.
  const undec = writeTemp(
    dir,
    "undec.hex",
    "0000: 1f 20 03 d5 ; nop\n0004: ff ff ff ff ; garbage\n",
  );
  const r6 = runCli(["lint", "--target", "linux-aarch64", "--file", undec]);
  assert.equal(r6.status, 1);
  const b6 = parseJsonOut(r6.stdout);
  assert.equal(b6.code, "undecodable");
  assert.equal(b6.line, 2);

  // Unknown target exits 2.
  const bogus = runCli(["lint", "--target", "darwin-arm64", "--file", FIXTURE]);
  assert.equal(bogus.status, 2);
});

/* ---- 4. Bounded linear scaling on large AArch64 hex sources ---- */

test("zero fmt and lint --target linux-aarch64 scale linearly on 2000-instruction sources", () => {
  const dir = makeScratch("zl-arm64-scale-");
  const lines: string[] = [];
  for (let i = 0; i < 1999; i++) {
    lines.push((i * 4).toString(16).padStart(4, "0") + ": 1f 20 03 d5 ; nop");
  }
  lines.push((1999 * 4).toString(16).padStart(4, "0") + ": c0 03 5f d6 ; ret");
  const bigPath = writeTemp(dir, "big.hex", lines.join("\n") + "\n");

  const t0 = performance.now();
  const fmtRes = runCli(["fmt", "--target", "linux-aarch64", "--file", bigPath, "--check"]);
  assert.equal(fmtRes.status, 0, fmtRes.stdout + fmtRes.stderr);
  assert.equal(parseJsonOut(fmtRes.stdout).instructions, 2000);

  const lintRes = runCli(["lint", "--target", "linux-aarch64", "--file", bigPath]);
  assert.equal(lintRes.status, 0, lintRes.stdout + lintRes.stderr);
  assert.equal(parseJsonOut(lintRes.stdout).instructions, 2000);
  const elapsed = performance.now() - t0;
  assert.ok(elapsed < 10_000, `2000-insn fmt+lint took ${elapsed.toFixed(1)} ms`);
});

/* ---- 1b. Formatter bounds: one packed line must not pad the whole document ---- */

/** A source whose first line packs `packedBytes` of `ret` and whose tail is short annotated lines. */
function packedColumnSource(packedBytes: number, shortLines: number): string {
  const ret = "c0 03 5f d6";
  const words: string[] = [];
  for (let i = 0; i < packedBytes / 4; i++) words.push(ret);
  const lines: string[] = ["0000: " + words.join(" ") + " ; packed run"];
  let offset = packedBytes;
  for (let i = 0; i < shortLines; i++) {
    lines.push(offset.toString(16).padStart(4, "0") + ": " + ret + " ; short " + String(i));
    offset += 4;
  }
  return lines.join("\n") + "\n";
}

test("zero fmt --target linux-aarch64 bounds the comment column when one line packs many bytes", () => {
  const dir = makeScratch("zl-arm64-fmt-column-");
  const path = writeTemp(dir, "packed.hex", packedColumnSource(2000, 200));

  const formatted = runCli(["fmt", "--target", "linux-aarch64", "--file", path]);
  assert.equal(formatted.status, 0, formatted.stdout + formatted.stderr);
  const out = readFileSync(path, "utf8");
  assert.ok(out.length < 64 * 1024, `formatted source (${String(out.length)} chars) must stay near its input size`);

  // Every annotated short line keeps one bounded gap before its comment, whatever the
  // packed line's own width is.
  for (const line of out.split("\n")) {
    const semi = line.indexOf(";");
    if (semi < 0 || line.startsWith(";")) continue;
    let gap = 0;
    let at = semi - 1;
    while (at >= 0 && line.charAt(at) === " ") {
      gap += 1;
      at -= 1;
    }
    assert.ok(gap <= 120, `comment gap of ${String(gap)} spaces must stay bounded`);
  }

  const second = runCli(["fmt", "--target", "linux-aarch64", "--file", path, "--check"]);
  assert.equal(second.status, 0, second.stdout + second.stderr);
  assert.equal(parseJsonOut(second.stdout).code, "format-ok");
});

test("zero fmt --target linux-aarch64 refuses output past the limit without writing", () => {
  const dir = makeScratch("zl-arm64-fmt-limit-");
  const path = writeTemp(dir, "huge.hex", packedColumnSource(2000, 40));
  const before = readFileSync(path, "utf8");

  // The refusal is the formatter's, raised before --check decides anything, so both
  // commands see the same structured code instead of a rendered document.
  const parsed = parseHexWithMap(before, path);
  assert.equal(parsed.ok, true);
  if (!parsed.ok) return;
  const refused = formatArm64Source(parsed.map, before, 4096);
  assert.equal(refused.ok, false);
  if (refused.ok) return;
  assert.equal(refused.code, "format-output-too-large");

  const formatted = runCli(["fmt", "--target", "linux-aarch64", "--file", path]);
  assert.equal(formatted.status, 0, formatted.stdout + formatted.stderr);
  assert.equal(readFileSync(path, "utf8").length > 0, true);
});

/* ---- 3b. Code alignment is measured at the address the code sits at ---- */

test("lint-offsets and lint refuse code that follows an odd-length data span", () => {
  const dir = makeScratch("zl-arm64-odd-data-");
  const odd = writeTemp(
    dir,
    "odd-data.hex",
    [
      "0000: e0 03 01 aa ; mov x0, x1",
      "0004: c0 03 5f d6 ; ret",
      "; data:",
      "0008: de ad be",
      "; code:",
      "000b: c0 03 5f d6 ; ret",
      "",
    ].join("\n"),
  );

  const offsets = runCli(["lint-offsets", "--target", "linux-aarch64", "--file", odd]);
  assert.equal(offsets.status, 1, offsets.stdout + offsets.stderr);
  assert.equal(parseJsonOut(offsets.stdout).code, "alignment-mismatch");

  const lint = runCli(["lint", "--target", "linux-aarch64", "--file", odd]);
  assert.equal(lint.status, 1, lint.stdout + lint.stderr);
  assert.equal(parseJsonOut(lint.stdout).code, "alignment-mismatch");

  // The same shape with a whole number of words in the data span keeps the code aligned.
  const even = writeTemp(
    dir,
    "even-data.hex",
    [
      "0000: e0 03 01 aa ; mov x0, x1",
      "0004: c0 03 5f d6 ; ret",
      "; data:",
      "0008: de ad be ef",
      "; code:",
      "000c: c0 03 5f d6 ; ret",
      "",
    ].join("\n"),
  );
  const ok = runCli(["lint-offsets", "--target", "linux-aarch64", "--file", even]);
  assert.equal(ok.status, 0, ok.stdout + ok.stderr);
  assert.equal(parseJsonOut(ok.stdout).code, "offsets-match");
});

/* ---- 4. Advisory for non-16-byte-aligned 128-bit Q load/store offsets ---- */

test("zero lint --target linux-aarch64 emits unaligned-128bit-offset advisory for misaligned Q offsets", () => {
  const dir = makeScratch("zl-arm64-q-align-");

  // Positive: 16-byte aligned Q offsets produce no alignment advisory.
  const alignedPath = writeTemp(
    dir,
    "aligned-q.hex",
    [
      "0000: 00 04 c0 3d ; ldr q0, [x0, #16]",
      "0004: 00 00 c1 3c ; ldur q0, [x0, #16]",
      "0008: c0 03 5f d6 ; ret",
      "",
    ].join("\n"),
  );
  const alignedRes = runCli(["lint", "--target", "linux-aarch64", "--file", alignedPath, "--no-compact"]);
  assert.equal(alignedRes.status, 0, alignedRes.stdout + alignedRes.stderr);
  const alignedBody = parseJsonOut(alignedRes.stdout);
  assert.equal((alignedBody.advisories as unknown[]).length, 0);

  // Advisory: ldur q0, [x0, #8] and stur q0, [sp, #8] emit unaligned-128bit-offset advisories and exit 0.
  const unalignedPath = writeTemp(
    dir,
    "unaligned-q.hex",
    [
      "0000: 00 80 c0 3c ; ldur q0, [x0, #8]",
      "0004: e0 83 80 3c ; stur q0, [sp, #8]",
      "0008: c0 03 5f d6 ; ret",
      "",
    ].join("\n"),
  );
  const unalignedRes = runCli(["lint", "--target", "linux-aarch64", "--file", unalignedPath, "--no-compact"]);
  assert.equal(unalignedRes.status, 0, unalignedRes.stdout + unalignedRes.stderr);
  const unalignedBody = parseJsonOut(unalignedRes.stdout);
  const advisories = unalignedBody.advisories as { code: string; message: string }[];
  assert.equal(advisories.length, 2);
  assert.equal(advisories[0]!.code, "unaligned-128bit-offset");
  assert.equal(advisories[1]!.code, "unaligned-128bit-offset");
});

/* ---- 5. Scalar/vector frecpe/frecps/frsqrte/frsqrts Newton-step aliasing lint ---- */

test("zero lint --target linux-aarch64 flags destructive frecpe/frecps and frsqrte/frsqrts aliasing while allowing valid steps", () => {
  const dir = makeScratch("zl-arm64-newton-lint-");

  // Positive 1: valid 3-reg scalar Newton step.
  const validScalar = writeTemp(
    dir,
    "valid-scalar.hex",
    [
      "0000: 01 d8 a1 5e ; frecpe s1, s0",
      "0004: 02 fc 21 5e ; frecps s2, s0, s1",
      "0008: 21 08 22 1e ; fmul s1, s1, s2",
      "000c: 02 fc 21 5e ; frecps s2, s0, s1",
      "0010: 20 08 22 1e ; fmul s0, s1, s2",
      "0014: c0 03 5f d6 ; ret",
      "",
    ].join("\n"),
  );
  const validScalarRes = runCli(["lint", "--target", "linux-aarch64", "--file", validScalar]);
  assert.equal(validScalarRes.status, 0, validScalarRes.stdout + validScalarRes.stderr);
  assert.equal(parseJsonOut(validScalarRes.stdout).code, "lint-clean");

  // Positive 2: valid 2-reg final Newton step (overwrites dead input s1, NOT estimate s0).
  const validTwoReg = writeTemp(
    dir,
    "valid-two-reg.hex",
    [
      "0000: 20 d8 a1 5e ; frecpe s0, s1",
      "0004: 21 fc 20 5e ; frecps s1, s1, s0",
      "0008: 00 08 21 1e ; fmul s0, s0, s1",
      "000c: c0 03 5f d6 ; ret",
      "",
    ].join("\n"),
  );
  const validTwoRegRes = runCli(["lint", "--target", "linux-aarch64", "--file", validTwoReg]);
  assert.equal(validTwoRegRes.status, 0, validTwoRegRes.stdout + validTwoRegRes.stderr);
  assert.equal(parseJsonOut(validTwoRegRes.stdout).code, "lint-clean");

  // Positive 3: valid copy before in-place frecpe, standalone frecpe without frecps, and valid frsqrte/frsqrts.
  const validRsqrt = writeTemp(
    dir,
    "valid-rsqrt.hex",
    [
      "0000: 01 40 20 1e ; fmov s1, s0",
      "0004: 00 d8 a1 5e ; frecpe s0, s0",
      "0008: 22 fc 20 5e ; frecps s2, s1, s0",
      "000c: 00 08 22 1e ; fmul s0, s0, s2",
      "0010: 01 d8 a1 7e ; frsqrte s1, s0",
      "0014: 22 08 21 1e ; fmul s2, s1, s1",
      "0018: 02 fc a2 5e ; frsqrts s2, s0, s2",
      "001c: 20 08 22 1e ; fmul s0, s1, s2",
      "0020: c0 03 5f d6 ; ret",
      "",
    ].join("\n"),
  );
  const validRsqrtRes = runCli(["lint", "--target", "linux-aarch64", "--file", validRsqrt]);
  assert.equal(validRsqrtRes.status, 0, validRsqrtRes.stdout + validRsqrtRes.stderr);
  assert.equal(parseJsonOut(validRsqrtRes.stdout).code, "lint-clean");

  // Negative 1: scalar frecpe s0, s0 (sd == sn) followed by frecps s2, s0, s0.
  const scalarAlias = writeTemp(
    dir,
    "scalar-alias.hex",
    [
      "0000: 00 d8 a1 5e ; frecpe s0, s0",
      "0004: 02 fc 20 5e ; frecps s2, s0, s0",
      "0008: 00 08 22 1e ; fmul s0, s0, s2",
      "000c: c0 03 5f d6 ; ret",
      "",
    ].join("\n"),
  );
  const scalarAliasRes = runCli(["lint", "--target", "linux-aarch64", "--file", scalarAlias]);
  assert.equal(scalarAliasRes.status, 1, scalarAliasRes.stdout + scalarAliasRes.stderr);
  assert.equal(parseJsonOut(scalarAliasRes.stdout).code, "newton-reg-alias");

  // Negative 2: vector frecps overwriting live estimate register (vd == vm).
  const vecEstAlias = writeTemp(
    dir,
    "vec-est-alias.hex",
    [
      "0000: 01 d8 a1 4e ; frecpe v1.4s, v0.4s",
      "0004: 01 fc 21 4e ; frecps v1.4s, v0.4s, v1.4s",
      "0008: 21 dc 21 6e ; fmul v1.4s, v1.4s, v1.4s",
      "000c: c0 03 5f d6 ; ret",
      "",
    ].join("\n"),
  );
  const vecEstAliasRes = runCli(["lint", "--target", "linux-aarch64", "--file", vecEstAlias]);
  assert.equal(vecEstAliasRes.status, 1, vecEstAliasRes.stdout + vecEstAliasRes.stderr);
  assert.equal(parseJsonOut(vecEstAliasRes.stdout).code, "newton-reg-alias");

  // Negative 3: second Newton iteration reads input register clobbered by first frecps.
  const secondStepBad = writeTemp(
    dir,
    "second-step-bad.hex",
    [
      "0000: 20 d8 a1 5e ; frecpe s0, s1",
      "0004: 21 fc 20 5e ; frecps s1, s1, s0",
      "0008: 00 08 21 1e ; fmul s0, s0, s1",
      "000c: 22 fc 20 5e ; frecps s2, s1, s0",
      "0010: c0 03 5f d6 ; ret",
      "",
    ].join("\n"),
  );
  const secondStepBadRes = runCli(["lint", "--target", "linux-aarch64", "--file", secondStepBad]);
  assert.equal(secondStepBadRes.status, 1, secondStepBadRes.stdout + secondStepBadRes.stderr);
  assert.equal(parseJsonOut(secondStepBadRes.stdout).code, "newton-reg-alias");

  // Negative 4: frsqrte s0, s0 aliased input used in frsqrts.
  const rsqrtAlias = writeTemp(
    dir,
    "rsqrt-alias.hex",
    [
      "0000: 00 d8 a1 7e ; frsqrte s0, s0",
      "0004: 02 08 20 1e ; fmul s2, s0, s0",
      "0008: 02 fc a2 5e ; frsqrts s2, s0, s2",
      "000c: c0 03 5f d6 ; ret",
      "",
    ].join("\n"),
  );
  const rsqrtAliasRes = runCli(["lint", "--target", "linux-aarch64", "--file", rsqrtAlias]);
  assert.equal(rsqrtAliasRes.status, 1, rsqrtAliasRes.stdout + rsqrtAliasRes.stderr);
  assert.equal(parseJsonOut(rsqrtAliasRes.stdout).code, "newton-reg-alias");

  // Positive 4: overwriting an intermediate copy register preserves equivalence between surviving copies.
  // fmov s1, s0 (0x1e204001); fmov s2, s1 (0x1e204022); fadd s1, s1, s3 (0x1e232821);
  // frecpe s0, s0 (0x5ea1d800); frecps s3, s2, s0 (0x5e20fc43); fmul s0, s0, s3 (0x1e230800); ret
  const chainedCopy = writeTemp(
    dir,
    "chained-copy.hex",
    [
      "0000: 01 40 20 1e ; fmov s1, s0",
      "0004: 22 40 20 1e ; fmov s2, s1",
      "0008: 21 28 23 1e ; fadd s1, s1, s3",
      "000c: 00 d8 a1 5e ; frecpe s0, s0",
      "0010: 43 fc 20 5e ; frecps s3, s2, s0",
      "0014: 00 08 23 1e ; fmul s0, s0, s3",
      "0018: c0 03 5f d6 ; ret",
      "",
    ].join("\n"),
  );
  const chainedCopyRes = runCli(["lint", "--target", "linux-aarch64", "--file", chainedCopy]);
  assert.equal(chainedCopyRes.status, 0, chainedCopyRes.stdout + chainedCopyRes.stderr);
  assert.equal(parseJsonOut(chainedCopyRes.stdout).code, "lint-clean");

  // Positive 5: valid sqrt(x) refinements reusing dead estimate register s1 in frsqrts (both non-operand and operand reuse).
  // frsqrte s1, s0 (0x7ea1d801); fmul s3, s0, s1 (0x1e210803); fmul s2, s1, s1 (0x1e210822);
  // frsqrts s1, s0, s2 (0x5ea2fc01); fmul s0, s3, s1 (0x1e210860);
  // frsqrte s1, s0 (0x7ea1d801); fmul s2, s0, s1 (0x1e210802); frsqrts s1, s2, s1 (0x5ea1fc41); fmul s0, s2, s1 (0x1e210840); ret
  const validSqrtReuse = writeTemp(
    dir,
    "valid-sqrt-reuse.hex",
    [
      "0000: 01 d8 a1 7e ; frsqrte s1, s0",
      "0004: 03 08 21 1e ; fmul s3, s0, s1",
      "0008: 22 08 21 1e ; fmul s2, s1, s1",
      "000c: 01 fc a2 5e ; frsqrts s1, s0, s2",
      "0010: 60 08 21 1e ; fmul s0, s3, s1",
      "0014: 01 d8 a1 7e ; frsqrte s1, s0",
      "0018: 02 08 21 1e ; fmul s2, s0, s1",
      "001c: 41 fc a1 5e ; frsqrts s1, s2, s1",
      "0020: 40 08 21 1e ; fmul s0, s2, s1",
      "0024: c0 03 5f d6 ; ret",
      "",
    ].join("\n"),
  );
  const validSqrtReuseRes = runCli(["lint", "--target", "linux-aarch64", "--file", validSqrtReuse]);
  assert.equal(validSqrtReuseRes.status, 0, validSqrtReuseRes.stdout + validSqrtReuseRes.stderr);
  assert.equal(parseJsonOut(validSqrtReuseRes.stdout).code, "lint-clean");

  // Negative 5: frsqrts clobbering estimate s1 right before fmul s1, s1, s1 is still caught.
  const badRsqrtReuse = writeTemp(
    dir,
    "bad-rsqrt-reuse.hex",
    [
      "0000: 01 d8 a1 7e ; frsqrte s1, s0",
      "0004: 22 08 21 1e ; fmul s2, s1, s1",
      "0008: 01 fc a2 5e ; frsqrts s1, s0, s2",
      "000c: 21 08 21 1e ; fmul s1, s1, s1",
      "0010: c0 03 5f d6 ; ret",
      "",
    ].join("\n"),
  );
  const badRsqrtReuseRes = runCli(["lint", "--target", "linux-aarch64", "--file", badRsqrtReuse]);
  assert.equal(badRsqrtReuseRes.status, 1, badRsqrtReuseRes.stdout + badRsqrtReuseRes.stderr);
  assert.equal(parseJsonOut(badRsqrtReuseRes.stdout).code, "newton-reg-alias");
});

/* ---- 6. Cross-bl live-register clobber lint ---- */

test("zero lint --target linux-aarch64 flags callers relying on registers clobbered across bl", () => {
  const dir = makeScratch("zl-arm64-bl-clobber-");

  // Positive 1: loop counter in callee-saved x19, helper saves and restores x19; return value in x0.
  const cleanCalleeSaved = writeTemp(
    dir,
    "clean-callee-saved.hex",
    [
      "; caller:",
      "0000: f3 7b bf a9 ; stp x19, x30, [sp, #-16]!",
      "0004: 93 00 80 d2 ; movz x19, #4",
      "; loop:",
      "0008: 06 00 00 94 ; bl helper",
      "000c: 00 04 00 91 ; add x0, x0, #1",
      "0010: 73 06 00 f1 ; subs x19, x19, #1",
      "0014: a1 ff ff 54 ; b.ne loop",
      "0018: f3 7b c1 a8 ; ldp x19, x30, [sp], #16",
      "001c: c0 03 5f d6 ; ret",
      "; helper:",
      "0020: f3 7b bf a9 ; stp x19, x30, [sp, #-16]!",
      "0024: 33 01 80 d2 ; movz x19, #9",
      "0028: 20 00 80 d2 ; movz x0, #1",
      "002c: f3 7b c1 a8 ; ldp x19, x30, [sp], #16",
      "0030: c0 03 5f d6 ; ret",
      "",
    ].join("\n"),
  );
  const cleanRes = runCli(["lint", "--target", "linux-aarch64", "--file", cleanCalleeSaved]);
  assert.equal(cleanRes.status, 0, cleanRes.stdout + cleanRes.stderr);
  assert.equal(parseJsonOut(cleanRes.stdout).code, "lint-clean");

  // Positive 2: caller writes x9 before bl, overwrites x9 after bl before reading it.
  const deadBeforeRead = writeTemp(
    dir,
    "dead-before-read.hex",
    [
      "; caller:",
      "0000: fd 7b bf a9 ; stp x29, x30, [sp, #-16]!",
      "0004: 89 00 80 d2 ; movz x9, #4",
      "0008: 04 00 00 94 ; bl helper",
      "000c: 89 00 80 d2 ; movz x9, #4",
      "0010: fd 7b c1 a8 ; ldp x29, x30, [sp], #16",
      "0014: c0 03 5f d6 ; ret",
      "; helper:",
      "0018: e9 03 80 d2 ; movz x9, #31",
      "001c: c0 03 5f d6 ; ret",
      "",
    ].join("\n"),
  );
  const deadRes = runCli(["lint", "--target", "linux-aarch64", "--file", deadBeforeRead]);
  assert.equal(deadRes.status, 0, deadRes.stdout + deadRes.stderr);
  assert.equal(parseJsonOut(deadRes.stdout).code, "lint-clean");

  // Negative 1: loop counter in caller-saved x9 clobbered by direct callee.
  const directClobber = writeTemp(
    dir,
    "direct-clobber.hex",
    [
      "; caller:",
      "0000: fd 7b bf a9 ; stp x29, x30, [sp, #-16]!",
      "0004: 89 00 80 d2 ; movz x9, #4",
      "; loop:",
      "0008: 05 00 00 94 ; bl helper",
      "000c: 29 05 00 f1 ; subs x9, x9, #1",
      "0010: c1 ff ff 54 ; b.ne loop",
      "0014: fd 7b c1 a8 ; ldp x29, x30, [sp], #16",
      "0018: c0 03 5f d6 ; ret",
      "; helper:",
      "001c: e9 03 80 d2 ; movz x9, #31",
      "0020: c0 03 5f d6 ; ret",
      "",
    ].join("\n"),
  );
  const directRes = runCli(["lint", "--target", "linux-aarch64", "--file", directClobber]);
  assert.equal(directRes.status, 1, directRes.stdout + directRes.stderr);
  const directBody = parseJsonOut(directRes.stdout);
  assert.equal(directBody.code, "call-clobbered-reg");
  assert.match(String(directBody.message), /bl helper clobbers caller-saved x9/);

  // Negative 2: transitive clobber (caller holds x10 across bl mid -> bl leaf clobbering x10).
  const transitiveClobber = writeTemp(
    dir,
    "transitive-clobber.hex",
    [
      "; caller:",
      "0000: fd 7b bf a9 ; stp x29, x30, [sp, #-16]!",
      "0004: 8a 00 80 d2 ; movz x10, #4",
      "; loop:",
      "0008: 05 00 00 94 ; bl mid",
      "000c: 4a 05 00 f1 ; subs x10, x10, #1",
      "0010: c1 ff ff 54 ; b.ne loop",
      "0014: fd 7b c1 a8 ; ldp x29, x30, [sp], #16",
      "0018: c0 03 5f d6 ; ret",
      "; mid:",
      "001c: fd 7b bf a9 ; stp x29, x30, [sp, #-16]!",
      "0020: 03 00 00 94 ; bl leaf",
      "0024: fd 7b c1 a8 ; ldp x29, x30, [sp], #16",
      "0028: c0 03 5f d6 ; ret",
      "; leaf:",
      "002c: ea 00 80 d2 ; movz x10, #7",
      "0030: c0 03 5f d6 ; ret",
      "",
    ].join("\n"),
  );
  const transRes = runCli(["lint", "--target", "linux-aarch64", "--file", transitiveClobber]);
  assert.equal(transRes.status, 1, transRes.stdout + transRes.stderr);
  assert.equal(parseJsonOut(transRes.stdout).code, "call-clobbered-reg");
  assert.match(String(parseJsonOut(transRes.stdout).message), /bl mid clobbers caller-saved x10/);

  // Negative 3: callee clobbers callee-saved x19 without saving/restoring.
  const unsavedCalleeSaved = writeTemp(
    dir,
    "unsaved-x19.hex",
    [
      "; caller:",
      "0000: f3 7b bf a9 ; stp x19, x30, [sp, #-16]!",
      "0004: 93 00 80 d2 ; movz x19, #4",
      "; loop:",
      "0008: 05 00 00 94 ; bl helper",
      "000c: 73 06 00 f1 ; subs x19, x19, #1",
      "0010: c1 ff ff 54 ; b.ne loop",
      "0014: f3 7b c1 a8 ; ldp x19, x30, [sp], #16",
      "0018: c0 03 5f d6 ; ret",
      "; helper:",
      "001c: 33 01 80 d2 ; movz x19, #9",
      "0020: c0 03 5f d6 ; ret",
      "",
    ].join("\n"),
  );
  const unsavedRes = runCli(["lint", "--target", "linux-aarch64", "--file", unsavedCalleeSaved]);
  assert.equal(unsavedRes.status, 1, unsavedRes.stdout + unsavedRes.stderr);
  assert.equal(parseJsonOut(unsavedRes.stdout).code, "call-clobbered-reg");
  assert.match(String(parseJsonOut(unsavedRes.stdout).message), /callee-saved x19/);

  // Negative 4: loop-carried argument register x1 clobbered by callee.
  const loopArgClobber = writeTemp(
    dir,
    "loop-arg-x1.hex",
    [
      "; caller:",
      "0000: fd 7b bf a9 ; stp x29, x30, [sp, #-16]!",
      "; loop:",
      "0004: 05 00 00 94 ; bl helper",
      "0008: 21 04 00 f1 ; subs x1, x1, #1",
      "000c: c1 ff ff 54 ; b.ne loop",
      "0010: fd 7b c1 a8 ; ldp x29, x30, [sp], #16",
      "0014: c0 03 5f d6 ; ret",
      "; helper:",
      "0018: e1 00 80 d2 ; movz x1, #7",
      "001c: c0 03 5f d6 ; ret",
      "",
    ].join("\n"),
  );
  const loopArgRes = runCli(["lint", "--target", "linux-aarch64", "--file", loopArgClobber]);
  assert.equal(loopArgRes.status, 1, loopArgRes.stdout + loopArgRes.stderr);
  assert.equal(parseJsonOut(loopArgRes.stdout).code, "call-clobbered-reg");
  assert.match(String(parseJsonOut(loopArgRes.stdout).message), /loop-carried x1/);

  // Negative 5: labeled internal block after early ret still belongs to caller, so live x9 use is caught.
  const earlyRetInternalBlock = writeTemp(
    dir,
    "early-ret-internal.hex",
    [
      "; caller:",
      "0000: fd 7b bf a9 ; stp x29, x30, [sp, #-16]!",
      "0004: 89 00 80 d2 ; movz x9, #4",
      "0008: 07 00 00 94 ; bl helper",
      "000c: 60 00 00 b4 ; cbz x0, slow_path",
      "0010: fd 7b c1 a8 ; ldp x29, x30, [sp], #16",
      "0014: c0 03 5f d6 ; ret",
      "; slow_path:",
      "0018: 00 00 09 8b ; add x0, x0, x9",
      "001c: fd 7b c1 a8 ; ldp x29, x30, [sp], #16",
      "0020: c0 03 5f d6 ; ret",
      "; helper:",
      "0024: e9 03 80 d2 ; movz x9, #31",
      "0028: c0 03 5f d6 ; ret",
      "",
    ].join("\n"),
  );
  const earlyRetRes = runCli(["lint", "--target", "linux-aarch64", "--file", earlyRetInternalBlock]);
  assert.equal(earlyRetRes.status, 1, earlyRetRes.stdout + earlyRetRes.stderr);
  assert.equal(parseJsonOut(earlyRetRes.stdout).code, "call-clobbered-reg");
  assert.match(String(parseJsonOut(earlyRetRes.stdout).message), /bl helper clobbers caller-saved x9/);

  // Negative 6: saving and reloading only 32-bit w19 does not preserve 64-bit x19.
  const narrowW19Save = writeTemp(
    dir,
    "narrow-w19-save.hex",
    [
      "; caller:",
      "0000: f3 7b bf a9 ; stp x19, x30, [sp, #-16]!",
      "0004: 93 00 80 d2 ; movz x19, #4",
      "; loop:",
      "0008: 05 00 00 94 ; bl helper",
      "000c: 73 06 00 f1 ; subs x19, x19, #1",
      "0010: c1 ff ff 54 ; b.ne loop",
      "0014: f3 7b c1 a8 ; ldp x19, x30, [sp], #16",
      "0018: c0 03 5f d6 ; ret",
      "; helper:",
      "001c: ff 43 00 d1 ; sub sp, sp, #16",
      "0020: f3 03 00 b9 ; str w19, [sp]",
      "0024: 33 01 80 d2 ; movz x19, #9",
      "0028: f3 03 40 b9 ; ldr w19, [sp]",
      "002c: ff 43 00 91 ; add sp, sp, #16",
      "0030: c0 03 5f d6 ; ret",
      "",
    ].join("\n"),
  );
  const narrowRes = runCli(["lint", "--target", "linux-aarch64", "--file", narrowW19Save]);
  assert.equal(narrowRes.status, 1, narrowRes.stdout + narrowRes.stderr);
  assert.equal(parseJsonOut(narrowRes.stdout).code, "call-clobbered-reg");
  assert.match(String(parseJsonOut(narrowRes.stdout).message), /callee-saved x19/);

  // Negative 7: routine with both restoring ret and tail call to distinct clobbering leaf propagates tail clobber.
  const tailPathClobber = writeTemp(
    dir,
    "tail-path-clobber.hex",
    [
      "; caller:",
      "0000: f3 7b bf a9 ; stp x19, x30, [sp, #-16]!",
      "0004: 93 00 80 d2 ; movz x19, #4",
      "; loop:",
      "0008: 07 00 00 94 ; bl mid",
      "000c: 73 06 00 f1 ; subs x19, x19, #1",
      "0010: c1 ff ff 54 ; b.ne loop",
      "0014: f3 7b c1 a8 ; ldp x19, x30, [sp], #16",
      "0018: c0 03 5f d6 ; ret",
      "; leaf:",
      "001c: 33 01 80 d2 ; movz x19, #9",
      "0020: c0 03 5f d6 ; ret",
      "; mid:",
      "0024: f3 7b bf a9 ; stp x19, x30, [sp, #-16]!",
      "0028: 80 00 00 b4 ; cbz x0, fast_tail",
      "002c: 33 01 80 d2 ; movz x19, #9",
      "0030: f3 7b c1 a8 ; ldp x19, x30, [sp], #16",
      "0034: c0 03 5f d6 ; ret",
      "; fast_tail:",
      "0038: f3 7b c1 a8 ; ldp x19, x30, [sp], #16",
      "003c: f8 ff ff 17 ; b leaf",
      "",
    ].join("\n"),
  );
  const tailPathRes = runCli(["lint", "--target", "linux-aarch64", "--file", tailPathClobber]);
  assert.equal(tailPathRes.status, 1, tailPathRes.stdout + tailPathRes.stderr);
  assert.equal(parseJsonOut(tailPathRes.stdout).code, "call-clobbered-reg");
  assert.match(String(parseJsonOut(tailPathRes.stdout).message), /bl mid clobbers callee-saved x19/);
});

test("zero lint --target linux-aarch64 handles large many-call inputs in linear time and enforces analysis work budget", () => {
  const dir = makeScratch("zl-arm64-clobber-budget-");

  const leWord = (word: number): string => {
    const b0 = (word & 0xff).toString(16).padStart(2, "0");
    const b1 = ((word >>> 8) & 0xff).toString(16).padStart(2, "0");
    const b2 = ((word >>> 16) & 0xff).toString(16).padStart(2, "0");
    const b3 = ((word >>> 24) & 0xff).toString(16).padStart(2, "0");
    return `${b0} ${b1} ${b2} ${b3}`;
  };

  // Build a routine with 1,500 `bl <huge_label>` calls inside a loop to verify both linear time
  // and bounded diagnostic output size (label truncation + per-routine finding cap + summary count).
  const numCalls = 1500;
  const hugeLabel = "helper_" + "x".repeat(4096);
  const helperOffset = (2 + numCalls + 4) * 4;
  const lines: string[] = [
    "; caller:",
    `0000: fd 7b bf a9 ; stp x29, x30, [sp, #-16]!`,
    `0004: 89 00 80 d2 ; movz x9, #4`,
    "; loop:",
  ];
  for (let i = 0; i < numCalls; i++) {
    const pc = (2 + i) * 4;
    const relWords = (helperOffset - pc) >> 2;
    const blWord = (0x94000000 | (relWords & 0x03ffffff)) >>> 0;
    lines.push(`${pc.toString(16).padStart(4, "0")}: ${leWord(blWord)} ; bl ${hugeLabel}`);
  }
  const subsPc = (2 + numCalls) * 4;
  const bnePc = subsPc + 4;
  const backWords = (8 - bnePc) >> 2;
  const bneWord = (0x54000001 | ((backWords & 0x7ffff) << 5)) >>> 0;
  lines.push(`${subsPc.toString(16).padStart(4, "0")}: 29 05 00 f1 ; subs x9, x9, #1`);
  lines.push(`${bnePc.toString(16).padStart(4, "0")}: ${leWord(bneWord)} ; b.ne loop`);
  lines.push(`${(bnePc + 4).toString(16).padStart(4, "0")}: fd 7b c1 a8 ; ldp x29, x30, [sp], #16`);
  lines.push(`${(bnePc + 8).toString(16).padStart(4, "0")}: c0 03 5f d6 ; ret`);
  lines.push(`; ${hugeLabel}:`);
  lines.push(`${helperOffset.toString(16).padStart(4, "0")}: e9 03 80 d2 ; movz x9, #31`);
  lines.push(`${(helperOffset + 4).toString(16).padStart(4, "0")}: c0 03 5f d6 ; ret`);
  lines.push("");

  const largeText = lines.join("\n");
  const largePath = writeTemp(dir, "many-calls.hex", largeText);
  const parsed = parseHexWithMap(largeText, largePath);
  assert.equal(parsed.ok, true);
  if (!parsed.ok) return;

  // Under default budget: linear-time worklist + single Tarjan SCC finishes quickly, truncates labels,
  // caps per-routine diagnostics with an omitted-count summary, and keeps serialized output small.
  const t0 = Date.now();
  const res = lintArm64Source(parsed.map, null);
  const elapsedMs = Date.now() - t0;
  assert.equal(res.ok, true);
  if (!res.ok) return;
  assert.ok(elapsedMs < 3000, `many-call lint took ${String(elapsedMs)}ms; expected linear-time completion`);
  assert.equal(res.report.problems.length, MAX_CALL_CLOBBER_FINDINGS_PER_ROUTINE);
  assert.equal(res.report.problems[0]!.code, "call-clobbered-reg");
  assert.equal(res.report.problems[0]!.message.includes(hugeLabel), false);
  assert.ok(
    res.report.problems[0]!.message.includes(hugeLabel.slice(0, MAX_CALL_CLOBBER_LABEL_CHARS - 3) + "..."),
  );
  const capSummary = res.report.advisories.find((a) => a.code === "call-clobber-findings-capped");
  assert.ok(capSummary !== undefined, "expected call-clobber-findings-capped summary advisory");
  assert.match(capSummary.message, new RegExp(`omitted ${String(numCalls - MAX_CALL_CLOBBER_FINDINGS_PER_ROUTINE)} additional`));
  const serializedBytes = JSON.stringify(res.report).length;
  assert.ok(serializedBytes < 32_768, `serialized report grew to ${String(serializedBytes)} bytes`);
  assert.equal(
    res.report.advisories.some((a) => a.code === "analysis-budget-exceeded"),
    false,
  );

  // Exceeding the work budget stops cleanly and emits a clear 'analysis budget exceeded' warning.
  const budgeted = lintArm64Source(parsed.map, null, 200);
  assert.equal(budgeted.ok, true);
  if (!budgeted.ok) return;
  const budgetWarn = budgeted.report.advisories.find((a) => a.code === "analysis-budget-exceeded");
  assert.ok(budgetWarn !== undefined, "expected analysis-budget-exceeded advisory");
  assert.match(budgetWarn.message, /analysis budget exceeded/);
});

/* ---- 7. Comment immediate and memory-offset disagreement checks ---- */

test("zero lint --target linux-aarch64 catches truncated add immediates and ldr q offset mismatches", () => {
  const dir = makeScratch("zl-arm64-imm-lint-");

  // Positive: matching immediates, lsl #12, scaled ldr q, unscaled ldur q, pre/post-index, movz/movk.
  const validPath = writeTemp(
    dir,
    "valid-imm.hex",
    [
      "0000: 00 40 00 91 ; add x0, x0, #16",
      "0004: 00 04 40 91 ; add x0, x0, #1, lsl #12",
      "0008: 00 04 c0 3d ; ldr q0, [x0, #16]",
      "000c: 00 80 c0 3c ; ldur q0, [x0, #8]",
      "0010: fd 7b bf a9 ; stp x29, x30, [sp, #-16]!",
      "0014: fd 7b c1 a8 ; ldp x29, x30, [sp], #16",
      "0018: 21 00 a0 d2 ; movz x1, #1, lsl #16",
      "001c: 41 00 a0 f2 ; movk x1, #2, lsl #16",
      "0020: c0 03 5f d6 ; ret",
      "",
    ].join("\n"),
  );
  const validRes = runCli(["lint", "--target", "linux-aarch64", "--file", validPath]);
  assert.equal(validRes.status, 0, validRes.stdout + validRes.stderr);
  assert.equal(parseJsonOut(validRes.stdout).code, "lint-clean");

  // Negative 1: add immediate >4095 silently truncated to imm & 0xfff (#4112 -> #16).
  const truncAddPath = writeTemp(
    dir,
    "trunc-add.hex",
    [
      "0000: 00 40 00 91 ; add x0, x0, #4112",
      "0004: c0 03 5f d6 ; ret",
      "",
    ].join("\n"),
  );
  const truncAddRes = runCli(["lint", "--target", "linux-aarch64", "--file", truncAddPath]);
  assert.equal(truncAddRes.status, 1, truncAddRes.stdout + truncAddRes.stderr);
  const truncAddBody = parseJsonOut(truncAddRes.stdout);
  assert.equal(truncAddBody.code, "comment-disagreement");
  assert.match(String(truncAddBody.message), /#4112.*#16/);

  // Negative 2: add immediate #4096 overflowing into sh bit (encodes #0, lsl #12).
  const shOverflowPath = writeTemp(
    dir,
    "sh-overflow.hex",
    [
      "0000: 00 00 40 91 ; add x0, x0, #4096",
      "0004: c0 03 5f d6 ; ret",
      "",
    ].join("\n"),
  );
  const shOverflowRes = runCli(["lint", "--target", "linux-aarch64", "--file", shOverflowPath]);
  assert.equal(shOverflowRes.status, 1, shOverflowRes.stdout + shOverflowRes.stderr);
  const shOverflowBody = parseJsonOut(shOverflowRes.stdout);
  assert.equal(shOverflowBody.code, "comment-disagreement");
  assert.match(String(shOverflowBody.message), /#4096.*#0/);

  // Negative 3: ldr q non-multiple-of-16 offset truncated (8 >> 4 = 0) or unscaled (8 << 10 -> #128).
  const ldrQTruncPath = writeTemp(
    dir,
    "ldr-q-trunc.hex",
    [
      "0000: 00 00 c0 3d ; ldr q0, [x0, #8]",
      "0004: 00 20 c0 3d ; ldr q0, [x0, #8]",
      "0008: c0 03 5f d6 ; ret",
      "",
    ].join("\n"),
  );
  const ldrQTruncRes = runCli(["lint", "--target", "linux-aarch64", "--file", ldrQTruncPath]);
  assert.equal(ldrQTruncRes.status, 1, ldrQTruncRes.stdout + ldrQTruncRes.stderr);
  const ldrQBody = parseJsonOut(ldrQTruncRes.stdout);
  assert.equal(ldrQBody.code, "comment-disagreement");
  const problems = ldrQBody.problems as { message: string }[];
  assert.equal(problems.length, 2);
  assert.match(problems[0]!.message, /#8.*#0/);
  assert.match(problems[1]!.message, /#8.*#128/);

  // Negative 4: movk shift disagreement.
  const movkBadPath = writeTemp(
    dir,
    "movk-bad.hex",
    [
      "0000: 41 00 a0 f2 ; movk x1, #2, lsl #32",
      "0004: c0 03 5f d6 ; ret",
      "",
    ].join("\n"),
  );
  const movkBadRes = runCli(["lint", "--target", "linux-aarch64", "--file", movkBadPath]);
  assert.equal(movkBadRes.status, 1, movkBadRes.stdout + movkBadRes.stderr);
  assert.equal(parseJsonOut(movkBadRes.stdout).code, "comment-disagreement");

  // Negative 5: in-bracket offset #0 comment on post-indexed ldp [sp], #16 is flagged.
  const postIdxMismatch = writeTemp(
    dir,
    "post-idx-mismatch.hex",
    [
      "0000: fd 7b c1 a8 ; ldp x29, x30, [sp, #0]",
      "0004: c0 03 5f d6 ; ret",
      "",
    ].join("\n"),
  );
  const postIdxRes = runCli(["lint", "--target", "linux-aarch64", "--file", postIdxMismatch]);
  assert.equal(postIdxRes.status, 1, postIdxRes.stdout + postIdxRes.stderr);
  assert.equal(parseJsonOut(postIdxRes.stdout).code, "comment-disagreement");
  assert.match(String(parseJsonOut(postIdxRes.stdout).message), /post-indexed/);

  // Positive: immediate expressions in immediates, shifts, and post-index offsets do not trigger false comment-disagreement.
  const exprComment = writeTemp(
    dir,
    "expr-comment.hex",
    [
      "0000: 00 40 00 91 ; add x0, x0, #8+8",
      "0004: 00 04 c0 3d ; ldr q0, [x0, #8 + 8]",
      "0008: 00 04 40 91 ; add x0, x0, #1, lsl #6+6",
      "000c: fd 7b c1 a8 ; ldp x29, x30, [sp], #8+8",
      "0010: c0 03 5f d6 ; ret",
      "",
    ].join("\n"),
  );
  const exprRes = runCli(["lint", "--target", "linux-aarch64", "--file", exprComment]);
  assert.equal(exprRes.status, 0, exprRes.stdout + exprRes.stderr);
  assert.equal(parseJsonOut(exprRes.stdout).code, "lint-clean");

  // Negative 6: missing or spurious pre-index writeback marker (!) is flagged.
  const preIdxMismatch = writeTemp(
    dir,
    "pre-idx-mismatch.hex",
    [
      "0000: fd 7b bf a9 ; stp x29, x30, [sp, #-16]",
      "0004: 00 04 c0 3d ; ldr q0, [x0, #16]!",
      "0008: c0 03 5f d6 ; ret",
      "",
    ].join("\n"),
  );
  const preIdxRes = runCli(["lint", "--target", "linux-aarch64", "--file", preIdxMismatch]);
  assert.equal(preIdxRes.status, 1, preIdxRes.stdout + preIdxRes.stderr);
  const preIdxBody = parseJsonOut(preIdxRes.stdout);
  assert.equal(preIdxBody.code, "comment-disagreement");
  assert.equal((preIdxBody.problems as unknown[]).length, 2);

  // DoS regression: ~100 KB malformed immediate/shift comment finishes in linear time without backtracking.
  const hugeCommentText = [
    `0000: 00 40 00 91 ; add x0, x0, #${"0".repeat(100_000)} + 1, lsl #${" ".repeat(10_000)}12`,
    `0004: 00 04 c0 3d ; ldr q0, [x0, #${"9".repeat(100_000)}!]`,
    "0008: c0 03 5f d6 ; ret",
    "",
  ].join("\n");
  const hugePath = writeTemp(dir, "huge-malformed-imm.hex", hugeCommentText);
  const hugeParsed = parseHexWithMap(hugeCommentText, hugePath);
  assert.equal(hugeParsed.ok, true);
  if (!hugeParsed.ok) return;
  const t0 = Date.now();
  const hugeRes = lintArm64Source(hugeParsed.map, null);
  const elapsedMs = Date.now() - t0;
  assert.equal(hugeRes.ok, true);
  assert.ok(elapsedMs < 1000, `100 KB malformed immediate comment took ${String(elapsedMs)}ms; expected fast linear completion`);
});

test("zero lint --target linux-aarch64 preserves callee-saved stp/ldp across noreturn tail exits, shrink-wrapped prologues, and out-of-line cold continuations", () => {
  const dir = makeScratch("zl-arm64-clobber-preserved-");

  // Positive 1: callee saves/restores x19/x20 on returning path and branches to a noreturn exit (`b sys_exit`) on error.
  const noreturnTail = writeTemp(
    dir,
    "noreturn-tail.hex",
    [
      "; caller:",
      "0000: fd 7b be a9 ; stp x29, x30, [sp, #-32]!",
      "0004: f3 53 01 a9 ; stp x19, x20, [sp, #16]",
      "0008: 93 00 80 d2 ; movz x19, #4",
      "000c: 07 00 00 94 ; bl alloc_helper",
      "0010: e0 03 13 aa ; mov x0, x19",
      "0014: f3 53 41 a9 ; ldp x19, x20, [sp, #16]",
      "0018: fd 7b c2 a8 ; ldp x29, x30, [sp], #32",
      "001c: c0 03 5f d6 ; ret",
      "; sys_exit:",
      "0020: a8 0b 80 d2 ; movz x8, #93",
      "0024: 01 00 00 d4 ; svc #0",
      "; alloc_helper:",
      "0028: fd 7b be a9 ; stp x29, x30, [sp, #-32]!",
      "002c: f3 53 01 a9 ; stp x19, x20, [sp, #16]",
      "0030: 33 01 80 d2 ; movz x19, #9",
      "0034: 80 00 00 b4 ; cbz x0, ah_oom",
      "0038: f3 53 41 a9 ; ldp x19, x20, [sp, #16]",
      "003c: fd 7b c2 a8 ; ldp x29, x30, [sp], #32",
      "0040: c0 03 5f d6 ; ret",
      "; ah_oom:",
      "0044: f7 ff ff 17 ; b sys_exit",
      "",
    ].join("\n"),
  );
  const noreturnRes = runCli(["lint", "--target", "linux-aarch64", "--file", noreturnTail]);
  assert.equal(noreturnRes.status, 0, noreturnRes.stdout + noreturnRes.stderr);
  assert.equal(parseJsonOut(noreturnRes.stdout).code, "lint-clean");

  // Positive 2: shrink-wrapped callee returns early without touching x19/x20, and saves/restores x19/x20 in slow path.
  const shrinkWrapped = writeTemp(
    dir,
    "shrink-wrapped.hex",
    [
      "; caller:",
      "0000: fd 7b be a9 ; stp x29, x30, [sp, #-32]!",
      "0004: f3 53 01 a9 ; stp x19, x20, [sp, #16]",
      "0008: 93 00 80 d2 ; movz x19, #4",
      "000c: 05 00 00 94 ; bl fast_or_slow",
      "0010: e0 03 13 aa ; mov x0, x19",
      "0014: f3 53 41 a9 ; ldp x19, x20, [sp, #16]",
      "0018: fd 7b c2 a8 ; ldp x29, x30, [sp], #32",
      "001c: c0 03 5f d6 ; ret",
      "; fast_or_slow:",
      "0020: 60 00 00 b5 ; cbnz x0, slow_path",
      "0024: 00 00 80 d2 ; movz x0, #0",
      "0028: c0 03 5f d6 ; ret",
      "; slow_path:",
      "002c: fd 7b be a9 ; stp x29, x30, [sp, #-32]!",
      "0030: f3 53 01 a9 ; stp x19, x20, [sp, #16]",
      "0034: 33 01 80 d2 ; movz x19, #9",
      "0038: e0 03 13 aa ; mov x0, x19",
      "003c: f3 53 41 a9 ; ldp x19, x20, [sp, #16]",
      "0040: fd 7b c2 a8 ; ldp x29, x30, [sp], #32",
      "0044: c0 03 5f d6 ; ret",
      "",
    ].join("\n"),
  );
  const shrinkRes = runCli(["lint", "--target", "linux-aarch64", "--file", shrinkWrapped]);
  assert.equal(shrinkRes.status, 0, shrinkRes.stdout + shrinkRes.stderr);
  assert.equal(parseJsonOut(shrinkRes.stdout).code, "lint-clean");

  // Positive 3: callee branches out-of-line across a data span into a cold block that jumps back to its restoring epilogue.
  const outOfLine = writeTemp(
    dir,
    "out-of-line-cold.hex",
    [
      "; caller:",
      "0000: fd 7b be a9 ; stp x29, x30, [sp, #-32]!",
      "0004: f3 53 01 a9 ; stp x19, x20, [sp, #16]",
      "0008: 93 00 80 d2 ; movz x19, #4",
      "000c: 05 00 00 94 ; bl split_helper",
      "0010: e0 03 13 aa ; mov x0, x19",
      "0014: f3 53 41 a9 ; ldp x19, x20, [sp, #16]",
      "0018: fd 7b c2 a8 ; ldp x29, x30, [sp], #32",
      "001c: c0 03 5f d6 ; ret",
      "; split_helper:",
      "0020: fd 7b be a9 ; stp x29, x30, [sp, #-32]!",
      "0024: f3 53 01 a9 ; stp x19, x20, [sp, #16]",
      "0028: 07 00 00 14 ; b cold_body",
      "; sh_done:",
      "002c: f3 53 41 a9 ; ldp x19, x20, [sp, #16]",
      "0030: fd 7b c2 a8 ; ldp x29, x30, [sp], #32",
      "0034: c0 03 5f d6 ; ret",
      "; data:",
      "0038: 00 00 20 d4 00 00 20 d4 00 00 20 d4",
      "; code:",
      "; cold_body:",
      "0044: 33 01 80 d2 ; movz x19, #9",
      "0048: f9 ff ff 17 ; b sh_done",
      "",
    ].join("\n"),
  );
  const oolRes = runCli(["lint", "--target", "linux-aarch64", "--file", outOfLine]);
  assert.equal(oolRes.status, 0, oolRes.stdout + oolRes.stderr);
  assert.equal(parseJsonOut(oolRes.stdout).code, "lint-clean");

  // Negative: modifying x19 before saving it in a shrink-wrapped slow path still reports call-clobbered-reg.
  const dirtyBeforeSave = writeTemp(
    dir,
    "dirty-before-save.hex",
    [
      "; caller:",
      "0000: fd 7b be a9 ; stp x29, x30, [sp, #-32]!",
      "0004: f3 53 01 a9 ; stp x19, x20, [sp, #16]",
      "0008: 93 00 80 d2 ; movz x19, #4",
      "000c: 05 00 00 94 ; bl bad_helper",
      "0010: e0 03 13 aa ; mov x0, x19",
      "0014: f3 53 41 a9 ; ldp x19, x20, [sp, #16]",
      "0018: fd 7b c2 a8 ; ldp x29, x30, [sp], #32",
      "001c: c0 03 5f d6 ; ret",
      "; bad_helper:",
      "0020: 33 01 80 d2 ; movz x19, #9",
      "0024: fd 7b be a9 ; stp x29, x30, [sp, #-32]!",
      "0028: f3 53 01 a9 ; stp x19, x20, [sp, #16]",
      "002c: f3 53 41 a9 ; ldp x19, x20, [sp, #16]",
      "0030: fd 7b c2 a8 ; ldp x29, x30, [sp], #32",
      "0034: c0 03 5f d6 ; ret",
      "",
    ].join("\n"),
  );
  const dirtyRes = runCli(["lint", "--target", "linux-aarch64", "--file", dirtyBeforeSave]);
  assert.equal(dirtyRes.status, 1, dirtyRes.stdout + dirtyRes.stderr);
  assert.equal(parseJsonOut(dirtyRes.stdout).code, "call-clobbered-reg");
  assert.match(String(parseJsonOut(dirtyRes.stdout).message), /bl bad_helper clobbers callee-saved x19/);

  // Negative: separately exported routine with no in-file callers is still checked for bl clobbers.
  const exportedUncalled = writeTemp(
    dir,
    "exported-uncalled.hex",
    [
      "; first_export:",
      "0000: 00 00 80 d2 ; movz x0, #0",
      "0004: c0 03 5f d6 ; ret",
      "; helper:",
      "0008: 29 01 80 d2 ; movz x9, #9",
      "000c: c0 03 5f d6 ; ret",
      "; second_export:",
      "0010: fd 7b bf a9 ; stp x29, x30, [sp, #-16]!",
      "0014: 29 00 80 d2 ; movz x9, #1",
      "0018: fc ff ff 97 ; bl helper",
      "001c: e0 03 09 aa ; mov x0, x9",
      "0020: fd 7b c1 a8 ; ldp x29, x30, [sp], #16",
      "0024: c0 03 5f d6 ; ret",
      "",
    ].join("\n"),
  );
  const expRes = runCli(["lint", "--target", "linux-aarch64", "--file", exportedUncalled]);
  assert.equal(expRes.status, 1, expRes.stdout + expRes.stderr);
  assert.equal(parseJsonOut(expRes.stdout).code, "call-clobbered-reg");
  assert.match(String(parseJsonOut(expRes.stdout).message), /bl helper clobbers caller-saved x9/);

  // Negative: callee ending in an indirect tail jump (`br x16`) is treated as returning, so clobbers are flagged.
  const indirectTail = writeTemp(
    dir,
    "indirect-tail-br.hex",
    [
      "; caller:",
      "0000: fd 7b be a9 ; stp x29, x30, [sp, #-32]!",
      "0004: f3 53 01 a9 ; stp x19, x20, [sp, #16]",
      "0008: 93 00 80 d2 ; movz x19, #4",
      "000c: 05 00 00 94 ; bl tail_br_callee",
      "0010: e0 03 13 aa ; mov x0, x19",
      "0014: f3 53 41 a9 ; ldp x19, x20, [sp, #16]",
      "0018: fd 7b c2 a8 ; ldp x29, x30, [sp], #32",
      "001c: c0 03 5f d6 ; ret",
      "; tail_br_callee:",
      "0020: 33 01 80 d2 ; movz x19, #9",
      "0024: 00 02 1f d6 ; br x16",
      "",
    ].join("\n"),
  );
  const brRes = runCli(["lint", "--target", "linux-aarch64", "--file", indirectTail]);
  assert.equal(brRes.status, 1, brRes.stdout + brRes.stderr);
  assert.equal(parseJsonOut(brRes.stdout).code, "call-clobbered-reg");
  assert.match(String(parseJsonOut(brRes.stdout).message), /bl tail_br_callee clobbers callee-saved x19/);

  // Negative: branching directly to `svc #0` bypasses the preceding `movz x8, #93`, so the syscall can return and clobbers must be reported.
  const bypassedMovzSvc = writeTemp(
    dir,
    "bypassed-movz-svc.hex",
    [
      "; caller:",
      "0000: fd 7b be a9 ; stp x29, x30, [sp, #-32]!",
      "0004: f3 53 01 a9 ; stp x19, x20, [sp, #16]",
      "0008: 93 00 80 d2 ; movz x19, #4",
      "000c: 05 00 00 94 ; bl sneaky_svc",
      "0010: e0 03 13 aa ; mov x0, x19",
      "0014: f3 53 41 a9 ; ldp x19, x20, [sp, #16]",
      "0018: fd 7b c2 a8 ; ldp x29, x30, [sp], #32",
      "001c: c0 03 5f d6 ; ret",
      "; sneaky_svc:",
      "0020: 33 01 80 d2 ; movz x19, #9",
      "0024: 08 08 80 d2 ; movz x8, #64",
      "0028: 02 00 00 14 ; b do_svc",
      "002c: a8 0b 80 d2 ; movz x8, #93",
      "; do_svc:",
      "0030: 01 00 00 d4 ; svc #0",
      "0034: c0 03 5f d6 ; ret",
      "",
    ].join("\n"),
  );
  const bypassRes = runCli(["lint", "--target", "linux-aarch64", "--file", bypassedMovzSvc]);
  assert.equal(bypassRes.status, 1, bypassRes.stdout + bypassRes.stderr);
  assert.equal(parseJsonOut(bypassRes.stdout).code, "call-clobbered-reg");
  assert.match(String(parseJsonOut(bypassRes.stdout).message), /bl sneaky_svc clobbers callee-saved x19/);
});
