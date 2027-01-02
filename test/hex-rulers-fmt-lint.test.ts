import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { AARCH64_ARCH, X86_64_ARCH } from "../src/arch/descriptor.ts";
import { checkArm64Offsets, formatArm64Source, lintArm64Source } from "../src/arm64/hex-tools.ts";
import { formatSource } from "../src/fmt/format.ts";
import { lintSource } from "../src/lint/lint.ts";
import { checkOffsets } from "../src/lint/offsets.ts";
import { parseHexInput, parseHexSource, parseLineByteColumns } from "../src/verify/parse-hex.ts";
import { packHexWithGaps, parseHexWithGaps, parseHexWithMap, wordOrderOfLine } from "../src/verify/source-map.ts";
import { checkSourceTargets, readSourceTargets } from "../src/verify/source-targets.ts";
import { decodeArm64Leaf } from "../src/verify/decode-arm64.ts";
import { decodeLeaf } from "../src/verify/decode-x64.ts";
import { runCli } from "./harness.ts";

function withTempDir(fn: (dir: string) => void): void {
  const dir = mkdtempSync(join(tmpdir(), "zerolang-hex-tools-"));
  try {
    fn(dir);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

// ============================================================================
// 1. 64-bit address rulers (`parse-hex`, `source-map`, `fmt`, `lint`, `offsets`)
// ============================================================================

test("64-bit address rulers parse cleanly up to 16 hex digits within Number.MAX_SAFE_INTEGER", () => {
  const cases: readonly { readonly text: string; readonly expectedRuler: number }[] = [
    { text: "0x40000000: 31 c0\n", expectedRuler: 0x40000000 },
    { text: "0x100004000: 31 c0\n", expectedRuler: 0x100004000 },
    { text: "0000000100004000: 31 c0\n", expectedRuler: 0x100004000 },
    { text: "0x0000000100004000: 31 c0\n", expectedRuler: 0x100004000 },
    { text: "00007fff12345000: 31 c0\n", expectedRuler: 0x00007fff12345000 },
    { text: "001fffffffffffff: 31 c0\n", expectedRuler: Number.MAX_SAFE_INTEGER },
  ];

  for (const tc of cases) {
    const src = parseHexSource(tc.text);
    assert.equal(src.ok, true, tc.text + (src.ok ? "" : ": " + src.error.message));
    if (src.ok) {
      assert.deepEqual(src.source.bytes, [0x31, 0xc0]);
      assert.equal(src.source.parsedLines[0]?.rulerOffset, tc.expectedRuler);
    }
    const cols = parseLineByteColumns(tc.text.trimEnd(), "bytes");
    assert.notEqual(cols, null, tc.text);
    assert.equal(cols?.length, 2);
  }
});

test("negative: rulers past 16 hex digits, past MAX_SAFE_INTEGER, or exceeding MAX_GAP_FILL fail closed", () => {
  const badRulers: readonly string[] = [
    "00000000000000000: 31 c0\n", // 17 hex digits
    "0020000000000000: 31 c0\n", // 2^53 (> MAX_SAFE_INTEGER)
    "ffffffff80000000: 31 c0\n", // > MAX_SAFE_INTEGER
    "ffffffffffffffff: 31 c0\n", // 2^64 - 1 (> MAX_SAFE_INTEGER)
  ];
  for (const text of badRulers) {
    const res = parseHexSource(text);
    assert.equal(res.ok, false, `must refuse ${text.trim()}`);
    if (!res.ok) {
      assert.equal(res.error.code, "bad-offset", text.trim());
    }
    assert.equal(parseLineByteColumns(text.trimEnd(), "bytes"), null, `parseLineByteColumns must refuse ${text.trim()}`);
  }

  // Safety limit preserved: gapped packing still refuses sparse 64-bit ruler gaps above MAX_GAP_FILL.
  const sparse = packHexWithGaps("0x100004000: 90\n");
  assert.equal(sparse.ok, false);
  if (!sparse.ok) {
    assert.equal(sparse.error.code, "ruler-gap");
  }
});

test("64-bit rulers round-trip through fmt, lint-offsets, lint, and verify-leaf on x86-64 and AArch64", () => {
  const x64 = [
    "0x100004000: 31 c0 ; xor eax, eax",
    "0x100004002: 74 02 ; jz 0x100004006",
    "0x100004004: 90 90 ; nop",
    "0x100004006: c3    ; ret",
    "",
  ].join("\n");
  const x64Map = parseHexWithMap(x64, "x64-64bit.hex");
  assert.equal(x64Map.ok, true);
  if (x64Map.ok) {
    const fmt = formatSource(x64Map.map, x64);
    assert.equal(fmt.ok, true, fmt.ok ? "" : fmt.message);
    if (fmt.ok) {
      assert.equal(fmt.report.ruler_base, 0x100004000);
      assert.match(fmt.text, /^100004000: 31 c0/m);
    }
    const off = checkOffsets(x64Map.map, null);
    assert.deepEqual(off.problems, []);
    assert.equal(off.base, 0x100004000);
    const lnt = lintSource(x64Map.map, null);
    assert.equal(lnt.ok, true);
    if (lnt.ok) assert.deepEqual(lnt.report.problems, []);
  }

  const arm64 = [
    "; word-order: le32",
    "0000000100004000: 52800000 ; mov w0, #0",
    "0000000100004004: 34000040 ; cbz w0, 0x10000400c",
    "0000000100004008: d503201f ; nop",
    "000000010000400c: d65f03c0 ; ret",
    "",
  ].join("\n");
  const armMap = parseHexWithMap(arm64, "arm64-64bit.hex");
  assert.equal(armMap.ok, true);
  if (armMap.ok) {
    const fmt = formatArm64Source(armMap.map, arm64);
    assert.equal(fmt.ok, true, fmt.ok ? "" : fmt.message);
    if (fmt.ok) {
      assert.equal(fmt.report.ruler_base, 0x100004000);
      assert.match(fmt.text, /^100004000: 52800000/m);
    }
    const off = checkArm64Offsets(armMap.map, null);
    assert.deepEqual(off.problems, []);
    const lnt = lintArm64Source(armMap.map, null);
    assert.equal(lnt.ok, true);
    if (lnt.ok) assert.deepEqual(lnt.report.problems, []);
  }
});

// ============================================================================
// 2. Scoped `word-order` and `le16` / `le64`
// ============================================================================

test("scoped word-order with le16, le32, le64, and bytes parses and packs identically", () => {
  const doc = [
    "# word-order: le32",
    "0000: 04030201",
    "# word-order: le16",
    "0004: 0605 07",
    "# word-order: le64",
    "0008: 100f0e0d0c0b0a09",
    "# word-order: bytes",
    "0010: aa bb",
    "",
  ].join("\n");

  const expected = [
    0x01, 0x02, 0x03, 0x04,
    0x05, 0x06, 0x07, 0x00,
    0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10,
    0xaa, 0xbb,
  ];
  const gapped = parseHexWithGaps(doc, "scoped.hex");
  assert.equal(gapped.ok, true, gapped.ok ? "" : gapped.error.message);
  if (gapped.ok) {
    assert.deepEqual(gapped.map.bytes, expected);
    assert.equal(wordOrderOfLine(gapped.map, 2), "le32");
    assert.equal(wordOrderOfLine(gapped.map, 4), "le16");
    assert.equal(wordOrderOfLine(gapped.map, 6), "le64");
    assert.equal(wordOrderOfLine(gapped.map, 8), "bytes");
  }
  const packed = packHexWithGaps(doc);
  assert.equal(packed.ok, true);
  if (packed.ok) {
    assert.deepEqual(Array.from(packed.buffer), expected);
  }
  assert.deepEqual(parseLineByteColumns("0004: 0605", "le16"), [8, 6]);
  assert.deepEqual(parseLineByteColumns("0008: 100f0e0d0c0b0a09", "le64"), [20, 18, 16, 14, 12, 10, 8, 6]);
});

test("negative: wrong token width in le16/le64 or invalid word-order anywhere fails closed", () => {
  const bad1 = parseHexInput("# word-order: le16\n0000: 11223344\n");
  assert.equal(bad1.ok, false);
  if (!bad1.ok) assert.equal(bad1.error.code, "bad-word");

  const bad2 = parseHexInput("# word-order: le64\n0000: 11223344\n");
  assert.equal(bad2.ok, false);
  if (!bad2.ok) assert.equal(bad2.error.code, "bad-word");

  const bad3 = parseHexInput("# word-order: le32\n0000: 11223344\n# word-order: be64\n0004: 00\n");
  assert.equal(bad3.ok, false);
  if (!bad3.ok) {
    assert.equal(bad3.error.code, "bad-word-order");
    assert.equal(bad3.error.line, 3);
  }
});

// ============================================================================
// 3. `source-targets` fixes (qualifiers, indirect, span markers, $-labels, 64-bit origin)
// ============================================================================

test("source-targets skips x86 qualifiers, indirect operands, data spans, byte-less comments, and supports $-labels and 64-bit origin", () => {
  const src = [
    "; call helper prose on byte-less comment line",
    "0x100004000: 31 c0       ; xor eax, eax ; clear return",
    "0x100004002: 74 04       ; jz short .L$done ; early exit",
    "0x100004004: eb 02       ; jmp near 0x100004008",
    "0x100004006: 90 90       ; nop",
    "0x100004008: c3          ; .L$done: ret",
    "; data: table 1",
    "0x100004009: 01 02       ; jmp fake_data_note",
    "; code:",
    "; data: table 2",
    "0x10000400b: 03 04       ; second data span must not duplicate label data",
    "",
  ].join("\n");

  const parsed = parseHexInput(src);
  assert.equal(parsed.ok, true, parsed.ok ? "" : parsed.error.message);
  if (!parsed.ok) return;
  const read = readSourceTargets(parsed.lines, X86_64_ARCH);
  assert.equal(read.ok, true, read.ok ? "" : read.problem.message);
  if (!read.ok) return;
  assert.equal(read.labels, 1);
  assert.equal(read.claims.length, 2);

  // Decode only the code portion (bytes 0..9) and verify source targets match.
  const decoded = decodeLeaf(parsed.bytes.slice(0, 9));
  assert.equal(decoded.ok, true);
  if (decoded.ok) {
    assert.equal(checkSourceTargets(read.claims, decoded.insns, null, X86_64_ARCH), null);
  }

  // Indirect `jmp rax` and `call qword [rdi]` must not fail with label-unknown.
  const indirect = parseHexInput("0000: ff e0 ; jmp rax\n0002: ff 17 ; call qword [rdi]\n");
  assert.equal(indirect.ok, true);
  if (indirect.ok) {
    const indRead = readSourceTargets(indirect.lines, X86_64_ARCH);
    assert.equal(indRead.ok, true, indRead.ok ? "" : indRead.problem.message);
    if (indRead.ok) assert.equal(indRead.claims.length, 0);
  }
});

test("negative: source-targets still fails closed on wrong short target, conditional register target, and drifted 64-bit target", () => {
  // Wrong target after `short` qualifier
  const badShort = parseHexInput("0000: 74 01 ; jz short done\n0002: 90\n0003: 90\n0004: c3 ; done: ret\n");
  assert.equal(badShort.ok, true);
  if (badShort.ok) {
    const read = readSourceTargets(badShort.lines, X86_64_ARCH);
    assert.equal(read.ok, true);
    const decoded = decodeLeaf(badShort.bytes);
    assert.equal(decoded.ok, true);
    if (read.ok && decoded.ok) {
      const prob = checkSourceTargets(read.claims, decoded.insns, null, X86_64_ARCH);
      assert.notEqual(prob, null);
      assert.equal(prob?.code, "branch-target-mismatch");
    }
  }

  // Conditional `jz rax` cannot be indirect -> must still fail closed with label-unknown
  const badCondReg = parseHexInput("0000: 74 00 ; jz rax\n0002: c3 ; ret\n");
  assert.equal(badCondReg.ok, true);
  if (badCondReg.ok) {
    const read = readSourceTargets(badCondReg.lines, X86_64_ARCH);
    assert.equal(read.ok, false);
    if (!read.ok) assert.equal(read.problem.code, "label-unknown");
  }

  // Drifted 64-bit ruler target on AArch64 -> must still fail closed with branch-target-mismatch
  const badArm = parseHexInput("; word-order: le32\n0x100004000: 14000001 ; b 0x100004008\n0x100004004: d503201f ; nop\n0x100004008: d65f03c0 ; ret\n");
  assert.equal(badArm.ok, true);
  if (badArm.ok) {
    const read = readSourceTargets(badArm.lines, AARCH64_ARCH);
    assert.equal(read.ok, true);
    const decoded = decodeArm64Leaf(badArm.bytes);
    assert.equal(decoded.ok, true);
    if (read.ok && decoded.ok) {
      const prob = checkSourceTargets(read.claims, decoded.insns, null, AARCH64_ARCH);
      assert.notEqual(prob, null);
      assert.equal(prob?.code, "branch-target-mismatch");
    }
  }

  // Overflowing numeric branch targets (> Number.MAX_SAFE_INTEGER or > 16 hex digits) must fail closed, never be silently skipped.
  for (const badTarget of ["0x0020000000000000", "0xffffffffffffffff", "00000000000000000"]) {
    const x64Over = parseHexInput(`0000: 74 00 ; jz ${badTarget}\n0002: c3 ; ret\n`);
    assert.equal(x64Over.ok, true);
    if (x64Over.ok) {
      const read = readSourceTargets(x64Over.lines, X86_64_ARCH);
      assert.equal(read.ok, false, `source-targets must refuse ${badTarget}`);
      if (!read.ok) {
        assert.equal(read.problem.code, "branch-target-mismatch");
        assert.equal(read.problem.intendedLabel, badTarget);
      }
    }
    const armOver = parseHexInput(`; word-order: le32\n0000: 14000001 ; b ${badTarget}\n0004: d65f03c0 ; ret\n`);
    assert.equal(armOver.ok, true);
    if (armOver.ok) {
      const read = readSourceTargets(armOver.lines, AARCH64_ARCH);
      assert.equal(read.ok, false, `arm64 source-targets must refuse ${badTarget}`);
      if (!read.ok) assert.equal(read.problem.code, "branch-target-mismatch");
    }
  }
});

// ============================================================================
// 4. `fmt` fixes (le32/le16/le64 preservation, --no-decode, --target wasm32)
// ============================================================================

test("fmt preserves le32, le16, le64, and scoped word-orders round-trip with zero byte change", () => {
  const x64Le32 = [
    "# word-order: le32",
    "0000: c390c031 ; xor eax, eax; nop; ret",
    "",
  ].join("\n");
  const parsed = parseHexWithMap(x64Le32, "x64-le32.hex");
  assert.equal(parsed.ok, true);
  if (parsed.ok) {
    const res = formatSource(parsed.map, x64Le32);
    assert.equal(res.ok, true, res.ok ? "" : res.message);
    if (res.ok) {
      assert.match(res.text, /^0000: c390c031 ; xor eax, eax; nop; ret$/m);
      const again = parseHexWithMap(res.text, "x64-le32.hex");
      assert.equal(again.ok, true);
      if (again.ok) assert.deepEqual(again.map.bytes, parsed.map.bytes);
    }
  }

  const scopedNoDecode = [
    "# word-order: le32",
    "0000: 04030201 ; word32",
    "# word-order: le16",
    "0004: 0605 ; word16",
    "# word-order: le64",
    "0006: 0e0d0c0b0a090807 ; word64",
    "# word-order: bytes",
    "000e: aa bb ; raw bytes",
    "",
  ].join("\n");
  const parsedScoped = parseHexWithMap(scopedNoDecode, "scoped.hex");
  assert.equal(parsedScoped.ok, true);
  if (parsedScoped.ok) {
    const res = formatSource(parsedScoped.map, scopedNoDecode, X86_64_ARCH, { noDecode: true });
    assert.equal(res.ok, true, res.ok ? "" : res.message);
    if (res.ok) {
      assert.match(res.text, /^0000: 04030201\s+; word32$/m);
      assert.match(res.text, /^0004: 0605\s+; word16$/m);
      assert.match(res.text, /^0006: 0e0d0c0b0a090807\s+; word64$/m);
      assert.match(res.text, /^000e: aa bb\s+; raw bytes$/m);
    }
  }
});

test("zero fmt --no-decode formats raw bytes while retaining byte-identity gate and refusing invalid flag combos", () => {
  withTempDir((dir) => {
    // 0xd6 is refused by x86-64 decoder; default fmt refuses it, --no-decode formats it safely.
    const rawFile = join(dir, "raw.hex");
    writeFileSync(rawFile, "D6 90 ; raw unmodeled bytes\n", "utf8");

    const defaultFmt = runCli(["fmt", "--file", rawFile, "--check"]);
    assert.equal(defaultFmt.status, 1);
    assert.equal((JSON.parse(defaultFmt.stdout) as { code: string }).code, "opcode-not-allowed");

    const checkNoDecode = runCli(["fmt", "--no-decode", "--check", "--file", rawFile]);
    assert.equal(checkNoDecode.status, 1);
    const checkJson = JSON.parse(checkNoDecode.stdout) as { code: string; message: string };
    assert.equal(checkJson.code, "not-formatted");
    assert.match(checkJson.message, /--no-decode/);

    const runNoDecode = runCli(["fmt", "--no-decode", "--file", rawFile]);
    assert.equal(runNoDecode.status, 0, runNoDecode.stdout + runNoDecode.stderr);
    assert.equal(readFileSync(rawFile, "utf8"), "0000: d6 90 ; raw unmodeled bytes\n");

    // Negative: --no-decode + --fix-sizes is a usage error (exit 2).
    const badCombo = runCli(["fmt", "--target", "wasm32", "--fix-sizes", "--no-decode", "--file", rawFile]);
    assert.equal(badCombo.status, 2);

    // Negative: --no-decode still enforces format-byte-change gate on negative ruler origin.
    const negOrigin = join(dir, "neg-origin.hex");
    writeFileSync(negOrigin, "31 c0\n0000: c3\n", "utf8");
    const badOrigin = runCli(["fmt", "--no-decode", "--file", negOrigin]);
    assert.equal(badOrigin.status, 1);
    assert.equal((JSON.parse(badOrigin.stdout) as { code: string }).code, "format-byte-change");

    // Positive: --target wasm32 works with both decode and --no-decode.
    const wasmFile = join(dir, "mod.hex");
    writeFileSync(wasmFile, "00 61 73 6D 01 00 00 00 ; magic+version\n", "utf8");
    const wasmFmt = runCli(["fmt", "--target", "wasm32", "--file", wasmFile]);
    assert.equal(wasmFmt.status, 0, wasmFmt.stdout + wasmFmt.stderr);
    assert.equal(readFileSync(wasmFile, "utf8"), "0000: 00 61 73 6d 01 00 00 00 ; magic+version\n");
  });
});

// ============================================================================
// 5. `lint` and `offsets` fixes (sub-comments, advisories_truncated, `(-> ...)`, qualifiers)
// ============================================================================

test("lint strips trailing ; and // sub-comments on x86-64 and AArch64 while still failing real mismatches", () => {
  const x64Clean = parseHexWithMap(
    [
      "0000: 31 c0    ; xor eax, eax ; keep rdx clear",
      "0002: 40 b4 01 ; mov spl, 1 ; not ah",
      "0005: 48 89 f8 ; mov rax, rdi // preserves rcx",
      "0008: c3       ; ret",
      "",
    ].join("\n"),
    "clean-sub.hex",
  );
  assert.equal(x64Clean.ok, true);
  if (x64Clean.ok) {
    const out = lintSource(x64Clean.map, null);
    assert.equal(out.ok, true);
    if (out.ok) {
      assert.deepEqual(out.report.problems, []);
      assert.equal(out.report.advisories_truncated, undefined);
    }
  }

  // Negative: real mismatch BEFORE sub-comment still fails closed.
  const x64Bad = parseHexWithMap("0000: 31 c0 ; xor ebx, ebx ; clear rax\n0002: 40 b4 01 ; mov ah, 1 ; spl note\n", "bad-sub.hex");
  assert.equal(x64Bad.ok, true);
  if (x64Bad.ok) {
    const out = lintSource(x64Bad.map, null);
    assert.equal(out.ok, true);
    if (out.ok) {
      assert.deepEqual(out.report.codes, ["comment-disagreement", "high-byte-trap"]);
    }
  }

  // AArch64 parity with `//` sub-comment.
  const armClean = parseHexWithMap("; word-order: le32\n0000: 0b010000 ; add w0, w0, w1 // keeps x2\n0004: d65f03c0 ; ret\n", "arm-sub.hex");
  assert.equal(armClean.ok, true);
  if (armClean.ok) {
    const out = lintArm64Source(armClean.map, null);
    assert.equal(out.ok, true);
    if (out.ok) {
      assert.deepEqual(out.report.problems, []);
      assert.equal(out.report.advisories_truncated, undefined);
    }
  }

  // Decode refusal on x86-64 now reports the 1-based line number (not null).
  const badDecode = parseHexWithMap("0000: 31 c0\n0002: d6\n", "bad-decode.hex");
  assert.equal(badDecode.ok, true);
  if (badDecode.ok) {
    const out = lintSource(badDecode.map, null);
    assert.equal(out.ok, false);
    if (!out.ok) assert.equal(out.line, 2);
  }
});

test("lint reports advisories_truncated=true when advisory count exceeds 64 on x86-64 and AArch64", () => {
  // 70 `jmp rel32 +0` instructions produce 70 `long-encoding` advisories (> 64).
  const x64Lines: string[] = [];
  for (let i = 0; i < 70; i++) {
    x64Lines.push((i * 5).toString(16).padStart(4, "0") + ": e9 00 00 00 00");
  }
  x64Lines.push((70 * 5).toString(16).padStart(4, "0") + ": c3");
  const x64Parsed = parseHexWithMap(x64Lines.join("\n") + "\n", "many-adv-x64.hex");
  assert.equal(x64Parsed.ok, true);
  if (x64Parsed.ok) {
    const out = lintSource(x64Parsed.map, null);
    assert.equal(out.ok, true);
    if (out.ok) {
      assert.equal(out.report.advisories.length, 64);
      assert.equal(out.report.advisories_truncated, true);
    }
  }

  // 70 unaligned AArch64 back-edges produce > 64 `loop-alignment` advisories.
  const armLines: string[] = ["; word-order: le32", "0000: d503201f ; nop"];
  let off = 4;
  for (let i = 0; i < 70; i++) {
    // Each loop head sits at `off` (off % 16 === 4), followed by `b -4` (0x17ffffff), then 2 nops -> next at +16.
    armLines.push(off.toString(16).padStart(4, "0") + ": d503201f ; nop");
    armLines.push((off + 4).toString(16).padStart(4, "0") + ": 17ffffff ; b -0x04");
    armLines.push((off + 8).toString(16).padStart(4, "0") + ": d503201f ; nop");
    armLines.push((off + 12).toString(16).padStart(4, "0") + ": d503201f ; nop");
    off += 16;
  }
  armLines.push(off.toString(16).padStart(4, "0") + ": d65f03c0 ; ret");
  const armParsed = parseHexWithMap(armLines.join("\n") + "\n", "many-adv-arm.hex");
  assert.equal(armParsed.ok, true);
  if (armParsed.ok) {
    const out = lintArm64Source(armParsed.map, null);
    assert.equal(out.ok, true);
    if (out.ok) {
      assert.equal(out.report.advisories.length, 64);
      assert.equal(out.report.advisories_truncated, true);
    }
  }
});

test("offsets requires (-> ...) for parenthesized targets and skips x86 qualifiers while failing closed on bad (-> ...) targets", () => {
  const cleanX64 = parseHexWithMap(
    [
      "0000: 74 04 ; jz done (empty) ; trailing note",
      "0002: eb 02 ; jmp short done (fast path)",
      "0004: 90 90 ; nop",
      "0006: c3    ; done: ret",
      "",
    ].join("\n"),
    "parens-x64.hex",
  );
  assert.equal(cleanX64.ok, true);
  if (cleanX64.ok) {
    assert.deepEqual(checkOffsets(cleanX64.map, null).problems, []);
  }

  // Negative: explicit `(-> 0007)` pointing to wrong offset MUST still fail closed!
  const badArrow = parseHexWithMap(
    [
      "0000: 74 04 ; jz done (-> 0007)",
      "0002: 90 90 90 90 ; nop",
      "0006: c3 ; done: ret",
      "",
    ].join("\n"),
    "bad-arrow-x64.hex",
  );
  assert.equal(badArrow.ok, true);
  if (badArrow.ok) {
    const probs = checkOffsets(badArrow.map, null).problems;
    assert.equal(probs.length, 1);
    assert.equal(probs[0]?.code, "branch-target-mismatch");
  }

  // Negative: `jmp short done` 1 byte short MUST still fail closed!
  const badShortOff = parseHexWithMap(
    [
      "0000: eb 01 ; jmp short done",
      "0002: 90 90 ; nop",
      "0004: c3    ; done: ret",
      "",
    ].join("\n"),
    "bad-short-off.hex",
  );
  assert.equal(badShortOff.ok, true);
  if (badShortOff.ok) {
    const probs = checkOffsets(badShortOff.map, null).problems;
    assert.equal(probs.length, 1);
    assert.equal(probs[0]?.code, "branch-target-mismatch");
  }

  // AArch64 parity: `(empty)` is prose, `(-> 000c)` is checked and `(-> 0010)` fails closed!
  const cleanArm = parseHexWithMap(
    [
      "; word-order: le32",
      "0000: 54000040 ; b.eq done (empty)",
      "0004: d503201f ; nop",
      "0008: d65f03c0 ; done: ret",
      "",
    ].join("\n"),
    "parens-arm.hex",
  );
  assert.equal(cleanArm.ok, true);
  if (cleanArm.ok) {
    assert.deepEqual(checkArm64Offsets(cleanArm.map, null).problems, []);
  }

  const badArmArrow = parseHexWithMap(
    [
      "; word-order: le32",
      "0000: 54000040 ; b.eq done (-> 000c)",
      "0004: d503201f ; nop",
      "0008: d65f03c0 ; done: ret",
      "",
    ].join("\n"),
    "bad-arrow-arm.hex",
  );
  assert.equal(badArmArrow.ok, true);
  if (badArmArrow.ok) {
    const probs = checkArm64Offsets(badArmArrow.map, null).problems;
    assert.equal(probs.length, 1);
    assert.equal(probs[0]?.code, "branch-target-mismatch");
  }

  // Negative: overflowing numeric targets/displacements (> MAX_SAFE_INTEGER or > 16 hex digits) fail closed in offsets (x86-64 and AArch64).
  for (const badTarget of ["0x0020000000000000", "0xffffffffffffffff", "+0x0020000000000000", "00000000000000000"]) {
    const overX64 = parseHexWithMap(`0000: 74 00 ; jz ${badTarget}\n0002: c3 ; ret\n`, "over-x64.hex");
    assert.equal(overX64.ok, true);
    if (overX64.ok) {
      const probs = checkOffsets(overX64.map, null).problems;
      assert.equal(probs.length, 1, `x64 checkOffsets must refuse ${badTarget}`);
      assert.equal(probs[0]?.code, "branch-target-mismatch");
    }
    const overArm = parseHexWithMap(`; word-order: le32\n0000: 14000001 ; b ${badTarget}\n0004: d65f03c0 ; ret\n`, "over-arm.hex");
    assert.equal(overArm.ok, true);
    if (overArm.ok) {
      const probs = checkArm64Offsets(overArm.map, null).problems;
      assert.equal(probs.length, 1, `arm64 checkArm64Offsets must refuse ${badTarget}`);
      assert.equal(probs[0]?.code, "branch-target-mismatch");
    }
  }
});
