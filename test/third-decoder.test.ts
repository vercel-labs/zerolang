/**
 * Tests for the third-decoder cross-check: the harness must catch a difference in
 * every field it claims to compare, and it must find none in encodings both decoders
 * read the same way.
 *
 * The outside decoder is Zydis, built from `native/xoracle`. When the Zydis
 * development library is not installed these tests skip with the install command
 * rather than failing, because the verifier itself does not depend on Zydis.
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { copyFileSync, mkdirSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { pathToFileURL } from "node:url";

import { checkCases } from "../scripts/third-decoder/check.ts";
import { compareAgainstOutside, outsideRejected } from "../scripts/third-decoder/compare.ts";
import { collectLeaves, testLeavesIn } from "../scripts/third-decoder/corpus.ts";
import { MAX_INSN_BYTES, makeRng, mixedCase, randomCase, structuredCase } from "../scripts/third-decoder/generate.ts";
import { readHexFile } from "./harness.ts";
import { disassemble, oracleBinary, type OracleInsn } from "../scripts/third-decoder/oracle.ts";
import { decodeLeaf, type DecodedInsn } from "../src/verify/decode-x64.ts";
import { crossCheck } from "../src/verify/cross-check.ts";
import { ROOT } from "./harness.ts";

const binary = oracleBinary();
const unavailable = binary.ok === false ? `the outside decoder is not installed: ${binary.message}` : false;

function hexBytes(hex: string): number[] {
  return hex.trim().split(/\s+/).map((piece) => Number.parseInt(piece, 16));
}

function decode(hex: string): DecodedInsn[] {
  const decoded = decodeLeaf(hexBytes(hex));
  if (decoded.ok === false) {
    assert.fail(`expected the decoder to accept ${hex}: ${decoded.message}`);
  }
  return decoded.insns;
}

function outside(offset: number, length: number, mnemonic: string, operands: OracleInsn["operands"]): OracleInsn[] {
  return [{ offset, length, mnemonic, operands }];
}

// Hand-authored encodings: the profile's forms, its edge encodings, and encodings it
// refuses. Nothing here is produced by an assembler.
const FIXTURES: readonly string[] = [
  "31 c0 c3",
  "53 48 89 d8 5b c3",
  "48 b8 2a 00 00 00 00 00 00 00 c3",
  "88 e0",
  "88 c4",
  "40 88 e0",
  "40 88 c4",
  "41 88 c0",
  "0f b6 c4",
  "40 0f b6 c4",
  "48 0f b6 c0",
  "66 0f b6 c0",
  "48 63 c0",
  "8b 04 24",
  "8b 04 e4",
  "8b 04 25 00 00 00 00",
  "8b 44 24 08",
  "8b 05 00 00 00 00",
  "8b 04 cc",
  "4a 8b 04 cc",
  "4d 8b 04 24",
  "8d 44 24 08",
  "66 8d 44 24 08",
  "80 c0 01",
  "80 d0 01",
  "80 f8 01",
  "81 c0 ff ff ff ff",
  "83 c0 ff",
  "83 d0 01",
  "48 11 c8",
  "10 c0",
  "14 05",
  "48 11 47 08",
  "14 ff",
  "15 78 56 34 12",
  "48 15 01 00 00 00",
  "48 11 f0",
  "48 83 d0 01",
  "48 0f a3 f0",
  "48 0f ab f0",
  "48 0f b3 f0",
  "48 0f bb f0",
  "48 0f ba e0 07",
  "f6 c0 01",
  "f6 c8 01",
  "a8 80",
  "a9 01 00 00 00",
  "48 a9 01 00 00 00",
  "b0 ff",
  "b8 ff ff ff ff",
  "48 b8 ff ff ff ff ff ff ff ff",
  "48 b8 33 6d 43 95 ff ff ff ff",
  "48 c7 c0 ff ff ff ff",
  "d1 e0",
  "d3 e0",
  "c1 e0 1f",
  "d0 f8",
  "fe c0",
  "ff c0",
  "48 ff c0",
  "f6 d0",
  "f7 d8",
  "84 c0",
  "85 c0",
  "48 85 c0",
  "39 c8",
  "3b c1",
  "74 fe",
  "0f 84 00 00 00 00",
  "eb 00",
  "e9 00 00 00 00",
  "c3",
  "53",
  "41 54",
  "90",
  "48 90",
  "44 90",
  "69 c0 e8 03 00 00",
  "6b c0 ff",
  "0f af c1",
  "0f 4f c1",
  "0f 94 c2",
  "0f 1f 00",
  "82 c0 01",
  "66 90",
  "41 90",
  "c5 f8 77",
  "c4 e2 79 18 00",
  "62 f1 7c 48 28 c0",
  "0f 05 c3",
  "f0 48 0f c7 0f",
  "48 0f c7 0f",
  "f0 49 0f c7 0f",
  "f0 4a 0f c7 0c 07",
  "f0 48 0f c7 4f 10",
  "f0 48 0f c7 0c 24",
  "f0 48 0f c7 0d 00 00 00 00",
  "0f c7 0f",
  "f0 48 0f c7 c8",
  "f0 4c 0f c7 0f",
  "f7 e1 c3",
  "f7 f1 c3",
  "f7 f9 c3",
  "f7 e9 c3",
  "f6 e1 c3",
  "48 f7 e1 c3",
  "99 c3",
  "48 99 c3",
  "66 99 c3",
  "86 c1 c3",
  "87 04 24 c3",
  "41 90 c3",
  "49 90 c3",
  "66 41 90 c3",
  "f6 f1 c3",
  "41 50 c3",
  "41 5c c3",
  "41 54 41 5c c3",
  "66 f7 e0 c3",
  "41 f7 e0 c3",
  "f7 20 c3",
  "f7 64 24 08 c3",
  "0f 28 c1 c3",
  "0f 29 07 c3",
  "0f 10 47 10 c3",
  "0f 11 47 10 c3",
  "0f 12 c1 c3",
  "0f 12 07 c3",
  "0f 13 07 c3",
  "0f 14 c1 c3",
  "0f 15 c1 c3",
  "0f 16 c1 c3",
  "0f 16 07 c3",
  "0f 17 07 c3",
  "0f 2e c1 c3",
  "0f 2f 07 c3",
  "0f 50 c1 c3",
  "44 0f 50 c1 c3",
  "0f 51 c1 c3",
  "0f 52 c1 c3",
  "0f 53 c1 c3",
  "0f 54 c1 c3",
  "0f 55 c1 c3",
  "0f 56 c1 c3",
  "0f 57 c0 c3",
  "0f 58 c1 c3",
  "0f 59 c1 c3",
  "0f 5b c1 c3",
  "0f 5c c1 c3",
  "0f 5d c1 c3",
  "0f 5e c1 c3",
  "0f 5f c1 c3",
  "0f c2 c1 01 c3",
  "0f c6 c1 ff c3",
  "45 0f 58 c1 c3",
  "f3 0f 10 07 c3",
  "f3 0f 11 07 c3",
  "f3 0f 2a c0 c3",
  "f3 48 0f 2a c0 c3",
  "f3 0f 2c c0 c3",
  "f3 48 0f 2c c0 c3",
  "f3 0f 2d c0 c3",
  "f3 0f 51 c1 c3",
  "f3 0f 58 c1 c3",
  "f3 0f 59 c1 c3",
  "f3 0f 5b c1 c3",
  "f3 0f 5c c1 c3",
  "f3 0f 5d c1 c3",
  "f3 0f 5e c1 c3",
  "f3 0f 5f c1 c3",
  "f3 0f 6f 07 c3",
  "f3 0f 7e 07 c3",
  "f3 0f 7f 07 c3",
  "f3 0f c2 c1 02 c3",
  "66 0f 5b c1 c3",
  "66 0f 67 c1 c3",
  "66 0f 6b c1 c3",
  "66 0f 6e c0 c3",
  "66 48 0f 6e c0 c3",
  "66 0f 6f 07 c3",
  "66 0f 70 c1 e4 c3",
  "66 0f 7e c0 c3",
  "66 48 0f 7e c0 c3",
  "66 48 0f 7e 07 c3",
  "66 0f 7f 07 c3",
  "66 0f d6 07 c3",
  "66 0f db c1 c3",
  "66 0f eb c1 c3",
  "66 0f ef c0 c3",
  "66 0f fa c1 c3",
  "66 0f fe c1 c3",
  "48 0f 28 c1 c3",
  "0f 13 c1 c3",
  "0f 50 07 c3",
  "f3 0f 05 c3",
  "66 f3 0f 58 c1 c3",
  "cc",
  "f0 01 00",
  "67 8b 00",
  "0f 0b",
  "d6",
  "c2 08 00",
];

test("the outside decoder agrees with our decoder on hand-authored encodings", { skip: unavailable }, () => {
  const result = checkCases(FIXTURES.map(hexBytes));
  if (result.ok === false) {
    assert.fail(result.message);
  }
  assert.deepEqual(
    result.batch.disagreements.map((disagreement) => disagreement.message),
    [],
  );
  // The fixtures cover accepted and refused encodings; most are accepted, so the
  // comparison above cannot pass by comparing nothing.
  assert.equal(result.batch.accepted > 60, true, `${result.batch.accepted} fixtures were accepted`);
});

test("a short fuzz run finds no disagreement", { skip: unavailable }, () => {
  const rng = makeRng(4);
  const cases: number[][] = [];
  for (let i = 0; i < 5000; i++) {
    cases.push(mixedCase(rng));
  }
  const result = checkCases(cases);
  if (result.ok === false) {
    assert.fail(result.message);
  }
  assert.deepEqual(result.batch.disagreements.slice(0, 5).map((entry) => entry.message), []);
  assert.equal(result.batch.accepted > 500, true, `${result.batch.accepted} cases were accepted`);
});

test("the two in-process decoders agree across generated SSE and SSE2 encodings", () => {
  const rng = makeRng(42);
  let sseAccepted = 0;
  for (let i = 0; i < 20_000; i++) {
    const bytes = mixedCase(rng);
    const decoded = decodeLeaf(bytes);
    if (decoded.ok === false) {
      continue;
    }
    if (!decoded.insns.some((insn) => insn.opClass.startsWith("sse_"))) {
      continue;
    }
    sseAccepted += 1;
    const checked = crossCheck(bytes, decoded.insns);
    assert.equal(
      checked.ok,
      true,
      `case ${i} (${bytes.map((b) => b.toString(16).padStart(2, "0")).join(" ")}): ${checked.ok === false ? checked.message : ""}`,
    );
  }
  assert.equal(sseAccepted > 150, true, `only ${sseAccepted} SSE cases accepted`);
});

test("XMM lane widths from Zydis match while identity and memory widths still fail on mismatch", () => {
  // addss xmm0, xmm1: Zydis reports 32-bit lane widths on both XMM operands.
  const addssBytes = hexBytes("f3 0f 58 c1");
  const addssOurs = decode("f3 0f 58 c1");
  assert.deepEqual(
    compareAgainstOutside(addssBytes, addssOurs, outside(0, 4, "addss", [
      { kind: "register", name: "xmm0", bits: 32, highByte: false },
      { kind: "register", name: "xmm1", bits: 32, highByte: false },
    ])),
    [],
  );

  // Wrong XMM register identity must still be reported.
  const badReg = compareAgainstOutside(addssBytes, addssOurs, outside(0, 4, "addss", [
    { kind: "register", name: "xmm0", bits: 32, highByte: false },
    { kind: "register", name: "xmm2", bits: 32, highByte: false },
  ]));
  assert.equal(badReg[0]?.field, "operand");

  // movlps xmm0, qword ptr [rdi]: Zydis reports 64-bit lane width on xmm0 and 64-bit memory.
  const movlpsBytes = hexBytes("0f 12 07");
  const movlpsOurs = decode("0f 12 07");
  assert.deepEqual(
    compareAgainstOutside(movlpsBytes, movlpsOurs, outside(0, 3, "movlps", [
      { kind: "register", name: "xmm0", bits: 64, highByte: false },
      { kind: "memory", base: "rdi", index: null, scale: 0, disp: 0, bits: 64 },
    ])),
    [],
  );

  // Wrong SSE memory operand width must still be reported.
  const badMemWidth = compareAgainstOutside(movlpsBytes, movlpsOurs, outside(0, 3, "movlps", [
    { kind: "register", name: "xmm0", bits: 64, highByte: false },
    { kind: "memory", base: "rdi", index: null, scale: 0, disp: 0, bits: 128 },
  ]));
  assert.equal(badMemWidth[0]?.field, "operand");
  assert.match(badMemWidth[0]?.message ?? "", /memory operand/);
});

test("the generators are reproducible and stay inside one instruction", () => {
  const first = makeRng(11);
  const second = makeRng(11);
  for (let i = 0; i < 200; i++) {
    assert.deepEqual(structuredCase(first), structuredCase(second));
    assert.deepEqual(randomCase(first), randomCase(second));
  }
  const rng = makeRng(12);
  for (let i = 0; i < 2000; i++) {
    const bytes = mixedCase(rng);
    assert.equal(bytes.length > 0 && bytes.length <= MAX_INSN_BYTES, true, `case of ${bytes.length} bytes`);
    for (const byte of bytes) {
      assert.equal(Number.isInteger(byte) && byte >= 0 && byte <= 255, true, `byte ${byte}`);
    }
  }
});

test("a different instruction length is reported", { skip: unavailable }, () => {
  const bytes = hexBytes("31 c0");
  const disagreements = compareAgainstOutside(bytes, decode("31 c0"), outside(0, 1, "xor", [
    { kind: "register", name: "eax", bits: 32, highByte: false },
    { kind: "register", name: "eax", bits: 32, highByte: false },
  ]));
  assert.equal(disagreements[0]?.field, "length");
});

test("a different opcode class is reported", { skip: unavailable }, () => {
  const bytes = hexBytes("31 c0");
  const disagreements = compareAgainstOutside(bytes, decode("31 c0"), outside(0, 2, "cmp", [
    { kind: "register", name: "eax", bits: 32, highByte: false },
    { kind: "register", name: "eax", bits: 32, highByte: false },
  ]));
  assert.equal(disagreements[0]?.field, "opcode");
});

test("a different register is reported, including a byte half", { skip: unavailable }, () => {
  const bytes = hexBytes("40 88 e0");
  const mine = decode("40 88 e0");
  const wrongHalf = compareAgainstOutside(bytes, mine, outside(0, 3, "mov", [
    { kind: "register", name: "al", bits: 8, highByte: false },
    { kind: "register", name: "ah", bits: 8, highByte: true },
  ]));
  assert.equal(wrongHalf[0]?.field, "operand");
  assert.match(wrongHalf[0]?.message ?? "", /ah/);

  const wrongWidth = compareAgainstOutside(bytes, mine, outside(0, 3, "mov", [
    { kind: "register", name: "al", bits: 16, highByte: false },
    { kind: "register", name: "spl", bits: 16, highByte: false },
  ]));
  assert.equal(wrongWidth[0]?.field, "operand");
});

test("a different memory operand is reported", { skip: unavailable }, () => {
  const bytes = hexBytes("8b 44 24 08");
  const mine = decode("8b 44 24 08");
  const wrongDisp = compareAgainstOutside(bytes, mine, outside(0, 4, "mov", [
    { kind: "register", name: "eax", bits: 32, highByte: false },
    { kind: "memory", base: "rsp", index: null, scale: 0, disp: 16, bits: 32 },
  ]));
  assert.equal(wrongDisp[0]?.field, "operand");
  assert.match(wrongDisp[0]?.message ?? "", /displacement/);

  const wrongBase = compareAgainstOutside(bytes, mine, outside(0, 4, "mov", [
    { kind: "register", name: "eax", bits: 32, highByte: false },
    { kind: "memory", base: "rbp", index: null, scale: 0, disp: 8, bits: 32 },
  ]));
  assert.equal(wrongBase[0]?.field, "operand");
  assert.match(wrongBase[0]?.message ?? "", /base/);

  const wrongWidth = compareAgainstOutside(bytes, mine, outside(0, 4, "mov", [
    { kind: "register", name: "eax", bits: 32, highByte: false },
    { kind: "memory", base: "rsp", index: null, scale: 0, disp: 8, bits: 64 },
  ]));
  assert.equal(wrongWidth[0]?.field, "operand");
});

test("a different immediate is reported", { skip: unavailable }, () => {
  const bytes = hexBytes("b0 ff");
  const mine = decode("b0 ff");
  const wrong = compareAgainstOutside(bytes, mine, outside(0, 2, "mov", [
    { kind: "register", name: "al", bits: 8, highByte: false },
    { kind: "immediate", signed: 127, unsigned: 127n },
  ]));
  assert.equal(wrong[0]?.field, "operand");
  assert.match(wrong[0]?.message ?? "", /immediate/);

  const same = compareAgainstOutside(bytes, mine, outside(0, 2, "mov", [
    { kind: "register", name: "al", bits: 8, highByte: false },
    { kind: "immediate", signed: -1, unsigned: 0xffffffffffffffffn },
  ]));
  assert.deepEqual(same, []);
});

test("a different branch target is reported", { skip: unavailable }, () => {
  const bytes = hexBytes("74 fe");
  const mine = decode("74 fe");
  assert.deepEqual(
    compareAgainstOutside(bytes, mine, outside(0, 2, "jz", [{ kind: "immediate", signed: -2, unsigned: 0n }])),
    [],
  );
  const wrong = compareAgainstOutside(bytes, mine, outside(0, 2, "jz", [{ kind: "immediate", signed: -4, unsigned: 0n }]));
  assert.equal(wrong[0]?.field, "target");
});

test("a different instruction count is reported", { skip: unavailable }, () => {
  const bytes = hexBytes("31 c0 c3");
  const disagreements = compareAgainstOutside(bytes, decode("31 c0 c3"), outside(0, 2, "xor", [
    { kind: "register", name: "eax", bits: 32, highByte: false },
    { kind: "register", name: "eax", bits: 32, highByte: false },
  ]));
  assert.equal(disagreements[0]?.field, "instruction-count");
});

test("bytes the outside decoder rejects are reported", { skip: unavailable }, () => {
  const bytes = hexBytes("31 c0");
  const disagreement = outsideRejected(bytes, decode("31 c0"));
  assert.equal(disagreement.field, "outside-rejects");
  assert.match(disagreement.message, /the outside decoder rejects the bytes/);
});

test("the accumulator width and a wide immediate are compared as stated", { skip: unavailable }, () => {
  // `test al, 1`, `test eax, 1`, `test rax, 1` and a `mov` whose immediate does not
  // fit in a double: our decoder states the first three at 8, 32 and 64 bits and
  // declines to state the fourth, and the outside decoder agrees.
  const result = checkCases([
    hexBytes("a8 01"),
    hexBytes("a9 01 00 00 00"),
    hexBytes("48 a9 01 00 00 00"),
    hexBytes("48 b8 33 6d 43 95 ff ff ff ff"),
  ]);
  if (result.ok === false) {
    assert.fail(result.message);
  }
  assert.deepEqual(result.batch.disagreements.map((entry) => entry.message), []);
});

test("the quoted hex collection reads a compact byte string", () => {
  // A compact string, an already spaced one, and a value that is not whole bytes.
  const text = "const RET: string = \"b82a000000c3\";\nconst FRAMED: string = \"31 c0 c3\";\nconst PART: string = \"abc\";\n";
  const leaves = testLeavesIn(text, "sample.ts");

  assert.deepEqual(
    leaves.map((leaf) => [leaf.line, leaf.hex]),
    [
      [1, "b8 2a 00 00 00 c3"],
      [2, "31 c0 c3"],
    ],
  );
});

test("the corpus collects the leaves the host tests name", () => {
  // test/host.test.ts writes its leaves as compact strings; the corpus has to read
  // them, or the cross-check skips the programs the host tests run.
  const text = readFileSync(new URL("./host.test.ts", import.meta.url), "utf8");
  const declared = [...text.matchAll(/^const [A-Z0-9_]+: string = "([0-9a-f]+)";$/gm)].map(
    (match) => match[1] as string,
  );
  assert.equal(declared.length > 0, true, "test/host.test.ts declares no hex constant");

  const collected = new Set(collectLeaves().map((entry) => entry.hex));
  for (const hex of declared) {
    const spaced = (hex.match(/../g) ?? []).join(" ");
    assert.equal(collected.has(spaced), true, `${hex} is not in the corpus`);
  }
});

test("a leaf longer than 64 instructions is decoded whole", { skip: unavailable }, () => {
  // 65 nops and a ret: every instruction is one byte, so the leaf is 66 bytes. A
  // decoder that counts only 64 instructions reports this leaf as rejected.
  const bytes: number[] = [];
  for (let i = 0; i < 65; i++) {
    bytes.push(0x90);
  }
  bytes.push(0xc3);
  const hex = bytes.map((byte) => byte.toString(16).padStart(2, "0")).join(" ");

  const ours = decodeLeaf(bytes);
  if (ours.ok === false) {
    assert.fail(`expected our decoder to accept ${hex}: ${ours.message}`);
  }
  const outside = disassemble([bytes]);
  if (outside.ok === false) {
    assert.fail(outside.message);
  }
  const theirs = outside.cases[0];
  assert.notEqual(theirs, undefined);
  if (theirs === undefined || theirs.ok === false) {
    assert.fail(`the outside decoder rejected a leaf of ${bytes.length} bytes`);
  }
  assert.equal(theirs.insns.length, 66);

  const checked = checkCases([bytes]);
  if (checked.ok === false) {
    assert.fail(checked.message);
  }
  assert.equal(checked.batch.accepted, 1);
  assert.deepEqual(checked.batch.disagreements.map((disagreement) => disagreement.message), []);
});

test("a catalog bundle longer than 256 bytes is decoded whole", { skip: unavailable }, () => {
  const bytes = Array.from(readHexFile(join(ROOT, "catalog/img/write_png_stored@0.0.0/x86_64/code.hex")));
  assert.equal(bytes.length > 256, true);

  const ours = decodeLeaf(bytes);
  if (ours.ok === false) {
    assert.fail(`expected our decoder to accept write_png_stored: ${ours.message}`);
  }
  const outside = disassemble([bytes]);
  if (outside.ok === false) {
    assert.fail(outside.message);
  }
  const theirs = outside.cases[0];
  assert.notEqual(theirs, undefined);
  if (theirs === undefined || theirs.ok === false) {
    assert.fail(`the outside decoder rejected a bundle of ${bytes.length} bytes`);
  }
  assert.equal(theirs.insns.length, ours.insns.length);

  const checked = checkCases([bytes]);
  if (checked.ok === false) {
    assert.fail(checked.message);
  }
  assert.equal(checked.batch.accepted, 1);
  assert.deepEqual(checked.batch.disagreements.map((disagreement) => disagreement.message), []);
});

/**
 * The oracle builds itself on demand. A host with no C compiler must get the install
 * hint rather than a crash, so the child process below runs a copy of the three files
 * the oracle needs in a tree with no `.third-decoder` cache and no compiler on `PATH`.
 */
test("a host with no C compiler gets the install hint instead of a crash", () => {
  const dir = mkdtempSync(join(tmpdir(), "zerolang-oracle-nocc-"));
  for (const rel of ["scripts/third-decoder/oracle.ts", "src/verify/bytes.ts", "native/xoracle/xoracle.c"]) {
    const target = join(dir, rel);
    mkdirSync(dirname(target), { recursive: true });
    copyFileSync(join(ROOT, rel), target);
  }
  const bin = join(dir, "bin");
  mkdirSync(bin);
  const script = join(dir, "probe.mjs");
  const oracleUrl = pathToFileURL(join(dir, "scripts/third-decoder/oracle.ts")).href;
  writeFileSync(
    script,
    `const { oracleBinary } = await import(${JSON.stringify(oracleUrl)});\n` +
      `process.stdout.write(JSON.stringify(oracleBinary()));\n`,
    "utf8",
  );
  const env: Record<string, string> = { ...(process.env as Record<string, string>), PATH: bin };
  delete env["CC"];
  delete env["ZEROLANG_THIRD_DECODER"];
  const result = spawnSync(process.execPath, [script], { encoding: "utf8", timeout: 60_000, env });

  assert.equal(result.status, 0, `probe exited ${String(result.status)}: ${String(result.stderr).slice(0, 2000)}`);
  const parsed = JSON.parse(result.stdout) as { ok: boolean; message?: string };
  assert.equal(parsed.ok, false);
  assert.match(String(parsed.message), /Zydis/);
});

test("masked EVEX vpcmpeqb opmask and EVEX vpbroadcastb xmm width match Zydis operands", () => {
  const maskedBytes = hexBytes("62 f1 75 49 74 0e");
  const maskedOurs = decode("62 f1 75 49 74 0e");
  const maskedOutside = outside(0, 6, "vpcmpeqb", [
    { kind: "register", name: "k1", bits: 64, highByte: false },
    { kind: "register", name: "k1", bits: 64, highByte: false },
    { kind: "register", name: "zmm1", bits: 512, highByte: false },
    { kind: "memory", base: "rsi", index: null, scale: 1, disp: 0, bits: 512 },
  ]);
  assert.deepEqual(compareAgainstOutside(maskedBytes, maskedOurs, maskedOutside), []);

  const wrongMaskOutside = outside(0, 6, "vpcmpeqb", [
    { kind: "register", name: "k1", bits: 64, highByte: false },
    { kind: "register", name: "k2", bits: 64, highByte: false },
    { kind: "register", name: "zmm1", bits: 512, highByte: false },
    { kind: "memory", base: "rsi", index: null, scale: 1, disp: 0, bits: 512 },
  ]);
  assert.ok(compareAgainstOutside(maskedBytes, maskedOurs, wrongMaskOutside).length > 0);

  const bcastBytes = hexBytes("62 e2 7d 48 78 c7");
  const bcastOurs = decode("62 e2 7d 48 78 c7");
  const bcastOutside = outside(0, 6, "vpbroadcastb", [
    { kind: "register", name: "zmm16", bits: 512, highByte: false },
    { kind: "register", name: "k0", bits: 64, highByte: false },
    { kind: "register", name: "xmm7", bits: 128, highByte: false },
  ]);
  assert.deepEqual(compareAgainstOutside(bcastBytes, bcastOurs, bcastOutside), []);
});

test("pushfq/popfq implicit stack accesses and multi-byte nop match Zydis zero-operand reporting", () => {
  const pushfqBytes = hexBytes("9c");
  assert.deepEqual(compareAgainstOutside(pushfqBytes, decode("9c"), outside(0, 1, "pushfq", [])), []);

  const popfqBytes = hexBytes("9d");
  assert.deepEqual(compareAgainstOutside(popfqBytes, decode("9d"), outside(0, 1, "popfq", [])), []);

  const nopBytes = hexBytes("0f 1f 00");
  assert.deepEqual(
    compareAgainstOutside(nopBytes, decode("0f 1f 00"), outside(0, 3, "nop", [
      { kind: "memory", base: "rax", index: null, scale: 1, disp: 0, bits: 32 },
    ])),
    [],
  );

  const pushImmBytes = hexBytes("6a ff");
  assert.deepEqual(
    compareAgainstOutside(pushImmBytes, decode("6a ff"), outside(0, 2, "push", [
      { kind: "immediate", signed: -1, unsigned: 0xffffffffffffffffn },
    ])),
    [],
  );

  const pushMemBytes = hexBytes("ff 77 18");
  assert.deepEqual(
    compareAgainstOutside(pushMemBytes, decode("ff 77 18"), outside(0, 3, "push", [
      { kind: "memory", base: "rdi", index: null, scale: 1, disp: 24, bits: 64 },
    ])),
    [],
  );

  const popMemBytes = hexBytes("8f 42 08");
  assert.deepEqual(
    compareAgainstOutside(popMemBytes, decode("8f 42 08"), outside(0, 3, "pop", [
      { kind: "memory", base: "rdx", index: null, scale: 1, disp: 8, bits: 64 },
    ])),
    [],
  );
});

test("vptest, vinserti128, and ymm-by-xmm vector shift operands match Zydis widths and order", () => {
  // vptest xmm0, xmm1
  assert.deepEqual(
    compareAgainstOutside(hexBytes("c4 e2 79 17 c1"), decode("c4 e2 79 17 c1"), outside(0, 5, "vptest", [
      { kind: "register", name: "xmm0", bits: 128, highByte: false },
      { kind: "register", name: "xmm1", bits: 128, highByte: false },
    ])),
    [],
  );
  // vptest ymm0, [rdi]
  assert.deepEqual(
    compareAgainstOutside(hexBytes("c4 e2 7d 17 07"), decode("c4 e2 7d 17 07"), outside(0, 5, "vptest", [
      { kind: "register", name: "ymm0", bits: 256, highByte: false },
      { kind: "memory", base: "rdi", index: null, scale: 1, disp: 0, bits: 256 },
    ])),
    [],
  );
  // vinserti128 ymm0, ymm1, xmm2, 1
  assert.deepEqual(
    compareAgainstOutside(hexBytes("c4 e3 75 38 c2 01"), decode("c4 e3 75 38 c2 01"), outside(0, 6, "vinserti128", [
      { kind: "register", name: "ymm0", bits: 256, highByte: false },
      { kind: "register", name: "ymm1", bits: 256, highByte: false },
      { kind: "register", name: "xmm2", bits: 128, highByte: false },
      { kind: "immediate", signed: 1, unsigned: 1n },
    ])),
    [],
  );
  // vpsllw ymm0, ymm1, xmm2
  assert.deepEqual(
    compareAgainstOutside(hexBytes("c5 f5 f1 c2"), decode("c5 f5 f1 c2"), outside(0, 4, "vpsllw", [
      { kind: "register", name: "ymm0", bits: 256, highByte: false },
      { kind: "register", name: "ymm1", bits: 256, highByte: false },
      { kind: "register", name: "xmm2", bits: 128, highByte: false },
    ])),
    [],
  );
});

test("64-bit mov immediates above 2^53 - 1 are compared bit-for-bit via (immediateLo, immediateHi)", () => {
  const hex = "48 b8 ef cd ab 89 67 45 23 01"; // movabs rax, 0x0123456789abcdef
  const bytes = hexBytes(hex);
  const mine = decode(hex);
  assert.equal(mine[0]?.immediate, null);
  assert.equal(mine[0]?.immediateLo, 0x89abcdef);
  assert.equal(mine[0]?.immediateHi, 0x01234567);

  // Positive: exact 64-bit match passes.
  assert.deepEqual(
    compareAgainstOutside(bytes, mine, outside(0, 10, "mov", [
      { kind: "register", name: "rax", bits: 64, highByte: false },
      { kind: "immediate", signed: 0x0123456789abcdef, unsigned: 0x0123456789abcdefn },
    ])),
    [],
  );

  // Negative: 1-bit flip in low half must fail closed.
  const badLo = compareAgainstOutside(bytes, mine, outside(0, 10, "mov", [
    { kind: "register", name: "rax", bits: 64, highByte: false },
    { kind: "immediate", signed: 0x0123456789abcdee, unsigned: 0x0123456789abcdeen },
  ]));
  assert.equal(badLo[0]?.field, "operand");

  // Negative: 1-bit flip in high half must fail closed.
  const badHi = compareAgainstOutside(bytes, mine, outside(0, 10, "mov", [
    { kind: "register", name: "rax", bits: 64, highByte: false },
    { kind: "immediate", signed: 0x0123456689abcdef, unsigned: 0x0123456689abcdefn },
  ]));
  assert.equal(badHi[0]?.field, "operand");
});
