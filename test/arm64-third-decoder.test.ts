/**
 * Tests for the AArch64 third-decoder cross-check (`llvm-mc`).
 *
 * Unit tests verify that `compareAgainstArm64Outside` catches injected disagreements in
 * every field it checks (independent of whether `llvm-mc` is installed). Live tests
 * cross-check hand-authored A64 fixtures, the AArch64 catalog corpus, and a 10,000-word
 * deterministic fuzz batch against `llvm-mc`, skipping cleanly with install instructions
 * when `llvm-mc` is absent.
 */
import assert from "node:assert/strict";
import { test } from "node:test";

import { checkArm64Cases } from "../scripts/arm64-third-decoder/check.ts";
import {
  arm64OutsideRejected,
  compareAgainstArm64Outside,
} from "../scripts/arm64-third-decoder/compare.ts";
import { collectArm64CorpusLeaves } from "../scripts/arm64-third-decoder/corpus.ts";
import {
  makeArm64Rng,
  mixedArm64Case,
  randomArm64Case,
  structuredArm64Case,
} from "../scripts/arm64-third-decoder/generate.ts";
import {
  arm64OracleBinary,
  disassembleArm64,
  type Arm64OutsideInsn,
} from "../scripts/arm64-third-decoder/oracle.ts";
import { decodeArm64Leaf, type DecodedInsn } from "../src/verify/decode-arm64.ts";

const binary = arm64OracleBinary();
const unavailable = binary.ok === false ? `llvm-mc is not installed: ${binary.message}` : false;

function hexBytes(hex: string): number[] {
  return hex.trim().split(/\s+/).map((p) => Number.parseInt(p, 16));
}

function decodeOk(hex: string): DecodedInsn[] {
  const res = decodeArm64Leaf(hexBytes(hex));
  if (res.ok === false) {
    assert.fail(`expected decodeArm64Leaf to accept ${hex}: ${res.message}`);
  }
  return res.insns;
}

function outsideOne(
  offset: number,
  bytesHex: string,
  mnemonic: string,
  operands: string,
  potentiallyUndefined: boolean = false,
): Arm64OutsideInsn[] {
  return [{ offset, length: 4, bytesHex, mnemonic, operands, potentiallyUndefined }];
}

test("compareAgainstArm64Outside catches disagreements in every checked field", () => {
  // mov x0, #0 (00 00 80 d2)
  const movBytes = hexBytes("00 00 80 d2");
  const movInsns = decodeOk("00 00 80 d2");

  // Clean match produces zero disagreements.
  assert.deepEqual(
    compareAgainstArm64Outside(movBytes, movInsns, outsideOne(0, "00 00 80 d2", "mov", "x0, #0")),
    [],
  );

  // outside-rejects helper
  const rej = arm64OutsideRejected(movBytes, movInsns, 0, "invalid-encoding");
  assert.equal(rej.field, "outside-rejects");

  // potentially-undefined (LLVM SoftFail)
  const softFail = compareAgainstArm64Outside(
    movBytes,
    movInsns,
    outsideOne(0, "00 00 80 d2", "mov", "x0, #0", true),
  );
  assert.equal(softFail.length, 1);
  assert.equal(softFail[0]!.field, "potentially-undefined");

  // instruction-count
  const badCount = compareAgainstArm64Outside(movBytes, movInsns, []);
  assert.equal(badCount.length, 1);
  assert.equal(badCount[0]!.field, "instruction-count");

  // offset
  const badOff = compareAgainstArm64Outside(
    movBytes,
    movInsns,
    outsideOne(4, "00 00 80 d2", "mov", "x0, #0"),
  );
  assert.equal(badOff.length, 1);
  assert.equal(badOff[0]!.field, "offset");

  // length
  const badLen = compareAgainstArm64Outside(movBytes, movInsns, [
    { offset: 0, length: 2, bytesHex: "00 00 80 d2", mnemonic: "mov", operands: "x0, #0", potentiallyUndefined: false },
  ]);
  assert.equal(badLen.length, 1);
  assert.equal(badLen[0]!.field, "length");

  // opcode class mismatch
  const badOp = compareAgainstArm64Outside(
    movBytes,
    movInsns,
    outsideOne(0, "00 00 80 d2", "udiv", "x0, x1, x2"),
  );
  assert.equal(badOp.length, 1);
  assert.equal(badOp[0]!.field, "opcode");

  // operand register mismatch (different register AND wN vs xN width mismatch, including elided-xzr fallback)
  const badReg = compareAgainstArm64Outside(
    movBytes,
    movInsns,
    outsideOne(0, "00 00 80 d2", "mov", "x1, #0"),
  );
  assert.equal(badReg.length, 1);
  assert.equal(badReg[0]!.field, "operand");

  const badWidthMov = compareAgainstArm64Outside(
    movBytes,
    movInsns,
    outsideOne(0, "00 00 80 d2", "mov", "w0, #0"),
  );
  assert.equal(badWidthMov.length, 1);
  assert.equal(badWidthMov[0]!.field, "operand");

  // cmp x0, x1 (1f 00 01 eb): elides xzr in llvm-mc, exercising the fallback path.
  const cmpBytes = hexBytes("1f 00 01 eb");
  const cmpInsns = decodeOk("1f 00 01 eb");
  assert.deepEqual(
    compareAgainstArm64Outside(cmpBytes, cmpInsns, outsideOne(0, "1f 00 01 eb", "cmp", "x0, x1")),
    [],
  );
  const badWidthCmp = compareAgainstArm64Outside(
    cmpBytes,
    cmpInsns,
    outsideOne(0, "1f 00 01 eb", "cmp", "w0, w1"),
  );
  assert.equal(badWidthCmp.length, 1);
  assert.equal(badWidthCmp[0]!.field, "operand");

  // branch target mismatch: b +8 (02 00 00 14)
  const bBytes = hexBytes("02 00 00 14");
  const bInsns = decodeOk("02 00 00 14");
  assert.deepEqual(
    compareAgainstArm64Outside(bBytes, bInsns, outsideOne(0, "02 00 00 14", "b", "#8")),
    [],
  );
  const badTarget = compareAgainstArm64Outside(
    bBytes,
    bInsns,
    outsideOne(0, "02 00 00 14", "b", "#16"),
  );
  assert.equal(badTarget.length, 1);
  assert.equal(badTarget[0]!.field, "target");

  // adr and adrp displacement checks (stored in `immediate`, not `branchTarget`)
  const adrBytes = hexBytes("20 00 00 10");
  const adrInsns = decodeOk("20 00 00 10");
  assert.deepEqual(
    compareAgainstArm64Outside(adrBytes, adrInsns, outsideOne(0, "20 00 00 10", "adr", "x0, #4")),
    [],
  );
  const badAdr = compareAgainstArm64Outside(
    adrBytes,
    adrInsns,
    outsideOne(0, "20 00 00 10", "adr", "x0, #8"),
  );
  assert.equal(badAdr.length, 1);
  assert.equal(badAdr[0]!.field, "target");

  const adrpBytes = hexBytes("20 00 00 90");
  const adrpInsns = decodeOk("20 00 00 90");
  assert.deepEqual(
    compareAgainstArm64Outside(adrpBytes, adrpInsns, outsideOne(0, "20 00 00 90", "adrp", "x0, #16384")),
    [],
  );
  const badAdrp = compareAgainstArm64Outside(
    adrpBytes,
    adrpInsns,
    outsideOne(0, "20 00 00 90", "adrp", "x0, #4096"),
  );
  assert.equal(badAdrp.length, 1);
  assert.equal(badAdrp[0]!.field, "target");
});

test("deterministic AArch64 word generator produces reproducible 4-byte encodings", () => {
  const rngA = makeArm64Rng(123);
  const rngB = makeArm64Rng(123);
  for (let i = 0; i < 64; i++) {
    const a1 = structuredArm64Case(rngA);
    const b1 = structuredArm64Case(rngB);
    assert.equal(a1.length, 4);
    assert.deepEqual(a1, b1);

    const a2 = randomArm64Case(rngA);
    const b2 = randomArm64Case(rngB);
    assert.equal(a2.length, 4);
    assert.deepEqual(a2, b2);

    const a3 = mixedArm64Case(rngA);
    const b3 = mixedArm64Case(rngB);
    assert.equal(a3.length, 4);
    assert.deepEqual(a3, b3);
  }
});

// Hand-authored AArch64 encodings spanning scalar, branches, PAC/BTI, barriers, carry,
// NEON integer/FP, exclusives, and LSE, plus invalid/unpredictable negative fixtures.
const POSITIVE_FIXTURES: readonly string[] = [
  "00 00 80 d2 c0 03 5f d6", // mov x0, #0; ret
  "e0 03 01 aa 00 04 00 91 c0 03 5f d6", // mov x0, x1; add x0, x0, #1; ret
  "fd 7b bf a9 fd 03 00 91 fd 7b c1 a8 c0 03 5f d6", // stp x29, x30, [sp, #-16]!; mov x29, sp; ldp ...; ret
  "02 00 00 14", // b #8
  "40 00 00 54", // b.eq #8
  "41 00 00 b4", // cbz x1, #8
  "20 00 00 10", // adr x0, #4
  "00 00 00 90", // adrp x0, #0
  "00 00 1f d6", // br x0
  "1f 20 03 d5 5f 24 03 d5 9f 24 03 d5 df 24 03 d5", // nop; bti c; bti j; bti jc
  "3f 23 03 d5 bf 23 03 d5 ff 0b 5f d6", // paciasp; autiasp; retaa
  "bf 3b 03 d5 9f 3b 03 d5 df 3f 03 d5", // dmb ish; dsb ish; isb
  "9f 30 03 d5 9f 34 03 d5 5f 3f 03 d5 5f 37 03 d5", // ssbb; pssbb; clrex; clrex #7
  "01 08 40 a8 01 08 00 a8 00 04 40 ac 00 04 00 ac", // ldnp/stnp x1,x2 and q0,q1
  "00 80 80 f9 00 00 9c f8 00 68 a1 f8 40 00 00 d8", // prfm uimm; prfum; prfm regoff; prfm lit
  "01 88 7f c8 01 88 23 c8 04 fc 62 48 02 40 e1 f8 1f 40 61 f8", // ldaxp; stlxp; caspal; ldsmaxal; stsmaxl
  "40 d0 3b d5", // mrs x0, tpidr_el0
  "31 50 bf 04 ff 57 bf 04 00 54 bf 04 fe 53 bf 04", // rdvl x17, #1; rdvl xzr, #-1; rdvl x0, #-32; rdvl x30, #31
  "20 00 02 ba 20 00 02 fa", // adcs x0, x1, x2; sbcs x0, x1, x2
  "20 84 22 4e 20 28 20 4e 20 08 20 4e", // add v0.16b, v1.16b, v2.16b; saddlp; rev64
  "20 28 62 1e 20 08 62 1e 20 0c 63 1f", // fadd d0, d1, d2; fmul d0, d1, d2; fmadd d0, d1, d2, d3
  "20 7c 5f c8 20 fc 5f c8 20 fc 9f c8", // ldxr x0, [x1]; ldaxr x0, [x1]; stlr x0, [x1]
  "20 00 22 f8 20 7c a2 c8", // ldadd x2, x0, [x1]; casa x2, x0, [x1]
  "20 40 c2 1a 20 44 c2 1a 20 48 c2 1a 20 4c c2 9a", // crc32b/h/w/x
  "20 50 c2 1a 20 54 c2 1a 20 58 c2 1a 20 5c c2 9a", // crc32cb/ch/cw/cx
  "20 48 28 4e 20 58 28 4e 20 68 28 4e 20 78 28 4e", // aese; aesd; aesmc; aesimc
  "20 e0 e2 0e 20 e0 e2 4e", // pmull v0.1q, v1.1d, v2.1d; pmull2 v0.1q, v1.2d, v2.2d
  "20 00 02 5e 20 10 02 5e 20 20 02 5e 20 30 02 5e 20 08 28 5e 20 18 28 5e", // sha1c/p/m/su0/h/su1
  "20 40 02 5e 20 50 02 5e 20 60 02 5e 20 28 28 5e", // sha256h/h2/su1/su0
];

test("llvm-mc agrees on hand-authored AArch64 fixtures and flags invalid/unpredictable words", { skip: unavailable }, () => {
  const positiveSamples = POSITIVE_FIXTURES.map(hexBytes);
  const summary = checkArm64Cases(positiveSamples);
  assert.equal(summary.ok, true);
  if (!summary.ok) return;
  assert.equal(summary.accepted, POSITIVE_FIXTURES.length);
  assert.deepEqual(summary.disagreements, []);
  assert.deepEqual(summary.internalDisagreements, []);

  // Negative fixtures: invalid encoding (`ff ff ff ff`) and CONSTRAINED UNPREDICTABLE
  // (`ldp x0, x0, [x1]` = `20 00 40 a9`, writeback `ldr x0, [x0], #8` = `00 84 40 f8`).
  const negSamples = [
    hexBytes("ff ff ff ff"),
    hexBytes("20 00 40 a9"),
    hexBytes("00 84 40 f8"),
  ];
  for (const neg of negSamples) {
    assert.equal(decodeArm64Leaf(neg).ok, false, "decodeArm64Leaf must refuse invalid/unpredictable word");
  }
  const batch = disassembleArm64(negSamples);
  assert.equal(batch.ok, true);
  if (!batch.ok) return;
  assert.equal(batch.cases[0]!.ok, false);
  assert.equal(batch.cases[1]!.ok, true);
  if (batch.cases[1]!.ok) {
    assert.equal(batch.cases[1]!.insns[0]!.potentiallyUndefined, true);
  }
  assert.equal(batch.cases[2]!.ok, true);
  if (batch.cases[2]!.ok) {
    assert.equal(batch.cases[2]!.insns[0]!.potentiallyUndefined, true);
  }
});

test("llvm-mc agrees on every AArch64 catalog corpus leaf", { skip: unavailable }, () => {
  const leaves = collectArm64CorpusLeaves();
  assert.ok(leaves.length > 0, "expected AArch64 catalog corpus leaves");
  const summary = checkArm64Cases(leaves.map((l) => l.bytes));
  assert.equal(summary.ok, true);
  if (!summary.ok) return;
  assert.equal(summary.accepted, leaves.length);
  assert.deepEqual(summary.disagreements, []);
  assert.deepEqual(summary.internalDisagreements, []);
});

test("llvm-mc agrees across a 10,000-word deterministic AArch64 differential fuzz run", { skip: unavailable }, () => {
  const rng = makeArm64Rng(7);
  const samples: number[][] = new Array(10_000);
  for (let i = 0; i < samples.length; i++) {
    samples[i] = mixedArm64Case(rng);
  }
  const summary = checkArm64Cases(samples);
  assert.equal(summary.ok, true);
  if (!summary.ok) return;
  assert.ok(summary.accepted > 5000, `expected >5000 accepted A64 words, got ${String(summary.accepted)}`);
  assert.deepEqual(summary.disagreements, []);
  assert.deepEqual(summary.internalDisagreements, []);
});
