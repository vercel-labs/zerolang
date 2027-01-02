/**
 * Positive and negative verifier tests for AArch64 bitfield (`sbfx`, `sbfiz`, `bfxil`, `bfi`,
 * `bfc`, `ubfx`, `ubfiz`), rotate (`ror`), and extract (`extr`) abstract transfer rules.
 *
 * Every CLI fixture runs through `runCli` so both Node (`test:node`) and the `scriptc --strict`
 * binary (`test:strict`) execute the exact same positive and negative checks, and every fixture
 * is cross-checked against the IR shadow verifier (`verifyLeafShadow`, zero shadow diffs).
 */
import assert from "node:assert/strict";
import { test } from "node:test";

import { intVal, isInt, isSInt, sintVal, topVal } from "../src/verify/domain.ts";
import { LEAF_ARM64_PROFILE } from "../src/verify/isa-arm64.ts";
import { verifyLeafShadow } from "../src/verify/shadow-ir.ts";
import {
  evalArm64Bfi,
  evalArm64Bfxil,
  evalArm64Extr,
  evalArm64Ror,
  evalArm64Sbfiz,
  evalArm64Sbfx,
  evalArm64Ubfiz,
  evalArm64Ubfx,
} from "../src/verify/transfer.ts";
import { runCli } from "./harness.ts";

function wordsToBytes(words: readonly number[]): number[] {
  const out: number[] = [];
  for (const w of words) {
    out.push(w & 0xff, (w >>> 8) & 0xff, (w >>> 16) & 0xff, (w >>> 24) & 0xff);
  }
  return out;
}

function wordsToHex(words: readonly number[]): string {
  return wordsToBytes(words)
    .map((b) => b.toString(16).padStart(2, "0"))
    .join(" ");
}

function runArm64VerifyLeaf(words: readonly number[]): { status: number; json: Record<string, unknown> } {
  const hex = wordsToHex(words);
  const res = runCli(["verify-leaf", "--target", "linux-aarch64", "--hex", hex, "--json"]);
  assert.ok(res.stdout.trim().length > 0, `expected JSON output, got stderr: ${res.stderr}`);
  const json = JSON.parse(res.stdout) as Record<string, unknown>;
  return { status: res.status, json };
}

function assertVerifiesBothRuntimesAndShadow(id: string, words: readonly number[]): void {
  const cli = runArm64VerifyLeaf(words);
  assert.equal(cli.status, 0, `${id}: expected exit 0, got ${String(cli.status)}: ${JSON.stringify(cli.json)}`);
  assert.equal(cli.json["ok"], true, `${id}: expected ok=true: ${JSON.stringify(cli.json)}`);

  const shadow = verifyLeafShadow(id, wordsToBytes(words), LEAF_ARM64_PROFILE);
  assert.equal(shadow.oldResult.ok, true, `${id}: verifyLeaf failed: ${shadow.oldResult.message}`);
  assert.equal(shadow.diff, null, `${id}: IR shadow mismatch: ${JSON.stringify(shadow.diff)}`);
}

function assertRefusedBothRuntimesAndShadow(
  id: string,
  words: readonly number[],
  expectedCode: string,
): void {
  const cli = runArm64VerifyLeaf(words);
  assert.notEqual(cli.status, 0, `${id}: expected non-zero exit, got 0: ${JSON.stringify(cli.json)}`);
  assert.equal(cli.json["ok"], false, `${id}: expected ok=false: ${JSON.stringify(cli.json)}`);
  assert.equal(cli.json["code"], expectedCode, `${id}: unexpected code: ${JSON.stringify(cli.json)}`);

  const shadow = verifyLeafShadow(id, wordsToBytes(words), LEAF_ARM64_PROFILE);
  assert.equal(shadow.oldResult.ok, false, `${id}: verifyLeaf unexpectedly accepted`);
  assert.equal(shadow.oldResult.code, expectedCode, `${id}: unexpected verifyLeaf code`);
  assert.equal(shadow.diff, null, `${id}: IR shadow mismatch: ${JSON.stringify(shadow.diff)}`);
}

// Common A64 words (verified against primary + oracle decoders).
const RET = 0xd65f03c0;
const LDRH_W0_X0_X3 = 0x78636800; // ldrh w0, [x0, x3]
const CMP_X1_0X125 = 0xf104943f;  // cmp x1, #0x125
const CMP_X1_0X124 = 0xf104903f;  // cmp x1, #0x124
const CMP_X1_0X122 = 0xf104883f;  // cmp x1, #0x122
const CMP_X1_0X201 = 0xf108043f;  // cmp x1, #0x201
const CMP_X1_0X200 = 0xf108003f;  // cmp x1, #0x200
const CMP_X1_0XFF5 = 0xf13fd43f;  // cmp x1, #0xff5
const CMP_X1_2049 = 0xf120043f;   // cmp x1, #2049 (0x801)
const CMP_X3_0 = 0xf100007f;      // cmp x3, #0
const B_LO_PLUS16 = 0x54000083;   // b.lo +16 (4 words)
const B_LO_PLUS20 = 0x540000a3;   // b.lo +20 (5 words)
const B_LO_PLUS24 = 0x540000c3;   // b.lo +24 (6 words)
const B_LT_PLUS16 = 0x5400008b;   // b.lt +16 (4 words)

test("ARM64 sbfx/sbfiz transfer proves non-negative extracts and refuses negative/unbounded ones", () => {
  // Exact bug reproducer: cmp x1,#0x125; b.lo done; movz x2,#0x123; sbfx x3,x2,#0,#12; ldrh w0,[x0,x3]; done: ret
  assertVerifiesBothRuntimesAndShadow("sbfx_const_nonneg", [
    CMP_X1_0X125,
    B_LO_PLUS16,
    0xd2802462, // movz x2, #0x123
    0x93402c43, // sbfx x3, x2, #0, #12
    LDRH_W0_X0_X3,
    RET,
  ]);

  // Positive: unknown x2 -> sbfx x3, x2, #0, #12 in [-2048, 2047] -> cmp x3, #0; b.lt done refines to [0, 2047].
  assertVerifiesBothRuntimesAndShadow("sbfx_unknown_refined_nonneg", [
    0x93402c43, // sbfx x3, x2, #0, #12
    CMP_X3_0,
    B_LT_PLUS16,
    CMP_X1_2049,
    0x54000043, // b.lo +8 (2 words -> ret)
    LDRH_W0_X0_X3,
    RET,
  ]);

  // Negative: sign bit set (0x923 -> -1757) must fail closed on indexed load.
  assertRefusedBothRuntimesAndShadow(
    "sbfx_const_neg",
    [
      CMP_X1_0X125,
      B_LO_PLUS16,
      0xd2812462, // movz x2, #0x923
      0x93402c43, // sbfx x3, x2, #0, #12
      LDRH_W0_X0_X3,
      RET,
    ],
    "illegal-memory-access",
  );

  // Negative: non-negative 0x123 but buffer guard is 1 byte too short (0x124 vs 0x125).
  assertRefusedBothRuntimesAndShadow(
    "sbfx_const_oob_by_one",
    [
      CMP_X1_0X124,
      B_LO_PLUS16,
      0xd2802462, // movz x2, #0x123
      0x93402c43, // sbfx x3, x2, #0, #12
      LDRH_W0_X0_X3,
      RET,
    ],
    "illegal-memory-access",
  );

  // Negative: unknown x2 through sbfx without a signed >= 0 guard may be negative.
  assertRefusedBothRuntimesAndShadow(
    "sbfx_unknown_unguarded_neg",
    [
      0x93402c43, // sbfx x3, x2, #0, #12
      CMP_X1_2049,
      0x54000043, // b.lo +8
      LDRH_W0_X0_X3,
      RET,
    ],
    "illegal-memory-access",
  );

  // Positive: sbfiz x3, x2, #4, #8 with x2 = 0x12 -> 0x120.
  assertVerifiesBothRuntimesAndShadow("sbfiz_const_nonneg", [
    CMP_X1_0X122,
    B_LO_PLUS16,
    0xd2800242, // movz x2, #0x12
    0x937c1c43, // sbfiz x3, x2, #4, #8
    LDRH_W0_X0_X3,
    RET,
  ]);

  // Negative: sbfiz x3, x2, #4, #8 with x2 = 0x80 (bit 7 set -> -2048).
  assertRefusedBothRuntimesAndShadow(
    "sbfiz_const_neg",
    [
      CMP_X1_0X122,
      B_LO_PLUS16,
      0xd2801002, // movz x2, #0x80
      0x937c1c43, // sbfiz x3, x2, #4, #8
      LDRH_W0_X0_X3,
      RET,
    ],
    "illegal-memory-access",
  );
});

test("ARM64 bfxil/bfi/bfc transfer proves bounded field inserts and fails closed on unbounded dst", () => {
  // Positive: bfxil exact constant: x3 = 0x100, x2 = 0x234 -> bfxil x3, x2, #4, #8 => 0x123.
  assertVerifiesBothRuntimesAndShadow("bfxil_const", [
    CMP_X1_0X125,
    B_LO_PLUS20,
    0xd2802003, // movz x3, #0x100
    0xd2804682, // movz x2, #0x234
    0xb3442c43, // bfxil x3, x2, #4, #8
    LDRH_W0_X0_X3,
    RET,
  ]);

  // Positive: bfxil bounded interval: x3 = 0x100, unknown x2 -> bfxil x3, x2, #4, #8 => [0x100, 0x1ff].
  assertVerifiesBothRuntimesAndShadow("bfxil_interval", [
    CMP_X1_0X201,
    B_LO_PLUS16,
    0xd2802003, // movz x3, #0x100
    0xb3442c43, // bfxil x3, x2, #4, #8
    LDRH_W0_X0_X3,
    RET,
  ]);

  // Negative: bfxil interval OOB by 1 (guard 0x200 vs needed 0x201).
  assertRefusedBothRuntimesAndShadow(
    "bfxil_interval_oob",
    [
      CMP_X1_0X200,
      B_LO_PLUS16,
      0xd2802003, // movz x3, #0x100
      0xb3442c43, // bfxil x3, x2, #4, #8
      LDRH_W0_X0_X3,
      RET,
    ],
    "illegal-memory-access",
  );

  // Negative: 64-bit bfxil into unbounded x3 leaves bits [63:8] unknown.
  assertRefusedBothRuntimesAndShadow(
    "bfxil_unbounded_dst",
    [
      CMP_X1_0X201,
      0x54000063, // b.lo +12 (3 words)
      0xb3442c43, // bfxil x3, x2, #4, #8
      LDRH_W0_X0_X3,
      RET,
    ],
    "illegal-memory-access",
  );

  // Positive: bfi exact constant: x3 = 0x003, x2 = 0x12 -> bfi x3, x2, #4, #8 => 0x123.
  assertVerifiesBothRuntimesAndShadow("bfi_const", [
    CMP_X1_0X125,
    B_LO_PLUS20,
    0xd2800063, // movz x3, #0x003
    0xd2800242, // movz x2, #0x12
    0xb37c1c43, // bfi x3, x2, #4, #8
    LDRH_W0_X0_X3,
    RET,
  ]);

  // Positive: bfi bounded interval: x3 = 0x003, unknown x2 -> bfi x3, x2, #4, #8 => [0x003, 0xff3].
  assertVerifiesBothRuntimesAndShadow("bfi_interval", [
    CMP_X1_0XFF5,
    B_LO_PLUS16,
    0xd2800063, // movz x3, #0x003
    0xb37c1c43, // bfi x3, x2, #4, #8
    LDRH_W0_X0_X3,
    RET,
  ]);

  // Negative: 64-bit bfi into unbounded x3 leaves upper bits arbitrary.
  assertRefusedBothRuntimesAndShadow(
    "bfi_unbounded_dst",
    [
      CMP_X1_0XFF5,
      B_LO_PLUS16,
      0xd2800242, // movz x2, #0x12
      0xb37c1c43, // bfi x3, x2, #4, #8
      LDRH_W0_X0_X3,
      RET,
    ],
    "illegal-memory-access",
  );

  // Positive: 32-bit bfc w3, #10, #22 clears upper 22 bits of unknown w3 -> [0, 0x3ff].
  assertVerifiesBothRuntimesAndShadow("bfc32_bounds_unknown", [
    0xf110043f, // cmp x1, #0x401
    0x54000063, // b.lo +12
    0x331657e3, // bfc w3, #10, #22
    LDRH_W0_X0_X3,
    RET,
  ]);

  // Negative: 64-bit bfc x3, #10, #22 on unknown x3 leaves bits [63:32] arbitrary.
  assertRefusedBothRuntimesAndShadow(
    "bfc64_unbounded_upper",
    [
      0xf110043f, // cmp x1, #0x401
      0x54000063, // b.lo +12
      0xb37657e3, // bfc x3, #10, #22
      LDRH_W0_X0_X3,
      RET,
    ],
    "illegal-memory-access",
  );
});

test("ARM64 ror and extr fold known constants precisely and fail closed on high-bit wraps", () => {
  // Positive: 64-bit ror immediate on aligned constant: 0x1230 ror #4 == 0x123.
  assertVerifiesBothRuntimesAndShadow("ror64_imm_const", [
    CMP_X1_0X125,
    B_LO_PLUS16,
    0xd2824602, // movz x2, #0x1230
    0x93c21043, // ror x3, x2, #4
    LDRH_W0_X0_X3,
    RET,
  ]);

  // Positive: 32-bit ror immediate on aligned constant: 0x1230 ror #4 == 0x123.
  assertVerifiesBothRuntimesAndShadow("ror32_imm_const", [
    CMP_X1_0X125,
    B_LO_PLUS16,
    0x52824602, // movz w2, #0x1230
    0x13821043, // ror w3, w2, #4
    LDRH_W0_X0_X3,
    RET,
  ]);

  // Positive: 64-bit ror #60 (left rotate by 4): 0x12 ror #60 == 0x120.
  assertVerifiesBothRuntimesAndShadow("ror64_imm_left_wrap", [
    CMP_X1_0X122,
    B_LO_PLUS16,
    0xd2800242, // movz x2, #0x12
    0x93c2f043, // ror x3, x2, #60
    LDRH_W0_X0_X3,
    RET,
  ]);

  // Positive: 64-bit register ror with known constant count x4 = 4: 0x1230 ror 4 == 0x123.
  assertVerifiesBothRuntimesAndShadow("ror64_reg_const", [
    CMP_X1_0X125,
    B_LO_PLUS20,
    0xd2824602, // movz x2, #0x1230
    0xd2800084, // movz x4, #4
    0x9ac42c43, // ror x3, x2, x4
    LDRH_W0_X0_X3,
    RET,
  ]);

  // Negative: 64-bit ror on unaligned constant wraps low bits into bit 62 (0x40000000_00000123).
  assertRefusedBothRuntimesAndShadow(
    "ror64_imm_high_wrap",
    [
      CMP_X1_0X125,
      B_LO_PLUS16,
      0xd2824682, // movz x2, #0x1234
      0x93c21043, // ror x3, x2, #4
      LDRH_W0_X0_X3,
      RET,
    ],
    "illegal-memory-access",
  );

  // Negative: 32-bit ror on unaligned constant yields 0x40000123 > 0x125.
  assertRefusedBothRuntimesAndShadow(
    "ror32_imm_oob_wrap",
    [
      CMP_X1_0X125,
      B_LO_PLUS16,
      0x52824682, // movz w2, #0x1234
      0x13821043, // ror w3, w2, #4
      LDRH_W0_X0_X3,
      RET,
    ],
    "illegal-memory-access",
  );

  // Negative: register ror with unknown count x4 must fail closed.
  assertRefusedBothRuntimesAndShadow(
    "ror64_reg_unknown_count",
    [
      CMP_X1_0X125,
      B_LO_PLUS16,
      0xd2824602, // movz x2, #0x1230
      0x9ac42c43, // ror x3, x2, x4
      LDRH_W0_X0_X3,
      RET,
    ],
    "illegal-memory-access",
  );

  // Positive: 64-bit extr with zero low nibble in hi (x4 = 0x10) and lo (x2 = 0x1230) at lsb=4 => 0x123.
  assertVerifiesBothRuntimesAndShadow("extr64_const_lsb4", [
    CMP_X1_0X125,
    B_LO_PLUS20,
    0xd2800204, // movz x4, #0x10
    0xd2824602, // movz x2, #0x1230
    0x93c21083, // extr x3, x4, x2, #4
    LDRH_W0_X0_X3,
    RET,
  ]);

  // Positive: 64-bit extr at lsb=60 with hi (x4 = 0x12) and lo (x2 = 0x30) => 0x120.
  assertVerifiesBothRuntimesAndShadow("extr64_const_lsb60", [
    CMP_X1_0X122,
    B_LO_PLUS20,
    0xd2800244, // movz x4, #0x12
    0xd2800602, // movz x2, #0x30
    0x93c2f083, // extr x3, x4, x2, #60
    LDRH_W0_X0_X3,
    RET,
  ]);

  // Positive: 32-bit extr at lsb=28 with hi (w4 = 0x12) and lo (w2 = 0) => 0x120.
  assertVerifiesBothRuntimesAndShadow("extr32_const_lsb28", [
    CMP_X1_0X122,
    B_LO_PLUS20,
    0x52800244, // movz w4, #0x12
    0x52800002, // movz w2, #0
    0x13827083, // extr w3, w4, w2, #28
    LDRH_W0_X0_X3,
    RET,
  ]);

  // Negative: 64-bit extr at lsb=4 with non-zero low nibble in hi (x4 = 0x11) wraps bit 0 into bit 60.
  assertRefusedBothRuntimesAndShadow(
    "extr64_nonzero_hi_nibble",
    [
      CMP_X1_0X125,
      B_LO_PLUS20,
      0xd2800224, // movz x4, #0x11
      0xd2824602, // movz x2, #0x1230
      0x93c21083, // extr x3, x4, x2, #4
      LDRH_W0_X0_X3,
      RET,
    ],
    "illegal-memory-access",
  );

  // Negative: 64-bit extr at lsb=4 with unknown hi (x4) must fail closed.
  assertRefusedBothRuntimesAndShadow(
    "extr64_unknown_hi",
    [
      CMP_X1_0X125,
      B_LO_PLUS16,
      0xd2824602, // movz x2, #0x1230
      0x93c21083, // extr x3, x4, x2, #4
      LDRH_W0_X0_X3,
      RET,
    ],
    "illegal-memory-access",
  );

  // Negative: 64-bit extr with OOB buffer guard (0x124 vs 0x125).
  assertRefusedBothRuntimesAndShadow(
    "extr64_oob_by_one",
    [
      CMP_X1_0X124,
      B_LO_PLUS24,
      0xd2800204, // movz x4, #0x10
      0xd2824602, // movz x2, #0x1230
      0x93c21083, // extr x3, x4, x2, #4
      0xd503201f, // nop
      LDRH_W0_X0_X3,
      RET,
    ],
    "illegal-memory-access",
  );
});

test("evalArm64 bitfield/rotate/extract helpers preserve exact constants, intervals, and signedness", () => {
  // sbfx: positive constant, negative constant, interval within period, negative interval, unknown.
  const sPos = evalArm64Sbfx(intVal(0x123, 0x123, null, null), 0, 12, 64);
  assert.ok(isInt(sPos) && sPos.lo === 0x123 && sPos.hi === 0x123);

  const sNeg = evalArm64Sbfx(intVal(0x923, 0x923, null, null), 0, 12, 64);
  assert.ok(isSInt(sNeg) && sNeg.width === 64 && sNeg.lo === -1757 && sNeg.hi === -1757);

  const sNeg32 = evalArm64Sbfx(intVal(0xfff, 0xfff, null, null), 0, 12, 32);
  assert.ok(isSInt(sNeg32) && sNeg32.width === 32 && sNeg32.lo === -1 && sNeg32.hi === -1);

  const sPeriod = evalArm64Sbfx(intVal(0x1010, 0x1020, null, null), 0, 8, 64);
  assert.ok(isInt(sPeriod) && sPeriod.lo === 0x10 && sPeriod.hi === 0x20);

  const sNegRange = evalArm64Sbfx(intVal(0x80, 0xff, null, null), 0, 8, 64);
  assert.ok(isSInt(sNegRange) && sNegRange.width === 64 && sNegRange.lo === -128 && sNegRange.hi === -1);

  const sTop = evalArm64Sbfx(topVal(), 4, 12, 64);
  assert.ok(isSInt(sTop) && sTop.width === 64 && sTop.lo === -2048 && sTop.hi === 2047);

  const sFromNegConst = evalArm64Sbfx(sintVal(64, -17, -17), 0, 8, 64);
  assert.ok(isSInt(sFromNegConst) && sFromNegConst.lo === -17 && sFromNegConst.hi === -17);

  // sbfiz: scales positive and negative intervals with alignment.
  const sbfizPos = evalArm64Sbfiz(intVal(1, 5, null, null), 4, 8, 64);
  assert.ok(isInt(sbfizPos) && sbfizPos.lo === 16 && sbfizPos.hi === 80 && sbfizPos.align === 16);

  const sbfizNeg = evalArm64Sbfiz(intVal(0xfe, 0xff, null, null), 4, 8, 64);
  assert.ok(isSInt(sbfizNeg) && sbfizNeg.width === 64 && sbfizNeg.lo === -32 && sbfizNeg.hi === -16 && sbfizNeg.align === 16);

  // ubfx / ubfiz: handles signed constants, high lsb >= 32, and unknown ubfiz bounds.
  const uFromNeg = evalArm64Ubfx(sintVal(64, -1, -1), 0, 8, 64);
  assert.ok(isInt(uFromNeg) && uFromNeg.lo === 255 && uFromNeg.hi === 255);

  const uHigh = evalArm64Ubfx(intVal(0, 0xffffffff, null, null), 32, 8, 64);
  assert.ok(isInt(uHigh) && uHigh.lo === 0 && uHigh.hi === 0);

  const ubfizTop = evalArm64Ubfiz(topVal(), 2, 8, 64);
  assert.ok(isInt(ubfizTop) && ubfizTop.lo === 0 && ubfizTop.hi === 1020 && ubfizTop.align === 4);

  // bfxil / bfi: exact constants, intervals, and upper-bit fail-closed checks.
  const bfxilRange = evalArm64Bfxil(intVal(0x100, 0x1ff, null, null), intVal(0x50, 0xa0, null, null), 4, 8, 64);
  assert.ok(isInt(bfxilRange) && bfxilRange.lo === 0x105 && bfxilRange.hi === 0x10a);

  const bfiTight = evalArm64Bfi(intVal(0, 0x105, null, null), intVal(0, 0, null, null), 4, 4, 64);
  assert.ok(isInt(bfiTight) && bfiTight.lo === 0 && bfiTight.hi === 0x105);

  const bfiTopDst = evalArm64Bfi(topVal(), intVal(0x12, 0x12, null, null), 4, 8, 64);
  assert.equal(bfiTopDst.tag, "top");

  const bfc32 = evalArm64Bfi(topVal(), intVal(0, 0, null, null), 16, 16, 32);
  assert.ok(isInt(bfc32) && bfc32.lo === 0 && bfc32.hi === 0xffff);

  // ror / extr: exact 32-bit and 64-bit constants, aligned intervals, and non-zero wrap fail-closed.
  const ror32 = evalArm64Ror(intVal(0x1234, 0x1234, null, null), 4, 32);
  assert.ok(isInt(ror32) && ror32.lo === 0x40000123 && ror32.hi === 0x40000123);

  const ror64Aligned = evalArm64Ror(intVal(0x100, 0x200, null, null, 16), 4, 64);
  assert.ok(isInt(ror64Aligned) && ror64Aligned.lo === 0x10 && ror64Aligned.hi === 0x20);

  const ror64Wrap = evalArm64Ror(intVal(0x1234, 0x1234, null, null), 4, 64);
  assert.equal(ror64Wrap.tag, "top");

  const ror64NegOne = evalArm64Ror(sintVal(64, -1, -1), 13, 64);
  assert.ok(isSInt(ror64NegOne) && ror64NegOne.lo === -1 && ror64NegOne.hi === -1);

  const extr64 = evalArm64Extr(intVal(0x10, 0x20, null, null, 16), intVal(0x100, 0x200, null, null), 4, 64);
  assert.ok(isInt(extr64) && extr64.lo === 0x10 && extr64.hi === 0x20);

  const extr32 = evalArm64Extr(intVal(5, 5, null, null), intVal(0x1230, 0x1230, null, null), 4, 32);
  assert.ok(isInt(extr32) && extr32.lo === 0x50000123 && extr32.hi === 0x50000123);
});
