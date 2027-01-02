/**
 * Tests for AArch64 baseline NEON expansion (indexed FMA/integer multiply, ld2..4/st2..4/ld2r..4r,
 * sshl/ushl, halving/widening/rounding/narrowing, vector rbit/clz/frint* /faddp/fcvt*) plus
 * opt-in `+dotprod` indexed, `+fp16`, `+bf16`, and `+i8mm` feature gates.
 *
 * Every positive fixture is paired with matching negative fixtures (undecodable encodings,
 * missing feature opt-ins, OOB memory bounds, and forbidden `x18` base register).
 */
import assert from "node:assert/strict";
import { test } from "node:test";

import { checkArm64Cases } from "../scripts/arm64-third-decoder/check.ts";
import { arm64OracleBinary } from "../scripts/arm64-third-decoder/oracle.ts";
import { crossCheckArm64 } from "../src/verify/cross-check-arm64.ts";
import { decodeArm64Leaf, type DecodedInsn } from "../src/verify/decode-arm64.ts";
import { verifyLeaf } from "../src/verify/index.ts";
import { arm64ProfileById, arm64ProfileVerdictFor, NEON_ARM64_PROFILE } from "../src/verify/isa-arm64.ts";
import { liftAndCheckArm64 } from "../src/verify/lift-arm64.ts";
import { verifyLeafIr } from "../src/verify/shadow-ir.ts";
import {
  ARM64_FEAT_BF16,
  ARM64_FEAT_DOTPROD,
  ARM64_FEAT_FP16,
  ARM64_FEAT_I8MM,
  lookupArm64FormPolicy,
  scanArm64RequiredFeatures,
} from "../src/verify/isa-policy.ts";
import { evaluateIsaReferenceCoverage } from "../src/verify/isa-reference.ts";
import { decodeArm64WithOracle } from "../src/verify/oracle-arm64.ts";

function wordBytes(w: number): number[] {
  const u = w >>> 0;
  return [u & 0xff, (u >>> 8) & 0xff, (u >>> 16) & 0xff, (u >>> 24) & 0xff];
}

function wordsBytes(words: readonly number[]): number[] {
  const out: number[] = [];
  for (let i = 0; i < words.length; i++) {
    const b = wordBytes(words[i] as number);
    out.push(b[0]!, b[1]!, b[2]!, b[3]!);
  }
  return out;
}

function decodeAndCrossCheck(word: number, label: string): DecodedInsn {
  const bytes = wordBytes(word);
  const dec = decodeArm64Leaf(bytes);
  assert.equal(dec.ok, true, `${label}: primary decode failed (${dec.ok ? "" : dec.message})`);
  if (!dec.ok) throw new Error("unreachable");
  const cc = crossCheckArm64(bytes, dec.insns);
  assert.equal(cc.ok, true, `${label}: oracle cross-check failed (${cc.ok ? "" : cc.message})`);
  assert.equal(dec.insns.length, 1);
  return dec.insns[0]!;
}

type Fixture = {
  readonly label: string;
  readonly word: number;
  readonly opClass: string;
  readonly opName: string;
};

const BASELINE_NEON_FIXTURES: readonly Fixture[] = [
  // Multi-structure loads/stores & replicate loads
  { label: "ld2 {v0.16b,v1.16b}, [x0]", word: 0x4c408000, opClass: "neon_mov", opName: "ld2" },
  { label: "ld2 {v0.2d,v1.2d}, [x0], #32", word: 0x4cdf8c00, opClass: "neon_mov", opName: "ld2" },
  { label: "ld3 {v0.8b,v1.8b,v2.8b}, [x0]", word: 0x0c404000, opClass: "neon_mov", opName: "ld3" },
  { label: "ld4 {v0.4s..v3.4s}, [x0], x1", word: 0x4cc10800, opClass: "neon_mov", opName: "ld4" },
  { label: "st2 {v0.8h,v1.8h}, [x0]", word: 0x4c008400, opClass: "neon_mov", opName: "st2" },
  { label: "st3 {v0.4s..v2.4s}, [x0], #48", word: 0x4c9f4800, opClass: "neon_mov", opName: "st3" },
  { label: "st4 {v0.16b..v3.16b}, [x0]", word: 0x4c000000, opClass: "neon_mov", opName: "st4" },
  { label: "ld2r {v0.16b,v1.16b}, [x0]", word: 0x4d60c000, opClass: "neon_mov", opName: "ld2r" },
  { label: "ld3r {v0.4s..v2.4s}, [x0], #12", word: 0x4ddfe800, opClass: "neon_mov", opName: "ld3r" },
  { label: "ld4r {v0.2d..v3.2d}, [x0], x1", word: 0x4de1ec00, opClass: "neon_mov", opName: "ld4r" },
  { label: "ld2r {v0.1d,v1.1d}, [x0]", word: 0x0d60cc00, opClass: "neon_mov", opName: "ld2r" },

  // Indexed FMA & integer multiply / widening multiply
  { label: "fmla v0.4s, v1.4s, v2.s[3]", word: 0x4fa21820, opClass: "neon_fp_arith", opName: "fmla" },
  { label: "fmla v0.2d, v1.2d, v2.d[1]", word: 0x4fc21820, opClass: "neon_fp_arith", opName: "fmla" },
  { label: "fmls v0.4s, v1.4s, v2.s[0]", word: 0x4f825020, opClass: "neon_fp_arith", opName: "fmls" },
  { label: "fmul v0.4s, v1.4s, v20.s[2]", word: 0x4f949820, opClass: "neon_fp_arith", opName: "fmul" },
  { label: "fmulx v0.2d, v1.2d, v20.d[1]", word: 0x6fd49820, opClass: "neon_fp_arith", opName: "fmulx" },
  { label: "mul v0.8h, v1.8h, v15.h[7]", word: 0x4f7f8820, opClass: "neon_arith", opName: "mul" },
  { label: "mul v0.4s, v1.4s, v20.s[3]", word: 0x4fb48820, opClass: "neon_arith", opName: "mul" },
  { label: "mla v0.4s, v1.4s, v2.s[1]", word: 0x6fa20020, opClass: "neon_arith", opName: "mla" },
  { label: "mls v0.8h, v1.8h, v3.h[4]", word: 0x6f434820, opClass: "neon_arith", opName: "mls" },
  { label: "smull v0.4s, v1.4h, v2.h[1]", word: 0x0f52a020, opClass: "neon_arith", opName: "smull" },
  { label: "umull2 v0.2d, v1.4s, v20.s[2]", word: 0x6f94a820, opClass: "neon_arith", opName: "umull2" },
  { label: "smlal v0.4s, v1.4h, v2.h[1]", word: 0x0f522020, opClass: "neon_arith", opName: "smlal" },
  { label: "umlal2 v0.2d, v1.4s, v20.s[2]", word: 0x6f942820, opClass: "neon_arith", opName: "umlal2" },
  { label: "smlsl v0.4s, v1.4h, v2.h[1]", word: 0x0f526020, opClass: "neon_arith", opName: "smlsl" },
  { label: "umlsl2 v0.2d, v1.4s, v20.s[2]", word: 0x6f946820, opClass: "neon_arith", opName: "umlsl2" },
  { label: "sqdmulh v0.4s, v1.4s, v2.s[1]", word: 0x4fa2c020, opClass: "neon_arith", opName: "sqdmulh" },
  { label: "sqrdmulh v0.8h, v1.8h, v2.h[1]", word: 0x4f52d020, opClass: "neon_arith", opName: "sqrdmulh" },
  { label: "sqdmull v0.4s, v1.4h, v2.h[1]", word: 0x0f52b020, opClass: "neon_arith", opName: "sqdmull" },
  { label: "sqdmlal v0.4s, v1.4h, v2.h[1]", word: 0x0f523020, opClass: "neon_arith", opName: "sqdmlal" },
  { label: "sqdmlsl2 v0.2d, v1.4s, v2.s[1]", word: 0x4fa27020, opClass: "neon_arith", opName: "sqdmlsl2" },

  // Variable shifts, halving, rounding, pairwise, widening, narrowing
  { label: "sshl v0.4s, v1.4s, v2.4s", word: 0x4ea24420, opClass: "neon_shift", opName: "sshl" },
  { label: "ushl v0.2d, v1.2d, v2.2d", word: 0x6ee24420, opClass: "neon_shift", opName: "ushl" },
  { label: "sqshl v0.8h, v1.8h, v2.8h", word: 0x4e624c20, opClass: "neon_shift", opName: "sqshl" },
  { label: "uqshl v0.16b, v1.16b, v2.16b", word: 0x6e224c20, opClass: "neon_shift", opName: "uqshl" },
  { label: "srshl v0.4s, v1.4s, v2.4s", word: 0x4ea25420, opClass: "neon_shift", opName: "srshl" },
  { label: "urshl v0.4s, v1.4s, v2.4s", word: 0x6ea25420, opClass: "neon_shift", opName: "urshl" },
  { label: "sqrshl v0.4s, v1.4s, v2.4s", word: 0x4ea25c20, opClass: "neon_shift", opName: "sqrshl" },
  { label: "uqrshl v0.4s, v1.4s, v2.4s", word: 0x6ea25c20, opClass: "neon_shift", opName: "uqrshl" },
  { label: "shadd v0.16b, v1.16b, v2.16b", word: 0x4e220420, opClass: "neon_arith", opName: "shadd" },
  { label: "uhadd v0.8h, v1.8h, v2.8h", word: 0x6e620420, opClass: "neon_arith", opName: "uhadd" },
  { label: "srhadd v0.4s, v1.4s, v2.4s", word: 0x4ea21420, opClass: "neon_arith", opName: "srhadd" },
  { label: "urhadd v0.16b, v1.16b, v2.16b", word: 0x6e221420, opClass: "neon_arith", opName: "urhadd" },
  { label: "shsub v0.4s, v1.4s, v2.4s", word: 0x4ea22420, opClass: "neon_arith", opName: "shsub" },
  { label: "uhsub v0.8h, v1.8h, v2.8h", word: 0x6e622420, opClass: "neon_arith", opName: "uhsub" },
  { label: "saba v0.16b, v1.16b, v2.16b", word: 0x4e227c20, opClass: "neon_arith", opName: "saba" },
  { label: "uaba v0.4s, v1.4s, v2.4s", word: 0x6ea27c20, opClass: "neon_arith", opName: "uaba" },
  { label: "pmul v0.16b, v1.16b, v2.16b", word: 0x6e229c20, opClass: "neon_arith", opName: "pmul" },
  { label: "smaxp v0.4s, v1.4s, v2.4s", word: 0x4ea2a420, opClass: "neon_pairwise", opName: "smaxp" },
  { label: "umaxp v0.16b, v1.16b, v2.16b", word: 0x6e22a420, opClass: "neon_pairwise", opName: "umaxp" },
  { label: "sminp v0.8h, v1.8h, v2.8h", word: 0x4e62ac20, opClass: "neon_pairwise", opName: "sminp" },
  { label: "uminp v0.4s, v1.4s, v2.4s", word: 0x6ea2ac20, opClass: "neon_pairwise", opName: "uminp" },
  { label: "sqdmulh v0.4s, v1.4s, v2.4s", word: 0x4ea2b420, opClass: "neon_arith", opName: "sqdmulh" },
  { label: "sqrdmulh v0.8h, v1.8h, v2.8h", word: 0x6e62b420, opClass: "neon_arith", opName: "sqrdmulh" },
  { label: "faddp v0.4s, v1.4s, v2.4s", word: 0x6e22d420, opClass: "neon_fp_arith", opName: "faddp" },
  { label: "fmaxp v0.4s, v1.4s, v2.4s", word: 0x6e22f420, opClass: "neon_fp_arith", opName: "fmaxp" },
  { label: "fminp v0.2d, v1.2d, v2.2d", word: 0x6ee2f420, opClass: "neon_fp_arith", opName: "fminp" },
  { label: "fmaxnmp v0.4s, v1.4s, v2.4s", word: 0x6e22c420, opClass: "neon_fp_arith", opName: "fmaxnmp" },
  { label: "fminnmp v0.4s, v1.4s, v2.4s", word: 0x6ea2c420, opClass: "neon_fp_arith", opName: "fminnmp" },
  { label: "faddp s0, v1.2s", word: 0x7e30d820, opClass: "neon_fp_arith", opName: "faddp" },
  { label: "faddp d0, v1.2d", word: 0x7e70d820, opClass: "neon_fp_arith", opName: "faddp" },
  { label: "ssubl v0.4s, v1.4h, v2.4h", word: 0x0e622020, opClass: "neon_arith", opName: "ssubl" },
  { label: "usubl2 v0.2d, v1.4s, v2.4s", word: 0x6ea22020, opClass: "neon_arith", opName: "usubl2" },
  { label: "ssubw v0.4s, v1.4s, v2.4h", word: 0x0e623020, opClass: "neon_arith", opName: "ssubw" },
  { label: "usubw2 v0.2d, v1.2d, v2.4s", word: 0x6ea23020, opClass: "neon_arith", opName: "usubw2" },
  { label: "addhn v0.4h, v1.4s, v2.4s", word: 0x0e624020, opClass: "neon_narrow", opName: "addhn" },
  { label: "raddhn2 v0.8h, v1.4s, v2.4s", word: 0x6e624020, opClass: "neon_narrow", opName: "raddhn2" },
  { label: "subhn v0.8b, v1.8h, v2.8h", word: 0x0e226020, opClass: "neon_narrow", opName: "subhn" },
  { label: "rsubhn2 v0.4s, v1.2d, v2.2d", word: 0x6ea26020, opClass: "neon_narrow", opName: "rsubhn2" },
  { label: "sabal v0.8h, v1.8b, v2.8b", word: 0x0e225020, opClass: "neon_arith", opName: "sabal" },
  { label: "uabal2 v0.4s, v1.8h, v2.8h", word: 0x6e625020, opClass: "neon_arith", opName: "uabal2" },
  { label: "sabdl v0.4s, v1.4h, v2.4h", word: 0x0e627020, opClass: "neon_arith", opName: "sabdl" },
  { label: "uabdl2 v0.2d, v1.4s, v2.4s", word: 0x6ea27020, opClass: "neon_arith", opName: "uabdl2" },
  { label: "sqdmlal v0.4s, v1.4h, v2.4h", word: 0x0e629020, opClass: "neon_arith", opName: "sqdmlal" },
  { label: "sqdmlsl2 v0.2d, v1.4s, v2.4s", word: 0x4ea2b020, opClass: "neon_arith", opName: "sqdmlsl2" },
  { label: "sqdmull v0.4s, v1.4h, v2.4h", word: 0x0e62d020, opClass: "neon_arith", opName: "sqdmull" },
  { label: "pmull v0.8h, v1.8b, v2.8b", word: 0x0e22e020, opClass: "neon_arith", opName: "pmull" },
  { label: "pmull2 v0.8h, v1.16b, v2.16b", word: 0x4e22e020, opClass: "neon_arith", opName: "pmull2" },

  // Two-reg misc & baseline H<->S/D conversions & shift-by-imm
  { label: "rbit v0.16b, v1.16b", word: 0x6e605820, opClass: "neon_bitwise", opName: "rbit" },
  { label: "clz v0.4s, v1.4s", word: 0x6ea04820, opClass: "neon_arith", opName: "clz" },
  { label: "cls v0.8h, v1.8h", word: 0x4e604820, opClass: "neon_arith", opName: "cls" },
  { label: "sqabs v0.4s, v1.4s", word: 0x4ea07820, opClass: "neon_arith", opName: "sqabs" },
  { label: "sqneg v0.2d, v1.2d", word: 0x6ee07820, opClass: "neon_arith", opName: "sqneg" },
  { label: "suqadd v0.16b, v1.16b", word: 0x4e203820, opClass: "neon_arith", opName: "suqadd" },
  { label: "usqadd v0.4s, v1.4s", word: 0x6ea03820, opClass: "neon_arith", opName: "usqadd" },
  { label: "sqxtn v0.4h, v1.4s", word: 0x0e614820, opClass: "neon_narrow", opName: "sqxtn" },
  { label: "uqxtn v0.8b, v1.8h", word: 0x2e214820, opClass: "neon_narrow", opName: "uqxtn" },
  { label: "sqxtun v0.2s, v1.2d", word: 0x2ea12820, opClass: "neon_narrow", opName: "sqxtun" },
  { label: "frintn v0.4s, v1.4s", word: 0x4e218820, opClass: "neon_fp_arith", opName: "frintn" },
  { label: "frintm v0.2d, v1.2d", word: 0x4e619820, opClass: "neon_fp_arith", opName: "frintm" },
  { label: "frinta v0.4s, v1.4s", word: 0x6e218820, opClass: "neon_fp_arith", opName: "frinta" },
  { label: "frintz v0.4s, v1.4s", word: 0x4ea19820, opClass: "neon_fp_arith", opName: "frintz" },
  { label: "frintp v0.4s, v1.4s", word: 0x4ea18820, opClass: "neon_fp_arith", opName: "frintp" },
  { label: "frintx v0.4s, v1.4s", word: 0x6e219820, opClass: "neon_fp_arith", opName: "frintx" },
  { label: "frinti v0.4s, v1.4s", word: 0x6ea19820, opClass: "neon_fp_arith", opName: "frinti" },
  { label: "fcvtns v0.4s, v1.4s", word: 0x4e21a820, opClass: "neon_cvt", opName: "fcvtns" },
  { label: "fcvtnu v0.4s, v1.4s", word: 0x6e21a820, opClass: "neon_cvt", opName: "fcvtnu" },
  { label: "fcvtps v0.4s, v1.4s", word: 0x4ea1a820, opClass: "neon_cvt", opName: "fcvtps" },
  { label: "fcvtpu v0.4s, v1.4s", word: 0x6ea1a820, opClass: "neon_cvt", opName: "fcvtpu" },
  { label: "fcvtms v0.4s, v1.4s", word: 0x4e21b820, opClass: "neon_cvt", opName: "fcvtms" },
  { label: "fcvtmu v0.4s, v1.4s", word: 0x6e21b820, opClass: "neon_cvt", opName: "fcvtmu" },
  { label: "fcvtas v0.4s, v1.4s", word: 0x4e21c820, opClass: "neon_cvt", opName: "fcvtas" },
  { label: "fcvtau v0.4s, v1.4s", word: 0x6e21c820, opClass: "neon_cvt", opName: "fcvtau" },
  { label: "fcvtl v0.4s, v1.4h", word: 0x0e217820, opClass: "neon_cvt", opName: "fcvtl" },
  { label: "fcvtl2 v0.4s, v1.8h", word: 0x4e217820, opClass: "neon_cvt", opName: "fcvtl2" },
  { label: "fcvtn v0.4h, v1.4s", word: 0x0e216820, opClass: "neon_cvt", opName: "fcvtn" },
  { label: "fcvtn2 v0.8h, v1.4s", word: 0x4e216820, opClass: "neon_cvt", opName: "fcvtn2" },
  { label: "fcvtxn v0.2s, v1.2d", word: 0x2e616820, opClass: "neon_cvt", opName: "fcvtxn" },
  { label: "fcvt h0, s1 (baseline)", word: 0x1e23c020, opClass: "neon_cvt", opName: "fcvt" },
  { label: "fcvt s0, h1 (baseline)", word: 0x1ee24020, opClass: "neon_cvt", opName: "fcvt" },
  { label: "fcvt h0, d1 (baseline)", word: 0x1e63c020, opClass: "neon_cvt", opName: "fcvt" },
  { label: "fcvt d0, h1 (baseline)", word: 0x1ee2c020, opClass: "neon_cvt", opName: "fcvt" },
  { label: "rshrn v0.4h, v1.4s, #4", word: 0x0f1c8c20, opClass: "neon_narrow", opName: "rshrn" },
  { label: "rshrn2 v0.8h, v1.4s, #4", word: 0x4f1c8c20, opClass: "neon_narrow", opName: "rshrn2" },
  { label: "srshr v0.4s, v1.4s, #5", word: 0x4f3b2420, opClass: "neon_shift", opName: "srshr" },
  { label: "urshr v0.2d, v1.2d, #7", word: 0x6f792420, opClass: "neon_shift", opName: "urshr" },
  { label: "srsra v0.4s, v1.4s, #3", word: 0x4f3d3420, opClass: "neon_shift", opName: "srsra" },
  { label: "ursra v0.8h, v1.8h, #2", word: 0x6f1e3420, opClass: "neon_shift", opName: "ursra" },
  { label: "sqshl v0.4s, v1.4s, #3", word: 0x4f237420, opClass: "neon_shift", opName: "sqshl" },
  { label: "uqshl v0.4s, v1.4s, #3", word: 0x6f237420, opClass: "neon_shift", opName: "uqshl" },
  { label: "sqshlu v0.4s, v1.4s, #3", word: 0x6f236420, opClass: "neon_shift", opName: "sqshlu" },
  { label: "sqshrn v0.4h, v1.4s, #4", word: 0x0f1c9420, opClass: "neon_narrow", opName: "sqshrn" },
  { label: "uqshrn2 v0.8h, v1.4s, #4", word: 0x6f1c9420, opClass: "neon_narrow", opName: "uqshrn2" },
  { label: "sqshrun v0.4h, v1.4s, #4", word: 0x2f1c8420, opClass: "neon_narrow", opName: "sqshrun" },
  { label: "sqrshrn v0.4h, v1.4s, #4", word: 0x0f1c9c20, opClass: "neon_narrow", opName: "sqrshrn" },
  { label: "uqrshrn2 v0.8h, v1.4s, #4", word: 0x6f1c9c20, opClass: "neon_narrow", opName: "uqrshrn2" },
  { label: "sqrshrun v0.4h, v1.4s, #4", word: 0x2f1c8c20, opClass: "neon_narrow", opName: "sqrshrun" },
];

const DOTPROD_INDEXED_FIXTURES: readonly Fixture[] = [
  { label: "sdot v0.4s, v1.16b, v20.4b[3]", word: 0x4fb4e820, opClass: "neon_arith", opName: "sdot" },
  { label: "udot v0.2s, v1.8b, v15.4b[2]", word: 0x2f8fe820, opClass: "neon_arith", opName: "udot" },
];

const FP16_SCALAR_FIXTURES: readonly Fixture[] = [
  { label: "fadd h0, h1, h2", word: 0x1ee22820, opClass: "neon_fp_arith", opName: "fadd" },
  { label: "fmadd h0, h1, h2, h3", word: 0x1fc20c20, opClass: "neon_fp_arith", opName: "fmadd" },
  { label: "fabs h0, h1", word: 0x1ee0c020, opClass: "neon_fp_arith", opName: "fabs" },
  { label: "frintn h0, h1", word: 0x1ee44020, opClass: "neon_fp_arith", opName: "frintn" },
  { label: "fcsel h0, h1, h2, eq", word: 0x1ee20c20, opClass: "neon_cmovcc", opName: "fcsel" },
  { label: "fcmp h1, h2", word: 0x1ee22020, opClass: "neon_cmp", opName: "fcmp" },
  { label: "fmov h0, #1.0", word: 0x1eee1000, opClass: "neon_mov", opName: "fmov" },
  { label: "fmov w0, h1", word: 0x1ee60020, opClass: "neon_mov", opName: "fmov" },
  { label: "fmov x0, h1", word: 0x9ee60020, opClass: "neon_mov", opName: "fmov" },
  { label: "fmov h0, w1", word: 0x1ee70020, opClass: "neon_mov", opName: "fmov" },
  { label: "scvtf h0, w1", word: 0x1ee20020, opClass: "neon_cvt", opName: "scvtf" },
  { label: "fcvtzs w0, h1", word: 0x1ef80020, opClass: "neon_cvt", opName: "fcvtzs" },
  { label: "frecpe h0, h1", word: 0x5ef9d820, opClass: "neon_fp_arith", opName: "frecpe" },
  { label: "frecps h0, h1, h2", word: 0x5e423c20, opClass: "neon_fp_arith", opName: "frecps" },
  { label: "scvtf h0, h1", word: 0x5e79d820, opClass: "neon_cvt", opName: "scvtf" },
];

const FP16_VECTOR_FIXTURES: readonly Fixture[] = [
  { label: "fadd v0.8h, v1.8h, v2.8h", word: 0x4e421420, opClass: "neon_fp_arith", opName: "fadd" },
  { label: "fsub v0.4h, v1.4h, v2.4h", word: 0x0ec21420, opClass: "neon_fp_arith", opName: "fsub" },
  { label: "fmla v0.8h, v1.8h, v2.8h", word: 0x4e420c20, opClass: "neon_fp_arith", opName: "fmla" },
  { label: "faddp v0.8h, v1.8h, v2.8h", word: 0x6e421420, opClass: "neon_fp_arith", opName: "faddp" },
  { label: "fcmeq v0.8h, v1.8h, v2.8h", word: 0x4e422420, opClass: "neon_cmp", opName: "fcmeq" },
  { label: "fabs v0.8h, v1.8h", word: 0x4ef8f820, opClass: "neon_fp_arith", opName: "fabs" },
  { label: "frintn v0.8h, v1.8h", word: 0x4e798820, opClass: "neon_fp_arith", opName: "frintn" },
  { label: "scvtf v0.8h, v1.8h", word: 0x4e79d820, opClass: "neon_cvt", opName: "scvtf" },
  { label: "fmaxv h0, v1.8h", word: 0x4e30f820, opClass: "neon_fp_arith", opName: "fmaxv" },
  { label: "fminv h0, v1.4h", word: 0x0eb0f820, opClass: "neon_fp_arith", opName: "fminv" },
  { label: "faddp h0, v1.2h", word: 0x5e30d820, opClass: "neon_fp_arith", opName: "faddp" },
  { label: "fmla v0.8h, v1.8h, v2.h[7]", word: 0x4f321820, opClass: "neon_fp_arith", opName: "fmla" },
  { label: "fmulx v0.8h, v1.8h, v2.h[1]", word: 0x6f129020, opClass: "neon_fp_arith", opName: "fmulx" },
  { label: "fmov v0.8h, #1.0", word: 0x4f03fe00, opClass: "neon_mov", opName: "fmov" },
];

const BF16_FIXTURES: readonly Fixture[] = [
  { label: "bfdot v0.4s, v1.8h, v2.8h", word: 0x6e42fc20, opClass: "neon_fp_arith", opName: "bfdot" },
  { label: "bfdot v0.2s, v1.4h, v2.4h", word: 0x2e42fc20, opClass: "neon_fp_arith", opName: "bfdot" },
  { label: "bfdot v0.4s, v1.8h, v20.2h[3]", word: 0x4f74f820, opClass: "neon_fp_arith", opName: "bfdot" },
  { label: "bfmmla v0.4s, v1.8h, v2.8h", word: 0x6e42ec20, opClass: "neon_fp_arith", opName: "bfmmla" },
  { label: "bfmlalb v0.4s, v1.8h, v2.8h", word: 0x2ec2fc20, opClass: "neon_fp_arith", opName: "bfmlalb" },
  { label: "bfmlalt v0.4s, v1.8h, v2.8h", word: 0x6ec2fc20, opClass: "neon_fp_arith", opName: "bfmlalt" },
  { label: "bfmlalb v0.4s, v1.8h, v15.h[7]", word: 0x0ffff820, opClass: "neon_fp_arith", opName: "bfmlalb" },
  { label: "bfmlalt v0.4s, v1.8h, v2.h[3]", word: 0x4ff2f020, opClass: "neon_fp_arith", opName: "bfmlalt" },
  { label: "bfcvt h0, s1", word: 0x1e634020, opClass: "neon_cvt", opName: "bfcvt" },
  { label: "bfcvtn v0.4h, v1.4s", word: 0x0ea16820, opClass: "neon_cvt", opName: "bfcvtn" },
  { label: "bfcvtn2 v0.8h, v1.4s", word: 0x4ea16820, opClass: "neon_cvt", opName: "bfcvtn2" },
];

const I8MM_FIXTURES: readonly Fixture[] = [
  { label: "smmla v0.4s, v1.16b, v2.16b", word: 0x4e82a420, opClass: "neon_arith", opName: "smmla" },
  { label: "ummla v0.4s, v1.16b, v2.16b", word: 0x6e82a420, opClass: "neon_arith", opName: "ummla" },
  { label: "usmmla v0.4s, v1.16b, v2.16b", word: 0x4e82ac20, opClass: "neon_arith", opName: "usmmla" },
  { label: "usdot v0.4s, v1.16b, v2.16b", word: 0x4e829c20, opClass: "neon_arith", opName: "usdot" },
  { label: "usdot v0.2s, v1.8b, v2.8b", word: 0x0e829c20, opClass: "neon_arith", opName: "usdot" },
  { label: "usdot v0.4s, v1.16b, v20.4b[3]", word: 0x4fb4f820, opClass: "neon_arith", opName: "usdot" },
  { label: "sudot v0.4s, v1.16b, v20.4b[3]", word: 0x4f34f820, opClass: "neon_arith", opName: "sudot" },
];

const NEGATIVE_UNDECODABLE: readonly { readonly label: string; readonly word: number }[] = [
  { label: "ld2 size=3 Q=0 (unallocated)", word: 0x0c408c00 },
  { label: "ld3 size=3 Q=0 (unallocated)", word: 0x0c404c00 },
  { label: "ld4 size=3 Q=0 (unallocated)", word: 0x0c400c00 },
  { label: "ld2 non-post Rm!=0", word: 0x4c418000 },
  { label: "ld2r non-post Rm!=0", word: 0x4d61c000 },
  { label: "fmla indexed F64 Q=0", word: 0x0fc01020 },
  { label: "fmla indexed F64 Q=1 L=1", word: 0x4fe01020 },
  { label: "bfmmla Q=0 (unallocated)", word: 0x2e42ec20 },
  { label: "smmla Q=0 (unallocated)", word: 0x0e82a420 },
  { label: "ummla Q=0 (unallocated)", word: 0x2e82a420 },
  { label: "usmmla Q=0 (unallocated)", word: 0x0e82ac20 },
  { label: "usmmla U=1 Q=1 (unallocated)", word: 0x6e82ac20 },
  { label: "fmov FP16 modimm op=1 (unallocated)", word: 0x6f03fe00 },
  { label: "fcvt h->h (unallocated)", word: 0x1ee3c020 },
  { label: "fcsel ftype=10 (unallocated)", word: 0x1ea2bc20 },
  { label: "famax FP16 (not FEAT_FP16)", word: 0x4ec21c20 },
  { label: "famin FP16 (not FEAT_FP16)", word: 0x6ec21c20 },
  { label: "fscale FP16 (not FEAT_FP16)", word: 0x6ec23c20 },
];

test("baseline NEON expansion decodes, cross-checks, admits in neon-arm64-v1, and refuses leaf-arm64-v1", () => {
  for (const fx of BASELINE_NEON_FIXTURES) {
    const insn = decodeAndCrossCheck(fx.word, fx.label);
    assert.equal(insn.opClass, fx.opClass, `${fx.label}: opClass`);
    assert.equal(insn.opName, fx.opName, `${fx.label}: opName`);

    const vNeon = arm64ProfileVerdictFor("zerolang-neon-arm64-v1", insn);
    assert.equal(vNeon.ok, true, `${fx.label}: expected neon-arm64-v1 to admit (${vNeon.ok ? "" : vNeon.message})`);

    const vLeaf = arm64ProfileVerdictFor("zerolang-leaf-arm64-v1", insn);
    assert.equal(vLeaf.ok, false, `${fx.label}: expected leaf-arm64-v1 to refuse`);

    // Baseline ARMv8.0-A instructions must not demand optional HWCAP extension bits.
    const scan = scanArm64RequiredFeatures(wordBytes(fx.word), true);
    assert.equal(scan.ok, true);
    if (scan.ok) {
      assert.equal(scan.featuresMask, 0, `${fx.label}: baseline NEON must require 0 optional feature bits`);
    }
  }
});

test("opt-in +dotprod indexed, +fp16, +bf16, and +i8mm enforce feature opt-in, HWCAP bits, and raw-word scanner", () => {
  const groups: readonly {
    readonly feat: string;
    readonly hwcap: string;
    readonly scanBit: number;
    readonly fixtures: readonly Fixture[];
  }[] = [
    { feat: "dotprod", hwcap: "hwcap_asimddp", scanBit: ARM64_FEAT_DOTPROD, fixtures: DOTPROD_INDEXED_FIXTURES },
    { feat: "fp16", hwcap: "hwcap_fphp", scanBit: ARM64_FEAT_FP16, fixtures: FP16_SCALAR_FIXTURES },
    { feat: "fp16", hwcap: "hwcap_asimdhp", scanBit: ARM64_FEAT_FP16, fixtures: FP16_VECTOR_FIXTURES },
    { feat: "bf16", hwcap: "hwcap2_bf16", scanBit: ARM64_FEAT_BF16, fixtures: BF16_FIXTURES },
    { feat: "i8mm", hwcap: "hwcap2_i8mm", scanBit: ARM64_FEAT_I8MM, fixtures: I8MM_FIXTURES },
  ];

  for (const g of groups) {
    const profileWith = `zerolang-neon-arm64-v1+${g.feat}`;
    const profileV2With = `zerolang-neon-arm64-v2+${g.feat}`;
    for (const fx of g.fixtures) {
      const insn = decodeAndCrossCheck(fx.word, fx.label);
      assert.equal(insn.opClass, fx.opClass, `${fx.label}: opClass`);
      assert.equal(insn.opName, fx.opName, `${fx.label}: opName`);

      const pol = lookupArm64FormPolicy(insn);
      assert.ok(pol !== null, `${fx.label}: missing form policy`);
      assert.deepEqual(pol.requiredProfileFeatures, [g.feat], `${fx.label}: requiredProfileFeatures`);
      assert.deepEqual(pol.requiredCpuFeatures, [g.hwcap], `${fx.label}: requiredCpuFeatures`);

      // Refused without the feature opt-in.
      const vWithout = arm64ProfileVerdictFor("zerolang-neon-arm64-v1", insn);
      assert.equal(vWithout.ok, false, `${fx.label}: must be refused without +${g.feat}`);
      if (!vWithout.ok) {
        assert.equal(vWithout.code, "opcode-not-allowed");
        assert.equal(vWithout.requiredProfile, profileWith);
      }

      // Admitted with +<feat> on v1 and v2.
      const vWith = arm64ProfileVerdictFor(profileWith, insn);
      assert.equal(vWith.ok, true, `${fx.label}: must be admitted with ${profileWith}`);
      const vWithV2 = arm64ProfileVerdictFor(profileV2With, insn);
      assert.equal(vWithV2.ok, true, `${fx.label}: must be admitted with ${profileV2With}`);

      // Raw-word feature scanner detects the required HWCAP bit.
      const scan = scanArm64RequiredFeatures(wordBytes(fx.word), true);
      assert.equal(scan.ok, true);
      if (scan.ok) {
        assert.equal((scan.featuresMask & g.scanBit) !== 0, true, `${fx.label}: scanArm64RequiredFeatures must set 0x${g.scanBit.toString(16)}`);
      }
    }
  }
});

test("invalid and unallocated encodings fail closed in both primary and oracle decoders", () => {
  for (const fx of NEGATIVE_UNDECODABLE) {
    const bytes = wordBytes(fx.word);
    const r1 = decodeArm64Leaf(bytes);
    const r2 = decodeArm64WithOracle(bytes);
    assert.equal(r1.ok, false, `${fx.label}: primary decoder must fail closed`);
    assert.equal(r2.ok, false, `${fx.label}: oracle decoder must fail closed`);
  }
});

test("verifyLeaf and verifyLeafIr enforce bounds, x18 ban, and feature opt-ins on ld2..4, ld2r..4r, indexed FMA, dotprod, fp16, bf16, and i8mm", () => {
  // Positive bounded ld2..ld4 and ld2r..ld4r leaves (immediate post-index & base) must verify in both transfer and IR paths.
  // 1. ld2 {v0.16b, v1.16b}, [x0], #32 (requires 32 bytes)
  const ld2Bytes = wordsBytes([0xf100803f, 0x54000043, 0x4cdf8000, 0xd2800000, 0xd65f03c0]);
  const ld2Ok = verifyLeaf(ld2Bytes, NEON_ARM64_PROFILE);
  assert.equal(ld2Ok.ok, true, `bounded ld2 must verify (${ld2Ok.ok ? "" : ld2Ok.message})`);
  const ld2IrOk = verifyLeafIr(ld2Bytes, NEON_ARM64_PROFILE);
  assert.equal(ld2IrOk.ok, true, `bounded ld2 IR must verify (${ld2IrOk.ok ? "" : ld2IrOk.message})`);

  // 2. ld3 {v0.8b, v1.8b, v2.8b}, [x0] (requires 24 bytes: cmp x1, #24 = f100603f)
  const ld3Bytes = wordsBytes([0xf100603f, 0x54000043, 0x0c404000, 0xd2800000, 0xd65f03c0]);
  assert.equal(verifyLeaf(ld3Bytes, NEON_ARM64_PROFILE).ok, true, "bounded ld3 must verify");
  assert.equal(verifyLeafIr(ld3Bytes, NEON_ARM64_PROFILE).ok, true, "bounded ld3 IR must verify");

  // 3. ld4 {v0.4s..v3.4s}, [x0] (requires 64 bytes: cmp x1, #64 = f101003f; ld4 = 4c400800)
  const ld4Bytes = wordsBytes([0xf101003f, 0x54000043, 0x4c400800, 0xd2800000, 0xd65f03c0]);
  assert.equal(verifyLeaf(ld4Bytes, NEON_ARM64_PROFILE).ok, true, "bounded ld4 must verify");
  assert.equal(verifyLeafIr(ld4Bytes, NEON_ARM64_PROFILE).ok, true, "bounded ld4 IR must verify");

  // 4. ld3r {v0.4s, v1.4s, v2.4s}, [x0], #12 (requires 12 bytes: cmp x1, #12 = f100303f)
  const ld3rBytes = wordsBytes([0xf100303f, 0x54000043, 0x4ddfe800, 0xd2800000, 0xd65f03c0]);
  assert.equal(verifyLeaf(ld3rBytes, NEON_ARM64_PROFILE).ok, true, "bounded ld3r must verify");
  assert.equal(verifyLeafIr(ld3rBytes, NEON_ARM64_PROFILE).ok, true, "bounded ld3r IR must verify");

  // 5. st2 {v0.16b, v1.16b}, [sp] inside a 32-byte stack frame (positive) vs 16-byte frame (negative OOB)
  const st2OkBytes = wordsBytes([0xd10083ff, 0x4c0083e0, 0x910083ff, 0xd2800000, 0xd65f03c0]);
  assert.equal(verifyLeaf(st2OkBytes, NEON_ARM64_PROFILE).ok, true, "bounded st2 must verify");
  assert.equal(verifyLeafIr(st2OkBytes, NEON_ARM64_PROFILE).ok, true, "bounded st2 IR must verify");
  const st2OobBytes = wordsBytes([0xd10043ff, 0x4c0083e0, 0x910043ff, 0xd2800000, 0xd65f03c0]);
  const st2Oob = verifyLeaf(st2OobBytes, NEON_ARM64_PROFILE);
  assert.equal(st2Oob.ok, false, "OOB st2 must fail closed");
  if (!st2Oob.ok) assert.equal(st2Oob.code, "illegal-memory-access");
  const st2OobIr = verifyLeafIr(st2OobBytes, NEON_ARM64_PROFILE);
  assert.equal(st2OobIr.ok, false, "OOB st2 IR must fail closed");
  if (!st2OobIr.ok) assert.equal(st2OobIr.code, "illegal-memory-access");

  // Negative OOB ld2 leaf: checks only 16 bytes but ld2 reads 32 bytes -> illegal-memory-access
  const ld2OobBytes = wordsBytes([0xf100403f, 0x54000043, 0x4c408000, 0xd2800000, 0xd65f03c0]);
  const ld2Oob = verifyLeaf(ld2OobBytes, NEON_ARM64_PROFILE);
  assert.equal(ld2Oob.ok, false);
  if (!ld2Oob.ok) assert.equal(ld2Oob.code, "illegal-memory-access");
  const ld2OobIr = verifyLeafIr(ld2OobBytes, NEON_ARM64_PROFILE);
  assert.equal(ld2OobIr.ok, false);
  if (!ld2OobIr.ok) assert.equal(ld2OobIr.code, "illegal-memory-access");

  // Negative x18 base register on ld2 -> opcode-not-allowed
  // ld2 {v0.16b, v1.16b}, [x18] -> Rn=18 -> 0x4c408240
  const ld2X18 = verifyLeaf(wordsBytes([0x4c408240, 0xd2800000, 0xd65f03c0]), NEON_ARM64_PROFILE);
  assert.equal(ld2X18.ok, false);
  if (!ld2X18.ok) assert.equal(ld2X18.code, "opcode-not-allowed");

  // Positive + negative verifyLeaf + verifyLeafIr for opt-in extensions (+dotprod indexed, +fp16, +bf16, +i8mm)
  const extCases: readonly { feat: string; word: number }[] = [
    { feat: "dotprod", word: 0x4fb4e820 }, // sdot v0.4s, v1.16b, v20.4b[3]
    { feat: "fp16", word: 0x4e421420 },    // fadd v0.8h, v1.8h, v2.8h
    { feat: "fp16", word: 0x1ee22820 },    // fadd h0, h1, h2
    { feat: "bf16", word: 0x6e42ec20 },    // bfmmla v0.4s, v1.8h, v2.8h
    { feat: "i8mm", word: 0x4e82a420 },    // smmla v0.4s, v1.16b, v2.16b
  ];
  for (const c of extCases) {
    const seq = wordsBytes([c.word, 0xd2800000, 0xd65f03c0]);
    const refused = verifyLeaf(seq, NEON_ARM64_PROFILE);
    assert.equal(refused.ok, false, `${c.feat}: must be refused without opt-in`);
    if (!refused.ok) assert.equal(refused.code, "opcode-not-allowed");

    const prof = arm64ProfileById(`zerolang-neon-arm64-v1+${c.feat}`);
    assert.ok(prof !== null, `missing profile zerolang-neon-arm64-v1+${c.feat}`);
    const accepted = verifyLeaf(seq, prof);
    assert.equal(accepted.ok, true, `${c.feat}: must verify with +${c.feat} (${accepted.ok ? "" : accepted.message})`);
    const acceptedIr = verifyLeafIr(seq, prof);
    assert.equal(acceptedIr.ok, true, `${c.feat}: IR must verify with +${c.feat} (${acceptedIr.ok ? "" : acceptedIr.message})`);
  }

  // Every single newly decoded fixture must pass liftAndCheckArm64 with zero decoder/IR mismatches.
  const allFixtures = [
    ...BASELINE_NEON_FIXTURES,
    ...DOTPROD_INDEXED_FIXTURES,
    ...FP16_SCALAR_FIXTURES,
    ...FP16_VECTOR_FIXTURES,
    ...BF16_FIXTURES,
    ...I8MM_FIXTURES,
  ];
  for (const fx of allFixtures) {
    const insn = decodeAndCrossCheck(fx.word, fx.label);
    const lifted = liftAndCheckArm64([insn]);
    assert.equal(
      lifted.ok,
      true,
      `${fx.label}: liftAndCheckArm64 failed (${lifted.ok ? "" : lifted.mismatches.join("; ")})`,
    );
  }
});

test("isa-reference records Arm ASL provenance for aarch64 dotprod, fp16, bf16, and i8mm", () => {
  const ev = evaluateIsaReferenceCoverage("aarch64", ["base", "neon", "dotprod", "fp16", "bf16", "i8mm"]);
  assert.equal(ev.mechanized_certified_allowed, true);
  assert.equal(ev.kernel_checked_allowed, true);
  assert.equal(ev.blocking_reasons.length, 0);
  for (const row of ev.resolved) {
    assert.equal(row.reference_id, "arm-asl-a64-2025-12");
    assert.equal(row.grade, "specification_grade");
  }
});

const llvmBin = arm64OracleBinary();
test(
  "llvm-mc agrees on every newly decoded NEON, dotprod indexed, fp16, bf16, and i8mm fixture",
  { skip: llvmBin.ok === false ? `llvm-mc unavailable: ${llvmBin.message}` : false },
  () => {
    const all = [
      ...BASELINE_NEON_FIXTURES,
      ...DOTPROD_INDEXED_FIXTURES,
      ...FP16_SCALAR_FIXTURES,
      ...FP16_VECTOR_FIXTURES,
      ...BF16_FIXTURES,
      ...I8MM_FIXTURES,
    ];
    const cases = all.map((fx) => wordBytes(fx.word));
    const report = checkArm64Cases(cases);
    assert.equal(report.ok, true, report.ok ? "" : report.message);
    if (report.ok) {
      assert.equal(report.accepted, all.length);
      assert.equal(report.disagreements.length, 0, JSON.stringify(report.disagreements.slice(0, 5)));
      assert.equal(report.internalDisagreements.length, 0, JSON.stringify(report.internalDisagreements.slice(0, 5)));
    }
  },
);
