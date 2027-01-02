/**
 * Tests for AVX-512 EVEX core expansion:
 *   - Embedded `{1toN}` broadcast (`EVEX.b`) with Intel SDM Table 2-34 `disp8*N` scaling
 *   - EVEX memory-source shifts and rotates (`0x71`/`0x72`/`0x73`)
 *   - Core EVEX ALU, FP/FMA, moves, permutes, ternlog, compress/expand, and alignment
 *   - Opt-in `+vbmi`, `+vpopcntdq`, and `+bitalg` sub-extension gating and CPUID bits
 *   - Honest `sampled_preprint` formal ISA reference grade preservation
 */
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import test from "node:test";

import { parseJson } from "../src/catalog/json.ts";
import { validateContract, type RoutineContract } from "../src/catalog/schema.ts";
import { compareAgainstOutside, ourOperands } from "../scripts/third-decoder/compare.ts";
import { classifyZydisMnemonic } from "../scripts/third-decoder/mnemonic-map.ts";
import { compareWithOracle, crossCheck } from "../src/verify/cross-check.ts";
import { decodeLeaf } from "../src/verify/decode-x64.ts";
import { verifyLeaf } from "../src/verify/index.ts";
import {
  X64_FEAT_BITALG,
  X64_FEAT_V4,
  X64_FEAT_VBMI,
  X64_FEAT_VPOPCNTDQ,
  requiredCpuFeaturesForInsns,
  scanX64RequiredIsaBytes,
} from "../src/verify/isa-policy.ts";
import { profileById } from "../src/verify/isa-profile.ts";
import { evaluateIsaReferenceCoverage } from "../src/verify/isa-reference.ts";
import { liftAndCheckX64 } from "../src/verify/lift-x64.ts";
import { decodeWithOracle } from "../src/verify/oracle-x64.ts";
import { verifyLeafIr } from "../src/verify/shadow-ir.ts";

function parseHex(src: string): number[] {
  const out: number[] = [];
  for (const rawLine of src.split("\n")) {
    const code = rawLine.split(";")[0]!.trim();
    if (code.length === 0) continue;
    for (const tok of code.split(/\s+/)) {
      out.push(Number.parseInt(tok, 16));
    }
  }
  return out;
}

function assertBothFail(bytes: readonly number[], label: string): void {
  const primary = decodeLeaf(bytes);
  const oracle = decodeWithOracle(bytes);
  assert.equal(primary.ok, false, `${label}: primary decoder must fail closed`);
  assert.equal(oracle.ok, false, `${label}: oracle decoder must fail closed`);
}

test("EVEX embedded {1toN} broadcast decodes with exact Intel SDM disp8*N scaling and cross-checks", () => {
  const bytes = parseHex(`
    62 f1 75 58 fe 47 01      ; vpaddd zmm0, zmm1, dword ptr [rdi+4]{1to16}
    62 f1 65 b9 fa 57 02      ; vpsubd ymm2{k1}{z}, ymm3, dword ptr [rdi+8]{1to8}
    62 f1 54 18 58 67 03      ; vaddps xmm4, xmm5, dword ptr [rdi+12]{1to4}
    62 f1 c5 58 d4 77 02      ; vpaddq zmm6, zmm7, qword ptr [rdi+16]{1to8}
    62 f1 f5 18 58 47 ff      ; vaddpd xmm0, xmm1, qword ptr [rdi-8]{1to2}
    62 f3 75 58 25 47 01 96   ; vpternlogd zmm0, zmm1, dword ptr [rdi+4]{1to16}, 0x96
    62 f2 75 58 36 47 02      ; vpermd zmm0, zmm1, dword ptr [rdi+8]{1to16}
    62 f1 7d 58 70 47 01 1b   ; vpshufd zmm0, dword ptr [rdi+4]{1to16}, 0x1b
    62 f1 75 58 76 4f 01      ; vpcmpeqd k1, zmm1, dword ptr [rdi+4]{1to16}
    62 f1 7c 58 5b 47 01      ; vcvtdq2ps zmm0, dword ptr [rdi+4]{1to16}
    62 f2 75 58 b8 47 01      ; vfmadd231ps zmm0, zmm1, dword ptr [rdi+4]{1to16}
    c5 f8 77                  ; vzeroupper
    c3                        ; ret
  `);
  const dec = decodeLeaf(bytes);
  assert.equal(dec.ok, true, dec.ok ? "" : dec.message);
  if (!dec.ok) return;

  const cross = crossCheck(bytes, dec.insns);
  assert.equal(cross.ok, true, cross.ok ? "" : cross.message);

  const oracle = decodeWithOracle(bytes);
  assert.equal(oracle.ok, true);
  if (!oracle.ok) return;

  // 0: vpaddd zmm0, zmm1, dword ptr [rdi+4]{1to16}
  assert.equal(dec.insns[0]!.opName, "vpaddd");
  assert.equal(dec.insns[0]!.evexBroadcast, true);
  assert.equal(dec.insns[0]!.memAccess[0]!.width, 4);
  assert.equal(dec.insns[0]!.memAccess[0]!.disp, 4);
  assert.ok(oracle.insns[0]!.operands.includes("dword ptr [rdi+0x4]{1to16}"));

  // 1: vpsubd ymm2{k1}{z}, ymm3, dword ptr [rdi+8]{1to8}
  assert.equal(dec.insns[1]!.opName, "vpsubd");
  assert.equal(dec.insns[1]!.evexBroadcast, true);
  assert.equal(dec.insns[1]!.evexMask, 1);
  assert.equal(dec.insns[1]!.evexZeroing, true);
  assert.equal(dec.insns[1]!.memAccess[0]!.width, 4);
  assert.equal(dec.insns[1]!.memAccess[0]!.disp, 8);
  assert.ok(oracle.insns[1]!.operands.includes("{k1}{z}"));
  assert.ok(oracle.insns[1]!.operands.includes("dword ptr [rdi+0x8]{1to8}"));

  // 2: vaddps xmm4, xmm5, dword ptr [rdi+12]{1to4}
  assert.equal(dec.insns[2]!.opName, "vaddps");
  assert.equal(dec.insns[2]!.evexBroadcast, true);
  assert.equal(dec.insns[2]!.memAccess[0]!.width, 4);
  assert.equal(dec.insns[2]!.memAccess[0]!.disp, 12);
  assert.ok(oracle.insns[2]!.operands.includes("{1to4}"));

  // 3: vpaddq zmm6, zmm7, qword ptr [rdi+16]{1to8}
  assert.equal(dec.insns[3]!.opName, "vpaddq");
  assert.equal(dec.insns[3]!.evexBroadcast, true);
  assert.equal(dec.insns[3]!.memAccess[0]!.width, 8);
  assert.equal(dec.insns[3]!.memAccess[0]!.disp, 16);
  assert.ok(oracle.insns[3]!.operands.includes("qword ptr [rdi+0x10]{1to8}"));

  // 4: vaddpd xmm0, xmm1, qword ptr [rdi-8]{1to2}
  assert.equal(dec.insns[4]!.opName, "vaddpd");
  assert.equal(dec.insns[4]!.memAccess[0]!.width, 8);
  assert.equal(dec.insns[4]!.memAccess[0]!.disp, -8);
  assert.ok(oracle.insns[4]!.operands.includes("{1to2}"));

  // 5: vpternlogd reads its destination operand as third input
  assert.equal(dec.insns[5]!.opName, "vpternlogd");
  assert.equal(dec.insns[5]!.immediate, 0x96);
  assert.ok(dec.insns[5]!.readsRegs.includes("zmm0"));

  // Broadcast on an otherwise exact-tier EVEX form (`vpaddq`) must stay havoc in lift-x64 (never emit a 64B load).
  const lift = liftAndCheckX64([dec.insns[3]!]);
  assert.equal(lift.ok, true);
  if (lift.ok) {
    assert.equal(lift.lifted[0]!.tier, "havoc");
  }
});

test("EVEX broadcast bounds verification checks exact 4B/8B broadcast width and rejects OOB", () => {
  const avx512 = profileById("zerolang-avx512-v1")!;
  // Positive: cmp rsi, 4; jb done; vpxord zmm0, zmm0, zmm0 (6B); vpaddd zmm0, zmm0, [rdi]{1to16} (6B); vzeroupper (3B) -> +15 (0x0f)
  const okBytes = parseHex(`
    48 83 fe 04               ; cmp rsi, 4
    72 0f                     ; jb +15
    62 f1 7d 48 ef c0         ; vpxord zmm0, zmm0, zmm0
    62 f1 7d 58 fe 07         ; vpaddd zmm0, zmm0, dword ptr [rdi]{1to16}
    c5 f8 77                  ; vzeroupper
    31 c0                     ; xor eax, eax
    c3                        ; ret
  `);
  const okRes = verifyLeaf(okBytes, avx512);
  assert.equal(okRes.ok, true, okRes.ok ? "" : okRes.message);
  assert.equal(verifyLeafIr(okBytes, avx512).ok, true);

  // Negative: cmp rsi, 4; jb done; vpxord (6B); vpaddd [rdi+4]{1to16} (7B); vzeroupper (3B) -> +16 (0x10), OOB [4..8)
  const oobBytes = parseHex(`
    48 83 fe 04               ; cmp rsi, 4
    72 10                     ; jb +16
    62 f1 7d 48 ef c0         ; vpxord zmm0, zmm0, zmm0
    62 f1 7d 58 fe 47 01      ; vpaddd zmm0, zmm0, dword ptr [rdi+4]{1to16}
    c5 f8 77                  ; vzeroupper
    31 c0                     ; xor eax, eax
    c3                        ; ret
  `);
  const oobRes = verifyLeaf(oobBytes, avx512);
  assert.equal(oobRes.ok, false);
  assert.equal(verifyLeafIr(oobBytes, avx512).ok, false);
});

test("Negative EVEX broadcast encodings fail closed in both decoders", () => {
  // EVEX.b=1 with mod=3 (register operand) is #UD for integer ops and unsupported rounding for FP
  assertBothFail(parseHex("62 f1 75 58 fe c2 c3"), "vpaddd reg with b=1");
  assertBothFail(parseHex("62 f1 74 58 58 c2 c3"), "vaddps reg with b=1");
  assertBothFail(parseHex("62 f3 75 58 25 c2 96 c3"), "vpternlogd reg with b=1");

  // EVEX.b=1 on non-broadcastable byte/word/move/compress/broadcast/VBMI/BITALG ops with mod=0
  assertBothFail(parseHex("62 f1 75 58 fc 07 c3"), "vpaddb mem with b=1");
  assertBothFail(parseHex("62 f1 7c 58 10 07 c3"), "vmovups mem with b=1");
  assertBothFail(parseHex("62 f1 7e 58 6f 07 c3"), "vmovdqu32 mem with b=1");
  assertBothFail(parseHex("62 f2 7d 58 8b 07 c3"), "vpcompressd mem with b=1");
  assertBothFail(parseHex("62 f2 7d 58 58 07 c3"), "vpbroadcastd mem with b=1");
  assertBothFail(parseHex("62 f2 75 58 8d 07 c3"), "vpermb mem with b=1");
  assertBothFail(parseHex("62 f2 7d 58 54 07 c3"), "vpopcntb mem with b=1");
  assertBothFail(parseHex("62 f2 7d 58 8f 0f c3"), "vpshufbitqmb mem with b=1");

  // EVEX L'L = 3 (reserved/rounding length)
  assertBothFail(parseHex("62 f1 74 68 58 07 c3"), "vaddps with L'L=3");
});

test("EVEX memory-source shifts and rotates decode, cross-check, and verify bounds; VEX mem shifts stay refused", () => {
  const bytes = parseHex(`
    62 f1 7d 48 72 57 01 03   ; vpsrld zmm0, zmmword ptr [rdi+64], 3
    62 f1 7d d9 72 57 01 03   ; vpsrld zmm0{k1}{z}, dword ptr [rdi+4]{1to16}, 3
    62 f1 7d 48 72 77 01 02   ; vpslld zmm0, zmmword ptr [rdi+64], 2
    62 f1 7d 48 72 67 01 04   ; vpsrad zmm0, zmmword ptr [rdi+64], 4
    62 f1 7d 48 72 4f 01 05   ; vprold zmm0, zmmword ptr [rdi+64], 5
    62 f1 7d 48 72 47 01 05   ; vprord zmm0, zmmword ptr [rdi+64], 5
    62 f1 fd 48 72 67 01 07   ; vpsraq zmm0, zmmword ptr [rdi+64], 7
    62 f1 fd 48 72 4f 01 07   ; vprolq zmm0, zmmword ptr [rdi+64], 7
    62 f1 fd 48 72 47 01 07   ; vprorq zmm0, zmmword ptr [rdi+64], 7
    62 f1 fd 48 73 57 01 08   ; vpsrlq zmm0, zmmword ptr [rdi+64], 8
    62 f1 fd 48 73 77 01 08   ; vpsllq zmm0, zmmword ptr [rdi+64], 8
    62 f1 7d 48 71 57 01 01   ; vpsrlw zmm0, zmmword ptr [rdi+64], 1
    62 f1 7d 48 71 67 01 01   ; vpsraw zmm0, zmmword ptr [rdi+64], 1
    62 f1 7d 48 71 77 01 01   ; vpsllw zmm0, zmmword ptr [rdi+64], 1
    62 f1 7d 48 73 5f 01 04   ; vpsrldq zmm0, zmmword ptr [rdi+64], 4
    62 f1 7d 48 73 7f 01 04   ; vpslldq zmm0, zmmword ptr [rdi+64], 4
    c5 f8 77                  ; vzeroupper
    c3                        ; ret
  `);
  const dec = decodeLeaf(bytes);
  assert.equal(dec.ok, true, dec.ok ? "" : dec.message);
  if (!dec.ok) return;
  assert.equal(dec.insns.length, 18);
  assert.equal(dec.insns[0]!.opName, "vpsrld");
  assert.equal(dec.insns[0]!.srcReg, null);
  assert.equal(dec.insns[0]!.memAccess[0]!.width, 64);
  assert.equal(dec.insns[0]!.memAccess[0]!.disp, 64);
  assert.equal(dec.insns[1]!.opName, "vpsrld");
  assert.equal(dec.insns[1]!.evexBroadcast, true);
  assert.equal(dec.insns[1]!.memAccess[0]!.width, 4);
  assert.equal(dec.insns[1]!.memAccess[0]!.disp, 4);

  const cross = crossCheck(bytes, dec.insns);
  assert.equal(cross.ok, true, cross.ok ? "" : cross.message);

  // Full-vector memory-source shift verifies with 64B guard and fails with 32B guard
  const avx512 = profileById("zerolang-avx512-v1")!;
  const shiftOk = parseHex(`
    48 83 fe 40               ; cmp rsi, 64
    72 0a                     ; jb +10
    62 f1 7d 48 72 17 03      ; vpsrld zmm0, zmmword ptr [rdi], 3
    c5 f8 77                  ; vzeroupper
    31 c0                     ; xor eax, eax
    c3                        ; ret
  `);
  assert.equal(verifyLeaf(shiftOk, avx512).ok, true);
  assert.equal(verifyLeafIr(shiftOk, avx512).ok, true);

  const shiftOob = parseHex(`
    48 83 fe 20               ; cmp rsi, 32
    72 0a                     ; jb +10
    62 f1 7d 48 72 17 03      ; vpsrld zmm0, zmmword ptr [rdi], 3
    c5 f8 77                  ; vzeroupper
    31 c0                     ; xor eax, eax
    c3                        ; ret
  `);
  assert.equal(verifyLeaf(shiftOob, avx512).ok, false);

  // Negative shift encodings fail closed in both decoders:
  assertBothFail(parseHex("c5 f9 72 17 03 c3"), "VEX vpsrld memory source");
  assertBothFail(parseHex("62 f1 fd 48 72 d0 03 c3"), "EVEX 0x72 /2 with W=1 (#UD)");
  assertBothFail(parseHex("62 f1 7d 48 73 d0 03 c3"), "EVEX 0x73 /2 with W=0 (#UD)");
  assertBothFail(parseHex("62 f1 7d 49 73 d8 04 c3"), "EVEX vpsrldq with opmask k1 (#UD)");
  assertBothFail(parseHex("62 f1 7d 58 73 1f 04 c3"), "EVEX vpsrldq with broadcast b=1 (#UD)");
  assertBothFail(parseHex("62 f1 7d 58 71 17 01 c3"), "EVEX vpsrlw with broadcast b=1 (#UD)");
});

test("Core EVEX ALU, FP, moves, permutes, compress/expand, and zmm16..31 decode and enforce architectural rules", () => {
  const bytes = parseHex(`
    62 f1 7c 48 10 07         ; vmovups zmm0, zmmword ptr [rdi]
    62 f1 7c 48 11 07         ; vmovups zmmword ptr [rdi], zmm0
    62 f1 fd 48 10 07         ; vmovupd zmm0, zmmword ptr [rdi]
    62 f1 7d 48 6f 07         ; vmovdqa32 zmm0, zmmword ptr [rdi]
    62 f1 ff 48 6f 07         ; vmovdqu16 zmm0, zmmword ptr [rdi]
    62 f1 7c 48 28 07         ; vmovaps zmm0, zmmword ptr [rdi]
    62 f2 7d 49 8b 47 01      ; vpcompressd zmmword ptr [rdi+4]{k1}, zmm0  (T1S disp8*4)
    62 f2 fd 49 8b 47 02      ; vpcompressq zmmword ptr [rdi+16]{k1}, zmm0 (T1S disp8*8)
    62 f2 7d 49 89 47 01      ; vpexpandd zmm0{k1}, zmmword ptr [rdi+4]    (T1S disp8*4)
    62 f2 fd 49 89 47 02      ; vpexpandq zmm0{k1}, zmmword ptr [rdi+16]   (T1S disp8*8)
    62 e3 75 48 25 c2 96      ; vpternlogd zmm16, zmm1, zmm2, 0x96
    62 f2 75 48 36 c2         ; vpermd zmm0, zmm1, zmm2
    62 f3 fd 48 00 c1 1b      ; vpermq zmm0, zmm1, 0x1b
    62 f2 75 48 76 c2         ; vpermi2d zmm0, zmm1, zmm2
    62 f1 74 48 c6 c2 44      ; vshufps zmm0, zmm1, zmm2, 0x44
    62 f1 75 48 f6 c2         ; vpsadbw zmm0, zmm1, zmm2
    62 f1 74 48 58 c2         ; vaddps zmm0, zmm1, zmm2
    62 f2 f5 48 b8 c2         ; vfmadd231pd zmm0, zmm1, zmm2
    62 f2 7e 48 39 c8         ; vpmovd2m k1, zmm0
    62 f2 7d 48 79 07         ; vpbroadcastw zmm0, word ptr [rdi]
    62 f2 7d 48 18 07         ; vbroadcastss zmm0, dword ptr [rdi]
    62 f2 fd 48 19 07         ; vbroadcastsd zmm0, qword ptr [rdi]
    62 f2 7d 48 1a 07         ; vbroadcastf32x4 zmm0, xmmword ptr [rdi]
    c5 f8 77                  ; vzeroupper
    c3                        ; ret
  `);
  const dec = decodeLeaf(bytes);
  assert.equal(dec.ok, true, dec.ok ? "" : dec.message);
  if (!dec.ok) return;

  const cross = crossCheck(bytes, dec.insns);
  assert.equal(cross.ok, true, cross.ok ? "" : cross.message);

  // Verify alignment requirements: vmovups/vmovdqu16/vpcompressd = 1B, vmovdqa32/vmovaps = 64B
  assert.equal(dec.insns[0]!.memAccess[0]!.requiredAlign, 1);
  assert.equal(dec.insns[3]!.memAccess[0]!.requiredAlign, 64);
  assert.equal(dec.insns[4]!.memAccess[0]!.requiredAlign, 1);
  assert.equal(dec.insns[5]!.memAccess[0]!.requiredAlign, 64);

  // Verify Tuple1 Scalar disp8*N scaling on vpcompressd/q and vpexpandd/q
  assert.equal(dec.insns[6]!.opName, "vpcompressd");
  assert.equal(dec.insns[6]!.memAccess[0]!.disp, 4);
  assert.equal(dec.insns[6]!.memAccess[0]!.width, 64);
  assert.equal(dec.insns[7]!.opName, "vpcompressq");
  assert.equal(dec.insns[7]!.memAccess[0]!.disp, 16);
  assert.equal(dec.insns[8]!.opName, "vpexpandd");
  assert.equal(dec.insns[8]!.memAccess[0]!.disp, 4);
  assert.equal(dec.insns[9]!.opName, "vpexpandq");
  assert.equal(dec.insns[9]!.memAccess[0]!.disp, 16);

  // High-bank zmm16 on vpternlogd and vpermi2d dst read
  assert.equal(dec.insns[10]!.dstReg, "zmm16");
  assert.ok(dec.insns[10]!.readsRegs.includes("zmm16"));
  assert.ok(dec.insns[13]!.readsRegs.includes("zmm0"));

  // Raw-byte ISA scanner stays synchronized across EVEX imm8 including vshufps (0xc6)
  const scanned = scanX64RequiredIsaBytes(bytes, true);
  assert.equal(scanned.ok, true, scanned.ok ? "" : scanned.message);
  if (scanned.ok) {
    assert.equal(scanned.level, "x86-64-v4");
    assert.ok((scanned.featuresMask & X64_FEAT_V4) !== 0);
  }

  // Negative architectural encodings:
  assertBothFail(parseHex("62 f2 75 08 36 c2 c3"), "128-bit vpermd (#UD)");
  assertBothFail(parseHex("62 f3 fd 08 00 c1 1b c3"), "128-bit vpermq imm8 (#UD)");
  assertBothFail(parseHex("62 f2 fd 08 19 07 c3"), "128-bit vbroadcastsd (#UD)");
  assertBothFail(parseHex("62 f2 7d 08 1a 07 c3"), "128-bit vbroadcastf32x4 (#UD)");
  assertBothFail(parseHex("62 f2 7d c9 8b 07 c3"), "zero-masked memory vpcompressd (#UD)");
  assertBothFail(parseHex("62 f1 7c c9 11 07 c3"), "zero-masked memory vmovups store (#UD)");
  assertBothFail(parseHex("62 f1 75 49 f6 c2 c3"), "masked vpsadbw (#UD)");
  assertBothFail(parseHex("62 f2 76 48 39 c8 c3"), "vpmovd2m with non-zero vvvv (#UD)");
  assertBothFail(parseHex("62 f2 7e 48 39 0f c3"), "vpmovd2m with memory source (#UD)");

  // Profile gating: AVX2 profiles refuse EVEX forms; vpgatherdd stays refused under AVX-512;
  // vmovaps enforces 64B alignment under contract.
  const avx2 = profileById("zerolang-avx2-v1")!;
  const avx512 = profileById("zerolang-avx512-v1")!;
  const avx512v2 = profileById("zerolang-avx512-v2")!;

  const vpadddLeaf = parseHex(`
    62 f1 7d 48 ef c0         ; vpxord zmm0, zmm0, zmm0
    62 f1 7d 48 fe c0         ; vpaddd zmm0, zmm0, zmm0
    c5 f8 77                  ; vzeroupper
    31 c0                     ; xor eax, eax
    c3                        ; ret
  `);
  assert.equal(verifyLeaf(vpadddLeaf, avx2).ok, false);
  assert.equal(verifyLeaf(vpadddLeaf, avx512).ok, true);
  assert.equal(verifyLeaf(vpadddLeaf, avx512v2).ok, true);

  // vpgatherdd remains refused in zerolang-avx512-v1 and zerolang-avx512-v2
  const gatherLeaf = parseHex(`
    62 f1 7d 48 ef c0         ; vpxord zmm0, zmm0, zmm0
    62 f1 7d 48 ef c9         ; vpxord zmm1, zmm1, zmm1
    c5 f8 92 c8               ; kmovw k1, eax
    62 f2 7d 49 90 04 8f      ; vpgatherdd zmm0{k1}, dword ptr [rdi+zmm1*4]
    c5 f8 77                  ; vzeroupper
    c3                        ; ret
  `);
  assert.equal(verifyLeaf(gatherLeaf, avx512).ok, false);
  assert.equal(verifyLeaf(gatherLeaf, avx512v2).ok, false);

  // Alignment check on vmovaps zmm0, [rdi] (requires 64B alignment)
  const vmovapsLeaf = parseHex(`
    62 f1 7c 48 28 07         ; vmovaps zmm0, zmmword ptr [rdi]
    c3                        ; ret
  `);
  const makeAlignContract = (align: number): RoutineContract => {
    const raw = {
      schema: "zerolang-contract-v2",
      id: "test/evex_align",
      version: "0.0.0",
      target: "linux-x86_64",
      isa_profile: "zerolang-avx512-v1",
      verification_mode: "self_verified",
      code_sha256: "sha256:" + createHash("sha256").update(Buffer.from(vmovapsLeaf)).digest("hex"),
      code_bytes: vmovapsLeaf.length,
      rodata: null,
      allowed_entry_offsets: [0],
      abi: {
        params: [
          {
            reg: "rdi",
            name: "buf",
            kind: "ptr",
            access: "read",
            regions: ["buf"],
            span_bytes: { op: "const", value: 64 },
            align,
            nullable: false,
          },
        ],
        returns: [],
        clobbers: ["xmm0", "flags"],
        preserves: ["rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp", "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15"],
        stack_bytes: 0,
        stack_align: 8,
      },
      memory: {
        side_effect_class: "pure",
        disjoint_pairs: [],
        writes_only_declared_params: true,
      },
      termination: {
        kind: "straight_line",
        max_iterations: { op: "const", value: 0 },
      },
    };
    const parsed = parseJson(JSON.stringify(raw));
    assert.equal(parsed.ok, true);
    if (!parsed.ok) throw new Error("parseJson failed");
    const validated = validateContract(parsed.value);
    assert.equal(validated.ok, true);
    if (!validated.ok) throw new Error("validateContract failed");
    return validated.value;
  };
  const r32 = verifyLeaf(vmovapsLeaf, avx512, null, makeAlignContract(32));
  assert.equal(r32.ok, false);
  assert.equal(r32.code, "unaligned-memory-access");
  const r64 = verifyLeaf(vmovapsLeaf, avx512, null, makeAlignContract(64));
  assert.equal(r64.ok, true, r64.ok ? "" : r64.message);
});

test("+vbmi, +vpopcntdq, and +bitalg forms decode, cross-check, require exact profile features and CPUID bits", () => {
  const avx512Base = profileById("zerolang-avx512-v1")!;
  const avx512Vbmi = profileById("zerolang-avx512-v1+vbmi")!;
  const avx512VbmiV2 = profileById("zerolang-avx512-v2+vbmi")!;
  const kernelVbmi = profileById("zerolang-kernel-avx512-v1+vbmi")!;
  const avx512Popcnt = profileById("zerolang-avx512-v1+vpopcntdq")!;
  const avx512Bitalg = profileById("zerolang-avx512-v1+bitalg")!;

  // +vbmi: vpermb, vpermi2b, vpermt2b
  const vbmiBytes = parseHex(`
    62 f1 7d 48 ef c0         ; vpxord zmm0, zmm0, zmm0
    62 f2 7d 48 8d c0         ; vpermb zmm0, zmm0, zmm0
    62 f2 7d 48 75 c0         ; vpermi2b zmm0, zmm0, zmm0
    62 f2 7d 48 7d c0         ; vpermt2b zmm0, zmm0, zmm0
    c5 f8 77                  ; vzeroupper
    31 c0                     ; xor eax, eax
    c3                        ; ret
  `);
  const vbmiDec = decodeLeaf(vbmiBytes);
  assert.equal(vbmiDec.ok, true);
  if (!vbmiDec.ok) return;
  assert.equal(crossCheck(vbmiBytes, vbmiDec.insns).ok, true);
  assert.deepEqual(requiredCpuFeaturesForInsns(vbmiDec.insns, "linux-x86_64"), ["avx512_vbmi"]);
  const vbmiScan = scanX64RequiredIsaBytes(vbmiBytes, true);
  assert.equal(vbmiScan.ok, true);
  if (vbmiScan.ok) assert.ok((vbmiScan.featuresMask & X64_FEAT_VBMI) !== 0);
  assert.equal(verifyLeaf(vbmiBytes, avx512Base).ok, false);
  assert.equal(verifyLeaf(vbmiBytes, avx512Bitalg).ok, false);
  assert.equal(verifyLeaf(vbmiBytes, avx512Vbmi).ok, true);
  assert.equal(verifyLeaf(vbmiBytes, avx512VbmiV2).ok, true);
  assert.equal(verifyLeaf(vbmiBytes, kernelVbmi).ok, true);

  // +vpopcntdq: vpopcntd (reg & {1to16} broadcast), vpopcntq
  const popcntBytes = parseHex(`
    48 83 fe 08               ; cmp rsi, 8
    72 15                     ; jb +21
    62 f2 7d 58 55 07         ; vpopcntd zmm0, dword ptr [rdi]{1to16}
    62 f2 fd 58 55 0f         ; vpopcntq zmm1, qword ptr [rdi]{1to8}
    62 f2 fd 48 55 c1         ; vpopcntq zmm0, zmm1
    c5 f8 77                  ; vzeroupper
    31 c0                     ; xor eax, eax
    c3                        ; ret
  `);
  const popcntDec = decodeLeaf(popcntBytes);
  assert.equal(popcntDec.ok, true);
  if (!popcntDec.ok) return;
  assert.equal(crossCheck(popcntBytes, popcntDec.insns).ok, true);
  assert.deepEqual(requiredCpuFeaturesForInsns(popcntDec.insns, "linux-x86_64"), ["avx512_vpopcntdq"]);
  const popcntScan = scanX64RequiredIsaBytes(popcntBytes, true);
  assert.equal(popcntScan.ok, true);
  if (popcntScan.ok) assert.ok((popcntScan.featuresMask & X64_FEAT_VPOPCNTDQ) !== 0);
  assert.equal(verifyLeaf(popcntBytes, avx512Base).ok, false);
  assert.equal(verifyLeaf(popcntBytes, avx512Vbmi).ok, false);
  assert.equal(verifyLeaf(popcntBytes, avx512Popcnt).ok, true);

  // +bitalg: vpopcntb, vpopcntw, vpshufbitqmb
  const bitalgBytes = parseHex(`
    62 f1 7d 48 ef c0         ; vpxord zmm0, zmm0, zmm0
    62 f2 7d 48 54 c0         ; vpopcntb zmm0, zmm0
    62 f2 fd 48 54 c0         ; vpopcntw zmm0, zmm0
    62 f2 7d 48 8f c8         ; vpshufbitqmb k1, zmm0, zmm0
    c5 f8 77                  ; vzeroupper
    31 c0                     ; xor eax, eax
    c3                        ; ret
  `);
  const bitalgDec = decodeLeaf(bitalgBytes);
  assert.equal(bitalgDec.ok, true);
  if (!bitalgDec.ok) return;
  assert.equal(crossCheck(bitalgBytes, bitalgDec.insns).ok, true);
  assert.deepEqual(requiredCpuFeaturesForInsns(bitalgDec.insns, "linux-x86_64"), ["avx512_bitalg"]);
  const bitalgScan = scanX64RequiredIsaBytes(bitalgBytes, true);
  assert.equal(bitalgScan.ok, true);
  if (bitalgScan.ok) assert.ok((bitalgScan.featuresMask & X64_FEAT_BITALG) !== 0);
  assert.equal(verifyLeaf(bitalgBytes, avx512Base).ok, false);
  assert.equal(verifyLeaf(bitalgBytes, avx512Popcnt).ok, false);
  assert.equal(verifyLeaf(bitalgBytes, avx512Bitalg).ok, true);

  // Negative sub-extension encodings:
  assertBothFail(parseHex("62 f2 75 48 55 c0 c3"), "vpopcntd with non-zero vvvv (#UD)");
  assertBothFail(parseHex("62 f2 7d ca 8f c8 c3"), "zero-masked vpshufbitqmb (#UD)");

  // Honest formal ISA reference grade for AVX-512 stays sampled_preprint
  const refEval = evaluateIsaReferenceCoverage("x86_64", ["base", "avx512"]);
  assert.equal(refEval.mechanized_certified_allowed, false);
  assert.ok(refEval.premises.includes("isa_reference_sampled:avx512"));
});

test("third-decoder mnemonic map, operand projection, and broadcast disagreement detection stay in lockstep", () => {
  const bytes = parseHex(`
    62 f1 75 58 fe 47 01      ; vpaddd zmm0, zmm1, dword ptr [rdi+4]{1to16}
    62 f1 7d d9 72 57 01 03   ; vpsrld zmm0{k1}{z}, dword ptr [rdi+4]{1to16}, 3
    62 f3 75 58 25 47 01 96   ; vpternlogd zmm0, zmm1, dword ptr [rdi+4]{1to16}, 0x96
    62 f2 7d 49 8b 47 01      ; vpcompressd zmmword ptr [rdi+4]{k1}, zmm0
    62 f2 75 48 8d c2         ; vpermb zmm0, zmm1, zmm2
    62 f2 7d 58 55 47 01      ; vpopcntd zmm0, dword ptr [rdi+4]{1to16}
    62 f2 7d 48 8f c8         ; vpshufbitqmb k1, zmm0, zmm0
  `);
  const dec = decodeLeaf(bytes);
  assert.equal(dec.ok, true);
  if (!dec.ok) return;

  for (const insn of dec.insns) {
    const zClass = classifyZydisMnemonic(insn.opName, true, false);
    assert.equal(zClass, insn.opClass, `Zydis mnemonic map must match opClass for ${insn.opName}`);
  }
  // Ensure vpshufbitqmb does not collide with vpshufb prefix
  assert.equal(classifyZydisMnemonic("vpshufbitqmb", true, false), "evex_cmp");
  assert.equal(classifyZydisMnemonic("vpshufb", true, false), "evex_shuffle");

  // Broadcast memory operand projects as 32-bit memory operand with scaled disp=4
  const vpadddOps = ourOperands(dec.insns[0]!);
  assert.deepEqual(vpadddOps[2], { kind: "memory", base: "rdi", index: null, scale: 1, disp: 4, bits: 32 });

  // Masked EVEX memory-source broadcast shift projects as [zmm0, k1, [rdi+4] (32-bit), imm 3]
  const shiftOps = ourOperands(dec.insns[1]!);
  assert.equal(shiftOps.length, 4);
  assert.deepEqual(shiftOps[2], { kind: "memory", base: "rdi", index: null, scale: 1, disp: 4, bits: 32 });
  assert.deepEqual(shiftOps[3], { kind: "immediate", value: 3 });

  // vpcompressd projects as [[rdi+4] (512-bit, T1S disp=4), k1, zmm0]
  const compOps = ourOperands(dec.insns[3]!);
  assert.equal(compOps.length, 3);
  assert.deepEqual(compOps[0], { kind: "memory", base: "rdi", index: null, scale: 1, disp: 4, bits: 512 });

  // Cross-check catches a synthetic broadcast mismatch fail-closed
  const oracle = decodeWithOracle(bytes);
  assert.equal(oracle.ok, true);
  if (!oracle.ok) return;
  const tamperedOracle = {
    ...oracle.insns[0]!,
    operands: oracle.insns[0]!.operands.replace("{1to16}", ""),
  };
  const diffs = compareWithOracle([dec.insns[0]!], [tamperedOracle]);
  assert.equal(diffs.length, 1);
  assert.equal(diffs[0]!.field, "operands");
  assert.equal(diffs[0]!.ours, "{1toN}");
  assert.equal(diffs[0]!.oracle, "unbroadcast");

  // Segment-prefixed EVEX (e.g. `gs:` 0x65 before 0x62) must classify as EVEX in both crossCheck and third-decoder compare
  for (const hex of [
    "65 62 f2 fd 0a 29 89 00 00 00 80", // masked vpcmpeqq k1{k2}, xmm0, gs:[rcx-0x80000000]
    "65 62 f2 fd 08 29 89 00 00 00 80", // unmasked vpcmpeqq k1, xmm0, gs:[rcx-0x80000000]
  ]) {
    const segBytes = parseHex(hex);
    const segDec = decodeLeaf(segBytes);
    assert.equal(segDec.ok, true);
    if (!segDec.ok) continue;
    assert.equal(crossCheck(segBytes, segDec.insns).ok, true);
    const maskReg = hex.includes("0a") ? "k2" : "k0";
    const outsideDis = compareAgainstOutside(segBytes, segDec.insns, [
      {
        offset: 0,
        length: segBytes.length,
        mnemonic: "vpcmpeqq",
        operands: [
          { kind: "register", name: "k1", bits: 64, highByte: false },
          { kind: "register", name: maskReg, bits: 64, highByte: false },
          { kind: "register", name: "xmm0", bits: 128, highByte: false },
          { kind: "memory", base: "rcx", index: null, scale: 1, disp: -2147483648, bits: 128 },
        ],
      },
    ]);
    assert.deepEqual(outsideDis, [], `segment-prefixed EVEX ${hex} must have 0 third-decoder disagreements`);
  }
});
