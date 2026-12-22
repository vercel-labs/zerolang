import { test } from "node:test";
import assert from "node:assert/strict";

import { decodeLeaf } from "../src/verify/decode-x64.ts";
import { decodeWithOracle } from "../src/verify/oracle-x64.ts";
import { crossCheck } from "../src/verify/cross-check.ts";
import { verifyLeaf } from "../src/verify/index.ts";
import { AVX2_PROFILE, AVX512_PROFILE, LEAF_PROFILE } from "../src/verify/isa-profile.ts";
import { compareAgainstOutside } from "../scripts/third-decoder/compare.ts";
import { disassemble, oracleBinary } from "../scripts/third-decoder/oracle.ts";
import { runCli } from "./harness.ts";

function hexBytes(hex: string): number[] {
  return hex
    .trim()
    .split(/\s+/)
    .map((p) => Number.parseInt(p, 16));
}

const zydisBin = oracleBinary();

const AVX2_AND_AVX512_FIXTURES: readonly { name: string; hex: string }[] = [
  // AVX2 additions
  { name: "vpandn ymm0, ymm1, ymm2", hex: "c5 f5 df c2" },
  { name: "vpmaxub ymm3, ymm4, ymm5", hex: "c5 dd de dd" },
  { name: "vmovdqa ymm0, [rdi]", hex: "c5 fd 6f 07" },
  { name: "vmovdqa [rdi], ymm0", hex: "c5 fd 7f 07" },
  { name: "vpbroadcastd ymm0, xmm1", hex: "c4 e2 7d 58 c1" },
  { name: "vpbroadcastd ymm0, [rdi]", hex: "c4 e2 7d 58 07" },
  { name: "vpbroadcastq ymm2, xmm3", hex: "c4 e2 7d 59 d3" },
  // AVX-512 opmask instructions
  { name: "korq k1, k2, k3", hex: "c4 e1 ec 45 cb" },
  { name: "kord k1, k2, k3", hex: "c4 e1 ed 45 cb" },
  { name: "korw k1, k2, k3", hex: "c4 e1 6c 45 cb" },
  { name: "korb k1, k2, k3", hex: "c4 e1 6d 45 cb" },
  { name: "kandq k1, k2, k3", hex: "c4 e1 ec 41 cb" },
  { name: "kandnq k1, k2, k3", hex: "c4 e1 ec 42 cb" },
  { name: "kxorq k1, k2, k3", hex: "c4 e1 ec 47 cb" },
  { name: "knotq k1, k2", hex: "c4 e1 f8 44 ca" },
  { name: "kmovq r8, k1", hex: "c4 61 fb 93 c1" },
  { name: "kmovq k1, r8", hex: "c4 c1 fb 92 c8" },
  { name: "kmovd k1, eax", hex: "c4 e1 7b 92 c8" },
  { name: "kmovd eax, k1", hex: "c4 e1 7b 93 c1" },
  { name: "kmovw k1, eax", hex: "c5 f8 92 c8" },
  { name: "kmovw eax, k1", hex: "c5 f8 93 c1" },
  { name: "kmovb k1, eax", hex: "c5 f9 92 c8" },
  { name: "kmovb eax, k1", hex: "c5 f9 93 c1" },
  { name: "kortestd k1, k2", hex: "c4 e1 f9 98 ca" },
  { name: "kshiftlq k1, k2, 4", hex: "c4 e3 f9 33 ca 04" },
  { name: "kshiftrq k1, k2, 4", hex: "c4 e3 f9 31 ca 04" },
  // EVEX / AVX-512 instructions
  { name: "vpcmpeqb k1, zmm0, zmm1", hex: "62 f1 7d 48 74 c9" },
  { name: "vpcmpeqb k1, zmm0, [rdi+0x40]", hex: "62 f1 7d 48 74 4f 01" },
  { name: "vpcmpgtb k2, zmm1, zmm2", hex: "62 f1 75 48 64 d2" },
  { name: "vpcmpub k1, zmm0, zmm1, 2 (vpcmpleub)", hex: "62 f3 7d 48 3e c9 02" },
  { name: "vptestmb k1, zmm0, zmm1", hex: "62 f2 7d 48 26 c9" },
  { name: "vptestnmb k1, zmm0, zmm1", hex: "62 f2 7e 48 26 c9" },
  { name: "vptestmq k1, zmm0, zmm1", hex: "62 f2 fd 48 27 c9" },
  { name: "vpbroadcastb zmm0, xmm1", hex: "62 f2 7d 48 78 c1" },
  { name: "vpbroadcastb zmm0, byte ptr [rdi+1]", hex: "62 f2 7d 48 78 47 01" },
  { name: "vpbroadcastb zmm0, eax", hex: "62 f2 7d 48 7a c0" },
  { name: "vpbroadcastd zmm0, xmm1", hex: "62 f2 7d 48 58 c1" },
  { name: "vpshufb zmm0, zmm1, zmm2", hex: "62 f2 75 48 00 c2" },
  { name: "vpaddb zmm0, zmm1, zmm2", hex: "62 f1 75 48 fc c2" },
  { name: "vpsubb zmm0, zmm1, zmm2", hex: "62 f1 75 48 f8 c2" },
  { name: "vpminub zmm0, zmm1, zmm2", hex: "62 f1 75 48 da c2" },
  { name: "vpmaxub zmm0, zmm1, zmm2", hex: "62 f1 75 48 de c2" },
  { name: "vpandnd zmm0, zmm1, zmm2", hex: "62 f1 75 48 df c2" },
  { name: "vpandq zmm0, zmm1, zmm2", hex: "62 f1 f5 48 db c2" },
  { name: "vporq zmm0, zmm1, zmm2", hex: "62 f1 f5 48 eb c2" },
  { name: "vpxorq zmm0, zmm1, zmm2", hex: "62 f1 f5 48 ef c2" },
  { name: "vmovdqu32 zmm0, [rdi+0x40]", hex: "62 f1 7e 48 6f 47 01" },
  { name: "vmovdqa64 zmm0, [rdi+0x40]", hex: "62 f1 fd 48 6f 47 01" },
  // Scalar bit ops
  { name: "popcnt rax, rcx", hex: "f3 48 0f b8 c1" },
  { name: "tzcnt rax, rcx", hex: "f3 48 0f bc c1" },
  { name: "lzcnt rax, rcx", hex: "f3 48 0f bd c1" },
];

test("positive: all AVX2, AVX-512, opmask, and bit-op fixtures agree across primary, second, and Zydis decoders", () => {
  const allBytes: number[][] = [];
  const allDec: ReturnType<typeof decodeLeaf>[] = [];
  for (const fx of AVX2_AND_AVX512_FIXTURES) {
    const bytes = hexBytes(fx.hex);
    const dec = decodeLeaf(bytes);
    assert.equal(dec.ok, true, `${fx.name} (${fx.hex}): primary decode failed: ${dec.ok ? "" : dec.message}`);
    const cc = crossCheck(bytes, dec.insns);
    assert.equal(cc.ok, true, `${fx.name} (${fx.hex}): second decoder disagreed: ${cc.ok ? "" : cc.message}`);
    allBytes.push(bytes);
    allDec.push(dec);
  }
  if (zydisBin.ok) {
    const z = disassemble(allBytes);
    if (z.ok === false) {
      assert.fail(z.message);
    }
    for (let i = 0; i < AVX2_AND_AVX512_FIXTURES.length; i++) {
      const fx = AVX2_AND_AVX512_FIXTURES[i]!;
      const dec = allDec[i]!;
      const zCase = z.cases[i];
      if (!dec.ok || zCase === undefined || !zCase.ok) {
        assert.fail(`${fx.name} (${fx.hex}): Zydis rejected encoding`);
      }
      const diffs = compareAgainstOutside(allBytes[i]!, dec.insns, zCase.insns);
      assert.deepEqual(diffs, [], `${fx.name} (${fx.hex}): Zydis disagreement: ${JSON.stringify(diffs)}`);
    }
  }
});

test("positive and negative: AVX2 32-byte scanning loop verifies under zerolang-avx2-v1 and refuses unaligned overshoot", () => {
  // AVX2 32-byte strided scanning loop (`r8 = rsi & -32`, `rcx` aligned to 32, `rcx < r8` => `rcx + 32 <= rsi`):
  //   00: 31 c0                xor eax, eax
  //   02: 49 89 f0             mov r8, rsi
  //   05: 49 83 e0 e0          and r8, -32
  //   09: 31 c9                xor ecx, ecx
  //   0b: c5 f9 ef c0          vpxor xmm0, xmm0, xmm0
  //   0f: c4 e2 7d 78 c0       vpbroadcastb ymm0, xmm0
  //   14: 4c 39 c1             cmp rcx, r8
  //   17: 73 17                jae 0x30 (vzeroupper; ret)
  //   19: c5 fe 6f 0c 0f       vmovdqu ymm1, [rdi + rcx]
  //   1e: c5 f5 74 c8          vpcmpeqb ymm1, ymm1, ymm0
  //   22: c5 fd d7 d1          vpmovmskb edx, ymm1
  //   26: 01 d0                add eax, edx
  //   28: 48 83 c1 20          add rcx, 32
  //   2c: eb e6                jmp 0x14 (rel8 = 0x14 - 0x2e = -26 = 0xe6)
  //   2e: c5 f8 77             vzeroupper  ; wait: jae target 0x2e -> rel8 = 0x2e - 0x19 = 0x15!
  //   31: c3                   ret
  const avx2Loop = [
    0x31, 0xc0,
    0x49, 0x89, 0xf0,
    0x49, 0x83, 0xe0, 0xe0,
    0x31, 0xc9,
    0xc5, 0xf9, 0xef, 0xc0,
    0xc4, 0xe2, 0x7d, 0x78, 0xc0,
    0x4c, 0x39, 0xc1,
    0x73, 0x15,
    0xc5, 0xfe, 0x6f, 0x0c, 0x0f,
    0xc5, 0xf5, 0x74, 0xc8,
    0xc5, 0xfd, 0xd7, 0xd1,
    0x01, 0xd0,
    0x48, 0x83, 0xc1, 0x20,
    0xeb, 0xe6,
    0xc5, 0xf8, 0x77,
    0xc3,
  ];
  const okRes = verifyLeaf(avx2Loop, AVX2_PROFILE);
  assert.equal(okRes.ok, true, `${okRes.code}: ${okRes.message}`);
  assert.equal(okRes.oracle.used, true);

  // CLI parity check
  const cli = runCli([
    "verify-leaf",
    "--profile",
    "zerolang-avx2-v1",
    "--hex",
    avx2Loop.map((b) => b.toString(16).padStart(2, "0")).join(" "),
  ]);
  assert.equal(cli.status, 0, cli.stdout + cli.stderr);

  // Negative 1: mask `-16` (`0xf0`) instead of `-32` (`0xe0`) allows reading 32 bytes when only 16 remain -> MUST fail closed!
  const overshoot = avx2Loop.slice();
  overshoot[8] = 0xf0;
  const badMem = verifyLeaf(overshoot, AVX2_PROFILE);
  assert.equal(badMem.ok, false);
  assert.equal(badMem.code, "illegal-memory-access");

  // Negative 2: frozen `zerolang-leaf-v1` still refuses AVX2!
  const refusedLeaf = verifyLeaf(avx2Loop, LEAF_PROFILE);
  assert.equal(refusedLeaf.ok, false);
  assert.equal(refusedLeaf.code, "opcode-not-allowed");
});

test("positive and negative: AVX-512 64-byte scanning loop verifies under zerolang-avx512-v1 and refuses overshoot or downgrade", () => {
  // AVX-512 64-byte strided scanning loop (`r8 = rsi & -64`, `rcx` aligned to 64, `rcx < r8` => `rcx + 64 <= rsi`):
  //   00: 31 c0                    xor eax, eax
  //   02: 49 89 f0                 mov r8, rsi
  //   05: 49 83 e0 c0              and r8, -64
  //   09: 31 c9                    xor ecx, ecx
  //   0b: 62 f2 7d 48 7a c0        vpbroadcastb zmm0, eax
  //   11: 4c 39 c1                 cmp rcx, r8
  //   14: 73 24                    jae 0x3a (vzeroupper; ret)
  //   16: 62 f1 7f 48 6f 0c 0f     vmovdqu8 zmm1, [rdi + rcx]
  //   1d: 62 f1 7d 48 74 c9        vpcmpeqb k1, zmm0, zmm1
  //   23: c4 e1 f4 45 c9           korq k1, k1, k1
  //   28: c4 e1 fb 93 d1           kmovq rdx, k1
  //   2d: f3 48 0f b8 d2           popcnt rdx, rdx
  //   32: 48 01 d0                 add rax, rdx
  //   35: 48 83 c1 40              add rcx, 64
  //   39: eb d6                    jmp 0x11 (rel8 = 0x11 - 0x3b = -42 = 0xd6)
  //   3b: c5 f8 77                 vzeroupper  ; jae target 0x3b -> rel8 = 0x3b - 0x16 = 0x25!
  //   3e: c3                       ret
  const avx512Loop = [
    0x31, 0xc0,
    0x49, 0x89, 0xf0,
    0x49, 0x83, 0xe0, 0xc0,
    0x31, 0xc9,
    0x62, 0xf2, 0x7d, 0x48, 0x7a, 0xc0,
    0x4c, 0x39, 0xc1,
    0x73, 0x25,
    0x62, 0xf1, 0x7f, 0x48, 0x6f, 0x0c, 0x0f,
    0x62, 0xf1, 0x7d, 0x48, 0x74, 0xc9,
    0xc4, 0xe1, 0xf4, 0x45, 0xc9,
    0xc4, 0xe1, 0xfb, 0x93, 0xd1,
    0xf3, 0x48, 0x0f, 0xb8, 0xd2,
    0x48, 0x01, 0xd0,
    0x48, 0x83, 0xc1, 0x40,
    0xeb, 0xd6,
    0xc5, 0xf8, 0x77,
    0xc3,
  ];
  const okRes = verifyLeaf(avx512Loop, AVX512_PROFILE);
  assert.equal(okRes.ok, true, `${okRes.code}: ${okRes.message}`);
  assert.equal(okRes.oracle.used, true);

  // CLI parity check
  const cli = runCli([
    "verify-leaf",
    "--profile",
    "zerolang-avx512-v1",
    "--hex",
    avx512Loop.map((b) => b.toString(16).padStart(2, "0")).join(" "),
  ]);
  assert.equal(cli.status, 0, cli.stdout + cli.stderr);

  // Negative 1: mask `-32` (`0xe0`) instead of `-64` (`0xc0`) allows reading 64 bytes when only 32 remain -> MUST fail closed!
  const overshoot = avx512Loop.slice();
  overshoot[8] = 0xe0;
  const badMem = verifyLeaf(overshoot, AVX512_PROFILE);
  assert.equal(badMem.ok, false);
  assert.equal(badMem.code, "illegal-memory-access");

  // Negative 2: `zerolang-avx2-v1` refuses AVX-512 EVEX instructions!
  const downgraded = verifyLeaf(avx512Loop, AVX2_PROFILE);
  assert.equal(downgraded.ok, false);
  assert.equal(downgraded.code, "opcode-not-allowed");
});

test("negative: invalid VEX and EVEX encodings fail closed in both decoders", () => {
  const invalid: readonly { name: string; hex: string }[] = [
    { name: "EVEX reserved P0 bits set", hex: "62 fd 7d 48 74 c9" },
    { name: "EVEX reserved P1 bit clear", hex: "62 f1 79 48 74 c9" },
    { name: "EVEX zeroing mask set", hex: "62 f1 7d c8 74 c9" },
    { name: "EVEX broadcast/rounding bit set", hex: "62 f1 7d 58 74 c9" },
    { name: "EVEX register above 15 on mask dst (R'=0)", hex: "62 e1 7d 48 74 c9" },
    { name: "EVEX masked vpsrldq (aaa=1, #UD)", hex: "62 f1 7d 49 73 d9 04" },
    { name: "EVEX masked vpmovb2m (aaa=2, #UD)", hex: "62 f2 7e 4a 29 c8" },
    { name: "EVEX zero-masked memory store (#UD)", hex: "62 f1 7f c9 7f 07" },
    { name: "EVEX 128-bit vbroadcasti32x4 (#UD)", hex: "62 f2 7d 08 5a 07" },
    { name: "legacy prefix before VEX", hex: "66 c5 f5 df c2" },
    { name: "REX prefix before EVEX", hex: "48 62 f1 7d 48 74 c9" },
    { name: "kmovq with out-of-range mask k8", hex: "c4 41 fb 93 c1" },
  ];
  for (const fx of invalid) {
    const bytes = hexBytes(fx.hex);
    const d1 = decodeLeaf(bytes);
    const d2 = decodeWithOracle(bytes);
    assert.equal(d1.ok, false, `${fx.name}: primary decoder must refuse`);
    assert.equal(d2.ok, false, `${fx.name}: second decoder must refuse`);
  }
});
