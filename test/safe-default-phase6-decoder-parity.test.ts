import { test } from "node:test";
import assert from "node:assert/strict";

import { crossCheck } from "../src/verify/cross-check.ts";
import { decodeLeaf } from "../src/verify/decode-x64.ts";
import {
  avx2ProfileVerdict,
  avx512ProfileVerdict,
  funcV2ProfileVerdict,
  leafProfileVerdict,
  moduleProfileVerdict,
  simdProfileVerdict,
} from "../src/verify/isa-profile.ts";

function hexBytes(hex: string): number[] {
  const clean = hex.replace(/\s+/g, "");
  const out: number[] = [];
  for (let i = 0; i < clean.length; i += 2) {
    out.push(Number.parseInt(clean.slice(i, i + 2), 16));
  }
  return out;
}

test("EVEX vpbroadcastb from GPR decodes R' high registers zmm16..zmm31 in exact oracle parity", () => {
  // Exact bytes from 0grep 0x1a81: `62 62 7d 48 7a fa` -> `vpbroadcastb zmm31, edx`
  const exact = [0x62, 0x62, 0x7d, 0x48, 0x7a, 0xfa];
  const dec = decodeLeaf(exact);
  assert.equal(dec.ok, true);
  if (dec.ok) {
    assert.equal(dec.insns.length, 1);
    assert.equal(dec.insns[0]!.opName, "vpbroadcastb");
    assert.equal(dec.insns[0]!.dstReg, "zmm31");
    assert.equal(dec.insns[0]!.srcReg, "edx");
    const cc = crossCheck(exact, dec.insns);
    assert.equal(cc.ok, true, `oracle disagreement: ${cc.ok ? "" : cc.message}`);
  }

  // Sweep all 32 destination registers zmm0..zmm31 with src=edx (rm=2)
  for (let reg = 0; reg < 32; reg++) {
    const rBit = (reg & 8) ? 0 : 0x80; // EVEX.R (inverted)
    const rPrime = (reg & 16) ? 0 : 0x10; // EVEX.R' (inverted)
    const p0 = rBit | 0x40 | 0x20 | rPrime | 0x02; // X=1, B=1, map=0F38 (2)
    const modrm = 0xc0 | ((reg & 7) << 3) | 2; // mod=3, reg=low3, rm=edx(2)
    const bytes = [0x62, p0, 0x7d, 0x48, 0x7a, modrm];
    const d = decodeLeaf(bytes);
    assert.equal(d.ok, true, `reg=${reg} decode failed`);
    if (d.ok) {
      assert.equal(d.insns[0]!.dstReg, `zmm${reg}`);
      const c = crossCheck(bytes, d.insns);
      assert.equal(c.ok, true, `reg=${reg} oracle disagreement: ${c.ok ? "" : c.message}`);
    }
  }

  // Masked EVEX vpbroadcastb (aaa=1) decodes with evexMask=1 and matches oracle, while {k0}{z} (#UD) fails closed!
  const masked = [0x62, 0x62, 0x7d, 0x49, 0x7a, 0xfa];
  const mDec = decodeLeaf(masked);
  assert.equal(mDec.ok, true);
  if (mDec.ok) {
    assert.equal(mDec.insns[0]!.evexMask, 1);
    assert.equal(crossCheck(masked, mDec.insns).ok, true);
  }
  const zeroK0 = [0x62, 0x62, 0x7d, 0xc8, 0x7a, 0xfa];
  const bad = decodeLeaf(zeroK0);
  assert.equal(bad.ok, false);
  assert.equal(bad.code, "opcode-not-allowed");
});

test("0grep Phase 6 x86-64 decoder parity: all 12 closed instruction families decode and cross-check cleanly", () => {
  const positive: readonly { label: string; hex: string; opName: string; opClass: string }[] = [
    { label: "push imm8", hex: "6a 01", opName: "push", opClass: "push" },
    { label: "push imm8 -1", hex: "6a ff", opName: "push", opClass: "push" },
    { label: "push imm32", hex: "68 00 00 01 00", opName: "push", opClass: "push" },
    { label: "push [rdi+0x18]", hex: "ff 77 18", opName: "push", opClass: "push" },
    { label: "push [r15+disp32]", hex: "41 ff b7 b0 f2 14 00", opName: "push", opClass: "push" },
    { label: "pop [rdx+0x8]", hex: "8f 42 08", opName: "pop", opClass: "pop" },
    { label: "pop [r15+disp32]", hex: "41 8f 87 b0 f2 14 00", opName: "pop", opClass: "pop" },
    { label: "lodsb", hex: "ac", opName: "lodsb", opClass: "string" },
    { label: "lodsw", hex: "66 ad", opName: "lodsw", opClass: "string" },
    { label: "lodsd", hex: "ad", opName: "lodsd", opClass: "string" },
    { label: "lodsq", hex: "48 ad", opName: "lodsq", opClass: "string" },
    { label: "stosb", hex: "aa", opName: "stosb", opClass: "string" },
    { label: "scasb", hex: "ae", opName: "scasb", opClass: "string" },
    { label: "cmpsb", hex: "a6", opName: "cmpsb", opClass: "string" },
    { label: "rep stosw", hex: "f3 66 ab", opName: "stosw", opClass: "string" },
    { label: "sbb rsi, rsi", hex: "48 19 f6", opName: "sbb", opClass: "sbb" },
    { label: "sbb al, al", hex: "18 c0", opName: "sbb", opClass: "sbb" },
    { label: "sbb r11, 0", hex: "49 83 db 00", opName: "sbb", opClass: "sbb" },
    { label: "pushfq", hex: "9c", opName: "pushfq", opClass: "flags" },
    { label: "popfq", hex: "9d", opName: "popfq", opClass: "flags" },
    { label: "cmc", hex: "f5", opName: "cmc", opClass: "flags" },
    { label: "xchg edx, eax", hex: "92", opName: "xchg", opClass: "xchg" },
    { label: "xchg rdx, rax", hex: "48 92", opName: "xchg", opClass: "xchg" },
    { label: "rex.W nop", hex: "48 90", opName: "nop", opClass: "nop" },
    { label: "multi-byte nop 3B", hex: "0f 1f 00", opName: "nop", opClass: "nop" },
    { label: "multi-byte nop 5B", hex: "0f 1f 44 00 00", opName: "nop", opClass: "nop" },
    { label: "multi-byte nop 6B", hex: "66 0f 1f 44 00 00", opName: "nop", opClass: "nop" },
    { label: "multi-byte nop 11B", hex: "66 66 2e 0f 1f 84 00 00 00 00 00", opName: "nop", opClass: "nop" },
    { label: "addr32 lea edx, [eax-0x41]", hex: "67 8d 50 bf", opName: "lea", opClass: "lea" },
    { label: "addr32 lea r9d, [r8d-0x4]", hex: "67 45 8d 48 fc", opName: "lea", opClass: "lea" },
    { label: "blsr rax, rax", hex: "c4 e2 f8 f3 c8", opName: "blsr", opClass: "bmi" },
    { label: "shlx rax, rax, rcx", hex: "c4 e2 f1 f7 c0", opName: "shlx", opClass: "bmi" },
    { label: "kxnorw k5, k5, k5", hex: "c5 d4 46 ed", opName: "kxnorw", opClass: "kmask" },
    { label: "masked vpcmpub", hex: "62 f3 55 49 3e cb 02", opName: "vpcmpub", opClass: "evex_cmp" },
    { label: "masked vpshufb", hex: "62 f2 25 4a 00 e1", opName: "vpshufb", opClass: "evex_shuffle" },
    { label: "vpmovzxwd zmm2, ymm0", hex: "62 f2 7d 48 33 d0", opName: "vpmovzxwd", opClass: "evex_mov" },
    { label: "vpsrld zmm2, zmm2, 0x10", hex: "62 f1 6d 48 72 d2 10", opName: "vpsrld", opClass: "evex_shift" },
    { label: "vpslld zmm3, zmm3, 0x10", hex: "62 f1 65 48 72 f3 10", opName: "vpslld", opClass: "evex_shift" },
    { label: "vpmulld zmm2, zmm2, zmm10", hex: "62 d2 6d 48 40 d2", opName: "vpmulld", opClass: "evex_arith" },
    { label: "vpsllvd zmm4, zmm12, zmm4", hex: "62 f2 1d 48 47 e4", opName: "vpsllvd", opClass: "evex_shift" },
    { label: "vptestmd k1, zmm5, zmm4", hex: "62 f2 55 48 27 cc", opName: "vptestmd", opClass: "evex_cmp" },
    { label: "vpbroadcastd zmm0, eax", hex: "62 f2 7d 48 7c c0", opName: "vpbroadcastd", opClass: "evex_broadcast" },
    { label: "vpbroadcastq zmm6, r10", hex: "62 d2 fd 48 7c f2", opName: "vpbroadcastq", opClass: "evex_broadcast" },
    { label: "vpgatherdd zmm5{k5}, [r8+zmm3*4]", hex: "62 d2 7d 4d 90 2c 98", opName: "vpgatherdd", opClass: "evex_gather" },
  ];

  for (const item of positive) {
    const bytes = hexBytes(item.hex);
    const dec = decodeLeaf(bytes);
    assert.equal(dec.ok, true, `${item.label} (${item.hex}): ${dec.ok ? "" : dec.message}`);
    if (dec.ok) {
      assert.equal(dec.insns.length, 1, `${item.label}: expected 1 insn`);
      const insn = dec.insns[0]!;
      assert.equal(insn.length, bytes.length, `${item.label}: length`);
      assert.equal(insn.opName, item.opName, `${item.label}: opName`);
      assert.equal(insn.opClass, item.opClass, `${item.label}: opClass`);
      const cc = crossCheck(bytes, dec.insns);
      assert.equal(cc.ok, true, `${item.label} crossCheck failed: ${cc.ok ? "" : cc.message}`);
    }
  }
});

test("0grep Phase 6 x86-64 decoder parity: policy profiles stay fail-closed and malformed encodings fail closed", () => {
  const mustRefuseEveryProfile: readonly string[] = [
    "6a 01",                   // push imm8
    "68 00 00 01 00",          // push imm32
    "ff 77 18",                // push [rdi+0x18]
    "8f 42 08",                // pop [rdx+0x8]
    "ac",                      // lodsb
    "f3 66 ab",                // rep stosw
    "48 19 f6",                // sbb rsi, rsi
    "49 83 db 00",             // sbb r11, 0
    "9c",                      // pushfq
    "9d",                      // popfq
    "f5",                      // cmc
    "67 8d 50 bf",             // addr32 lea
    "62 d2 7d 4d 90 2c 98",    // vpgatherdd
  ];

  const verdicts = [
    leafProfileVerdict,
    funcV2ProfileVerdict,
    simdProfileVerdict,
    moduleProfileVerdict,
    avx2ProfileVerdict,
    avx512ProfileVerdict,
  ];
  for (const hex of mustRefuseEveryProfile) {
    const dec = decodeLeaf(hexBytes(hex));
    assert.equal(dec.ok, true, `expected decode ok for ${hex}`);
    if (dec.ok) {
      for (const check of verdicts) {
        const v = check(dec.insns[0]!);
        assert.equal(v.ok, false, `profile ${check.name} must refuse ${hex}`);
      }
    }
  }

  // Malformed or disallowed prefix/opcode combinations must fail closed at decode time.
  const mustFailDecode: readonly string[] = [
    "66 66 90",                // repeated 66 on non-0f1f
    "2e 90",                   // CS segment on non-0f1f
    "67 89 c0",                // addr32 on non-lea
    "67 8d 05 00 00 00 00",    // addr32 eip-relative lea
    "f3 66 90",                // f3 66 on non-string
    "0f 1f 08",                // 0f 1f /1
    "8f 08",                   // 8f /1
    "62 d2 7d 48 90 2c 98",    // vpgatherdd with k0 mask
    "62 f2 7d 4d 90 2c 28",    // vpgatherdd dst == index (zmm5 == zmm5)
    "62 f1 7d 49 73 d9 04",    // masked vpsrldq (#UD)
    "62 f2 7e 4a 29 c8",       // masked vpmovb2m (#UD)
  ];
  for (const hex of mustFailDecode) {
    const dec = decodeLeaf(hexBytes(hex));
    assert.equal(dec.ok, false, `expected decode refusal for ${hex}`);
  }
});
