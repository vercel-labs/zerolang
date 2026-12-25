/**
 * Decoder metadata tests for x86-64:
 *   - `condition` on all 16 `setcc` and `cmovcc` encodings
 *   - `shiftCountKind` distinguishing `"one"`, `"imm"`, and `"reg"` on shifts and rotates
 *   - `ctrlReg` on 3-operand BMI forms (`bzhi`, `bextr`, `shlx`) vs non-BMI forms
 *   - `x64DecodedForms()` uniqueness and coverage over representative decoded instructions
 */
import { test } from "node:test";
import assert from "node:assert/strict";

import { decodeLeaf, x64DecodedForms } from "../src/verify/decode-x64.ts";

const EXPECTED_CONDITIONS: readonly string[] = [
  "o", "no", "b", "ae", "e", "ne", "be", "a",
  "s", "ns", "p", "np", "l", "ge", "le", "g",
];

test("setcc and cmovcc populate condition for all 16 condition codes", () => {
  for (let cc = 0; cc < 16; cc++) {
    const setDec = decodeLeaf([0x0f, 0x90 + cc, 0xc0]); // set<cc> al
    assert.equal(setDec.ok, true);
    if (setDec.ok) {
      assert.equal(setDec.insns[0]?.opName, "setcc");
      assert.equal(setDec.insns[0]?.condition, EXPECTED_CONDITIONS[cc]);
      assert.equal(setDec.insns[0]?.dstReg, "al");
    }

    const cmovDec = decodeLeaf([0x0f, 0x40 + cc, 0xc1]); // cmov<cc> eax, ecx
    assert.equal(cmovDec.ok, true);
    if (cmovDec.ok) {
      assert.equal(cmovDec.insns[0]?.opName, "cmovcc");
      assert.equal(cmovDec.insns[0]?.condition, EXPECTED_CONDITIONS[cc]);
      assert.equal(cmovDec.insns[0]?.dstReg, "eax");
      assert.equal(cmovDec.insns[0]?.srcReg, "ecx");
    }
  }
});

test("shiftCountKind distinguishes one, imm, and reg forms on shifts and rotates", () => {
  const cases: readonly { name: string; bytes: number[]; opClass: string; opName: string; kind: "one" | "imm" | "reg"; imm: number | null }[] = [
    { name: "shl eax, 1", bytes: [0xd1, 0xe0], opClass: "shift", opName: "shl", kind: "one", imm: 1 },
    { name: "shl eax, 7", bytes: [0xc1, 0xe0, 0x07], opClass: "shift", opName: "shl", kind: "imm", imm: 7 },
    { name: "shl eax, cl", bytes: [0xd3, 0xe0], opClass: "shift", opName: "shl", kind: "reg", imm: null },
    { name: "shr r8, 1", bytes: [0x49, 0xd1, 0xe8], opClass: "shift", opName: "shr", kind: "one", imm: 1 },
    { name: "sar ecx, cl", bytes: [0xd3, 0xf9], opClass: "shift", opName: "sar", kind: "reg", imm: null },
    // Critical distinction: rol ecx, 1 and rol ecx, cl both leave immediate === null
    { name: "rol ecx, 1", bytes: [0xd1, 0xc1], opClass: "rotate", opName: "rol", kind: "one", imm: null },
    { name: "rol ecx, 7", bytes: [0xc1, 0xc1, 0x07], opClass: "rotate", opName: "rol", kind: "imm", imm: 7 },
    { name: "rol ecx, cl", bytes: [0xd3, 0xc1], opClass: "rotate", opName: "rol", kind: "reg", imm: null },
    { name: "ror eax, 1", bytes: [0xd1, 0xc8], opClass: "rotate", opName: "ror", kind: "one", imm: null },
    { name: "ror eax, cl", bytes: [0xd3, 0xc8], opClass: "rotate", opName: "ror", kind: "reg", imm: null },
  ];

  for (const c of cases) {
    const dec = decodeLeaf(c.bytes);
    assert.equal(dec.ok, true, c.name);
    if (!dec.ok) continue;
    const ins = dec.insns[0];
    assert.equal(ins?.opClass, c.opClass, c.name);
    assert.equal(ins?.opName, c.opName, c.name);
    assert.equal(ins?.shiftCountKind, c.kind, c.name);
    assert.equal(ins?.immediate, c.imm, c.name);
  }

  // Non-shift instruction leaves shiftCountKind undefined
  const addDec = decodeLeaf([0x01, 0xc8]); // add eax, ecx
  assert.equal(addDec.ok, true);
  if (addDec.ok) {
    assert.equal(addDec.insns[0]?.shiftCountKind, undefined);
    assert.equal(addDec.insns[0]?.ctrlReg, undefined);
  }
});

test("ctrlReg names the vvvv control operand on BMI forms (bzhi, bextr, shlx) and is absent on blsr", () => {
  // bzhi eax, ecx, edx: c4 e2 68 f5 c1 (vvvv = ~0xd = 2 -> edx)
  const bzhi32 = decodeLeaf([0xc4, 0xe2, 0x68, 0xf5, 0xc1]);
  assert.equal(bzhi32.ok, true);
  if (bzhi32.ok) {
    assert.equal(bzhi32.insns[0]?.opName, "bzhi");
    assert.equal(bzhi32.insns[0]?.dstReg, "eax");
    assert.equal(bzhi32.insns[0]?.srcReg, "ecx");
    assert.equal(bzhi32.insns[0]?.ctrlReg, "edx");
  }

  // bextr rax, rcx, rdx: c4 e2 e8 f7 c1 (W=1, vvvv = 2 -> rdx)
  const bextr64 = decodeLeaf([0xc4, 0xe2, 0xe8, 0xf7, 0xc1]);
  assert.equal(bextr64.ok, true);
  if (bextr64.ok) {
    assert.equal(bextr64.insns[0]?.opName, "bextr");
    assert.equal(bextr64.insns[0]?.ctrlReg, "rdx");
  }

  // shlx eax, ecx, edx: c4 e2 69 f7 c1 (pp=1, W=0, vvvv = 2 -> edx)
  const shlx32 = decodeLeaf([0xc4, 0xe2, 0x69, 0xf7, 0xc1]);
  assert.equal(shlx32.ok, true);
  if (shlx32.ok) {
    assert.equal(shlx32.insns[0]?.opName, "shlx");
    assert.equal(shlx32.insns[0]?.ctrlReg, "edx");
  }

  // Negative: unary blsr eax, ecx (c4 e2 78 f3 c9) has no ctrlReg
  const blsr = decodeLeaf([0xc4, 0xe2, 0x78, 0xf3, 0xc9]);
  assert.equal(blsr.ok, true);
  if (blsr.ok) {
    assert.equal(blsr.insns[0]?.opName, "blsr");
    assert.equal(blsr.insns[0]?.ctrlReg, undefined);
  }
});

test("x64DecodedForms exports unique tuples covering scalar, rotate, xchg, SSE, AVX2, BMI, kmask, and EVEX forms", () => {
  const forms = x64DecodedForms();
  assert.ok(forms.length >= 150, `expected >= 150 forms, got ${String(forms.length)}`);

  const seen = new Set<string>();
  for (const f of forms) {
    const key = `${f.opClass}:${f.opName}:${f.countForm}`;
    assert.equal(seen.has(key), false, `duplicate form ${key}`);
    seen.add(key);
  }

  const samples: readonly number[][] = [
    [0x31, 0xc0],                                     // xor eax, eax
    [0x48, 0x11, 0xc8],                               // adc rax, rcx
    [0x49, 0x83, 0xd3, 0x00],                         // adc r11, 0
    [0x87, 0xc8],                                     // xchg eax, ecx
    [0x87, 0x07],                                     // xchg [rdi], eax
    [0xd1, 0xc1],                                     // rol ecx, 1
    [0xd3, 0xc1],                                     // rol ecx, cl
    [0x0f, 0x94, 0xc0],                               // sete al
    [0x0f, 0x44, 0xc1],                               // cmove eax, ecx
    [0x66, 0x0f, 0xef, 0xc0],                         // pxor xmm0, xmm0
    [0xf3, 0x0f, 0x58, 0xc0],                         // addss xmm0, xmm0
    [0xc5, 0xf8, 0x77],                               // vzeroupper
    [0xc4, 0xe2, 0x68, 0xf5, 0xc1],                   // bzhi eax, ecx, edx
    [0xc5, 0xf8, 0x92, 0xc8],                         // kmovw k1, eax
    [0x62, 0xf1, 0x7d, 0x48, 0xef, 0xc0],             // vpxord zmm0, zmm0, zmm0
    [0x66, 0x99],                                     // cwd
    [0x0f, 0x12, 0xc1],                               // movhlps xmm0, xmm1
    [0x0f, 0x16, 0xc1],                               // movlhps xmm0, xmm1
    [0x62, 0xf1, 0x7d, 0x48, 0x72, 0xf0, 0x04],       // vpslld zmm0, zmm0, 4
  ];

  for (const bytes of samples) {
    const dec = decodeLeaf(bytes);
    assert.equal(dec.ok, true);
    if (!dec.ok) continue;
    const ins = dec.insns[0]!;
    const form =
      ins.opClass === "shift" || ins.opClass === "rotate"
        ? ins.shiftCountKind === "reg" ? "reg" : "imm"
        : ins.opClass === "xchg"
          ? ins.memAccess.length > 0 ? "mem" : "reg"
          : "any";
    const matched = seen.has(`${ins.opClass}:${ins.opName}:${form}`) || seen.has(`${ins.opClass}:${ins.opName}:any`);
    assert.equal(matched, true, `missing form for ${ins.opClass}:${ins.opName}:${form}`);
  }
});
