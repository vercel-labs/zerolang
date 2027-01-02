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
import {
  conditionFlagsMask,
  lookupX64FlagSpec,
} from "../src/experimental/prove/side-channel/tables-x64.ts";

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

test("adc, sbb, and all flag-writing x86-64 forms report non-none flagEffect and full carry flag semantics", () => {
  const carryForms: readonly { label: string; bytes: number[]; opName: "adc" | "sbb" }[] = [
    { label: "adc rax, rcx", bytes: [0x48, 0x11, 0xc8], opName: "adc" },
    { label: "adc al, 5", bytes: [0x14, 0x05], opName: "adc" },
    { label: "adc rax, 1", bytes: [0x48, 0x15, 0x01, 0x00, 0x00, 0x00], opName: "adc" },
    { label: "adc rdx, 1", bytes: [0x48, 0x83, 0xd2, 0x01], opName: "adc" },
    { label: "adc rdx, imm32", bytes: [0x48, 0x81, 0xd2, 0x01, 0x00, 0x00, 0x00], opName: "adc" },
    { label: "adc dl, 1", bytes: [0x80, 0xd2, 0x01], opName: "adc" },
    { label: "adc [rdi+8], rax", bytes: [0x48, 0x11, 0x47, 0x08], opName: "adc" },
    { label: "adc rax, [rdi+8]", bytes: [0x48, 0x13, 0x47, 0x08], opName: "adc" },
    { label: "sbb rax, rcx", bytes: [0x48, 0x19, 0xc8], opName: "sbb" },
    { label: "sbb al, 5", bytes: [0x1c, 0x05], opName: "sbb" },
    { label: "sbb rdx, 1", bytes: [0x48, 0x83, 0xda, 0x01], opName: "sbb" },
  ];

  for (const c of carryForms) {
    const dec = decodeLeaf(c.bytes);
    assert.equal(dec.ok, true, c.label);
    if (!dec.ok) continue;
    const ins = dec.insns[0]!;
    assert.equal(ins.opName, c.opName, c.label);
    assert.equal(ins.flagEffect, "clobber", `${c.label}: flagEffect`);
    const spec = lookupX64FlagSpec(ins);
    assert.notEqual(spec, null, `${c.label}: flag spec`);
    if (spec !== null) {
      assert.equal(spec.readMask, conditionFlagsMask("b"), `${c.label}: reads CF`);
      assert.equal(spec.definedMask, conditionFlagsMask(null), `${c.label}: writes CF/OF/SF/ZF/AF/PF`);
      assert.equal(spec.undefinedMask, 0, `${c.label}: undefinedMask`);
      assert.equal(spec.preservedMask, 0, `${c.label}: preservedMask`);
    }
  }

  const flagWriters: readonly { label: string; bytes: number[] }[] = [
    { label: "add", bytes: [0x48, 0x01, 0xc8] },
    { label: "sub", bytes: [0x48, 0x29, 0xc8] },
    { label: "and", bytes: [0x48, 0x21, 0xc8] },
    { label: "or", bytes: [0x48, 0x09, 0xc8] },
    { label: "xor", bytes: [0x48, 0x31, 0xc8] },
    { label: "cmp", bytes: [0x48, 0x39, 0xc8] },
    { label: "test", bytes: [0x48, 0x85, 0xc8] },
    { label: "inc", bytes: [0x48, 0xff, 0xc0] },
    { label: "dec", bytes: [0x48, 0xff, 0xc8] },
    { label: "neg", bytes: [0x48, 0xf7, 0xd8] },
    { label: "mul", bytes: [0x48, 0xf7, 0xe1] },
    { label: "imul", bytes: [0x48, 0x0f, 0xaf, 0xc1] },
    { label: "div", bytes: [0x48, 0xf7, 0xf1] },
    { label: "idiv", bytes: [0x48, 0xf7, 0xf9] },
    { label: "shl", bytes: [0x48, 0xd1, 0xe0] },
    { label: "shr", bytes: [0x48, 0xd1, 0xe8] },
    { label: "sar", bytes: [0x48, 0xd1, 0xf8] },
    { label: "rol", bytes: [0x48, 0xd1, 0xc0] },
    { label: "ror", bytes: [0x48, 0xd1, 0xc8] },
    { label: "bsf", bytes: [0x48, 0x0f, 0xbc, 0xc1] },
    { label: "bsr", bytes: [0x48, 0x0f, 0xbd, 0xc1] },
    { label: "popcnt", bytes: [0xf3, 0x48, 0x0f, 0xb8, 0xc1] },
    { label: "tzcnt", bytes: [0xf3, 0x48, 0x0f, 0xbc, 0xc1] },
    { label: "lzcnt", bytes: [0xf3, 0x48, 0x0f, 0xbd, 0xc1] },
    { label: "bt", bytes: [0x48, 0x0f, 0xa3, 0xc8] },
    { label: "bts", bytes: [0x48, 0x0f, 0xab, 0xc8] },
    { label: "btr", bytes: [0x48, 0x0f, 0xb3, 0xc8] },
    { label: "btc", bytes: [0x48, 0x0f, 0xbb, 0xc8] },
    { label: "clc", bytes: [0xf8] },
    { label: "stc", bytes: [0xf9] },
    { label: "cmc", bytes: [0xf5] },
    { label: "popfq", bytes: [0x9d] },
    { label: "xadd", bytes: [0x48, 0x0f, 0xc1, 0x07] },
    { label: "cmpxchg", bytes: [0x48, 0x0f, 0xb1, 0x0f] },
    { label: "cmpxchg16b", bytes: [0xf0, 0x48, 0x0f, 0xc7, 0x0f] },
    { label: "comiss", bytes: [0x0f, 0x2f, 0xc1] },
    { label: "ucomiss", bytes: [0x0f, 0x2e, 0xc1] },
    { label: "comisd", bytes: [0x66, 0x0f, 0x2f, 0xc1] },
    { label: "ucomisd", bytes: [0x66, 0x0f, 0x2e, 0xc1] },
    { label: "vptest", bytes: [0xc4, 0xe2, 0x7d, 0x17, 0xc1] },
    { label: "andn", bytes: [0xc4, 0xe2, 0xf0, 0xf2, 0xc2] },
    { label: "blsr", bytes: [0xc4, 0xe2, 0xf8, 0xf3, 0xc9] },
    { label: "blsmsk", bytes: [0xc4, 0xe2, 0xf8, 0xf3, 0xd1] },
    { label: "blsi", bytes: [0xc4, 0xe2, 0xf8, 0xf3, 0xd9] },
    { label: "bzhi", bytes: [0xc4, 0xe2, 0xe8, 0xf5, 0xc1] },
    { label: "bextr", bytes: [0xc4, 0xe2, 0xe8, 0xf7, 0xc1] },
    { label: "kortestw", bytes: [0xc5, 0xf8, 0x98, 0xca] },
    { label: "scasb", bytes: [0xae] },
    { label: "cmpsb", bytes: [0xa6] },
    { label: "syscall", bytes: [0x0f, 0x05] },
    { label: "call", bytes: [0xe8, 0x00, 0x00, 0x00, 0x00] },
  ];

  for (const w of flagWriters) {
    const dec = decodeLeaf(w.bytes);
    assert.equal(dec.ok, true, w.label);
    if (!dec.ok) continue;
    assert.notEqual(dec.insns[0]?.flagEffect, "none", `${w.label} must not report flagEffect=none`);
  }
});
