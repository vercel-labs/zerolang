import assert from "node:assert/strict";
import { test } from "node:test";

import { decodeX64Range } from "../src/verify/decode-range.ts";
import { decodeLeaf } from "../src/verify/decode-x64.ts";

// nop; ret; syscall; jmp +2; jz +1; call -5; jmp rax
const MIXED = [0x90, 0xc3, 0x0f, 0x05, 0xeb, 0x02, 0x74, 0x01, 0xe8, 0xfb, 0xff, 0xff, 0xff, 0xff, 0xe0];

test("decodeX64Range reports boundaries and control-flow kinds for a mixed range", () => {
  const got = decodeX64Range(MIXED);
  assert.equal(got.ok, true);
  if (!got.ok) return;
  assert.deepEqual(
    got.insns.map((i) => [i.offset, i.length, i.kind]),
    [
      [0, 1, "other"],
      [1, 1, "ret"],
      [2, 2, "syscall"],
      [4, 2, "jmp"],
      [6, 2, "jcc"],
      [8, 5, "call"],
      [13, 2, "indirect"],
    ],
  );
  // relative targets are absolute: jmp at 4 (len 2) + 2 -> 8
  assert.equal(got.insns[3]?.target, 8);
  assert.equal(got.insns[4]?.target, 9);
  assert.equal(got.insns[5]?.target, 8);
  assert.equal(got.insns[6]?.reg, "rax");
});

test("decodeX64Range agrees with decodeLeaf on a v1-legal leaf", () => {
  const leaf = [0x48, 0x89, 0xf8, 0x48, 0x83, 0xc0, 0x01, 0xc3];
  const range = decodeX64Range(leaf);
  assert.equal(range.ok, true);
  const leafDecode = decodeLeaf(leaf);
  assert.equal(leafDecode.ok, true);
  if (!range.ok || !leafDecode.ok) return;
  assert.deepEqual(
    range.insns.map((i) => i.length),
    leafDecode.insns.map((i) => i.length),
  );
});

test("decodeX64Range is wider than the leaf gate but still bounded by the decoder", () => {
  // Wider: a bare 66 prefix that the leaf gate refuses for this shape is still an instruction
  // boundary, so the range decoder reports it.
  const wider = [0x66, 0x90];
  const leafWider = decodeLeaf(wider);
  const rangeWider = decodeX64Range(wider);
  assert.equal(rangeWider.ok, true);
  if (!rangeWider.ok) return;
  assert.equal(rangeWider.insns.length, 1);
  assert.equal(rangeWider.insns[0]?.length, 2);
  if (leafWider.ok) {
    assert.equal(leafWider.insns.length, 1);
  }

  // Bounded: the raw decoder itself refuses a redundant 66+REX.W, so the range decoder fails
  // closed there too and the caller keeps its other decoder for those bytes.
  const refused = [0x66, 0x48, 0x89, 0xf8];
  assert.equal(decodeLeaf(refused).ok, false);
  const rangeRefused = decodeX64Range(refused);
  assert.equal(rangeRefused.ok, false);
  if (rangeRefused.ok) return;
  assert.equal(rangeRefused.code, "opcode-not-allowed");
});

test("decodeX64Range fails closed on an undecodable instruction", () => {
  const got = decodeX64Range([0x90, 0x0f]);
  assert.equal(got.ok, false);
  if (got.ok) return;
  assert.equal(got.offset, 1);
  assert.equal(got.code, "undecodable");
});

test("decodeX64Range fails closed when an instruction overruns the requested range", () => {
  const got = decodeX64Range([0x90, 0xe8, 0x00, 0x00, 0x00, 0x00], 0, 3);
  assert.equal(got.ok, false);
  if (got.ok) return;
  assert.equal(got.code, "range-overrun");
  assert.equal(got.offset, 1);
});

test("decodeX64Range rejects an invalid range instead of clamping it", () => {
  const got = decodeX64Range([0x90], 0, 2);
  assert.equal(got.ok, false);
  if (got.ok) return;
  assert.equal(got.code, "range-invalid");
});

test("decodeX64Range reports the memory displacements and immediate the snapshot checks read", () => {
  // mov DWORD PTR [r15+0x128],eax  -> r15 displacement, no immediate
  const glob = decodeX64Range([0x41, 0xc7, 0x87, 0x28, 0x01, 0x00, 0x00, 0x0f, 0x00, 0x00, 0x00]);
  assert.equal(glob.ok, true);
  if (!glob.ok) return;
  assert.equal(glob.insns.length, 1);
  assert.equal(glob.insns[0]?.r15Disp, 0x128);
  assert.equal(glob.insns[0]?.r11Disp, null);

  // mov eax,0x1f -> immediate only
  const imm = decodeX64Range([0xb8, 0x1f, 0x00, 0x00, 0x00]);
  assert.equal(imm.ok, true);
  if (!imm.ok) return;
  assert.equal(imm.insns[0]?.imm32, 0x1f);
  assert.equal(imm.insns[0]?.r15Disp, null);

  // nop -> nothing
  const plain = decodeX64Range([0x90]);
  assert.equal(plain.ok, true);
  if (!plain.ok) return;
  assert.equal(plain.insns[0]?.r15Disp, null);
  assert.equal(plain.insns[0]?.r11Disp, null);
  assert.equal(plain.insns[0]?.imm32, null);
});
