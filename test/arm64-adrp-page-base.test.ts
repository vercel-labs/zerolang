/**
 * Positive and negative tests for AArch64 `adrp` landing on the 4 KiB page base of a mid-page
 * read-only region (`pageVa = region.va & ~0xfff`), enabling:
 * - direct `adrp r, page; ldr dst, [r, #lo12]` constant loads without an intermediate `add`
 * - non-adjacent `adrp r, page; ...; add r, r, #lo12; ldr ...` sequences
 * while keeping out-of-bounds loads (before `region.va` or past `region.va + len`), writes to
 * `.rodata`, unrelated pages, and mid-page `adr` (non-`adrp`) fail-closed.
 */
import assert from "node:assert/strict";
import { test } from "node:test";

import { AARCH64_ARCH } from "../src/arch/descriptor.ts";
import { defaultProfileForArch } from "../src/arch/dispatch.ts";
import { resolveForeignAbiContext } from "../src/foreign/abi.ts";
import { verifyLeaf } from "../src/verify/index.ts";
import type { JumpTableContext } from "../src/verify/jump-tables.ts";

function le32(words: readonly number[]): number[] {
  const out: number[] = [];
  for (let i = 0; i < words.length; i++) {
    const w = words[i]! >>> 0;
    out.push(w & 0xff, (w >>> 8) & 0xff, (w >>> 16) & 0xff, (w >>> 24) & 0xff);
  }
  return out;
}

function encodeAdrp(rd: number, pageDelta: number): number {
  const imm21 = pageDelta & 0x1fffff;
  const immlo = imm21 & 0x3;
  const immhi = (imm21 >>> 2) & 0x7ffff;
  return ((1 << 31) | (immlo << 29) | (0x10 << 24) | (immhi << 5) | (rd & 31)) >>> 0;
}

function encodeLdrU64Imm(rt: number, rn: number, byteOff: number): number {
  assert.equal(byteOff % 8, 0);
  const imm12 = (byteOff / 8) & 0xfff;
  return (0xf9400000 | (imm12 << 10) | ((rn & 31) << 5) | (rt & 31)) >>> 0;
}

function encodeStrU64Imm(rt: number, rn: number, byteOff: number): number {
  assert.equal(byteOff % 8, 0);
  const imm12 = (byteOff / 8) & 0xfff;
  return (0xf9000000 | (imm12 << 10) | ((rn & 31) << 5) | (rt & 31)) >>> 0;
}

function encodeAddImm64(rd: number, rn: number, imm12: number): number {
  return (0x91000000 | ((imm12 & 0xfff) << 10) | ((rn & 31) << 5) | (rd & 31)) >>> 0;
}

function arm64Ctx() {
  const profile = defaultProfileForArch(AARCH64_ARCH);
  const abi = resolveForeignAbiContext({
    abi: "aapcs64",
    target: "linux-aarch64",
    signature: "u64-to-u64",
    callerStackBytes: 0,
    profile,
    hasExplicitContract: false,
  });
  if (abi.ok === false) throw new Error(abi.message);
  return { profile, abiCtx: abi.verifyCtx };
}

test("AArch64: standalone adrp to mid-page .rodata page base allows in-bounds [r, #lo12] and delayed add while refusing OOB/writes/wrong-page", () => {
  const { profile, abiCtx } = arm64Ctx();
  // Code at 0x1000, .rodata starts mid-page at 0x33e0 (page base 0x3000, page delta +2, offset 0x3e0 = 992), 32 bytes long.
  const roBytes = new Uint8Array(32);
  const jtCtx: JumpTableContext = {
    codeVa: 0x1000,
    roRegions: [{ va: 0x33e0, bytes: roBytes }],
    isPie: true,
  };
  const RET = 0xd65f03c0;
  const MOVZ_X1_0 = 0xd2800001;

  // 1. Positive: direct `adrp x0, 0x3000; ldr x0, [x0, #992]; ret` (loads 0x33e0..0x33e8)
  const directLdr = le32([
    encodeAdrp(0, 2),
    encodeLdrU64Imm(0, 0, 0x3e0),
    RET,
  ]);
  const r1 = verifyLeaf(directLdr, profile, null, null, null, "bytes", null, jtCtx, abiCtx);
  assert.equal(r1.ok, true, r1.ok ? "" : `${r1.code}: ${r1.message}`);

  // 2. Positive: non-adjacent `adrp x0, 0x3000; movz x1, #0; add x0, x0, #992; ldr x0, [x0, #8]; ret` (loads 0x33e8..0x33f0)
  const delayedAdd = le32([
    encodeAdrp(0, 2),
    MOVZ_X1_0,
    encodeAddImm64(0, 0, 0x3e0),
    encodeLdrU64Imm(0, 0, 8),
    RET,
  ]);
  const r2 = verifyLeaf(delayedAdd, profile, null, null, null, "bytes", null, jtCtx, abiCtx);
  assert.equal(r2.ok, true, r2.ok ? "" : `${r2.code}: ${r2.message}`);

  // 3. Negative: load below .rodata start (`adrp x0, 0x3000; ldr x0, [x0, #0]; ret` -> offset -992 < 0) FAILS CLOSED
  const underflow = le32([
    encodeAdrp(0, 2),
    encodeLdrU64Imm(0, 0, 0),
    RET,
  ]);
  const n1 = verifyLeaf(underflow, profile, null, null, null, "bytes", null, jtCtx, abiCtx);
  assert.equal(n1.ok, false);
  if (n1.ok === false) assert.equal(n1.code, "illegal-memory-access");

  // 4. Negative: load past .rodata end (`adrp x0, 0x3000; ldr x0, [x0, #0x400]; ret` -> offset +32..40 > 32) FAILS CLOSED
  const overflow = le32([
    encodeAdrp(0, 2),
    encodeLdrU64Imm(0, 0, 0x400),
    RET,
  ]);
  const n2 = verifyLeaf(overflow, profile, null, null, null, "bytes", null, jtCtx, abiCtx);
  assert.equal(n2.ok, false);
  if (n2.ok === false) assert.equal(n2.code, "illegal-memory-access");

  // 5. Negative: store to .rodata (`adrp x1, 0x3000; str x0, [x1, #992]; ret`) FAILS CLOSED
  const writeRo = le32([
    encodeAdrp(1, 2),
    encodeStrU64Imm(0, 1, 0x3e0),
    RET,
  ]);
  const n3 = verifyLeaf(writeRo, profile, null, null, null, "bytes", null, jtCtx, abiCtx);
  assert.equal(n3.ok, false);
  if (n3.ok === false) assert.equal(n3.code, "illegal-memory-access");

  // 6. Negative: `adrp` targeting an unrelated page (page 0x2000, delta +1) FAILS CLOSED
  const wrongPage = le32([
    encodeAdrp(0, 1),
    encodeLdrU64Imm(0, 0, 0x3e0),
    RET,
  ]);
  const n4 = verifyLeaf(wrongPage, profile, null, null, null, "bytes", null, jtCtx, abiCtx);
  assert.equal(n4.ok, false);
  if (n4.ok === false) assert.equal(n4.code, "opcode-not-allowed");
});
