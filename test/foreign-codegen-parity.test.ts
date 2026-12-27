/**
 * Toolchain-free positive and negative tests for compiler-emitted ELF codegen patterns:
 * - Unreachable trailing AArch64 `0x00000000` symbol alignment padding trimming (and fail-closed
 *   refusal when zero words are reachable via fallthrough, branch target, or all-zero body)
 * - Symmetric `cmp len, idx; jg/ja` (`condition === "a"`) and `jge/jae` (`condition === "ae"`)
 *   length-relation propagation in `src/verify/transfer.ts` (positive `cmp len, i; jg` loop
 *   and negative off-by-one `cmp len, i; jge` refusal)
 */
import assert from "node:assert/strict";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";

import { parseForeignElf, resolveElfSymbol } from "../src/foreign/elf-symbols.ts";
import { verifyLeaf } from "../src/verify/index.ts";
import { LEAF_PROFILE } from "../src/verify/isa-profile.ts";
import { runCli } from "./harness.ts";

function w16(b: Uint8Array, off: number, v: number): void {
  b[off] = v & 0xff;
  b[off + 1] = (v >>> 8) & 0xff;
}
function w32(b: Uint8Array, off: number, v: number): void {
  b[off] = v & 0xff;
  b[off + 1] = (v >>> 8) & 0xff;
  b[off + 2] = (v >>> 16) & 0xff;
  b[off + 3] = (v >>> 24) & 0xff;
}
function w64(b: Uint8Array, off: number, v: number): void {
  w32(b, off, v >>> 0);
  w32(b, off + 4, Math.floor(v / 4294967296) >>> 0);
}

function buildSyntheticArm64Elf(symbols: readonly { name: string; bytes: readonly number[] }[]): Uint8Array {
  const codeOff = 0x1000;
  const codeVa = 0x401000;
  const codeChunks: number[] = [];
  const symMeta: { name: string; vaddr: number; size: number }[] = [];
  for (const s of symbols) {
    while (codeChunks.length % 16 !== 0) codeChunks.push(0);
    symMeta.push({ name: s.name, vaddr: codeVa + codeChunks.length, size: s.bytes.length });
    for (const byte of s.bytes) codeChunks.push(byte);
  }
  const codeLen = Math.max(codeChunks.length, 16);
  const strtabBytes: number[] = [0];
  const nameOffsets: number[] = [];
  for (const s of symMeta) {
    nameOffsets.push(strtabBytes.length);
    for (let i = 0; i < s.name.length; i++) strtabBytes.push(s.name.charCodeAt(i));
    strtabBytes.push(0);
  }
  const symtabSize = (1 + symMeta.length) * 24;
  const symtabOff = 0x2000;
  const strtabOff = symtabOff + ((symtabSize + 15) & ~15);
  const shdrOff = strtabOff + ((strtabBytes.length + 15) & ~15);
  const buf = new Uint8Array(shdrOff + 4 * 64);

  buf[0] = 0x7f; buf[1] = 0x45; buf[2] = 0x4c; buf[3] = 0x46;
  buf[4] = 2; buf[5] = 1; buf[6] = 1;
  w16(buf, 16, 2); w16(buf, 18, 183); w32(buf, 20, 1);
  w64(buf, 24, codeVa); w64(buf, 32, 64); w64(buf, 40, shdrOff);
  w16(buf, 52, 64); w16(buf, 54, 56); w16(buf, 56, 1); w16(buf, 58, 64); w16(buf, 60, 4);

  w32(buf, 64, 1); w32(buf, 68, 5);
  w64(buf, 72, codeOff); w64(buf, 80, codeVa); w64(buf, 88, codeVa);
  w64(buf, 96, codeLen); w64(buf, 104, codeLen); w64(buf, 112, 0x1000);
  for (let i = 0; i < codeChunks.length; i++) buf[codeOff + i] = codeChunks[i] as number;

  for (let i = 0; i < symMeta.length; i++) {
    const s = symMeta[i]!;
    const off = symtabOff + (i + 1) * 24;
    w32(buf, off, nameOffsets[i] as number);
    buf[off + 4] = (1 << 4) | 2;
    w16(buf, off + 6, 1);
    w64(buf, off + 8, s.vaddr);
    w64(buf, off + 16, s.size);
  }
  for (let i = 0; i < strtabBytes.length; i++) buf[strtabOff + i] = strtabBytes[i] as number;

  const sh1 = shdrOff + 64;
  w32(buf, sh1 + 4, 1); w64(buf, sh1 + 8, 6); w64(buf, sh1 + 16, codeVa); w64(buf, sh1 + 24, codeOff); w64(buf, sh1 + 32, codeLen);
  const sh2 = shdrOff + 128;
  w32(buf, sh2 + 4, 2); w64(buf, sh2 + 24, symtabOff); w64(buf, sh2 + 32, symtabSize); w32(buf, sh2 + 40, 3); w64(buf, sh2 + 56, 24);
  const sh3 = shdrOff + 192;
  w32(buf, sh3 + 4, 3); w64(buf, sh3 + 24, strtabOff); w64(buf, sh3 + 32, strtabBytes.length);
  return buf;
}

test("AArch64 symbol resolution trims unreachable trailing zero-word alignment padding and keeps reachable udf", () => {
  // Positive: `add x0, x0, #1; ret; 0x00000000; 0x00000000` (16B Go-style aligned symbol -> trims to 8B)
  const paddedRet = [
    0x00, 0x04, 0x00, 0x91,
    0xc0, 0x03, 0x5f, 0xd6,
    0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00,
  ];
  // Negative 1: fallthrough into `0x00000000` (`add x0, x0, #1; udf #0`) -> MUST NOT trim!
  const fallthroughUdf = [
    0x00, 0x04, 0x00, 0x91,
    0x00, 0x00, 0x00, 0x00,
  ];
  // Negative 2: branch targeting `0x00000000` after `ret` (`cbz x0, +8; ret; udf #0`) -> MUST NOT trim!
  const branchToUdf = [
    0x40, 0x00, 0x00, 0xb4, // cbz x0, +8 (offset 8 = udf)
    0xc0, 0x03, 0x5f, 0xd6, // ret
    0x00, 0x00, 0x00, 0x00, // udf #0 (targeted!)
  ];
  // Negative 3: all-zero symbol -> MUST NOT trim!
  const allZero = [
    0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00,
  ];

  const elfBytes = buildSyntheticArm64Elf([
    { name: "padded_ret", bytes: paddedRet },
    { name: "fallthrough_udf", bytes: fallthroughUdf },
    { name: "branch_to_udf", bytes: branchToUdf },
    { name: "all_zero", bytes: allZero },
  ]);
  const parsed = parseForeignElf(elfBytes);
  assert.equal(parsed.ok, true);
  if (!parsed.ok) return;

  const r1 = resolveElfSymbol(elfBytes, parsed.elf, "padded_ret");
  assert.equal(r1.ok, true);
  if (r1.ok) assert.equal(r1.resolved.size, 8);

  const r2 = resolveElfSymbol(elfBytes, parsed.elf, "fallthrough_udf");
  assert.equal(r2.ok, true);
  if (r2.ok) assert.equal(r2.resolved.size, 8);

  const r3 = resolveElfSymbol(elfBytes, parsed.elf, "branch_to_udf");
  assert.equal(r3.ok, true);
  if (r3.ok) assert.equal(r3.resolved.size, 12);

  const r4 = resolveElfSymbol(elfBytes, parsed.elf, "all_zero");
  assert.equal(r4.ok, true);
  if (r4.ok) assert.equal(r4.resolved.size, 8);

  const dir = mkdtempSync(join(tmpdir(), "zerolang-arm64-pad-"));
  try {
    const elfPath = join(dir, "pad.elf");
    writeFileSync(elfPath, elfBytes);
    const okVerify = runCli(["verify-leaf", "--elf", elfPath, "--symbol", "padded_ret", "--abi", "aapcs64", "--signature", "u64-to-u64"]);
    assert.equal(okVerify.status, 0, okVerify.stderr + okVerify.stdout);

    const badFall = runCli(["verify-leaf", "--elf", elfPath, "--symbol", "fallthrough_udf", "--abi", "aapcs64", "--signature", "u64-to-u64"]);
    assert.equal(badFall.status, 1);

    const badBranch = runCli(["verify-leaf", "--elf", elfPath, "--symbol", "branch_to_udf", "--abi", "aapcs64", "--signature", "u64-to-u64"]);
    assert.equal(badBranch.status, 1);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("symmetric cmp len, idx; jg loop verifies while off-by-one cmp len, idx; jge fails closed", () => {
  // Positive: Go-style reversed comparison `cmp rsi, rcx; jg loop` (rdi=ptr, rsi=len, rcx=i, rax=sum)
  //   xor eax, eax; xor ecx, ecx; jmp check
  // loop:
  //   movzx edx, byte ptr [rdi + rcx]
  //   add rax, rdx
  //   inc rcx
  // check:
  //   cmp rsi, rcx
  //   jg loop
  //   ret
  const goodLoop = [
    0x31, 0xc0,                   // xor eax, eax
    0x31, 0xc9,                   // xor ecx, ecx
    0xeb, 0x0a,                   // jmp +10 (to cmp rsi, rcx)
    0x0f, 0xb6, 0x14, 0x0f,       // movzx edx, byte ptr [rdi + rcx]
    0x48, 0x01, 0xd0,             // add rax, rdx
    0x48, 0xff, 0xc1,             // inc rcx
    0x48, 0x39, 0xce,             // cmp rsi, rcx
    0x7f, 0xf1,                   // jg -15 (to movzx)
    0xc3,                         // ret
  ];
  const okRes = verifyLeaf(goodLoop, LEAF_PROFILE);
  assert.equal(okRes.ok, true, okRes.ok ? "" : `${okRes.code}: ${okRes.message}`);

  // Negative: off-by-one `cmp rsi, rcx; jge loop` allows rcx == len -> MUST fail closed!
  const offByOneLoop = goodLoop.slice();
  offByOneLoop[19] = 0x7d; // jge instead of jg
  const badRes = verifyLeaf(offByOneLoop, LEAF_PROFILE);
  assert.equal(badRes.ok, false);
});
