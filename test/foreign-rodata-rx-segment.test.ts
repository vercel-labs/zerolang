/**
 * Positive and negative tests for extracting relocation-free `.rodata` PROGBITS sections residing
 * inside non-writable `R E` (`PF_R | PF_X`, no `PF_W`) `PT_LOAD` segments when no separate pure-`R`
 * `PT_LOAD` segment exists (e.g. GNU `ld` binaries linked without `--rosegment`).
 */
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";

import { parseForeignElf, resolveElfSymbol } from "../src/foreign/elf-symbols.ts";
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

function buildMergedRxElf(opts: {
  machine: number;
  codeBytes: readonly number[];
  roBytes: readonly number[];
  roSecFlags?: number;
  roInRwLoad?: boolean;
  relocInRo?: boolean;
  duplicateRoSpan?: boolean;
}): Uint8Array {
  const codeOff = 0x1000;
  const codeVa = 0x1000;
  const roOff = opts.roInRwLoad ? 0x2000 : 0x1100;
  const roVa = opts.roInRwLoad ? 0x2000 : 0x1100;
  const relaOff = 0x1200;
  const relaVa = 0x1200;
  const relaSize = opts.relocInRo ? 24 : 0;
  const segSize = opts.roInRwLoad
    ? opts.codeBytes.length
    : opts.relocInRo
      ? (relaOff - codeOff) + relaSize
      : (roOff - codeOff) + opts.roBytes.length;

  const shstrtab: number[] = [0];
  const pushStr = (arr: number[], s: string): number => {
    const off = arr.length;
    for (let i = 0; i < s.length; i++) arr.push(s.charCodeAt(i));
    arr.push(0);
    return off;
  };
  const shNameText = pushStr(shstrtab, ".text");
  const shNameRo = pushStr(shstrtab, ".rodata");
  const shNameSym = pushStr(shstrtab, ".symtab");
  const shNameStr = pushStr(shstrtab, ".strtab");
  const shNameShstr = pushStr(shstrtab, ".shstrtab");
  const shNameRela = pushStr(shstrtab, ".rela.dyn");

  const strtab: number[] = [0];
  const symNameOff = pushStr(strtab, "lut_fn");

  const symtabOff = 0x3000;
  const symtabSize = 2 * 24;
  const strtabOff = symtabOff + 0x100;
  const shstrOff = strtabOff + 0x100;

  let shnum = 6; // null, .text, .rodata, .symtab, .strtab, .shstrtab
  if (opts.relocInRo) shnum += 1;
  if (opts.duplicateRoSpan) shnum += 1;
  const phnum = opts.roInRwLoad ? 2 : 1;
  const shdrOff = shstrOff + 0x100;
  const buf = new Uint8Array(shdrOff + shnum * 64);

  // ELF64 header (ET_DYN)
  buf[0] = 0x7f;
  buf[1] = 0x45;
  buf[2] = 0x4c;
  buf[3] = 0x46;
  buf[4] = 2;
  buf[5] = 1;
  buf[6] = 1;
  w16(buf, 16, 3); // ET_DYN
  w16(buf, 18, opts.machine);
  w32(buf, 20, 1);
  w64(buf, 24, codeVa);
  w64(buf, 32, 64);
  w64(buf, 40, shdrOff);
  w16(buf, 52, 64);
  w16(buf, 54, 56);
  w16(buf, 56, phnum);
  w16(buf, 58, 64);
  w16(buf, 60, shnum);
  w16(buf, 62, 5); // .shstrtab index

  // PT_LOAD #0: R E (PF_R | PF_X = 5)
  w32(buf, 64, 1);
  w32(buf, 68, 5);
  w64(buf, 72, codeOff);
  w64(buf, 80, codeVa);
  w64(buf, 88, codeVa);
  w64(buf, 96, segSize);
  w64(buf, 104, segSize);
  w64(buf, 112, 0x1000);

  if (opts.roInRwLoad) {
    // PT_LOAD #1: RW (PF_R | PF_W = 6) covering .rodata
    const ph1 = 64 + 56;
    w32(buf, ph1, 1);
    w32(buf, ph1 + 4, 6);
    w64(buf, ph1 + 8, roOff);
    w64(buf, ph1 + 16, roVa);
    w64(buf, ph1 + 24, roVa);
    w64(buf, ph1 + 32, opts.roBytes.length);
    w64(buf, ph1 + 40, opts.roBytes.length);
    w64(buf, ph1 + 48, 0x1000);
  }

  for (let i = 0; i < opts.codeBytes.length; i++) buf[codeOff + i] = opts.codeBytes[i]!;
  for (let i = 0; i < opts.roBytes.length; i++) buf[roOff + i] = opts.roBytes[i]!;

  // Symbol 1: lut_fn
  const sym1 = symtabOff + 24;
  w32(buf, sym1, symNameOff);
  buf[sym1 + 4] = (1 << 4) | 2; // STB_GLOBAL | STT_FUNC
  w16(buf, sym1 + 6, 1);
  w64(buf, sym1 + 8, codeVa);
  w64(buf, sym1 + 16, opts.codeBytes.length);

  for (let i = 0; i < strtab.length; i++) buf[strtabOff + i] = strtab[i]!;
  for (let i = 0; i < shstrtab.length; i++) buf[shstrOff + i] = shstrtab[i]!;

  if (opts.relocInRo) {
    // R_AARCH64_RELATIVE (1027) or R_X86_64_RELATIVE (8) targeting roVa
    w64(buf, relaOff, roVa);
    w64(buf, relaOff + 8, opts.machine === 183 ? 1027 : 8);
    w64(buf, relaOff + 16, 0);
  }

  // Section 1: .text
  const sh1 = shdrOff + 64;
  w32(buf, sh1, shNameText);
  w32(buf, sh1 + 4, 1); // SHT_PROGBITS
  w64(buf, sh1 + 8, 6); // SHF_ALLOC | SHF_EXECINSTR
  w64(buf, sh1 + 16, codeVa);
  w64(buf, sh1 + 24, codeOff);
  w64(buf, sh1 + 32, opts.codeBytes.length);

  // Section 2: .rodata
  const sh2 = shdrOff + 128;
  w32(buf, sh2, shNameRo);
  w32(buf, sh2 + 4, 1); // SHT_PROGBITS
  w64(buf, sh2 + 8, opts.roSecFlags ?? 2); // SHF_ALLOC
  w64(buf, sh2 + 16, roVa);
  w64(buf, sh2 + 24, roOff);
  w64(buf, sh2 + 32, opts.roBytes.length);

  // Section 3: .symtab
  const sh3 = shdrOff + 192;
  w32(buf, sh3, shNameSym);
  w32(buf, sh3 + 4, 2);
  w64(buf, sh3 + 24, symtabOff);
  w64(buf, sh3 + 32, symtabSize);
  w32(buf, sh3 + 40, 4);
  w32(buf, sh3 + 44, 1);
  w64(buf, sh3 + 56, 24);

  // Section 4: .strtab
  const sh4 = shdrOff + 256;
  w32(buf, sh4, shNameStr);
  w32(buf, sh4 + 4, 3);
  w64(buf, sh4 + 24, strtabOff);
  w64(buf, sh4 + 32, strtab.length);

  // Section 5: .shstrtab
  const sh5 = shdrOff + 320;
  w32(buf, sh5, shNameShstr);
  w32(buf, sh5 + 4, 3);
  w64(buf, sh5 + 24, shstrOff);
  w64(buf, sh5 + 32, shstrtab.length);

  let nextSh = 6;
  if (opts.relocInRo) {
    const shR = shdrOff + nextSh * 64;
    w32(buf, shR, shNameRela);
    w32(buf, shR + 4, 4); // SHT_RELA
    w64(buf, shR + 8, 2); // SHF_ALLOC
    w64(buf, shR + 16, relaVa);
    w64(buf, shR + 24, relaOff);
    w64(buf, shR + 32, relaSize);
    w64(buf, shR + 56, 24);
    nextSh += 1;
  }
  if (opts.duplicateRoSpan) {
    const shD = shdrOff + nextSh * 64;
    w32(buf, shD, shNameRo);
    w32(buf, shD + 4, 1);
    w64(buf, shD + 8, 2);
    w64(buf, shD + 16, roVa);
    w64(buf, shD + 24, roOff);
    w64(buf, shD + 32, opts.roBytes.length);
  }

  return buf;
}

test("resolveElfSymbol extracts relocation-free .rodata from merged R E PT_LOAD and fails closed on writable/relocated/overlapping .rodata", () => {
  // x86-64: and edi, 0xf (83 e7 0f); lea rax, [rip + 0xf6] (-> 0x1100); movzx eax, byte ptr [rax + rdi]; ret
  // codeVa = 0x1000:
  //   0x1000: 83 e7 0f             and edi, 15       (next 0x1003)
  //   0x1003: 48 8d 05 f6 00 00 00 lea rax, [rip+0xf6] (next 0x100a, target 0x1100)
  //   0x100a: 0f b6 04 38          movzx eax, byte [rax+rdi]
  //   0x100e: c3                   ret
  const x64Code = [
    0x83, 0xe7, 0x0f,
    0x48, 0x8d, 0x05, 0xf6, 0x00, 0x00, 0x00,
    0x0f, 0xb6, 0x04, 0x38,
    0xc3,
  ];
  const roBytes = [3, 1, 4, 1, 5, 9, 2, 6, 5, 3, 5, 8, 9, 7, 9, 3];

  // 1. Positive: merged R E PT_LOAD extracts .rodata cleanly and passes CLI verify-leaf.
  const okElf = buildMergedRxElf({ machine: 62, codeBytes: x64Code, roBytes });
  const parsed = parseForeignElf(okElf);
  if (parsed.ok === false) assert.fail(parsed.message);
  const resolved = resolveElfSymbol(okElf, parsed.elf, "lut_fn", null);
  if (resolved.ok === false) assert.fail(resolved.message);
  assert.equal(resolved.resolved.roRegions.length, 1);
  assert.equal(resolved.resolved.roRegions[0]?.va, 0x1100);
  assert.equal(resolved.resolved.roRegions[0]?.bytes.length, 16);

  const dir = mkdtempSync(join(tmpdir(), "zerolang-rodata-rx-"));
  try {
    const elfPath = join(dir, "lut_x64.elf");
    writeFileSync(elfPath, okElf);
    const cli = runCli([
      "verify-leaf", "--elf", elfPath, "--symbol", "lut_fn",
      "--abi", "sysv", "--signature", "u64-to-u64", "--compact",
    ]);
    assert.equal(cli.status, 0, cli.stdout + cli.stderr);
    const json = JSON.parse(cli.stdout) as { ok: boolean; code: string; elf_symbol: { ro_region_count: number } };
    assert.equal(json.ok, true);
    assert.equal(json.code, "verified");
    assert.equal(json.elf_symbol.ro_region_count, 1);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }

  // 2. Negative: SHF_WRITE on .rodata is NEVER extracted.
  const writableSecElf = buildMergedRxElf({ machine: 62, codeBytes: x64Code, roBytes, roSecFlags: 3 });
  const pW = parseForeignElf(writableSecElf);
  assert.equal(pW.ok, true);
  if (pW.ok) {
    const rW = resolveElfSymbol(writableSecElf, pW.elf, "lut_fn", null);
    assert.equal(rW.ok, true);
    if (rW.ok) assert.equal(rW.resolved.roRegions.length, 0);
  }

  // 3. Negative: .rodata inside a writable (RW, PF_W=2) PT_LOAD is NEVER extracted.
  const writableLoadElf = buildMergedRxElf({ machine: 62, codeBytes: x64Code, roBytes, roInRwLoad: true });
  const pWL = parseForeignElf(writableLoadElf);
  assert.equal(pWL.ok, true);
  if (pWL.ok) {
    const rWL = resolveElfSymbol(writableLoadElf, pWL.elf, "lut_fn", null);
    assert.equal(rWL.ok, true);
    if (rWL.ok) assert.equal(rWL.resolved.roRegions.length, 0);
  }

  // 4. Negative: dynamic relocation intersecting .rodata fails closed with elf-reloc-in-slice.
  const relocElf = buildMergedRxElf({ machine: 62, codeBytes: x64Code, roBytes, relocInRo: true });
  const pR = parseForeignElf(relocElf);
  assert.equal(pR.ok, true);
  if (pR.ok) {
    const rR = resolveElfSymbol(relocElf, pR.elf, "lut_fn", null);
    assert.equal(rR.ok, false);
    if (rR.ok === false) assert.equal(rR.code, "elf-reloc-in-slice");
  }

  // 5. Negative: overlapping .rodata section ranges fail closed with elf-rodata-limit.
  const overlapElf = buildMergedRxElf({ machine: 62, codeBytes: x64Code, roBytes, duplicateRoSpan: true });
  const pO = parseForeignElf(overlapElf);
  assert.equal(pO.ok, true);
  if (pO.ok) {
    const rO = resolveElfSymbol(overlapElf, pO.elf, "lut_fn", null);
    assert.equal(rO.ok, false);
    if (rO.ok === false) assert.equal(rO.code, "elf-rodata-limit");
  }
});

test("real compiler: aarch64-linux-gnu-gcc -O2 .rodata lookup table verifies via zero verify-leaf", (t) => {
  const gccCheck = spawnSync("aarch64-linux-gnu-gcc", ["--version"], { encoding: "utf8" });
  if (gccCheck.status !== 0) {
    t.skip("aarch64-linux-gnu-gcc not installed");
    return;
  }
  const dir = mkdtempSync(join(tmpdir(), "zerolang-arm64-rodata-"));
  try {
    const src = join(dir, "lut.c");
    const bin = join(dir, "lut");
    writeFileSync(
      src,
      [
        "#include <stdint.h>",
        "static const uint8_t LUT[16] = {3,1,4,1,5,9,2,6,5,3,5,8,9,7,9,3};",
        "uint64_t lut_lookup(uint64_t x) { return LUT[x & 15]; }",
        "int main(void) { return (int)lut_lookup(7); }",
      ].join("\n") + "\n",
    );
    const cc = spawnSync("aarch64-linux-gnu-gcc", ["-O2", "-o", bin, src], { encoding: "utf8" });
    assert.equal(cc.status, 0, cc.stderr);
    const res = runCli([
      "verify-leaf", "--elf", bin, "--symbol", "lut_lookup",
      "--abi", "aapcs64", "--signature", "u64-to-u64", "--compact",
    ]);
    assert.equal(res.status, 0, res.stdout + res.stderr);
    const json = JSON.parse(res.stdout) as { ok: boolean; code: string; elf_symbol: { ro_region_count: number } };
    assert.equal(json.ok, true);
    assert.equal(json.code, "verified");
    assert.ok(json.elf_symbol.ro_region_count >= 1);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
