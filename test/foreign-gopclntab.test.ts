/**
 * Toolchain-free positive and negative tests for Go `.gopclntab` symbol recovery in
 * stripped ELF64 binaries (`parseForeignElf` and `resolveElfSymbol`).
 */
import assert from "node:assert/strict";
import { test } from "node:test";

import { parseForeignElf, resolveElfSymbol } from "../src/foreign/elf-symbols.ts";

function w16(buf: Uint8Array, off: number, v: number): void {
  buf[off] = v & 0xff;
  buf[off + 1] = (v >>> 8) & 0xff;
}

function w32(buf: Uint8Array, off: number, v: number): void {
  buf[off] = v & 0xff;
  buf[off + 1] = (v >>> 8) & 0xff;
  buf[off + 2] = (v >>> 16) & 0xff;
  buf[off + 3] = (v >>> 24) & 0xff;
}

function w64(buf: Uint8Array, off: number, v: number): void {
  w32(buf, off, v >>> 0);
  w32(buf, off + 4, Math.floor(v / 4294967296) >>> 0);
}

function buildStrippedGoElf(opts: {
  arch?: "x86_64" | "aarch64";
  magic?: number;
  textStartHeader?: number;
  corruptFuncOff?: boolean;
  mismatchEntryOff?: boolean;
  unmappedPclntab?: boolean;
  unallocatedPclntab?: boolean;
  nonMonotonicFtab?: boolean;
  padTo32?: boolean;
  nonRetTrailingCc?: boolean;
  reachableTrap?: boolean;
  immEndingC3Cc?: boolean;
  forwardCallBeforeRet?: boolean;
  indirectJumpTrailingCc?: boolean;
  overlapPclnHeader?: boolean;
  unmappedSecondFunc?: boolean;
  dynsymIfunc?: boolean;
} = {}): Uint8Array {
  const arch = opts.arch ?? "x86_64";
  const isArm64 = arch === "aarch64";
  const buf = new Uint8Array(0x4000);

  const textOff = 0x1000;
  const textVa = 0x401000;
  const roOff = 0x2000;
  const roVa = 0x402000;
  const shstrOff = 0x3000;
  const shoff = 0x3200;

  // Function bytes at textOff (16- or 32-byte aligned span):
  // x86-64: `xor eax, eax; ret` (3 bytes) + 13 (or 29) bytes of `0xcc` INT3 padding.
  // arm64:  `mov x0, #0; ret` (8 bytes).
  let rawSpan = opts.padTo32 ? 32 : 16;
  if (isArm64) {
    rawSpan = 8;
    w32(buf, textOff + 0, 0xd2800000);
    w32(buf, textOff + 4, 0xd65f03c0);
  } else if (opts.reachableTrap) {
    // `test eax, eax; jz +1 (-> offset 5 = int3); ret; int3...` -> reachable trap MUST NOT be trimmed!
    buf[textOff + 0] = 0x85;
    buf[textOff + 1] = 0xc0;
    buf[textOff + 2] = 0x74;
    buf[textOff + 3] = 0x01;
    buf[textOff + 4] = 0xc3;
    for (let k = 5; k < rawSpan; k++) buf[textOff + k] = 0xcc;
  } else if (opts.indirectJumpTrailingCc) {
    // `jmp rax` (`ff e0`) + 14 bytes `0xcc` -> indirect jump MUST NOT trim trailing padding!
    buf[textOff + 0] = 0xff;
    buf[textOff + 1] = 0xe0;
    for (let k = 2; k < rawSpan; k++) buf[textOff + k] = 0xcc;
  } else if (opts.forwardCallBeforeRet) {
    // `call +0x100` (`e8 00 01 00 00`) + `ret` (`c3`) + 10 bytes `0xcc` -> forward external call MUST still trim trailing padding!
    buf[textOff + 0] = 0xe8;
    buf[textOff + 1] = 0x00;
    buf[textOff + 2] = 0x01;
    buf[textOff + 3] = 0x00;
    buf[textOff + 4] = 0x00;
    buf[textOff + 5] = 0xc3;
    for (let k = 6; k < rawSpan; k++) buf[textOff + k] = 0xcc;
  } else if (opts.immEndingC3Cc) {
    // 11 NOPs + `mov eax, 0xccc30000` (`b8 00 00 c3 cc`) -> last two bytes are inside an immediate, NOT `ret; int3`!
    for (let k = 0; k < 11; k++) buf[textOff + k] = 0x90;
    buf[textOff + 11] = 0xb8;
    buf[textOff + 12] = 0x00;
    buf[textOff + 13] = 0x00;
    buf[textOff + 14] = 0xc3;
    buf[textOff + 15] = 0xcc;
  } else if (opts.nonRetTrailingCc) {
    buf[textOff + 0] = 0x90;
    buf[textOff + 1] = 0x90;
    buf[textOff + 2] = 0x90;
    for (let k = 3; k < rawSpan; k++) buf[textOff + k] = 0xcc;
  } else {
    buf[textOff + 0] = 0x31;
    buf[textOff + 1] = 0xc0;
    buf[textOff + 2] = 0xc3;
    for (let k = 3; k < rawSpan; k++) buf[textOff + k] = 0xcc;
  }

  // Build `.gopclntab` at roOff (size 0x100):
  // Header: 72 bytes
  //   +0:  magic (0xfffffff1)
  //   +4:  pad1=0, pad2=0, minLC=(1 or 4), ptrSize=8
  //   +8:  nfunc = 1
  //   +24: textStart = opts.textStartHeader ?? 0
  //   +32: funcnameOffset = 0x50
  //   +64: pclnOffset = 0x80
  const pclnSize = 0x100;
  w32(buf, roOff + 0, opts.magic ?? 0xfffffff1);
  buf[roOff + 4] = 0;
  buf[roOff + 5] = 0;
  buf[roOff + 6] = isArm64 ? 4 : 1;
  buf[roOff + 7] = 8;
  w64(buf, roOff + 8, opts.nonMonotonicFtab || opts.unmappedSecondFunc ? 2 : 1); // nfunc
  w64(buf, roOff + 24, opts.textStartHeader ?? 0);
  w64(buf, roOff + 32, opts.overlapPclnHeader ? 16 : 0x50); // funcnameOffset
  w64(buf, roOff + 64, opts.overlapPclnHeader ? 16 : 0x80); // pclnOffset

  // funcname table at roOff + 0x50: "main.SumBytes\0"
  const fnName = "main.SumBytes\0";
  for (let i = 0; i < fnName.length; i++) buf[roOff + 0x50 + i] = fnName.charCodeAt(i);

  // functab at roOff + 0x80:
  //   entry 0: entryOff = 0, funcOff = 16 (relative to pclnOffset)
  //   sentinel: nextEntryOff = rawSpan
  //   _func at roOff + 0x80 + 16: entryOff = 0 (or 4 for mismatch), nameOff = 0
  if (opts.nonMonotonicFtab) {
    w32(buf, roOff + 0x80 + 0, 16);
    w32(buf, roOff + 0x80 + 4, 24);
    w32(buf, roOff + 0x80 + 8, 8); // backwards nextEntryOff!
    w32(buf, roOff + 0x80 + 12, 24);
    w32(buf, roOff + 0x80 + 16, 32);
    w32(buf, roOff + 0x80 + 24, 16);
    w32(buf, roOff + 0x80 + 28, 0);
  } else if (opts.unmappedSecondFunc) {
    // Entry 0 is valid [0, 16); entry 1 spans [16, 0x80000) past PT_LOAD -> must fail closed!
    w32(buf, roOff + 0x80 + 0, 0);
    w32(buf, roOff + 0x80 + 4, 24);
    w32(buf, roOff + 0x80 + 8, 16);
    w32(buf, roOff + 0x80 + 12, 32);
    w32(buf, roOff + 0x80 + 16, 0x80000);
    w32(buf, roOff + 0x80 + 24, 0);
    w32(buf, roOff + 0x80 + 28, 0);
    w32(buf, roOff + 0x80 + 32, 16);
    w32(buf, roOff + 0x80 + 36, 0);
  } else {
    w32(buf, roOff + 0x80 + 0, 0);
    w32(buf, roOff + 0x80 + 4, opts.corruptFuncOff ? 0xfff0 : 16);
    w32(buf, roOff + 0x80 + 8, rawSpan);
    w32(buf, roOff + 0x80 + 16, opts.mismatchEntryOff ? 4 : 0);
    w32(buf, roOff + 0x80 + 20, 0);
  }

  // .shstrtab at shstrOff: "\0.text\0.gopclntab\0.shstrtab\0.dynsym\0.dynstr\0"
  const shstr = "\0.text\0.gopclntab\0.shstrtab\0.dynsym\0.dynstr\0";
  for (let i = 0; i < shstr.length; i++) buf[shstrOff + i] = shstr.charCodeAt(i);
  const offTextName = 1;
  const offPclnName = 7;
  const offShstrName = 18;
  const offDynsymName = 28;
  const offDynstrName = 36;
  const dynsymOff = 0x3500;
  const dynstrOff = 0x3600;
  if (opts.dynsymIfunc) {
    // .dynstr: "\0main.SumBytes\0"
    const ds = "\0main.SumBytes\0";
    for (let i = 0; i < ds.length; i++) buf[dynstrOff + i] = ds.charCodeAt(i);
    // .dynsym entry 1 (24 bytes): st_name=1, st_info=(STB_GLOBAL<<4)|STT_GNU_IFUNC(10)=0x1a, st_shndx=1, st_value=textVa, st_size=16
    const e1 = dynsymOff + 24;
    w32(buf, e1 + 0, 1);
    buf[e1 + 4] = (1 << 4) | 10;
    buf[e1 + 5] = 0;
    w16(buf, e1 + 6, 1);
    w64(buf, e1 + 8, textVa);
    w64(buf, e1 + 16, rawSpan);
  }

  // ELF64 header
  buf[0] = 0x7f; buf[1] = 0x45; buf[2] = 0x4c; buf[3] = 0x46;
  buf[4] = 2; buf[5] = 1; buf[6] = 1;
  w16(buf, 16, 2); // ET_EXEC
  w16(buf, 18, isArm64 ? 183 : 62);
  w32(buf, 20, 1);
  w64(buf, 24, textVa);
  w64(buf, 32, 64); // e_phoff
  w64(buf, 40, shoff); // e_shoff
  w16(buf, 52, 64);
  w16(buf, 54, 56);
  w16(buf, 56, 2); // 2 PT_LOAD segments (RX text + RO rodata)
  w16(buf, 58, 64);
  w16(buf, 60, opts.dynsymIfunc ? 6 : 4);
  w16(buf, 62, 3); // e_shstrndx = 3

  // PT_LOAD 0: RX .text
  w32(buf, 64 + 0, 1); w32(buf, 64 + 4, 5);
  w64(buf, 64 + 8, textOff); w64(buf, 64 + 16, textVa); w64(buf, 64 + 24, textVa);
  w64(buf, 64 + 32, 0x1000); w64(buf, 64 + 40, 0x1000); w64(buf, 64 + 48, 0x1000);

  // PT_LOAD 1: R .gopclntab
  w32(buf, 120 + 0, 1); w32(buf, 120 + 4, 4);
  w64(buf, 120 + 8, roOff); w64(buf, 120 + 16, roVa); w64(buf, 120 + 24, roVa);
  w64(buf, 120 + 32, 0x1000); w64(buf, 120 + 40, 0x1000); w64(buf, 120 + 48, 0x1000);

  // Section 1: .text
  const s1 = shoff + 64;
  w32(buf, s1 + 0, offTextName); w32(buf, s1 + 4, 1); w64(buf, s1 + 8, 6);
  w64(buf, s1 + 16, textVa); w64(buf, s1 + 24, textOff); w64(buf, s1 + 32, rawSpan);

  // Section 2: .gopclntab
  const s2 = shoff + 128;
  w32(buf, s2 + 0, offPclnName); w32(buf, s2 + 4, 1); w64(buf, s2 + 8, opts.unallocatedPclntab ? 0 : 2); // SHF_ALLOC
  w64(buf, s2 + 16, opts.unmappedPclntab ? 0x900000 : roVa);
  w64(buf, s2 + 24, roOff);
  w64(buf, s2 + 32, pclnSize);

  // Section 3: .shstrtab
  const s3 = shoff + 192;
  w32(buf, s3 + 0, offShstrName); w32(buf, s3 + 4, 3); w64(buf, s3 + 8, 0);
  w64(buf, s3 + 16, 0); w64(buf, s3 + 24, shstrOff); w64(buf, s3 + 32, shstr.length);

  if (opts.dynsymIfunc) {
    // Section 4: .dynsym (SHT_DYNSYM = 11, sh_link = 5, sh_entsize = 24)
    const s4 = shoff + 256;
    w32(buf, s4 + 0, offDynsymName); w32(buf, s4 + 4, 11); w64(buf, s4 + 8, 0);
    w64(buf, s4 + 16, 0); w64(buf, s4 + 24, dynsymOff); w64(buf, s4 + 32, 48);
    w32(buf, s4 + 40, 5); w64(buf, s4 + 56, 24);
    // Section 5: .dynstr (SHT_STRTAB = 3)
    const s5 = shoff + 320;
    w32(buf, s5 + 0, offDynstrName); w32(buf, s5 + 4, 3); w64(buf, s5 + 8, 0);
    w64(buf, s5 + 16, 0); w64(buf, s5 + 24, dynstrOff); w64(buf, s5 + 32, 32);
  }

  return buf;
}

test("parseForeignElf recovers Go .gopclntab symbols on stripped x86-64 and AArch64 ELFs and trims x64 ret+int3 padding", () => {
  // 1. x86-64 Go 1.20+ (textStart === 0 -> derives from .text sh_addr, trims 13 trailing 0xcc after 0xc3 ret -> 3 bytes).
  const x64Elf = buildStrippedGoElf({ arch: "x86_64" });
  const pX64 = parseForeignElf(x64Elf);
  assert.equal(pX64.ok, true);
  if (!pX64.ok) return;
  assert.equal(pX64.elf.symtabPresent, false);
  assert.equal(pX64.elf.sourceTable, "gopclntab");
  const symX64 = resolveElfSymbol(x64Elf, pX64.elf, "main.SumBytes");
  assert.equal(symX64.ok, true);
  if (symX64.ok) {
    assert.equal(symX64.resolved.vaddr, 0x401000);
    assert.equal(symX64.resolved.size, 3);
    assert.deepEqual(symX64.resolved.codeBytes, [0x31, 0xc0, 0xc3]);
  }

  // 2. AArch64 Go 1.18+ (explicit textStart in header, minLC = 4).
  const armElf = buildStrippedGoElf({ arch: "aarch64", magic: 0xfffffff0, textStartHeader: 0x401000 });
  const pArm = parseForeignElf(armElf);
  assert.equal(pArm.ok, true);
  if (!pArm.ok) return;
  assert.equal(pArm.elf.sourceTable, "gopclntab");
  const symArm = resolveElfSymbol(armElf, pArm.elf, "main.SumBytes");
  assert.equal(symArm.ok, true);
  if (symArm.ok) {
    assert.equal(symArm.resolved.vaddr, 0x401000);
    assert.equal(symArm.resolved.size, 8);
  }

  // 3. Non-ret trailing 0xcc bytes are NOT blindly stripped (ret guard prevents corrupting displacements).
  const nonRet = buildStrippedGoElf({ arch: "x86_64", nonRetTrailingCc: true });
  const pNonRet = parseForeignElf(nonRet);
  assert.equal(pNonRet.ok, true);
  if (pNonRet.ok) {
    const s = resolveElfSymbol(nonRet, pNonRet.elf, "main.SumBytes");
    assert.equal(s.ok, true);
    if (s.ok) assert.equal(s.resolved.size, 16);
  }
  // 4. 32-byte aligned x86-64 function with 29 bytes of trailing 0xcc padding trims cleanly to 3 bytes (r5066255949).
  const pad32 = buildStrippedGoElf({ arch: "x86_64", padTo32: true });
  const pPad32 = parseForeignElf(pad32);
  assert.equal(pPad32.ok, true);
  if (pPad32.ok) {
    const s = resolveElfSymbol(pad32, pPad32.elf, "main.SumBytes");
    assert.equal(s.ok, true);
    if (s.ok) {
      assert.equal(s.resolved.size, 3);
      assert.deepEqual(s.resolved.codeBytes, [0x31, 0xc0, 0xc3]);
    }
  }

  // 5. Security regressions: a reachable `int3` target or an immediate ending in `0xc3 0xcc` MUST NOT be trimmed.
  const reachTrap = buildStrippedGoElf({ arch: "x86_64", reachableTrap: true });
  const pReach = parseForeignElf(reachTrap);
  assert.equal(pReach.ok, true);
  if (pReach.ok) {
    const s = resolveElfSymbol(reachTrap, pReach.elf, "main.SumBytes");
    assert.equal(s.ok, true);
    if (s.ok) assert.equal(s.resolved.size, 16);
  }
  const immC3Cc = buildStrippedGoElf({ arch: "x86_64", immEndingC3Cc: true });
  const pImm = parseForeignElf(immC3Cc);
  assert.equal(pImm.ok, true);
  if (pImm.ok) {
    const s = resolveElfSymbol(immC3Cc, pImm.elf, "main.SumBytes");
    assert.equal(s.ok, true);
    if (s.ok) assert.equal(s.resolved.size, 16);
  }

  // 6. Security regression: STT_GNU_IFUNC in .dynsym MUST stay sticky when merged with .gopclntab.
  const ifuncElf = buildStrippedGoElf({ arch: "x86_64", dynsymIfunc: true });
  const pIfunc = parseForeignElf(ifuncElf);
  assert.equal(pIfunc.ok, true);
  if (pIfunc.ok) {
    assert.equal(pIfunc.elf.sourceTable, "gopclntab");
    const s = resolveElfSymbol(ifuncElf, pIfunc.elf, "main.SumBytes");
    assert.equal(s.ok, false);
    if (!s.ok) assert.equal(s.code, "elf-symbol-ifunc");
  }

  // 7. Agent Review regression (r5066359627): forward external `call +0x100; ret` MUST still trim trailing `0xcc` padding.
  const fwdCall = buildStrippedGoElf({ arch: "x86_64", forwardCallBeforeRet: true });
  const pFwd = parseForeignElf(fwdCall);
  assert.equal(pFwd.ok, true);
  if (pFwd.ok) {
    const s = resolveElfSymbol(fwdCall, pFwd.elf, "main.SumBytes");
    assert.equal(s.ok, true);
    if (s.ok) assert.equal(s.resolved.size, 6);
  }

  // 8. Security regressions: indirect jump MUST NOT trim trailing padding; pcln header overlap fails closed.
  const indJmp = buildStrippedGoElf({ arch: "x86_64", indirectJumpTrailingCc: true });
  const pInd = parseForeignElf(indJmp);
  assert.equal(pInd.ok, true);
  if (pInd.ok) {
    const s = resolveElfSymbol(indJmp, pInd.elf, "main.SumBytes");
    assert.equal(s.ok, true);
    if (s.ok) assert.equal(s.resolved.size, 16);
  }
  const overlapHdr = parseForeignElf(buildStrippedGoElf({ arch: "x86_64", overlapPclnHeader: true }));
  assert.equal(overlapHdr.ok, true);
  if (overlapHdr.ok) {
    assert.equal(overlapHdr.elf.sourceTable, "none");
    assert.equal(overlapHdr.elf.symbols.length, 0);
  }
  const unmappedSecond = parseForeignElf(buildStrippedGoElf({ arch: "x86_64", unmappedSecondFunc: true }));
  assert.equal(unmappedSecond.ok, true);
  if (unmappedSecond.ok) {
    assert.equal(unmappedSecond.elf.sourceTable, "none");
    assert.equal(unmappedSecond.elf.symbols.length, 0);
  }
});

test("parseForeignElf fails closed on malformed, mismatched, unallocated, non-monotonic, or unmapped .gopclntab sections", () => {
  for (const bad of [
    buildStrippedGoElf({ magic: 0xdeadbeef }),
    buildStrippedGoElf({ corruptFuncOff: true }),
    buildStrippedGoElf({ mismatchEntryOff: true }),
    buildStrippedGoElf({ unmappedPclntab: true }),
    buildStrippedGoElf({ unallocatedPclntab: true }),
    buildStrippedGoElf({ nonMonotonicFtab: true }),
  ]) {
    const parsed = parseForeignElf(bad);
    assert.equal(parsed.ok, true);
    if (parsed.ok) {
      assert.equal(parsed.elf.sourceTable, "none");
      assert.equal(parsed.elf.symbols.length, 0);
    }
  }
});
