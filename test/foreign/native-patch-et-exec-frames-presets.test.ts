/**
 * Positive and negative tests for foreign native patching ET_EXEC support, ELF64 Linux
 * fixed-frame leaves with per-PC DWARF `.eh_frame` CFA + callee-saved restore FDE verification,
 * 128 KiB empirical orig decode cap, 64B-aligned / 16 MiB struct bounds, multi-buffer ABI presets,
 * Win32/Darwin target support in `foreignAbiSpecFor`, Win64/Darwin non-zero frame refusal, and
 * raised `inspect-elf` caps. Covers both x86-64 and AArch64 parity.
 */
import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";

import { archById } from "../../src/arch/descriptor.ts";
import { decodeForArch } from "../../src/arch/dispatch.ts";
import {
  defaultForeignProveBindings,
  foreignAbiSpecFor,
  resolveForeignAbiContext,
} from "../../src/foreign/abi.ts";
import { deriveFixedFrameUnwindTable } from "../../src/foreign/eh-frame-cfa.ts";
import {
  DEFAULT_INSPECT_MAX_LEAF_BYTES,
  DEFAULT_INSPECT_MAX_SYMBOLS,
  MAX_INSPECT_LEAF_BYTES,
  MAX_INSPECT_SYMBOLS,
  inspectForeignElf,
} from "../../src/foreign/inspect-elf.ts";
import { applyNativePatch, revertNativePatch } from "../../src/foreign/native-patch-apply.ts";
import { checkNativePatch } from "../../src/foreign/native-patch-check.ts";
import {
  bytesToHexLower,
  computeExpectedOutputDigest,
  hexToBytesStrict,
  parseNativePatchManifestJson,
  type NativePatchManifest,
} from "../../src/foreign/native-patch-manifest.ts";
import {
  MAX_ORIG_CONTRACT_DECODE_BYTES,
  MAX_ORIG_CONTRACT_DECODE_INSNS,
  MAX_STRUCT_BOUND_SIZE_BYTES,
  parseStructBoundsJson,
  validateStructBounds,
  verifyEmpiricalPatchContract,
} from "../../src/foreign/patch-contract.ts";
import { FUNC_V2_PROFILE, LEAF_PROFILE, verifyLeaf } from "../../src/verify/index.ts";
import { FUNC_ARM64_V2_PROFILE, LEAF_ARM64_PROFILE } from "../../src/verify/isa-arm64.ts";
import { runCli } from "../harness.ts";

function fresh(prefix: string): string {
  return mkdtempSync(join(tmpdir(), prefix));
}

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

function arm64Words(words: readonly number[]): number[] {
  const out: number[] = [];
  for (let i = 0; i < words.length; i++) {
    const w = words[i] as number;
    out.push(w & 0xff, (w >>> 8) & 0xff, (w >>> 16) & 0xff, (w >>> 24) & 0xff);
  }
  return out;
}

type SyntheticSym = {
  name: string;
  bytes: readonly number[];
  binding?: "local" | "global" | "weak";
};

/**
 * Builds a minimal self-contained ELF64 (`ET_DYN` or `ET_EXEC`) image with `PT_GNU_STACK` (NX),
 * optional `.eh_frame` DWARF32 CIE+FDE (with exact arch CIE initial CFA rules), and optional
 * read-only data page for `ET_EXEC` static pointer testing.
 */
function buildSyntheticElf64(opts: {
  machine: 62 | 183;
  elfType?: 2 | 3;
  codeVa?: number;
  symbols: readonly SyntheticSym[];
  ehFrame?: {
    cfaBytes: readonly number[];
    codeAlign?: number;
    dataAlign?: number;
    retReg?: number;
    cieInitInsns?: readonly number[];
  };
  extraRoData?: readonly number[];
}): Uint8Array {
  const elfType = opts.elfType ?? 3;
  const pageSize = opts.machine === 183 ? 0x10000 : 0x1000;
  const codeOff = pageSize;
  const codeVa = opts.codeVa ?? (elfType === 2 ? 0x400000 + pageSize : pageSize);
  const codeChunks: number[] = [];
  const symMeta: { name: string; vaddr: number; size: number; bind: number }[] = [];
  const padByte = opts.machine === 183 ? 0x00 : 0x90;

  for (let i = 0; i < opts.symbols.length; i++) {
    const s = opts.symbols[i]!;
    while (codeChunks.length % 16 !== 0) codeChunks.push(padByte);
    const va = codeVa + codeChunks.length;
    const bind = s.binding === "local" ? 0 : s.binding === "weak" ? 2 : 1;
    symMeta.push({ name: s.name, vaddr: va, size: s.bytes.length, bind });
    for (let k = 0; k < s.bytes.length; k++) codeChunks.push(s.bytes[k] as number);
  }
  const codeLen = Math.max(codeChunks.length, 16);
  const codePages = Math.ceil(codeLen / pageSize);

  const hasEh = opts.ehFrame !== undefined;
  const hasRo = opts.extraRoData !== undefined && opts.extraRoData.length > 0;
  const ehOff = codeOff + codePages * pageSize;
  const ehVa = codeVa + codePages * pageSize;
  const ehBytes: number[] = [];

  if (hasEh && symMeta.length > 0) {
    const target = symMeta[0]!;
    const ef = opts.ehFrame!;
    const codeAlign = ef.codeAlign ?? (opts.machine === 183 ? 4 : 1);
    const dataAlign = ef.dataAlign ?? -8;
    const retReg = ef.retReg ?? (opts.machine === 183 ? 30 : 16);
    const cieInit =
      ef.cieInitInsns ??
      (opts.machine === 183
        ? [0x0c, 31, 0] // DW_CFA_def_cfa(sp=31, 0)
        : [0x0c, 7, 8, 0x80 | 16, 1]); // DW_CFA_def_cfa(rsp=7, 8), DW_CFA_offset(rip=16, 1)

    const cieBody: number[] = [0, 0, 0, 0, 1]; // cie_id=0, version=1
    cieBody.push(0x7a, 0x52, 0x00); // "zR\0"
    cieBody.push(codeAlign & 0x7f);
    cieBody.push(dataAlign & 0x7f); // SLEB128 for -8 = 0x78
    cieBody.push(retReg & 0x7f);
    cieBody.push(1, 0x1b); // aug_len=1, R=sdata4|pcrel
    for (let i = 0; i < cieInit.length; i++) cieBody.push(cieInit[i] as number);
    while (cieBody.length % 4 !== 0) cieBody.push(0);

    const pushU32 = (arr: number[], v: number): void => {
      arr.push(v & 0xff, (v >>> 8) & 0xff, (v >>> 16) & 0xff, (v >>> 24) & 0xff);
    };
    pushU32(ehBytes, cieBody.length);
    for (const b of cieBody) ehBytes.push(b);

    const fdeStart = ehBytes.length;
    const fdeBodyStart = fdeStart + 4;
    const fdeBody: number[] = [];
    pushU32(fdeBody, fdeBodyStart); // CIE_pointer
    const locFieldVa = ehVa + fdeBodyStart + 4;
    const relLoc = (target.vaddr - locFieldVa) | 0;
    pushU32(fdeBody, relLoc >>> 0);
    pushU32(fdeBody, target.size >>> 0);
    fdeBody.push(0); // aug_len = 0
    for (const b of ef.cfaBytes) fdeBody.push(b & 0xff);
    while (fdeBody.length % 4 !== 0) fdeBody.push(0);
    pushU32(ehBytes, fdeBody.length);
    for (const b of fdeBody) ehBytes.push(b);
    pushU32(ehBytes, 0);
  }

  const roOff = ehOff + (hasEh ? pageSize : 0);
  const roVa = ehVa + (hasEh ? pageSize : 0);
  const roBytes = hasRo ? opts.extraRoData! : [];

  const strtabBytes: number[] = [0];
  const nameOffsets: number[] = [];
  for (const s of symMeta) {
    nameOffsets.push(strtabBytes.length);
    for (let i = 0; i < s.name.length; i++) strtabBytes.push(s.name.charCodeAt(i));
    strtabBytes.push(0);
  }
  const shstrtabBytes: number[] = [0];
  const addShName = (name: string): number => {
    const off = shstrtabBytes.length;
    for (let i = 0; i < name.length; i++) shstrtabBytes.push(name.charCodeAt(i));
    shstrtabBytes.push(0);
    return off;
  };
  const shNameText = addShName(".text");
  const shNameEh = hasEh ? addShName(".eh_frame") : 0;
  const shNameSym = addShName(".symtab");
  const shNameStr = addShName(".strtab");
  const shNameShstr = addShName(".shstrtab");

  const symtabSize = (1 + symMeta.length) * 24;
  const metaStart = roOff + (hasRo ? pageSize : 0);
  const symtabOff = metaStart;
  const strtabOff = symtabOff + ((symtabSize + 15) & ~15);
  const shstrtabOff = strtabOff + ((strtabBytes.length + 15) & ~15);
  const shdrOff = shstrtabOff + ((shstrtabBytes.length + 15) & ~15);

  const shnum = hasEh ? 6 : 5;
  const shstrndx = shnum - 1;
  const phnum = 2 + (hasEh ? 1 : 0) + (hasRo ? 1 : 0);
  const totalSize = shdrOff + shnum * 64;
  const buf = new Uint8Array(totalSize);

  buf[0] = 0x7f;
  buf[1] = 0x45;
  buf[2] = 0x4c;
  buf[3] = 0x46;
  buf[4] = 2;
  buf[5] = 1;
  buf[6] = 1;
  w16(buf, 16, elfType);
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
  w16(buf, 62, shstrndx);

  let ph = 64;
  // PT_LOAD RX
  w32(buf, ph + 0, 1);
  w32(buf, ph + 4, 5);
  w64(buf, ph + 8, codeOff);
  w64(buf, ph + 16, codeVa);
  w64(buf, ph + 24, codeVa);
  w64(buf, ph + 32, codeLen);
  w64(buf, ph + 40, codeLen);
  w64(buf, ph + 48, pageSize);
  ph += 56;

  if (hasEh) {
    w32(buf, ph + 0, 1);
    w32(buf, ph + 4, 4); // PF_R
    w64(buf, ph + 8, ehOff);
    w64(buf, ph + 16, ehVa);
    w64(buf, ph + 24, ehVa);
    w64(buf, ph + 32, ehBytes.length);
    w64(buf, ph + 40, ehBytes.length);
    w64(buf, ph + 48, pageSize);
    ph += 56;
  }

  if (hasRo) {
    w32(buf, ph + 0, 1);
    w32(buf, ph + 4, 4); // PF_R
    w64(buf, ph + 8, roOff);
    w64(buf, ph + 16, roVa);
    w64(buf, ph + 24, roVa);
    w64(buf, ph + 32, roBytes.length);
    w64(buf, ph + 40, roBytes.length);
    w64(buf, ph + 48, pageSize);
    ph += 56;
  }

  // PT_GNU_STACK (RW, non-executable)
  w32(buf, ph + 0, 0x6474e551);
  w32(buf, ph + 4, 6);
  w64(buf, ph + 48, 16);

  for (let i = 0; i < codeChunks.length; i++) buf[codeOff + i] = codeChunks[i] as number;
  for (let i = 0; i < ehBytes.length; i++) buf[ehOff + i] = ehBytes[i] as number;
  for (let i = 0; i < roBytes.length; i++) buf[roOff + i] = roBytes[i] as number;

  for (let i = 0; i < symMeta.length; i++) {
    const s = symMeta[i]!;
    const so = symtabOff + (i + 1) * 24;
    w32(buf, so + 0, nameOffsets[i]!);
    buf[so + 4] = (s.bind << 4) | 2; // STT_FUNC
    buf[so + 5] = 0;
    w16(buf, so + 6, 1); // .text
    w64(buf, so + 8, s.vaddr);
    w64(buf, so + 16, s.size);
  }
  for (let i = 0; i < strtabBytes.length; i++) buf[strtabOff + i] = strtabBytes[i] as number;
  for (let i = 0; i < shstrtabBytes.length; i++) buf[shstrtabOff + i] = shstrtabBytes[i] as number;

  let shIdx = 1;
  const writeSh = (name: number, type: number, flags: number, addr: number, off: number, size: number, link: number, entsize: number): void => {
    const p = shdrOff + shIdx * 64;
    w32(buf, p + 0, name);
    w32(buf, p + 4, type);
    w64(buf, p + 8, flags);
    w64(buf, p + 16, addr);
    w64(buf, p + 24, off);
    w64(buf, p + 32, size);
    w32(buf, p + 40, link);
    w32(buf, p + 44, type === 2 ? 1 : 0);
    w64(buf, p + 48, 8);
    w64(buf, p + 56, entsize);
    shIdx += 1;
  };
  writeSh(shNameText, 1, 6, codeVa, codeOff, codeLen, 0, 0);
  if (hasEh) writeSh(shNameEh, 1, 2, ehVa, ehOff, ehBytes.length, 0, 0);
  const strShIdx = hasEh ? 4 : 3;
  writeSh(shNameSym, 2, 0, 0, symtabOff, symtabSize, strShIdx, 24);
  writeSh(shNameStr, 3, 0, 0, strtabOff, strtabBytes.length, 0, 0);
  writeSh(shNameShstr, 3, 0, 0, shstrtabOff, shstrtabBytes.length, 0, 0);

  return buf;
}

/** Builds a minimal hardened PE32+ executable (`win32-x86_64`) with one exported `.text` symbol. */
function buildMinimalWin64Pe(code: readonly number[], symName: string): Uint8Array {
  const total = 0x1000;
  const buf = new Uint8Array(total);
  buf[0] = 0x4d;
  buf[1] = 0x5a;
  const peOff = 0x80;
  w32(buf, 0x3c, peOff);
  buf[peOff] = 0x50;
  buf[peOff + 1] = 0x45;
  w16(buf, peOff + 4, 0x8664); // AMD64
  w16(buf, peOff + 6, 2); // .text, .edata
  w16(buf, peOff + 20, 0xf0); // SizeOfOptionalHeader
  w16(buf, peOff + 22, 0x0022); // EXECUTABLE_IMAGE | LARGE_ADDRESS_AWARE

  const opt = peOff + 24;
  w16(buf, opt + 0, 0x20b); // PE32+
  w32(buf, opt + 16, 0x1000); // AddressOfEntryPoint
  w64(buf, opt + 24, 0x140000000); // ImageBase
  w32(buf, opt + 32, 0x1000); // SectionAlignment
  w32(buf, opt + 36, 0x200); // FileAlignment
  w32(buf, opt + 56, 0x3000); // SizeOfImage
  w32(buf, opt + 60, 0x400); // SizeOfHeaders
  w16(buf, opt + 70, 0x0160); // HIGH_ENTROPY_VA | DYNAMIC_BASE | NX_COMPAT
  w32(buf, opt + 108, 16); // NumberOfRvaAndSizes
  // Export directory at RVA 0x2000, size 0x100
  w32(buf, opt + 112, 0x2000);
  w32(buf, opt + 116, 0x100);

  const secOff = opt + 0xf0;
  // .text at raw 0x400, RVA 0x1000
  buf.set(Buffer.from(".text\0\0\0", "ascii"), secOff);
  w32(buf, secOff + 8, code.length);
  w32(buf, secOff + 12, 0x1000);
  w32(buf, secOff + 16, 0x200);
  w32(buf, secOff + 20, 0x400);
  w32(buf, secOff + 36, 0x60000020); // CNT_CODE | MEM_EXECUTE | MEM_READ
  for (let i = 0; i < code.length; i++) buf[0x400 + i] = code[i] as number;

  // .edata at raw 0x600, RVA 0x2000
  const sec2 = secOff + 40;
  buf.set(Buffer.from(".edata\0\0", "ascii"), sec2);
  w32(buf, sec2 + 8, 0x100);
  w32(buf, sec2 + 12, 0x2000);
  w32(buf, sec2 + 16, 0x200);
  w32(buf, sec2 + 20, 0x600);
  w32(buf, sec2 + 36, 0x40000040); // CNT_INITIALIZED_DATA | MEM_READ

  const ed = 0x600;
  w32(buf, ed + 12, 0x2080); // Name RVA
  w32(buf, ed + 16, 1); // Base
  w32(buf, ed + 20, 1); // NumberOfFunctions
  w32(buf, ed + 24, 1); // NumberOfNames
  w32(buf, ed + 28, 0x2040); // AddressOfFunctions
  w32(buf, ed + 32, 0x2048); // AddressOfNames
  w32(buf, ed + 36, 0x2050); // AddressOfNameOrdinals
  w32(buf, ed + 0x40, 0x1000); // func RVA
  w32(buf, ed + 0x48, 0x2090); // name RVA
  w16(buf, ed + 0x50, 0); // ordinal
  buf.set(Buffer.from("test.exe\0", "ascii"), ed + 0x80);
  buf.set(Buffer.from(symName + "\0", "ascii"), ed + 0x90);
  return buf;
}

/** Builds a minimal 64-bit Mach-O (`darwin-x86_64`) with one `__TEXT,__text` symbol. */
function buildMinimalDarwinX64MachO(code: readonly number[], symName: string): Uint8Array {
  const textOff = 0x400;
  const symtabOff = 0x800;
  const strtabOff = 0x900;
  const total = 0xa00;
  const buf = new Uint8Array(total);
  const segCmdSize = 72 + 80; // LC_SEGMENT_64 + 1 section_64
  const symCmdSize = 24; // LC_SYMTAB

  w32(buf, 0, 0xfeedfacf); // MH_MAGIC_64
  w32(buf, 4, 0x01000007); // CPU_TYPE_X86_64
  w32(buf, 8, 3); // CPU_SUBTYPE_X86_64_ALL
  w32(buf, 12, 2); // MH_EXECUTE
  w32(buf, 16, 2); // ncmds
  w32(buf, 20, segCmdSize + symCmdSize);
  w32(buf, 24, 0x00200085); // MH_PIE | MH_NOUNDEFS | MH_DYLDLINK | MH_TWOLEVEL

  let p = 32;
  w32(buf, p + 0, 0x19); // LC_SEGMENT_64
  w32(buf, p + 4, segCmdSize);
  buf.set(Buffer.from("__TEXT\0", "ascii"), p + 8);
  w64(buf, p + 24, 0x100000000); // vmaddr
  w64(buf, p + 32, 0x1000); // vmsize
  w64(buf, p + 40, 0); // fileoff
  w64(buf, p + 48, 0x800); // filesize
  w32(buf, p + 56, 5); // maxprot R|X
  w32(buf, p + 60, 5); // initprot R|X
  w32(buf, p + 64, 1); // nsects

  const s = p + 72;
  buf.set(Buffer.from("__text\0", "ascii"), s + 0);
  buf.set(Buffer.from("__TEXT\0", "ascii"), s + 16);
  w64(buf, s + 32, 0x100000400); // addr
  w64(buf, s + 40, code.length); // size
  w32(buf, s + 48, textOff); // offset
  w32(buf, s + 52, 4); // align
  w32(buf, s + 64, 0x80000400); // S_ATTR_PURE_INSTRUCTIONS | S_ATTR_SOME_INSTRUCTIONS
  p += segCmdSize;

  w32(buf, p + 0, 0x02); // LC_SYMTAB
  w32(buf, p + 4, symCmdSize);
  w32(buf, p + 8, symtabOff);
  w32(buf, p + 12, 1); // nsyms
  w32(buf, p + 16, strtabOff);
  w32(buf, p + 20, symName.length + 2);

  for (let i = 0; i < code.length; i++) buf[textOff + i] = code[i] as number;
  // nlist_64
  w32(buf, symtabOff + 0, 1); // n_strx
  buf[symtabOff + 4] = 0x0f; // N_SECT | N_EXT
  buf[symtabOff + 5] = 1; // section 1 (__text)
  w16(buf, symtabOff + 6, 0);
  w64(buf, symtabOff + 8, 0x100000400);
  buf.set(Buffer.from(symName + "\0", "ascii"), strtabOff + 1);
  return buf;
}

test("ET_EXEC native patching: x86-64 & AArch64 in-place + new-segment positive and negative (null-page, static data ptr, abs imm)", () => {
  // 1. x86-64 ET_EXEC in-place: check -> apply -> revert
  const x64Orig = [0x48, 0x89, 0xf8, 0x48, 0x01, 0xf8, 0xc3, 0x90]; // mov rax, rdi; add rax, rdi; ret; nop
  const x64New = [0x48, 0x8d, 0x04, 0x3f, 0xc3]; // lea rax, [rdi + rdi]; ret
  const execX64 = buildSyntheticElf64({
    machine: 62,
    elfType: 2,
    symbols: [{ name: "dbl_x64", bytes: x64Orig }],
  });
  const chkX64 = checkNativePatch(execX64, { symbol: "dbl_x64", replacementBytes: x64New });
  assert.equal(chkX64.ok, true, chkX64.ok ? "" : chkX64.message);
  assert.equal(chkX64.elf_type, "ET_EXEC");
  const appX64 = applyNativePatch(execX64, chkX64.proposed_manifest);
  assert.equal(appX64.ok, true, appX64.ok ? "" : appX64.message);
  const revX64 = revertNativePatch(appX64.outputBytes, chkX64.proposed_manifest);
  assert.equal(revX64.ok, true, revX64.ok ? "" : revX64.message);
  assert.deepEqual(revX64.revertedBytes, execX64);

  // 2. AArch64 ET_EXEC in-place: check -> apply -> revert
  // orig: add x0, x0, x0; nop; ret (12 B)
  // new:  lsl x0, x0, #1 (0xd37ff800); ret (0xd65f03c0) (8 B)
  const armOrig = arm64Words([0x8b000000, 0xd503201f, 0xd65f03c0]);
  const armNew = arm64Words([0xd37ff800, 0xd65f03c0]);
  const execArm = buildSyntheticElf64({
    machine: 183,
    elfType: 2,
    symbols: [{ name: "dbl_arm", bytes: armOrig }],
  });
  const chkArm = checkNativePatch(execArm, { symbol: "dbl_arm", replacementBytes: armNew });
  assert.equal(chkArm.ok, true, chkArm.ok ? "" : chkArm.message);
  assert.equal(chkArm.elf_type, "ET_EXEC");
  const appArm = applyNativePatch(execArm, chkArm.proposed_manifest);
  assert.equal(appArm.ok, true, appArm.ok ? "" : appArm.message);
  const revArm = revertNativePatch(appArm.outputBytes, chkArm.proposed_manifest);
  assert.equal(revArm.ok, true, revArm.ok ? "" : revArm.message);
  assert.deepEqual(revArm.revertedBytes, execArm);

  // 3. x86-64 ET_EXEC new-segment placement with direct caller retargeting
  // target at 0x401000 (8 B), caller at 0x401010 (`call -21` -> 0x401000; ret)
  const callerX64 = [0xe8, 0xeb, 0xff, 0xff, 0xff, 0xc3];
  const execNs = buildSyntheticElf64({
    machine: 62,
    elfType: 2,
    symbols: [
      { name: "dbl_x64", bytes: x64Orig, binding: "local" },
      { name: "caller_x64", bytes: callerX64, binding: "global" },
    ],
  });
  const chkNs = checkNativePatch(execNs, {
    symbol: "dbl_x64",
    replacementBytes: x64New,
    placement: "new-segment",
  });
  assert.equal(chkNs.ok, true, chkNs.ok ? "" : chkNs.message);
  assert.equal(chkNs.elf_type, "ET_EXEC");
  assert.equal(chkNs.direct_call_sites, 1);
  const appNs = applyNativePatch(execNs, chkNs.proposed_manifest);
  assert.equal(appNs.ok, true, appNs.ok ? "" : appNs.message);

  // 4. Negative: ET_EXEC mapping null page (`codeVa = 0`) fails hardening
  const nullPageExec = buildSyntheticElf64({
    machine: 62,
    elfType: 2,
    codeVa: 0,
    symbols: [{ name: "fn", bytes: x64Orig }],
  });
  const rNull = checkNativePatch(nullPageExec, { symbol: "fn", replacementBytes: x64New });
  assert.equal(rNull.ok, false);
  assert.equal(rNull.code, "hardening-failed");

  // 5. Negative: ET_EXEC static 64-bit function pointer in PF_R data triggers target-address-taken
  const ptrBuf = new Uint8Array(16);
  w64(ptrBuf, 0, 0x401000);
  const execAddrTaken = buildSyntheticElf64({
    machine: 62,
    elfType: 2,
    symbols: [
      { name: "dbl_x64", bytes: x64Orig, binding: "local" },
      { name: "caller_x64", bytes: callerX64, binding: "global" },
    ],
    extraRoData: Array.from(ptrBuf),
  });
  const rAddr = checkNativePatch(execAddrTaken, {
    symbol: "dbl_x64",
    replacementBytes: x64New,
    placement: "new-segment",
  });
  assert.equal(rAddr.ok, false);
  assert.equal(rAddr.code, "target-address-taken");

  // 5b. Negative: ET_EXEC UNALIGNED static 64-bit function pointer (packed struct field at +1/+3/+5/+7)
  //     must ALSO trigger target-address-taken in both check and apply unless allowDirectCallersOnly is set!
  for (const unalignedOff of [1, 3, 5, 7]) {
    const packedBuf = new Uint8Array(24);
    packedBuf[0] = 0x55; // 1-byte tag field before packed function pointer
    w64(packedBuf, unalignedOff, 0x401000);
    const execUnaligned = buildSyntheticElf64({
      machine: 62,
      elfType: 2,
      symbols: [
        { name: "dbl_x64", bytes: x64Orig, binding: "local" },
        { name: "caller_x64", bytes: callerX64, binding: "global" },
      ],
      extraRoData: Array.from(packedBuf),
    });
    const rUnaligned = checkNativePatch(execUnaligned, {
      symbol: "dbl_x64",
      replacementBytes: x64New,
      placement: "new-segment",
    });
    assert.equal(rUnaligned.ok, false, `unaligned ET_EXEC pointer at offset +${String(unalignedOff)} must be refused`);
    assert.equal(rUnaligned.code, "target-address-taken");

    // With explicit allowDirectCallersOnly acknowledgment, check succeeds; stripping it before apply MUST fail closed!
    const rAck = checkNativePatch(execUnaligned, {
      symbol: "dbl_x64",
      replacementBytes: x64New,
      placement: "new-segment",
      allowDirectCallersOnly: true,
    });
    assert.equal(rAck.ok, true, rAck.ok ? "" : `${rAck.code}: ${rAck.message}`);
    if (rAck.ok) {
      const strippedManifest = { ...rAck.proposed_manifest, direct_callers_only: false };
      const rApplyNoAck = applyNativePatch(execUnaligned, strippedManifest);
      assert.equal(rApplyNoAck.ok, false, `apply must refuse unaligned ET_EXEC pointer at +${String(unalignedOff)} without partial-patch ack`);
      if (!rApplyNoAck.ok) assert.equal(rApplyNoAck.code, "target-address-taken");

      const rApplyAck = applyNativePatch(execUnaligned, rAck.proposed_manifest);
      assert.equal(rApplyAck.ok, true, rApplyAck.ok ? "" : `${rApplyAck.code}: ${rApplyAck.message}`);
    }
  }

  // 6. Negative: ET_EXEC absolute `mov eax, 0x401000` triggers target-address-taken (`abs-imm-addr`)
  const immCaller = [0xb8, 0x00, 0x10, 0x40, 0x00, 0xc3]; // mov eax, 0x401000; ret
  const execImmTaken = buildSyntheticElf64({
    machine: 62,
    elfType: 2,
    symbols: [
      { name: "dbl_x64", bytes: x64Orig, binding: "local" },
      { name: "caller_x64", bytes: callerX64, binding: "global" },
      { name: "addr_user", bytes: immCaller, binding: "global" },
    ],
  });
  const rImm = checkNativePatch(execImmTaken, {
    symbol: "dbl_x64",
    replacementBytes: x64New,
    placement: "new-segment",
  });
  assert.equal(rImm.ok, false);
  assert.equal(rImm.code, "target-address-taken");
});

test("ELF64 Linux fixed-frame leaves with per-PC DWARF .eh_frame CFA verification (x86-64 + AArch64 positive & negative)", () => {
  // 1. Positive x86-64: push rbx; mov rbx, rdi; add rbx, rdi; mov rax, rbx; pop rbx; ret (13 B, stack=8)
  //    Original also saves rbx (16 B, stack=8) and has an FDE with 16 bytes of CFA space.
  const x64OrigFrame = [
    0x53, // push rbx
    0x48, 0x89, 0xfb, // mov rbx, rdi
    0x48, 0x01, 0xfb, // add rbx, rdi
    0x48, 0x89, 0xd8, // mov rax, rbx
    0x90, 0x90, 0x90, 0x90, // 4x nop
    0x5b, // pop rbx
    0xc3, // ret
  ];
  const x64NewFrame = [
    0x53, // push rbx (+0, len 1) -> at +1: CFA=rsp+16, rbx@CFA-16
    0x48, 0x89, 0xfb, // mov rbx, rdi (+1, len 3)
    0x48, 0x01, 0xdb, // add rbx, rbx (+4, len 3)
    0x48, 0x89, 0xd8, // mov rax, rbx (+7, len 3)
    0x5b, // pop rbx (+10, len 1) -> at +11: CFA=rsp+8, rbx restored
    0xc3, // ret (+11, len 1)
  ];
  const origCfa = [0x41, 0x0e, 0x10, 0x83, 0x02, 0x4e, 0x0e, 0x08, 0xc3, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00];
  const x64Elf = buildSyntheticElf64({
    machine: 62,
    elfType: 2, // also exercises ET_EXEC + fixed frame together
    symbols: [{ name: "framed_x64", bytes: x64OrigFrame }],
    ehFrame: { cfaBytes: origCfa },
  });

  const chkX64 = checkNativePatch(x64Elf, {
    symbol: "framed_x64",
    replacementBytes: x64NewFrame,
  });
  assert.equal(chkX64.ok, true, chkX64.ok ? "" : chkX64.message);
  assert.equal(chkX64.replacement.stack_bytes, 8);
  assert.equal(chkX64.eh_frame.fde_found, true);
  assert.equal(chkX64.eh_frame.cfa_updated, true);
  assert.ok(chkX64.assumptions.some((a) => a.startsWith("fixed_frame_cfa:verified")));

  const appX64 = applyNativePatch(x64Elf, chkX64.proposed_manifest);
  assert.equal(appX64.ok, true, appX64.ok ? "" : appX64.message);
  const revX64 = revertNativePatch(appX64.outputBytes, chkX64.proposed_manifest);
  assert.equal(revX64.ok, true, revX64.ok ? "" : revX64.message);
  assert.deepEqual(revX64.revertedBytes, x64Elf);

  // 2. Positive x86-64 with explicit `sub rsp, 16` + `push rbx` under `zerolang-func-v2` (24 B frame)
  const x64Orig24 = [
    0x53, // push rbx
    0x48, 0x83, 0xec, 0x10, // sub rsp, 16
    0x48, 0x89, 0xfb, // mov rbx, rdi
    0x48, 0x01, 0xfb, // add rbx, rdi
    0x48, 0x89, 0xd8, // mov rax, rbx
    0x48, 0x83, 0xc4, 0x10, // add rsp, 16
    0x5b, // pop rbx
    0xc3, // ret
  ];
  const x64New24 = [
    0x53, // push rbx
    0x48, 0x83, 0xec, 0x10, // sub rsp, 16
    0x48, 0x89, 0xfb, // mov rbx, rdi
    0x48, 0x01, 0xdb, // add rbx, rbx
    0x48, 0x89, 0xd8, // mov rax, rbx
    0x48, 0x83, 0xc4, 0x10, // add rsp, 16
    0x5b, // pop rbx
    0xc3, // ret
  ];
  const x64Elf24 = buildSyntheticElf64({
    machine: 62,
    elfType: 3,
    symbols: [{ name: "framed24_x64", bytes: x64Orig24 }],
    ehFrame: { cfaBytes: new Array<number>(24).fill(0) },
  });
  const chkX64_24 = checkNativePatch(x64Elf24, {
    symbol: "framed24_x64",
    replacementBytes: x64New24,
    profile: FUNC_V2_PROFILE,
  });
  assert.equal(chkX64_24.ok, true, chkX64_24.ok ? "" : chkX64_24.message);
  assert.equal(chkX64_24.replacement.stack_bytes, 24);
  const appX64_24 = applyNativePatch(x64Elf24, chkX64_24.proposed_manifest);
  assert.equal(appX64_24.ok, true, appX64_24.ok ? "" : appX64_24.message);

  // 3. Positive AArch64: stp x19, x20, [sp, #-16]!; mov x19, x0; add x0, x19, x19; ldp x19, x20, [sp], #16; ret
  //    stp x19, x20, [sp, #-16]! = 0xa9bf53f3
  //    orr x19, xzr, x0 (mov x19, x0) = 0xaa0003f3
  //    add x0, x19, x19 = 0x8b130260
  //    ldp x19, x20, [sp], #16 = 0xa8c153f3
  //    ret = 0xd65f03c0
  const armOrigFrame = arm64Words([0xa9bf53f3, 0xaa0003f3, 0x8b130260, 0xd503201f, 0xa8c153f3, 0xd65f03c0]);
  const armNewFrame = arm64Words([0xa9bf53f3, 0xaa0003f3, 0x8b130260, 0xa8c153f3, 0xd65f03c0]);
  const armElf = buildSyntheticElf64({
    machine: 183,
    elfType: 3,
    symbols: [{ name: "framed_arm", bytes: armOrigFrame }],
    ehFrame: { cfaBytes: new Array<number>(20).fill(0) },
  });
  const chkArm = checkNativePatch(armElf, {
    symbol: "framed_arm",
    replacementBytes: armNewFrame,
  });
  assert.equal(chkArm.ok, true, chkArm.ok ? "" : chkArm.message);
  assert.equal(chkArm.replacement.stack_bytes, 16);
  assert.equal(chkArm.eh_frame.fde_found, true);
  assert.equal(chkArm.eh_frame.cfa_updated, true);
  const appArm = applyNativePatch(armElf, chkArm.proposed_manifest);
  assert.equal(appArm.ok, true, appArm.ok ? "" : appArm.message);
  const revArm = revertNativePatch(appArm.outputBytes, chkArm.proposed_manifest);
  assert.equal(revArm.ok, true, revArm.ok ? "" : revArm.message);
  assert.deepEqual(revArm.revertedBytes, armElf);

  // 4. Negative: MaxStack(new) > MaxStack(orig) refused (`patch-stack-exceeds-orig`) on BOTH x86-64 & AArch64
  //    x86-64: orig pushes 8B, new pushes 16B (push rbx; push r12; ...; pop r12; pop rbx; ret)
  const x64New16 = [0x53, 0x41, 0x54, 0x48, 0x89, 0xf8, 0x41, 0x5c, 0x5b, 0xc3];
  const rTooDeepX64 = checkNativePatch(x64Elf, { symbol: "framed_x64", replacementBytes: x64New16 });
  assert.equal(rTooDeepX64.ok, false);
  assert.equal(rTooDeepX64.code, "patch-stack-exceeds-orig");

  //    AArch64: orig uses 0B stack (frameless), new uses 16B stack -> patch-stack-exceeds-orig
  const armFramelessOrig = arm64Words([0x8b000000, 0xd503201f, 0xd503201f, 0xd503201f, 0xd503201f, 0xd65f03c0]);
  const armElf0 = buildSyntheticElf64({
    machine: 183,
    elfType: 3,
    symbols: [{ name: "flat_arm", bytes: armFramelessOrig }],
    ehFrame: { cfaBytes: new Array<number>(20).fill(0) },
  });
  const rTooDeepArm = checkNativePatch(armElf0, { symbol: "flat_arm", replacementBytes: armNewFrame });
  assert.equal(rTooDeepArm.ok, false);
  assert.equal(rTooDeepArm.code, "patch-stack-exceeds-orig");

  // 5. Negative: fixed-frame replacement without `.eh_frame` FDE refused (`patch-not-frameless-leaf`)
  const x64NoEh = buildSyntheticElf64({
    machine: 62,
    elfType: 3,
    symbols: [{ name: "framed_x64", bytes: x64OrigFrame }],
  });
  const rNoEh = checkNativePatch(x64NoEh, { symbol: "framed_x64", replacementBytes: x64NewFrame });
  assert.equal(rNoEh.ok, false);
  assert.equal(rNoEh.code, "patch-not-frameless-leaf");

  // 6. Negative: tampered `eh_frame_cfa` splice (all DW_CFA_nop on fixed-frame leaf) refused by apply (`eh-frame-cfa-mismatch`)
  const badMan: NativePatchManifest = JSON.parse(JSON.stringify(chkX64.proposed_manifest));
  const cfaSplice = badMan.splices.find((s) => s.kind === "eh_frame_cfa")!;
  cfaSplice.new_hex = "00".repeat(cfaSplice.length);
  const badDig = computeExpectedOutputDigest(x64Elf, badMan.splices);
  assert.equal(badDig.ok, true);
  badMan.expected_output_sha256 = badDig.sha256;
  const rBadCfa = applyNativePatch(x64Elf, badMan);
  assert.equal(rBadCfa.ok, false);
  assert.equal(rBadCfa.code, "eh-frame-cfa-mismatch");

  // 7. Negative: omitted `eh_frame_cfa` splice when FDE doesn't match fixed-frame replacement -> `eh-frame-cfa-splice-required`
  const omitMan: NativePatchManifest = JSON.parse(JSON.stringify(chkX64.proposed_manifest));
  omitMan.splices = omitMan.splices.filter((s) => s.kind === "code");
  const omitDig = computeExpectedOutputDigest(x64Elf, omitMan.splices);
  assert.equal(omitDig.ok, true);
  omitMan.expected_output_sha256 = omitDig.sha256;
  const rOmit = applyNativePatch(x64Elf, omitMan);
  assert.equal(rOmit.ok, false);
  assert.equal(rOmit.code, "eh-frame-cfa-splice-required");

  // 8. Negative: FDE CFA slot too small for encoded DWARF CFA program -> `eh-frame-cfa-capacity-overflow`
  const tinyFdeElf = buildSyntheticElf64({
    machine: 62,
    elfType: 3,
    symbols: [{ name: "framed_x64", bytes: x64OrigFrame }],
    ehFrame: { cfaBytes: [0x00, 0x00] }, // padded to 4 B -> too small for 9-byte CFA program
  });
  const rSmallFde = checkNativePatch(tinyFdeElf, { symbol: "framed_x64", replacementBytes: x64NewFrame });
  assert.equal(rSmallFde.ok, false);
  assert.equal(rSmallFde.code, "eh-frame-cfa-capacity-overflow");

  // 9. Negative: Win64 PE (`pe-patch-check`) and Darwin Mach-O (`macho-patch-check`) refuse non-zero stack frames!
  const dir = fresh("zl-win-darwin-frame-");
  try {
    const winPe = buildMinimalWin64Pe([0x53, 0x48, 0x89, 0xc8, 0x5b, 0xc3], "framed_win");
    const pePath = join(dir, "framed.exe");
    writeFileSync(pePath, winPe);
    const rWin = runCli([
      "pe-patch-check",
      "--pe", pePath,
      "--symbol", "framed_win",
      "--abi", "win64",
      "--signature", "u64-to-u64",
      "--replacement-hex", "53 48 89 c8 5b c3", // push rbx; mov rax, rcx; pop rbx; ret
    ]);
    assert.equal(rWin.status, 1);
    assert.equal((JSON.parse(rWin.stdout) as { code: string }).code, "patch-not-frameless-leaf");

    const darwinMacho = buildMinimalDarwinX64MachO([0x53, 0x48, 0x89, 0xf8, 0x5b, 0xc3], "_framed_mac");
    const machoPath = join(dir, "framed.macho");
    writeFileSync(machoPath, darwinMacho);
    const rMac = runCli([
      "macho-patch-check",
      "--macho", machoPath,
      "--symbol", "_framed_mac",
      "--abi", "sysv",
      "--signature", "u64-to-u64",
      "--replacement-hex", "53 48 89 f8 5b c3", // push rbx; mov rax, rdi; pop rbx; ret
    ]);
    assert.equal(rMac.status, 1);
    assert.equal((JSON.parse(rMac.stdout) as { code: string }).code, "patch-not-frameless-leaf");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("Struct bounds 32B/64B alignment and 16 MiB size cap + 128 KiB orig decode cap constants", () => {
  assert.equal(MAX_ORIG_CONTRACT_DECODE_BYTES, 131_072);
  assert.equal(MAX_ORIG_CONTRACT_DECODE_INSNS, 32_768);
  assert.equal(MAX_STRUCT_BOUND_SIZE_BYTES, 16 * 1024 * 1024);

  // Positive: 32B and 64B alignment and 16 MiB struct size pass parser, validator, check, and apply
  const parsed64 = parseStructBoundsJson(
    JSON.stringify({
      params: [
        { reg: "rdi", size: 16 * 1024 * 1024, access: "read", align: 64 },
        { reg: "rsi", size: 1024, access: "read_write", align: 32 },
      ],
      justification: "AVX-512 cache-line-aligned 16 MiB struct input and 32B-aligned output",
    }),
  );
  assert.equal(parsed64.ok, true);
  const val64 = validateStructBounds(parsed64.bounds, "linux-x86_64", "sysv", { kind: "opaque-ints" });
  assert.equal(val64.ok, true);

  // End-to-end check + manifest parse + apply with 64B-aligned 16 MiB struct
  const origLoad = [0x48, 0x8b, 0x07, 0xc3, 0x90, 0x90, 0x90, 0x90]; // mov rax, [rdi]; ret
  const newLoad = [0x48, 0x8b, 0x47, 0x40, 0xc3]; // mov rax, [rdi + 64]; ret (within 16 MiB)
  const elf64 = buildSyntheticElf64({
    machine: 62,
    elfType: 3,
    symbols: [{ name: "read_big", bytes: origLoad }],
  });
  const chk = checkNativePatch(elf64, {
    symbol: "read_big",
    replacementBytes: newLoad,
    structBounds: val64.normalized,
  });
  assert.equal(chk.ok, true, chk.ok ? "" : chk.message);
  const manParsed = parseNativePatchManifestJson(JSON.stringify(chk.proposed_manifest));
  assert.equal(manParsed.ok, true, manParsed.ok ? "" : manParsed.message);
  const app = applyNativePatch(elf64, manParsed.manifest);
  assert.equal(app.ok, true, app.ok ? "" : app.message);

  // Negative: align 3, align 128, and size > 16 MiB all fail closed
  const badAlign3 = parseStructBoundsJson(
    JSON.stringify({ params: [{ reg: "rdi", size: 64, access: "read", align: 3 }], justification: "bad align test" }),
  );
  assert.equal(badAlign3.ok, false);
  assert.equal(badAlign3.code, "struct-bounds-invalid");

  const badAlign128 = parseStructBoundsJson(
    JSON.stringify({ params: [{ reg: "rdi", size: 64, access: "read", align: 128 }], justification: "bad align test" }),
  );
  assert.equal(badAlign128.ok, false);
  assert.equal(badAlign128.code, "struct-bounds-invalid");

  const badSize = validateStructBounds(
    { params: [{ reg: "rdi", size: 16 * 1024 * 1024 + 1, access: "read", align: 64 }], justification: "oversized struct test" },
    "linux-x86_64",
    "sysv",
    { kind: "opaque-ints" },
  );
  assert.equal(badSize.ok, false);
  assert.equal(badSize.code, "struct-bounds-invalid");
});

test("Foreign ABI Win32/Darwin target support and multi-buffer preset signatures (x86-64 + AArch64 positive & negative)", () => {
  // 1. Target matrix in `foreignAbiSpecFor`
  const win64Spec = foreignAbiSpecFor("win64", "win32-x86_64");
  assert.ok(win64Spec !== null);
  assert.deepEqual(win64Spec.argRegs, ["rcx", "rdx", "r8", "r9"]);
  assert.equal(win64Spec.target, "win32-x86_64");

  const darwinX64Spec = foreignAbiSpecFor("sysv", "darwin-x86_64");
  assert.ok(darwinX64Spec !== null);
  assert.equal(darwinX64Spec.target, "darwin-x86_64");

  const darwinArmSpec = foreignAbiSpecFor("aapcs64", "darwin-aarch64");
  assert.ok(darwinArmSpec !== null);
  assert.equal(darwinArmSpec.target, "darwin-aarch64");

  const winArmSpec = foreignAbiSpecFor("aapcs64", "win32-aarch64");
  assert.ok(winArmSpec !== null);
  assert.equal(winArmSpec.target, "win32-aarch64");

  // Negative target mismatches fail closed
  assert.equal(foreignAbiSpecFor("sysv", "win32-x86_64"), null);
  assert.equal(foreignAbiSpecFor("win64", "darwin-x86_64"), null);
  assert.equal(foreignAbiSpecFor("aapcs64", "darwin-x86_64"), null);
  assert.equal(foreignAbiSpecFor("zerolang-leaf-v1", "win32-x86_64"), null);
  assert.equal(foreignAbiSpecFor("zerolang-leaf-v1", "darwin-aarch64"), null);

  // 2. Positive x86-64 `two-buf-len-to-u64`: (rdi=a, rsi=b, rdx=len) -> u64
  //    test rdx, rdx; jz .done; movzx eax, byte [rdi]; movzx ecx, byte [rsi]; xor eax, ecx; ret; .done: xor eax, eax; ret
  const x64TwoBuf = [
    0x48, 0x85, 0xd2, // test rdx, rdx
    0x74, 0x09, // jz +9 (.done)
    0x0f, 0xb6, 0x07, // movzx eax, byte [rdi]
    0x0f, 0xb6, 0x0e, // movzx ecx, byte [rsi]
    0x31, 0xc8, // xor eax, ecx
    0xc3, // ret
    0x31, 0xc0, // xor eax, eax
    0xc3, // ret
  ];
  const abiTwoX64 = resolveForeignAbiContext({
    abi: "sysv",
    target: "linux-x86_64",
    signature: "two-buf-len-to-u64",
    callerStackBytes: 0,
    profile: LEAF_PROFILE,
    hasExplicitContract: false,
  });
  assert.equal(abiTwoX64.ok, true);
  const vTwoX64 = verifyLeaf(x64TwoBuf, LEAF_PROFILE, null, null, null, "bytes", null, null, abiTwoX64.verifyCtx);
  assert.equal(vTwoX64.ok, true, vTwoX64.ok ? "" : vTwoX64.message);

  // Negative: writing to read-only `input` (`rdi`) under `two-buf-len-to-u64` MUST FAIL CLOSED
  const x64BadWrite = [
    0x48, 0x85, 0xd2, // test rdx, rdx
    0x74, 0x04, // jz +4
    0xc6, 0x07, 0x00, // mov byte [rdi], 0  (read-only!)
    0xc3,
    0x31, 0xc0,
    0xc3,
  ];
  const vBadWrite = verifyLeaf(x64BadWrite, LEAF_PROFILE, null, null, null, "bytes", null, null, abiTwoX64.verifyCtx);
  assert.equal(vBadWrite.ok, false);
  assert.equal(vBadWrite.code, "illegal-memory-access");

  // 3. Positive x86-64 `copy-buf-len-to-u64`: (rdi=dst RW, rsi=src RO, rdx=len) -> u64
  //    test rdx, rdx; jz .done; movzx eax, byte [rsi]; mov byte [rdi], al; ret; .done: xor eax, eax; ret
  const x64CopyBuf = [
    0x48, 0x85, 0xd2, // test rdx, rdx
    0x74, 0x06, // jz +6
    0x0f, 0xb6, 0x06, // movzx eax, byte [rsi]
    0x88, 0x07, // mov byte [rdi], al
    0xc3,
    0x31, 0xc0,
    0xc3,
  ];
  const abiCopyX64 = resolveForeignAbiContext({
    abi: "sysv",
    target: "linux-x86_64",
    signature: "copy-buf-len-to-u64",
    callerStackBytes: 0,
    profile: FUNC_V2_PROFILE,
    hasExplicitContract: false,
  });
  assert.equal(abiCopyX64.ok, true);
  const vCopyX64 = verifyLeaf(x64CopyBuf, FUNC_V2_PROFILE, null, null, null, "bytes", null, null, abiCopyX64.verifyCtx);
  assert.equal(vCopyX64.ok, true, vCopyX64.ok ? "" : vCopyX64.message);

  // Negative: writing to RO `src` (`rsi`) under `copy-buf-len-to-u64` MUST FAIL CLOSED
  const x64CopyBadSrcWrite = [
    0x48, 0x85, 0xd2,
    0x74, 0x04,
    0xc6, 0x06, 0x00, // mov byte [rsi], 0 (RO src!)
    0xc3,
    0x31, 0xc0,
    0xc3,
  ];
  const vCopyBad = verifyLeaf(x64CopyBadSrcWrite, FUNC_V2_PROFILE, null, null, null, "bytes", null, null, abiCopyX64.verifyCtx);
  assert.equal(vCopyBad.ok, false);
  assert.equal(vCopyBad.code, "illegal-memory-access");

  // 4. Positive AArch64 `three-buf-len-to-u64`: (x0=dst RW, x1=a RO, x2=b RO, x3=len) -> u64
  //    cbz x3, +20; ldrb w4, [x1]; ldrb w5, [x2]; eor w4, w4, w5; strb w4, [x0]; mov x0, x3; ret; mov x0, #0; ret
  const armThreeBuf = arm64Words([
    0xb40000e3, // cbz x3, +28 (7 insns -> mov x0, #0)
    0x39400024, // ldrb w4, [x1]
    0x39400045, // ldrb w5, [x2]
    0x4a050084, // eor w4, w4, w5
    0x39000004, // strb w4, [x0]
    0xaa0303e0, // mov x0, x3
    0xd65f03c0, // ret
    0xd2800000, // mov x0, #0
    0xd65f03c0, // ret
  ]);
  const abiThreeArm = resolveForeignAbiContext({
    abi: "aapcs64",
    target: "darwin-aarch64",
    signature: "three-buf-len-to-u64",
    callerStackBytes: 0,
    profile: FUNC_ARM64_V2_PROFILE,
    hasExplicitContract: false,
  });
  assert.equal(abiThreeArm.ok, true);
  const vThreeArm = verifyLeaf(armThreeBuf, FUNC_ARM64_V2_PROFILE, null, null, null, "bytes", null, null, abiThreeArm.verifyCtx);
  assert.equal(vThreeArm.ok, true, vThreeArm.ok ? "" : vThreeArm.message);

  // 5. Positive `mut-buf-len-to-u64` on x86-64 Win64 (`win32-x86_64`, rcx=output RW, rdx=len)
  const win64Mut = [
    0x48, 0x85, 0xd2, // test rdx, rdx
    0x74, 0x06, // jz +6
    0xc6, 0x01, 0x2a, // mov byte [rcx], 0x2a
    0x31, 0xc0, // xor eax, eax
    0xc3,
    0x31, 0xc0,
    0xc3,
  ];
  const abiMutWin = resolveForeignAbiContext({
    abi: "win64",
    target: "win32-x86_64",
    signature: "mut-buf-len-to-u64",
    callerStackBytes: 0,
    profile: LEAF_PROFILE,
    hasExplicitContract: false,
  });
  assert.equal(abiMutWin.ok, true);
  const vMutWin = verifyLeaf(win64Mut, LEAF_PROFILE, null, null, null, "bytes", null, null, abiMutWin.verifyCtx);
  assert.equal(vMutWin.ok, true, vMutWin.ok ? "" : vMutWin.message);

  // 6. Negative: `zerolang-leaf-v1` (2 arg regs) refuses 3-arg `two-buf-len-to-u64`
  const rTooFew = resolveForeignAbiContext({
    abi: "zerolang-leaf-v1",
    target: "linux-x86_64",
    signature: "two-buf-len-to-u64",
    callerStackBytes: 0,
    profile: LEAF_PROFILE,
    hasExplicitContract: false,
  });
  assert.equal(rTooFew.ok, false);
  assert.equal(rTooFew.code, "unsupported-foreign-signature");

  // 7. Negative: `struct_bounds` conflicts with 3rd/4th preset arg reg (`rdx` in `two-buf-len-to-u64`, `rcx` in `three-buf-len-to-u64`)
  const rConflict = validateStructBounds(
    { params: [{ reg: "rcx", size: 64, access: "read", align: 8 }], justification: "conflicts with three-buf len reg" },
    "linux-x86_64",
    "sysv",
    { kind: "three-buf-len-to-u64", justification: "three buffers with shared length" },
  );
  assert.equal(rConflict.ok, false);
  assert.equal(rConflict.code, "struct-bounds-arg-conflict");

  // 8. Prove default bindings for new presets
  const bThree = defaultForeignProveBindings("sysv", "linux-x86_64", "three-buf-len-to-u64");
  assert.deepEqual(bThree.paramLocs, ["rdi", "rsi", "rdx", "rcx"]);
  assert.equal(bThree.retReg, "rax");
  const bTwoAbi0 = defaultForeignProveBindings("go-abi0", "linux-aarch64", "two-buf-len-to-u64");
  assert.deepEqual(bTwoAbi0.paramLocs, ["stack_u64:+8", "stack_u64:+16", "stack_u64:+24"]);
  assert.equal(bTwoAbi0.retReg, "stack_u64:+32");

  // 9. Native patch check + apply with multi-buffer preset (`two-buf-len-to-u64`), and negative `differential-tested` refusal
  const twoElf = buildSyntheticElf64({
    machine: 62,
    elfType: 3,
    symbols: [{ name: "xor_first", bytes: x64TwoBuf }],
  });
  const chkTwo = checkNativePatch(twoElf, {
    symbol: "xor_first",
    replacementBytes: x64TwoBuf,
    argContract: {
      kind: "two-buf-len-to-u64",
      justification: "caller passes two read-only equal-length byte buffers",
    },
  });
  assert.equal(chkTwo.ok, true, chkTwo.ok ? "" : chkTwo.message);
  const appTwo = applyNativePatch(twoElf, chkTwo.proposed_manifest);
  assert.equal(appTwo.ok, true, appTwo.ok ? "" : appTwo.message);

  const diffMan: NativePatchManifest = JSON.parse(JSON.stringify(chkTwo.proposed_manifest));
  diffMan.assurance_tier = "differential-tested";
  const rDiffRefused = applyNativePatch(twoElf, diffMan);
  assert.equal(rDiffRefused.ok, false);
  assert.equal(rDiffRefused.code, "fuzz-unsupported-convention");
});

test("inspect-elf raised caps: accepts up to 4096 symbols and 128 KiB leaf bytes, refuses above caps", () => {
  assert.equal(DEFAULT_INSPECT_MAX_SYMBOLS, 64);
  assert.equal(MAX_INSPECT_SYMBOLS, 4096);
  assert.equal(DEFAULT_INSPECT_MAX_LEAF_BYTES, 4096);
  assert.equal(MAX_INSPECT_LEAF_BYTES, 131_072);

  const dir = fresh("zl-inspect-caps-");
  try {
    const elf = buildSyntheticElf64({
      machine: 62,
      elfType: 2,
      symbols: [{ name: "ret_zero", bytes: [0x31, 0xc0, 0xc3] }],
    });
    const elfPath = join(dir, "tiny.elf");
    writeFileSync(elfPath, elf);

    // Direct API accepts raised caps
    const okApi = inspectForeignElf(elf, { maxSymbols: 4096, maxLeafBytes: 131_072 });
    assert.equal(okApi.ok, true);
    assert.equal(okApi.leaf_audit.max_symbols, 4096);
    assert.equal(okApi.leaf_audit.max_leaf_bytes, 131_072);

    // CLI accepts raised caps
    const rOk = runCli(["inspect-elf", "--elf", elfPath, "--max-symbols", "4096", "--max-leaf-bytes", "131072"]);
    assert.equal(rOk.status, 0, rOk.stdout + rOk.stderr);

    // CLI refuses above raised caps (exit 2 usage error)
    const rBadSym = runCli(["inspect-elf", "--elf", elfPath, "--max-symbols", "4097"]);
    assert.equal(rBadSym.status, 2);
    const rBadLeaf = runCli(["inspect-elf", "--elf", elfPath, "--max-leaf-bytes", "131073"]);
    assert.equal(rBadLeaf.status, 2);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("Security regression 1: DW_CFA_undefined is modeled distinctly from DW_CFA_same_value and rejected on RA / callee-saved regs", () => {
  // 1. AArch64 fixed-frame: marking live RA `x30` (DWARF reg 30) with DW_CFA_undefined (`0x07 0x1e`)
  //    in the manifest's `eh_frame_cfa` splice MUST fail closed with `eh-frame-cfa-mismatch`.
  const armOrigFrame = arm64Words([0xa9bf53f3, 0xaa0003f3, 0x8b130260, 0xd503201f, 0xa8c153f3, 0xd65f03c0]);
  const armNewFrame = arm64Words([0xa9bf53f3, 0xaa0003f3, 0x8b130260, 0xa8c153f3, 0xd65f03c0]);
  const armElf = buildSyntheticElf64({
    machine: 183,
    elfType: 3,
    symbols: [{ name: "framed_arm", bytes: armOrigFrame }],
    ehFrame: { cfaBytes: new Array<number>(24).fill(0) },
  });
  const chkArm = checkNativePatch(armElf, { symbol: "framed_arm", replacementBytes: armNewFrame });
  assert.equal(chkArm.ok, true, chkArm.ok ? "" : chkArm.message);

  // Prepend DW_CFA_undefined(x30 = 30) before the valid FDE CFA program.
  const armUndefRaMan: NativePatchManifest = JSON.parse(JSON.stringify(chkArm.proposed_manifest));
  const armCfaSplice = armUndefRaMan.splices.find((s) => s.kind === "eh_frame_cfa")!;
  const origCfaBytes = hexToBytesStrict(armCfaSplice.new_hex)!;
  const trimmedOrig = origCfaBytes.slice(0, origCfaBytes.length - 2);
  const undefRaBytes = [0x07, 30, ...trimmedOrig];
  assert.equal(undefRaBytes.length, armCfaSplice.length);
  armCfaSplice.new_hex = bytesToHexLower(undefRaBytes);
  const digArmRa = computeExpectedOutputDigest(armElf, armUndefRaMan.splices);
  assert.equal(digArmRa.ok, true);
  armUndefRaMan.expected_output_sha256 = digArmRa.sha256;
  const rUndefRa = applyNativePatch(armElf, armUndefRaMan);
  assert.equal(rUndefRa.ok, false);
  assert.equal(rUndefRa.code, "eh-frame-cfa-mismatch");

  // 2. AArch64 CIE marking `x30` undefined (`DW_CFA_def_cfa(31, 0); DW_CFA_undefined(30)`) MUST fail closed
  const armBadCieElf = buildSyntheticElf64({
    machine: 183,
    elfType: 3,
    symbols: [{ name: "framed_arm", bytes: armOrigFrame }],
    ehFrame: {
      cfaBytes: new Array<number>(24).fill(0),
      cieInitInsns: [0x0c, 31, 0, 0x07, 30],
    },
  });
  const rBadCie = checkNativePatch(armBadCieElf, { symbol: "framed_arm", replacementBytes: armNewFrame });
  assert.equal(rBadCie.ok, false);
  assert.equal(rBadCie.code, "eh-frame-cie-incompatible");

  // 3. x86-64 fixed-frame: replacing DW_CFA_restore(rbx = 3) with DW_CFA_undefined(3) (`0x07 0x03`)
  //    MUST fail closed (`eh-frame-cfa-mismatch`), whereas DW_CFA_same_value(3) (`0x08 0x03`) passes.
  const x64OrigFrame = [
    0x53, 0x48, 0x89, 0xfb, 0x48, 0x01, 0xfb, 0x48, 0x89, 0xd8, 0x90, 0x90, 0x90, 0x90, 0x5b, 0xc3,
  ];
  const x64NewFrame = [
    0x53, 0x48, 0x89, 0xfb, 0x48, 0x01, 0xdb, 0x48, 0x89, 0xd8, 0x5b, 0xc3,
  ];
  const x64Elf = buildSyntheticElf64({
    machine: 62,
    elfType: 3,
    symbols: [{ name: "framed_x64", bytes: x64OrigFrame }],
    ehFrame: { cfaBytes: new Array<number>(20).fill(0) },
  });
  const chkX64 = checkNativePatch(x64Elf, { symbol: "framed_x64", replacementBytes: x64NewFrame });
  assert.equal(chkX64.ok, true, chkX64.ok ? "" : chkX64.message);

  // Locate DW_CFA_restore(rbx = 3) = 0xc3 in the proposed CFA program and swap with DW_CFA_undefined(3) vs DW_CFA_same_value(3)
  const x64ValidCfa = hexToBytesStrict(chkX64.proposed_manifest.splices.find((s) => s.kind === "eh_frame_cfa")!.new_hex)!;
  const restorePos = x64ValidCfa.indexOf(0xc3);
  assert.ok(restorePos >= 0, "expected DW_CFA_restore(3) in proposed x86-64 CFA");

  const makeX64CfaVariant = (op: number): NativePatchManifest => {
    const man: NativePatchManifest = JSON.parse(JSON.stringify(chkX64.proposed_manifest));
    const sp = man.splices.find((s) => s.kind === "eh_frame_cfa")!;
    const mutated = [
      ...x64ValidCfa.slice(0, restorePos),
      op,
      3,
      ...x64ValidCfa.slice(restorePos + 1),
    ].slice(0, sp.length);
    assert.equal(mutated.length, sp.length);
    sp.new_hex = bytesToHexLower(mutated);
    const dig = computeExpectedOutputDigest(x64Elf, man.splices);
    assert.equal(dig.ok, true);
    man.expected_output_sha256 = dig.sha256;
    return man;
  };

  // DW_CFA_undefined(3) -> MUST fail closed
  const rX64Undef = applyNativePatch(x64Elf, makeX64CfaVariant(0x07));
  assert.equal(rX64Undef.ok, false);
  assert.equal(rX64Undef.code, "eh-frame-cfa-mismatch");

  // DW_CFA_same_value(3) -> valid equivalent of restoring rbx to CIE same_value
  const rX64Same = applyNativePatch(x64Elf, makeX64CfaVariant(0x08));
  assert.equal(rX64Same.ok, true, rX64Same.ok ? "" : rX64Same.message);
});

test("Security regression 2: caller-saved and post-restore-overwritten registers are never excluded from empirical clobber checks", () => {
  // Original x86-64 function uses rbx (saved/restored) and rax; it does NOT clobber rcx!
  const x64OrigFrame = [
    0x53, // push rbx
    0x48, 0x89, 0xfb, // mov rbx, rdi
    0x48, 0x01, 0xfb, // add rbx, rdi
    0x48, 0x89, 0xd8, // mov rax, rbx
    0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90,
    0x5b, // pop rbx
    0xc3, // ret
  ];
  const x64Elf = buildSyntheticElf64({
    machine: 62,
    elfType: 3,
    symbols: [{ name: "custom_abi_fn", bytes: x64OrigFrame, binding: "local" }],
    ehFrame: { cfaBytes: new Array<number>(24).fill(0) },
  });

  // Attack A: push rcx; pop rcx; mov rcx, rdi; mov rax, rcx; ret
  // Restores rcx early and then OVERWRITES rcx before returning! MUST fail closed with `patch-extra-clobber`.
  const x64OverwriteAfterPop = [
    0x51, // push rcx
    0x59, // pop rcx
    0x48, 0x89, 0xf9, // mov rcx, rdi  (corrupts caller's rcx after pop!)
    0x48, 0x89, 0xc8, // mov rax, rcx
    0xc3, // ret
  ];
  const rAttackA = checkNativePatch(x64Elf, {
    symbol: "custom_abi_fn",
    replacementBytes: x64OverwriteAfterPop,
    profile: FUNC_V2_PROFILE,
  });
  assert.equal(rAttackA.ok, false);
  assert.equal(rAttackA.code, "patch-extra-clobber");
  assert.ok(rAttackA.message.includes("rcx"), `expected rcx in error: ${rAttackA.message}`);

  // Attack B: multi-return where branch 1 saves/restores rcx and branch 2 clobbers rcx without saving!
  const x64BranchPartial = [
    0x48, 0x85, 0xff, // test rdi, rdi (3 B)
    0x74, 0x09, // jz +9 -> offset 14 (2 B)
    0x51, // push rcx (1 B, off 5)
    0x48, 0x89, 0xf9, // mov rcx, rdi (3 B, off 6)
    0x48, 0x89, 0xc8, // mov rax, rcx (3 B, off 9)
    0x59, // pop rcx (1 B, off 12)
    0xc3, // ret (1 B, off 13)
    0x48, 0x89, 0xf9, // .alt: mov rcx, rdi (3 B, off 14 — clobbers rcx!)
    0x48, 0x89, 0xc8, // mov rax, rcx (3 B, off 17)
    0xc3, // ret (1 B, off 20 — fits if slot >= 21, so build 24 B orig below)
  ];
  const x64Orig24 = [...x64OrigFrame.slice(0, 18), 0x90, 0x90, 0x90, 0x90, 0x5b, 0xc3];
  const x64Elf24 = buildSyntheticElf64({
    machine: 62,
    elfType: 3,
    symbols: [{ name: "custom_abi_fn", bytes: x64Orig24, binding: "local" }],
    ehFrame: { cfaBytes: new Array<number>(28).fill(0) },
  });
  const rAttackB = checkNativePatch(x64Elf24, {
    symbol: "custom_abi_fn",
    replacementBytes: x64BranchPartial,
    profile: FUNC_V2_PROFILE,
  });
  assert.equal(rAttackB.ok, false);
  assert.equal(rAttackB.code, "patch-extra-clobber");

  // Attack C: caller-saved rcx saved and restored (`push rcx; mov rcx, rdi; mov rax, rcx; pop rcx; ret`)
  // MUST NOT be excluded from empirical clobber comparison on `restoredCalleeSaved` alone when orig does not clobber rcx.
  const x64SaveCallerSaved = [
    0x51, // push rcx
    0x48, 0x89, 0xf9, // mov rcx, rdi
    0x48, 0x89, 0xc8, // mov rax, rcx
    0x59, // pop rcx
    0xc3, // ret
  ];
  const rAttackC = checkNativePatch(x64Elf, {
    symbol: "custom_abi_fn",
    replacementBytes: x64SaveCallerSaved,
    profile: FUNC_V2_PROFILE,
  });
  assert.equal(rAttackC.ok, false);
  assert.equal(rAttackC.code, "patch-extra-clobber");

  // Direct unit proof: `deriveFixedFrameUnwindTable` exports `restoredCalleeSaved: []` for Attack A,
  // and `verifyEmpiricalPatchContract` STILL refuses `rcx` even if a caller passes `replacementProvenRestoredRegs: ["rcx"]`.
  const x64Arch = archById("linux-x86_64")!;
  const decAttackA = decodeForArch(x64Arch, x64OverwriteAfterPop);
  assert.equal(decAttackA.ok, true);
  const unwindA = deriveFixedFrameUnwindTable(
    x64Arch,
    decAttackA.insns,
    x64OverwriteAfterPop.length,
    ["rbx", "rbp", "r12", "r13", "r14", "r15"],
  );
  assert.equal(unwindA.ok, true);
  assert.deepEqual(unwindA.table.restoredCalleeSaved, []);

  const empDirect = verifyEmpiricalPatchContract({
    arch: x64Arch,
    origBytes: x64OrigFrame,
    replacementInsns: decAttackA.insns,
    replacementByteLength: x64OverwriteAfterPop.length,
    replacementStackBytes: 8,
    replacementProvenRestoredRegs: ["rcx"],
    abiId: "sysv",
    argContract: { kind: "opaque-ints" },
    clobberAssumption: null,
    structBounds: null,
  });
  assert.equal(empDirect.ok, false);
  assert.equal(empDirect.code, "patch-extra-clobber");

  // Attack D (AArch64 parity): caller-saved `x9`/`x10` saved via `stp x9, x10, [sp, #-16]!`,
  // popped via `ldp x9, x10, [sp], #16`, then `x9` overwritten before `ret` (`orig` does NOT clobber `x9`).
  // stp x9, x10, [sp, #-16]! = 0xa9bf2be9
  // ldp x9, x10, [sp], #16   = 0xa8c12be9
  // add x9, x0, x0           = 0x8b000009
  // mov x0, x9               = 0xaa0903e0
  // ret                      = 0xd65f03c0
  const armOrigFrame = arm64Words([0xa9bf53f3, 0xaa0003f3, 0x8b130260, 0xd503201f, 0xa8c153f3, 0xd65f03c0]);
  const armOverwriteX9 = arm64Words([0xa9bf2be9, 0xa8c12be9, 0x8b000009, 0xaa0903e0, 0xd65f03c0]);
  const armElf = buildSyntheticElf64({
    machine: 183,
    elfType: 3,
    symbols: [{ name: "custom_arm_fn", bytes: armOrigFrame, binding: "local" }],
    ehFrame: { cfaBytes: new Array<number>(24).fill(0) },
  });
  const rAttackD = checkNativePatch(armElf, {
    symbol: "custom_arm_fn",
    replacementBytes: armOverwriteX9,
    profile: FUNC_ARM64_V2_PROFILE,
  });
  assert.equal(rAttackD.ok, false);
  assert.equal(rAttackD.code, "patch-extra-clobber");
  assert.ok(rAttackD.message.includes("x9"), `expected x9 in error: ${rAttackD.message}`);
});
