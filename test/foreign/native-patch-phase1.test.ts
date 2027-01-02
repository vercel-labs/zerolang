/**
 * Phase 1 tests for same-slot in-place ELF64 leaf patching:
 *   - `zero native-patch-check` (read-only proposal)
 *   - `zero native-patch-apply` (zero-synthesis byte placement + re-derivation + receipt)
 *   - `zero native-patch-revert` (exact byte-for-byte restoration to `input_binary_sha256`)
 *
 * Covers:
 *   1. Toolchain-free x86-64 and AArch64 `ET_DYN` PIE positive flows (check -> commit -> apply -> revert).
 *   2. DWARF32 `.eh_frame` FDE inspection (`DW_CFA_nop` splice proposal, apply, and revert).
 *   3. Fail-closed refusal matrix (non-PIE `ET_EXEC`, hardening failure, capacity overflow,
 *      arm64 alignment, non-frameless push/pop/SP write, call, syscall, indirect jmp, ICF alias,
 *      tail-sharing symbol & sibling interior branch, EH landing pad LSDA, input/expected/rederive/
 *      patched digest mismatches, non-NOP `eh_frame_cfa`, overlapping splices, usage errors).
 *   4. Real compiled Linux x86-64 PIE binary end-to-end execution + unwind-at-every-PC test
 *      (when `clang` is on `PATH` on Linux x86-64).
 */
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { existsSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";

import {
  NATIVE_PATCH_CHECK_SCHEMA,
  NATIVE_PATCH_MANIFEST_SCHEMA,
  NATIVE_PATCH_RECEIPT_SCHEMA,
  bytesToHexLower,
  computeExpectedOutputDigest,
  formatHexVa,
  hashBinaryBytes,
  parseNativePatchManifestJson,
  type NativePatchManifest,
  type NativePatchSplice,
} from "../../src/foreign/native-patch-manifest.ts";
import { applyNativePatch } from "../../src/foreign/native-patch-apply.ts";
import { checkNativePatch } from "../../src/foreign/native-patch-check.ts";
import { runCli } from "../harness.ts";

function fresh(): string {
  return mkdtempSync(join(tmpdir(), "zerolang-native-patch-p1-"));
}

function sha256File(path: string): string {
  return "sha256:" + createHash("sha256").update(readFileSync(path)).digest("hex");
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

type SyntheticSym = {
  name: string;
  bytes: readonly number[];
  vaddrOverride?: number;
  sizeOverride?: number;
};

/**
 * Builds a minimal, self-contained ELF64 binary (default `ET_DYN` PIE with `PT_GNU_STACK` RW)
 * with optional `.eh_frame` DWARF32 CIE + FDE for the first symbol.
 */
function buildSyntheticElf(opts: {
  machine: number;
  elfType?: number;
  withNxStack?: boolean;
  execStack?: boolean;
  symbols: readonly SyntheticSym[];
  ehFrame?: {
    cfaBytes: readonly number[];
    lsdaPtr?: number;
    loadFlags?: number;
  };
}): Uint8Array {
  const codeOff = 0x1000;
  const codeVa = 0x1000;
  const codeChunks: number[] = [];
  const symMeta: { name: string; vaddr: number; size: number }[] = [];
  const padByte = opts.machine === 183 ? 0x00 : 0x90;

  for (let i = 0; i < opts.symbols.length; i++) {
    const s = opts.symbols[i]!;
    if (s.vaddrOverride !== undefined) {
      symMeta.push({
        name: s.name,
        vaddr: s.vaddrOverride,
        size: s.sizeOverride ?? s.bytes.length,
      });
      continue;
    }
    while (codeChunks.length % 16 !== 0) codeChunks.push(padByte);
    const va = codeVa + codeChunks.length;
    symMeta.push({ name: s.name, vaddr: va, size: s.sizeOverride ?? s.bytes.length });
    for (let k = 0; k < s.bytes.length; k++) codeChunks.push(s.bytes[k] as number);
  }
  const codeLen = Math.max(codeChunks.length, 16);

  // Optional read-only PT_LOAD page at 0x2000 for `.eh_frame`
  const hasEh = opts.ehFrame !== undefined;
  const ehOff = 0x2000;
  const ehVa = 0x2000;
  const ehBytes: number[] = [];
  if (hasEh && symMeta.length > 0) {
    const target = symMeta[0]!;
    const hasLsda = opts.ehFrame!.lsdaPtr !== undefined;
    // CIE (DWARF32, version 1, aug "zR" or "zRL", R=0x1b sdata4|pcrel, L=0x03 udata4)
    const cieBody: number[] = [];
    // cie_id = 0
    cieBody.push(0, 0, 0, 0);
    // version = 1
    cieBody.push(1);
    // augmentation string
    const augStr = hasLsda ? "zRL" : "zR";
    for (let i = 0; i < augStr.length; i++) cieBody.push(augStr.charCodeAt(i));
    cieBody.push(0);
    // code_align = 1, data_align = -8 (0x78), ret_reg = 16
    cieBody.push(1, 0x78, 16);
    // aug_data: len, R=0x1b, optional L=0x03
    if (hasLsda) cieBody.push(2, 0x1b, 0x03);
    else cieBody.push(1, 0x1b);
    while (cieBody.length % 4 !== 0) cieBody.push(0);
    const cieTotal = 4 + cieBody.length;
    const pushU32 = (arr: number[], v: number): void => {
      arr.push(v & 0xff, (v >>> 8) & 0xff, (v >>> 16) & 0xff, (v >>> 24) & 0xff);
    };
    pushU32(ehBytes, cieBody.length);
    for (const b of cieBody) ehBytes.push(b);

    // FDE starts at offset `cieTotal` inside .eh_frame
    const fdeStart = ehBytes.length;
    const fdeBodyStart = fdeStart + 4;
    const fdeBody: number[] = [];
    // CIE_pointer = fdeBodyStart - 0 = fdeBodyStart
    pushU32(fdeBody, fdeBodyStart);
    // initial_location (pcrel sdata4 relative to field VA = ehVa + fdeBodyStart + 4)
    const locFieldVa = ehVa + fdeBodyStart + 4;
    const relLoc = (target.vaddr - locFieldVa) | 0;
    pushU32(fdeBody, relLoc >>> 0);
    // address_range (udata4)
    pushU32(fdeBody, target.size >>> 0);
    // aug_data: length = 4 (if LSDA) or 0
    if (hasLsda) {
      fdeBody.push(4);
      pushU32(fdeBody, opts.ehFrame!.lsdaPtr! >>> 0);
    } else {
      fdeBody.push(0);
    }
    for (const b of opts.ehFrame!.cfaBytes) fdeBody.push(b & 0xff);
    while (fdeBody.length % 4 !== 0) fdeBody.push(0);
    pushU32(ehBytes, fdeBody.length);
    for (const b of fdeBody) ehBytes.push(b);
    // Terminator
    pushU32(ehBytes, 0);
    void cieTotal;
  }

  // .strtab & .shstrtab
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

  const symCount = 1 + symMeta.length;
  const symtabSize = symCount * 24;
  const symtabOff = hasEh ? 0x3000 : 0x2000;
  const strtabOff = symtabOff + ((symtabSize + 15) & ~15);
  const shstrtabOff = strtabOff + ((strtabBytes.length + 15) & ~15);
  const shdrOff = shstrtabOff + ((shstrtabBytes.length + 15) & ~15);
  // Sections: NULL, .text, [.eh_frame], .symtab, .strtab, .shstrtab
  const shnum = hasEh ? 6 : 5;
  const shstrndx = shnum - 1;
  const symStrIdx = hasEh ? 4 : 3;

  const withNxStack = opts.withNxStack !== false;
  const execStack = opts.execStack === true;
  const hasStackPh = withNxStack || execStack;
  const phnum = 1 + (hasEh ? 1 : 0) + (hasStackPh ? 1 : 0);
  const totalSize = shdrOff + shnum * 64;
  const buf = new Uint8Array(totalSize);

  // ELF64 header
  buf[0] = 0x7f;
  buf[1] = 0x45;
  buf[2] = 0x4c;
  buf[3] = 0x46;
  buf[4] = 2; // ELFCLASS64
  buf[5] = 1; // ELFDATA2LSB
  buf[6] = 1; // EV_CURRENT
  w16(buf, 16, opts.elfType ?? 3); // ET_DYN PIE default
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

  let phPos = 64;
  // PT_LOAD #0: RX code
  w32(buf, phPos + 0, 1); // PT_LOAD
  w32(buf, phPos + 4, 5); // PF_R | PF_X
  w64(buf, phPos + 8, codeOff);
  w64(buf, phPos + 16, codeVa);
  w64(buf, phPos + 24, codeVa);
  w64(buf, phPos + 32, codeLen);
  w64(buf, phPos + 40, codeLen);
  w64(buf, phPos + 48, 0x1000);
  phPos += 56;

  if (hasEh) {
    // PT_LOAD #1: .eh_frame (PF_R by default; tests may override to PF_R|PF_X or PF_R|PF_W)
    w32(buf, phPos + 0, 1); // PT_LOAD
    w32(buf, phPos + 4, opts.ehFrame?.loadFlags ?? 4);
    w64(buf, phPos + 8, ehOff);
    w64(buf, phPos + 16, ehVa);
    w64(buf, phPos + 24, ehVa);
    w64(buf, phPos + 32, ehBytes.length);
    w64(buf, phPos + 40, ehBytes.length);
    w64(buf, phPos + 48, 0x1000);
    phPos += 56;
  }

  if (hasStackPh) {
    // PT_GNU_STACK
    w32(buf, phPos + 0, 0x6474e551);
    w32(buf, phPos + 4, execStack ? 7 : 6); // PF_R|PF_W(|PF_X)
    w64(buf, phPos + 48, 0x10);
  }

  // Write .text
  for (let i = 0; i < codeChunks.length; i++) buf[codeOff + i] = codeChunks[i] as number;
  // Write .eh_frame
  for (let i = 0; i < ehBytes.length; i++) buf[ehOff + i] = ehBytes[i] as number;
  // Write .symtab
  for (let i = 0; i < symMeta.length; i++) {
    const s = symMeta[i]!;
    const off = symtabOff + (i + 1) * 24;
    w32(buf, off + 0, nameOffsets[i]!);
    buf[off + 4] = (1 << 4) | 2; // STB_GLOBAL | STT_FUNC
    buf[off + 5] = 0;
    w16(buf, off + 6, 1); // .text
    w64(buf, off + 8, s.vaddr);
    w64(buf, off + 16, s.size);
  }
  for (let i = 0; i < strtabBytes.length; i++) buf[strtabOff + i] = strtabBytes[i] as number;
  for (let i = 0; i < shstrtabBytes.length; i++) buf[shstrtabOff + i] = shstrtabBytes[i] as number;

  // Section headers
  const writeSh = (
    idx: number,
    name: number,
    type: number,
    flags: number,
    addr: number,
    off: number,
    size: number,
    link: number,
    info: number,
    align: number,
    entsize: number,
  ): void => {
    const p = shdrOff + idx * 64;
    w32(buf, p + 0, name);
    w32(buf, p + 4, type);
    w64(buf, p + 8, flags);
    w64(buf, p + 16, addr);
    w64(buf, p + 24, off);
    w64(buf, p + 32, size);
    w32(buf, p + 40, link);
    w32(buf, p + 44, info);
    w64(buf, p + 48, align);
    w64(buf, p + 56, entsize);
  };
  let si = 1;
  writeSh(si++, shNameText, 1, 6, codeVa, codeOff, codeLen, 0, 0, 16, 0);
  if (hasEh) {
    writeSh(si++, shNameEh, 1, 2, ehVa, ehOff, ehBytes.length, 0, 0, 8, 0);
  }
  writeSh(si++, shNameSym, 2, 0, 0, symtabOff, symtabSize, symStrIdx, 1, 8, 24);
  writeSh(si++, shNameStr, 3, 0, 0, strtabOff, strtabBytes.length, 0, 0, 1, 0);
  writeSh(si++, shNameShstr, 3, 0, 0, shstrtabOff, shstrtabBytes.length, 0, 0, 1, 0);

  return buf;
}

// x86-64 leaves:
//   orig_add: `48 89 f8 48 01 f0 90 90 90 90 c3` (mov rax, rdi; add rax, rsi; 4x nop; ret; 11 B)
const X64_ORIG = [0x48, 0x89, 0xf8, 0x48, 0x01, 0xf0, 0x90, 0x90, 0x90, 0x90, 0xc3];
//   new_leaf: `48 8d 04 77 c3` (lea rax, [rdi + rsi*2]; ret; 5 B)
const X64_NEW_HEX = "48 8d 04 77 c3";

// AArch64 leaves:
//   orig_arm64: `00 00 01 8b 1f 20 03 d5 c0 03 5f d6` (add x0, x0, x1; nop; ret; 12 B)
const ARM64_ORIG = [0x00, 0x00, 0x01, 0x8b, 0x1f, 0x20, 0x03, 0xd5, 0xc0, 0x03, 0x5f, 0xd6];
//   new_arm64: `40 05 80 d2 c0 03 5f d6` (mov x0, #42; ret; 8 B)
const ARM64_NEW_HEX = "40 05 80 d2 c0 03 5f d6";

test("Phase 1 x86-64 PIE: check -> commit manifest -> apply -> re-derive -> revert", () => {
  const dir = fresh();
  try {
    const elfPath = join(dir, "sample.elf");
    const manPath = join(dir, "patch.manifest.json");
    const outPath = join(dir, "sample.patched.elf");
    const recPath = join(dir, "patch.receipt.json");
    const revPath = join(dir, "sample.reverted.elf");
    writeFileSync(elfPath, buildSyntheticElf({ machine: 62, symbols: [{ name: "hot_fn", bytes: X64_ORIG }] }));
    const origSha = sha256File(elfPath);

    // 1. Read-only check proposes manifest (writes nothing)
    const chk = runCli(["native-patch-check", "--elf", elfPath, "--symbol", "hot_fn", "--hex", X64_NEW_HEX]);
    assert.equal(chk.status, 0, chk.stdout + chk.stderr);
    const chkJson = JSON.parse(chk.stdout) as {
      schema: string;
      ok: boolean;
      code: string;
      whole_image_verified: boolean;
      pre_hardening_ok: boolean;
      assurance_tier: string;
      replacement: { bytes: number; pad_bytes: number; stack_bytes: number; calls: number };
      proposed_manifest: NativePatchManifest;
    };
    assert.equal(chkJson.schema, NATIVE_PATCH_CHECK_SCHEMA);
    assert.equal(chkJson.ok, true);
    assert.equal(chkJson.code, "checked");
    assert.equal(chkJson.whole_image_verified, false);
    assert.equal(chkJson.pre_hardening_ok, true);
    assert.equal(chkJson.assurance_tier, "safety-only");
    assert.equal(chkJson.replacement.bytes, 5);
    assert.equal(chkJson.replacement.pad_bytes, 6);
    assert.equal(chkJson.replacement.stack_bytes, 0);
    assert.equal(chkJson.replacement.calls, 0);
    assert.equal(chkJson.proposed_manifest.schema, NATIVE_PATCH_MANIFEST_SCHEMA);
    assert.equal(chkJson.proposed_manifest.splices.length, 1);
    assert.equal(chkJson.proposed_manifest.splices[0]!.new_hex, "488d0477c3cccccccccccc");
    assert.equal(sha256File(elfPath), origSha);

    // 2. Author commits proposed manifest to disk
    writeFileSync(manPath, JSON.stringify(chkJson.proposed_manifest, null, 2));

    // 3. Apply places committed bytes, re-derives byte-for-byte, writes receipt
    const app = runCli([
      "native-patch-apply",
      "--elf", elfPath,
      "--manifest", manPath,
      "--out", outPath,
      "--receipt", recPath,
    ]);
    assert.equal(app.status, 0, app.stdout + app.stderr);
    const appJson = JSON.parse(app.stdout) as {
      ok: boolean;
      code: string;
      receipt: {
        schema: string;
        whole_image_verified: boolean;
        assurance_tier: string;
        pre_hardening_ok: boolean;
        post_hardening_ok: boolean;
        input_binary_sha256: string;
        output_binary_sha256: string;
      };
    };
    assert.equal(appJson.ok, true);
    assert.equal(appJson.code, "applied");
    assert.equal(appJson.receipt.schema, NATIVE_PATCH_RECEIPT_SCHEMA);
    assert.equal(appJson.receipt.whole_image_verified, false);
    assert.equal(appJson.receipt.assurance_tier, "safety-only");
    assert.equal(appJson.receipt.pre_hardening_ok, true);
    assert.equal(appJson.receipt.post_hardening_ok, true);
    assert.equal(appJson.receipt.input_binary_sha256, origSha);
    assert.equal(sha256File(outPath), chkJson.proposed_manifest.expected_output_sha256);
    assert.equal(existsSync(recPath), true);

    // 4. Revert restores exact byte-for-byte original input_binary_sha256
    const rev = runCli([
      "native-patch-revert",
      "--elf", outPath,
      "--manifest", manPath,
      "--out", revPath,
    ]);
    assert.equal(rev.status, 0, rev.stdout + rev.stderr);
    const revJson = JSON.parse(rev.stdout) as { ok: boolean; code: string; input_binary_sha256: string };
    assert.equal(revJson.ok, true);
    assert.equal(revJson.code, "reverted");
    assert.equal(revJson.input_binary_sha256, origSha);
    assert.equal(sha256File(revPath), origSha);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("Phase 1 AArch64 PIE: check -> apply (brk #0 trap padding) -> revert", () => {
  const dir = fresh();
  try {
    const elfPath = join(dir, "arm64.elf");
    const manPath = join(dir, "arm64.manifest.json");
    const outPath = join(dir, "arm64.patched.elf");
    const revPath = join(dir, "arm64.reverted.elf");
    writeFileSync(elfPath, buildSyntheticElf({ machine: 183, symbols: [{ name: "hot_arm64", bytes: ARM64_ORIG }] }));
    const origSha = sha256File(elfPath);

    const chk = runCli([
      "native-patch-check",
      "--elf", elfPath,
      "--symbol", "hot_arm64",
      "--hex", ARM64_NEW_HEX,
      "--target", "linux-aarch64",
    ]);
    assert.equal(chk.status, 0, chk.stdout + chk.stderr);
    const chkJson = JSON.parse(chk.stdout) as { proposed_manifest: NativePatchManifest };
    // 8 B code + 4 B brk #0 (00 00 20 d4)
    assert.equal(chkJson.proposed_manifest.splices[0]!.new_hex, "400580d2c0035fd6000020d4");

    writeFileSync(manPath, JSON.stringify(chkJson.proposed_manifest, null, 2));
    const app = runCli(["native-patch-apply", "--elf", elfPath, "--manifest", manPath, "--out", outPath]);
    assert.equal(app.status, 0, app.stdout + app.stderr);
    assert.equal(sha256File(outPath), chkJson.proposed_manifest.expected_output_sha256);

    const rev = runCli(["native-patch-revert", "--elf", outPath, "--manifest", manPath, "--out", revPath]);
    assert.equal(rev.status, 0, rev.stdout + rev.stderr);
    assert.equal(sha256File(revPath), origSha);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("Phase 1 `.eh_frame` FDE: proposes DW_CFA_nop splice, applies, and reverts cleanly", () => {
  const dir = fresh();
  try {
    const elfPath = join(dir, "eh.elf");
    const manPath = join(dir, "eh.manifest.json");
    const outPath = join(dir, "eh.patched.elf");
    const revPath = join(dir, "eh.reverted.elf");
    // Non-NOP DW_CFA_def_cfa_offset +16 (0x0e, 0x10)
    writeFileSync(
      elfPath,
      buildSyntheticElf({
        machine: 62,
        symbols: [{ name: "hot_eh", bytes: X64_ORIG }],
        ehFrame: { cfaBytes: [0x41, 0x0e, 0x10, 0x86, 0x02, 0x00, 0x00, 0x00] },
      }),
    );
    const origSha = sha256File(elfPath);

    const chk = runCli(["native-patch-check", "--elf", elfPath, "--symbol", "hot_eh", "--hex", X64_NEW_HEX]);
    assert.equal(chk.status, 0, chk.stdout + chk.stderr);
    const chkJson = JSON.parse(chk.stdout) as {
      eh_frame: { fde_found: boolean; cfa_updated: boolean };
      proposed_manifest: NativePatchManifest;
    };
    assert.equal(chkJson.eh_frame.fde_found, true);
    assert.equal(chkJson.eh_frame.cfa_updated, true);
    assert.equal(chkJson.proposed_manifest.splices.length, 2);
    assert.equal(chkJson.proposed_manifest.splices[1]!.kind, "eh_frame_cfa");
    const cfaLen = chkJson.proposed_manifest.splices[1]!.length;
    assert.ok(cfaLen >= 8);
    assert.equal(chkJson.proposed_manifest.splices[1]!.new_hex, "00".repeat(cfaLen));

    writeFileSync(manPath, JSON.stringify(chkJson.proposed_manifest, null, 2));
    const app = runCli(["native-patch-apply", "--elf", elfPath, "--manifest", manPath, "--out", outPath]);
    assert.equal(app.status, 0, app.stdout + app.stderr);

    const rev = runCli(["native-patch-revert", "--elf", outPath, "--manifest", manPath, "--out", revPath]);
    assert.equal(rev.status, 0, rev.stdout + rev.stderr);
    assert.equal(sha256File(revPath), origSha);

    // Negative: tampering eh_frame_cfa splice to non-NOP must fail closed
    const badMan: NativePatchManifest = JSON.parse(JSON.stringify(chkJson.proposed_manifest));
    badMan.splices[1]!.new_hex = "01" + "00".repeat(cfaLen - 1);
    const badManPath = join(dir, "eh-bad.manifest.json");
    const badOut = join(dir, "eh-bad.out.elf");
    writeFileSync(badManPath, JSON.stringify(badMan));
    const badApp = runCli(["native-patch-apply", "--elf", elfPath, "--manifest", badManPath, "--out", badOut]);
    assert.equal(badApp.status, 1);
    assert.equal((JSON.parse(badApp.stdout) as { code: string }).code, "eh-frame-cfa-not-nop");
    assert.equal(existsSync(badOut), false);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("Phase 1 fail-closed refusal matrix (ELF layout, leaf invariants, isolation, LSDA, manifest tampering)", () => {
  const dir = fresh();
  try {
    // 1. Hardened ET_EXEC ELF64 is supported (System V gABI Ch. 4-5), while non-executable ET_REL is refused
    const execPath = join(dir, "exec.elf");
    writeFileSync(execPath, buildSyntheticElf({ machine: 62, elfType: 2, symbols: [{ name: "fn", bytes: X64_ORIG }] }));
    const rExec = runCli(["native-patch-check", "--elf", execPath, "--symbol", "fn", "--hex", X64_NEW_HEX]);
    assert.equal(rExec.status, 0, rExec.stdout + rExec.stderr);
    assert.equal((JSON.parse(rExec.stdout) as { elf_type: string }).elf_type, "ET_EXEC");

    const relPath = join(dir, "rel.elf");
    writeFileSync(relPath, buildSyntheticElf({ machine: 62, elfType: 1, symbols: [{ name: "fn", bytes: X64_ORIG }] }));
    const rRel = runCli(["native-patch-check", "--elf", relPath, "--symbol", "fn", "--hex", X64_NEW_HEX]);
    assert.equal(rRel.status, 1);
    assert.equal((JSON.parse(rRel.stdout) as { code: string }).code, "elf-type");

    // 2. Hardening failure (executable PT_GNU_STACK) refused
    const wxStackPath = join(dir, "execstack.elf");
    writeFileSync(
      wxStackPath,
      buildSyntheticElf({ machine: 62, execStack: true, symbols: [{ name: "fn", bytes: X64_ORIG }] }),
    );
    const rStack = runCli(["native-patch-check", "--elf", wxStackPath, "--symbol", "fn", "--hex", X64_NEW_HEX]);
    assert.equal(rStack.status, 1);
    assert.equal((JSON.parse(rStack.stdout) as { code: string }).code, "hardening-failed");

    // Base clean PIE fixture for replacement & manifest refusal checks
    const basePath = join(dir, "base.elf");
    writeFileSync(basePath, buildSyntheticElf({ machine: 62, symbols: [{ name: "fn", bytes: X64_ORIG }] }));

    // 3. Capacity overflow
    const rCap = runCli([
      "native-patch-check",
      "--elf", basePath,
      "--symbol", "fn",
      "--hex", "90 90 90 90 90 90 90 90 90 90 90 c3",
    ]);
    assert.equal(rCap.status, 1);
    assert.equal((JSON.parse(rCap.stdout) as { code: string }).code, "capacity-overflow");

    // 4. Non-frameless leaf: push rbp; pop rbp; ret (`55 5d c3`)
    const rPush = runCli(["native-patch-check", "--elf", basePath, "--symbol", "fn", "--hex", "55 5d c3"]);
    assert.equal(rPush.status, 1);
    assert.equal((JSON.parse(rPush.stdout) as { code: string }).code, "patch-not-frameless-leaf");

    // 5. Call forbidden (`e8 00 00 00 00 c3`)
    const rCall = runCli(["native-patch-check", "--elf", basePath, "--symbol", "fn", "--hex", "e8 00 00 00 00 c3"]);
    assert.equal(rCall.status, 1);
    assert.equal((JSON.parse(rCall.stdout) as { code: string }).code, "patch-call-forbidden");

    // 6. Syscall forbidden (`0f 05 c3`)
    const rSys = runCli(["native-patch-check", "--elf", basePath, "--symbol", "fn", "--hex", "0f 05 c3"]);
    assert.equal(rSys.status, 1);
    assert.equal((JSON.parse(rSys.stdout) as { code: string }).code, "patch-syscall-forbidden");

    // 7. Indirect jump forbidden (`ff e0`)
    const rInd = runCli(["native-patch-check", "--elf", basePath, "--symbol", "fn", "--hex", "ff e0"]);
    assert.equal(rInd.status, 1);
    assert.equal((JSON.parse(rInd.stdout) as { code: string }).code, "patch-indirect-jump-forbidden");

    // 8. AArch64 non-4-byte alignment refused
    const armPath = join(dir, "arm-align.elf");
    writeFileSync(armPath, buildSyntheticElf({ machine: 183, symbols: [{ name: "fn", bytes: ARM64_ORIG }] }));
    const rAlign = runCli(["native-patch-check", "--elf", armPath, "--symbol", "fn", "--hex", "40 05 80"]);
    assert.equal(rAlign.status, 1);
    assert.equal((JSON.parse(rAlign.stdout) as { code: string }).code, "arm64-alignment-invalid");

    // 9. ICF alias refused (two distinct symbols at same vaddr)
    const icfPath = join(dir, "icf.elf");
    writeFileSync(
      icfPath,
      buildSyntheticElf({
        machine: 62,
        symbols: [
          { name: "fn_a", bytes: X64_ORIG },
          { name: "fn_b", bytes: X64_ORIG, vaddrOverride: 0x1000, sizeOverride: X64_ORIG.length },
        ],
      }),
    );
    const rIcf = runCli(["native-patch-check", "--elf", icfPath, "--symbol", "fn_a", "--hex", X64_NEW_HEX]);
    assert.equal(rIcf.status, 1);
    assert.equal((JSON.parse(rIcf.stdout) as { code: string }).code, "target-icf-aliased");

    // 10. Tail-sharing symbol overlap refused
    const tailPath = join(dir, "tail.elf");
    writeFileSync(
      tailPath,
      buildSyntheticElf({
        machine: 62,
        symbols: [
          { name: "outer", bytes: X64_ORIG },
          { name: "inner_tail", bytes: [0xc3], vaddrOverride: 0x1006, sizeOverride: 5 },
        ],
      }),
    );
    const rTail = runCli(["native-patch-check", "--elf", tailPath, "--symbol", "outer", "--hex", X64_NEW_HEX]);
    assert.equal(rTail.status, 1);
    assert.equal((JSON.parse(rTail.stdout) as { code: string }).code, "target-tail-shared");

    // 11. Sibling branch into interior `(targetVa, targetEnd)` refused
    const sibPath = join(dir, "sib.elf");
    // outer is at 0x1000..0x100b; sibling starts at 0x1010 and jumps to 0x1006 (rel8 = 0x1006 - 0x1012 = -12 = 0xf4)
    writeFileSync(
      sibPath,
      buildSyntheticElf({
        machine: 62,
        symbols: [
          { name: "outer", bytes: X64_ORIG },
          { name: "sibling", bytes: [0xeb, 0xf4, 0xc3] },
        ],
      }),
    );
    const rSib = runCli(["native-patch-check", "--elf", sibPath, "--symbol", "outer", "--hex", X64_NEW_HEX]);
    assert.equal(rSib.status, 1);
    assert.equal((JSON.parse(rSib.stdout) as { code: string }).code, "target-tail-shared");

    // 12. EH landing pad (non-null LSDA in .eh_frame FDE) refused
    const lsdaPath = join(dir, "lsda.elf");
    writeFileSync(
      lsdaPath,
      buildSyntheticElf({
        machine: 62,
        symbols: [{ name: "fn_eh", bytes: X64_ORIG }],
        ehFrame: { cfaBytes: [0x00, 0x00, 0x00, 0x00], lsdaPtr: 0x2080 },
      }),
    );
    const rLsda = runCli(["native-patch-check", "--elf", lsdaPath, "--symbol", "fn_eh", "--hex", X64_NEW_HEX]);
    assert.equal(rLsda.status, 1);
    assert.equal((JSON.parse(rLsda.stdout) as { code: string }).code, "target-eh-landing-pad");

    // 13. Apply/revert digest & re-derivation tamper refusals (zero output files created!)
    const goodChk = JSON.parse(
      runCli(["native-patch-check", "--elf", basePath, "--symbol", "fn", "--hex", X64_NEW_HEX]).stdout,
    ) as { proposed_manifest: NativePatchManifest };

    // 13a. Wrong input_binary_sha256
    const badInMan: NativePatchManifest = JSON.parse(JSON.stringify(goodChk.proposed_manifest));
    badInMan.input_binary_sha256 = "sha256:" + "0".repeat(64);
    const badInManPath = join(dir, "bad-in.json");
    const noOut = join(dir, "must-not-exist.elf");
    writeFileSync(badInManPath, JSON.stringify(badInMan));
    const rBadIn = runCli(["native-patch-apply", "--elf", basePath, "--manifest", badInManPath, "--out", noOut]);
    assert.equal(rBadIn.status, 1);
    assert.equal((JSON.parse(rBadIn.stdout) as { code: string }).code, "input-digest-mismatch");
    assert.equal(existsSync(noOut), false);

    // 13b. Wrong expected_output_sha256 (byte-for-byte re-derivation catches tamper)
    const badOutMan: NativePatchManifest = JSON.parse(JSON.stringify(goodChk.proposed_manifest));
    badOutMan.expected_output_sha256 = "sha256:" + "f".repeat(64);
    const badOutManPath = join(dir, "bad-out.json");
    writeFileSync(badOutManPath, JSON.stringify(badOutMan));
    const rBadOut = runCli(["native-patch-apply", "--elf", basePath, "--manifest", badOutManPath, "--out", noOut]);
    assert.equal(rBadOut.status, 1);
    assert.equal((JSON.parse(rBadOut.stdout) as { code: string }).code, "rederivation-mismatch");
    assert.equal(existsSync(noOut), false);

    // 13c. Revert against unpatched binary fails with patched-digest-mismatch
    const goodManPath = join(dir, "good.json");
    writeFileSync(goodManPath, JSON.stringify(goodChk.proposed_manifest));
    const rBadRev = runCli(["native-patch-revert", "--elf", basePath, "--manifest", goodManPath, "--out", noOut]);
    assert.equal(rBadRev.status, 1);
    assert.equal((JSON.parse(rBadRev.stdout) as { code: string }).code, "patched-digest-mismatch");
    assert.equal(existsSync(noOut), false);

    // 14. Manifest parser rejects overlapping splices
    const ovMan: NativePatchManifest = JSON.parse(JSON.stringify(goodChk.proposed_manifest));
    ovMan.splices.push({
      label: "overlap",
      kind: "eh_frame_cfa",
      file_offset: ovMan.splices[0]!.file_offset + 2,
      vaddr: ovMan.splices[0]!.vaddr,
      length: 4,
      expected_hex: "00000000",
      new_hex: "00000000",
    });
    const ovRes = parseNativePatchManifestJson(JSON.stringify(ovMan));
    assert.equal(ovRes.ok, false);
    if (ovRes.ok === false) assert.equal(ovRes.code, "manifest-splice-overlap");

    // 15. Usage error exits 2
    const rUsage = runCli(["native-patch-check", "--elf", basePath]);
    assert.equal(rUsage.status, 2);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("Phase 1 real compiled Linux x86-64 PIE: native execution, unwind-at-every-PC, and exact revert", (t) => {
  if (process.platform !== "linux" || process.arch !== "x64") {
    t.skip("requires Linux x86-64 host");
    return;
  }
  const hasClang = spawnSync("clang", ["--version"], { encoding: "utf8" });
  if (hasClang.status !== 0) {
    t.skip("requires clang on PATH");
    return;
  }

  const dir = fresh();
  try {
    const cPath = join(dir, "unwind_demo.c");
    const binPath = join(dir, "unwind_demo");
    const manPath = join(dir, "unwind_demo.manifest.json");
    const patchedPath = join(dir, "unwind_demo.patched");
    const revPath = join(dir, "unwind_demo.reverted");

    // Real PIE executable whose `hot_leaf` has a frame (callee-saved pushes -> non-NOP .eh_frame FDE)
    // and whose main() single-steps EVERY instruction PC of `hot_leaf` via EFLAGS.TF + SIGTRAP
    // while calling `_Unwind_Backtrace` at EVERY PC to prove 100% unwind recovery!
    const src = `
#define _GNU_SOURCE
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <ucontext.h>
#include <unwind.h>

// Force frame pointer + callee-saved registers so compiler emits non-NOP .eh_frame FDE.
__attribute__((noinline, noclone, optimize("no-omit-frame-pointer")))
uint64_t hot_leaf(uint64_t a, uint64_t b) {
    uint64_t acc = a;
    __asm__ volatile("" : "+r"(acc) : : "rbx", "r12", "r13");
    return acc + b;
}

static uintptr_t g_fn_lo = 0;
static uintptr_t g_fn_hi = 0;
static uintptr_t g_caller_lo = 0;
static uintptr_t g_caller_hi = 0;
static volatile int g_stepped_pcs = 0;
static volatile int g_unwind_ok_pcs = 0;

typedef struct {
    int saw_caller;
} UnwindCtx;

static _Unwind_Reason_Code trace_cb(struct _Unwind_Context *ctx, void *arg) {
    UnwindCtx *u = (UnwindCtx *)arg;
    uintptr_t ip = _Unwind_GetIP(ctx);
    if (ip >= g_caller_lo && ip < g_caller_hi) {
        u->saw_caller = 1;
    }
    return _URC_NO_REASON;
}

static void on_trap(int sig, siginfo_t *si, void *uc_raw) {
    (void)sig; (void)si;
    ucontext_t *uc = (ucontext_t *)uc_raw;
    uintptr_t rip = (uintptr_t)uc->uc_mcontext.gregs[REG_RIP];
    if (rip >= g_fn_lo && rip < g_fn_hi) {
        g_stepped_pcs++;
        UnwindCtx uctx = {0};
        _Unwind_Backtrace(trace_cb, &uctx);
        if (uctx.saw_caller) g_unwind_ok_pcs++;
    } else if (g_stepped_pcs > 0) {
        // Returned to caller: clear TF (bit 8)
        uc->uc_mcontext.gregs[REG_EFL] &= ~0x100LL;
    }
}

__attribute__((noinline))
uint64_t run_stepped(uint64_t a, uint64_t b) {
    // Enable EFLAGS.TF right before calling hot_leaf
    __asm__ volatile("pushfq; orq $0x100, (%%rsp); popfq" : : : "memory", "cc");
    uint64_t r = hot_leaf(a, b);
    __asm__ volatile("pushfq; andq $~0x100, (%%rsp); popfq" : : : "memory", "cc");
    return r;
}

int main(void) {
    struct sigaction sa;
    sa.sa_sigaction = on_trap;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = SA_SIGINFO;
    sigaction(SIGTRAP, &sa, NULL);

    g_fn_lo = (uintptr_t)&hot_leaf;
    g_fn_hi = g_fn_lo + 64;
    g_caller_lo = (uintptr_t)&run_stepped;
    g_caller_hi = g_caller_lo + 128;

    uint64_t res = run_stepped(10, 7);
    printf("result=%lu stepped=%d unwind_ok=%d\\n", (unsigned long)res, g_stepped_pcs, g_unwind_ok_pcs);
    return (g_stepped_pcs >= 2 && g_unwind_ok_pcs == g_stepped_pcs) ? 0 : 1;
}
`;
    writeFileSync(cPath, src);
    const cc = spawnSync(
      "clang",
      ["-O2", "-fPIE", "-pie", "-fno-omit-frame-pointer", "-Wl,-z,relro,-z,now", cPath, "-o", binPath],
      { encoding: "utf8" },
    );
    assert.equal(cc.status, 0, cc.stderr);
    const origSha = sha256File(binPath);

    // Baseline execution: 10 + 7 = 17
    const runOrig = spawnSync(binPath, [], { encoding: "utf8" });
    assert.equal(runOrig.status, 0, runOrig.stdout + runOrig.stderr);
    assert.match(runOrig.stdout, /^result=17 stepped=\d+ unwind_ok=\d+/);

    // Patch `hot_leaf` in-place to frameless `lea rax, [rdi + rsi*2]; ret` (10 + 2*7 = 24)
    const chk = runCli(["native-patch-check", "--elf", binPath, "--symbol", "hot_leaf", "--hex", X64_NEW_HEX]);
    assert.equal(chk.status, 0, chk.stdout + chk.stderr);
    const chkJson = JSON.parse(chk.stdout) as {
      eh_frame: { fde_found: boolean; cfa_updated: boolean };
      proposed_manifest: NativePatchManifest;
    };
    assert.equal(chkJson.eh_frame.fde_found, true);
    assert.equal(chkJson.eh_frame.cfa_updated, true);

    writeFileSync(manPath, JSON.stringify(chkJson.proposed_manifest, null, 2));
    const app = runCli(["native-patch-apply", "--elf", binPath, "--manifest", manPath, "--out", patchedPath]);
    assert.equal(app.status, 0, app.stdout + app.stderr);

    // Execute patched binary natively & verify unwind-at-every-PC passed for EVERY stepped instruction!
    const runPatched = spawnSync(patchedPath, [], { encoding: "utf8" });
    assert.equal(runPatched.status, 0, runPatched.stdout + runPatched.stderr);
    const m = /^result=(\d+) stepped=(\d+) unwind_ok=(\d+)/.exec(runPatched.stdout.trim());
    assert.ok(m !== null, `unexpected output: ${runPatched.stdout}`);
    assert.equal(Number(m[1]), 24);
    assert.ok(Number(m[2]) >= 2, `expected >= 2 stepped instructions, got ${m[2]}`);
    assert.equal(Number(m[3]), Number(m[2]), "every stepped PC inside patched hot_leaf must unwind cleanly");

    // Revert restores exact original binary and original behavior (17)
    const rev = runCli(["native-patch-revert", "--elf", patchedPath, "--manifest", manPath, "--out", revPath]);
    assert.equal(rev.status, 0, rev.stdout + rev.stderr);
    assert.equal(sha256File(revPath), origSha);
    const runRev = spawnSync(revPath, [], { encoding: "utf8" });
    assert.equal(runRev.status, 0);
    assert.match(runRev.stdout, /^result=17 /);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

/** Helper to craft a hand-written in-place manifest with accurate input/output SHA-256 pins. */
function makeHandWrittenCodeOnlyManifest(opts: {
  elfBytes: Uint8Array;
  target: "linux-x86_64" | "linux-aarch64";
  symbol: string;
  vaddr: number;
  fileOffset: number;
  origBytes: readonly number[];
  newBytesPadded: readonly number[];
  argContract?: NativePatchManifest["arg_contract"];
}): NativePatchManifest {
  const splice: NativePatchSplice = {
    label: "code",
    kind: "code",
    file_offset: opts.fileOffset,
    vaddr: formatHexVa(opts.vaddr),
    length: opts.origBytes.length,
    expected_hex: bytesToHexLower(opts.origBytes),
    new_hex: bytesToHexLower(opts.newBytesPadded),
  };
  const outRes = computeExpectedOutputDigest(opts.elfBytes, [splice]);
  assert.equal(outRes.ok, true);
  return {
    schema: NATIVE_PATCH_MANIFEST_SCHEMA,
    target: opts.target,
    container: "elf64",
    placement: "in-place",
    target_symbol: opts.symbol,
    target_vaddr: formatHexVa(opts.vaddr),
    profile: opts.target === "linux-aarch64" ? "zerolang-leaf-arm64-v1" : "zerolang-leaf-v1",
    abi: opts.target === "linux-aarch64" ? "aapcs64" : "sysv",
    arg_contract: opts.argContract ?? { kind: "opaque-ints" },
    assurance_tier: "safety-only",
    input_binary_sha256: hashBinaryBytes(opts.elfBytes),
    input_binary_bytes: opts.elfBytes.length,
    expected_output_sha256: outRes.ok ? outRes.sha256 : "",
    expected_output_bytes: opts.elfBytes.length,
    splices: [splice],
  };
}

test("Security finding 1: entry landing-pad preservation (x86-64 ENDBR64 and AArch64 BTI) in check & apply", () => {
  const dir = fresh();
  try {
    // --- x86-64 ENDBR64 ---
    const x64EndbrOrig = [0xf3, 0x0f, 0x1e, 0xfa, ...X64_ORIG]; // 15 B starting with endbr64
    const x64EndbrElf = buildSyntheticElf({
      machine: 62,
      symbols: [{ name: "ibt_fn", bytes: x64EndbrOrig }],
    });
    const x64Path = join(dir, "ibt.elf");
    writeFileSync(x64Path, x64EndbrElf);
    const noOut = join(dir, "ibt.no-out.elf");

    // Reject in check when replacement omits endbr64
    const chkNoPad = runCli(["native-patch-check", "--elf", x64Path, "--symbol", "ibt_fn", "--hex", X64_NEW_HEX]);
    assert.equal(chkNoPad.status, 1);
    assert.equal((JSON.parse(chkNoPad.stdout) as { code: string }).code, "missing-entry-landing-pad");

    // Reject in apply with hand-written manifest overwriting endbr64
    const badX64New = [0x48, 0x8d, 0x04, 0x77, 0xc3, ...new Array<number>(x64EndbrOrig.length - 5).fill(0xcc)];
    const badX64Man = makeHandWrittenCodeOnlyManifest({
      elfBytes: x64EndbrElf,
      target: "linux-x86_64",
      symbol: "ibt_fn",
      vaddr: 0x1000,
      fileOffset: 0x1000,
      origBytes: x64EndbrOrig,
      newBytesPadded: badX64New,
    });
    const badX64ManPath = join(dir, "ibt-bad.json");
    writeFileSync(badX64ManPath, JSON.stringify(badX64Man));
    const appNoPad = runCli(["native-patch-apply", "--elf", x64Path, "--manifest", badX64ManPath, "--out", noOut]);
    assert.equal(appNoPad.status, 1);
    assert.equal((JSON.parse(appNoPad.stdout) as { code: string }).code, "missing-entry-landing-pad");
    assert.equal(existsSync(noOut), false);

    // Positive: replacement preserving endbr64 passes check -> apply -> revert
    const chkOkX64 = runCli([
      "native-patch-check",
      "--elf", x64Path,
      "--symbol", "ibt_fn",
      "--hex", "f3 0f 1e fa " + X64_NEW_HEX,
    ]);
    assert.equal(chkOkX64.status, 0, chkOkX64.stdout + chkOkX64.stderr);
    const okX64ManPath = join(dir, "ibt-ok.json");
    const okX64Out = join(dir, "ibt-ok.patched.elf");
    writeFileSync(okX64ManPath, JSON.stringify((JSON.parse(chkOkX64.stdout) as { proposed_manifest: NativePatchManifest }).proposed_manifest));
    const appOkX64 = runCli(["native-patch-apply", "--elf", x64Path, "--manifest", okX64ManPath, "--out", okX64Out]);
    assert.equal(appOkX64.status, 0, appOkX64.stdout + appOkX64.stderr);

    // --- AArch64 BTI c ---
    const armBtiOrig = [0x5f, 0x24, 0x03, 0xd5, ...ARM64_ORIG]; // 16 B starting with `bti c`
    const armBtiElf = buildSyntheticElf({
      machine: 183,
      symbols: [{ name: "bti_fn", bytes: armBtiOrig }],
    });
    const armPath = join(dir, "bti.elf");
    writeFileSync(armPath, armBtiElf);

    // Reject in check when replacement omits bti c
    const chkArmNoPad = runCli(["native-patch-check", "--elf", armPath, "--symbol", "bti_fn", "--hex", ARM64_NEW_HEX]);
    assert.equal(chkArmNoPad.status, 1);
    assert.equal((JSON.parse(chkArmNoPad.stdout) as { code: string }).code, "missing-entry-landing-pad");

    // Reject in check when replacement substitutes wrong bti j (9f 24 03 d5)
    const chkArmWrongPad = runCli([
      "native-patch-check",
      "--elf", armPath,
      "--symbol", "bti_fn",
      "--hex", "9f 24 03 d5 " + ARM64_NEW_HEX,
    ]);
    assert.equal(chkArmWrongPad.status, 1);
    assert.equal((JSON.parse(chkArmWrongPad.stdout) as { code: string }).code, "missing-entry-landing-pad");

    // Reject in apply with hand-written manifest omitting bti c
    const badArmNew = [0x40, 0x05, 0x80, 0xd2, 0xc0, 0x03, 0x5f, 0xd6, 0x00, 0x00, 0x20, 0xd4, 0x00, 0x00, 0x20, 0xd4];
    const badArmMan = makeHandWrittenCodeOnlyManifest({
      elfBytes: armBtiElf,
      target: "linux-aarch64",
      symbol: "bti_fn",
      vaddr: 0x1000,
      fileOffset: 0x1000,
      origBytes: armBtiOrig,
      newBytesPadded: badArmNew,
    });
    const badArmManPath = join(dir, "bti-bad.json");
    writeFileSync(badArmManPath, JSON.stringify(badArmMan));
    const appArmNoPad = runCli(["native-patch-apply", "--elf", armPath, "--manifest", badArmManPath, "--out", noOut]);
    assert.equal(appArmNoPad.status, 1);
    assert.equal((JSON.parse(appArmNoPad.stdout) as { code: string }).code, "missing-entry-landing-pad");
    assert.equal(existsSync(noOut), false);

    // Positive: replacement preserving exact bti c passes check -> apply
    const chkOkArm = runCli([
      "native-patch-check",
      "--elf", armPath,
      "--symbol", "bti_fn",
      "--hex", "5f 24 03 d5 " + ARM64_NEW_HEX,
    ]);
    assert.equal(chkOkArm.status, 0, chkOkArm.stdout + chkOkArm.stderr);
    const okArmManPath = join(dir, "bti-ok.json");
    const okArmOut = join(dir, "bti-ok.patched.elf");
    writeFileSync(okArmManPath, JSON.stringify((JSON.parse(chkOkArm.stdout) as { proposed_manifest: NativePatchManifest }).proposed_manifest));
    const appOkArm = runCli(["native-patch-apply", "--elf", armPath, "--manifest", okArmManPath, "--out", okArmOut]);
    assert.equal(appOkArm.status, 0, appOkArm.stdout + appOkArm.stderr);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("Security finding 2: apply rejects code-only manifest when target FDE has non-NOP CFA instructions", () => {
  const dir = fresh();
  try {
    const ehElf = buildSyntheticElf({
      machine: 62,
      symbols: [{ name: "hot_eh", bytes: X64_ORIG }],
      ehFrame: { cfaBytes: [0x41, 0x0e, 0x10, 0x86, 0x02, 0x00, 0x00, 0x00] },
    });
    const elfPath = join(dir, "eh-req.elf");
    const manPath = join(dir, "code-only.manifest.json");
    const noOut = join(dir, "must-not-exist.elf");
    writeFileSync(elfPath, ehElf);

    const newPadded = [0x48, 0x8d, 0x04, 0x77, 0xc3, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc];
    const codeOnlyMan = makeHandWrittenCodeOnlyManifest({
      elfBytes: ehElf,
      target: "linux-x86_64",
      symbol: "hot_eh",
      vaddr: 0x1000,
      fileOffset: 0x1000,
      origBytes: X64_ORIG,
      newBytesPadded: newPadded,
    });
    writeFileSync(manPath, JSON.stringify(codeOnlyMan));

    const res = runCli(["native-patch-apply", "--elf", elfPath, "--manifest", manPath, "--out", noOut]);
    assert.equal(res.status, 1);
    assert.equal((JSON.parse(res.stdout) as { code: string }).code, "eh-frame-cfa-splice-required");
    assert.equal(existsSync(noOut), false);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("Security finding 3: apply enforces target-isolation checks (ICF, tail sharing, sibling interior branch)", () => {
  const dir = fresh();
  try {
    const newPadded = [0x48, 0x8d, 0x04, 0x77, 0xc3, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc];
    const noOut = join(dir, "iso-no-out.elf");

    // 3a. ICF alias bypassed via hand-written manifest
    const icfElf = buildSyntheticElf({
      machine: 62,
      symbols: [
        { name: "fn_a", bytes: X64_ORIG },
        { name: "fn_b", bytes: X64_ORIG, vaddrOverride: 0x1000, sizeOverride: X64_ORIG.length },
      ],
    });
    const icfPath = join(dir, "apply-icf.elf");
    const icfManPath = join(dir, "apply-icf.json");
    writeFileSync(icfPath, icfElf);
    writeFileSync(
      icfManPath,
      JSON.stringify(
        makeHandWrittenCodeOnlyManifest({
          elfBytes: icfElf,
          target: "linux-x86_64",
          symbol: "fn_a",
          vaddr: 0x1000,
          fileOffset: 0x1000,
          origBytes: X64_ORIG,
          newBytesPadded: newPadded,
        }),
      ),
    );
    const rIcf = runCli(["native-patch-apply", "--elf", icfPath, "--manifest", icfManPath, "--out", noOut]);
    assert.equal(rIcf.status, 1);
    assert.equal((JSON.parse(rIcf.stdout) as { code: string }).code, "target-icf-aliased");
    assert.equal(existsSync(noOut), false);

    // 3b. Tail-sharing overlapping symbol bypassed via hand-written manifest
    const tailElf = buildSyntheticElf({
      machine: 62,
      symbols: [
        { name: "outer", bytes: X64_ORIG },
        { name: "inner_tail", bytes: [0xc3], vaddrOverride: 0x1006, sizeOverride: 5 },
      ],
    });
    const tailPath = join(dir, "apply-tail.elf");
    const tailManPath = join(dir, "apply-tail.json");
    writeFileSync(tailPath, tailElf);
    writeFileSync(
      tailManPath,
      JSON.stringify(
        makeHandWrittenCodeOnlyManifest({
          elfBytes: tailElf,
          target: "linux-x86_64",
          symbol: "outer",
          vaddr: 0x1000,
          fileOffset: 0x1000,
          origBytes: X64_ORIG,
          newBytesPadded: newPadded,
        }),
      ),
    );
    const rTail = runCli(["native-patch-apply", "--elf", tailPath, "--manifest", tailManPath, "--out", noOut]);
    assert.equal(rTail.status, 1);
    assert.equal((JSON.parse(rTail.stdout) as { code: string }).code, "target-tail-shared");
    assert.equal(existsSync(noOut), false);

    // 3c. Sibling branch into target interior bypassed via hand-written manifest
    const sibElf = buildSyntheticElf({
      machine: 62,
      symbols: [
        { name: "outer", bytes: X64_ORIG },
        { name: "sibling", bytes: [0xeb, 0xf4, 0xc3] },
      ],
    });
    const sibPath = join(dir, "apply-sib.elf");
    const sibManPath = join(dir, "apply-sib.json");
    writeFileSync(sibPath, sibElf);
    writeFileSync(
      sibManPath,
      JSON.stringify(
        makeHandWrittenCodeOnlyManifest({
          elfBytes: sibElf,
          target: "linux-x86_64",
          symbol: "outer",
          vaddr: 0x1000,
          fileOffset: 0x1000,
          origBytes: X64_ORIG,
          newBytesPadded: newPadded,
        }),
      ),
    );
    const rSib = runCli(["native-patch-apply", "--elf", sibPath, "--manifest", sibManPath, "--out", noOut]);
    assert.equal(rSib.status, 1);
    assert.equal((JSON.parse(rSib.stdout) as { code: string }).code, "target-tail-shared");
    assert.equal(existsSync(noOut), false);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("Security finding 4: default opaque-ints rejects argument dereference; explicit justified buffer contract required", () => {
  const dir = fresh();
  try {
    // Buffer-reading x86-64 leaf (11 B):
    //   xor eax, eax (31 c0); test rsi, rsi (48 85 f6); jz +3 (74 03); movzx eax, byte ptr [rdi] (0f b6 07); ret (c3)
    const bufReadHex = "31 c0 48 85 f6 74 03 0f b6 07 c3";
    const bufReadBytes = [0x31, 0xc0, 0x48, 0x85, 0xf6, 0x74, 0x03, 0x0f, 0xb6, 0x07, 0xc3];

    const elfBytes = buildSyntheticElf({
      machine: 62,
      symbols: [{ name: "read_first", bytes: X64_ORIG }],
    });
    const elfPath = join(dir, "buf.elf");
    const noOut = join(dir, "buf-no-out.elf");
    writeFileSync(elfPath, elfBytes);

    // 4a. Default check (opaque-ints) REJECTS argument dereference `[rdi]`
    const rDefaultCheck = runCli(["native-patch-check", "--elf", elfPath, "--symbol", "read_first", "--hex", bufReadHex]);
    assert.equal(rDefaultCheck.status, 1);
    assert.equal((JSON.parse(rDefaultCheck.stdout) as { ok: boolean }).ok, false);

    // 4b. Default apply (hand-written manifest with opaque-ints) ALSO REJECTS `[rdi]` dereference
    const defaultMan = makeHandWrittenCodeOnlyManifest({
      elfBytes,
      target: "linux-x86_64",
      symbol: "read_first",
      vaddr: 0x1000,
      fileOffset: 0x1000,
      origBytes: X64_ORIG,
      newBytesPadded: bufReadBytes,
      argContract: { kind: "opaque-ints" },
    });
    const defaultManPath = join(dir, "default-man.json");
    writeFileSync(defaultManPath, JSON.stringify(defaultMan));
    const rDefaultApply = runCli(["native-patch-apply", "--elf", elfPath, "--manifest", defaultManPath, "--out", noOut]);
    assert.equal(rDefaultApply.status, 1);
    assert.equal(existsSync(noOut), false);

    // 4c. Buffer signature WITHOUT justification is rejected
    const rNoJust = runCli([
      "native-patch-check",
      "--elf", elfPath,
      "--symbol", "read_first",
      "--hex", bufReadHex,
      "--signature", "buf-len-to-u64",
    ]);
    assert.equal(rNoJust.status, 1);
    assert.equal((JSON.parse(rNoJust.stdout) as { code: string }).code, "arg-contract-justification-required");

    // 4d. Manifest declaring buf-len-to-u64 without justification is rejected by parser & apply
    const unJustMan = JSON.parse(JSON.stringify(defaultMan)) as Record<string, unknown>;
    unJustMan.arg_contract = { kind: "buf-len-to-u64", justification: "short" };
    const unJustPath = join(dir, "unjust.json");
    writeFileSync(unJustPath, JSON.stringify(unJustMan));
    const rUnJust = runCli(["native-patch-apply", "--elf", elfPath, "--manifest", unJustPath, "--out", noOut]);
    assert.equal(rUnJust.status, 1);
    assert.equal((JSON.parse(rUnJust.stdout) as { code: string }).code, "arg-contract-justification-required");
    assert.equal(existsSync(noOut), false);

    // 4e. Positive: explicit buffer contract + justification passes check -> apply and records contract in receipt
    const justification = "C prototype verified: uint64_t read_first(const uint8_t *buf, size_t len)";
    const rExplicitCheck = runCli([
      "native-patch-check",
      "--elf", elfPath,
      "--symbol", "read_first",
      "--hex", bufReadHex,
      "--signature", "buf-len-to-u64",
      "--contract-justification", justification,
    ]);
    assert.equal(rExplicitCheck.status, 0, rExplicitCheck.stdout + rExplicitCheck.stderr);
    const chkObj = JSON.parse(rExplicitCheck.stdout) as {
      replacement: { arg_contract: { kind: string; justification?: string } };
      proposed_manifest: NativePatchManifest;
    };
    assert.equal(chkObj.replacement.arg_contract.kind, "buf-len-to-u64");
    assert.equal(chkObj.replacement.arg_contract.justification, justification);

    const okManPath = join(dir, "explicit-ok.json");
    const okOutPath = join(dir, "explicit-ok.elf");
    writeFileSync(okManPath, JSON.stringify(chkObj.proposed_manifest, null, 2));
    const rExplicitApply = runCli(["native-patch-apply", "--elf", elfPath, "--manifest", okManPath, "--out", okOutPath]);
    assert.equal(rExplicitApply.status, 0, rExplicitApply.stdout + rExplicitApply.stderr);
    const appObj = JSON.parse(rExplicitApply.stdout) as {
      receipt: { arg_contract: { kind: string; justification?: string } };
    };
    assert.equal(appObj.receipt.arg_contract.kind, "buf-len-to-u64");
    assert.equal(appObj.receipt.arg_contract.justification, justification);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("Security hardening: refuses symlinked --manifest and symlinked --out without modifying target", () => {
  if (process.platform === "win32") return;
  const dir = fresh();
  try {
    const elfPath = join(dir, "sym.elf");
    const realManPath = join(dir, "real.manifest.json");
    const symManPath = join(dir, "link.manifest.json");
    const victimPath = join(dir, "victim.txt");
    const symOutPath = join(dir, "link.out.elf");

    writeFileSync(elfPath, buildSyntheticElf({ machine: 62, symbols: [{ name: "fn", bytes: X64_ORIG }] }));
    const chk = runCli(["native-patch-check", "--elf", elfPath, "--symbol", "fn", "--hex", X64_NEW_HEX]);
    assert.equal(chk.status, 0);
    writeFileSync(
      realManPath,
      JSON.stringify((JSON.parse(chk.stdout) as { proposed_manifest: NativePatchManifest }).proposed_manifest),
    );
    symlinkSync(realManPath, symManPath);
    writeFileSync(victimPath, "untouched-victim");
    symlinkSync(victimPath, symOutPath);

    // Symlinked --manifest refused
    const rSymMan = runCli(["native-patch-apply", "--elf", elfPath, "--manifest", symManPath, "--out", join(dir, "out1.elf")]);
    assert.equal(rSymMan.status, 2);

    // Symlinked --out refused and symlink target remains untouched
    const rSymOut = runCli(["native-patch-apply", "--elf", elfPath, "--manifest", realManPath, "--out", symOutPath]);
    assert.equal(rSymOut.status, 2);
    assert.equal(readFileSync(victimPath, "utf8"), "untouched-victim");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("Review fixes: zero-sized STT_FUNC isolation and resilient sibling branch scan past unsupported instructions", () => {
  const dir = fresh();
  try {
    const newPadded = [0x48, 0x8d, 0x04, 0x77, 0xc3, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc];
    const noOut = join(dir, "review-no-out.elf");

    // 1a. Zero-sized STT_FUNC alias at targetVa (0x1000) refused in both check & apply
    const zeroAliasElf = buildSyntheticElf({
      machine: 62,
      symbols: [
        { name: "fn_main", bytes: X64_ORIG },
        { name: "fn_zero_alias", bytes: [], vaddrOverride: 0x1000, sizeOverride: 0 },
      ],
    });
    const zeroAliasPath = join(dir, "zero-alias.elf");
    const zeroAliasManPath = join(dir, "zero-alias.json");
    writeFileSync(zeroAliasPath, zeroAliasElf);
    const rChkAlias = runCli(["native-patch-check", "--elf", zeroAliasPath, "--symbol", "fn_main", "--hex", X64_NEW_HEX]);
    assert.equal(rChkAlias.status, 1);
    assert.equal((JSON.parse(rChkAlias.stdout) as { code: string }).code, "target-icf-aliased");

    writeFileSync(
      zeroAliasManPath,
      JSON.stringify(
        makeHandWrittenCodeOnlyManifest({
          elfBytes: zeroAliasElf,
          target: "linux-x86_64",
          symbol: "fn_main",
          vaddr: 0x1000,
          fileOffset: 0x1000,
          origBytes: X64_ORIG,
          newBytesPadded: newPadded,
        }),
      ),
    );
    const rAppAlias = runCli(["native-patch-apply", "--elf", zeroAliasPath, "--manifest", zeroAliasManPath, "--out", noOut]);
    assert.equal(rAppAlias.status, 1);
    assert.equal((JSON.parse(rAppAlias.stdout) as { code: string }).code, "target-icf-aliased");
    assert.equal(existsSync(noOut), false);

    // 1b. Zero-sized STT_FUNC interior entry at targetVa + 6 (0x1006) refused in both check & apply
    const zeroInnerElf = buildSyntheticElf({
      machine: 62,
      symbols: [
        { name: "fn_main", bytes: X64_ORIG },
        { name: "fn_zero_inner", bytes: [], vaddrOverride: 0x1006, sizeOverride: 0 },
      ],
    });
    const zeroInnerPath = join(dir, "zero-inner.elf");
    const zeroInnerManPath = join(dir, "zero-inner.json");
    writeFileSync(zeroInnerPath, zeroInnerElf);
    const rChkInner = runCli(["native-patch-check", "--elf", zeroInnerPath, "--symbol", "fn_main", "--hex", X64_NEW_HEX]);
    assert.equal(rChkInner.status, 1);
    assert.equal((JSON.parse(rChkInner.stdout) as { code: string }).code, "target-tail-shared");

    writeFileSync(
      zeroInnerManPath,
      JSON.stringify(
        makeHandWrittenCodeOnlyManifest({
          elfBytes: zeroInnerElf,
          target: "linux-x86_64",
          symbol: "fn_main",
          vaddr: 0x1000,
          fileOffset: 0x1000,
          origBytes: X64_ORIG,
          newBytesPadded: newPadded,
        }),
      ),
    );
    const rAppInner = runCli(["native-patch-apply", "--elf", zeroInnerPath, "--manifest", zeroInnerManPath, "--out", noOut]);
    assert.equal(rAppInner.status, 1);
    assert.equal((JSON.parse(rAppInner.stdout) as { code: string }).code, "target-tail-shared");
    assert.equal(existsSync(noOut), false);

    // 2a. x86-64 sibling with unsupported `ud2` (0f 0b) BEFORE `jmp rel8` into 0x1006:
    //     fn_main is [0x1000, 0x100b); sib starts at 0x1010: `0f 0b` (2 B), `eb f2` (at 0x1012, next=0x1014, 0x1014-14=0x1006)
    const x64UnsupElf = buildSyntheticElf({
      machine: 62,
      symbols: [
        { name: "fn_main", bytes: X64_ORIG },
        { name: "sib_with_ud2", bytes: [0x0f, 0x0b, 0xeb, 0xf2, 0xc3] },
      ],
    });
    const x64UnsupPath = join(dir, "x64-unsup-sib.elf");
    const x64UnsupManPath = join(dir, "x64-unsup-sib.json");
    writeFileSync(x64UnsupPath, x64UnsupElf);
    const rChkX64Unsup = runCli(["native-patch-check", "--elf", x64UnsupPath, "--symbol", "fn_main", "--hex", X64_NEW_HEX]);
    assert.equal(rChkX64Unsup.status, 1);
    assert.equal((JSON.parse(rChkX64Unsup.stdout) as { code: string }).code, "target-tail-shared");

    writeFileSync(
      x64UnsupManPath,
      JSON.stringify(
        makeHandWrittenCodeOnlyManifest({
          elfBytes: x64UnsupElf,
          target: "linux-x86_64",
          symbol: "fn_main",
          vaddr: 0x1000,
          fileOffset: 0x1000,
          origBytes: X64_ORIG,
          newBytesPadded: newPadded,
        }),
      ),
    );
    const rAppX64Unsup = runCli(["native-patch-apply", "--elf", x64UnsupPath, "--manifest", x64UnsupManPath, "--out", noOut]);
    assert.equal(rAppX64Unsup.status, 1);
    assert.equal((JSON.parse(rAppX64Unsup.stdout) as { code: string }).code, "target-tail-shared");
    assert.equal(existsSync(noOut), false);

    // 2b. AArch64 sibling with unsupported `udf #0` (00 00 00 00) BEFORE `b -16` into 0x1004:
    //     fn_arm is [0x1000, 0x100c); sib_arm starts at 0x1010: `00 00 00 00` (udf #0),
    //     at 0x1014: `b 0x1004` -> delta = -16 = -4 words -> imm26 = 0x3fffffc -> 0x17fffffc (fc ff ff 17)
    const armUnsupElf = buildSyntheticElf({
      machine: 183,
      symbols: [
        { name: "fn_arm", bytes: ARM64_ORIG },
        { name: "sib_arm_udf", bytes: [0x00, 0x00, 0x00, 0x00, 0xfc, 0xff, 0xff, 0x17] },
      ],
    });
    const armUnsupPath = join(dir, "arm-unsup-sib.elf");
    const armUnsupManPath = join(dir, "arm-unsup-sib.json");
    writeFileSync(armUnsupPath, armUnsupElf);
    const rChkArmUnsup = runCli(["native-patch-check", "--elf", armUnsupPath, "--symbol", "fn_arm", "--hex", ARM64_NEW_HEX]);
    assert.equal(rChkArmUnsup.status, 1);
    assert.equal((JSON.parse(rChkArmUnsup.stdout) as { code: string }).code, "target-tail-shared");

    const armNewPadded = [0x40, 0x05, 0x80, 0xd2, 0xc0, 0x03, 0x5f, 0xd6, 0x00, 0x00, 0x20, 0xd4];
    writeFileSync(
      armUnsupManPath,
      JSON.stringify(
        makeHandWrittenCodeOnlyManifest({
          elfBytes: armUnsupElf,
          target: "linux-aarch64",
          symbol: "fn_arm",
          vaddr: 0x1000,
          fileOffset: 0x1000,
          origBytes: ARM64_ORIG,
          newBytesPadded: armNewPadded,
        }),
      ),
    );
    const rAppArmUnsup = runCli(["native-patch-apply", "--elf", armUnsupPath, "--manifest", armUnsupManPath, "--out", noOut]);
    assert.equal(rAppArmUnsup.status, 1);
    assert.equal((JSON.parse(rAppArmUnsup.stdout) as { code: string }).code, "target-tail-shared");
    assert.equal(existsSync(noOut), false);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

/**
 * Builds a minimal Go ELF64 PIE with `.gopclntab` v1.20 (`0xfffffff1`) and NO section named
 * `.text` (its executable section is named `.code`), so `parseGoPclntabSection` emits
 * executable symbols with `shndx === 0`.
 */
function buildSyntheticGoNoTextElf(funcs: readonly { name: string; offset: number; bytes: readonly number[] }[]): Uint8Array {
  const codeOff = 0x1000;
  const codeVa = 0x1000;
  let maxCodeEnd = 16;
  for (const fn of funcs) {
    if (fn.offset + fn.bytes.length > maxCodeEnd) maxCodeEnd = fn.offset + fn.bytes.length;
  }
  const codeLen = (maxCodeEnd + 15) & ~15;

  // Build `.gopclntab` v1.20 in a PF_R segment at 0x2000
  const pclnOff = 0x2000;
  const pclnVa = 0x2000;
  const funcnameOffset = 72;
  const funcnames: number[] = [];
  const nameOffs: number[] = [];
  for (const fn of funcs) {
    nameOffs.push(funcnames.length);
    for (let i = 0; i < fn.name.length; i++) funcnames.push(fn.name.charCodeAt(i));
    funcnames.push(0);
  }
  while (funcnames.length % 8 !== 0) funcnames.push(0);
  const pclnOffset = funcnameOffset + funcnames.length;
  const nfunc = funcs.length;
  // functab: (nfunc + 1) * 8 bytes, followed by nfunc * 8 bytes of _func structs (entryOff, nameOff)
  const ftabBytes = (nfunc + 1) * 8;
  const pclnSize = pclnOffset + ftabBytes + nfunc * 8;

  // .shstrtab: "", ".code", ".gopclntab", ".shstrtab" (explicitly NO ".text"!)
  const shstrtab: number[] = [0];
  const addSh = (s: string): number => {
    const o = shstrtab.length;
    for (let i = 0; i < s.length; i++) shstrtab.push(s.charCodeAt(i));
    shstrtab.push(0);
    return o;
  };
  const shCode = addSh(".code");
  const shPcln = addSh(".gopclntab");
  const shShstr = addSh(".shstrtab");

  const shstrOff = 0x3000;
  const shdrOff = shstrOff + ((shstrtab.length + 15) & ~15);
  const shnum = 4; // NULL, .code, .gopclntab, .shstrtab
  const buf = new Uint8Array(shdrOff + shnum * 64);

  // ELF64 header
  buf[0] = 0x7f; buf[1] = 0x45; buf[2] = 0x4c; buf[3] = 0x46;
  buf[4] = 2; buf[5] = 1; buf[6] = 1;
  w16(buf, 16, 3); // ET_DYN PIE
  w16(buf, 18, 62); // EM_X86_64
  w32(buf, 20, 1);
  w64(buf, 24, codeVa);
  w64(buf, 32, 64);
  w64(buf, 40, shdrOff);
  w16(buf, 52, 64);
  w16(buf, 54, 56);
  w16(buf, 56, 3); // PT_LOAD RX, PT_LOAD R, PT_GNU_STACK
  w16(buf, 58, 64);
  w16(buf, 60, shnum);
  w16(buf, 62, 3); // shstrndx

  // PT_LOAD #0: RX code
  w32(buf, 64 + 0, 1); w32(buf, 64 + 4, 5);
  w64(buf, 64 + 8, codeOff); w64(buf, 64 + 16, codeVa); w64(buf, 64 + 24, codeVa);
  w64(buf, 64 + 32, codeLen); w64(buf, 64 + 40, codeLen); w64(buf, 64 + 48, 0x1000);
  // PT_LOAD #1: R .gopclntab
  w32(buf, 120 + 0, 1); w32(buf, 120 + 4, 4);
  w64(buf, 120 + 8, pclnOff); w64(buf, 120 + 16, pclnVa); w64(buf, 120 + 24, pclnVa);
  w64(buf, 120 + 32, pclnSize); w64(buf, 120 + 40, pclnSize); w64(buf, 120 + 48, 0x1000);
  // PT_GNU_STACK RW
  w32(buf, 176 + 0, 0x6474e551); w32(buf, 176 + 4, 6); w64(buf, 176 + 48, 0x10);

  // Code bytes
  for (const fn of funcs) {
    for (let i = 0; i < fn.bytes.length; i++) buf[codeOff + fn.offset + i] = fn.bytes[i] as number;
  }

  // .gopclntab header (v1.20 = 0xfffffff1, minLC=1, ptrSize=8)
  w32(buf, pclnOff + 0, 0xfffffff1);
  buf[pclnOff + 4] = 0; buf[pclnOff + 5] = 0; buf[pclnOff + 6] = 1; buf[pclnOff + 7] = 8;
  w64(buf, pclnOff + 8, nfunc);
  w64(buf, pclnOff + 24, codeVa); // textStart
  w64(buf, pclnOff + 32, funcnameOffset);
  w64(buf, pclnOff + 64, pclnOffset);
  for (let i = 0; i < funcnames.length; i++) buf[pclnOff + funcnameOffset + i] = funcnames[i] as number;

  const ftabBase = pclnOff + pclnOffset;
  for (let i = 0; i < nfunc; i++) {
    const fn = funcs[i]!;
    const funcStructOff = ftabBytes + i * 8;
    w32(buf, ftabBase + i * 8 + 0, fn.offset);
    w32(buf, ftabBase + i * 8 + 4, funcStructOff);
    w32(buf, ftabBase + funcStructOff + 0, fn.offset);
    w32(buf, ftabBase + funcStructOff + 4, nameOffs[i]!);
  }
  // Sentinel end offset
  const lastFn = funcs[nfunc - 1]!;
  w32(buf, ftabBase + nfunc * 8 + 0, lastFn.offset + lastFn.bytes.length);

  for (let i = 0; i < shstrtab.length; i++) buf[shstrOff + i] = shstrtab[i] as number;

  const writeSh = (idx: number, name: number, type: number, flags: number, addr: number, off: number, size: number, align: number): void => {
    const p = shdrOff + idx * 64;
    w32(buf, p + 0, name); w32(buf, p + 4, type); w64(buf, p + 8, flags);
    w64(buf, p + 16, addr); w64(buf, p + 24, off); w64(buf, p + 32, size); w64(buf, p + 48, align);
  };
  writeSh(1, shCode, 1, 6, codeVa, codeOff, codeLen, 16);
  writeSh(2, shPcln, 1, 2, pclnVa, pclnOff, pclnSize, 8);
  writeSh(3, shShstr, 3, 0, 0, shstrOff, shstrtab.length, 1);

  return buf;
}

test("Security rescan 1: Go binary without .text section keeps shndx===0 .gopclntab siblings in isolation checks", () => {
  const dir = fresh();
  try {
    // main.target is [0x1000, 0x1010) (next entry is 0x1010); main.sibling at 0x1010 jumps to 0x1006 (`eb f4`)
    const targetBytes = [...X64_ORIG, 0x90, 0x90, 0x90, 0x90, 0x90]; // 16 B
    const goElf = buildSyntheticGoNoTextElf([
      { name: "main.target", offset: 0x0, bytes: targetBytes },
      { name: "main.sibling", offset: 0x10, bytes: [0xeb, 0xf4, 0xc3] },
    ]);
    const goPath = join(dir, "go-notext.elf");
    const manPath = join(dir, "go-notext.json");
    const noOut = join(dir, "go-notext.out");
    writeFileSync(goPath, goElf);

    // Check refuses interior branch from Go sibling whose shndx === 0
    const rChk = runCli(["native-patch-check", "--elf", goPath, "--symbol", "main.target", "--hex", X64_NEW_HEX]);
    assert.equal(rChk.status, 1);
    assert.equal((JSON.parse(rChk.stdout) as { code: string }).code, "target-tail-shared");

    // Apply also refuses hand-written manifest
    const newPadded = [0x48, 0x8d, 0x04, 0x77, 0xc3, ...new Array<number>(targetBytes.length - 5).fill(0xcc)];
    writeFileSync(
      manPath,
      JSON.stringify(
        makeHandWrittenCodeOnlyManifest({
          elfBytes: goElf,
          target: "linux-x86_64",
          symbol: "main.target",
          vaddr: 0x1000,
          fileOffset: 0x1000,
          origBytes: targetBytes,
          newBytesPadded: newPadded,
        }),
      ),
    );
    const rApp = runCli(["native-patch-apply", "--elf", goPath, "--manifest", manPath, "--out", noOut]);
    assert.equal(rApp.status, 1);
    assert.equal((JSON.parse(rApp.stdout) as { code: string }).code, "target-tail-shared");
    assert.equal(existsSync(noOut), false);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("Security rescan 2: .eh_frame mapped inside RX or RW PT_LOAD fails closed in check & apply", () => {
  const dir = fresh();
  try {
    const newPadded = [0x48, 0x8d, 0x04, 0x77, 0xc3, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc];
    const noOut = join(dir, "eh-badmap-no-out.elf");

    for (const [label, flags] of [
      ["rx", 5], // PF_R | PF_X
      ["rw", 6], // PF_R | PF_W
    ] as const) {
      const elfBytes = buildSyntheticElf({
        machine: 62,
        symbols: [{ name: "hot_eh", bytes: X64_ORIG }],
        ehFrame: { cfaBytes: [0x41, 0x0e, 0x10, 0x86, 0x02, 0x00, 0x00, 0x00], loadFlags: flags },
      });
      const elfPath = join(dir, `eh-${label}.elf`);
      const manPath = join(dir, `eh-${label}.json`);
      writeFileSync(elfPath, elfBytes);

      const rChk = runCli(["native-patch-check", "--elf", elfPath, "--symbol", "hot_eh", "--hex", X64_NEW_HEX]);
      assert.equal(rChk.status, 1, `expected check failure for ${label} .eh_frame`);
      assert.equal((JSON.parse(rChk.stdout) as { code: string }).code, "eh-frame-unexpected-mapping");

      writeFileSync(
        manPath,
        JSON.stringify(
          makeHandWrittenCodeOnlyManifest({
            elfBytes,
            target: "linux-x86_64",
            symbol: "hot_eh",
            vaddr: 0x1000,
            fileOffset: 0x1000,
            origBytes: X64_ORIG,
            newBytesPadded: newPadded,
          }),
        ),
      );
      const rApp = runCli(["native-patch-apply", "--elf", elfPath, "--manifest", manPath, "--out", noOut]);
      assert.equal(rApp.status, 1, `expected apply failure for ${label} .eh_frame`);
      assert.equal((JSON.parse(rApp.stdout) as { code: string }).code, "eh-frame-unexpected-mapping");
      assert.equal(existsSync(noOut), false);
    }
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("Security rescan 3: 4,000 zero-sized sibling aliases at one address stay linear and within time bound", () => {
  const syms: SyntheticSym[] = [
    { name: "fn_main", bytes: X64_ORIG },
    { name: "sib_anchor", bytes: [0x90, 0xc3] }, // at 0x1010
  ];
  for (let i = 0; i < 4000; i++) {
    syms.push({ name: `zero_alias_${String(i)}`, bytes: [], vaddrOverride: 0x1010, sizeOverride: 0 });
  }
  const cleanElf = buildSyntheticElf({ machine: 62, symbols: syms });

  const t0 = performance.now();
  const res = checkNativePatch(cleanElf, {
    symbol: "fn_main",
    replacementBytes: [0x48, 0x8d, 0x04, 0x77, 0xc3],
  });
  const elapsedMs = performance.now() - t0;
  assert.equal(res.ok, true, res.ok ? "" : res.message);
  assert.ok(elapsedMs < 1500, `expected linear alias scan < 1500 ms, took ${elapsedMs.toFixed(1)} ms`);

  // Also verify an interior branch at the aliased address is still rejected rapidly
  const badSyms: SyntheticSym[] = [
    { name: "fn_main", bytes: X64_ORIG },
    { name: "sib_anchor", bytes: [0xeb, 0xf4, 0xc3] }, // at 0x1010 -> jumps to 0x1006 inside fn_main
  ];
  for (let i = 0; i < 4000; i++) {
    badSyms.push({ name: `zero_alias_${String(i)}`, bytes: [], vaddrOverride: 0x1010, sizeOverride: 0 });
  }
  const badElf = buildSyntheticElf({ machine: 62, symbols: badSyms });
  const t1 = performance.now();
  const badRes = checkNativePatch(badElf, {
    symbol: "fn_main",
    replacementBytes: [0x48, 0x8d, 0x04, 0x77, 0xc3],
  });
  const badElapsedMs = performance.now() - t1;
  assert.equal(badRes.ok, false);
  if (badRes.ok === false) assert.equal(badRes.code, "target-tail-shared");
  assert.ok(badElapsedMs < 1500, `expected linear alias reject < 1500 ms, took ${badElapsedMs.toFixed(1)} ms`);
});

test("Security rescan 4: extended ELF section numbering resolves .eh_frame and fails closed on RX/RW mapping", () => {
  const dir = fresh();
  try {
    const newPadded = [0x48, 0x8d, 0x04, 0x77, 0xc3, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc];
    const noOut = join(dir, "ext-shnum-no-out.elf");

    // Helper: rewrite a valid ELF64 to use extended section numbering (`e_shnum = 0`,
    // `shdr[0].sh_size = shnum`, `e_shstrndx = SHN_XINDEX (0xffff)`, `shdr[0].sh_link = shstrndx`).
    const toExtendedSectionNumbering = (elf: Uint8Array): Uint8Array => {
      const out = new Uint8Array(elf);
      const shoff =
        ((out[40]! | (out[41]! << 8) | (out[42]! << 16) | (out[43]! << 24)) >>> 0) +
        ((out[44]! | (out[45]! << 8) | (out[46]! << 16) | (out[47]! << 24)) >>> 0) * 4294967296;
      const shnum = out[60]! | (out[61]! << 8);
      const shstrndx = out[62]! | (out[63]! << 8);
      w16(out, 60, 0); // e_shnum = 0 sentinel
      w16(out, 62, 0xffff); // e_shstrndx = SHN_XINDEX sentinel
      w64(out, shoff + 32, shnum); // sh0.sh_size = real section count
      w32(out, shoff + 40, shstrndx); // sh0.sh_link = real shstrndx
      return out;
    };

    // 1. Extended numbering + .eh_frame mapped inside refused RX or RW PT_LOAD -> must be refused in check & apply
    for (const [label, flags] of [
      ["rx", 5],
      ["rw", 6],
    ] as const) {
      const baseElf = buildSyntheticElf({
        machine: 62,
        symbols: [{ name: "hot_eh", bytes: X64_ORIG }],
        ehFrame: { cfaBytes: [0x41, 0x0e, 0x10, 0x86, 0x02, 0x00, 0x00, 0x00], loadFlags: flags },
      });
      const extElf = toExtendedSectionNumbering(baseElf);
      const elfPath = join(dir, `ext-eh-${label}.elf`);
      const manPath = join(dir, `ext-eh-${label}.json`);
      writeFileSync(elfPath, extElf);

      const rChk = runCli(["native-patch-check", "--elf", elfPath, "--symbol", "hot_eh", "--hex", X64_NEW_HEX]);
      assert.equal(rChk.status, 1);
      assert.equal((JSON.parse(rChk.stdout) as { code: string }).code, "eh-frame-unexpected-mapping");

      writeFileSync(
        manPath,
        JSON.stringify(
          makeHandWrittenCodeOnlyManifest({
            elfBytes: extElf,
            target: "linux-x86_64",
            symbol: "hot_eh",
            vaddr: 0x1000,
            fileOffset: 0x1000,
            origBytes: X64_ORIG,
            newBytesPadded: newPadded,
          }),
        ),
      );
      const rApp = runCli(["native-patch-apply", "--elf", elfPath, "--manifest", manPath, "--out", noOut]);
      assert.equal(rApp.status, 1);
      assert.equal((JSON.parse(rApp.stdout) as { code: string }).code, "eh-frame-unexpected-mapping");
      assert.equal(existsSync(noOut), false);
    }

    // 2. Extended numbering + valid PF_R .eh_frame with non-NOP CFA -> code-only manifest still refused by apply
    const validExtElf = toExtendedSectionNumbering(
      buildSyntheticElf({
        machine: 62,
        symbols: [{ name: "hot_eh", bytes: X64_ORIG }],
        ehFrame: { cfaBytes: [0x41, 0x0e, 0x10, 0x86, 0x02, 0x00, 0x00, 0x00], loadFlags: 4 },
      }),
    );
    const validExtPath = join(dir, "ext-eh-ro.elf");
    const validExtManPath = join(dir, "ext-eh-ro-codeonly.json");
    writeFileSync(validExtPath, validExtElf);
    writeFileSync(
      validExtManPath,
      JSON.stringify(
        makeHandWrittenCodeOnlyManifest({
          elfBytes: validExtElf,
          target: "linux-x86_64",
          symbol: "hot_eh",
          vaddr: 0x1000,
          fileOffset: 0x1000,
          origBytes: X64_ORIG,
          newBytesPadded: newPadded,
        }),
      ),
    );
    const rCodeOnly = runCli(["native-patch-apply", "--elf", validExtPath, "--manifest", validExtManPath, "--out", noOut]);
    assert.equal(rCodeOnly.status, 1);
    assert.equal((JSON.parse(rCodeOnly.stdout) as { code: string }).code, "eh-frame-cfa-splice-required");
    assert.equal(existsSync(noOut), false);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("Security rescan 5: same file bytes mapped at two executable VAs where only second branches into target interior", () => {
  const dir = fresh();
  try {
    // One file range [0x1000, 0x1020) mapped at TWO non-overlapping executable VAs:
    //   - PT_LOAD #0: va = 0x1000, fileOffset = 0x1000, size = 0x20 (PF_R | PF_X)
    //   - PT_LOAD #1: va = 0x2000, fileOffset = 0x1000, size = 0x20 (PF_R | PF_X)
    // Bytes at fileOffset 0x1000:
    //   [+0x00..+0x03): `eb 0e c3` -> `jmp +14; ret`
    //     - At va 0x1000 (`sib_low`):  jumps to 0x1002 + 14 = 0x1010 (NOT inside target [0x200a, 0x2015))
    //     - At va 0x2000 (`sib_high`): jumps to 0x2002 + 14 = 0x2010 (INSIDE target [0x200a, 0x2015)!)
    //   [+0x0a..+0x15): `fn_target` (X64_ORIG, 11 B) at va 0x200a (fileOffset 0x100a)
    const codeOff = 0x1000;
    const codeLen = 0x20;
    const symtabOff = 0x2000;
    const syms: { name: string; vaddr: number; size: number }[] = [
      { name: "sib_low", vaddr: 0x1000, size: 3 },
      { name: "sib_high", vaddr: 0x2000, size: 3 },
      { name: "fn_target", vaddr: 0x200a, size: X64_ORIG.length },
    ];
    const strtab: number[] = [0];
    const nameOffs: number[] = [];
    for (const s of syms) {
      nameOffs.push(strtab.length);
      for (let i = 0; i < s.name.length; i++) strtab.push(s.name.charCodeAt(i));
      strtab.push(0);
    }
    const shstrtab: number[] = [0];
    const addSh = (s: string): number => {
      const o = shstrtab.length;
      for (let i = 0; i < s.length; i++) shstrtab.push(s.charCodeAt(i));
      shstrtab.push(0);
      return o;
    };
    const shText = addSh(".text");
    const shSym = addSh(".symtab");
    const shStr = addSh(".strtab");
    const shShstr = addSh(".shstrtab");

    const symtabSize = (1 + syms.length) * 24;
    const strtabOff = symtabOff + ((symtabSize + 15) & ~15);
    const shstrOff = strtabOff + ((strtab.length + 15) & ~15);
    const shdrOff = shstrOff + ((shstrtab.length + 15) & ~15);
    const shnum = 5;
    const buf = new Uint8Array(shdrOff + shnum * 64);

    // ELF64 header (ET_DYN PIE, EM_X86_64)
    buf[0] = 0x7f; buf[1] = 0x45; buf[2] = 0x4c; buf[3] = 0x46;
    buf[4] = 2; buf[5] = 1; buf[6] = 1;
    w16(buf, 16, 3);
    w16(buf, 18, 62);
    w32(buf, 20, 1);
    w64(buf, 24, 0x1000);
    w64(buf, 32, 64);
    w64(buf, 40, shdrOff);
    w16(buf, 52, 64);
    w16(buf, 54, 56);
    w16(buf, 56, 3); // 2 PT_LOAD RX + 1 PT_GNU_STACK RW
    w16(buf, 58, 64);
    w16(buf, 60, shnum);
    w16(buf, 62, 4);

    // PT_LOAD #0: va 0x1000 -> fileOffset 0x1000
    w32(buf, 64 + 0, 1); w32(buf, 64 + 4, 5);
    w64(buf, 64 + 8, codeOff); w64(buf, 64 + 16, 0x1000); w64(buf, 64 + 24, 0x1000);
    w64(buf, 64 + 32, codeLen); w64(buf, 64 + 40, codeLen); w64(buf, 64 + 48, 0x1000);
    // PT_LOAD #1: va 0x2000 -> SAME fileOffset 0x1000
    w32(buf, 120 + 0, 1); w32(buf, 120 + 4, 5);
    w64(buf, 120 + 8, codeOff); w64(buf, 120 + 16, 0x2000); w64(buf, 120 + 24, 0x2000);
    w64(buf, 120 + 32, codeLen); w64(buf, 120 + 40, codeLen); w64(buf, 120 + 48, 0x1000);
    // PT_GNU_STACK RW
    w32(buf, 176 + 0, 0x6474e551); w32(buf, 176 + 4, 6); w64(buf, 176 + 48, 0x10);

    // Code bytes at fileOffset 0x1000
    for (let i = 0; i < codeLen; i++) buf[codeOff + i] = 0x90;
    buf[codeOff + 0] = 0xeb; buf[codeOff + 1] = 0x0e; buf[codeOff + 2] = 0xc3;
    for (let i = 0; i < X64_ORIG.length; i++) buf[codeOff + 0x0a + i] = X64_ORIG[i] as number;

    // .symtab
    for (let i = 0; i < syms.length; i++) {
      const s = syms[i]!;
      const off = symtabOff + (i + 1) * 24;
      w32(buf, off + 0, nameOffs[i]!);
      buf[off + 4] = (1 << 4) | 2; // STB_GLOBAL | STT_FUNC
      w16(buf, off + 6, 1);
      w64(buf, off + 8, s.vaddr);
      w64(buf, off + 16, s.size);
    }
    for (let i = 0; i < strtab.length; i++) buf[strtabOff + i] = strtab[i] as number;
    for (let i = 0; i < shstrtab.length; i++) buf[shstrOff + i] = shstrtab[i] as number;

    const writeSh = (idx: number, name: number, type: number, flags: number, addr: number, off: number, size: number, link: number, info: number, align: number, entsize: number): void => {
      const p = shdrOff + idx * 64;
      w32(buf, p + 0, name); w32(buf, p + 4, type); w64(buf, p + 8, flags);
      w64(buf, p + 16, addr); w64(buf, p + 24, off); w64(buf, p + 32, size);
      w32(buf, p + 40, link); w32(buf, p + 44, info); w64(buf, p + 48, align); w64(buf, p + 56, entsize);
    };
    writeSh(1, shText, 1, 6, 0x1000, codeOff, codeLen, 0, 0, 16, 0);
    writeSh(2, shSym, 2, 0, 0, symtabOff, symtabSize, 3, 1, 8, 24);
    writeSh(3, shStr, 3, 0, 0, strtabOff, strtab.length, 0, 0, 1, 0);
    writeSh(4, shShstr, 3, 0, 0, shstrOff, shstrtab.length, 0, 0, 1, 0);

    const elfPath = join(dir, "aliased-va.elf");
    const manPath = join(dir, "aliased-va.json");
    const noOut = join(dir, "aliased-va-no-out.elf");
    writeFileSync(elfPath, buf);

    // Check must scan sib_high at 0x2000 despite identical (fileOffset=0x1000, size=3) as sib_low at 0x1000
    const rChk = runCli(["native-patch-check", "--elf", elfPath, "--symbol", "fn_target", "--hex", X64_NEW_HEX]);
    assert.equal(rChk.status, 1);
    assert.equal((JSON.parse(rChk.stdout) as { code: string }).code, "target-tail-shared");

    // Apply must also refuse
    const newPadded = [0x48, 0x8d, 0x04, 0x77, 0xc3, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc];
    writeFileSync(
      manPath,
      JSON.stringify(
        makeHandWrittenCodeOnlyManifest({
          elfBytes: buf,
          target: "linux-x86_64",
          symbol: "fn_target",
          vaddr: 0x200a,
          fileOffset: 0x100a,
          origBytes: X64_ORIG,
          newBytesPadded: newPadded,
        }),
      ),
    );
    const rApp = runCli(["native-patch-apply", "--elf", elfPath, "--manifest", manPath, "--out", noOut]);
    assert.equal(rApp.status, 1);
    assert.equal((JSON.parse(rApp.stdout) as { code: string }).code, "target-tail-shared");
    assert.equal(existsSync(noOut), false);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("Native patch refuses when target file bytes are shared by another executable PT_LOAD mapping (direct or page-aliased)", () => {
  const buildTwoExecLoadElf = (opts: {
    seg1Vaddr: number;
    seg1FileOff: number;
    targetVaddr: number;
    targetFileOff: number;
  }): Uint8Array => {
    const codeOff = 0x1000;
    const codeLen = 0x20;
    const symtabOff = 0x3000;
    const syms: { name: string; vaddr: number; size: number }[] = [
      { name: "fn_target", vaddr: opts.targetVaddr, size: X64_ORIG.length },
    ];
    const strtab: number[] = [0];
    const nameOffs: number[] = [];
    for (const s of syms) {
      nameOffs.push(strtab.length);
      for (let i = 0; i < s.name.length; i++) strtab.push(s.name.charCodeAt(i));
      strtab.push(0);
    }
    const shstrtab: number[] = [0];
    const addSh = (s: string): number => {
      const o = shstrtab.length;
      for (let i = 0; i < s.length; i++) shstrtab.push(s.charCodeAt(i));
      shstrtab.push(0);
      return o;
    };
    const shText = addSh(".text");
    const shSym = addSh(".symtab");
    const shStr = addSh(".strtab");
    const shShstr = addSh(".shstrtab");

    const symtabSize = (1 + syms.length) * 24;
    const strtabOff = symtabOff + ((symtabSize + 15) & ~15);
    const shstrOff = strtabOff + ((strtab.length + 15) & ~15);
    const shdrOff = shstrOff + ((shstrtab.length + 15) & ~15);
    const shnum = 5;
    const buf = new Uint8Array(shdrOff + shnum * 64);

    // ELF64 header (ET_DYN PIE, EM_X86_64)
    buf[0] = 0x7f; buf[1] = 0x45; buf[2] = 0x4c; buf[3] = 0x46;
    buf[4] = 2; buf[5] = 1; buf[6] = 1;
    w16(buf, 16, 3);
    w16(buf, 18, 62);
    w32(buf, 20, 1);
    w64(buf, 24, 0x1000);
    w64(buf, 32, 64);
    w64(buf, 40, shdrOff);
    w16(buf, 52, 64);
    w16(buf, 54, 56);
    w16(buf, 56, 3); // 2 PT_LOAD RX + 1 PT_GNU_STACK RW
    w16(buf, 58, 64);
    w16(buf, 60, shnum);
    w16(buf, 62, 4);

    // PT_LOAD #0: va 0x1000 -> fileOffset 0x1000, size 0x20 (PF_R | PF_X)
    w32(buf, 64 + 0, 1); w32(buf, 64 + 4, 5);
    w64(buf, 64 + 8, codeOff); w64(buf, 64 + 16, 0x1000); w64(buf, 64 + 24, 0x1000);
    w64(buf, 64 + 32, codeLen); w64(buf, 64 + 40, codeLen); w64(buf, 64 + 48, 0x1000);
    // PT_LOAD #1: second executable mapping sharing direct or page-aligned file bytes
    w32(buf, 120 + 0, 1); w32(buf, 120 + 4, 5);
    w64(buf, 120 + 8, opts.seg1FileOff); w64(buf, 120 + 16, opts.seg1Vaddr); w64(buf, 120 + 24, opts.seg1Vaddr);
    w64(buf, 120 + 32, codeLen); w64(buf, 120 + 40, codeLen); w64(buf, 120 + 48, 0x1000);
    // PT_GNU_STACK RW
    w32(buf, 176 + 0, 0x6474e551); w32(buf, 176 + 4, 6); w64(buf, 176 + 48, 0x10);

    for (let i = 0; i < 0x200; i++) buf[codeOff + i] = 0x90;
    for (let i = 0; i < X64_ORIG.length; i++) buf[opts.targetFileOff + i] = X64_ORIG[i] as number;

    for (let i = 0; i < syms.length; i++) {
      const s = syms[i]!;
      const off = symtabOff + (i + 1) * 24;
      w32(buf, off + 0, nameOffs[i]!);
      buf[off + 4] = (1 << 4) | 2;
      w16(buf, off + 6, 1);
      w64(buf, off + 8, s.vaddr);
      w64(buf, off + 16, s.size);
    }
    for (let i = 0; i < strtab.length; i++) buf[strtabOff + i] = strtab[i] as number;
    for (let i = 0; i < shstrtab.length; i++) buf[shstrOff + i] = shstrtab[i] as number;

    const writeSh = (idx: number, name: number, type: number, flags: number, addr: number, off: number, size: number, link: number, info: number, align: number, entsize: number): void => {
      const p = shdrOff + idx * 64;
      w32(buf, p + 0, name); w32(buf, p + 4, type); w64(buf, p + 8, flags);
      w64(buf, p + 16, addr); w64(buf, p + 24, off); w64(buf, p + 32, size);
      w32(buf, p + 40, link); w32(buf, p + 44, info); w64(buf, p + 48, align); w64(buf, p + 56, entsize);
    };
    writeSh(1, shText, 1, 6, 0x1000, codeOff, codeLen, 0, 0, 16, 0);
    writeSh(2, shSym, 2, 0, 0, symtabOff, symtabSize, 3, 1, 8, 24);
    writeSh(3, shStr, 3, 0, 0, strtabOff, strtab.length, 0, 0, 1, 0);
    writeSh(4, shShstr, 3, 0, 0, shstrOff, shstrtab.length, 0, 0, 1, 0);
    return buf;
  };

  const newBytes = [0x48, 0x8d, 0x04, 0x77, 0xc3];
  const newPadded = [0x48, 0x8d, 0x04, 0x77, 0xc3, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc];

  // 1. Direct file-offset aliasing between two executable PT_LOAD segments
  const directElf = buildTwoExecLoadElf({
    seg1Vaddr: 0x2000,
    seg1FileOff: 0x1000,
    targetVaddr: 0x2000,
    targetFileOff: 0x1000,
  });
  const directChk = checkNativePatch(directElf, { symbol: "fn_target", replacementBytes: newBytes });
  assert.equal(directChk.ok, false, "checkNativePatch must refuse direct file-mapping alias across PT_LOAD segments");
  assert.equal(directChk.code, "splice-file-mapping-aliased");

  const directMan = makeHandWrittenCodeOnlyManifest({
    elfBytes: directElf,
    target: "linux-x86_64",
    symbol: "fn_target",
    vaddr: 0x2000,
    fileOffset: 0x1000,
    origBytes: X64_ORIG,
    newBytesPadded: newPadded,
  });
  const directApp = applyNativePatch(directElf, directMan);
  assert.equal(directApp.ok, false, "applyNativePatch must refuse direct file-mapping alias across PT_LOAD segments");
  assert.equal(directApp.code, "splice-file-mapping-aliased");

  // 2. Page-aligned file-offset aliasing between two executable PT_LOAD segments (same 4KB file page)
  const pageElf = buildTwoExecLoadElf({
    seg1Vaddr: 0x2100,
    seg1FileOff: 0x1100,
    targetVaddr: 0x1000,
    targetFileOff: 0x1000,
  });
  const pageChk = checkNativePatch(pageElf, { symbol: "fn_target", replacementBytes: newBytes });
  assert.equal(pageChk.ok, false, "checkNativePatch must refuse page-aliased executable PT_LOAD mapping");
  assert.equal(pageChk.code, "splice-file-mapping-aliased");

  const pageMan = makeHandWrittenCodeOnlyManifest({
    elfBytes: pageElf,
    target: "linux-x86_64",
    symbol: "fn_target",
    vaddr: 0x1000,
    fileOffset: 0x1000,
    origBytes: X64_ORIG,
    newBytesPadded: newPadded,
  });
  const pageApp = applyNativePatch(pageElf, pageMan);
  assert.equal(pageApp.ok, false, "applyNativePatch must refuse page-aliased executable PT_LOAD mapping");
  assert.equal(pageApp.code, "splice-file-mapping-aliased");
});

test("Native patch isolation detects incoming branches from unsymbolized executable regions (x86-64 and AArch64)", () => {
  // 1. x86-64: place unsymbolized executable code right after `fn_target` (no .symtab entry!)
  //    that jumps back into `fn_target` interior (`targetVa + 4`).
  const x64Base = buildSyntheticElf({
    machine: 62,
    symbols: [
      { name: "fn_target", bytes: X64_ORIG },
    ],
  });
  // `fn_target` is at va 0x1000..0x100b (fileOffset 0x1000..0x100b), .text/PT_LOAD has size >= 16.
  // Place `eb f5` (`jmp -11`, from va 0x100d -> next RIP 0x100f - 11 = 0x1004, inside [0x1000, 0x100b))
  // at unsymbolized offset 0x100d (after fn_target's 11 bytes, within the 16-byte RX PT_LOAD).
  const x64Unsym = new Uint8Array(x64Base);
  x64Unsym[0x100d] = 0xeb;
  x64Unsym[0x100e] = 0xf5; // -11 signed: 0x100f - 11 = 0x1004

  const newX64 = [0x48, 0x8d, 0x04, 0x77, 0xc3];
  const newX64Padded = [0x48, 0x8d, 0x04, 0x77, 0xc3, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc];

  const x64Chk = checkNativePatch(x64Unsym, { symbol: "fn_target", replacementBytes: newX64 });
  assert.equal(x64Chk.ok, false, "checkNativePatch must catch x86-64 branch from unsymbolized executable region");
  assert.equal(x64Chk.code, "target-tail-shared");

  const x64Man = makeHandWrittenCodeOnlyManifest({
    elfBytes: x64Unsym,
    target: "linux-x86_64",
    symbol: "fn_target",
    vaddr: 0x1000,
    fileOffset: 0x1000,
    origBytes: X64_ORIG,
    newBytesPadded: newX64Padded,
  });
  const x64App = applyNativePatch(x64Unsym, x64Man);
  assert.equal(x64App.ok, false, "applyNativePatch must catch x86-64 branch from unsymbolized executable region");
  assert.equal(x64App.code, "target-tail-shared");

  // 2. AArch64: place unsymbolized `b -8` (0x17fffffe) at 0x100c (after 12-byte fn_target at 0x1000..0x100c),
  //    branching to 0x100c - 8 = 0x1004 (inside fn_target (0x1000, 0x100c)).
  const arm64Base = buildSyntheticElf({
    machine: 183,
    symbols: [
      { name: "fn_target", bytes: ARM64_ORIG },
    ],
  });
  const arm64Unsym = new Uint8Array(arm64Base);
  // ARM64_ORIG is 12 bytes (0x1000..0x100c); PT_LOAD codeLen is max(12, 16) = 16 bytes (0x1000..0x1010).
  // Put `b -8` (`0x17fffffe` LE: fe ff ff 17) at unsymbolized offset 0x100c -> target = 0x1004!
  w32(arm64Unsym, 0x100c, 0x17fffffe);

  const arm64New = [0x00, 0x04, 0x00, 0x8b, 0xc0, 0x03, 0x5f, 0xd6]; // add x0, x0, x0, lsl #1; ret (8 B)
  const arm64Chk = checkNativePatch(arm64Unsym, { symbol: "fn_target", replacementBytes: arm64New });
  assert.equal(arm64Chk.ok, false, "checkNativePatch must catch AArch64 branch from unsymbolized executable region");
  assert.equal(arm64Chk.code, "target-tail-shared");
});

test("Native patch isolation catches x86-64 branches straddling a symbol boundary (gap -> symbol and symbol -> gap)", () => {
  const buildBoundaryStraddleElf = (
    rawExec: readonly number[],
    symbols: readonly { name: string; vaddr: number; size: number }[],
  ): Uint8Array => {
    const codeOff = 0x1000;
    const symtabOff = 0x2000;
    const strtab: number[] = [0];
    const nameOffs: number[] = [];
    for (let i = 0; i < symbols.length; i++) {
      nameOffs.push(strtab.length);
      const n = symbols[i]!.name;
      for (let j = 0; j < n.length; j++) strtab.push(n.charCodeAt(j));
      strtab.push(0);
    }
    const shstrtab: number[] = [0];
    const addSh = (s: string): number => {
      const o = shstrtab.length;
      for (let i = 0; i < s.length; i++) shstrtab.push(s.charCodeAt(i));
      shstrtab.push(0);
      return o;
    };
    const shText = addSh(".text");
    const shSym = addSh(".symtab");
    const shStr = addSh(".strtab");
    const shShstr = addSh(".shstrtab");
    const symtabSize = (1 + symbols.length) * 24;
    const strtabOff = symtabOff + ((symtabSize + 15) & ~15);
    const shstrOff = strtabOff + ((strtab.length + 15) & ~15);
    const shdrOff = shstrOff + ((shstrtab.length + 15) & ~15);
    const buf = new Uint8Array(shdrOff + 5 * 64);

    buf[0] = 0x7f; buf[1] = 0x45; buf[2] = 0x4c; buf[3] = 0x46;
    buf[4] = 2; buf[5] = 1; buf[6] = 1;
    w16(buf, 16, 3); w16(buf, 18, 62); w32(buf, 20, 1);
    w64(buf, 24, 0x1000); w64(buf, 32, 64); w64(buf, 40, shdrOff);
    w16(buf, 52, 64); w16(buf, 54, 56); w16(buf, 56, 2);
    w16(buf, 58, 64); w16(buf, 60, 5); w16(buf, 62, 4);

    // PT_LOAD #0 RX
    w32(buf, 64 + 0, 1); w32(buf, 64 + 4, 5);
    w64(buf, 64 + 8, codeOff); w64(buf, 64 + 16, 0x1000); w64(buf, 64 + 24, 0x1000);
    w64(buf, 64 + 32, rawExec.length); w64(buf, 64 + 40, rawExec.length); w64(buf, 64 + 48, 0x1000);
    // PT_GNU_STACK RW
    w32(buf, 120 + 0, 0x6474e551); w32(buf, 120 + 4, 6); w64(buf, 120 + 48, 0x10);

    for (let i = 0; i < rawExec.length; i++) buf[codeOff + i] = rawExec[i] as number;
    for (let i = 0; i < symbols.length; i++) {
      const s = symbols[i]!;
      const off = symtabOff + (i + 1) * 24;
      w32(buf, off + 0, nameOffs[i]!);
      buf[off + 4] = (1 << 4) | 2;
      w16(buf, off + 6, 1);
      w64(buf, off + 8, s.vaddr);
      w64(buf, off + 16, s.size);
    }
    for (let i = 0; i < strtab.length; i++) buf[strtabOff + i] = strtab[i] as number;
    for (let i = 0; i < shstrtab.length; i++) buf[shstrOff + i] = shstrtab[i] as number;
    const writeSh = (idx: number, name: number, type: number, flags: number, addr: number, off: number, size: number, link: number, info: number, align: number, entsize: number): void => {
      const p = shdrOff + idx * 64;
      w32(buf, p + 0, name); w32(buf, p + 4, type); w64(buf, p + 8, flags);
      w64(buf, p + 16, addr); w64(buf, p + 24, off); w64(buf, p + 32, size);
      w32(buf, p + 40, link); w32(buf, p + 44, info); w64(buf, p + 48, align); w64(buf, p + 56, entsize);
    };
    writeSh(1, shText, 1, 6, 0x1000, codeOff, rawExec.length, 0, 0, 16, 0);
    writeSh(2, shSym, 2, 0, 0, symtabOff, symtabSize, 3, 1, 8, 24);
    writeSh(3, shStr, 3, 0, 0, strtabOff, strtab.length, 0, 0, 1, 0);
    writeSh(4, shShstr, 3, 0, 0, shstrOff, shstrtab.length, 0, 0, 1, 0);
    return buf;
  };

  const newX64 = [0x48, 0x8d, 0x04, 0x77, 0xc3];
  const newX64Padded = [0x48, 0x8d, 0x04, 0x77, 0xc3, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc];

  // 1. Gap -> following symbol straddle (`e9 rel32` starts at 0x1000 in 1-byte gap [0x1000, 0x1001);
  //    its 4-byte displacement sits in sibling `fn_sib` at [0x1001, 0x1010) and jumps to 0x1014
  //    inside `fn_target` [0x1010, 0x101b): next RIP 0x1005 + 0x0f = 0x1014).
  const code1 = new Array<number>(0x20).fill(0x90);
  code1[0] = 0xe9; // jmp rel32 starting in gap [0x1000, 0x1001)
  code1[1] = 0x0f; code1[2] = 0x00; code1[3] = 0x00; code1[4] = 0x00; // inside fn_sib!
  for (let i = 0; i < X64_ORIG.length; i++) code1[0x10 + i] = X64_ORIG[i] as number;
  const elf1 = buildBoundaryStraddleElf(code1, [
    { name: "fn_sib", vaddr: 0x1001, size: 0x0f },
    { name: "fn_target", vaddr: 0x1010, size: X64_ORIG.length },
  ]);
  const chk1 = checkNativePatch(elf1, { symbol: "fn_target", replacementBytes: newX64 });
  assert.equal(chk1.ok, false, "checkNativePatch must catch gap->symbol straddling e9 rel32");
  assert.equal(chk1.code, "target-tail-shared");
  const app1 = applyNativePatch(elf1, makeHandWrittenCodeOnlyManifest({
    elfBytes: elf1,
    target: "linux-x86_64",
    symbol: "fn_target",
    vaddr: 0x1010,
    fileOffset: 0x1010,
    origBytes: X64_ORIG,
    newBytesPadded: newX64Padded,
  }));
  assert.equal(app1.ok, false, "applyNativePatch must catch gap->symbol straddling e9 rel32");
  assert.equal(app1.code, "target-tail-shared");

  // 2. Gap -> following symbol short jump straddle (`eb 12` split across 0x1000 | 0x1001 -> 0x1002 + 0x12 = 0x1014).
  const code2 = new Array<number>(0x20).fill(0x90);
  code2[0] = 0xeb; code2[1] = 0x12;
  for (let i = 0; i < X64_ORIG.length; i++) code2[0x10 + i] = X64_ORIG[i] as number;
  const elf2 = buildBoundaryStraddleElf(code2, [
    { name: "fn_sib", vaddr: 0x1001, size: 0x0f },
    { name: "fn_target", vaddr: 0x1010, size: X64_ORIG.length },
  ]);
  const chk2 = checkNativePatch(elf2, { symbol: "fn_target", replacementBytes: newX64 });
  assert.equal(chk2.ok, false, "checkNativePatch must catch gap->symbol straddling eb rel8");
  assert.equal(chk2.code, "target-tail-shared");

  // 3. Sibling symbol -> following gap straddle (`0f 84 rel32` starts at 0x1000 inside 2-byte
  //    `fn_sib` [0x1000, 0x1002); its 4-byte displacement sits in gap [0x1002, 0x1010) and jumps
  //    to 0x1006 + 0x0e = 0x1014 inside `fn_target` [0x1010, 0x101b)).
  const code3 = new Array<number>(0x20).fill(0x90);
  code3[0] = 0x0f; code3[1] = 0x84; // je rel32 inside fn_sib [0x1000, 0x1002)
  code3[2] = 0x0e; code3[3] = 0x00; code3[4] = 0x00; code3[5] = 0x00; // in gap!
  for (let i = 0; i < X64_ORIG.length; i++) code3[0x10 + i] = X64_ORIG[i] as number;
  const elf3 = buildBoundaryStraddleElf(code3, [
    { name: "fn_sib", vaddr: 0x1000, size: 2 },
    { name: "fn_target", vaddr: 0x1010, size: X64_ORIG.length },
  ]);
  const chk3 = checkNativePatch(elf3, { symbol: "fn_target", replacementBytes: newX64 });
  assert.equal(chk3.ok, false, "checkNativePatch must catch symbol->gap straddling 0f 84 rel32");
  assert.equal(chk3.code, "target-tail-shared");
  const app3 = applyNativePatch(elf3, makeHandWrittenCodeOnlyManifest({
    elfBytes: elf3,
    target: "linux-x86_64",
    symbol: "fn_target",
    vaddr: 0x1010,
    fileOffset: 0x1010,
    origBytes: X64_ORIG,
    newBytesPadded: newX64Padded,
  }));
  assert.equal(app3.ok, false, "applyNativePatch must catch symbol->gap straddling 0f 84 rel32");
  assert.equal(app3.code, "target-tail-shared");

  // 4. Straddling non-branch instruction hiding an interior short jump in its immediate:
  //    `fn_sib` [0x1000, 0x1003) contains `b8 eb 11` and bytes `00 00` sit at 0x1003..0x1005
  //    (`mov eax, 0x000011eb` straddles the boundary); byte offset 0x1001 holds `eb 11`
  //    (`jmp 0x1003 + 0x11 = 0x1014`, interior to `fn_target` [0x1010, 0x101b)). Both check
  //    and apply must still refuse with `target-tail-shared`!
  const code4 = new Array<number>(0x20).fill(0x90);
  code4[0] = 0xb8; // mov eax, imm32 (5 bytes straddling fn_sib size=3)
  code4[1] = 0xeb; code4[2] = 0x11; // hidden `jmp +0x11` at 0x1001 -> 0x1014 interior!
  code4[3] = 0x00; code4[4] = 0x00;
  for (let i = 0; i < X64_ORIG.length; i++) code4[0x10 + i] = X64_ORIG[i] as number;
  const elf4 = buildBoundaryStraddleElf(code4, [
    { name: "fn_sib", vaddr: 0x1000, size: 3 },
    { name: "fn_target", vaddr: 0x1010, size: X64_ORIG.length },
  ]);
  const chk4 = checkNativePatch(elf4, { symbol: "fn_target", replacementBytes: newX64 });
  assert.equal(chk4.ok, false, "checkNativePatch must catch embedded short jmp inside straddling immediate");
  assert.equal(chk4.code, "target-tail-shared");
  const app4 = applyNativePatch(elf4, makeHandWrittenCodeOnlyManifest({
    elfBytes: elf4,
    target: "linux-x86_64",
    symbol: "fn_target",
    vaddr: 0x1010,
    fileOffset: 0x1010,
    origBytes: X64_ORIG,
    newBytesPadded: newX64Padded,
  }));
  assert.equal(app4.ok, false, "applyNativePatch must catch embedded short jmp inside straddling immediate");
  assert.equal(app4.code, "target-tail-shared");

  // 5. Positive control: straddling `e9 rel32` targets `fn_target` ENTRY (0x1005 + 0x0b = 0x1010) -> PASSES!
  const code5 = new Array<number>(0x20).fill(0x90);
  code5[0] = 0xe9;
  code5[1] = 0x0b; code5[2] = 0x00; code5[3] = 0x00; code5[4] = 0x00;
  for (let i = 0; i < X64_ORIG.length; i++) code5[0x10 + i] = X64_ORIG[i] as number;
  const elf5 = buildBoundaryStraddleElf(code5, [
    { name: "fn_sib", vaddr: 0x1001, size: 0x0f },
    { name: "fn_target", vaddr: 0x1010, size: X64_ORIG.length },
  ]);
  const chk5 = checkNativePatch(elf5, { symbol: "fn_target", replacementBytes: newX64 });
  assert.equal(chk5.ok, true, chk5.ok ? "" : chk5.message);
});

test("Isolation hardening (b): partially stripped PIE unsymbolized caller branching into target interior refused (x86-64 & AArch64)", () => {
  const dir = fresh();
  try {
    const buildPartiallyStripped = (machine: 62 | 183, rawExecCode: readonly number[], targetOffInExec: number, targetLen: number): Uint8Array => {
      const codeOff = 0x1000;
      const symtabOff = 0x2000;
      const strtab: number[] = [0];
      const nameOff = strtab.length;
      for (const ch of "fn_target") strtab.push(ch.charCodeAt(0));
      strtab.push(0);
      const shstrtab: number[] = [0];
      const addSh = (s: string): number => {
        const o = shstrtab.length;
        for (let i = 0; i < s.length; i++) shstrtab.push(s.charCodeAt(i));
        shstrtab.push(0);
        return o;
      };
      const shText = addSh(".text");
      const shSym = addSh(".symtab");
      const shStr = addSh(".strtab");
      const shShstr = addSh(".shstrtab");
      const symtabSize = 2 * 24;
      const strtabOff = symtabOff + 64;
      const shstrOff = strtabOff + ((strtab.length + 15) & ~15);
      const shdrOff = shstrOff + ((shstrtab.length + 15) & ~15);
      const buf = new Uint8Array(shdrOff + 5 * 64);

      buf[0] = 0x7f; buf[1] = 0x45; buf[2] = 0x4c; buf[3] = 0x46;
      buf[4] = 2; buf[5] = 1; buf[6] = 1;
      w16(buf, 16, 3); w16(buf, 18, machine); w32(buf, 20, 1);
      w64(buf, 24, 0x1000); w64(buf, 32, 64); w64(buf, 40, shdrOff);
      w16(buf, 52, 64); w16(buf, 54, 56); w16(buf, 56, 2);
      w16(buf, 58, 64); w16(buf, 60, 5); w16(buf, 62, 4);

      w32(buf, 64 + 0, 1); w32(buf, 64 + 4, 5);
      w64(buf, 64 + 8, codeOff); w64(buf, 64 + 16, 0x1000); w64(buf, 64 + 24, 0x1000);
      w64(buf, 64 + 32, rawExecCode.length); w64(buf, 64 + 40, rawExecCode.length); w64(buf, 64 + 48, 0x1000);
      w32(buf, 120 + 0, 0x6474e551); w32(buf, 120 + 4, 6); w64(buf, 120 + 48, 0x10);

      for (let i = 0; i < rawExecCode.length; i++) buf[codeOff + i] = rawExecCode[i] as number;

      // ONLY fn_target is symbolized — the caller at 0x1000 has NO symbol!
      const sOff = symtabOff + 24;
      w32(buf, sOff + 0, nameOff);
      buf[sOff + 4] = (1 << 4) | 2;
      w16(buf, sOff + 6, 1);
      w64(buf, sOff + 8, 0x1000 + targetOffInExec);
      w64(buf, sOff + 16, targetLen);

      for (let i = 0; i < strtab.length; i++) buf[strtabOff + i] = strtab[i] as number;
      for (let i = 0; i < shstrtab.length; i++) buf[shstrOff + i] = shstrtab[i] as number;
      const writeSh = (idx: number, name: number, type: number, flags: number, addr: number, off: number, size: number, link: number, info: number, align: number, entsize: number): void => {
        const p = shdrOff + idx * 64;
        w32(buf, p + 0, name); w32(buf, p + 4, type); w64(buf, p + 8, flags);
        w64(buf, p + 16, addr); w64(buf, p + 24, off); w64(buf, p + 32, size);
        w32(buf, p + 40, link); w32(buf, p + 44, info); w64(buf, p + 48, align); w64(buf, p + 56, entsize);
      };
      writeSh(1, shText, 1, 6, 0x1000, codeOff, rawExecCode.length, 0, 0, 16, 0);
      writeSh(2, shSym, 2, 0, 0, symtabOff, symtabSize, 3, 1, 8, 24);
      writeSh(3, shStr, 3, 0, 0, strtabOff, strtab.length, 0, 0, 1, 0);
      writeSh(4, shShstr, 3, 0, 0, shstrOff, shstrtab.length, 0, 0, 1, 0);
      return buf;
    };

    const noOut = join(dir, "unsym-no-out.elf");

    // 1. x86-64: unsymbolized code at 0x1000 (`ud2; jmp +0x10` -> lands at 0x1014 inside fn_target [0x1010, 0x101b))
    const x64BadCode = new Array<number>(0x20).fill(0x90);
    x64BadCode[0] = 0x0f; x64BadCode[1] = 0x0b; // ud2 (unsupported by leaf decoder)
    x64BadCode[2] = 0xeb; x64BadCode[3] = 0x10; // jmp 0x1004 + 0x10 = 0x1014 (interior!)
    for (let i = 0; i < X64_ORIG.length; i++) x64BadCode[0x10 + i] = X64_ORIG[i] as number;
    const x64BadElf = buildPartiallyStripped(62, x64BadCode, 0x10, X64_ORIG.length);
    const x64BadPath = join(dir, "x64-unsym-bad.elf");
    const x64BadMan = join(dir, "x64-unsym-bad.json");
    writeFileSync(x64BadPath, x64BadElf);

    const rX64Chk = runCli(["native-patch-check", "--elf", x64BadPath, "--symbol", "fn_target", "--hex", X64_NEW_HEX]);
    assert.equal(rX64Chk.status, 1);
    assert.equal((JSON.parse(rX64Chk.stdout) as { code: string }).code, "target-tail-shared");

    const newPadded = [0x48, 0x8d, 0x04, 0x77, 0xc3, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc];
    writeFileSync(
      x64BadMan,
      JSON.stringify(
        makeHandWrittenCodeOnlyManifest({
          elfBytes: x64BadElf,
          target: "linux-x86_64",
          symbol: "fn_target",
          vaddr: 0x1010,
          fileOffset: 0x1010,
          origBytes: X64_ORIG,
          newBytesPadded: newPadded,
        }),
      ),
    );
    const rX64App = runCli(["native-patch-apply", "--elf", x64BadPath, "--manifest", x64BadMan, "--out", noOut]);
    assert.equal(rX64App.status, 1);
    assert.equal((JSON.parse(rX64App.stdout) as { code: string }).code, "target-tail-shared");
    assert.equal(existsSync(noOut), false);

    // 2. Positive x86-64 control: unsymbolized caller jumps to ENTRY 0x1010 (`eb 0e` at 0x1000 -> 0x1010) -> PASSES!
    const x64GoodCode = new Array<number>(0x20).fill(0x90);
    x64GoodCode[0] = 0xeb; x64GoodCode[1] = 0x0e; // jmp 0x1002 + 0x0e = 0x1010 (entry, NOT interior!)
    for (let i = 0; i < X64_ORIG.length; i++) x64GoodCode[0x10 + i] = X64_ORIG[i] as number;
    const x64GoodElf = buildPartiallyStripped(62, x64GoodCode, 0x10, X64_ORIG.length);
    const x64GoodPath = join(dir, "x64-unsym-good.elf");
    writeFileSync(x64GoodPath, x64GoodElf);
    const rX64Good = runCli(["native-patch-check", "--elf", x64GoodPath, "--symbol", "fn_target", "--hex", X64_NEW_HEX]);
    assert.equal(rX64Good.status, 0, rX64Good.stdout + rX64Good.stderr);

    // 3. AArch64: unsymbolized code at 0x1000 (`b +0x14` = 0x14000005 -> lands at 0x1014 inside [0x1010, 0x101c))
    const armBadCode = new Array<number>(0x20).fill(0);
    // 0x1000: b +20 (0x14000005 -> 0x1014 interior!)
    armBadCode[0] = 0x05; armBadCode[1] = 0x00; armBadCode[2] = 0x00; armBadCode[3] = 0x14;
    // 0x1004..0x1010: NOP (1f 20 03 d5)
    for (let o = 4; o < 0x10; o += 4) {
      armBadCode[o] = 0x1f; armBadCode[o + 1] = 0x20; armBadCode[o + 2] = 0x03; armBadCode[o + 3] = 0xd5;
    }
    for (let i = 0; i < ARM64_ORIG.length; i++) armBadCode[0x10 + i] = ARM64_ORIG[i] as number;
    const armBadElf = buildPartiallyStripped(183, armBadCode, 0x10, ARM64_ORIG.length);
    const armBadPath = join(dir, "arm-unsym-bad.elf");
    writeFileSync(armBadPath, armBadElf);
    const rArmChk = runCli(["native-patch-check", "--elf", armBadPath, "--symbol", "fn_target", "--hex", ARM64_NEW_HEX]);
    assert.equal(rArmChk.status, 1);
    assert.equal((JSON.parse(rArmChk.stdout) as { code: string }).code, "target-tail-shared");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("Isolation hardening DoS regression: 4,000 early symbol aliases + 500 executable PT_LOAD segments stay linear O(spans + segments)", () => {
  // Craft a valid PIE with 4,000 sized symbol aliases at va 0x10000 and 500 distinct tiny
  // executable PT_LOAD segments at 0x20000..0x20000 + 500 * 0x1000, with `fn_target` at
  // the last segment. Old nested loop did 4,000 * 500 = 2,000,000 scans; merged two-pointer
  // sweep collapses the 4,000 aliases into 1 merged span and sweeps once in O(spans + segments).
  const numAliases = 4000;
  const numExtraSegs = 500;
  const totalPhdrs = 1 + numExtraSegs + 1; // PT_LOAD #0 + 500 extra PT_LOAD + PT_GNU_STACK
  const phdrOff = 64;
  const phdrBytes = totalPhdrs * 56;
  const codeBaseOff = (phdrOff + phdrBytes + 0xfff) & ~0xfff;
  const seg0Size = 0x20;
  const extraCodeSize = numExtraSegs * 0x1000;
  const totalCodeBytes = 0x1000 + extraCodeSize;
  const symtabOff = (codeBaseOff + totalCodeBytes + 0xfff) & ~0xfff;

  const strtab: number[] = [0];
  const addStr = (s: string): number => {
    const o = strtab.length;
    for (let i = 0; i < s.length; i++) strtab.push(s.charCodeAt(i));
    strtab.push(0);
    return o;
  };
  const targetNameOff = addStr("fn_target");
  const aliasNameOff = addStr("early_alias");

  const shstrtab: number[] = [0];
  const addSh = (s: string): number => {
    const o = shstrtab.length;
    for (let i = 0; i < s.length; i++) shstrtab.push(s.charCodeAt(i));
    shstrtab.push(0);
    return o;
  };
  const shText = addSh(".text");
  const shSym = addSh(".symtab");
  const shStr = addSh(".strtab");
  const shShstr = addSh(".shstrtab");

  const symCount = 1 + numAliases + 1;
  const symtabSize = symCount * 24;
  const strtabOff = symtabOff + ((symtabSize + 15) & ~15);
  const shstrOff = strtabOff + ((strtab.length + 15) & ~15);
  const shdrOff = shstrOff + ((shstrtab.length + 15) & ~15);
  const buf = new Uint8Array(shdrOff + 5 * 64);

  buf[0] = 0x7f; buf[1] = 0x45; buf[2] = 0x4c; buf[3] = 0x46;
  buf[4] = 2; buf[5] = 1; buf[6] = 1;
  w16(buf, 16, 3); w16(buf, 18, 62); w32(buf, 20, 1);
  w64(buf, 24, 0x10000); w64(buf, 32, phdrOff); w64(buf, 40, shdrOff);
  w16(buf, 52, 64); w16(buf, 54, 56); w16(buf, 56, totalPhdrs);
  w16(buf, 58, 64); w16(buf, 60, 5); w16(buf, 62, 4);

  // PT_LOAD #0 at va 0x10000 (holds 4,000 early symbol aliases)
  w32(buf, phdrOff + 0, 1); w32(buf, phdrOff + 4, 5);
  w64(buf, phdrOff + 8, codeBaseOff); w64(buf, phdrOff + 16, 0x10000); w64(buf, phdrOff + 24, 0x10000);
  w64(buf, phdrOff + 32, seg0Size); w64(buf, phdrOff + 40, seg0Size); w64(buf, phdrOff + 48, 0x1000);
  buf[codeBaseOff] = 0xc3;

  // 500 distinct non-overlapping tiny executable PT_LOAD segments at 0x20000 + i * 0x1000
  let lastSegVa = 0;
  let lastSegOff = 0;
  for (let i = 0; i < numExtraSegs; i++) {
    const p = phdrOff + (1 + i) * 56;
    const va = 0x20000 + i * 0x1000;
    const foff = codeBaseOff + 0x1000 + i * 0x1000;
    w32(buf, p + 0, 1); w32(buf, p + 4, 5);
    w64(buf, p + 8, foff); w64(buf, p + 16, va); w64(buf, p + 24, va);
    w64(buf, p + 32, 0x20); w64(buf, p + 40, 0x20); w64(buf, p + 48, 0x1000);
    for (let k = 0; k < 0x20; k++) buf[foff + k] = 0x90;
    buf[foff + 0x1f] = 0xc3;
    lastSegVa = va;
    lastSegOff = foff;
  }
  for (let k = 0; k < X64_ORIG.length; k++) buf[lastSegOff + k] = X64_ORIG[k] as number;

  // PT_GNU_STACK RW
  const stackPh = phdrOff + (1 + numExtraSegs) * 56;
  w32(buf, stackPh + 0, 0x6474e551); w32(buf, stackPh + 4, 6); w64(buf, stackPh + 48, 0x10);

  // 4,000 sized aliases at 0x10000 + fn_target at lastSegVa
  for (let i = 0; i < numAliases; i++) {
    const off = symtabOff + (1 + i) * 24;
    w32(buf, off + 0, aliasNameOff);
    buf[off + 4] = (1 << 4) | 2;
    w16(buf, off + 6, 1);
    w64(buf, off + 8, 0x10000);
    w64(buf, off + 16, 1);
  }
  const tgtSymOff = symtabOff + (1 + numAliases) * 24;
  w32(buf, tgtSymOff + 0, targetNameOff);
  buf[tgtSymOff + 4] = (1 << 4) | 2;
  w16(buf, tgtSymOff + 6, 1);
  w64(buf, tgtSymOff + 8, lastSegVa);
  w64(buf, tgtSymOff + 16, X64_ORIG.length);

  for (let i = 0; i < strtab.length; i++) buf[strtabOff + i] = strtab[i] as number;
  for (let i = 0; i < shstrtab.length; i++) buf[shstrOff + i] = shstrtab[i] as number;

  const writeSh = (idx: number, name: number, type: number, flags: number, addr: number, off: number, size: number, link: number, info: number, align: number, entsize: number): void => {
    const p = shdrOff + idx * 64;
    w32(buf, p + 0, name); w32(buf, p + 4, type); w64(buf, p + 8, flags);
    w64(buf, p + 16, addr); w64(buf, p + 24, off); w64(buf, p + 32, size);
    w32(buf, p + 40, link); w32(buf, p + 44, info); w64(buf, p + 48, align); w64(buf, p + 56, entsize);
  };
  writeSh(1, shText, 1, 6, 0x10000, codeBaseOff, totalCodeBytes, 0, 0, 16, 0);
  writeSh(2, shSym, 2, 0, 0, symtabOff, symtabSize, 3, 1, 8, 24);
  writeSh(3, shStr, 3, 0, 0, strtabOff, strtab.length, 0, 0, 1, 0);
  writeSh(4, shShstr, 3, 0, 0, shstrOff, shstrtab.length, 0, 0, 1, 0);

  const t0 = performance.now();
  const res = checkNativePatch(buf, {
    symbol: "fn_target",
    replacementBytes: [0x48, 0x8d, 0x04, 0x77, 0xc3],
  });
  const elapsedMs = performance.now() - t0;
  assert.equal(res.ok, true, res.ok ? "" : res.message);
  assert.ok(elapsedMs < 1500, `expected O(spans + segments) sweep < 1500 ms, took ${elapsedMs.toFixed(1)} ms`);
});
