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
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";

import {
  NATIVE_PATCH_CHECK_SCHEMA,
  NATIVE_PATCH_MANIFEST_SCHEMA,
  NATIVE_PATCH_RECEIPT_SCHEMA,
  parseNativePatchManifestJson,
  type NativePatchManifest,
} from "../../src/foreign/native-patch-manifest.ts";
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
    // PT_LOAD #1: R .eh_frame
    w32(buf, phPos + 0, 1); // PT_LOAD
    w32(buf, phPos + 4, 4); // PF_R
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
    // 1. Non-PIE ET_EXEC refused
    const execPath = join(dir, "exec.elf");
    writeFileSync(execPath, buildSyntheticElf({ machine: 62, elfType: 2, symbols: [{ name: "fn", bytes: X64_ORIG }] }));
    const rExec = runCli(["native-patch-check", "--elf", execPath, "--symbol", "fn", "--hex", X64_NEW_HEX]);
    assert.equal(rExec.status, 1);
    assert.equal((JSON.parse(rExec.stdout) as { code: string }).code, "elf-non-pie-unsupported");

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
