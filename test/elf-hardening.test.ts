/**
 * Toolchain-free positive and negative tests for `verifyElfHardening` and
 * `zero verify-elf --layout hardening [--max-image-bytes N]` on dynamically linked
 * and oversized (> 1 MiB) ELF64 PIE binaries.
 */
import assert from "node:assert/strict";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";

import { MAX_IMAGE_BYTES, verifyElfHardening, type ElfVerifyResult } from "../src/verify/elf.ts";
import { runCli } from "./harness.ts";

function w16(buf: Uint8Array, off: number, val: number): void {
  buf[off] = val & 0xff;
  buf[off + 1] = (val >>> 8) & 0xff;
}

function w32(buf: Uint8Array, off: number, val: number): void {
  buf[off] = val & 0xff;
  buf[off + 1] = (val >>> 8) & 0xff;
  buf[off + 2] = (val >>> 16) & 0xff;
  buf[off + 3] = (val >>> 24) & 0xff;
}

function w64(buf: Uint8Array, off: number, val: number): void {
  const lo = val >>> 0;
  const hi = Math.floor(val / 4294967296) >>> 0;
  w32(buf, off, lo);
  w32(buf, off + 4, hi);
}

/**
 * Builds a synthetic x86-64 ELF64 PIE (`ET_DYN`) carrying PT_INTERP, PT_DYNAMIC (DT_BIND_NOW),
 * PT_GNU_RELRO, PT_TLS, PT_GNU_STACK, PT_GNU_PROPERTY (IBT + SHSTK), and multiple PT_LOAD segments.
 */
function buildDynamicPieElf(opts: {
  totalSize?: number;
  includeStack?: boolean;
  execStack?: boolean;
  wxSegment?: boolean;
  guardGap?: boolean;
  includeCet?: boolean;
  entryEndbr64?: boolean;
  bindNow?: boolean;
} = {}): Uint8Array {
  const totalSize = opts.totalSize ?? 0x6000;
  const includeStack = opts.includeStack ?? true;
  const execStack = opts.execStack ?? false;
  const wxSegment = opts.wxSegment ?? false;
  const guardGap = opts.guardGap ?? true;
  const includeCet = opts.includeCet ?? true;
  const entryEndbr64 = opts.entryEndbr64 ?? true;
  const bindNow = opts.bindNow ?? true;

  const buf = new Uint8Array(totalSize);

  const textOff = 0x2000;
  const textVa = guardGap ? 0x2000 : 0x1000;
  const dataOff = 0x4000;
  const dataVa = guardGap ? 0x4000 : 0x2000;

  // Write interp string in rodata page (offset 0x400).
  const interp = "/lib64/ld-linux-x86-64.so.2\0";
  const interpOff = 0x400;
  for (let i = 0; i < interp.length; i++) buf[interpOff + i] = interp.charCodeAt(i);

  // Write GNU property note at offset 0x480 (32 bytes, 8-byte aligned).
  const propOff = 0x480;
  const propSize = 32;
  w32(buf, propOff + 0, 4); // namesz = 4 ("GNU\0")
  w32(buf, propOff + 4, 16); // descsz = 16
  w32(buf, propOff + 8, 5); // NT_GNU_PROPERTY_TYPE_0
  buf[propOff + 12] = 0x47;
  buf[propOff + 13] = 0x4e;
  buf[propOff + 14] = 0x55;
  buf[propOff + 15] = 0x00;
  w32(buf, propOff + 16, 0xc0000002); // GNU_PROPERTY_X86_FEATURE_1_AND
  w32(buf, propOff + 20, 4);
  w32(buf, propOff + 24, 3); // IBT | SHSTK

  // Write entry code at textOff: endbr64 (optional) + xor eax, eax; ret
  let cpos = textOff;
  if (entryEndbr64) {
    buf[cpos++] = 0xf3;
    buf[cpos++] = 0x0f;
    buf[cpos++] = 0x1e;
    buf[cpos++] = 0xfa;
  }
  buf[cpos++] = 0x31;
  buf[cpos++] = 0xc0;
  buf[cpos++] = 0xc3;

  // Write PT_DYNAMIC entries at dataOff.
  if (bindNow) {
    w64(buf, dataOff, 24); // DT_BIND_NOW
    w64(buf, dataOff + 8, 0);
    w64(buf, dataOff + 16, 0); // DT_NULL
    w64(buf, dataOff + 24, 0);
  } else {
    w64(buf, dataOff, 0); // DT_NULL
    w64(buf, dataOff + 8, 0);
  }

  type Phdr = { type: number; flags: number; off: number; va: number; filesz: number; memsz: number; align: number };
  const phdrs: Phdr[] = [
    // PT_LOAD 0: RO headers + interp + property note
    { type: 1, flags: 4, off: 0, va: 0, filesz: 0x1000, memsz: 0x1000, align: 0x1000 },
    // PT_LOAD 1: RX text (or W+X for negative test)
    { type: 1, flags: wxSegment ? 7 : 5, off: textOff, va: textVa, filesz: 0x1000, memsz: 0x1000, align: 0x1000 },
    // PT_LOAD 2: RW data (+ tail of large file)
    { type: 1, flags: 6, off: dataOff, va: dataVa, filesz: totalSize - dataOff, memsz: totalSize - dataOff, align: 0x1000 },
    // PT_INTERP
    { type: 3, flags: 4, off: interpOff, va: interpOff, filesz: interp.length, memsz: interp.length, align: 1 },
    // PT_DYNAMIC
    { type: 2, flags: 6, off: dataOff, va: dataVa, filesz: 32, memsz: 32, align: 8 },
    // PT_TLS
    { type: 7, flags: 4, off: dataOff, va: dataVa, filesz: 0, memsz: 16, align: 8 },
    // PT_GNU_RELRO
    { type: 0x6474e552, flags: 4, off: dataOff, va: dataVa, filesz: 0x1000, memsz: 0x1000, align: 1 },
  ];
  if (includeStack) {
    phdrs.push({ type: 0x6474e551, flags: execStack ? 7 : 6, off: 0, va: 0, filesz: 0, memsz: 0, align: 16 });
  }
  if (includeCet) {
    phdrs.push({ type: 0x6474e553, flags: 4, off: propOff, va: propOff, filesz: propSize, memsz: propSize, align: 8 });
  }

  // ELF64 header
  buf[0] = 0x7f;
  buf[1] = 0x45;
  buf[2] = 0x4c;
  buf[3] = 0x46;
  buf[4] = 2; // ELFCLASS64
  buf[5] = 1; // ELFDATA2LSB
  buf[6] = 1; // EV_CURRENT
  w16(buf, 16, 3); // ET_DYN
  w16(buf, 18, 62); // EM_X86_64
  w32(buf, 20, 1);
  w64(buf, 24, textVa); // e_entry
  w64(buf, 32, 64); // e_phoff
  w16(buf, 52, 64); // e_ehsize
  w16(buf, 54, 56); // e_phentsize
  w16(buf, 56, phdrs.length);

  for (let i = 0; i < phdrs.length; i++) {
    const p = phdrs[i]!;
    const at = 64 + i * 56;
    w32(buf, at + 0, p.type);
    w32(buf, at + 4, p.flags);
    w64(buf, at + 8, p.off);
    w64(buf, at + 16, p.va);
    w64(buf, at + 24, p.va);
    w64(buf, at + 32, p.filesz);
    w64(buf, at + 40, p.memsz);
    w64(buf, at + 48, p.align);
  }
  return buf;
}

test("verifyElfHardening audits dynamic PIE > 1 MiB and enforces nx_stack, wx, guard_gaps, and CET fail-closed", () => {
  // Positive: > 1 MiB dynamically linked PIE with full hardening passes.
  const largeGood = buildDynamicPieElf({ totalSize: MAX_IMAGE_BYTES + 0x40000 });
  const ok = verifyElfHardening(largeGood, { cet: "required", requireGuardGaps: true });
  assert.equal(ok.ok, true, ok.message);
  assert.equal(ok.code, "verified");
  assert.equal(ok.whole_image_verified, false);
  assert.equal(ok.elf.hardening.nx_stack, true);
  assert.equal(ok.elf.hardening.wx, true);
  assert.equal(ok.elf.hardening.guard_gaps, true);
  assert.equal(ok.elf.hardening.cet_ibt, true);
  assert.equal(ok.elf.hardening.cet_shstk, true);
  assert.equal(ok.elf.hardening.cet_marker_present, true);
  assert.equal(ok.elf.hardening.entry_endbr64, true);
  assert.equal(ok.elf.hardening.pie, true);
  assert.equal(ok.elf.hardening.relro, "full");
  assert.equal(ok.elf.hardening.has_interp, true);
  assert.equal(ok.elf.hardening.interp, "/lib64/ld-linux-x86-64.so.2");
  assert.equal(ok.elf.hardening.has_dynamic, true);
  assert.equal(ok.elf.hardening.has_tls, true);

  // Partial RELRO when DT_BIND_NOW is absent.
  const partial = verifyElfHardening(buildDynamicPieElf({ bindNow: false }));
  assert.equal(partial.ok, true);
  assert.equal(partial.elf.hardening.relro, "partial");

  // Negative 1: missing PT_GNU_STACK fails closed with elf-stack.
  const noStack = verifyElfHardening(buildDynamicPieElf({ includeStack: false }));
  assert.equal(noStack.ok, false);
  assert.equal(noStack.code, "elf-stack");

  // Negative 2: executable PT_GNU_STACK fails closed with elf-stack.
  const execStack = verifyElfHardening(buildDynamicPieElf({ execStack: true }));
  assert.equal(execStack.ok, false);
  assert.equal(execStack.code, "elf-stack");

  // Negative 3: W+X PT_LOAD fails closed with elf-wx.
  const wx = verifyElfHardening(buildDynamicPieElf({ wxSegment: true }));
  assert.equal(wx.ok, false);
  assert.equal(wx.code, "elf-wx");

  // Negative 4: missing guard gap fails closed under requireGuardGaps.
  const noGap = verifyElfHardening(buildDynamicPieElf({ guardGap: false }), { requireGuardGaps: true });
  assert.equal(noGap.ok, false);
  assert.equal(noGap.code, "elf-guard-gap");

  // Negative 5: missing CET marker or entry endbr64 fails closed under cet: "required".
  const noCet = verifyElfHardening(buildDynamicPieElf({ includeCet: false }), { cet: "required" });
  assert.equal(noCet.ok, false);
  assert.equal(noCet.code, "elf-cet");
  const noEndbr = verifyElfHardening(buildDynamicPieElf({ entryEndbr64: false }), { cet: "required" });
  assert.equal(noEndbr.ok, false);
  assert.equal(noEndbr.code, "elf-cet");
});

test("CLI: zero verify-elf --layout hardening audits dynamic >1 MiB PIE while default layout stays fail-closed", () => {
  const dir = mkdtempSync(join(tmpdir(), "zerolang-elf-hardening-"));
  try {
    const elfPath = join(dir, "dyn_large.elf");
    writeFileSync(elfPath, buildDynamicPieElf({ totalSize: MAX_IMAGE_BYTES + 0x20000 }));

    // Default layout still refuses > 1 MiB image with elf-layout.
    const defRes = runCli(["verify-elf", "--elf", elfPath]);
    assert.equal(defRes.status, 1);
    assert.equal((JSON.parse(defRes.stdout) as ElfVerifyResult).code, "elf-layout");

    // Small dynamic PIE still refuses under default layout with elf-interpreter.
    const smallPath = join(dir, "dyn_small.elf");
    writeFileSync(smallPath, buildDynamicPieElf({ totalSize: 0x6000 }));
    const defSmall = runCli(["verify-elf", "--elf", smallPath]);
    assert.equal(defSmall.status, 1);
    assert.equal((JSON.parse(defSmall.stdout) as ElfVerifyResult).code, "elf-interpreter");

    // --layout hardening succeeds on >1 MiB dynamic PIE and reports all hardening fields.
    const hardRes = runCli(["verify-elf", "--elf", elfPath, "--layout", "hardening", "--cet", "required", "--require-guard-gaps"]);
    assert.equal(hardRes.status, 0, hardRes.stderr + hardRes.stdout);
    const report = JSON.parse(hardRes.stdout) as ElfVerifyResult;
    assert.equal(report.ok, true);
    assert.equal(report.whole_image_verified, false);
    assert.equal(report.elf.hardening.nx_stack, true);
    assert.equal(report.elf.hardening.wx, true);
    assert.equal(report.elf.hardening.cet_marker_present, true);

    // --max-image-bytes enforces tighter user cap cleanly.
    const tightCap = runCli([
      "verify-elf",
      "--elf", elfPath,
      "--layout", "hardening",
      "--max-image-bytes", String(MAX_IMAGE_BYTES),
    ]);
    assert.equal(tightCap.status, 1);
    assert.equal((JSON.parse(tightCap.stdout) as ElfVerifyResult).code, "elf-layout");

    // Invalid flag combinations fail closed with exit 2.
    assert.equal(runCli(["verify-elf", "--elf", smallPath, "--max-image-bytes", "2097152"]).status, 2);
    assert.equal(runCli(["verify-elf", "--elf", smallPath, "--layout", "hardening", "--max-image-bytes", "100"]).status, 2);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
