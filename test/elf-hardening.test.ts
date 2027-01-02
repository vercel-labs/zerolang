/**
 * Toolchain-free positive and negative tests for `verifyElfHardening` and
 * `zero verify-elf --layout hardening [--max-image-bytes N]` on dynamically linked
 * and oversized (> 1 MiB) ELF64 PIE binaries.
 */
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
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
  execMemszExtra?: number;
  pageOverlapExec?: boolean;
  subPageRelro?: boolean;
  pltSlotOutsideRelro?: boolean;
  guardGap?: boolean;
  includeCet?: boolean;
  entryEndbr64?: boolean;
  bindNow?: boolean;
  omitDynNull?: boolean;
} = {}): Uint8Array {
  const totalSize = opts.totalSize ?? 0x6000;
  const includeStack = opts.includeStack ?? true;
  const execStack = opts.execStack ?? false;
  const wxSegment = opts.wxSegment ?? false;
  const execMemszExtra = opts.execMemszExtra ?? 0;
  const pageOverlapExec = opts.pageOverlapExec ?? false;
  const subPageRelro = opts.subPageRelro ?? false;
  const pltSlotOutsideRelro = opts.pltSlotOutsideRelro ?? false;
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
  let dynSize = 32;
  if (pltSlotOutsideRelro) {
    // Write a 24-byte DT_JMPREL Elf64_Rela entry at rodata offset 0x500 pointing to a writable PLT slot OUTSIDE RELRO (dataVa + 0x1008).
    const jmprelOff = 0x500;
    w64(buf, jmprelOff + 0, dataVa + 0x1008); // r_offset past effRelroEnd (dataVa + 0x1000)
    w64(buf, jmprelOff + 8, 7); // R_X86_64_JUMP_SLOT
    w64(buf, jmprelOff + 16, 0);
    // DT_PLTGOT sits INSIDE RELRO (dataVa + 0x100), BIND_NOW is set, yet PLT slot at dataVa + 0x1008 remains writable!
    let dp = dataOff;
    w64(buf, dp, 3); w64(buf, dp + 8, dataVa + 0x100); dp += 16; // DT_PLTGOT
    w64(buf, dp, 23); w64(buf, dp + 8, jmprelOff); dp += 16; // DT_JMPREL
    w64(buf, dp, 2); w64(buf, dp + 8, 24); dp += 16; // DT_PLTRELSZ
    w64(buf, dp, 20); w64(buf, dp + 8, 7); dp += 16; // DT_PLTREL = DT_RELA
    w64(buf, dp, 24); w64(buf, dp + 8, 0); dp += 16; // DT_BIND_NOW
    w64(buf, dp, 0); w64(buf, dp + 8, 0); dp += 16; // DT_NULL
    dynSize = dp - dataOff;
  } else if (bindNow) {
    w64(buf, dataOff, 24); // DT_BIND_NOW
    w64(buf, dataOff + 8, 0);
    if (opts.omitDynNull) {
      w64(buf, dataOff + 16, 21); // DT_DEBUG (no DT_NULL terminator -> truncated dynamic table)
      w64(buf, dataOff + 24, 0);
    } else {
      w64(buf, dataOff + 16, 0); // DT_NULL
      w64(buf, dataOff + 24, 0);
    }
  } else {
    w64(buf, dataOff, 0); // DT_NULL
    w64(buf, dataOff + 8, 0);
  }

  type Phdr = { type: number; flags: number; off: number; va: number; filesz: number; memsz: number; align: number };
  const phdrs: Phdr[] = [
    // PT_LOAD 0: RO headers + interp + property note
    { type: 1, flags: 4, off: 0, va: 0, filesz: 0x1000, memsz: 0x1000, align: 0x1000 },
    // PT_LOAD 1: RX text (or W+X / exec-BSS / page-overlapping for negative tests)
    {
      type: 1,
      flags: wxSegment ? 7 : 5,
      off: textOff,
      va: textVa,
      filesz: pageOverlapExec ? 0x20 : 0x1000,
      memsz: (pageOverlapExec ? 0x20 : 0x1000) + execMemszExtra,
      align: 0x1000,
    },
    ...(pageOverlapExec
      ? [{ type: 1, flags: 5, off: textOff + 0x40, va: textVa + 0x40, filesz: 0x20, memsz: 0x20, align: 0x1000 }]
      : []),
    // PT_LOAD 2: RW data (+ tail of large file)
    { type: 1, flags: 6, off: dataOff, va: dataVa, filesz: totalSize - dataOff, memsz: totalSize - dataOff, align: 0x1000 },
    // PT_INTERP
    { type: 3, flags: 4, off: interpOff, va: interpOff, filesz: interp.length, memsz: interp.length, align: 1 },
    // PT_DYNAMIC
    { type: 2, flags: 6, off: dataOff, va: dataVa, filesz: dynSize, memsz: dynSize, align: 8 },
    // PT_TLS
    { type: 7, flags: 4, off: dataOff, va: dataVa, filesz: 0, memsz: 16, align: 8 },
    // PT_GNU_RELRO
    {
      type: 0x6474e552,
      flags: 4,
      off: dataOff,
      va: dataVa,
      filesz: subPageRelro ? 0x100 : 0x1000,
      memsz: subPageRelro ? 0x100 : 0x1000,
      align: 1,
    },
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

  // Negative 6 (Security Review #1): executable PT_LOAD with p_memsz > p_filesz fails W^X.
  const execBss = verifyElfHardening(buildDynamicPieElf({ execMemszExtra: 0x1000 }));
  assert.equal(execBss.ok, false);
  assert.equal(execBss.code, "elf-wx");

  // Negative 7 (Security Review #2): disjoint byte ranges sharing a mapped 4 KiB page fail with elf-segment-overlap.
  const pageOverlap = verifyElfHardening(buildDynamicPieElf({ pageOverlapExec: true }), { cet: "required" });
  assert.equal(pageOverlap.ok, false);
  assert.equal(pageOverlap.code, "elf-segment-overlap");

  // Negative 8 (Security Review #4): sub-page PT_GNU_RELRO (effective page-rounded range empty) is NOT full RELRO.
  const subRelro = verifyElfHardening(buildDynamicPieElf({ subPageRelro: true }));
  assert.equal(subRelro.ok, true);
  assert.equal(subRelro.elf.hardening.relro, "none");

  // Negative 9 (Agent Review r5065432544): BIND_NOW + protected DT_PLTGOT base with a writable PLT function slot
  // (DT_JMPREL r_offset outside effective RELRO) MUST NOT be reported as full RELRO!
  const writablePlt = verifyElfHardening(buildDynamicPieElf({ pltSlotOutsideRelro: true }));
  assert.equal(writablePlt.ok, true);
  assert.equal(writablePlt.elf.hardening.relro, "partial");

  // Negative 10 (Security Review): truncated / unterminated PT_DYNAMIC (missing DT_NULL) MUST NOT certify "full" RELRO.
  const truncDyn = verifyElfHardening(buildDynamicPieElf({ omitDynNull: true }));
  assert.equal(truncDyn.ok, true);
  assert.equal(truncDyn.elf.hardening.relro, "partial");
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

    // --max-image-bytes is accepted on all layouts (smallPath still fails with elf-interpreter, exit 1);
    // out-of-range bounds fail closed with exit 2.
    const defaultWithCap = runCli(["verify-elf", "--elf", smallPath, "--max-image-bytes", "2097152"]);
    assert.equal(defaultWithCap.status, 1);
    assert.equal((JSON.parse(defaultWithCap.stdout) as ElfVerifyResult).code, "elf-interpreter");
    assert.equal(runCli(["verify-elf", "--elf", smallPath, "--layout", "hardening", "--max-image-bytes", "100"]).status, 2);
    assert.equal(runCli(["verify-elf", "--elf", smallPath, "--max-image-bytes", "100"]).status, 2);

    // Negative 9 (Security Review #3): --file hardening honors `# word-order: le32` identically to canonical parseHexInput.
    const rawSmall = buildDynamicPieElf({ totalSize: 0x6000 });
    const le32Tokens: string[] = [];
    for (let o = 0; o < rawSmall.length; o += 4) {
      const w =
        (((rawSmall[o] as number) |
          ((rawSmall[o + 1] as number) << 8) |
          ((rawSmall[o + 2] as number) << 16) |
          ((rawSmall[o + 3] as number) << 24)) >>>
          0);
      le32Tokens.push(w.toString(16).padStart(8, "0"));
    }
    const le32Path = join(dir, "le32.hex");
    writeFileSync(le32Path, "# word-order: le32\n" + le32Tokens.join(" ") + "\n");
    const le32Res = runCli(["verify-elf", "--file", le32Path, "--layout", "hardening", "--cet", "required"]);
    assert.equal(le32Res.status, 0, le32Res.stderr + le32Res.stdout);
    assert.equal((JSON.parse(le32Res.stdout) as ElfVerifyResult).ok, true);

    // If an exec-stack ELF is encoded in `le32` word order, hardening MUST decode le32 and reject it (not ignore the directive).
    const rawExecStack = buildDynamicPieElf({ totalSize: 0x6000, execStack: true });
    const execLe32: string[] = [];
    for (let o = 0; o < rawExecStack.length; o += 4) {
      const w =
        (((rawExecStack[o] as number) |
          ((rawExecStack[o + 1] as number) << 8) |
          ((rawExecStack[o + 2] as number) << 16) |
          ((rawExecStack[o + 3] as number) << 24)) >>>
          0);
      execLe32.push(w.toString(16).padStart(8, "0"));
    }
    const execLe32Path = join(dir, "exec-le32.hex");
    writeFileSync(execLe32Path, "# word-order: le32\n" + execLe32.join(" ") + "\n");
    const execLe32Res = runCli(["verify-elf", "--file", execLe32Path, "--layout", "hardening"]);
    assert.equal(execLe32Res.status, 1);
    assert.equal((JSON.parse(execLe32Res.stdout) as ElfVerifyResult).code, "elf-stack");

    // Unknown word-order directive fails closed with exit 2.
    const badOrderPath = join(dir, "bad-order.hex");
    writeFileSync(badOrderPath, "# word-order: bogus\n7f454c46\n");
    assert.equal(runCli(["verify-elf", "--file", badOrderPath, "--layout", "hardening"]).status, 2);

    // Negative 10 (Security Review #1 — AArch64 64 KiB max page size):
    // Build an AArch64 ELF64 PIE with 4 KiB-separated loads (collides on 64 KiB page) and a 64 KiB-separated
    // AArch64 ELF64 PIE with only a 4 KiB RELRO (protects nothing on 64 KiB kernel -> relro: "none") vs 64 KiB RELRO -> "full".
    const buildArm64Pie = (armOpts: { collide64k?: boolean; relroSize: number }): Uint8Array => {
      const textOff = armOpts.collide64k ? 0x1000 : 0x10000;
      const textVa = textOff;
      const dataOff = armOpts.collide64k ? 0x2000 : 0x20000;
      const dataVa = dataOff;
      const total = dataOff + Math.max(0x10000, armOpts.relroSize);
      const b = new Uint8Array(total);
      b[0] = 0x7f; b[1] = 0x45; b[2] = 0x4c; b[3] = 0x46;
      b[4] = 2; b[5] = 1; b[6] = 1;
      w16(b, 16, 3); // ET_DYN
      w16(b, 18, 183); // EM_AARCH64
      w32(b, 20, 1);
      w64(b, 24, textVa);
      w64(b, 32, 64);
      w16(b, 52, 64);
      w16(b, 54, 56);
      // bti c + ret at textOff
      w32(b, textOff, 0xd503245f);
      w32(b, textOff + 4, 0xd65f03c0);
      // PT_DYNAMIC: DT_BIND_NOW + DT_NULL at dataOff
      w64(b, dataOff, 24); w64(b, dataOff + 8, 0);
      w64(b, dataOff + 16, 0); w64(b, dataOff + 24, 0);
      const ph = [
        { type: 1, flags: 4, off: 0, va: 0, filesz: 0x1000, memsz: 0x1000, align: 0x10000 },
        { type: 1, flags: 5, off: textOff, va: textVa, filesz: 0x1000, memsz: 0x1000, align: 0x10000 },
        { type: 1, flags: 6, off: dataOff, va: dataVa, filesz: total - dataOff, memsz: total - dataOff, align: 0x10000 },
        { type: 2, flags: 6, off: dataOff, va: dataVa, filesz: 32, memsz: 32, align: 8 },
        { type: 0x6474e552, flags: 4, off: dataOff, va: dataVa, filesz: armOpts.relroSize, memsz: armOpts.relroSize, align: 1 },
        { type: 0x6474e551, flags: 6, off: 0, va: 0, filesz: 0, memsz: 0, align: 16 },
      ];
      w16(b, 56, ph.length);
      for (let i = 0; i < ph.length; i++) {
        const at = 64 + i * 56;
        const p = ph[i]!;
        w32(b, at + 0, p.type); w32(b, at + 4, p.flags);
        w64(b, at + 8, p.off); w64(b, at + 16, p.va); w64(b, at + 24, p.va);
        w64(b, at + 32, p.filesz); w64(b, at + 40, p.memsz); w64(b, at + 48, p.align);
      }
      return b;
    };
    const armCollide = verifyElfHardening(buildArm64Pie({ collide64k: true, relroSize: 0x1000 }));
    assert.equal(armCollide.ok, false);
    assert.equal(armCollide.code, "elf-segment-overlap");
    const arm4kRelro = verifyElfHardening(buildArm64Pie({ collide64k: false, relroSize: 0x1000 }));
    assert.equal(arm4kRelro.ok, true);
    assert.equal(arm4kRelro.elf.hardening.relro, "none");
    const arm64kRelro = verifyElfHardening(buildArm64Pie({ collide64k: false, relroSize: 0x10000 }));
    assert.equal(arm64kRelro.ok, true);
    assert.equal(arm64kRelro.elf.hardening.relro, "full");

    // Negative 11 (Security Review #2 — zero per-line object blowup on blank-line flood):
    const blankLinesHex = "\n".repeat(1024 * 1024) + Array.from(rawSmall, (b) => b.toString(16).padStart(2, "0")).join(" ") + "\n";
    const blankPath = join(dir, "blank-flood.hex");
    writeFileSync(blankPath, blankLinesHex);
    const blankRes = runCli(["verify-elf", "--file", blankPath, "--layout", "hardening"]);
    assert.equal(blankRes.status, 0, blankRes.stderr + blankRes.stdout);
    assert.equal((JSON.parse(blankRes.stdout) as ElfVerifyResult).ok, true);

    // Positive + Negative 12 (Security Review #3 — ruler-offset hex bytes audited == bytes emitted by `zero pack`):
    const rulerLines: string[] = [];
    // Emit rawSmall using explicit sparse ruler offsets (skipping all-zero 16-byte rows so rulers insert zero-filled gaps!).
    for (let o = 0; o < rawSmall.length; o += 16) {
      let anyNonZero = false;
      for (let k = 0; k < 16 && o + k < rawSmall.length; k++) {
        if (rawSmall[o + k] !== 0) {
          anyNonZero = true;
          break;
        }
      }
      if (anyNonZero || o + 16 >= rawSmall.length) {
        const chunk: string[] = [];
        for (let k = 0; k < 16 && o + k < rawSmall.length; k++) {
          chunk.push((rawSmall[o + k] as number).toString(16).padStart(2, "0"));
        }
        rulerLines.push(o.toString(16).padStart(4, "0") + ": " + chunk.join(" "));
      }
    }
    const rulerPath = join(dir, "ruled.hex");
    const packedPath = join(dir, "ruled.bin");
    writeFileSync(rulerPath, rulerLines.join("\n") + "\n");
    const packRes = runCli(["pack", "--file", rulerPath, "--out", packedPath]);
    assert.equal(packRes.status, 0, packRes.stderr + packRes.stdout);
    const packedBytes = readFileSync(packedPath);
    const packedSha = "sha256:" + createHash("sha256").update(packedBytes).digest("hex");
    const ruledAuditRes = runCli(["verify-elf", "--file", rulerPath, "--layout", "hardening", "--cet", "required"]);
    assert.equal(ruledAuditRes.status, 0, ruledAuditRes.stderr + ruledAuditRes.stdout);
    const ruledReport = JSON.parse(ruledAuditRes.stdout) as ElfVerifyResult;
    assert.equal(ruledReport.ok, true);
    assert.equal(ruledReport.elf.bytes, packedBytes.length);
    assert.equal(ruledReport.elf.sha256, packedSha);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
