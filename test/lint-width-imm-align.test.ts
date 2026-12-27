import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { lintArm64Source } from "../src/arm64/hex-tools.ts";
import { parseHexWithMap } from "../src/verify/source-map.ts";
import { runCli } from "./harness.ts";

function withTempDir(fn: (dir: string) => void): void {
  const dir = mkdtempSync(join(tmpdir(), "zerolang-lint-p11-"));
  try {
    fn(dir);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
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

/** Minimal valid ELF64 ET_DYN with one PT_LOAD (.text) and .symtab/.strtab/.shstrtab. */
function buildSingleSymElf(machine: number, symName: string, code: readonly number[]): Uint8Array {
  const codeOff = 0x1000;
  const codeVa = 0x1000;
  const shstr = "\0.text\0.symtab\0.strtab\0.shstrtab\0";
  const strtab = "\0" + symName + "\0";
  const symtabOff = 0x2000;
  const symtabSize = 48; // null sym + 1 func sym
  const strtabOff = symtabOff + symtabSize;
  const shstrOff = strtabOff + strtab.length;
  const shoff = (shstrOff + shstr.length + 7) & ~7;
  const shnum = 5; // null, .text, .symtab, .strtab, .shstrtab
  const totalSize = shoff + shnum * 64;
  const buf = new Uint8Array(totalSize);

  // ELF64 header
  buf[0] = 0x7f; buf[1] = 0x45; buf[2] = 0x4c; buf[3] = 0x46;
  buf[4] = 2; buf[5] = 1; buf[6] = 1;
  w16(buf, 16, 3); // ET_DYN
  w16(buf, 18, machine);
  w32(buf, 20, 1);
  w64(buf, 24, codeVa);
  w64(buf, 32, 64); // e_phoff
  w64(buf, 40, shoff); // e_shoff
  w16(buf, 52, 64); // e_ehsize
  w16(buf, 54, 56); // e_phentsize
  w16(buf, 56, 1); // e_phnum
  w16(buf, 58, 64); // e_shentsize
  w16(buf, 60, shnum);
  w16(buf, 62, 4); // e_shstrndx = .shstrtab

  // PT_LOAD RX
  w32(buf, 64, 1); // PT_LOAD
  w32(buf, 68, 5); // PF_R | PF_X
  w64(buf, 72, codeOff);
  w64(buf, 80, codeVa);
  w64(buf, 88, codeVa);
  w64(buf, 96, code.length);
  w64(buf, 104, code.length);
  w64(buf, 112, 0x1000);

  for (let i = 0; i < code.length; i++) buf[codeOff + i] = code[i]! & 0xff;

  // Symbol 1 (STT_FUNC, STB_GLOBAL)
  w32(buf, symtabOff + 24, 1); // st_name
  buf[symtabOff + 24 + 4] = (1 << 4) | 2; // STB_GLOBAL | STT_FUNC
  w16(buf, symtabOff + 24 + 6, 1); // .text section index
  w64(buf, symtabOff + 24 + 8, codeVa);
  w64(buf, symtabOff + 24 + 16, code.length);

  for (let i = 0; i < strtab.length; i++) buf[strtabOff + i] = strtab.charCodeAt(i);
  for (let i = 0; i < shstr.length; i++) buf[shstrOff + i] = shstr.charCodeAt(i);

  const writeSh = (idx: number, nameOff: number, type: number, flags: number, addr: number, off: number, size: number, link: number, info: number, entsize: number): void => {
    const o = shoff + idx * 64;
    w32(buf, o, nameOff);
    w32(buf, o + 4, type);
    w64(buf, o + 8, flags);
    w64(buf, o + 16, addr);
    w64(buf, o + 24, off);
    w64(buf, o + 32, size);
    w32(buf, o + 40, link);
    w32(buf, o + 44, info);
    w64(buf, o + 48, 8);
    w64(buf, o + 56, entsize);
  };
  writeSh(1, 1, 1, 6, codeVa, codeOff, code.length, 0, 0, 0); // .text
  writeSh(2, 7, 2, 0, 0, symtabOff, symtabSize, 3, 1, 24); // .symtab
  writeSh(3, 15, 3, 0, 0, strtabOff, strtab.length, 0, 0, 0); // .strtab
  writeSh(4, 23, 3, 0, 0, shstrOff, shstr.length, 0, 0, 0); // .shstrtab
  return buf;
}

test("AArch64 lint catches wN/xN and sN/dN register-width mismatches and accepts exact widths", () => {
  withTempDir((dir) => {
    // Negative 1: comment says x0, bytes encode w0 (add w0, w0, w1 = 0x0b010000)
    const gprBad = join(dir, "gpr-bad.hex");
    writeFileSync(
      gprBad,
      [
        "; word-order: le32",
        "0000: 0b010000 ; add x0, x0, x1",
        "0004: d65f03c0 ; ret",
        "",
      ].join("\n"),
    );
    const res1 = runCli(["lint", "--target", "linux-aarch64", "--file", gprBad, "--no-compact"]);
    assert.equal(res1.status, 1, res1.stdout + res1.stderr);
    const p1 = JSON.parse(res1.stdout) as { code: string; message: string };
    assert.equal(p1.code, "register-width-mismatch");
    assert.match(p1.message, /x0.*w0/);

    // Negative 2: comment says d0/d1/d2, bytes encode s0/s1/s2 (fadd s0, s1, s2 = 0x1e222820)
    const fpBad = join(dir, "fp-bad.hex");
    writeFileSync(
      fpBad,
      [
        "; word-order: le32",
        "0000: 1e222820 ; fadd d0, d1, d2",
        "0004: d65f03c0 ; ret",
        "",
      ].join("\n"),
    );
    const res2 = runCli(["lint", "--target", "linux-aarch64", "--file", fpBad, "--no-compact"]);
    assert.equal(res2.status, 1, res2.stdout + res2.stderr);
    const p2 = JSON.parse(res2.stdout) as { code: string; message: string };
    assert.equal(p2.code, "register-width-mismatch");
    assert.match(p2.message, /d0.*s0/);

    // Positive: exact widths pass clean
    const okFile = join(dir, "ok.hex");
    writeFileSync(
      okFile,
      [
        "; word-order: le32",
        "0000: 0b010000 ; add w0, w0, w1",
        "0004: 1e622820 ; fadd d0, d1, d2",
        "0008: d65f03c0 ; ret",
        "",
      ].join("\n"),
    );
    const res3 = runCli(["lint", "--target", "linux-aarch64", "--file", okFile, "--no-compact"]);
    assert.equal(res3.status, 0, res3.stdout + res3.stderr);
  });
});

test("AArch64 lint emits sp-unaligned-call (deduped in verify), literal-pool-alignment, and atomic-base-alignment advisories", () => {
  withTempDir((dir) => {
    // sub sp, sp, #8 (0xd10023ff); bl +8 (0x94000002); add sp, sp, #8 (0x910023ff); ret; helper: ret
    const spText = [
      "; word-order: le32",
      "0000: d10023ff ; sub sp, sp, #8",
      "0004: 94000003 ; bl helper",
      "0008: 910023ff ; add sp, sp, #8",
      "000c: d65f03c0 ; ret",
      "; helper:",
      "0010: d65f03c0 ; ret",
      "",
    ].join("\n");
    const spFile = join(dir, "sp.hex");
    writeFileSync(spFile, spText);
    const spRes = runCli(["lint", "--target", "linux-aarch64", "--file", spFile, "--no-compact"]);
    assert.equal(spRes.status, 0, spRes.stdout + spRes.stderr);
    const spRep = JSON.parse(spRes.stdout) as { advisories: { code: string }[] };
    assert.ok(spRep.advisories.some((a) => a.code === "sp-unaligned-call"));

    // Deduplication: suppressVerifierDupes suppresses sp-unaligned-call
    const parsed = parseHexWithMap(spText, spFile);
    assert.equal(parsed.ok, true);
    if (parsed.ok) {
      const dedup = lintArm64Source(parsed.map, null, undefined, true);
      assert.equal(dedup.ok, true);
      if (dedup.ok) {
        assert.equal(dedup.report.advisories.some((a) => a.code === "sp-unaligned-call"), false);
      }
    }

    // atomic-base-alignment: add x1, sp, #2 (0x91000be1); ldaxr w0, [x1] (0x885ffc20)
    const atomFile = join(dir, "atom.hex");
    writeFileSync(
      atomFile,
      [
        "; word-order: le32",
        "0000: 91000be1 ; add x1, sp, #2",
        "0004: 885ffc20 ; ldaxr w0, [x1]",
        "0008: d65f03c0 ; ret",
        "",
      ].join("\n"),
    );
    const atomRes = runCli(["lint", "--target", "linux-aarch64", "--file", atomFile, "--no-compact"]);
    assert.equal(atomRes.status, 0, atomRes.stdout + atomRes.stderr);
    const atomRep = JSON.parse(atomRes.stdout) as { advisories: { code: string }[] };
    assert.ok(atomRep.advisories.some((a) => a.code === "atomic-base-alignment"));

    // literal-pool-alignment: ldr x0, +4 (0x58000020) at offset 0 -> target 4 (not 8-byte aligned)
    const litFile = join(dir, "lit.hex");
    writeFileSync(
      litFile,
      [
        "; word-order: le32",
        "0000: 58000020 ; ldr x0, #4",
        "0004: d65f03c0 ; ret",
        "",
      ].join("\n"),
    );
    const litRes = runCli(["lint", "--target", "linux-aarch64", "--file", litFile, "--no-compact"]);
    assert.equal(litRes.status, 0, litRes.stdout + litRes.stderr);
    const litRep = JSON.parse(litRes.stdout) as { advisories: { code: string }[] };
    assert.ok(litRep.advisories.some((a) => a.code === "literal-pool-alignment"));
  });
});

test("x86-64 lint catches commented immediate/displacement mismatches, emits imm8-sign-extended & rsp-unaligned-call advisories", () => {
  withTempDir((dir) => {
    // Immediate mismatch: comment says 0x21, bytes encode 0x20
    const immBad = join(dir, "imm-bad.hex");
    writeFileSync(
      immBad,
      [
        "0000: 80 f9 20 ; cmp cl, 0x21",
        "0003: c3       ; ret",
        "",
      ].join("\n"),
    );
    const r1 = runCli(["lint", "--file", immBad, "--no-compact"]);
    assert.equal(r1.status, 1, r1.stdout + r1.stderr);
    const p1 = JSON.parse(r1.stdout) as { code: string; message: string };
    assert.equal(p1.code, "comment-disagreement");
    assert.match(p1.message, /immediate 0x21/);

    // Memory displacement mismatch: comment says [rdi + 0x10], bytes encode +8
    const dispBad = join(dir, "disp-bad.hex");
    writeFileSync(
      dispBad,
      [
        "0000: 48 8b 47 08 ; mov rax, [rdi + 0x10]",
        "0004: c3          ; ret",
        "",
      ].join("\n"),
    );
    const r2 = runCli(["lint", "--file", dispBad, "--no-compact"]);
    assert.equal(r2.status, 1, r2.stdout + r2.stderr);
    const p2 = JSON.parse(r2.stdout) as { code: string; message: string };
    assert.equal(p2.code, "comment-disagreement");
    assert.match(p2.message, /displacement 16/);

    // Sign-extended imm8 advisory (0xc0 on 83 e1 c0 = -64): exits 0 with imm8-sign-extended advisory
    const imm8Adv = join(dir, "imm8-adv.hex");
    writeFileSync(
      imm8Adv,
      [
        "0000: 83 e1 c0 ; and ecx, 0xc0",
        "0003: c3       ; ret",
        "",
      ].join("\n"),
    );
    const r3 = runCli(["lint", "--file", imm8Adv, "--no-compact"]);
    assert.equal(r3.status, 0, r3.stdout + r3.stderr);
    const rep3 = JSON.parse(r3.stdout) as { advisories: { code: string }[] };
    assert.ok(rep3.advisories.some((a) => a.code === "imm8-sign-extended"));

    // rsp-unaligned-call advisory (entry rsp % 16 == 8, call without alignment -> advisory)
    const rspAdv = join(dir, "rsp-adv.hex");
    writeFileSync(
      rspAdv,
      [
        "0000: e8 01 00 00 00 ; call callee",
        "0005: c3             ; ret",
        "; callee:",
        "0006: c3             ; ret",
        "",
      ].join("\n"),
    );
    const r4 = runCli(["lint", "--file", rspAdv, "--no-compact"]);
    assert.equal(r4.status, 0, r4.stdout + r4.stderr);
    const rep4 = JSON.parse(r4.stdout) as { advisories: { code: string }[] };
    assert.ok(rep4.advisories.some((a) => a.code === "rsp-unaligned-call"));

    // Standalone `; _start:` label starts at rsp % 16 == 0: direct call is aligned, push+call is misaligned
    const startOk = join(dir, "start-ok.hex");
    writeFileSync(
      startOk,
      [
        "; _start:",
        "0000: e8 01 00 00 00 ; call callee",
        "0005: c3             ; ret",
        "; callee:",
        "0006: c3             ; ret",
        "",
      ].join("\n"),
    );
    const rStartOk = runCli(["lint", "--file", startOk, "--no-compact"]);
    assert.equal(rStartOk.status, 0, rStartOk.stdout + rStartOk.stderr);
    const repStartOk = JSON.parse(rStartOk.stdout) as { advisories: { code: string }[] };
    assert.equal(repStartOk.advisories.some((a) => a.code === "rsp-unaligned-call"), false);

    const startMis = join(dir, "start-mis.hex");
    writeFileSync(
      startMis,
      [
        "; _start:",
        "0000: 53             ; push rbx",
        "0001: e8 02 00 00 00 ; call callee",
        "0006: 5b             ; pop rbx",
        "0007: c3             ; ret",
        "; callee:",
        "0008: c3             ; ret",
        "",
      ].join("\n"),
    );
    const rStartMis = runCli(["lint", "--file", startMis, "--no-compact"]);
    assert.equal(rStartMis.status, 0, rStartMis.stdout + rStartMis.stderr);
    const repStartMis = JSON.parse(rStartMis.stdout) as { advisories: { code: string }[] };
    assert.ok(repStartMis.advisories.some((a) => a.code === "rsp-unaligned-call"));

    // 64-bit immediate comparison must NOT discard upper 32 bits (movabs rax, 0x100000001 vs 0x1)
    const imm64Bad = join(dir, "imm64-bad.hex");
    writeFileSync(
      imm64Bad,
      [
        "0000: 48 b8 01 00 00 00 01 00 00 00 ; movabs rax, 0x1",
        "000a: c3                            ; ret",
        "",
      ].join("\n"),
    );
    const r64 = runCli(["lint", "--file", imm64Bad, "--no-compact"]);
    assert.equal(r64.status, 1, r64.stdout + r64.stderr);
    const p64 = JSON.parse(r64.stdout) as { code: string };
    assert.equal(p64.code, "comment-disagreement");
  });
});

test("zero lint --elf --symbol lints foreign x86-64 and AArch64 ELF symbols and refuses invalid usage", () => {
  withTempDir((dir) => {
    // x86-64 foreign ELF symbol with unaligned call -> ok: true, rsp-unaligned-call advisory
    const x64Elf = join(dir, "x64.elf");
    writeFileSync(x64Elf, buildSingleSymElf(62, "foo", [0xe8, 0x01, 0x00, 0x00, 0x00, 0xc3, 0xc3]));
    const rx = runCli(["lint", "--elf", x64Elf, "--symbol", "foo", "--no-compact"]);
    assert.equal(rx.status, 0, rx.stdout + rx.stderr);
    const xRep = JSON.parse(rx.stdout) as { ok: boolean; instructions: number; advisories: { code: string }[] };
    assert.equal(xRep.ok, true);
    assert.equal(xRep.instructions, 3);
    assert.ok(xRep.advisories.some((a) => a.code === "rsp-unaligned-call"));

    // AArch64 foreign ELF symbol with unaligned sp before bl -> ok: true, sp-unaligned-call advisory
    const armElf = join(dir, "arm64.elf");
    const armWords = [0xd10023ff, 0x94000002, 0xd65f03c0, 0xd65f03c0];
    const armBytes: number[] = [];
    for (const w of armWords) armBytes.push(w & 0xff, (w >>> 8) & 0xff, (w >>> 16) & 0xff, (w >>> 24) & 0xff);
    writeFileSync(armElf, buildSingleSymElf(183, "bar", armBytes));
    const ra = runCli(["lint", "--elf", armElf, "--symbol", "bar", "--no-compact"]);
    assert.equal(ra.status, 0, ra.stdout + ra.stderr);
    const aRep = JSON.parse(ra.stdout) as { ok: boolean; instructions: number; advisories: { code: string }[] };
    assert.equal(aRep.ok, true);
    assert.equal(aRep.instructions, 4);
    assert.ok(aRep.advisories.some((a) => a.code === "sp-unaligned-call"));

    // Negative usage controls
    const noSym = runCli(["lint", "--elf", x64Elf]);
    assert.equal(noSym.status, 2);
    const missingSym = runCli(["lint", "--elf", x64Elf, "--symbol", "does_not_exist"]);
    assert.equal(missingSym.status, 1);
  });
});
