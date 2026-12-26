import assert from "node:assert/strict";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";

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

/** Build a minimal ET_DYN ELF64 with one RX PT_LOAD and `.symtab`/`.strtab`. */
function buildDynamicElf(
  machine: number,
  codeBytes: readonly number[],
  symbols: readonly { name: string; vaddr: number; size: number }[],
  codeVa = 0x1000,
): Uint8Array {
  const phOff = 64;
  const phCount = 1;
  const codeOff = 0x1000;

  const strParts: number[] = [0];
  const symNameOffs: number[] = [];
  for (const s of symbols) {
    symNameOffs.push(strParts.length);
    for (let i = 0; i < s.name.length; i++) strParts.push(s.name.charCodeAt(i));
    strParts.push(0);
  }
  const shstrParts: number[] = [0];
  const addShStr = (name: string): number => {
    const start = shstrParts.length;
    for (let i = 0; i < name.length; i++) shstrParts.push(name.charCodeAt(i));
    shstrParts.push(0);
    return start;
  };
  const shTextName = addShStr(".text");
  const shSymtabName = addShStr(".symtab");
  const shStrtabName = addShStr(".strtab");
  const shShstrtabName = addShStr(".shstrtab");

  const symCount = 1 + symbols.length;
  const symtabSize = symCount * 24;
  const align8 = (n: number): number => (n + 7) & ~7;
  const symtabOff = align8(codeOff + Math.max(codeBytes.length, 16));
  const strtabOff = align8(symtabOff + symtabSize);
  const shstrtabOff = align8(strtabOff + strParts.length);
  const shOff = align8(shstrtabOff + shstrParts.length);
  const shCount = 5;
  const totalSize = shOff + shCount * 64;

  const buf = new Uint8Array(totalSize);
  buf[0] = 0x7f; buf[1] = 0x45; buf[2] = 0x4c; buf[3] = 0x46;
  buf[4] = 2; buf[5] = 1; buf[6] = 1;
  w16(buf, 16, 3); // ET_DYN
  w16(buf, 18, machine);
  w32(buf, 20, 1);
  w64(buf, 24, codeVa);
  w64(buf, 32, phOff);
  w64(buf, 40, shOff);
  w16(buf, 52, 64);
  w16(buf, 54, 56);
  w16(buf, 56, phCount);
  w16(buf, 58, 64);
  w16(buf, 60, shCount);
  w16(buf, 62, 4); // .shstrtab index

  // PT_LOAD RX
  w32(buf, phOff + 0, 1);
  w32(buf, phOff + 4, 5); // PF_R | PF_X
  w64(buf, phOff + 8, codeOff);
  w64(buf, phOff + 16, codeVa);
  w64(buf, phOff + 24, codeVa);
  w64(buf, phOff + 32, Math.max(codeBytes.length, 16));
  w64(buf, phOff + 40, Math.max(codeBytes.length, 16));
  w64(buf, phOff + 48, 0x1000);

  for (let i = 0; i < codeBytes.length; i++) buf[codeOff + i] = codeBytes[i]!;

  for (let i = 0; i < symbols.length; i++) {
    const s = symbols[i]!;
    const off = symtabOff + (i + 1) * 24;
    w32(buf, off + 0, symNameOffs[i]!);
    buf[off + 4] = (1 << 4) | 2; // STB_GLOBAL | STT_FUNC
    buf[off + 5] = 0;
    w16(buf, off + 6, 1); // .text
    w64(buf, off + 8, s.vaddr);
    w64(buf, off + 16, s.size);
  }
  for (let i = 0; i < strParts.length; i++) buf[strtabOff + i] = strParts[i]!;
  for (let i = 0; i < shstrParts.length; i++) buf[shstrtabOff + i] = shstrParts[i]!;

  const writeSh = (idx: number, name: number, type: number, flags: number, addr: number, off: number, size: number, link: number, info: number, entsize: number): void => {
    const s = shOff + idx * 64;
    w32(buf, s + 0, name);
    w32(buf, s + 4, type);
    w64(buf, s + 8, flags);
    w64(buf, s + 16, addr);
    w64(buf, s + 24, off);
    w64(buf, s + 32, size);
    w32(buf, s + 40, link);
    w32(buf, s + 44, info);
    w64(buf, s + 48, 8);
    w64(buf, s + 56, entsize);
  };
  writeSh(1, shTextName, 1, 6, codeVa, codeOff, Math.max(codeBytes.length, 16), 0, 0, 0);
  writeSh(2, shSymtabName, 2, 0, 0, symtabOff, symtabSize, 3, 1, 24);
  writeSh(3, shStrtabName, 3, 0, 0, strtabOff, strParts.length, 0, 0, 0);
  writeSh(4, shShstrtabName, 3, 0, 0, shstrtabOff, shstrParts.length, 0, 0, 0);

  return buf;
}

test("zero disassemble: inline hex, .hex file, --base, --raw, and AArch64", () => {
  const res = runCli(["disassemble", "--hex", "31 c0 c3"]);
  assert.equal(res.status, 0, res.stderr + res.stdout);
  const report = JSON.parse(res.stdout) as {
    ok: boolean;
    code: string;
    target: string;
    base: string;
    bytes: number;
    count: number;
    instructions: Array<{ offset: number; address: string; mnemonic: string; operands: string; text: string }>;
    elf_symbol: unknown;
  };
  assert.equal(report.ok, true);
  assert.equal(report.code, "disassembled");
  assert.equal(report.target, "linux-x86_64");
  assert.equal(report.base, "0x0");
  assert.equal(report.bytes, 3);
  assert.equal(report.count, 2);
  assert.equal(report.instructions[0]?.text, "xor eax,eax");
  assert.equal(report.instructions[1]?.text, "ret");
  assert.equal(report.elf_symbol, null);

  const raw = runCli(["disassemble", "--hex", "31 c0 c3", "--base", "0x1000", "--raw"]);
  assert.equal(raw.status, 0, raw.stderr + raw.stdout);
  assert.match(raw.stdout, /0x1000:\s+31 c0\s+xor eax,eax/);
  assert.match(raw.stdout, /0x1002:\s+c3\s+ret/);

  const arm = runCli(["disassemble", "--target", "linux-aarch64", "--hex", "40 05 80 d2 c0 03 5f d6"]);
  assert.equal(arm.status, 0, arm.stderr + arm.stdout);
  const armJson = JSON.parse(arm.stdout) as { ok: boolean; target: string; count: number; instructions: Array<{ mnemonic: string }> };
  assert.equal(armJson.ok, true);
  assert.equal(armJson.target, "linux-aarch64");
  assert.equal(armJson.count, 2);
  assert.equal(armJson.instructions[1]?.mnemonic, "ret");

  const dir = mkdtempSync(join(tmpdir(), "zero-disasm-file-"));
  try {
    const hexPath = join(dir, "leaf.hex");
    writeFileSync(hexPath, "0000: 31 c0 ; zero\n0002: c3 ; ret\n");
    const fRes = runCli(["disassemble", "--file", hexPath, "--base", "0x2000"]);
    assert.equal(fRes.status, 0, fRes.stderr + fRes.stdout);
    const fJson = JSON.parse(fRes.stdout) as { ok: boolean; base: string; count: number };
    assert.equal(fJson.ok, true);
    assert.equal(fJson.base, "0x2000");
    assert.equal(fJson.count, 2);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("zero disassemble --elf --symbol works on dynamic x86-64 and AArch64 ELFs", () => {
  const dir = mkdtempSync(join(tmpdir(), "zero-disasm-elf-"));
  try {
    const x64Code = [0x31, 0xc0, 0x48, 0x01, 0xf8, 0xc3]; // xor eax, eax; add rax, rdi; ret
    const x64Path = join(dir, "dyn_x64.elf");
    writeFileSync(x64Path, buildDynamicElf(62, x64Code, [{ name: "hot_fn", vaddr: 0x1000, size: x64Code.length }], 0x1000));

    const res = runCli(["disassemble", "--elf", x64Path, "--symbol", "hot_fn"]);
    assert.equal(res.status, 0, res.stderr + res.stdout);
    const json = JSON.parse(res.stdout) as {
      ok: boolean;
      target: string;
      base: string;
      count: number;
      instructions: Array<{ address: string; text: string }>;
      elf_symbol: { name: string; vaddr: string; size: number } | null;
    };
    assert.equal(json.ok, true);
    assert.equal(json.target, "linux-x86_64");
    assert.equal(json.base, "0x1000");
    assert.equal(json.count, 3);
    assert.equal(json.instructions[0]?.address, "0x1000");
    assert.equal(json.instructions[2]?.text, "ret");
    assert.equal(json.elf_symbol?.name, "hot_fn");
    assert.equal(json.elf_symbol?.vaddr, "0x1000");
    assert.equal(json.elf_symbol?.size, 6);

    const armCode = [0x40, 0x05, 0x80, 0xd2, 0xc0, 0x03, 0x5f, 0xd6];
    const armPath = join(dir, "dyn_arm64.elf");
    writeFileSync(armPath, buildDynamicElf(183, armCode, [{ name: "ret42", vaddr: 0x2000, size: armCode.length }], 0x2000));

    const armRes = runCli(["disassemble", "--elf", armPath, "--symbol", "ret42", "--raw"]);
    assert.equal(armRes.status, 0, armRes.stderr + armRes.stdout);
    assert.match(armRes.stdout, /0x2000:/);
    assert.match(armRes.stdout, /ret/);

    // Missing symbol fails closed with exit 1.
    const missing = runCli(["disassemble", "--elf", x64Path, "--symbol", "no_such_fn"]);
    assert.equal(missing.status, 1);
    assert.equal((JSON.parse(missing.stdout) as { code: string }).code, "elf-symbol-not-found");

    // Target conflict exits 2.
    const conflict = runCli(["disassemble", "--elf", x64Path, "--symbol", "hot_fn", "--target", "linux-aarch64"]);
    assert.equal(conflict.status, 2);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("zero disassemble: usage errors and fail-closed undecodable bytes", () => {
  assert.equal(runCli(["disassemble"]).status, 2);
  assert.equal(runCli(["disassemble", "--hex", "31 c0", "--file", "x.hex"]).status, 2);
  assert.equal(runCli(["disassemble", "--hex", "31 c0", "--symbol", "foo"]).status, 2);
  assert.equal(runCli(["disassemble", "--elf", "a.elf"]).status, 2);
  assert.equal(runCli(["disassemble", "--hex", "31 c0", "--target", "mips"]).status, 2);
  assert.equal(runCli(["disassemble", "--hex", "31 c0", "--base", "nope"]).status, 2);

  const bad = runCli(["disassemble", "--hex", "ff ff"]);
  assert.equal(bad.status, 1);
  assert.equal((JSON.parse(bad.stdout) as { ok: boolean }).ok, false);
});

test("zero disassemble rebases direct branch operands when base address is nonzero", () => {
  const dir = mkdtempSync(join(tmpdir(), "zero-disasm-rebase-"));
  try {
    // x86-64: 0x0: eb 02 (jmp +2 -> 0x4); 0x2: 31 c0 (xor eax, eax); 0x4: c3 (ret)
    const x64Base = runCli(["disassemble", "--hex", "eb 02 31 c0 c3", "--base", "0x401000"]);
    assert.equal(x64Base.status, 0, x64Base.stderr + x64Base.stdout);
    const x64Json = JSON.parse(x64Base.stdout) as {
      ok: boolean;
      instructions: Array<{ address: string; operands: string; text: string }>;
    };
    assert.equal(x64Json.ok, true);
    assert.equal(x64Json.instructions[0]?.address, "0x401000");
    assert.equal(x64Json.instructions[0]?.operands, "0x401004");
    assert.equal(x64Json.instructions[0]?.text, "jmp 0x401004");
    assert.equal(x64Json.instructions[2]?.address, "0x401004");

    // AArch64: 0x0: cbz x0, +8 (-> 0x8); 0x4: mov x0, #1; 0x8: ret
    // cbz x0, #8 = 0xb4000040 -> 40 00 00 b4
    // mov x0, #1 = 0xd2800020 -> 20 00 80 d2
    // ret        = 0xd65f03c0 -> c0 03 5f d6
    const armBase = runCli([
      "disassemble",
      "--target",
      "linux-aarch64",
      "--hex",
      "40 00 00 b4 20 00 80 d2 c0 03 5f d6",
      "--base",
      "0x2000",
    ]);
    assert.equal(armBase.status, 0, armBase.stderr + armBase.stdout);
    const armJson = JSON.parse(armBase.stdout) as {
      ok: boolean;
      instructions: Array<{ address: string; operands: string; text: string }>;
    };
    assert.equal(armJson.ok, true);
    assert.equal(armJson.instructions[0]?.address, "0x2000");
    assert.equal(armJson.instructions[0]?.operands, "x0, 0x2008");
    assert.equal(armJson.instructions[0]?.text, "cbz x0, 0x2008");
    assert.equal(armJson.instructions[2]?.address, "0x2008");

    // Dynamic ELF64 x86-64 symbol at vaddr 0x1000 with direct jcc:
    // 0x1000: 85 ff (test edi, edi); 0x1002: 74 02 (je +2 -> 0x1006); 0x1004: 31 c0 (xor eax, eax); 0x1006: c3 (ret)
    const elfCode = [0x85, 0xff, 0x74, 0x02, 0x31, 0xc0, 0xc3];
    const elfPath = join(dir, "branch_x64.elf");
    writeFileSync(elfPath, buildDynamicElf(62, elfCode, [{ name: "branch_fn", vaddr: 0x1000, size: elfCode.length }], 0x1000));
    const elfRes = runCli(["disassemble", "--elf", elfPath, "--symbol", "branch_fn"]);
    assert.equal(elfRes.status, 0, elfRes.stderr + elfRes.stdout);
    const elfJson = JSON.parse(elfRes.stdout) as {
      ok: boolean;
      instructions: Array<{ address: string; operands: string; text: string }>;
    };
    assert.equal(elfJson.ok, true);
    assert.equal(elfJson.instructions[1]?.address, "0x1002");
    assert.equal(elfJson.instructions[1]?.operands, "0x1006");
    assert.equal(elfJson.instructions[1]?.text, "je 0x1006");
    assert.equal(elfJson.instructions[3]?.address, "0x1006");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
