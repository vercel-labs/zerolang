/**
 * Real-compiler tests for `zero syscalls-inventory --elf` on dynamically linked clang PIE
 * binaries: verifies PLT/GOT libc wrapper resolution (`puts`/`write`, `fopen`/`openat`,
 * `system`/`execve` forbidden detection) AND zero false positives on `0f 05` / `cd 80` bytes
 * embedded inside instruction immediates/displacements.
 */
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";

import { buildForeignSyscallInventory, type ForeignSyscallInventoryReport } from "../../src/foreign/syscall-inventory.ts";
import { runCli } from "../harness.ts";

function hasTool(name: string): boolean {
  return spawnSync("which", [name], { encoding: "utf8" }).status === 0;
}

test("foreign clang: syscalls-inventory resolves libc PLT/GOT calls and filters embedded 0f 05 immediate false positives", (t) => {
  if (process.platform !== "linux" || process.arch !== "x64" || !hasTool("clang")) {
    t.skip("requires Linux x86-64 with clang");
    return;
  }
  const dir = mkdtempSync(join(tmpdir(), "zerolang-plt-inv-"));
  try {
    const cSrc = join(dir, "libc_calls.c");
    const cBin = join(dir, "libc_calls");
    writeFileSync(
      cSrc,
      [
        "#include <stdint.h>",
        "#include <stdio.h>",
        "#include <stdlib.h>",
        "__attribute__((noinline)) uint32_t has_embedded_bytes(uint32_t x) {",
        "  // Immediate 0x0000050f embeds 0f 05 inside a mov/add instruction; must NOT be reported as a syscall site.",
        "  return (x ^ 0x0000050fu) + 0x000080cdu;",
        "}",
        "__attribute__((noinline)) void run_libc(int flag) {",
        '  puts("hello");',
        "  if (flag > 10) {",
        '    FILE *f = fopen("/dev/null", "r");',
        "    if (f) fclose(f);",
        "  }",
        "  if (flag > 20) {",
        '    (void)system("true");',
        "  }",
        "}",
        "int main(int argc, char **argv) {",
        "  (void)argv;",
        "  run_libc(argc);",
        "  return (int)(has_embedded_bytes((uint32_t)argc) & 1u);",
        "}",
        "",
      ].join("\n"),
    );
    const cc = spawnSync("clang", ["-O2", "-fPIE", "-pie", "-o", cBin, cSrc], { encoding: "utf8" });
    assert.equal(cc.status, 0, cc.stderr || cc.stdout);

    // 1. Embedded 0f 05 / cd 80 inside `has_embedded_bytes` must be filtered out (0 raw syscall sites).
    const embRes = runCli(["syscalls-inventory", "--elf", cBin, "--match", "has_embedded_bytes"]);
    assert.equal(embRes.status, 0, embRes.stderr + embRes.stdout);
    const embRep = JSON.parse(embRes.stdout) as ForeignSyscallInventoryReport;
    assert.equal(embRep.ok, true);
    assert.equal(embRep.site_count, 0, `expected 0 false-positive sites, got ${JSON.stringify(embRep.sites)}`);
    assert.ok(embRep.false_positive_bytes_filtered >= 1, "expected embedded 0f 05 / cd 80 bytes to be counted as filtered");

    // 2. Dynamic libc PLT/GOT calls in `run_libc` resolve puts, fopen, fclose, and system (-> forbidden execve).
    const libcRes = runCli(["syscalls-inventory", "--elf", cBin, "--match", "run_libc"]);
    assert.equal(libcRes.status, 0, libcRes.stderr + libcRes.stdout);
    const libcRep = JSON.parse(libcRes.stdout) as ForeignSyscallInventoryReport;
    assert.equal(libcRep.ok, true);
    assert.ok(libcRep.plt_call_count >= 3, `expected >= 3 PLT/GOT calls, got ${String(libcRep.plt_call_count)}`);
    const symNames = libcRep.imported_symbols.map((s) => s.symbol);
    assert.ok(symNames.some((n) => n.startsWith("puts")), `expected puts in ${JSON.stringify(symNames)}`);
    assert.ok(symNames.some((n) => n.startsWith("fopen")), `expected fopen in ${JSON.stringify(symNames)}`);
    assert.ok(symNames.some((n) => n.startsWith("system")), `expected system in ${JSON.stringify(symNames)}`);
    assert.ok(libcRep.conditional_syscalls.includes("write"));
    assert.ok(libcRep.conditional_syscalls.includes("openat"));
    assert.ok(libcRep.forbidden_candidates.includes("execve"), `expected execve in forbidden_candidates: ${JSON.stringify(libcRep.forbidden_candidates)}`);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

function buildSyntheticAliasedElf64(
  eMachine: number,
  segments: readonly { vaddr: number; fileOffset: number; fileSize: number }[],
  codeOffset: number,
  codeBytes: readonly number[],
): Uint8Array {
  const phoff = 64;
  const phentsize = 56;
  const phnum = segments.length;
  const minSize = Math.max(phoff + phnum * phentsize, codeOffset + codeBytes.length);
  const buf = new Uint8Array(minSize);
  const dv = new DataView(buf.buffer);
  // ELF64 header
  buf[0] = 0x7f; buf[1] = 0x45; buf[2] = 0x4c; buf[3] = 0x46;
  buf[4] = 2; buf[5] = 1; buf[6] = 1; // ELFCLASS64, ELFDATA2LSB, EV_CURRENT
  dv.setUint16(16, 3, true); // ET_DYN
  dv.setUint16(18, eMachine, true);
  dv.setUint32(20, 1, true);
  dv.setBigUint64(24, BigInt(segments[0]!.vaddr), true);
  dv.setBigUint64(32, BigInt(phoff), true);
  dv.setUint16(52, 64, true);
  dv.setUint16(54, phentsize, true);
  dv.setUint16(56, phnum, true);
  for (let i = 0; i < phnum; i++) {
    const s = segments[i]!;
    const off = phoff + i * phentsize;
    dv.setUint32(off + 0, 1, true); // PT_LOAD
    dv.setUint32(off + 4, 5, true); // PF_R | PF_X
    dv.setBigUint64(off + 8, BigInt(s.fileOffset), true);
    dv.setBigUint64(off + 16, BigInt(s.vaddr), true);
    dv.setBigUint64(off + 24, BigInt(s.vaddr), true);
    dv.setBigUint64(off + 32, BigInt(s.fileSize), true);
    dv.setBigUint64(off + 40, BigInt(s.fileSize), true);
    dv.setBigUint64(off + 48, 0x1000n, true);
  }
  for (let i = 0; i < codeBytes.length; i++) {
    buf[codeOffset + i] = codeBytes[i]!;
  }
  return buf;
}

test("syscalls-inventory deduplicates overlapping and aliased executable PT_LOAD file ranges", () => {
  const codeOff = 0x10000;
  // 1. x86-64: 1,024 aliased PT_LOAD segments pointing to the same 64 KiB file range containing one `syscall` (0f 05).
  const x64Code = new Array<number>(0x10000).fill(0x90);
  x64Code[0x100] = 0x0f;
  x64Code[0x101] = 0x05;
  const x64Segs: Array<{ vaddr: number; fileOffset: number; fileSize: number }> = [];
  for (let i = 0; i < 1024; i++) {
    x64Segs.push({ vaddr: 0x100000 + i * 0x10000, fileOffset: codeOff, fileSize: x64Code.length });
  }
  const x64Elf = buildSyntheticAliasedElf64(62, x64Segs, codeOff, x64Code);
  const x64Rep = buildForeignSyscallInventory(x64Elf);
  assert.equal(x64Rep.ok, true, x64Rep.ok ? "" : x64Rep.message);
  if (x64Rep.ok) {
    assert.equal(x64Rep.site_count, 1, "1,024 aliased x86-64 segments must report the single syscall only once");
    assert.equal(x64Rep.truncated, false);
    assert.equal(x64Rep.sites[0]!.file_offset, codeOff + 0x100);
  }

  // 2. x86-64 partially overlapping segments: a 2-byte `0f 05` straddling seg0's end must still be detected once!
  const overlapCode = [0x90, 0x0f, 0x05, 0x90, 0x0f, 0x05, 0x90, 0x90];
  const overlapSegs = [
    { vaddr: 0x20000, fileOffset: 0x1000, fileSize: 5 }, // [0x1000, 0x1005): contains first 0f 05 at 0x1001, ends right after 0x0f at 0x1004
    { vaddr: 0x30002, fileOffset: 0x1002, fileSize: 6 }, // [0x1002, 0x1008): overlaps, completes second 0f 05 at 0x1004..0x1005
    { vaddr: 0x40003, fileOffset: 0x1003, fileSize: 5 }, // [0x1003, 0x1008): fully covered
  ];
  const overlapElf = buildSyntheticAliasedElf64(62, overlapSegs, 0x1000, overlapCode);
  const overlapRep = buildForeignSyscallInventory(overlapElf);
  assert.equal(overlapRep.ok, true, overlapRep.ok ? "" : overlapRep.message);
  if (overlapRep.ok) {
    assert.equal(overlapRep.site_count, 2, "overlapping segments must report both syscalls once without duplication");
    assert.deepEqual(
      overlapRep.sites.map((s) => s.file_offset),
      [0x1001, 0x1004],
    );
  }

  // 3. AArch64: 1,024 aliased PT_LOAD segments pointing to the same file range containing one `svc #0` (01 00 00 d4).
  const armCode = new Array<number>(0x1000).fill(0x00);
  armCode[0x40] = 0x01; armCode[0x41] = 0x00; armCode[0x42] = 0x00; armCode[0x43] = 0xd4;
  const armSegs: Array<{ vaddr: number; fileOffset: number; fileSize: number }> = [];
  for (let i = 0; i < 1024; i++) {
    armSegs.push({ vaddr: 0x100000 + i * 0x10000, fileOffset: codeOff, fileSize: armCode.length });
  }
  const armElf = buildSyntheticAliasedElf64(183, armSegs, codeOff, armCode);
  const armRep = buildForeignSyscallInventory(armElf);
  assert.equal(armRep.ok, true, armRep.ok ? "" : armRep.message);
  if (armRep.ok) {
    assert.equal(armRep.site_count, 1, "1,024 aliased AArch64 segments must report the single svc #0 only once");
    assert.equal(armRep.truncated, false);
    assert.equal(armRep.sites[0]!.file_offset, codeOff + 0x40);
  }

  // 4. AArch64 partially overlapping segments: a 4-byte `svc #0` straddling seg0's end (`0x1006`)
  //    MUST still be detected once without omitting the boundary word or duplicating earlier words!
  const armOverlapCode = [
    0x01, 0x00, 0x00, 0xd4, // 0x1000..0x1003: svc #0 (in seg0)
    0x01, 0x00, 0x00, 0xd4, // 0x1004..0x1007: svc #0 (straddles seg0 end at 0x1006!)
    0x02, 0x00, 0x00, 0xd4, // 0x1008..0x100b: hvc #0 (in seg1 only)
  ];
  const armOverlapSegs = [
    { vaddr: 0x20000, fileOffset: 0x1000, fileSize: 6 }, // [0x1000, 0x1006): sorted first, scans 0x1000..0x1003 only
    { vaddr: 0x30004, fileOffset: 0x1004, fileSize: 8 }, // [0x1004, 0x100c): completes straddling 0x1004..0x1007 + 0x1008..0x100b
    { vaddr: 0x40004, fileOffset: 0x1004, fileSize: 8 }, // [0x1004, 0x100c): aliased duplicate, must emit 0 duplicates
  ];
  const armOverlapElf = buildSyntheticAliasedElf64(183, armOverlapSegs, 0x1000, armOverlapCode);
  const armOverlapRep = buildForeignSyscallInventory(armOverlapElf);
  assert.equal(armOverlapRep.ok, true, armOverlapRep.ok ? "" : armOverlapRep.message);
  if (armOverlapRep.ok) {
    assert.equal(armOverlapRep.site_count, 3, "overlapping AArch64 segments must detect straddling svc #0 once without duplicates");
    assert.deepEqual(
      armOverlapRep.sites.map((s) => s.file_offset),
      [0x1000, 0x1004, 0x1008],
    );
  }
});

test("syscalls-inventory preserves real syscall sites when two virtual aliases decode the same bytes differently", () => {
  // 10-byte x86-64 polyglot at fileOffset 0x1000:
  //   From 0x1000 (`decoy_imm` @ VA 0x10000, len 10): `48 b8 3b 00 00 00 0f 05 c3 90` = `movabs rax, imm64`
  //     -> `0f 05` at 0x1006 lies inside the 8-byte immediate and is filtered as a false positive.
  //   From 0x1001 (`real_execve` @ VA 0x20001, len 8): `b8 3b 00 00 00 0f 05 c3` = `mov eax, 59; syscall; ret`
  //     -> `0f 05` at 0x1006 is a real permanently-forbidden `execve` syscall!
  const codeOff = 0x1000;
  const polyglot = [0x48, 0xb8, 0x3b, 0x00, 0x00, 0x00, 0x0f, 0x05, 0xc3, 0x90];
  const phoff = 64;
  const phentsize = 56;
  const phnum = 2;
  const strtabOff = 0x1100;
  const strtabBytes = Buffer.from("\0decoy_imm\0real_execve\0", "utf8");
  const shstrtabOff = 0x1140;
  const shstrtabBytes = Buffer.from("\0.text\0.text.alias\0.strtab\0.symtab\0.shstrtab\0", "utf8");
  const symtabOff = 0x1200;
  const shoff = 0x1300;
  const shnum = 6;
  const shentsize = 64;
  const buf = new Uint8Array(shoff + shnum * shentsize);
  const dv = new DataView(buf.buffer);

  // ELF64 header
  buf[0] = 0x7f; buf[1] = 0x45; buf[2] = 0x4c; buf[3] = 0x46;
  buf[4] = 2; buf[5] = 1; buf[6] = 1;
  dv.setUint16(16, 3, true); // ET_DYN
  dv.setUint16(18, 62, true); // EM_X86_64
  dv.setUint32(20, 1, true);
  dv.setBigUint64(24, 0x10000n, true);
  dv.setBigUint64(32, BigInt(phoff), true);
  dv.setBigUint64(40, BigInt(shoff), true);
  dv.setUint16(52, 64, true);
  dv.setUint16(54, phentsize, true);
  dv.setUint16(56, phnum, true);
  dv.setUint16(58, shentsize, true);
  dv.setUint16(60, shnum, true);
  dv.setUint16(62, 5, true); // e_shstrndx = 5

  // Two aliased executable PT_LOAD segments mapping the exact same file range [0x1000, 0x100a)
  for (let i = 0; i < 2; i++) {
    const off = phoff + i * phentsize;
    const va = i === 0 ? 0x10000n : 0x20000n;
    dv.setUint32(off + 0, 1, true); // PT_LOAD
    dv.setUint32(off + 4, 5, true); // PF_R | PF_X
    dv.setBigUint64(off + 8, BigInt(codeOff), true);
    dv.setBigUint64(off + 16, va, true);
    dv.setBigUint64(off + 24, va, true);
    dv.setBigUint64(off + 32, BigInt(polyglot.length), true);
    dv.setBigUint64(off + 40, BigInt(polyglot.length), true);
    dv.setBigUint64(off + 48, 0x1000n, true);
  }
  for (let i = 0; i < polyglot.length; i++) buf[codeOff + i] = polyglot[i]!;
  buf.set(strtabBytes, strtabOff);
  buf.set(shstrtabBytes, shstrtabOff);

  // .symtab: 3 entries (null, decoy_imm @ 0x10000..0x1000a, real_execve @ 0x20001..0x20009)
  const writeSym = (idx: number, nameOff: number, shndx: number, val: bigint, size: bigint): void => {
    const o = symtabOff + idx * 24;
    dv.setUint32(o + 0, nameOff, true);
    buf[o + 4] = (1 << 4) | 2; // STB_GLOBAL | STT_FUNC
    buf[o + 5] = 0;
    dv.setUint16(o + 6, shndx, true);
    dv.setBigUint64(o + 8, val, true);
    dv.setBigUint64(o + 16, size, true);
  };
  writeSym(1, 1, 1, 0x10000n, 10n); // "decoy_imm"
  writeSym(2, 11, 2, 0x20001n, 8n); // "real_execve"

  const writeSec = (
    idx: number,
    nameOff: number,
    type: number,
    flags: bigint,
    addr: bigint,
    offset: number,
    size: number,
    link: number,
    info: number,
    entsize: number,
  ): void => {
    const o = shoff + idx * shentsize;
    dv.setUint32(o + 0, nameOff, true);
    dv.setUint32(o + 4, type, true);
    dv.setBigUint64(o + 8, flags, true);
    dv.setBigUint64(o + 16, addr, true);
    dv.setBigUint64(o + 24, BigInt(offset), true);
    dv.setBigUint64(o + 32, BigInt(size), true);
    dv.setUint32(o + 40, link, true);
    dv.setUint32(o + 44, info, true);
    dv.setBigUint64(o + 48, 8n, true);
    dv.setBigUint64(o + 56, BigInt(entsize), true);
  };
  // 1: .text, 2: .text.alias, 3: .strtab, 4: .symtab, 5: .shstrtab
  writeSec(1, 1, 1, 6n, 0x10000n, codeOff, polyglot.length, 0, 0, 0);
  writeSec(2, 7, 1, 6n, 0x20000n, codeOff, polyglot.length, 0, 0, 0);
  writeSec(3, 19, 3, 0n, 0n, strtabOff, strtabBytes.length, 0, 0, 0);
  writeSec(4, 27, 2, 0n, 0n, symtabOff, 3 * 24, 3, 1, 24);
  writeSec(5, 35, 3, 0n, 0n, shstrtabOff, shstrtabBytes.length, 0, 0, 0);

  const rep = buildForeignSyscallInventory(buf);
  assert.equal(rep.ok, true, rep.ok ? "" : rep.message);
  if (rep.ok) {
    assert.equal(rep.truncated, false);
    assert.equal(rep.false_positive_bytes_filtered, 1, "decoy_imm alias should filter its embedded 0f 05");
    assert.equal(rep.site_count, 1, "real_execve alias must still report its real syscall site");
    assert.equal(rep.sites[0]!.symbol, "real_execve");
    assert.equal(rep.sites[0]!.syscall_name, "execve");
    assert.equal(rep.sites[0]!.permanently_forbidden, true);
    assert.ok(rep.conditional_syscalls.includes("execve"), `expected execve in ${JSON.stringify(rep.conditional_syscalls)}`);
    assert.ok(rep.forbidden_candidates.includes("execve"), `expected execve in ${JSON.stringify(rep.forbidden_candidates)}`);
  }
});
