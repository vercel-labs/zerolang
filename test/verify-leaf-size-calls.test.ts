/**
 * Toolchain-free positive and negative tests for `verify-leaf --max-leaf-bytes`
 * and `--elf-calls <auto|sym1,sym2>` pinned direct call-target tables.
 */
import assert from "node:assert/strict";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";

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
 * Builds a minimal x86-64 ET_DYN ELF64 with executable symbols laid out sequentially at 0x1000.
 */
function buildSyntheticX64Elf(symbols: readonly { name: string; bytes: readonly number[] }[]): Uint8Array {
  const textOff = 0x1000;
  const textVa = 0x1000;
  const symEntries: { name: string; va: number; off: number; size: number }[] = [];
  let cursor = 0;
  for (const s of symbols) {
    symEntries.push({ name: s.name, va: textVa + cursor, off: textOff + cursor, size: s.bytes.length });
    cursor += (s.bytes.length + 15) & ~15;
  }
  const textSize = Math.max(0x1000, (cursor + 0xfff) & ~0xfff);
  const strtabOff = textOff + textSize;
  const strParts: number[] = [0];
  const nameOffsets: number[] = [];
  for (const s of symEntries) {
    nameOffsets.push(strParts.length);
    for (let i = 0; i < s.name.length; i++) strParts.push(s.name.charCodeAt(i));
    strParts.push(0);
  }
  const shstr = "\0.text\0.symtab\0.strtab\0.shstrtab\0";
  const symtabOff = (strtabOff + strParts.length + 7) & ~7;
  const symCount = 1 + symEntries.length;
  const symtabSize = symCount * 24;
  const shstrOff = symtabOff + symtabSize;
  const shdrOff = (shstrOff + shstr.length + 7) & ~7;
  const shnum = 5;
  const total = shdrOff + shnum * 64;
  const buf = new Uint8Array(total);

  // ELF64 header
  buf[0] = 0x7f;
  buf[1] = 0x45;
  buf[2] = 0x4c;
  buf[3] = 0x46;
  buf[4] = 2;
  buf[5] = 1;
  buf[6] = 1;
  w16(buf, 16, 3); // ET_DYN
  w16(buf, 18, 62); // EM_X86_64
  w32(buf, 20, 1);
  w64(buf, 24, textVa);
  w64(buf, 32, 64); // e_phoff
  w64(buf, 40, shdrOff); // e_shoff
  w16(buf, 52, 64);
  w16(buf, 54, 56);
  w16(buf, 56, 2); // e_phnum
  w16(buf, 58, 64);
  w16(buf, 60, shnum);
  w16(buf, 62, 4); // e_shstrndx = .shstrtab

  // PHDR 0: PT_LOAD RX
  w32(buf, 64 + 0, 1);
  w32(buf, 64 + 4, 5);
  w64(buf, 64 + 8, textOff);
  w64(buf, 64 + 16, textVa);
  w64(buf, 64 + 24, textVa);
  w64(buf, 64 + 32, textSize);
  w64(buf, 64 + 40, textSize);
  w64(buf, 64 + 48, 0x1000);
  // PHDR 1: PT_GNU_STACK RW
  w32(buf, 64 + 56 + 0, 0x6474e551);
  w32(buf, 64 + 56 + 4, 6);

  // Code bytes
  for (let i = 0; i < symbols.length; i++) {
    const e = symEntries[i]!;
    const bytes = symbols[i]!.bytes;
    for (let k = 0; k < bytes.length; k++) buf[e.off + k] = bytes[k]!;
  }

  // .strtab
  for (let i = 0; i < strParts.length; i++) buf[strtabOff + i] = strParts[i]!;
  // .symtab (index 0 null, 1..N STT_FUNC in section 1)
  for (let i = 0; i < symEntries.length; i++) {
    const at = symtabOff + (i + 1) * 24;
    const e = symEntries[i]!;
    w32(buf, at + 0, nameOffsets[i]!);
    buf[at + 4] = (1 << 4) | 2; // STB_GLOBAL | STT_FUNC
    buf[at + 5] = 0;
    w16(buf, at + 6, 1); // .text
    w64(buf, at + 8, e.va);
    w64(buf, at + 16, e.size);
  }
  // .shstrtab
  for (let i = 0; i < shstr.length; i++) buf[shstrOff + i] = shstr.charCodeAt(i);

  // Section headers: 0=NULL, 1=.text, 2=.symtab, 3=.strtab, 4=.shstrtab
  const setSh = (idx: number, nameOff: number, type: number, flags: number, addr: number, off: number, size: number, link: number, info: number, align: number, entsize: number) => {
    const at = shdrOff + idx * 64;
    w32(buf, at + 0, nameOff);
    w32(buf, at + 4, type);
    w64(buf, at + 8, flags);
    w64(buf, at + 16, addr);
    w64(buf, at + 24, off);
    w64(buf, at + 32, size);
    w32(buf, at + 40, link);
    w32(buf, at + 44, info);
    w64(buf, at + 48, align);
    w64(buf, at + 56, entsize);
  };
  setSh(1, 1, 1, 6, textVa, textOff, textSize, 0, 0, 16, 0);
  setSh(2, 7, 2, 0, 0, symtabOff, symtabSize, 3, 1, 8, 24);
  setSh(3, 15, 3, 0, 0, strtabOff, strParts.length, 0, 0, 1, 0);
  setSh(4, 23, 3, 0, 0, shstrOff, shstr.length, 0, 0, 1, 0);

  return buf;
}

test("CLI: verify-leaf --max-leaf-bytes verifies >4 KiB functions while default profile cap stays pinned", () => {
  // Build a 6003-byte valid leaf: xor eax,eax (2 B) + 1500x `add rax, 1` (4 B each = 6000 B) + ret (1 B)
  const parts: string[] = ["31 c0"];
  for (let i = 0; i < 1500; i++) parts.push("48 83 c0 01");
  parts.push("c3");
  const hex = parts.join(" ");

  // Default zerolang-func-v2 cap (4096 B) refuses with capacity-overflow.
  const defRes = runCli(["verify-leaf", "--profile", "zerolang-func-v2", "--hex", hex]);
  assert.equal(defRes.status, 1);
  assert.equal((JSON.parse(defRes.stdout) as { code: string }).code, "capacity-overflow");

  // Explicit --max-leaf-bytes 16384 verifies cleanly.
  const bigRes = runCli(["verify-leaf", "--profile", "zerolang-func-v2", "--max-leaf-bytes", "16384", "--hex", hex]);
  assert.equal(bigRes.status, 0, bigRes.stderr + bigRes.stdout);
  const report = JSON.parse(bigRes.stdout) as { ok: boolean; leaf: { bytes: number } };
  assert.equal(report.ok, true);
  assert.equal(report.leaf.bytes, 6003);

  // Out-of-range --max-leaf-bytes fails closed with exit 2.
  assert.equal(runCli(["verify-leaf", "--max-leaf-bytes", "0", "--hex", "31 c0 c3"]).status, 2);
  assert.equal(runCli(["verify-leaf", "--max-leaf-bytes", "999999", "--hex", "31 c0 c3"]).status, 2);
});

test("CLI: verify-leaf --elf --symbol --elf-calls pins verified callees and fails closed on unverified/unresolved/cyclic calls", () => {
  const dir = mkdtempSync(join(tmpdir(), "zerolang-elf-calls-"));
  try {
    // helper at 0x1000 (6 B): xor eax,eax; inc rax; ret -> 31 c0 48 ff c0 c3
    const helper = [0x31, 0xc0, 0x48, 0xff, 0xc0, 0xc3];
    // outer at 0x1010 (9 B): call 0x1000 (next rip=0x1015, rel32 = -0x15 = 0xffffffeb); add rax, 1; ret
    const outer = [0xe8, 0xeb, 0xff, 0xff, 0xff, 0x48, 0x83, 0xc0, 0x01, 0xc3];
    // bad_helper at 0x1020 (3 B): syscall; ret -> 0f 05 c3
    const badHelper = [0x0f, 0x05, 0xc3];
    // calls_bad at 0x1030 (6 B): call 0x1020 (rel32 = -0x15); ret
    const callsBad = [0xe8, 0xeb, 0xff, 0xff, 0xff, 0xc3];
    // calls_missing at 0x1040 (6 B): call 0x1900 (unresolved); ret
    const callsMissing = [0xe8, 0xbb, 0x08, 0x00, 0x00, 0xc3];
    // ping at 0x1050 calls pong at 0x1060; pong at 0x1060 calls ping at 0x1050 (cycle)
    const ping = [0xe8, 0x0b, 0x00, 0x00, 0x00, 0xc3];
    const pong = [0xe8, 0xeb, 0xff, 0xff, 0xff, 0xc3];

    const elfPath = join(dir, "calls.elf");
    writeFileSync(
      elfPath,
      buildSyntheticX64Elf([
        { name: "helper", bytes: helper },
        { name: "outer", bytes: outer },
        { name: "bad_helper", bytes: badHelper },
        { name: "calls_bad", bytes: callsBad },
        { name: "calls_missing", bytes: callsMissing },
        { name: "ping", bytes: ping },
        { name: "pong", bytes: pong },
      ]),
    );

    // Positive 1: --elf-calls auto discovers and verifies `helper`, pins it, and verifies `outer`.
    const autoOk = runCli([
      "verify-leaf",
      "--elf", elfPath,
      "--symbol", "outer",
      "--profile", "zerolang-func-v2",
      "--elf-calls", "auto",
    ]);
    assert.equal(autoOk.status, 0, autoOk.stderr + autoOk.stdout);
    const autoJson = JSON.parse(autoOk.stdout) as {
      ok: boolean;
      pinned_call_targets: { symbol: string; vaddr: number; verified: boolean; code_sha256: string }[];
    };
    assert.equal(autoJson.ok, true);
    assert.equal(autoJson.pinned_call_targets.length, 1);
    assert.equal(autoJson.pinned_call_targets[0]!.symbol, "helper");
    assert.equal(autoJson.pinned_call_targets[0]!.vaddr, 0x1000);
    assert.equal(autoJson.pinned_call_targets[0]!.verified, true);
    assert.match(autoJson.pinned_call_targets[0]!.code_sha256, /^sha256:[0-9a-f]{64}$/);

    // Positive 2: explicit --elf-calls helper also verifies `outer`.
    const explicitOk = runCli([
      "verify-leaf",
      "--elf", elfPath,
      "--symbol", "outer",
      "--profile", "zerolang-func-v2",
      "--elf-calls", "helper",
    ]);
    assert.equal(explicitOk.status, 0, explicitOk.stderr + explicitOk.stdout);

    // Negative 1: unverified callee (`bad_helper` with syscall) fails closed.
    const badRes = runCli([
      "verify-leaf",
      "--elf", elfPath,
      "--symbol", "calls_bad",
      "--profile", "zerolang-func-v2",
      "--elf-calls", "auto",
    ]);
    assert.equal(badRes.status, 1);
    assert.equal((JSON.parse(badRes.stdout) as { code: string }).code, "elf-call-target-unverified");

    // Negative 2: unresolved direct call target fails closed.
    const missRes = runCli([
      "verify-leaf",
      "--elf", elfPath,
      "--symbol", "calls_missing",
      "--profile", "zerolang-func-v2",
      "--elf-calls", "auto",
    ]);
    assert.equal(missRes.status, 1);
    assert.equal((JSON.parse(missRes.stdout) as { code: string }).code, "elf-call-target-unresolved");

    // Negative 3: mutual recursion cycle fails closed.
    const cycRes = runCli([
      "verify-leaf",
      "--elf", elfPath,
      "--symbol", "ping",
      "--profile", "zerolang-func-v2",
      "--elf-calls", "auto",
    ]);
    assert.equal(cycRes.status, 1);
    assert.equal((JSON.parse(cycRes.stdout) as { code: string }).code, "elf-call-cycle");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
