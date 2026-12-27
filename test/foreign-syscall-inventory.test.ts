/**
 * Toolchain-free unit and CLI tests for `src/foreign/syscall-inventory.ts` and
 * `zero syscalls-inventory --elf <path>`.
 *
 * Verifies:
 * - Whole foreign binaries are NEVER reported as verified (`verified: false`, `whole_image_status: "unknown"`).
 * - Straight-line constant x86-64 (`syscall`) and AArch64 (`svc #0`) sites are classified as `"conditional"`.
 * - Dynamic syscall-register sites, `int 0x80` / `sysenter` / `svc #1`, and non-boundary `0f 05` bytes
 *   inside immediates are classified as `"unknown"`.
 * - Permanently forbidden syscall candidates (e.g. `execve`, `ptrace`) are surfaced in `forbidden_candidates`.
 * - Malformed ELFs and missing `--elf` fail closed with exact exit codes.
 */
import assert from "node:assert/strict";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";

import { buildForeignSyscallInventory } from "../src/foreign/syscall-inventory.ts";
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

function buildSyntheticElf(opts: {
  machine: number;
  symbols: readonly { name: string; bytes: readonly number[] }[];
}): Uint8Array {
  const codeOff = 0x1000;
  const codeVa = 0x401000;
  const codeChunks: number[] = [];
  const symMeta: { name: string; vaddr: number; size: number }[] = [];
  for (const s of opts.symbols) {
    while (codeChunks.length % 16 !== 0) codeChunks.push(0x90);
    symMeta.push({ name: s.name, vaddr: codeVa + codeChunks.length, size: s.bytes.length });
    for (const byte of s.bytes) codeChunks.push(byte);
  }
  const codeLen = Math.max(codeChunks.length, 16);

  const strtabBytes: number[] = [0];
  const nameOffsets: number[] = [];
  for (const s of symMeta) {
    nameOffsets.push(strtabBytes.length);
    for (let i = 0; i < s.name.length; i++) strtabBytes.push(s.name.charCodeAt(i));
    strtabBytes.push(0);
  }
  const symCount = 1 + symMeta.length;
  const symtabSize = symCount * 24;
  const strtabSize = strtabBytes.length;

  const symtabOff = 0x2000;
  const strtabOff = symtabOff + ((symtabSize + 15) & ~15);
  const shdrOff = strtabOff + ((strtabSize + 15) & ~15);
  const shnum = 4;
  const buf = new Uint8Array(shdrOff + shnum * 64);

  buf[0] = 0x7f; buf[1] = 0x45; buf[2] = 0x4c; buf[3] = 0x46;
  buf[4] = 2; buf[5] = 1; buf[6] = 1;
  w16(buf, 16, 2);
  w16(buf, 18, opts.machine);
  w32(buf, 20, 1);
  w64(buf, 24, codeVa);
  w64(buf, 32, 64);
  w64(buf, 40, shdrOff);
  w16(buf, 52, 64);
  w16(buf, 54, 56);
  w16(buf, 56, 1);
  w16(buf, 58, 64);
  w16(buf, 60, shnum);
  w16(buf, 62, 0);

  const ph = 64;
  w32(buf, ph + 0, 1);
  w32(buf, ph + 4, 5);
  w64(buf, ph + 8, codeOff);
  w64(buf, ph + 16, codeVa);
  w64(buf, ph + 24, codeVa);
  w64(buf, ph + 32, codeLen);
  w64(buf, ph + 40, codeLen);
  w64(buf, ph + 48, 0x1000);

  for (let i = 0; i < codeChunks.length; i++) buf[codeOff + i] = codeChunks[i] as number;

  for (let i = 0; i < symMeta.length; i++) {
    const s = symMeta[i]!;
    const off = symtabOff + (i + 1) * 24;
    w32(buf, off + 0, nameOffsets[i] as number);
    buf[off + 4] = (1 << 4) | 2;
    w16(buf, off + 6, 1);
    w64(buf, off + 8, s.vaddr);
    w64(buf, off + 16, s.size);
  }
  for (let i = 0; i < strtabBytes.length; i++) buf[strtabOff + i] = strtabBytes[i] as number;

  const sh1 = shdrOff + 64;
  w32(buf, sh1 + 4, 1); w64(buf, sh1 + 8, 6); w64(buf, sh1 + 16, codeVa); w64(buf, sh1 + 24, codeOff); w64(buf, sh1 + 32, codeLen);
  const sh2 = shdrOff + 128;
  w32(buf, sh2 + 4, 2); w64(buf, sh2 + 24, symtabOff); w64(buf, sh2 + 32, symtabSize); w32(buf, sh2 + 40, 3); w64(buf, sh2 + 56, 24);
  const sh3 = shdrOff + 192;
  w32(buf, sh3 + 4, 3); w64(buf, sh3 + 24, strtabOff); w64(buf, sh3 + 32, strtabSize);
  return buf;
}

test("x86-64 conditional syscall inventory classifies constant, dynamic, hidden-imm, and forbidden sites", () => {
  // 1. constant exit_group (231 = 0xe7): mov eax, 231; syscall; ret
  const exitGroupSym = [0xb8, 0xe7, 0x00, 0x00, 0x00, 0x0f, 0x05, 0xc3];
  // 2. constant execve (59 = 0x3b, permanently forbidden): mov eax, 59; syscall; ret
  const execveSym = [0xb8, 0x3b, 0x00, 0x00, 0x00, 0x0f, 0x05, 0xc3];
  // 3. dynamic syscall number from rdi: mov rax, rdi; syscall; ret
  const dynamicSym = [0x48, 0x89, 0xf8, 0x0f, 0x05, 0xc3];
  // 4. raw 0f 05 inside immediate: mov eax, 0x0000050f; ret (not a decoded syscall insn)
  const hiddenImmSym = [0xb8, 0x0f, 0x05, 0x00, 0x00, 0xc3];
  // 5. legacy int 0x80: mov eax, 1; int 0x80; ret
  const int80Sym = [0xb8, 0x01, 0x00, 0x00, 0x00, 0xcd, 0x80, 0xc3];

  const elf = buildSyntheticElf({
    machine: 62,
    symbols: [
      { name: "do_exit", bytes: exitGroupSym },
      { name: "do_execve", bytes: execveSym },
      { name: "do_dyn", bytes: dynamicSym },
      { name: "imm_bytes", bytes: hiddenImmSym },
      { name: "do_int80", bytes: int80Sym },
    ],
  });

  const rep = buildForeignSyscallInventory(elf);
  assert.equal(rep.ok, true);
  if (!rep.ok) return;

  assert.equal(rep.verified, false);
  assert.equal(rep.whole_image_status, "unknown");
  assert.equal(rep.inventory_status, "conditional");
  assert.equal(rep.target, "linux-x86_64");
  assert.equal(rep.site_count, 5);
  assert.equal(rep.conditional_count, 2);
  assert.equal(rep.unknown_count, 3);
  assert.deepEqual(rep.conditional_syscalls, ["execve", "exit_group"]);
  assert.deepEqual(rep.forbidden_candidates, ["execve"]);

  const bySym = new Map(rep.sites.map((s) => [s.symbol, s]));
  assert.equal(bySym.get("do_exit")?.status, "conditional");
  assert.equal(bySym.get("do_exit")?.syscall_name, "exit_group");
  assert.equal(bySym.get("do_exit")?.in_decoded_insn, true);

  assert.equal(bySym.get("do_execve")?.status, "conditional");
  assert.equal(bySym.get("do_execve")?.syscall_name, "execve");
  assert.equal(bySym.get("do_execve")?.permanently_forbidden, true);

  assert.equal(bySym.get("do_dyn")?.status, "unknown");
  assert.equal(bySym.get("do_dyn")?.in_decoded_insn, true);

  assert.equal(bySym.get("imm_bytes")?.status, "unknown");
  assert.equal(bySym.get("imm_bytes")?.in_decoded_insn, false);

  assert.equal(bySym.get("do_int80")?.status, "unknown");
  assert.equal(bySym.get("do_int80")?.encoding, "int80");
});

test("AArch64 conditional syscall inventory classifies constant svc #0, dynamic svc #0, and svc #1", () => {
  // 1. mov x8, #94 (exit_group on arm64); svc #0; ret
  // movz x8, #94 = 0xd2800bc8; svc #0 = 0xd4000001; ret = 0xd65f03c0
  const exitSym = [
    0xc8, 0x0b, 0x80, 0xd2,
    0x01, 0x00, 0x00, 0xd4,
    0xc0, 0x03, 0x5f, 0xd6,
  ];
  // 2. mov x8, x0 (dynamic); svc #0; ret (mov x8, x0 = orr x8, xzr, x0 = 0xaa0003e8)
  const dynSym = [
    0xe8, 0x03, 0x00, 0xaa,
    0x01, 0x00, 0x00, 0xd4,
    0xc0, 0x03, 0x5f, 0xd6,
  ];
  // 3. svc #1 = 0xd4000021; ret
  const badSvcSym = [
    0x21, 0x00, 0x00, 0xd4,
    0xc0, 0x03, 0x5f, 0xd6,
  ];

  const elf = buildSyntheticElf({
    machine: 183,
    symbols: [
      { name: "arm_exit", bytes: exitSym },
      { name: "arm_dyn", bytes: dynSym },
      { name: "arm_svc1", bytes: badSvcSym },
    ],
  });

  const rep = buildForeignSyscallInventory(elf);
  assert.equal(rep.ok, true);
  if (!rep.ok) return;

  assert.equal(rep.verified, false);
  assert.equal(rep.whole_image_status, "unknown");
  assert.equal(rep.inventory_status, "conditional");
  assert.equal(rep.target, "linux-aarch64");
  assert.equal(rep.site_count, 3);
  assert.equal(rep.conditional_count, 1);
  assert.equal(rep.unknown_count, 2);
  assert.deepEqual(rep.conditional_syscalls, ["exit_group"]);
});

test("security regression: overlapping symbols enforce global total-decoded-bytes budget without memory blowup", () => {
  // Build one 40 KiB executable segment filled with NOPs + 80 syscall sites, and define 80
  // distinct overlapping symbols of sizes 32 KiB .. 40 KiB each owning a different site.
  // Total symbol bytes > 2.5 MiB exceeds MAX_TOTAL_DECODED_BYTES (2 MiB), so decoding stops
  // cleanly at the global budget and classifies remaining sites fail-closed as "unknown".
  const codeOff = 0x1000;
  const codeVa = 0x401000;
  const basePrefix = 24576;
  const symCount = 100;
  const codeLen = basePrefix + symCount * 16 + 64;
  const code = new Uint8Array(codeLen);
  code.fill(0x90);
  // Place `mov eax, 231; syscall; ret` at offsets basePrefix + i*16 for i in 0..symCount-1
  const stub = [0xb8, 0xe7, 0x00, 0x00, 0x00, 0x0f, 0x05, 0xc3];
  for (let i = 0; i < symCount; i++) {
    const pos = basePrefix + i * 16;
    for (let k = 0; k < stub.length; k++) code[pos + k] = stub[k] as number;
  }

  const strtabBytes: number[] = [0];
  const nameOffs: number[] = [];
  for (let i = 0; i < symCount; i++) {
    nameOffs.push(strtabBytes.length);
    const nm = "ov_" + String(i);
    for (let k = 0; k < nm.length; k++) strtabBytes.push(nm.charCodeAt(k));
    strtabBytes.push(0);
  }
  const symtabOff = codeOff + codeLen;
  const symtabSize = (1 + symCount) * 24;
  const strtabOff = symtabOff + ((symtabSize + 15) & ~15);
  const shdrOff = strtabOff + ((strtabBytes.length + 15) & ~15);
  const buf = new Uint8Array(shdrOff + 4 * 64);

  buf[0] = 0x7f; buf[1] = 0x45; buf[2] = 0x4c; buf[3] = 0x46;
  buf[4] = 2; buf[5] = 1; buf[6] = 1;
  w16(buf, 16, 2); w16(buf, 18, 62); w32(buf, 20, 1);
  w64(buf, 24, codeVa); w64(buf, 32, 64); w64(buf, 40, shdrOff);
  w16(buf, 52, 64); w16(buf, 54, 56); w16(buf, 56, 1); w16(buf, 58, 64); w16(buf, 60, 4);

  w32(buf, 64, 1); w32(buf, 68, 5);
  w64(buf, 72, codeOff); w64(buf, 80, codeVa); w64(buf, 88, codeVa);
  w64(buf, 96, codeLen); w64(buf, 104, codeLen); w64(buf, 112, 0x1000);
  buf.set(code, codeOff);

  for (let i = 0; i < symCount; i++) {
    const off = symtabOff + (i + 1) * 24;
    w32(buf, off, nameOffs[i] as number);
    buf[off + 4] = (1 << 4) | 2;
    w16(buf, off + 6, 1);
    // Overlapping ranges [codeVa, codeVa + basePrefix + i*16 + 8) -> each site i has unique smallest enclosing symbol ov_i!
    w64(buf, off + 8, codeVa);
    w64(buf, off + 16, basePrefix + i * 16 + 8);
  }
  for (let i = 0; i < strtabBytes.length; i++) buf[strtabOff + i] = strtabBytes[i] as number;

  const sh1 = shdrOff + 64;
  w32(buf, sh1 + 4, 1); w64(buf, sh1 + 8, 6); w64(buf, sh1 + 16, codeVa); w64(buf, sh1 + 24, codeOff); w64(buf, sh1 + 32, codeLen);
  const sh2 = shdrOff + 128;
  w32(buf, sh2 + 4, 2); w64(buf, sh2 + 24, symtabOff); w64(buf, sh2 + 32, symtabSize); w32(buf, sh2 + 40, 3); w64(buf, sh2 + 56, 24);
  const sh3 = shdrOff + 192;
  w32(buf, sh3 + 4, 3); w64(buf, sh3 + 24, strtabOff); w64(buf, sh3 + 32, strtabBytes.length);

  const rep = buildForeignSyscallInventory(buf);
  assert.equal(rep.ok, true);
  if (!rep.ok) return;
  assert.equal(rep.site_count, symCount);
  assert.equal(rep.verified, false);
  assert.equal(rep.whole_image_status, "unknown");
  // All 80 overlapping symbols starting at `codeOff` deduplicated into one decode pass!
  assert.equal(rep.conditional_count, symCount);

  // Also test staggered overlapping symbols at distinct fileOffsets whose cumulative bytes > 2 MiB:
  // global decode budget caps total work and classifies overflow sites fail-closed as "unknown".
  const buf2 = buf.slice();
  for (let i = 0; i < symCount; i++) {
    const off = symtabOff + (i + 1) * 24;
    const startOff = i * 16;
    const endOff = basePrefix + i * 16 + 8;
    w64(buf2, off + 8, codeVa + startOff);
    w64(buf2, off + 16, endOff - startOff);
  }
  const rep2 = buildForeignSyscallInventory(buf2);
  assert.equal(rep2.ok, true);
  if (!rep2.ok) return;
  assert.equal(rep2.site_count, symCount);
  assert.equal(rep2.sites.some((s) => s.reason === "global symbol decode budget exceeded"), true);
});

test("CLI: zero syscalls-inventory --elf works and refuses missing/malformed inputs", () => {
  const dir = mkdtempSync(join(tmpdir(), "zerolang-sysinv-"));
  try {
    const elfPath = join(dir, "sample.elf");
    writeFileSync(
      elfPath,
      buildSyntheticElf({
        machine: 62,
        symbols: [
          { name: "do_write", bytes: [0xb8, 0x01, 0x00, 0x00, 0x00, 0x0f, 0x05, 0xc3] },
          { name: "do_exit", bytes: [0xb8, 0xe7, 0x00, 0x00, 0x00, 0x0f, 0x05, 0xc3] },
        ],
      }),
    );

    const ok = runCli(["syscalls-inventory", "--elf", elfPath]);
    assert.equal(ok.status, 0, ok.stderr + ok.stdout);
    const json = JSON.parse(ok.stdout) as {
      ok: boolean;
      verified: boolean;
      whole_image_status: string;
      inventory_status: string;
      conditional_syscalls: string[];
    };
    assert.equal(json.ok, true);
    assert.equal(json.verified, false);
    assert.equal(json.whole_image_status, "unknown");
    assert.equal(json.inventory_status, "conditional");
    assert.deepEqual(json.conditional_syscalls, ["exit_group", "write"]);

    const matched = runCli(["syscalls-inventory", "--elf", elfPath, "--match", "do_write"]);
    assert.equal(matched.status, 0, matched.stderr + matched.stdout);
    const matchedJson = JSON.parse(matched.stdout) as { site_count: number; conditional_syscalls: string[] };
    assert.equal(matchedJson.site_count, 1);
    assert.deepEqual(matchedJson.conditional_syscalls, ["write"]);

    const missingArg = runCli(["syscalls-inventory"]);
    assert.equal(missingArg.status, 2);

    const badPath = join(dir, "bad.elf");
    writeFileSync(badPath, "not an elf");
    const badRes = runCli(["syscalls-inventory", "--elf", badPath]);
    assert.equal(badRes.status, 1);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
