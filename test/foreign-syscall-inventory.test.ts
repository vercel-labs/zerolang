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

import {
  buildForeignSyscallInventory,
  LIBC_WRAPPER_SYSCALLS,
  MAX_SYMBOL_DECODE_BYTES,
  MAX_TOTAL_DECODED_BYTES,
  MAX_TOTAL_DECODED_INSNS,
} from "../src/foreign/syscall-inventory.ts";
import { isPermanentlyForbiddenSyscall, lookupSyscallCatalog } from "../src/verify/syscall-catalog.ts";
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

  const symtabOff = Math.max(0x2000, codeOff + ((codeLen + 15) & ~15));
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
  assert.equal(rep.site_count, 4);
  assert.equal(rep.false_positive_bytes_filtered, 1);
  assert.equal(rep.conditional_count, 2);
  assert.equal(rep.unknown_count, 2);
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

  assert.equal(bySym.get("imm_bytes"), undefined);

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

  // Also test staggered overlapping symbols at distinct fileOffsets whose cumulative decoded
  // instructions exceed MAX_TOTAL_DECODED_INSNS (2M): global decode budget caps total work and
  // classifies overflow sites fail-closed as "unknown".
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

test("LIBC_WRAPPER_SYSCALLS audit: expanded glibc/musl wrappers map only to canonical catalog entries and flag forbidden wrappers", () => {
  assert.ok(LIBC_WRAPPER_SYSCALLS.size >= 200, `expected >= 200 audited wrappers, got ${String(LIBC_WRAPPER_SYSCALLS.size)}`);
  LIBC_WRAPPER_SYSCALLS.forEach((syscalls, wrapper) => {
    assert.ok(syscalls.length > 0, `wrapper ${wrapper} must map to at least one syscall`);
    for (const sc of syscalls) {
      assert.notEqual(lookupSyscallCatalog(sc), null, `wrapper ${wrapper} maps to uncataloged syscall '${sc}'`);
    }
  });
  // Newly expanded fortified, filesystem, IPC, time/entropy, and memory wrappers
  assert.deepEqual(LIBC_WRAPPER_SYSCALLS.get("__read_chk"), ["read"]);
  assert.deepEqual(LIBC_WRAPPER_SYSCALLS.get("__openat_2"), ["openat"]);
  assert.deepEqual(LIBC_WRAPPER_SYSCALLS.get("readdir"), ["getdents64"]);
  assert.deepEqual(LIBC_WRAPPER_SYSCALLS.get("clock_gettime"), ["clock_gettime"]);
  assert.deepEqual(LIBC_WRAPPER_SYSCALLS.get("getrandom"), ["getrandom"]);
  assert.deepEqual(LIBC_WRAPPER_SYSCALLS.get("epoll_create"), ["epoll_create", "epoll_create1"]);
  assert.deepEqual(LIBC_WRAPPER_SYSCALLS.get("epoll_wait"), ["epoll_wait", "epoll_pwait"]);
  assert.deepEqual(LIBC_WRAPPER_SYSCALLS.get("epoll_pwait"), ["epoll_pwait"]);
  assert.deepEqual(LIBC_WRAPPER_SYSCALLS.get("eventfd"), ["eventfd", "eventfd2"]);
  assert.deepEqual(LIBC_WRAPPER_SYSCALLS.get("signalfd"), ["signalfd", "signalfd4"]);
  assert.deepEqual(LIBC_WRAPPER_SYSCALLS.get("pthread_mutex_lock"), ["futex"]);
  assert.deepEqual(LIBC_WRAPPER_SYSCALLS.get("malloc"), ["brk", "mmap"]);
  assert.deepEqual(LIBC_WRAPPER_SYSCALLS.get("creat"), ["creat"]);

  // Newly expanded permanently-forbidden wrappers must all trigger the permanent deny-list
  for (const wrapper of [
    "waitpid",
    "waitid",
    "fexecve",
    "clone3",
    "unshare",
    "setns",
    "mount",
    "umount",
    "chroot",
    "mknod",
    "klogctl",
    "killpg",
    "process_vm_readv",
    "pidfd_open",
    "keyctl",
    "reboot",
    "init_module",
  ]) {
    const mapped = LIBC_WRAPPER_SYSCALLS.get(wrapper);
    assert.ok(mapped !== undefined && mapped.length > 0, `missing forbidden wrapper ${wrapper}`);
    assert.ok(
      mapped.some((sc) => isPermanentlyForbiddenSyscall(sc)),
      `expected wrapper ${wrapper} -> ${JSON.stringify(mapped)} to flag permanently forbidden`,
    );
  }

  // Negative checks: dynamic variadic syscall(3) and POSIX syslog(3) must NOT be misattributed
  assert.equal(LIBC_WRAPPER_SYSCALLS.has("syscall"), false);
  assert.equal(LIBC_WRAPPER_SYSCALLS.has("syslog"), false);
});

/**
 * Builds a minimal synthetic ELF64 with `.dynsym`, `.dynstr`, `.rela.plt`, `.plt`, and `.text`
 * on either x86-64 (`machine = 62`) or AArch64 (`machine = 183`) for PLT/GOT wrapper parity tests.
 */
function buildSyntheticPltElf(opts: {
  machine: 62 | 183;
  imports: readonly string[];
}): Uint8Array {
  const pltOff = 0x1000;
  const pltVa = 0x401000;
  const textOff = 0x2000;
  const textVa = 0x402000;
  const gotVa = 0x404000;

  const stubStride = 16;
  const pltBytes = new Uint8Array(opts.imports.length * stubStride);
  const textBytes = new Uint8Array(opts.imports.length * 8 + 4);

  for (let i = 0; i < opts.imports.length; i++) {
    const stubVa = pltVa + i * stubStride;
    const gotSlotVa = gotVa + i * 8;
    const stubOff = i * stubStride;
    if (opts.machine === 62) {
      // endbr64 (f3 0f 1e fa); jmp qword ptr [rip + disp32] (ff 25 disp32)
      pltBytes[stubOff + 0] = 0xf3;
      pltBytes[stubOff + 1] = 0x0f;
      pltBytes[stubOff + 2] = 0x1e;
      pltBytes[stubOff + 3] = 0xfa;
      pltBytes[stubOff + 4] = 0xff;
      pltBytes[stubOff + 5] = 0x25;
      const disp = gotSlotVa - (stubVa + 4 + 6);
      w32(pltBytes, stubOff + 6, disp >>> 0);
      // .text: call rel32 (e8 rel32) at i * 8
      const callVa = textVa + i * 8;
      textBytes[i * 8] = 0xe8;
      w32(textBytes, i * 8 + 1, (stubVa - (callVa + 5)) >>> 0);
      textBytes[i * 8 + 5] = 0x90;
      textBytes[i * 8 + 6] = 0x90;
      textBytes[i * 8 + 7] = 0x90;
    } else {
      // bti c (d503245f); adrp x16, page; ldr x17, [x16, #off]; br x17 (d61f0220)
      w32(pltBytes, stubOff + 0, 0xd503245f);
      const adrpPc = stubVa + 4;
      const pageDelta = Math.floor(gotSlotVa / 4096) - Math.floor(adrpPc / 4096);
      const imm21 = pageDelta & 0x1fffff;
      const immlo = imm21 & 3;
      const immhi = (imm21 >>> 2) & 0x7ffff;
      const adrpWord = (0x90000010 | (immlo << 29) | (immhi << 5)) >>> 0;
      w32(pltBytes, stubOff + 4, adrpWord);
      const ldrImm12 = ((gotSlotVa & 0xfff) >>> 3) & 0xfff;
      const ldrWord = (0xf9400211 | (ldrImm12 << 10)) >>> 0;
      w32(pltBytes, stubOff + 8, ldrWord);
      w32(pltBytes, stubOff + 12, 0xd61f0220);
      // .text: bl imm26 at i * 8
      const callVa = textVa + i * 8;
      const imm26 = ((stubVa - callVa) >> 2) & 0x03ffffff;
      w32(textBytes, i * 8, ((0x25 << 26) | imm26) >>> 0);
      w32(textBytes, i * 8 + 4, 0xd503201f); // nop
    }
  }
  if (opts.machine === 62) {
    textBytes[opts.imports.length * 8] = 0xc3; // ret
  } else {
    w32(textBytes, opts.imports.length * 8, 0xd65f03c0); // ret
  }

  const dynstrBytes: number[] = [0];
  const symNameOffs: number[] = [];
  for (const name of opts.imports) {
    symNameOffs.push(dynstrBytes.length);
    for (let k = 0; k < name.length; k++) dynstrBytes.push(name.charCodeAt(k));
    dynstrBytes.push(0);
  }
  const dynsymOff = 0x2800;
  const dynsymSize = (1 + opts.imports.length) * 24;
  const dynstrOff = 0x2c00;
  const relaOff = 0x3000;
  const relaSize = opts.imports.length * 24;
  const shstrtabStr = "\0.plt\0.text\0.dynsym\0.dynstr\0.rela.plt\0.shstrtab\0";
  const shstrtabOff = 0x3400;
  const shoff = 0x3600;
  const shnum = 7;

  const buf = new Uint8Array(shoff + shnum * 64);
  buf[0] = 0x7f; buf[1] = 0x45; buf[2] = 0x4c; buf[3] = 0x46;
  buf[4] = 2; buf[5] = 1; buf[6] = 1;
  w16(buf, 16, 3); // ET_DYN
  w16(buf, 18, opts.machine);
  w32(buf, 20, 1);
  w64(buf, 24, textVa);
  w64(buf, 32, 64);
  w64(buf, 40, shoff);
  w16(buf, 52, 64);
  w16(buf, 54, 56);
  w16(buf, 56, 1);
  w16(buf, 58, 64);
  w16(buf, 60, shnum);
  w16(buf, 62, 6); // .shstrtab index

  // One executable PT_LOAD covering [pltOff, textOff + textBytes.length)
  const loadLen = textOff + textBytes.length - pltOff;
  w32(buf, 64 + 0, 1);
  w32(buf, 64 + 4, 5);
  w64(buf, 64 + 8, pltOff);
  w64(buf, 64 + 16, pltVa);
  w64(buf, 64 + 24, pltVa);
  w64(buf, 64 + 32, loadLen);
  w64(buf, 64 + 40, loadLen);
  w64(buf, 64 + 48, 0x1000);

  buf.set(pltBytes, pltOff);
  buf.set(textBytes, textOff);

  for (let i = 0; i < opts.imports.length; i++) {
    const off = dynsymOff + (i + 1) * 24;
    w32(buf, off + 0, symNameOffs[i]!);
    buf[off + 4] = (1 << 4) | 2;
  }
  for (let i = 0; i < dynstrBytes.length; i++) buf[dynstrOff + i] = dynstrBytes[i]!;

  const rType = opts.machine === 62 ? 7 : 1026; // JUMP_SLOT
  for (let i = 0; i < opts.imports.length; i++) {
    const off = relaOff + i * 24;
    w64(buf, off + 0, gotVa + i * 8);
    w32(buf, off + 8, rType);
    w32(buf, off + 12, i + 1);
  }
  for (let i = 0; i < shstrtabStr.length; i++) buf[shstrtabOff + i] = shstrtabStr.charCodeAt(i);

  const nameOff = (s: string): number => shstrtabStr.indexOf(s);
  // 1: .plt
  const s1 = shoff + 64 * 1;
  w32(buf, s1 + 0, nameOff(".plt")); w32(buf, s1 + 4, 1); w64(buf, s1 + 8, 6); w64(buf, s1 + 16, pltVa); w64(buf, s1 + 24, pltOff); w64(buf, s1 + 32, pltBytes.length);
  // 2: .text
  const s2 = shoff + 64 * 2;
  w32(buf, s2 + 0, nameOff(".text")); w32(buf, s2 + 4, 1); w64(buf, s2 + 8, 6); w64(buf, s2 + 16, textVa); w64(buf, s2 + 24, textOff); w64(buf, s2 + 32, textBytes.length);
  // 3: .dynsym
  const s3 = shoff + 64 * 3;
  w32(buf, s3 + 0, nameOff(".dynsym")); w32(buf, s3 + 4, 11); w64(buf, s3 + 24, dynsymOff); w64(buf, s3 + 32, dynsymSize); w32(buf, s3 + 40, 4); w64(buf, s3 + 56, 24);
  // 4: .dynstr
  const s4 = shoff + 64 * 4;
  w32(buf, s4 + 0, nameOff(".dynstr")); w32(buf, s4 + 4, 3); w64(buf, s4 + 24, dynstrOff); w64(buf, s4 + 32, dynstrBytes.length);
  // 5: .rela.plt
  const s5 = shoff + 64 * 5;
  w32(buf, s5 + 0, nameOff(".rela.plt")); w32(buf, s5 + 4, 4); w64(buf, s5 + 24, relaOff); w64(buf, s5 + 32, relaSize); w32(buf, s5 + 40, 3); w64(buf, s5 + 56, 24);
  // 6: .shstrtab
  const s6 = shoff + 64 * 6;
  w32(buf, s6 + 0, nameOff(".shstrtab")); w32(buf, s6 + 4, 3); w64(buf, s6 + 24, shstrtabOff); w64(buf, s6 + 32, shstrtabStr.length);
  return buf;
}

test("x86-64 and AArch64 PLT parity: resolves expanded glibc wrappers and flags newly covered forbidden wrappers", () => {
  const x64Elf = buildSyntheticPltElf({
    machine: 62,
    imports: ["clock_gettime@GLIBC_2.17", "__openat_2", "epoll_create", "epoll_wait", "waitpid", "unshare", "custom_app_fn"],
  });
  const x64Rep = buildForeignSyscallInventory(x64Elf);
  assert.equal(x64Rep.ok, true);
  if (!x64Rep.ok) return;
  assert.equal(x64Rep.plt_call_count, 7);
  assert.deepEqual(x64Rep.conditional_syscalls, [
    "clock_gettime",
    "epoll_create",
    "epoll_create1",
    "epoll_pwait",
    "epoll_wait",
    "openat",
    "unshare",
    "wait4",
  ]);
  assert.deepEqual(x64Rep.forbidden_candidates, ["unshare", "wait4"]);
  const customSym = x64Rep.imported_symbols.find((s) => s.symbol === "custom_app_fn");
  assert.deepEqual(customSym?.implied_syscalls, []);
  assert.equal(customSym?.permanently_forbidden, false);

  const armElf = buildSyntheticPltElf({
    machine: 183,
    imports: ["getrandom@GLIBC_2.25", "readdir", "pthread_mutex_lock", "fexecve", "mount"],
  });
  const armRep = buildForeignSyscallInventory(armElf);
  assert.equal(armRep.ok, true);
  if (!armRep.ok) return;
  assert.equal(armRep.plt_call_count, 5);
  assert.deepEqual(armRep.conditional_syscalls, ["execveat", "futex", "getdents64", "getrandom", "mount"]);
  assert.deepEqual(armRep.forbidden_candidates, ["execveat", "mount"]);
});

test("x86-64 and AArch64 intra-block constant propagation recovers indirect register/arith setups and fails closed on unsafe patterns", () => {
  // x86-64 positive cases:
  // 1. sub eax, eax; syscall; ret -> read (0)
  const x64SubZero = [0x29, 0xc0, 0x0f, 0x05, 0xc3];
  // 2. mov r10d, 231; mov eax, r10d; syscall; ret -> exit_group (231)
  const x64RegCopy = [0x41, 0xba, 0xe7, 0x00, 0x00, 0x00, 0x44, 0x89, 0xd0, 0x0f, 0x05, 0xc3];
  // 3. mov eax, 50; add eax, 9; syscall; ret -> execve (59, forbidden)
  const x64AddConst = [0xb8, 0x32, 0x00, 0x00, 0x00, 0x83, 0xc0, 0x09, 0x0f, 0x05, 0xc3];
  // x86-64 negative cases (must fail closed to "unknown"):
  // 4. partial-register write: mov eax, 60; mov al, 1; syscall; ret
  const x64PartialAl = [0xb8, 0x3c, 0x00, 0x00, 0x00, 0xb0, 0x01, 0x0f, 0x05, 0xc3];
  // 5. memory load: mov rax, [rdi]; syscall; ret
  const x64MemLoad = [0x48, 0x8b, 0x07, 0x0f, 0x05, 0xc3];
  // 6. branch target barrier: mov eax, 60; je +0; syscall; ret (je +0 targets syscall offset)
  const x64BranchBarrier = [0xb8, 0x3c, 0x00, 0x00, 0x00, 0x74, 0x00, 0x0f, 0x05, 0xc3];
  // 7. > u32 immediate: movabs rax, 0x10000003c; syscall; ret
  const x64WideImm = [0x48, 0xb8, 0x3c, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x0f, 0x05, 0xc3];

  const x64Elf = buildSyntheticElf({
    machine: 62,
    symbols: [
      { name: "sub_zero", bytes: x64SubZero },
      { name: "reg_copy", bytes: x64RegCopy },
      { name: "add_const", bytes: x64AddConst },
      { name: "partial_al", bytes: x64PartialAl },
      { name: "mem_load", bytes: x64MemLoad },
      { name: "branch_barrier", bytes: x64BranchBarrier },
      { name: "wide_imm", bytes: x64WideImm },
    ],
  });
  const x64Rep = buildForeignSyscallInventory(x64Elf);
  assert.equal(x64Rep.ok, true);
  if (!x64Rep.ok) return;
  const xBySym = new Map(x64Rep.sites.map((s) => [s.symbol, s]));
  assert.equal(xBySym.get("sub_zero")?.syscall_name, "read");
  assert.equal(xBySym.get("reg_copy")?.syscall_name, "exit_group");
  assert.equal(xBySym.get("add_const")?.syscall_name, "execve");
  assert.equal(xBySym.get("add_const")?.permanently_forbidden, true);
  assert.equal(xBySym.get("partial_al")?.status, "unknown");
  assert.equal(xBySym.get("mem_load")?.status, "unknown");
  assert.equal(xBySym.get("branch_barrier")?.status, "unknown");
  assert.equal(xBySym.get("wide_imm")?.status, "unknown");

  // AArch64 positive cases:
  // 1. movz w9, #94; mov w8, w9; svc #0; ret -> exit_group (94)
  const armRegCopy = [
    0xc9, 0x0b, 0x80, 0x52,
    0xe8, 0x03, 0x09, 0x2a,
    0x01, 0x00, 0x00, 0xd4,
    0xc0, 0x03, 0x5f, 0xd6,
  ];
  // 2. movz x8, #60; add x8, x8, #4; svc #0; ret -> write (64)
  const armAddConst = [
    0x88, 0x07, 0x80, 0xd2,
    0x08, 0x11, 0x00, 0x91,
    0x01, 0x00, 0x00, 0xd4,
    0xc0, 0x03, 0x5f, 0xd6,
  ];
  // 3. movz w9, #221; mov w8, w9; svc #0; ret -> execve (221, forbidden)
  const armExecveCopy = [
    0xa9, 0x1b, 0x80, 0x52,
    0xe8, 0x03, 0x09, 0x2a,
    0x01, 0x00, 0x00, 0xd4,
    0xc0, 0x03, 0x5f, 0xd6,
  ];
  // 4. eor x8, x8, x8; add x8, x8, #63; svc #0; ret -> read (63)
  const armEorZero = [
    0x08, 0x01, 0x08, 0xca,
    0x08, 0xfd, 0x00, 0x91,
    0x01, 0x00, 0x00, 0xd4,
    0xc0, 0x03, 0x5f, 0xd6,
  ];
  // 5. mov x8, xzr; add x8, x8, #64; svc #0; ret -> write (64)
  const armMovXzr = [
    0xe8, 0x03, 0x1f, 0xaa,
    0x08, 0x01, 0x01, 0x91,
    0x01, 0x00, 0x00, 0xd4,
    0xc0, 0x03, 0x5f, 0xd6,
  ];
  // AArch64 negative cases (must fail closed to "unknown"):
  // 6. ldr x8, [x0]; svc #0; ret
  const armMemLoad = [
    0x08, 0x00, 0x40, 0xf9,
    0x01, 0x00, 0x00, 0xd4,
    0xc0, 0x03, 0x5f, 0xd6,
  ];
  // 7. movz x9, #1; add x8, xzr, x9, lsl #6; svc #0; ret (shifted operand modifier -> fail closed)
  const armShiftedAdd = [
    0x29, 0x00, 0x80, 0xd2,
    0xe8, 0x1b, 0x09, 0x8b,
    0x01, 0x00, 0x00, 0xd4,
    0xc0, 0x03, 0x5f, 0xd6,
  ];
  // 8. movz x8, #94; b +4; svc #0; ret (branch barrier -> fail closed)
  const armBranchBarrier = [
    0xc8, 0x0b, 0x80, 0xd2,
    0x01, 0x00, 0x00, 0x14,
    0x01, 0x00, 0x00, 0xd4,
    0xc0, 0x03, 0x5f, 0xd6,
  ];

  const armElf = buildSyntheticElf({
    machine: 183,
    symbols: [
      { name: "arm_reg_copy", bytes: armRegCopy },
      { name: "arm_add_const", bytes: armAddConst },
      { name: "arm_execve_copy", bytes: armExecveCopy },
      { name: "arm_eor_zero", bytes: armEorZero },
      { name: "arm_mov_xzr", bytes: armMovXzr },
      { name: "arm_mem_load", bytes: armMemLoad },
      { name: "arm_shifted_add", bytes: armShiftedAdd },
      { name: "arm_branch_barrier", bytes: armBranchBarrier },
    ],
  });
  const armRep = buildForeignSyscallInventory(armElf);
  assert.equal(armRep.ok, true);
  if (!armRep.ok) return;
  const aBySym = new Map(armRep.sites.map((s) => [s.symbol, s]));
  assert.equal(aBySym.get("arm_reg_copy")?.syscall_name, "exit_group");
  assert.equal(aBySym.get("arm_add_const")?.syscall_name, "write");
  assert.equal(aBySym.get("arm_execve_copy")?.syscall_name, "execve");
  assert.equal(aBySym.get("arm_execve_copy")?.permanently_forbidden, true);
  assert.equal(aBySym.get("arm_eor_zero")?.syscall_name, "read");
  assert.equal(aBySym.get("arm_mov_xzr")?.syscall_name, "write");
  assert.equal(aBySym.get("arm_mem_load")?.status, "unknown");
  assert.equal(aBySym.get("arm_shifted_add")?.status, "unknown");
  assert.equal(aBySym.get("arm_branch_barrier")?.status, "unknown");
});

test("16 MiB decode budget decodes > 2 MiB images cleanly and still fails closed past per-symbol and 16 MiB caps", () => {
  assert.equal(MAX_TOTAL_DECODED_BYTES, 16 * 1024 * 1024);
  assert.equal(MAX_TOTAL_DECODED_INSNS, 2 * 1024 * 1024);

  // 1. Positive: 20 disjoint 160 KiB symbols (~3.1 MiB total, exceeding the old 2 MiB cap) using
  //    10-byte `movabs rcx, 0` instructions (16,384 insns/sym -> ~327k insns total, well under 2M).
  const symSize = 160 * 1024;
  const fillerCount = Math.floor((symSize - 8) / 10);
  const symTemplate = new Uint8Array(symSize);
  symTemplate.fill(0x90);
  for (let k = 0; k < fillerCount; k++) {
    symTemplate[k * 10] = 0x48;
    symTemplate[k * 10 + 1] = 0xb9; // movabs rcx, 0
  }
  const tail = [0xb8, 0xe7, 0x00, 0x00, 0x00, 0x0f, 0x05, 0xc3];
  for (let k = 0; k < tail.length; k++) symTemplate[symSize - 8 + k] = tail[k]!;

  const bigSyms: { name: string; bytes: readonly number[] }[] = [];
  const symArr = Array.from(symTemplate);
  for (let i = 0; i < 20; i++) {
    bigSyms.push({ name: `large_fn_${String(i)}`, bytes: symArr });
  }
  const bigElf = buildSyntheticElf({ machine: 62, symbols: bigSyms });
  const bigRep = buildForeignSyscallInventory(bigElf);
  assert.equal(bigRep.ok, true);
  if (!bigRep.ok) return;
  assert.equal(bigRep.site_count, 20);
  assert.equal(bigRep.conditional_count, 20);
  assert.equal(bigRep.unknown_count, 0);

  // 2. Negative: single symbol > MAX_SYMBOL_DECODE_BYTES fails closed with per-symbol cap reason.
  const hugeSymBytes = new Array<number>(MAX_SYMBOL_DECODE_BYTES + 16).fill(0x90);
  for (let k = 0; k < tail.length; k++) hugeSymBytes[hugeSymBytes.length - 8 + k] = tail[k]!;
  const hugeElf = buildSyntheticElf({
    machine: 62,
    symbols: [{ name: "too_big_fn", bytes: hugeSymBytes }],
  });
  const hugeRep = buildForeignSyscallInventory(hugeElf);
  assert.equal(hugeRep.ok, true);
  if (!hugeRep.ok) return;
  assert.equal(hugeRep.site_count, 1);
  assert.equal(hugeRep.unknown_count, 1);
  assert.equal(hugeRep.sites[0]!.reason, "enclosing symbol exceeds per-symbol decode size cap");

  // 3. Negative: 66 staggered overlapping 256 KiB symbols (~16.5 MiB total > 16 MiB cap, < 2M insns
  //    using 10-byte movabs instructions) hit the 16 MiB byte budget fail-closed.
  const codeOff = 0x1000;
  const codeVa = 0x401000;
  const staggerCount = 66;
  const baseBytes = 256 * 1024 - 1024; // ~255 KiB each -> 66 * 255 KiB > 16 MiB
  const codeLen = baseBytes + staggerCount * 10 + 16;
  const code = new Uint8Array(codeLen);
  code.fill(0x90);
  for (let pos = 0; pos + 10 <= baseBytes; pos += 10) {
    code[pos] = 0x48;
    code[pos + 1] = 0xb9; // movabs rcx, 0
  }
  for (let i = 0; i < staggerCount; i++) {
    const pos = baseBytes + i * 10;
    for (let k = 0; k < tail.length; k++) code[pos + k] = tail[k]!;
  }
  const strtab: number[] = [0];
  const nOffs: number[] = [];
  for (let i = 0; i < staggerCount; i++) {
    nOffs.push(strtab.length);
    const nm = "st_" + String(i);
    for (let k = 0; k < nm.length; k++) strtab.push(nm.charCodeAt(k));
    strtab.push(0);
  }
  const symtabOff = codeOff + ((codeLen + 15) & ~15);
  const symtabSize = (1 + staggerCount) * 24;
  const strtabOff = symtabOff + ((symtabSize + 15) & ~15);
  const shdrOff = strtabOff + ((strtab.length + 15) & ~15);
  const capBuf = new Uint8Array(shdrOff + 4 * 64);
  capBuf[0] = 0x7f; capBuf[1] = 0x45; capBuf[2] = 0x4c; capBuf[3] = 0x46;
  capBuf[4] = 2; capBuf[5] = 1; capBuf[6] = 1;
  w16(capBuf, 16, 2); w16(capBuf, 18, 62); w32(capBuf, 20, 1);
  w64(capBuf, 24, codeVa); w64(capBuf, 32, 64); w64(capBuf, 40, shdrOff);
  w16(capBuf, 52, 64); w16(capBuf, 54, 56); w16(capBuf, 56, 1); w16(capBuf, 58, 64); w16(capBuf, 60, 4);
  w32(capBuf, 64, 1); w32(capBuf, 68, 5);
  w64(capBuf, 72, codeOff); w64(capBuf, 80, codeVa); w64(capBuf, 88, codeVa);
  w64(capBuf, 96, codeLen); w64(capBuf, 104, codeLen); w64(capBuf, 112, 0x1000);
  capBuf.set(code, codeOff);
  for (let i = 0; i < staggerCount; i++) {
    const off = symtabOff + (i + 1) * 24;
    w32(capBuf, off, nOffs[i]!);
    capBuf[off + 4] = (1 << 4) | 2;
    w16(capBuf, off + 6, 1);
    const sOff = i * 10;
    const eOff = baseBytes + i * 10 + 8;
    w64(capBuf, off + 8, codeVa + sOff);
    w64(capBuf, off + 16, eOff - sOff);
  }
  for (let i = 0; i < strtab.length; i++) capBuf[strtabOff + i] = strtab[i]!;
  const sh1 = shdrOff + 64;
  w32(capBuf, sh1 + 4, 1); w64(capBuf, sh1 + 8, 6); w64(capBuf, sh1 + 16, codeVa); w64(capBuf, sh1 + 24, codeOff); w64(capBuf, sh1 + 32, codeLen);
  const sh2 = shdrOff + 128;
  w32(capBuf, sh2 + 4, 2); w64(capBuf, sh2 + 24, symtabOff); w64(capBuf, sh2 + 32, symtabSize); w32(capBuf, sh2 + 40, 3); w64(capBuf, sh2 + 56, 24);
  const sh3 = shdrOff + 192;
  w32(capBuf, sh3 + 4, 3); w64(capBuf, sh3 + 24, strtabOff); w64(capBuf, sh3 + 32, strtab.length);

  const capRep = buildForeignSyscallInventory(capBuf);
  assert.equal(capRep.ok, true);
  if (!capRep.ok) return;
  assert.equal(capRep.site_count, staggerCount);
  assert.ok(capRep.conditional_count >= 60, `expected >= 60 symbols decoded under 16 MiB cap, got ${String(capRep.conditional_count)}`);
  assert.ok(capRep.unknown_count >= 1, "expected symbols past 16 MiB byte budget to fail closed as unknown");
  assert.equal(capRep.sites.some((s) => s.reason === "global symbol decode budget exceeded"), true);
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
