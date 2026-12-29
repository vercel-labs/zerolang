import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { test } from "node:test";

import { verifyElf, type AuthoredRange, type CatalogRange } from "../src/verify/elf.ts";
import { parseHexWithMap } from "../src/verify/source-map.ts";
import { ROOT } from "./harness.ts";

function writeU16(buf: Uint8Array, at: number, v: number): void {
  buf[at] = v & 0xff;
  buf[at + 1] = (v >> 8) & 0xff;
}

function writeU32(buf: Uint8Array, at: number, v: number): void {
  buf[at] = v & 0xff;
  buf[at + 1] = (v >>> 8) & 0xff;
  buf[at + 2] = (v >>> 16) & 0xff;
  buf[at + 3] = (v >>> 24) & 0xff;
}

function writeU64(buf: Uint8Array, at: number, v: number): void {
  writeU32(buf, at, v >>> 0);
  writeU32(buf, at + 4, Math.floor(v / 4294967296) >>> 0);
}

function hex(s: string): number[] {
  const clean = s.replace(/\s+/g, "");
  const out: number[] = [];
  for (let i = 0; i < clean.length; i += 2) {
    out.push(parseInt(clean.slice(i, i + 2), 16));
  }
  return out;
}

function rel32(fromVa: number, insnLen: number, targetVa: number): number[] {
  const d = (targetVa - (fromVa + insnLen)) | 0;
  return [d & 0xff, (d >> 8) & 0xff, (d >> 16) & 0xff, (d >> 24) & 0xff];
}

function loadCatalogHex(relPath: string): number[] {
  const p = join(ROOT, relPath);
  const parsed = parseHexWithMap(readFileSync(p, "utf8"), p);
  assert.equal(parsed.ok, true, `failed to parse ${relPath}`);
  return parsed.ok ? parsed.map.bytes : [];
}

const MAIN_VA = 0x2000;
const MMAP_VA = 0x2100;
const MUNMAP_VA = 0x2200;
const EXIT_VA = 0x2300;

function buildAllocPie(mainCode: readonly number[]): {
  image: number[];
  ranges: AuthoredRange[];
  catalog: CatalogRange[];
} {
  const mmapBytes = loadCatalogHex("catalog/sys/x86_64/mmap@0.0.0/x86_64/code.hex");
  const munmapBytes = loadCatalogHex("catalog/sys/x86_64/munmap@0.0.0/x86_64/code.hex");
  const exitBytes = loadCatalogHex("catalog/sys/x86_64/exit@0.0.0/x86_64/code.hex");
  const buf = new Uint8Array(0x2000);
  buf.fill(0xcc, 0x1000, 0x1400);

  // ELF64 ET_DYN header
  buf[0] = 0x7f; buf[1] = 0x45; buf[2] = 0x4c; buf[3] = 0x46;
  buf[4] = 2; buf[5] = 1; buf[6] = 1; buf[7] = 0;
  writeU16(buf, 16, 3); // ET_DYN
  writeU16(buf, 18, 62); // EM_X86_64
  writeU32(buf, 20, 1);
  writeU64(buf, 24, MAIN_VA);
  writeU64(buf, 32, 64);
  writeU16(buf, 52, 64);
  writeU16(buf, 54, 56);
  writeU16(buf, 56, 4);
  writeU16(buf, 58, 64);

  let ph = 64;
  // PH0: PT_LOAD R
  writeU32(buf, ph, 1); writeU32(buf, ph + 4, 4);
  writeU64(buf, ph + 8, 0); writeU64(buf, ph + 16, 0); writeU64(buf, ph + 24, 0);
  writeU64(buf, ph + 32, 64 + 4 * 56); writeU64(buf, ph + 40, 64 + 4 * 56); writeU64(buf, ph + 48, 0x1000);
  ph += 56;
  // PH1: PT_LOAD RX (file 0x1000 -> VA 0x2000, size 0x400)
  writeU32(buf, ph, 1); writeU32(buf, ph + 4, 5);
  writeU64(buf, ph + 8, 0x1000); writeU64(buf, ph + 16, MAIN_VA); writeU64(buf, ph + 24, MAIN_VA);
  writeU64(buf, ph + 32, 0x400); writeU64(buf, ph + 40, 0x400); writeU64(buf, ph + 48, 0x1000);
  ph += 56;
  // PH2: PT_LOAD RW
  writeU32(buf, ph, 1); writeU32(buf, ph + 4, 6);
  writeU64(buf, ph + 8, 0x2000); writeU64(buf, ph + 16, 0x4000); writeU64(buf, ph + 24, 0x4000);
  writeU64(buf, ph + 32, 0); writeU64(buf, ph + 40, 0x1000); writeU64(buf, ph + 48, 0x1000);
  ph += 56;
  // PH3: PT_GNU_STACK RW
  writeU32(buf, ph, 0x6474e551); writeU32(buf, ph + 4, 6);
  writeU64(buf, ph + 48, 16);

  for (let i = 0; i < mainCode.length; i++) buf[0x1000 + i] = mainCode[i]!;
  for (let i = 0; i < mmapBytes.length; i++) buf[0x1100 + i] = mmapBytes[i]!;
  for (let i = 0; i < munmapBytes.length; i++) buf[0x1200 + i] = munmapBytes[i]!;
  for (let i = 0; i < exitBytes.length; i++) buf[0x1300 + i] = exitBytes[i]!;

  return {
    image: Array.from(buf),
    ranges: [{ range_id: "main", file_offset: 0x1000, capacity: 0x100, used_length: mainCode.length, allowed_edges: [] }],
    catalog: [
      {
        range_id: "cat_mmap",
        file_offset: 0x1100,
        capacity: 0x100,
        used_length: mmapBytes.length,
        verification_mode: "audited_syscall_primitive",
        side_effect_class: "syscall:mmap_rw",
      },
      {
        range_id: "cat_munmap",
        file_offset: 0x1200,
        capacity: 0x100,
        used_length: munmapBytes.length,
        verification_mode: "audited_syscall_primitive",
        side_effect_class: "syscall:mmap_rw",
      },
      {
        range_id: "cat_exit",
        file_offset: 0x1300,
        capacity: 0x100,
        used_length: exitBytes.length,
        verification_mode: "audited_syscall_primitive",
        side_effect_class: "syscall:exit",
      },
    ],
  };
}

function emitMmapCall(curVa: number): number[] {
  const out: number[] = [];
  // xor edi, edi ; mov esi, 4096 ; mov edx, 3 ; mov ecx, 0x22 ; mov r8, -1 ; xor r9d, r9d ; call MMAP_VA
  out.push(...hex("31ff be 00100000 ba 03000000 b9 22000000 49c7c0 ffffffff 4531c9"));
  out.push(0xe8, ...rel32(curVa + out.length, 5, MMAP_VA));
  return out;
}

function emitMunmapCall(curVa: number): number[] {
  const out: number[] = [];
  // mov rdi, rbx ; mov esi, 4096 ; call MUNMAP_VA
  out.push(...hex("4889df be 00100000"));
  out.push(0xe8, ...rel32(curVa + out.length, 5, MUNMAP_VA));
  return out;
}

test("verifyElf automatically enforces alloc-liveness on mmap/munmap images without opt-in flag", () => {
  // 1. Negative: mmap -> save to rbx -> munmap(rbx, 4096) -> stale dereference mov eax, [rbx]
  const uafCode: number[] = [];
  uafCode.push(...emitMmapCall(MAIN_VA));
  uafCode.push(...hex("4885c0")); // test rax, rax
  const jsIdx = uafCode.length;
  uafCode.push(0x78, 0x00); // js fail
  uafCode.push(...hex("4889c3")); // mov rbx, rax
  uafCode.push(...emitMunmapCall(MAIN_VA + uafCode.length));
  uafCode.push(...hex("8b03")); // mov eax, [rbx] -> USE AFTER FREE!
  uafCode[jsIdx + 1] = uafCode.length - (jsIdx + 2);
  uafCode.push(...hex("31ff")); // xor edi, edi
  uafCode.push(0xe8, ...rel32(MAIN_VA + uafCode.length, 5, EXIT_VA)); // call exit
  uafCode.push(0xeb, 0xf7); // explicit terminator (unreachable after exit)

  const uafElf = buildAllocPie(uafCode);
  const uafRes = verifyElf(uafElf.image, {
    layout: "standalone",
    ranges: uafElf.ranges,
    catalog: uafElf.catalog,
    pinnedCatalog: ["cat_mmap", "cat_munmap", "cat_exit"],
  });
  assert.equal(uafRes.ok, false, "verifyElf must reject use-after-munmap by default without checkAllocLiveness opt-in");
  assert.equal(uafRes.code, "alloc-use-after-free", uafRes.message);

  // 2. Positive control: mmap -> save to rbx -> read [rbx] BEFORE munmap -> munmap(rbx, 4096) -> exit_group(0)
  const okCode: number[] = [];
  okCode.push(...emitMmapCall(MAIN_VA));
  okCode.push(...hex("4885c0"));
  const jsOkIdx = okCode.length;
  okCode.push(0x78, 0x00);
  okCode.push(...hex("4889c3"));
  okCode.push(...hex("8b03")); // safe live read before munmap
  okCode.push(...emitMunmapCall(MAIN_VA + okCode.length));
  okCode[jsOkIdx + 1] = okCode.length - (jsOkIdx + 2);
  okCode.push(...hex("31ff"));
  okCode.push(0xe8, ...rel32(MAIN_VA + okCode.length, 5, EXIT_VA));
  okCode.push(0xeb, 0xf7); // explicit terminator (unreachable after exit)

  const okElf = buildAllocPie(okCode);
  const okRes = verifyElf(okElf.image, {
    layout: "standalone",
    ranges: okElf.ranges,
    catalog: okElf.catalog,
    pinnedCatalog: ["cat_mmap", "cat_munmap", "cat_exit"],
  });
  assert.equal(okRes.ok, true, okRes.message);
});
