/**
 * Auxiliary vector (`auxv`) and program-header mapping checks for `guest-exec --elf`.
 *
 * Uses hand-authored x86-64 ELF64 fixtures to inspect the exact stack vector built by
 * `build_program_stack()`, verifying `AT_PHENT == 56`, segment-checked `AT_PHDR`,
 * `AT_PAGESZ == 4096`, `AT_BASE == 0`, `AT_CLKTCK`, `AT_HWCAP`, `AT_HWCAP2`, `AT_EXECFN`,
 * intentional omission of `AT_SYSINFO_EHDR`, and fail-closed `elf-phdr-unmapped` refusals.
 */
import assert from "node:assert/strict";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { before, test } from "node:test";

import { DEFAULT_LIMITS, buildGuest, runElf, type ElfRequest } from "../src/host/guest-exec.ts";
import { CODE_VA, IMAGE_BASE, elfImage } from "./elf-fixture.ts";
import { runCli } from "./harness.ts";

/**
 * Hand-authored x86-64 routine that writes the first 320 bytes from `rsp` (`argc`,
 * `argv[0]`, NULL, NULL, and 18 auxv pairs) followed by the 6 bytes at `*argv[0]`
 * (`"image\0"`) to stdout, then exits 0.
 *
 *   48 89 e6                mov rsi, rsp
 *   ba 40 01 00 00          mov edx, 320
 *   bf 01 00 00 00          mov edi, 1
 *   b8 01 00 00 00          mov eax, 1
 *   0f 05                   syscall
 *   48 8b 74 24 08          mov rsi, [rsp + 8]
 *   ba 06 00 00 00          mov edx, 6
 *   bf 01 00 00 00          mov edi, 1
 *   b8 01 00 00 00          mov eax, 1
 *   0f 05                   syscall
 *   31 ff                   xor edi, edi
 *   b8 e7 00 00 00          mov eax, 231
 *   0f 05                   syscall
 */
const DUMP_AUXV_AND_EXECFN: string =
  "4889e6ba40010000bf01000000b8010000000f05" +
  "488b742408ba06000000bf01000000b8010000000f05" +
  "31ffb8e70000000f05";

/**
 * Hand-authored x86-64 routine that walks the auxiliary vector on `rsp`, locates `AT_PHDR`
 * (type 3), writes 56 bytes from that virtual address to stdout, and exits 0 (or 1 if absent).
 *
 *   00: 48 8b 04 24         mov rax, [rsp]
 *   04: 48 8d 74 c4 18      lea rsi, [rsp + rax*8 + 24]
 *   09: 48 8b 0e            mov rcx, [rsi]
 *   12: 48 83 f9 03         cmp rcx, 3
 *   16: 74 0b               je 29
 *   18: 48 85 c9            test rcx, rcx
 *   21: 74 1f               je 54
 *   23: 48 83 c6 10         add rsi, 16
 *   27: eb ec               jmp 9
 *   29: 48 8b 76 08         mov rsi, [rsi + 8]
 *   33: ba 38 00 00 00      mov edx, 56
 *   38: bf 01 00 00 00      mov edi, 1
 *   43: b8 01 00 00 00      mov eax, 1
 *   48: 0f 05               syscall
 *   50: 31 ff               xor edi, edi
 *   52: eb 05               jmp 59
 *   54: bf 01 00 00 00      mov edi, 1
 *   59: b8 e7 00 00 00      mov eax, 231
 *   64: 0f 05               syscall
 */
const DUMP_AT_PHDR_BYTES: string =
  "488b0424488d74c418488b0e4883f903740b4885c9741f4883c610ebec" +
  "488b7608ba38000000bf01000000b8010000000f0531ffeb05" +
  "bf01000000b8e70000000f05";

function write16(out: Uint8Array, at: number, value: number): void {
  out[at] = value & 0xff;
  out[at + 1] = (value >> 8) & 0xff;
}

function write32(out: Uint8Array, at: number, value: number): void {
  out[at] = value & 0xff;
  out[at + 1] = (value >>> 8) & 0xff;
  out[at + 2] = (value >>> 16) & 0xff;
  out[at + 3] = (value >>> 24) & 0xff;
}

function write64(out: Uint8Array, at: number, value: number): void {
  const lo = value >>> 0;
  const hi = Math.floor(value / 0x100000000) >>> 0;
  write32(out, at, lo);
  write32(out, at + 4, hi);
}

function writePhdr(
  out: Uint8Array,
  index: number,
  flags: number,
  offset: number,
  vaddr: number,
  fileSize: number,
  memSize: number,
): void {
  const at = 64 + index * 56;
  write32(out, at, 1); /* PT_LOAD */
  write32(out, at + 4, flags);
  write64(out, at + 8, offset);
  write64(out, at + 16, vaddr);
  write64(out, at + 24, vaddr);
  write64(out, at + 32, fileSize);
  write64(out, at + 40, memSize);
  write64(out, at + 48, 0x1000);
}

function hexBytes(hex: string): number[] {
  const out: number[] = [];
  for (let i = 0; i < hex.length; i += 2) {
    out.push(parseInt(hex.slice(i, i + 2), 16));
  }
  return out;
}

function readU64LE(buf: Buffer, at: number): bigint {
  return buf.readBigUInt64LE(at);
}

function elfRequest(elf: Uint8Array): ElfRequest {
  return {
    elf,
    argv: [],
    stdin: new Uint8Array(0),
    fixtureDir: null,
    allowSyscalls: "elf-static",
    limits: DEFAULT_LIMITS,
    maxCode: 16 * 1024 * 1024,
    maxInput: 1024 * 1024,
    stackBytes: 64 * 1024,
    requireNamespaces: false,
  };
}

/** Builds a minimal static ELF64 image with custom `PT_LOAD` segment entries. */
function customElf(
  entry: number,
  codeFileOff: number,
  codeHex: string,
  segments: readonly { flags: number; fileOff: number; vaddr: number; fileSize: number; memSize: number }[],
): Uint8Array {
  const code = hexBytes(codeHex);
  let total = Math.max(0x200, codeFileOff + code.length);
  for (const s of segments) {
    if (s.fileOff + s.fileSize > total) total = s.fileOff + s.fileSize;
  }
  const out = new Uint8Array(total);
  out[0] = 0x7f;
  out[1] = 0x45;
  out[2] = 0x4c;
  out[3] = 0x46;
  out[4] = 2;
  out[5] = 1;
  out[6] = 1;
  write16(out, 16, 2); /* ET_EXEC */
  write16(out, 18, 62); /* EM_X86_64 */
  write32(out, 20, 1);
  write64(out, 24, entry);
  write64(out, 32, 64); /* e_phoff */
  write16(out, 52, 64);
  write16(out, 54, 56);
  write16(out, 56, segments.length);
  write16(out, 58, 64);
  for (let i = 0; i < segments.length; i++) {
    const s = segments[i]!;
    writePhdr(out, i, s.flags, s.fileOff, s.vaddr, s.fileSize, s.memSize);
  }
  for (let i = 0; i < code.length; i++) {
    out[codeFileOff + i] = code[i]!;
  }
  return out;
}

const RUN_NATIVE = process.platform === "linux" && process.arch === "x64";

before(() => {
  if (!RUN_NATIVE) return;
  const built = buildGuest();
  assert.equal(built.error, "", `building native/guest-exec.c failed: ${built.detail}`);
});

test("guest-exec --elf emits accurate AT_PHENT, AT_PHDR, AT_CLKTCK, AT_HWCAP, AT_HWCAP2, AT_EXECFN, and omits AT_SYSINFO_EHDR", { skip: !RUN_NATIVE }, () => {
  const image = elfImage({ codeHex: DUMP_AUXV_AND_EXECFN });
  const reply = runElf(elfRequest(image));
  assert.equal(reply.error, "", `${reply.error} ${reply.detail}`);
  assert.equal(reply.run.outcome, "exited");
  assert.equal(reply.run.exit, 0);

  const raw = Buffer.from(reply.run.stdout, "hex");
  assert.equal(raw.length, 326);

  const argc = readU64LE(raw, 0);
  const argv0 = readU64LE(raw, 8);
  const argvEnd = readU64LE(raw, 16);
  const envEnd = readU64LE(raw, 24);
  assert.equal(argc, 1n);
  assert.equal(argvEnd, 0n);
  assert.equal(envEnd, 0n);

  const auxv = new Map<bigint, bigint>();
  let sawNull = false;
  for (let off = 32; off < 320; off += 16) {
    const type = readU64LE(raw, off);
    const val = readU64LE(raw, off + 8);
    if (type === 0n) {
      assert.equal(val, 0n);
      sawNull = true;
      break;
    }
    auxv.set(type, val);
  }
  assert.equal(sawNull, true, "auxv must terminate with AT_NULL");

  assert.equal(auxv.get(4n), 56n, "AT_PHENT must be 56 (e_phentsize), not PAGE");
  assert.equal(auxv.get(5n), 3n, "AT_PHNUM must match e_phnum");
  assert.equal(auxv.get(3n), BigInt(IMAGE_BASE + 64), "AT_PHDR must point to mapped program headers");
  assert.equal(auxv.get(6n), 4096n, "AT_PAGESZ must be 4096");
  assert.equal(auxv.get(7n), 0n, "AT_BASE must be 0");
  assert.equal(auxv.get(9n), BigInt(CODE_VA), "AT_ENTRY must match e_entry");
  assert.equal(auxv.get(17n), 100n, "AT_CLKTCK must be 100");
  assert.equal(auxv.has(16n), true, "AT_HWCAP must be present");
  assert.equal(auxv.has(26n), true, "AT_HWCAP2 must be present");
  assert.equal(auxv.get(31n), argv0, "AT_EXECFN must point to argv[0]");
  assert.equal(auxv.has(33n), false, "AT_SYSINFO_EHDR must be omitted");

  const execfnBytes = raw.subarray(320, 326);
  assert.equal(execfnBytes.toString("utf8"), "image\0");
});

test("guest-exec --elf resolves AT_PHDR from the covering PT_LOAD segment even when it is not segment 0", { skip: !RUN_NATIVE }, () => {
  /* Segment 0 maps executable code at 0x401000 (file_off 0x1000).
   * Segment 1 maps the ELF header and program headers at 0x405000 (file_off 0).
   * AT_PHDR must resolve to 0x405040 (not 0x401040) and hold the real program header bytes. */
  const image = customElf(0x401000, 0x1000, DUMP_AT_PHDR_BYTES, [
    { flags: 5, fileOff: 0x1000, vaddr: 0x401000, fileSize: 0x100, memSize: 0x100 },
    { flags: 4, fileOff: 0, vaddr: 0x405000, fileSize: 0x200, memSize: 0x200 },
  ]);

  const reply = runElf(elfRequest(image));
  assert.equal(reply.error, "", `${reply.error} ${reply.detail}`);
  assert.equal(reply.run.outcome, "exited");
  assert.equal(reply.run.exit, 0);

  const got = Buffer.from(reply.run.stdout, "hex");
  const expected = Buffer.from(image.subarray(64, 64 + 56));
  assert.equal(got.length, 56);
  assert.deepEqual(got, expected);
});

test("guest-exec --elf refuses an image whose program headers are not mapped by any PT_LOAD segment", { skip: !RUN_NATIVE }, () => {
  /* Only one PT_LOAD at file_off 0x1000, leaving e_phoff (64) unmapped. */
  const unmapped = customElf(0x401000, 0x1000, DUMP_AT_PHDR_BYTES, [
    { flags: 5, fileOff: 0x1000, vaddr: 0x401000, fileSize: 0x100, memSize: 0x100 },
  ]);
  const r1 = runElf(elfRequest(unmapped));
  assert.equal(r1.error, "elf-phdr-unmapped");

  /* Segment starts at p_offset 0x100, p_vaddr 0x400100 (same page as 0, but declared
   * [p_offset, p_offset + p_filesz) does not cover e_phoff 64). */
  const shifted = customElf(0x401000, 0x1000, DUMP_AT_PHDR_BYTES, [
    { flags: 4, fileOff: 0x100, vaddr: 0x400100, fileSize: 0x200, memSize: 0x200 },
    { flags: 5, fileOff: 0x1000, vaddr: 0x401000, fileSize: 0x100, memSize: 0x100 },
  ]);
  const r2 = runElf(elfRequest(shifted));
  assert.equal(r2.error, "elf-phdr-unmapped");

  /* Segment covers file offset 0..0x200 but lacks PF_R. */
  const unreadable = customElf(0x401000, 0x1000, DUMP_AT_PHDR_BYTES, [
    { flags: 0, fileOff: 0, vaddr: 0x400000, fileSize: 0x200, memSize: 0x200 },
    { flags: 5, fileOff: 0x1000, vaddr: 0x401000, fileSize: 0x100, memSize: 0x100 },
  ]);
  const r3 = runElf(elfRequest(unreadable));
  assert.equal(r3.error, "elf-phdr-unmapped");

  /* CLI `zero run-elf --unverified` reports the image refusal with exit code 1. */
  const dir = mkdtempSync(join(tmpdir(), "zerolang-auxv-cli-"));
  try {
    const path = join(dir, "unmapped.elf");
    writeFileSync(path, unmapped);
    const cliRes = runCli(["run-elf", "--elf", path, "--unverified", "--allow-no-namespaces"]);
    assert.equal(cliRes.status, 1);
    assert.match(cliRes.stderr, /"error":"elf-phdr-unmapped"/);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
