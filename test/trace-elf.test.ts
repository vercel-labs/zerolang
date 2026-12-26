/**
 * P3.3 `zero trace-elf` CLI tests: sym:<name>[@hitN] resolution, --predict assertions,
 * compact delta-encoded step JSON, --break-syscall, --watch, --peek, and fail-closed refusals.
 */
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";

import { decodeDeltaSteps } from "../src/host/guest-debug.ts";

const ROOT = join(import.meta.dirname, "..");

function u16(v: number): number[] { return [v & 0xff, (v >>> 8) & 0xff]; }
function u32(v: number): number[] { return [v & 0xff, (v >>> 8) & 0xff, (v >>> 16) & 0xff, (v >>> 24) & 0xff]; }
function u64(lo: number, hi: number = 0): number[] { return [...u32(lo), ...u32(hi)]; }

/** Builds an AArch64 static ELF64 with .shstrtab, .strtab, and .symtab naming `_start` and `loop_body`. */
function buildArm64ElfWithSymbols(code: readonly number[], syms: readonly { name: string; vaddr: number; size: number }[]): Uint8Array {
  const vaddr = 0x400000;
  const codeOff = 0x1000;
  const entry = vaddr + codeOff;
  const codePad = Math.max(code.length, 64);

  // Build .shstrtab: "\0.text\0.symtab\0.strtab\0.shstrtab\0"
  const shstrtabBytes = new TextEncoder().encode("\0.text\0.symtab\0.strtab\0.shstrtab\0");
  const shNameText = 1;
  const shNameSymtab = 7;
  const shNameStrtab = 15;
  const shNameShstrtab = 23;

  // Build .strtab: "\0" + each symbol name + "\0"
  const strChunks: number[] = [0];
  const symNameOffs: number[] = [];
  const enc = new TextEncoder();
  for (const s of syms) {
    symNameOffs.push(strChunks.length);
    for (const b of enc.encode(s.name)) strChunks.push(b);
    strChunks.push(0);
  }
  const strtabBytes = new Uint8Array(strChunks);

  // Build .symtab: null entry + 1 entry per symbol (24 bytes each, Elf64_Sym)
  const symEntries: number[] = [];
  for (let i = 0; i < 24; i++) symEntries.push(0); // STN_UNDEF
  for (let i = 0; i < syms.length; i++) {
    const s = syms[i]!;
    symEntries.push(
      ...u32(symNameOffs[i]!), // st_name
      (1 << 4) | 2,            // st_info: STB_GLOBAL | STT_FUNC
      0,                       // st_other
      ...u16(1),               // st_shndx = .text (section 1)
      ...u64(s.vaddr),         // st_value
      ...u64(s.size),          // st_size
    );
  }
  const symtabBytes = new Uint8Array(symEntries);

  const align8 = (n: number): number => (n + 7) & ~7;
  const symtabOff = align8(codeOff + codePad);
  const strtabOff = align8(symtabOff + symtabBytes.length);
  const shstrtabOff = align8(strtabOff + strtabBytes.length);
  const shoff = align8(shstrtabOff + shstrtabBytes.length);
  const total = shoff + 5 * 64;

  const out = new Uint8Array(total);
  const ehdr = [
    0x7f, 0x45, 0x4c, 0x46, 2, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    ...u16(2), ...u16(183), ...u32(1), ...u64(entry), ...u64(64), ...u64(shoff),
    ...u32(0), ...u16(64), ...u16(56), ...u16(1), ...u16(64), ...u16(5), ...u16(4),
  ];
  const phdr = [
    ...u32(1), ...u32(5), ...u64(0), ...u64(vaddr), ...u64(vaddr),
    ...u64(codeOff + codePad), ...u64(codeOff + codePad), ...u64(0x1000),
  ];
  const shdr = (
    name: number, type: number, flags: number, addr: number, off: number,
    size: number, link: number, info: number, addralign: number, entsize: number,
  ): number[] => [
    ...u32(name), ...u32(type), ...u64(flags), ...u64(addr), ...u64(off),
    ...u64(size), ...u32(link), ...u32(info), ...u64(addralign), ...u64(entsize),
  ];

  out.set(ehdr, 0);
  out.set(phdr, 64);
  out.set(code, codeOff);
  out.set(symtabBytes, symtabOff);
  out.set(strtabBytes, strtabOff);
  out.set(shstrtabBytes, shstrtabOff);

  const shdrs = [
    ...shdr(0, 0, 0, 0, 0, 0, 0, 0, 0, 0),
    ...shdr(shNameText, 1, 6, entry, codeOff, code.length, 0, 0, 4, 0),
    ...shdr(shNameSymtab, 2, 0, 0, symtabOff, symtabBytes.length, 3, 1, 8, 24),
    ...shdr(shNameStrtab, 3, 0, 0, strtabOff, strtabBytes.length, 0, 0, 1, 0),
    ...shdr(shNameShstrtab, 3, 0, 0, shstrtabOff, shstrtabBytes.length, 0, 0, 1, 0),
  ];
  out.set(shdrs, shoff);
  return out;
}

function runZero(args: readonly string[]): { status: number | null; stdout: string; stderr: string } {
  const r = spawnSync(process.execPath, [join(ROOT, "src", "cli.ts"), ...args], { encoding: "utf8" });
  return { status: r.status, stdout: r.stdout, stderr: r.stderr };
}

test("P3.3 zero trace-elf: sym:<name>[@hitN], --predict pass/fail, delta step compression, --break-syscall, --peek, and fail-closed refusals", () => {
  // AArch64 loop: mov x0, #0; loop_body: add x0, x0, #1; cmp x0, #4; b.lt loop_body; mov x8, #94 (exit_group); svc #0
  const arm64Loop = [
    0x00, 0x00, 0x80, 0xd2, // 0x401000 (_start): mov x0, #0
    0x00, 0x04, 0x00, 0x91, // 0x401004 (loop_body): add x0, x0, #1
    0x1f, 0x10, 0x00, 0xf1, // 0x401008: cmp x0, #4
    0xcb, 0xff, 0xff, 0x54, // 0x40100c: b.lt 0x401004
    0xc8, 0x0b, 0x80, 0xd2, // 0x401010: mov x8, #94 (exit_group)
    0x01, 0x00, 0x00, 0xd4, // 0x401014: svc #0
  ];
  const elf = buildArm64ElfWithSymbols(arm64Loop, [
    { name: "_start", vaddr: 0x401000, size: 24 },
    { name: "loop_body", vaddr: 0x401004, size: 12 },
  ]);

  const dir = mkdtempSync(join(tmpdir(), "zerolang-p33-"));
  try {
    const elfPath = join(dir, "loop.elf");
    writeFileSync(elfPath, elf);

    // 1. Fail-closed: missing both --project and --unverified exits 2
    const noUnv = runZero(["trace-elf", "--elf", elfPath]);
    assert.equal(noUnv.status, 2);
    assert.equal(JSON.parse(noUnv.stdout).code, "unverified-elf-refused");

    // 2. Positive: sym:loop_body@hit2 + --step-from sym:_start + --max-steps 10 + --break-syscall + --peek + --predict
    const okRes = runZero([
      "trace-elf",
      "--elf", elfPath,
      "--unverified",
      "--allow-syscalls", "exit_group",
      "--break", "sym:loop_body@hit2",
      "--step-from", "sym:_start",
      "--max-steps", "10",
      "--break-syscall", "exit_group",
      "--peek", "0x401000:8",
      "--predict", "exit=4",
      "--predict", "outcome=returned",
      "--predict", "reg:x0=0x4",
      "--predict", "hit:sym:loop_body",
      "--predict", "syscall:exit_group",
    ]);
    assert.equal(okRes.status, 0, okRes.stdout + okRes.stderr);
    const okJson = JSON.parse(okRes.stdout) as {
      ok: boolean;
      code: string;
      stepEncoding: string;
      stepCount: number;
      deltaSteps: { pc: string; delta: Record<string, string> }[];
      predictionsPassed: boolean;
      predictions: { matched: boolean }[];
      peeks: { bytesHex: string }[];
    };
    assert.equal(okJson.ok, true);
    assert.equal(okJson.code, "traced");
    assert.equal(okJson.stepEncoding, "delta");
    assert.equal(okJson.stepCount, 10);
    assert.equal(okJson.predictionsPassed, true);
    assert.equal(okJson.predictions.length, 5);
    assert.equal(okJson.peeks[0]!.bytesHex, "000080d200040091");

    // 3. Delta compression check against --full-steps: round-trips identically and is >2x smaller!
    const fullRes = runZero([
      "trace-elf",
      "--elf", elfPath,
      "--unverified",
      "--allow-syscalls", "exit_group",
      "--step-from", "sym:_start",
      "--max-steps", "10",
      "--full-steps",
    ]);
    assert.equal(fullRes.status, 0, fullRes.stdout + fullRes.stderr);
    const fullJson = JSON.parse(fullRes.stdout) as {
      stepEncoding: string;
      steps: { pc: string; regs: Record<string, string> }[];
    };
    assert.equal(fullJson.stepEncoding, "full");
    assert.deepEqual(decodeDeltaSteps(okJson.deltaSteps), fullJson.steps);
    assert.ok(
      JSON.stringify(okJson.deltaSteps).length * 2 < JSON.stringify(fullJson.steps).length,
      "delta step JSON must be >2x smaller than full step JSON",
    );

    // 4. Negative: failing --predict exits 1 with predictionsPassed: false
    const badPred = runZero([
      "trace-elf",
      "--elf", elfPath,
      "--unverified",
      "--allow-syscalls", "exit_group",
      "--predict", "exit=99",
      "--predict", "reg:x0=0x99",
    ]);
    assert.equal(badPred.status, 1);
    const badPredJson = JSON.parse(badPred.stdout) as { code: string; predictionsPassed: boolean; predictions: { matched: boolean }[] };
    assert.equal(badPredJson.code, "prediction-failed");
    assert.equal(badPredJson.predictionsPassed, false);
    assert.equal(badPredJson.predictions.every((p) => !p.matched), true);

    // 5. Negative: unknown sym:<name> exits 1 with symbol-not-found
    const badSym = runZero([
      "trace-elf",
      "--elf", elfPath,
      "--unverified",
      "--break", "sym:does_not_exist",
    ]);
    assert.equal(badSym.status, 1);
    assert.equal(JSON.parse(badSym.stdout).code, "symbol-not-found");

    // 6. Negative: >256 B peek refused fail-closed with peek-too-large
    const bigPeek = runZero([
      "trace-elf",
      "--elf", elfPath,
      "--unverified",
      "--peek", "0x401000:512",
    ]);
    assert.equal(bigPeek.status, 1);
    assert.equal(JSON.parse(bigPeek.stdout).code, "peek-too-large");

    // 7. Review regression (discussion_r5060910616): fault/seccomp preserves steps, regs, peeks, and output!
    const secCode = [
      0x40, 0x05, 0x80, 0xd2, // 0x401000: mov x0, #42
      0x88, 0x15, 0x80, 0xd2, // 0x401004: mov x8, #172 (getpid - disallowed)
      0x01, 0x00, 0x00, 0xd4, // 0x401008: svc #0
    ];
    const secElfPath = join(dir, "sec.elf");
    writeFileSync(
      secElfPath,
      buildArm64ElfWithSymbols(secCode, [{ name: "_start", vaddr: 0x401000, size: 12 }]),
    );
    const secRes = runZero([
      "trace-elf",
      "--elf", secElfPath,
      "--unverified",
      "--allow-syscalls", "exit_group",
      "--break", "sym:_start",
      "--step-from", "sym:_start",
      "--max-steps", "4",
      "--peek", "0x401000:4",
    ]);
    assert.equal(secRes.status, 1);
    const secJson = JSON.parse(secRes.stdout) as {
      ok: boolean;
      code: string;
      outcome: string;
      regs: Record<string, string> | null;
      stepCount: number;
      deltaSteps: { pc: string; delta: Record<string, string> }[];
      peeks: { bytesHex: string }[];
    };
    assert.equal(secJson.ok, false);
    assert.equal(secJson.code, "trace-seccomp");
    assert.equal(secJson.outcome, "seccomp");
    assert.equal(secJson.regs?.["x0"], "0x2a", "regs must be preserved on seccomp/fault");
    assert.ok(secJson.stepCount >= 2 && secJson.deltaSteps.length >= 2, "steps must be preserved on seccomp/fault");
    assert.equal(secJson.peeks[0]?.bytesHex, "400580d2", "peeks must be preserved on seccomp/fault");

    // 8. Review regression (discussion_r5060910619): ET_DYN PIE hit:sym:<name> relocates by loadBias!
    const pieElf = buildArm64ElfWithSymbols(arm64Loop, [
      { name: "_start", vaddr: 0x1000, size: 24 },
      { name: "loop_body", vaddr: 0x1004, size: 12 },
    ]);
    // Patch ELF header e_type=3 (ET_DYN), e_entry=0x1000, PT_LOAD vaddr/paddr=0x0
    pieElf[16] = 3; pieElf[17] = 0;
    pieElf[24] = 0x00; pieElf[25] = 0x10; pieElf[26] = 0x00; pieElf[27] = 0x00;
    for (let k = 0; k < 16; k++) pieElf[64 + 16 + k] = 0; // p_vaddr=0, p_paddr=0
    const pieElfPath = join(dir, "pie.elf");
    writeFileSync(pieElfPath, pieElf);
    const pieRes = runZero([
      "trace-elf",
      "--elf", pieElfPath,
      "--unverified",
      "--allow-syscalls", "exit_group",
      "--break", "sym:loop_body@hit2",
      "--predict", "exit=4",
      "--predict", "hit:sym:loop_body",
    ]);
    assert.equal(pieRes.status, 0, pieRes.stdout + pieRes.stderr);
    const pieJson = JSON.parse(pieRes.stdout) as { ok: boolean; loadBias: string; predictionsPassed: boolean };
    assert.equal(pieJson.ok, true);
    assert.notEqual(pieJson.loadBias, "0x0");
    assert.equal(pieJson.predictionsPassed, true);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
