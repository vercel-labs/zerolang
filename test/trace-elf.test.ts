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
import { parseTraceElfMeta, runTraceElf } from "../src/trace/trace-elf.ts";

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

    // 9. Security regression #1: aliasing section headers cannot multiply symbol allocations!
    const aliasedShnum = 64;
    const baseSymElf = buildArm64ElfWithSymbols(arm64Loop, [
      { name: "_start", vaddr: 0x401000, size: 24 },
      { name: "loop_body", vaddr: 0x401004, size: 12 },
    ]);
    // Clone baseSymElf and append 64 section headers that all alias the same .symtab range
    const origShoff = baseSymElf[40]! | (baseSymElf[41]! << 8) | (baseSymElf[42]! << 16) | (baseSymElf[43]! << 24);
    const symShBytes = baseSymElf.subarray(origShoff + 2 * 64, origShoff + 3 * 64);
    const strShBytes = baseSymElf.subarray(origShoff + 3 * 64, origShoff + 4 * 64);
    const aliasedElf = new Uint8Array(origShoff + (aliasedShnum + 2) * 64);
    aliasedElf.set(baseSymElf.subarray(0, origShoff), 0);
    aliasedElf[60] = aliasedShnum + 2; aliasedElf[61] = 0; // e_shnum
    aliasedElf.set(strShBytes, origShoff + 1 * 64);
    for (let k = 0; k < aliasedShnum; k++) {
      const shCopy = new Uint8Array(symShBytes);
      shCopy[40] = 1; shCopy[41] = 0; shCopy[42] = 0; shCopy[43] = 0; // sh_link = 1 (.strtab)
      aliasedElf.set(shCopy, origShoff + (2 + k) * 64);
    }
    const aliasedMeta = parseTraceElfMeta(aliasedElf);
    assert.equal(aliasedMeta.symbols.length, 0, "duplicate/overlapping symtab sections must be rejected fail-closed");

    // 10. Security regression #2 & #3: trace-elf --project verifies ELF BEFORE execution & enforces explicitAllowSyscalls intersection!
    const projDir = join(dir, "proj");
    const createRes = runZero(["create", projDir, "--target", "linux-aarch64", "--range", "fn:0:64", "--leaf", "00 00 80 d2 c0 03 5f d6", "--allow-syscalls", "write,exit_group"]);
    assert.equal(createRes.status, 0, createRes.stdout + createRes.stderr);
    // Tampered / mismatched ELF passed with --project (without --unverified) MUST be refused by verifyElfAgainstProject before running!
    const verifyRefused = runTraceElf({
      elfPath,
      projectDir: projDir,
    });
    assert.equal(verifyRefused.ok, false, "trace-elf --project must refuse an ELF that fails verifyElfAgainstProject");
    assert.notEqual(verifyRefused.code, "traced");

    // With --project + --unverified (so project allowed_syscalls=["write","exit_group"] applies) AND narrower --allow-syscalls exit_group,
    // an ELF executing write (nr=64 on arm64) MUST trap with seccomp (proving explicitAllowSyscalls intersection is forwarded!).
    const writeArm64 = [
      0x20, 0x00, 0x80, 0xd2, // mov x0, #1 (stdout)
      0xe1, 0x03, 0x00, 0x91, // mov x1, sp
      0x22, 0x00, 0x80, 0xd2, // mov x2, #1
      0x08, 0x08, 0x80, 0xd2, // mov x8, #64 (SYS_write)
      0x01, 0x00, 0x00, 0xd4, // svc #0
      0xc8, 0x0b, 0x80, 0xd2, // mov x8, #94 (exit_group)
      0x01, 0x00, 0x00, 0xd4, // svc #0
    ];
    const writeElfPath = join(dir, "write.elf");
    writeFileSync(writeElfPath, buildArm64ElfWithSymbols(writeArm64, [{ name: "_start", vaddr: 0x401000, size: 28 }]));
    const narrowRes = runTraceElf({
      elfPath: writeElfPath,
      projectDir: projDir,
      unverified: true,
      allowSyscalls: "exit_group",
    });
    assert.equal(narrowRes.ok, false);
    assert.equal(narrowRes.outcome, "seccomp", "narrower --allow-syscalls must intersect project allowed_syscalls and trap write");
    assert.equal(narrowRes.seccompSyscall, 64);

    // Widening beyond project allowed_syscalls must still be refused fail-closed!
    const widenRes = runTraceElf({
      elfPath: writeElfPath,
      projectDir: projDir,
      unverified: true,
      allowSyscalls: "read,write,exit_group",
    });
    assert.equal(widenRes.ok, false);
    assert.equal(widenRes.code, "syscall-exceeds-verified");

    // 11. Review regression (PRRT_kwDOSejWrM7JH9EX / discussion_r5061223684):
    // standalone zerolang-func-v2 project uses layout="standalone" (never fails with "elf-envelope"!).
    const standProjDir = join(dir, "stand-proj");
    const standElfPath = join(dir, "stand.elf");
    const x64ExitCode = [0xb8, 0xe7, 0x00, 0x00, 0x00, 0x31, 0xff, 0x0f, 0x05]; // mov eax, 231; xor edi, edi; syscall
    const standElf = new Uint8Array(0x1040);
    standElf.set([
      0x7f, 0x45, 0x4c, 0x46, 2, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0,
      ...u16(2), ...u16(62), ...u32(1), ...u64(0x401000), ...u64(64), ...u64(0),
      ...u32(0), ...u16(64), ...u16(56), ...u16(1), ...u16(64), ...u16(0), ...u16(0),
    ], 0);
    standElf.set([...u32(1), ...u32(5), ...u64(0), ...u64(0x400000), ...u64(0x400000), ...u64(0x1040), ...u64(0x1040), ...u64(0x1000)], 64);
    standElf.set(x64ExitCode, 0x1000);
    writeFileSync(standElfPath, standElf);
    const standCreate = runZero([
      "create",
      standProjDir,
      "--target", "linux-x86_64",
      "--abi", "zerolang-func-v2",
      "--range", "entry:0:64",
      "--leaf", "31 c0 c3",
      "--allow-syscalls", "exit_group",
    ]);
    assert.equal(standCreate.status, 0, standCreate.stdout + standCreate.stderr);
    const standRes = runTraceElf({
      elfPath: standElfPath,
      projectDir: standProjDir,
    });
    assert.notEqual(standRes.code, "elf-envelope", "zerolang-func-v2 project must use layout=standalone, never elf-envelope");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("P3.3 zero trace-elf: tight AArch64 infinite loop stops on the CPU budget, not wall/instruction cap", () => {
  const spinArm64 = [0x00, 0x00, 0x00, 0x14]; // b . (branch to self, infinite loop)
  const dir = mkdtempSync(join(tmpdir(), "zerolang-p33-cpu-"));
  try {
    const elfPath = join(dir, "spin.elf");
    writeFileSync(elfPath, buildArm64ElfWithSymbols(spinArm64, [{ name: "_start", vaddr: 0x401000, size: 4 }]));

    // The CPU budget is enforced by different mechanisms per backend: on the in-process
    // arm64-emulator the step loop reports cpu-exceeded / trace-cpu-limit; on a native
    // guest-debug host (Linux AArch64 with the helper built) CPU exhaustion kills the guest
    // via RLIMIT_CPU, which surfaces as outcome "timeout" / code "trace-timeout". Both must
    // stop the spin long before the 10 s wall timeout, never hit the wall or instruction cap.
    for (let i = 0; i < 3; i++) {
      const start = Date.now();
      const res = runZero([
        "trace-elf",
        "--elf", elfPath,
        "--unverified",
        "--cpu-ms", "50",
        "--timeout-ms", "10000",
      ]);
      const wallMs = Date.now() - start;
      assert.equal(res.status, 1, res.stdout + res.stderr);
      const parsed = JSON.parse(res.stdout) as { code: string; outcome: string; backend: string };
      if (parsed.backend === "arm64-emu") {
        assert.equal(parsed.code, "trace-cpu-limit", "arm64-emu must report trace-cpu-limit");
        assert.equal(parsed.outcome, "cpu-exceeded");
      } else {
        assert.equal(parsed.backend, "guest-debug");
        assert.equal(parsed.outcome, "timeout", "native guest-debug CPU exhaustion (RLIMIT_CPU) surfaces as timeout");
      }
      assert.ok(wallMs < 8000, `CPU budget must stop a spin far before the 10 s wall timeout (took ${String(wallMs)} ms)`);
    }

    // Direct API: a caller-supplied small cpuMs stops the debugger on the CPU budget.
    const direct = runTraceElf({
      elfPath,
      unverified: true,
      cpuMs: 50,
      timeoutMs: 10_000,
    });
    assert.equal(direct.ok, false);
    if (direct.backend === "arm64-emu") {
      assert.equal(direct.outcome, "cpu-exceeded");
      assert.equal(direct.code, "trace-cpu-limit");
    } else {
      assert.equal(direct.outcome, "timeout");
    }
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("CLI: trace-elf accepts --allow-no-namespaces and traces ELF cleanly", () => {
  const dir = mkdtempSync(join(tmpdir(), "zerolang-trace-nons-"));
  try {
    // AArch64 exit_group(0): mov x0, #0; mov x8, #94; svc #0
    const exitArm64 = [
      0x00, 0x00, 0x80, 0xd2,
      0xc8, 0x0b, 0x80, 0xd2,
      0x01, 0x00, 0x00, 0xd4,
    ];
    const elfPath = join(dir, "exit0.elf");
    writeFileSync(elfPath, buildArm64ElfWithSymbols(exitArm64, [{ name: "_start", vaddr: 0x401000, size: 12 }]));
    const res = runZero(["trace-elf", "--elf", elfPath, "--unverified", "--allow-no-namespaces", "--max-steps", "8"]);
    assert.equal(res.status, 0, res.stderr + res.stdout);
    const parsed = JSON.parse(res.stdout) as { ok: boolean; code: string; exitCode: number };
    assert.equal(parsed.ok, true);
    assert.equal(parsed.code, "traced");
    assert.equal(parsed.exitCode, 0);

    // Negative: out-of-range --stack-bytes fails closed with exit 2.
    assert.equal(runZero(["trace-elf", "--elf", elfPath, "--unverified", "--stack-bytes", "0"]).status, 2);
    assert.equal(runZero(["trace-elf", "--elf", elfPath, "--unverified", "--stack-bytes", "999999999"]).status, 2);

    // Positive: --stack-bytes enforces RLIMIT_STACK on dynamic-PIE so deep recursion faults with SIGSEGV.
    if (process.platform === "linux" && process.arch === "x64") {
      const cSrc = join(dir, "deep.c");
      const bin = join(dir, "deep");
      writeFileSync(
        cSrc,
        "volatile int sink = 0;\n" +
          "__attribute__((noinline)) int rec(int n) { volatile char pad[256]; pad[0] = (char)n; pad[255] = (char)n; sink += pad[0] + pad[255]; return n > 0 ? rec(n - 1) + 1 : 0; }\n" +
          "int main(void) { return rec(4000) == 0; }\n",
      );
      const cc = spawnSync("clang", ["-O0", "-fPIE", "-pie", "-o", bin, cSrc], { encoding: "utf8" });
      if (cc.status === 0) {
        const resSo = runZero([
          "trace-elf",
          "--elf", bin,
          "--unverified",
          "--elf-mode", "dynamic-pie",
          "--allow-no-namespaces",
          "--stack-bytes", "262144",
        ]);
        assert.equal(resSo.status, 1, resSo.stderr + resSo.stdout);
        const soJson = JSON.parse(resSo.stdout) as { ok: boolean; outcome: string; signal: number };
        assert.equal(soJson.ok, false);
        assert.equal(soJson.outcome, "fault");
        assert.equal(soJson.signal, 11);
      }
    }
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
