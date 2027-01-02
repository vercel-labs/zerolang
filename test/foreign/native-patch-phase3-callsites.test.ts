/**
 * Phase 3 (PR 3.1) tests for new-segment call-site retargeting (`--placement new-segment`),
 * relocated PHT (`PF_R`) + new `W^X` code segment (`PF_R|PF_X`) past `.bss`, untouched `orig_va`
 * fallback tail-jumps, address-taken audit (`target-address-taken` / `--allow-direct-callers-only`),
 * AArch64 64 KiB page alignment, and exact byte-for-byte revert.
 */
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";

import { applyNativePatch, revertNativePatch } from "../../src/foreign/native-patch-apply.ts";
import { auditTargetAddressTaken, readElf64LayoutForNewSegment } from "../../src/foreign/native-patch-callsites.ts";
import { checkNativePatch } from "../../src/foreign/native-patch-check.ts";
import { parseForeignElf } from "../../src/foreign/elf-symbols.ts";
import { archById } from "../../src/arch/descriptor.ts";
import {
  bytesToHexLower,
  computeExpectedOutputDigest,
  formatHexVa,
  parseNativePatchManifestJson,
  type NativePatchManifest,
} from "../../src/foreign/native-patch-manifest.ts";

const ZERO_BIN = process.env.ZERO_BIN ?? "";

function runCli(args: readonly string[]): { status: number; stdout: string; stderr: string } {
  const res =
    ZERO_BIN.length > 0
      ? spawnSync(ZERO_BIN, args, { encoding: "utf8" })
      : spawnSync(process.execPath, ["src/cli.ts", ...args], { encoding: "utf8" });
  return {
    status: res.status ?? -1,
    stdout: res.stdout ?? "",
    stderr: res.stderr ?? "",
  };
}

function sha256Hex(buf: Uint8Array): string {
  return "sha256:" + createHash("sha256").update(buf).digest("hex");
}

function fresh(tag: string): string {
  const dir = join(tmpdir(), `zero-p31-${tag}-${String(process.pid)}-${String(Date.now())}-${Math.random().toString(16).slice(2, 8)}`);
  mkdirSync(dir, { recursive: true });
  return dir;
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

function encodeI32LE(val: number): number[] {
  return [val & 0xff, (val >>> 8) & 0xff, (val >>> 16) & 0xff, (val >>> 24) & 0xff];
}

function hasClang(): boolean {
  const r = spawnSync("clang", ["--version"], { encoding: "utf8" });
  return r.status === 0;
}

/**
 * Builds a minimal hardened ET_DYN PIE ELF64 with:
 *   - PT_LOAD #0 RX (`0x1000` x86-64 / `0x10000` arm64) holding `syms`
 *   - PT_LOAD #1 RW with `.bss` (`p_memsz > p_filesz`)
 *   - PT_GNU_STACK RW (NX)
 *   - Optional `.dynsym`, `.rela.dyn`, `.init_array` sections for address-taken tests.
 */
function buildPhase3SyntheticPie(opts: {
  machine: 62 | 183;
  codeBytes: readonly number[];
  symbols: readonly { name: string; off: number; size: number; binding?: "local" | "global" }[];
  bssMemsz?: number;
  dynsymExportTarget?: boolean;
  relaAddendVa?: number | null;
  initArrayVa?: number | null;
}): Uint8Array {
  const isArm = opts.machine === 183;
  const baseVa = isArm ? 0x10000 : 0x1000;
  const codeOff = 0x1000;
  const codeLen = opts.codeBytes.length;
  const rwVa = isArm ? 0x20000 : 0x2000;
  const rwOff = codeLen <= 0x1000 ? 0x2000 : Math.ceil((codeOff + codeLen) / 0x1000) * 0x1000;
  const rwFilesz = 0x100;
  const rwMemsz = opts.bssMemsz ?? 0x4500; // `.bss` extends past rwVa + rwFilesz!

  const strtab: number[] = [0];
  const symNameOffs: number[] = [];
  for (let i = 0; i < opts.symbols.length; i++) {
    symNameOffs.push(strtab.length);
    const n = opts.symbols[i]!.name;
    for (let j = 0; j < n.length; j++) strtab.push(n.charCodeAt(j));
    strtab.push(0);
  }

  const shstrtab: number[] = [0];
  const addSh = (s: string): number => {
    const o = shstrtab.length;
    for (let i = 0; i < s.length; i++) shstrtab.push(s.charCodeAt(i));
    shstrtab.push(0);
    return o;
  };
  const shText = addSh(".text");
  const shSym = addSh(".symtab");
  const shStr = addSh(".strtab");
  const shShstr = addSh(".shstrtab");
  const shDynsym = opts.dynsymExportTarget ? addSh(".dynsym") : 0;
  const shRela = opts.relaAddendVa !== undefined && opts.relaAddendVa !== null ? addSh(".rela.dyn") : 0;
  const shInit = opts.initArrayVa !== undefined && opts.initArrayVa !== null ? addSh(".init_array") : 0;

  let cursor = rwOff + rwFilesz;
  const align16 = (x: number): number => (x + 15) & ~15;

  cursor = align16(cursor);
  const symtabOff = cursor;
  const symtabSize = (1 + opts.symbols.length) * 24;
  cursor = align16(symtabOff + symtabSize);

  const strtabOff = cursor;
  cursor = align16(strtabOff + strtab.length);

  let dynsymOff = 0;
  let dynsymSize = 0;
  if (opts.dynsymExportTarget) {
    dynsymOff = cursor;
    dynsymSize = 2 * 24;
    cursor = align16(dynsymOff + dynsymSize);
  }

  let relaOff = 0;
  let relaSize = 0;
  let relaVa = 0;
  if (opts.relaAddendVa !== undefined && opts.relaAddendVa !== null) {
    relaOff = rwOff + 0x20;
    relaVa = rwVa + 0x20;
    relaSize = 24;
  }

  let initOff = 0;
  let initSize = 0;
  if (opts.initArrayVa !== undefined && opts.initArrayVa !== null) {
    initOff = cursor;
    initSize = 8;
    cursor = align16(initOff + initSize);
  }

  const shstrOff = cursor;
  cursor = align16(shstrOff + shstrtab.length);

  const shdrOff = cursor;
  let shCount = 5; // null, .text, .symtab, .strtab, .shstrtab
  if (opts.dynsymExportTarget) shCount += 1;
  if (opts.relaAddendVa !== undefined && opts.relaAddendVa !== null) shCount += 1;
  if (opts.initArrayVa !== undefined && opts.initArrayVa !== null) shCount += 1;

  const buf = new Uint8Array(shdrOff + shCount * 64);

  // ELF64 header
  buf[0] = 0x7f; buf[1] = 0x45; buf[2] = 0x4c; buf[3] = 0x46;
  buf[4] = 2; buf[5] = 1; buf[6] = 1;
  w16(buf, 16, 3); // ET_DYN
  w16(buf, 18, opts.machine);
  w32(buf, 20, 1);
  w64(buf, 24, baseVa);
  w64(buf, 32, 64); // e_phoff
  w64(buf, 40, shdrOff);
  w16(buf, 52, 64);
  w16(buf, 54, 56);
  w16(buf, 56, 3); // PT_LOAD RX, PT_LOAD RW (.bss), PT_GNU_STACK RW
  w16(buf, 58, 64);
  w16(buf, 60, shCount);
  w16(buf, 62, 4); // .shstrtab index

  // PT_LOAD #0 RX
  w32(buf, 64 + 0, 1); w32(buf, 64 + 4, 5);
  w64(buf, 64 + 8, codeOff); w64(buf, 64 + 16, baseVa); w64(buf, 64 + 24, baseVa);
  w64(buf, 64 + 32, codeLen); w64(buf, 64 + 40, codeLen); w64(buf, 64 + 48, isArm ? 0x10000 : 0x1000);
  // PT_LOAD #1 RW with `.bss` (`rwMemsz > rwFilesz`)
  w32(buf, 120 + 0, 1); w32(buf, 120 + 4, 6);
  w64(buf, 120 + 8, rwOff); w64(buf, 120 + 16, rwVa); w64(buf, 120 + 24, rwVa);
  w64(buf, 120 + 32, rwFilesz); w64(buf, 120 + 40, rwMemsz); w64(buf, 120 + 48, isArm ? 0x10000 : 0x1000);
  // PT_GNU_STACK RW (NX)
  w32(buf, 176 + 0, 0x6474e551); w32(buf, 176 + 4, 6); w64(buf, 176 + 48, 0x10);

  for (let i = 0; i < codeLen; i++) buf[codeOff + i] = opts.codeBytes[i] as number;

  for (let i = 0; i < opts.symbols.length; i++) {
    const s = opts.symbols[i]!;
    const off = symtabOff + (i + 1) * 24;
    w32(buf, off + 0, symNameOffs[i]!);
    const bind = s.binding === "local" ? 0 : 1;
    buf[off + 4] = (bind << 4) | 2; // STT_FUNC
    w16(buf, off + 6, 1);
    w64(buf, off + 8, baseVa + s.off);
    w64(buf, off + 16, s.size);
  }
  for (let i = 0; i < strtab.length; i++) buf[strtabOff + i] = strtab[i] as number;
  for (let i = 0; i < shstrtab.length; i++) buf[shstrOff + i] = shstrtab[i] as number;

  if (opts.dynsymExportTarget) {
    const s0 = opts.symbols[0]!;
    const off = dynsymOff + 24;
    w32(buf, off + 0, symNameOffs[0]!);
    buf[off + 4] = (1 << 4) | 2; // STB_GLOBAL | STT_FUNC
    w16(buf, off + 6, 1);
    w64(buf, off + 8, baseVa + s0.off);
    w64(buf, off + 16, s0.size);
  }
  if (opts.relaAddendVa !== undefined && opts.relaAddendVa !== null) {
    w64(buf, relaOff + 0, rwVa); // r_offset
    w32(buf, relaOff + 8, isArm ? 1027 : 8); // R_*_RELATIVE
    w32(buf, relaOff + 12, 0); // sym=0
    w64(buf, relaOff + 16, opts.relaAddendVa);
  }
  if (opts.initArrayVa !== undefined && opts.initArrayVa !== null) {
    w64(buf, initOff, opts.initArrayVa);
  }

  const writeSh = (idx: number, name: number, type: number, flags: number, addr: number, off: number, size: number, link: number, info: number, align: number, entsize: number): void => {
    const p = shdrOff + idx * 64;
    w32(buf, p + 0, name); w32(buf, p + 4, type); w64(buf, p + 8, flags);
    w64(buf, p + 16, addr); w64(buf, p + 24, off); w64(buf, p + 32, size);
    w32(buf, p + 40, link); w32(buf, p + 44, info); w64(buf, p + 48, align); w64(buf, p + 56, entsize);
  };
  writeSh(1, shText, 1, 6, baseVa, codeOff, codeLen, 0, 0, 16, 0);
  writeSh(2, shSym, 2, 0, 0, symtabOff, symtabSize, 3, 1, 8, 24);
  writeSh(3, shStr, 3, 0, 0, strtabOff, strtab.length, 0, 0, 1, 0);
  writeSh(4, shShstr, 3, 0, 0, shstrOff, shstrtab.length, 0, 0, 1, 0);
  let nextIdx = 5;
  if (opts.dynsymExportTarget) {
    writeSh(nextIdx++, shDynsym, 11, 2, 0, dynsymOff, dynsymSize, 3, 1, 8, 24);
  }
  if (opts.relaAddendVa !== undefined && opts.relaAddendVa !== null) {
    writeSh(nextIdx++, shRela, 4, 2, relaVa, relaOff, relaSize, 2, 0, 8, 24);
  }
  if (opts.initArrayVa !== undefined && opts.initArrayVa !== null) {
    writeSh(nextIdx++, shInit, 14, 3, rwVa, initOff, initSize, 0, 0, 8, 8);
  }
  return buf;
}

test("Phase 3.1: real compiled Linux x86-64 dynamic PIE with .interp & .bss — new-segment larger replacement & guarded fallback execute natively under ld.so and revert byte-for-byte", {
  skip: process.platform !== "linux" || process.arch !== "x64" || !hasClang(),
}, () => {
  const dir = fresh("real-pie");
  try {
    const srcPath = join(dir, "pie_p3.c");
    const binPath = join(dir, "pie_p3");
    writeFileSync(
      srcPath,
      [
        "#include <stdint.h>",
        "#include <stdio.h>",
        "static volatile unsigned char big_bss[65536];",
        "__attribute__((noinline))",
        "static uint64_t hot_calc(uint64_t x) {",
        "  uint64_t acc = x * 3ULL;",
        "  return acc + 7ULL;",
        "}",
        "int main(void) {",
        "  big_bss[0] = 1;",
        "  big_bss[65535] = 2;",
        "  uint64_t a = hot_calc(5ULL);",
        "  uint64_t b = hot_calc(20ULL);",
        "  uint64_t c = hot_calc(0ULL);",
        "  printf(\"%llu %llu %llu %u %u\\n\",",
        "    (unsigned long long)a,",
        "    (unsigned long long)b,",
        "    (unsigned long long)c,",
        "    (unsigned)big_bss[0],",
        "    (unsigned)big_bss[65535]);",
        "  return 0;",
        "}",
        "",
      ].join("\n"),
    );
    const cc = spawnSync("clang", ["-O2", "-fPIE", "-pie", "-Wl,-z,relro,-z,now,-z,noexecstack", srcPath, "-o", binPath], {
      encoding: "utf8",
    });
    assert.equal(cc.status, 0, cc.stderr);

    // Baseline execution
    const baseRun = spawnSync(binPath, [], { encoding: "utf8" });
    assert.equal(baseRun.status, 0, baseRun.stderr);
    assert.equal(baseRun.stdout.trim(), "22 67 7 1 2");

    const origBytes = new Uint8Array(readFileSync(binPath));
    const origSha = sha256Hex(origBytes);
    const layoutRes = readElf64LayoutForNewSegment(origBytes, "linux-x86_64");
    assert.equal(layoutRes.ok, true, layoutRes.ok ? "" : layoutRes.message);
    const layout = layoutRes.layout;

    // 1A. Larger-than-slot pure replacement (padded with NOPs to 48 bytes > hot_calc's ~10 B slot):
    //     computes `x * 3 + 7` via `lea rax, [rdi + rdi*2 + 7]; nop*40; ret`
    const largerRepl = [0x48, 0x8d, 0x44, 0x7f, 0x07, ...new Array<number>(40).fill(0x90), 0xc3];
    const rChk1 = runCli([
      "native-patch-check",
      "--elf", binPath,
      "--symbol", "hot_calc",
      "--placement", "new-segment",
      "--hex", bytesToHexLower(largerRepl),
    ]);
    assert.equal(rChk1.status, 0, rChk1.stdout + rChk1.stderr);
    const chk1Obj = JSON.parse(rChk1.stdout) as {
      ok: boolean;
      fast_vaddr: string;
      direct_call_sites: number;
      fallback_jumps: number;
      target_symbol: { vaddr: string; file_offset: number; size: number };
      proposed_manifest: NativePatchManifest;
    };
    assert.equal(chk1Obj.ok, true);
    assert.ok(chk1Obj.direct_call_sites >= 3, `expected >= 3 call sites, got ${String(chk1Obj.direct_call_sites)}`);
    assert.equal(chk1Obj.fallback_jumps, 0);
    assert.ok(largerRepl.length > chk1Obj.target_symbol.size, "replacement should exceed original in-place slot size");

    const man1Path = join(dir, "man1.json");
    const patched1Path = join(dir, "pie_p3.patched1");
    const rcpt1Path = join(dir, "rcpt1.json");
    const rev1Path = join(dir, "pie_p3.reverted1");
    writeFileSync(man1Path, JSON.stringify(chk1Obj.proposed_manifest, null, 2));

    const rApp1 = runCli([
      "native-patch-apply",
      "--elf", binPath,
      "--manifest", man1Path,
      "--out", patched1Path,
      "--receipt", rcpt1Path,
    ]);
    assert.equal(rApp1.status, 0, rApp1.stdout + rApp1.stderr);

    // Confirm `orig_va` bytes in patched binary are 100% UNTOUCHED!
    const patched1Bytes = new Uint8Array(readFileSync(patched1Path));
    const slotStart = chk1Obj.target_symbol.file_offset;
    const slotEnd = slotStart + chk1Obj.target_symbol.size;
    assert.deepEqual(patched1Bytes.subarray(slotStart, slotEnd), origBytes.subarray(slotStart, slotEnd));

    // EXECUTE patched dynamic PIE natively under Linux ld.so!
    const run1 = spawnSync(patched1Path, [], { encoding: "utf8" });
    assert.equal(run1.status, 0, run1.stderr);
    assert.equal(run1.stdout.trim(), "22 67 7 1 2");

    // Exact byte-for-byte revert!
    const rRev1 = runCli([
      "native-patch-revert",
      "--elf", patched1Path,
      "--manifest", man1Path,
      "--out", rev1Path,
    ]);
    assert.equal(rRev1.status, 0, rRev1.stdout + rRev1.stderr);
    const rev1Bytes = new Uint8Array(readFileSync(rev1Path));
    assert.equal(rev1Bytes.length, origBytes.length);
    assert.equal(sha256Hex(rev1Bytes), origSha);

    // 1B. Guarded fast path at `fast_va` with fallback tail-jump (`jmp orig_va`) to untouched `orig_va`!
    //     Guard: `cmp rdi, 16 (48 83 ff 10); jae +10 (73 0a)` -> strictly read-only!
    //     Fast path (`x < 16`): `lea rax, [rdi + rdi*2 + 7] (48 8d 44 7f 07); add rax, 1000?` ->
    //       use `lea rax, [rdi + rdi*2 + 107] (48 8d 44 7f 6b); nop*4 (90*4); ret (c3)` (10 bytes!)
    //       so x=5 -> 122, x=0 -> 107 (proves fast_va ran for x < 16!),
    //     Fallback (`x >= 16` at offset 16): `jmp orig_va` (`e9 <rel32>`) ->
    //       x=20 -> untouched orig_va returns 67 (proves fallback tail-jumped cleanly to orig_va!)
    const fastVa = layout.rxVaddr;
    const origVa = parseInt(chk1Obj.target_symbol.vaddr, 16);
    const fbInsnOff = 16;
    const fbRel32 = origVa - (fastVa + fbInsnOff + 5);
    const guardedFastRepl = [
      0x48, 0x83, 0xff, 0x10,       // 0..4:   cmp rdi, 16
      0x73, 0x0a,                   // 4..6:   jae +10 -> offset 16 (fallback)
      0x48, 0x8d, 0x44, 0x7f, 0x6b, // 6..11:  lea rax, [rdi + rdi*2 + 107] (fast path marker +100!)
      0x90, 0x90, 0x90, 0x90,       // 11..15: nop*4
      0xc3,                         // 15..16: ret
      0xe9, ...encodeI32LE(fbRel32), // 16..21: jmp orig_va (untouched original!)
    ];
    const rChk2 = runCli([
      "native-patch-check",
      "--elf", binPath,
      "--symbol", "hot_calc",
      "--placement", "new-segment",
      "--hex", bytesToHexLower(guardedFastRepl),
      "--clobber-basis", "verified-callers-dead",
      "--extra-clobbers", "rflags",
      "--clobber-justification", "test fixture verifies guarded fast path + fallback tail-jump",
    ]);
    assert.equal(rChk2.status, 0, rChk2.stdout + rChk2.stderr);
    const chk2Obj = JSON.parse(rChk2.stdout) as {
      ok: boolean;
      fallback_jumps: number;
      proposed_manifest: NativePatchManifest;
    };
    assert.equal(chk2Obj.ok, true);
    assert.equal(chk2Obj.fallback_jumps, 1);

    const man2Path = join(dir, "man2.json");
    const patched2Path = join(dir, "pie_p3.patched2");
    const rev2Path = join(dir, "pie_p3.reverted2");
    writeFileSync(man2Path, JSON.stringify(chk2Obj.proposed_manifest, null, 2));
    const rApp2 = runCli(["native-patch-apply", "--elf", binPath, "--manifest", man2Path, "--out", patched2Path]);
    assert.equal(rApp2.status, 0, rApp2.stdout + rApp2.stderr);

    // Execute patched PIE natively under Linux ld.so:
    //   hot_calc(5)  -> fast_va -> 122
    //   hot_calc(20) -> fallback `jmp orig_va` -> untouched orig_va -> 67
    //   hot_calc(0)  -> fast_va -> 107
    //   big_bss[0]=1, big_bss[65535]=2
    const run2 = spawnSync(patched2Path, [], { encoding: "utf8" });
    assert.equal(run2.status, 0, run2.stderr);
    assert.equal(run2.stdout.trim(), "122 67 107 1 2");

    // Exact byte-for-byte revert!
    const rRev2 = runCli(["native-patch-revert", "--elf", patched2Path, "--manifest", man2Path, "--out", rev2Path]);
    assert.equal(rRev2.status, 0, rRev2.stdout + rRev2.stderr);
    assert.equal(sha256Hex(new Uint8Array(readFileSync(rev2Path))), origSha);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("Phase 3.1: AArch64 new-segment enforces 64 KiB page alignment (0x10000), retargets bl imm26, validates b orig_va fallback, and reverts byte-for-byte", () => {
  const dir = fresh("arm64-p3");
  try {
    // baseVa = 0x10000:
    //   0x10000..0x10008: fn_target (`add x0, x0, x0, lsl #1; ret` = 00 04 00 8b c0 03 5f d6)
    //   0x10008..0x10018: caller (`bl -8` = 0x97fffffe; `bl -12` = 0x97fffffd; `ret` = 0xd65f03c0; `nop`)
    const code = [
      0x00, 0x04, 0x00, 0x8b, // add x0, x0, x0, lsl #1
      0xc0, 0x03, 0x5f, 0xd6, // ret
      0xfe, 0xff, 0xff, 0x97, // bl 0x10000 (from 0x10008)
      0xfd, 0xff, 0xff, 0x97, // bl 0x10000 (from 0x1000c)
      0xc0, 0x03, 0x5f, 0xd6, // ret
      0x1f, 0x20, 0x03, 0xd5, // nop
    ];
    const elfBytes = buildPhase3SyntheticPie({
      machine: 183,
      codeBytes: code,
      symbols: [
        { name: "fn_target", off: 0, size: 8, binding: "global" },
        { name: "caller", off: 8, size: 16, binding: "global" },
      ],
      bssMemsz: 0x12000, // RW at 0x20000..0x32000 -> roVaddr=0x40000, rxVaddr=0x50000!
    });
    const elfPath = join(dir, "arm64.elf");
    writeFileSync(elfPath, elfBytes);

    const layoutRes = readElf64LayoutForNewSegment(elfBytes, "linux-aarch64");
    assert.equal(layoutRes.ok, true);
    assert.equal(layoutRes.layout.pageSize, 0x10000);
    assert.equal(layoutRes.layout.roVaddr % 0x10000, 0);
    assert.equal(layoutRes.layout.rxVaddr % 0x10000, 0);
    assert.equal(layoutRes.layout.roVaddr, 0x40000);
    assert.equal(layoutRes.layout.rxVaddr, 0x50000);

    // Guarded AArch64 replacement at 0x50000 with `cbz x0, +8` -> `b 0x10000` (delta = -0x4000c = -65539 * 4)
    const fbOff = 12;
    const fbDelta = 0x10000 - (0x50000 + fbOff);
    const fbWord = (0x14000000 | (((fbDelta / 4) | 0) & 0x03ffffff)) >>> 0;
    const armRepl = [
      0x60, 0x00, 0x00, 0xb4, // 0:  cbz x0, +12 (offset 12 = fallback!)
      0x00, 0x04, 0x00, 0x8b, // 4:  add x0, x0, x0, lsl #1
      0xc0, 0x03, 0x5f, 0xd6, // 8:  ret
      fbWord & 0xff, (fbWord >>> 8) & 0xff, (fbWord >>> 16) & 0xff, (fbWord >>> 24) & 0xff, // 12: b 0x10000
    ];

    const rChk = runCli([
      "native-patch-check", "--elf", elfPath, "--symbol", "fn_target",
      "--placement", "new-segment", "--hex", bytesToHexLower(armRepl),
    ]);
    assert.equal(rChk.status, 0, rChk.stdout + rChk.stderr);
    const chkObj = JSON.parse(rChk.stdout) as {
      fast_vaddr: string;
      direct_call_sites: number;
      fallback_jumps: number;
      proposed_manifest: NativePatchManifest;
    };
    assert.equal(chkObj.fast_vaddr, "0x50000");
    assert.equal(chkObj.direct_call_sites, 2);
    assert.equal(chkObj.fallback_jumps, 1);

    const manPath = join(dir, "arm64-man.json");
    const outPath = join(dir, "arm64-patched.elf");
    const revPath = join(dir, "arm64-reverted.elf");
    writeFileSync(manPath, JSON.stringify(chkObj.proposed_manifest, null, 2));
    const rApp = runCli(["native-patch-apply", "--elf", elfPath, "--manifest", manPath, "--out", outPath]);
    assert.equal(rApp.status, 0, rApp.stdout + rApp.stderr);
    const rRev = runCli(["native-patch-revert", "--elf", outPath, "--manifest", manPath, "--out", revPath]);
    assert.equal(rRev.status, 0, rRev.stdout + rRev.stderr);
    assert.equal(sha256Hex(new Uint8Array(readFileSync(revPath))), sha256Hex(elfBytes));
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("Phase 3.1: address-taken targets refused fail-closed by default (lea [rip], .rela.dyn, .init_array, .dynsym); --allow-direct-callers-only opts in", () => {
  const dir = fresh("addr-taken");
  try {
    const replHex = "488d047fc3"; // lea rax, [rdi + rdi*2]; ret
    // fn_target at 0x1000 (5 B): lea rax, [rdi + rdi*2]; ret
    // caller at 0x1008: call 0x1000 (e8 f3 ff ff ff); ret (c3)
    const baseCode = [
      0x48, 0x8d, 0x04, 0x7f, 0xc3, 0x90, 0x90, 0x90,
      0xe8, 0xf3, 0xff, 0xff, 0xff, 0xc3, 0x90, 0x90,
    ];
    // Variant with `lea rax, [rip - 21]` at 0x100e -> 0x1015 - 21 = 0x1000!
    const leaCode = [
      0x48, 0x8d, 0x04, 0x7f, 0xc3, 0x90, 0x90, 0x90,
      0xe8, 0xf3, 0xff, 0xff, 0xff, 0x90,
      0x48, 0x8d, 0x05, 0xeb, 0xff, 0xff, 0xff, // lea rax, [rip - 21] -> 0x1000!
      0xc3,
    ];

    const cases: readonly { label: string; elf: Uint8Array }[] = [
      {
        label: "pcrel_lea",
        elf: buildPhase3SyntheticPie({
          machine: 62,
          codeBytes: leaCode,
          symbols: [
            { name: "fn_target", off: 0, size: 5, binding: "local" },
            { name: "caller", off: 8, size: leaCode.length - 8, binding: "global" },
          ],
        }),
      },
      {
        label: "rela_dyn",
        elf: buildPhase3SyntheticPie({
          machine: 62,
          codeBytes: baseCode,
          symbols: [
            { name: "fn_target", off: 0, size: 5, binding: "local" },
            { name: "caller", off: 8, size: 8, binding: "global" },
          ],
          relaAddendVa: 0x1000,
        }),
      },
      {
        label: "init_array",
        elf: buildPhase3SyntheticPie({
          machine: 62,
          codeBytes: baseCode,
          symbols: [
            { name: "fn_target", off: 0, size: 5, binding: "local" },
            { name: "caller", off: 8, size: 8, binding: "global" },
          ],
          initArrayVa: 0x1000,
        }),
      },
      {
        label: "dynsym_export",
        elf: buildPhase3SyntheticPie({
          machine: 62,
          codeBytes: baseCode,
          symbols: [
            { name: "fn_target", off: 0, size: 5, binding: "global" },
            { name: "caller", off: 8, size: 8, binding: "global" },
          ],
          dynsymExportTarget: true,
        }),
      },
    ];

    for (let i = 0; i < cases.length; i++) {
      const tc = cases[i]!;
      const elfPath = join(dir, `${tc.label}.elf`);
      writeFileSync(elfPath, tc.elf);

      // Default: MUST FAIL CLOSED with `target-address-taken`
      const rDef = runCli([
        "native-patch-check", "--elf", elfPath, "--symbol", "fn_target",
        "--placement", "new-segment", "--hex", replHex,
      ]);
      assert.equal(rDef.status, 1, `expected default refusal for ${tc.label}`);
      assert.equal((JSON.parse(rDef.stdout) as { code: string }).code, "target-address-taken");

      // With `--allow-direct-callers-only`: MUST PASS check & apply, recording `direct_callers_only: true`
      const rOpt = runCli([
        "native-patch-check", "--elf", elfPath, "--symbol", "fn_target",
        "--placement", "new-segment", "--allow-direct-callers-only", "--hex", replHex,
      ]);
      assert.equal(rOpt.status, 0, `${tc.label} opt-in failed: ${rOpt.stdout}${rOpt.stderr}`);
      const optObj = JSON.parse(rOpt.stdout) as {
        address_taken_refs: { kind: string }[];
        proposed_manifest: NativePatchManifest;
      };
      assert.ok(optObj.address_taken_refs.length >= 1);
      assert.equal(optObj.proposed_manifest.direct_callers_only, true);

      // Apply without `direct_callers_only` flag in hand-edited manifest -> STILL REFUSED by apply!
      const badMan: NativePatchManifest = { ...optObj.proposed_manifest };
      delete badMan.direct_callers_only;
      const rBadApp = applyNativePatch(tc.elf, badMan);
      assert.equal(rBadApp.ok, false);
      if (rBadApp.ok === false) assert.equal(rBadApp.code, "target-address-taken");

      // Apply with `direct_callers_only: true` -> PASSES!
      const rGoodApp = applyNativePatch(tc.elf, optObj.proposed_manifest);
      assert.equal(rGoodApp.ok, true, rGoodApp.ok ? "" : rGoodApp.message);
      if (rGoodApp.ok) assert.equal(rGoodApp.receipt.direct_callers_only, true);
    }
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("Phase 3.1: fail-closed security matrix (.bss overlap, page misalignment, W^X, tampered PHT, orig-slot touch, impure fallback guard, unsymbolized caller, gap padding)", () => {
  const dir = fresh("sec-matrix");
  try {
    const baseCode = [
      0x48, 0x8d, 0x04, 0x7f, 0xc3, 0x90, 0x90, 0x90, // 0x1000: fn_target
      0xe8, 0xf3, 0xff, 0xff, 0xff, 0xc3, 0x90, 0x90, // 0x1008: caller
    ];
    const elfBytes = buildPhase3SyntheticPie({
      machine: 62,
      codeBytes: baseCode,
      symbols: [
        { name: "fn_target", off: 0, size: 5, binding: "local" },
        { name: "caller", off: 8, size: 8, binding: "global" },
      ],
      bssMemsz: 0x4500, // RW segment ends at 0x6500 -> roVaddr=0x7000, rxVaddr=0x8000
    });
    const elfPath = join(dir, "base.elf");
    writeFileSync(elfPath, elfBytes);

    const replHex = "488d047fc3";
    const rOk = runCli([
      "native-patch-check", "--elf", elfPath, "--symbol", "fn_target",
      "--placement", "new-segment", "--hex", replHex,
    ]);
    assert.equal(rOk.status, 0, rOk.stdout + rOk.stderr);
    const validMan = (JSON.parse(rOk.stdout) as { proposed_manifest: NativePatchManifest }).proposed_manifest;

    // 1. Overlapping `.bss`: vaddr 0x5000 < 0x6500 -> refused with `elf-bss-overlap`!
    const bssOverlapMan: NativePatchManifest = {
      ...validMan,
      append_pages: validMan.append_pages!.map((p) => (p.kind === "pht_ro" ? { ...p, vaddr: "0x5000" } : p)),
    };
    const rBss = applyNativePatch(elfBytes, bssOverlapMan);
    assert.equal(rBss.ok, false);
    if (rBss.ok === false) assert.equal(rBss.code, "elf-bss-overlap");

    // 2. Misaligned page vaddr (`0x7080` % 0x1000 != 0) -> refused with `elf-page-size-unsupported`!
    const misalignMan: NativePatchManifest = {
      ...validMan,
      append_pages: validMan.append_pages!.map((p) => (p.kind === "pht_ro" ? { ...p, vaddr: "0x7080" } : p)),
    };
    const rAlign = applyNativePatch(elfBytes, misalignMan);
    assert.equal(rAlign.ok, false);
    if (rAlign.ok === false) assert.equal(rAlign.code, "elf-page-size-unsupported");

    // 3. W^X violation (`flags: 7` on `code_rx` in manifest JSON) -> parser refuses `elf-relro-or-nx-violated`!
    const wxJson = JSON.stringify({
      ...validMan,
      append_pages: validMan.append_pages!.map((p) => (p.kind === "code_rx" ? { ...p, flags: 7 } : p)),
    });
    const rWx = parseNativePatchManifestJson(wxJson);
    assert.equal(rWx.ok, false);
    if (rWx.ok === false) assert.equal(rWx.code, "elf-relro-or-nx-violated");

    // 4. Tampered `pht_ro` bytes (flipping new code PT_LOAD flags from 5 to 7) -> `pht-bytes-mismatch`!
    const phtOrig = validMan.append_pages!.find((p) => p.kind === "pht_ro")!;
    const phtModHex = phtOrig.hex.slice(0, phtOrig.hex.length - 104) + "07" + phtOrig.hex.slice(phtOrig.hex.length - 102);
    const tamperedPhtMan: NativePatchManifest = {
      ...validMan,
      append_pages: validMan.append_pages!.map((p) => (p.kind === "pht_ro" ? { ...p, hex: phtModHex } : p)),
    };
    const rPht = applyNativePatch(elfBytes, tamperedPhtMan);
    assert.equal(rPht.ok, false);
    if (rPht.ok === false) assert.equal(rPht.code, "pht-bytes-mismatch");

    // 5. Splice touching untouched `[orig_va, orig_va + orig_size)` -> `orig-slot-must-stay-untouched`!
    const touchOrigMan: NativePatchManifest = {
      ...validMan,
      splices: [
        ...validMan.splices,
        {
          label: "bad_orig_touch",
          kind: "call_site",
          file_offset: 0x1000,
          vaddr: "0x1000",
          length: 5,
          expected_hex: "488d047fc3",
          new_hex: "90909090c3",
        },
      ],
    };
    const rOrigTouch = applyNativePatch(elfBytes, touchOrigMan);
    assert.equal(rOrigTouch.ok, false);
    if (rOrigTouch.ok === false) assert.equal(rOrigTouch.code, "orig-slot-must-stay-untouched");

    // 6. Impure fallback guard (writes `rcx` before `jmp orig_va`) -> `patch-fallback-guard-impure`!
    const fastVa = parseInt(validMan.fast_vaddr!, 16);
    const fbRel = 0x1000 - (fastVa + 12 + 5);
    // mov rcx, rdi (48 89 f9); cmp rdi, 16 (48 83 ff 10); jae +5 (73 05); lea rax,[rdi+rdi*2] (48 8d 04 7f); ret (c3); jmp orig_va
    const impureGuard = [
      0x48, 0x89, 0xf9,             // impure GPR write BEFORE fallback!
      0x48, 0x83, 0xff, 0x10,       // cmp rdi, 16
      0x73, 0x05,                   // jae +5 -> offset 14 (wait: 3+4+2=9, +5=14)
      0x48, 0x8d, 0x04, 0x7f,       // 9..13
      0xc3,                         // 13..14
      0xe9, ...encodeI32LE(0x1000 - (fastVa + 14 + 5)),
    ];
    void fbRel;
    const rImpure = runCli([
      "native-patch-check", "--elf", elfPath, "--symbol", "fn_target",
      "--placement", "new-segment", "--hex", bytesToHexLower(impureGuard),
      "--clobber-basis", "verified-callers-dead", "--extra-clobbers", "rcx,rflags",
      "--clobber-justification", "testing impure fallback guard refusal",
    ]);
    assert.equal(rImpure.status, 1);
    assert.equal((JSON.parse(rImpure.stdout) as { code: string }).code, "patch-fallback-guard-impure");

    // 7. Unsymbolized caller calling `fn_target` -> `call-site-unsymbolized-caller`!
    const unsymElf = buildPhase3SyntheticPie({
      machine: 62,
      codeBytes: baseCode,
      symbols: [
        { name: "fn_target", off: 0, size: 5, binding: "local" },
        // caller at 0x1008 is NOT symbolized!
      ],
    });
    const unsymPath = join(dir, "unsym.elf");
    writeFileSync(unsymPath, unsymElf);
    const rUnsym = runCli([
      "native-patch-check", "--elf", unsymPath, "--symbol", "fn_target",
      "--placement", "new-segment", "--hex", replHex,
    ]);
    assert.equal(rUnsym.status, 1);
    assert.equal((JSON.parse(rUnsym.stdout) as { code: string }).code, "call-site-unsymbolized-caller");

    // 8. Revert refuses non-zero byte tampered in alignment gap!
    const appOk = applyNativePatch(elfBytes, validMan);
    assert.equal(appOk.ok, true);
    if (appOk.ok) {
      const tamperedOut = new Uint8Array(appOk.outputBytes);
      tamperedOut[elfBytes.length] = 0xaa; // tamper gap byte between input end and roFileOffset!
      const badRevMan: NativePatchManifest = {
        ...validMan,
        expected_output_sha256: sha256Hex(tamperedOut),
      };
      const rBadRev = revertNativePatch(tamperedOut, badRevMan);
      assert.equal(rBadRev.ok, false);
      if (rBadRev.ok === false) assert.equal(rBadRev.code, "patched-padding-mismatch");
    }

    // 9. Hand-crafted `call_site` splice targeting a non-executable `.data` byte that happens to
    //    resemble `e8 <disp>` -> refused by apply with `call-site-unverified`!
    const dataFakeElf = new Uint8Array(elfBytes);
    // RW segment is at fileOffset 0x2000, vaddr 0x2000; put `e8 fb ef ff ff` (0x2005 - 0x1005 = 0x1000!)
    const fakeDisp = 0x1000 - (0x2000 + 5);
    dataFakeElf[0x2000] = 0xe8;
    const fakeDispBytes = encodeI32LE(fakeDisp);
    for (let k = 0; k < 4; k++) dataFakeElf[0x2001 + k] = fakeDispBytes[k] as number;
    const fakeNewDisp = parseInt(validMan.fast_vaddr!, 16) - (0x2000 + 5);
    const fakeCallMan: NativePatchManifest = {
      ...validMan,
      input_binary_sha256: sha256Hex(dataFakeElf),
      splices: [
        ...validMan.splices,
        {
          label: "fake_data_call_site",
          kind: "call_site",
          file_offset: 0x2000,
          vaddr: "0x2000",
          length: 5,
          expected_hex: bytesToHexLower([0xe8, ...fakeDispBytes]),
          new_hex: bytesToHexLower([0xe8, ...encodeI32LE(fakeNewDisp)]),
        },
      ],
    };
    const rFakeSite = applyNativePatch(dataFakeElf, fakeCallMan);
    assert.equal(rFakeSite.ok, false);
    if (rFakeSite.ok === false) assert.equal(rFakeSite.code, "call-site-unverified");

    // 10. Security Review on c9b8e71 (1): impure write BEFORE an internal unconditional `jmp`
    //     that jumps to the fallback `jmp orig_va` MUST be refused in BOTH check and apply!
    //     0..3:   cmp rdi, 16 (48 83 ff 10 -> 4 B, offset 0..4)
    //     4..6:   jb +4 -> offset 10 (72 04)
    //     6..8:   xor edi, edi (31 ff -> corrupts arg reg rdi!)
    //     8..10:  jmp +5 -> offset 15 (eb 05 -> internal unconditional jmp to fallback!)
    //     10..14: lea rax, [rdi + rdi*2] (48 8d 04 7f)
    //     14..15: ret (c3)
    //     15..20: jmp orig_va (e9 <rel32>)
    const impureViaJmp = [
      0x48, 0x83, 0xff, 0x10,
      0x72, 0x04,
      0x31, 0xff,
      0xeb, 0x05,
      0x48, 0x8d, 0x04, 0x7f,
      0xc3,
      0xe9, ...encodeI32LE(0x1000 - (fastVa + 15 + 5)),
    ];
    const rImpJmpChk = runCli([
      "native-patch-check", "--elf", elfPath, "--symbol", "fn_target",
      "--placement", "new-segment", "--hex", bytesToHexLower(impureViaJmp),
      "--clobber-basis", "verified-callers-dead", "--extra-clobbers", "rdi,rflags",
      "--clobber-justification", "testing impure write before internal jmp to fallback",
    ]);
    assert.equal(rImpJmpChk.status, 1, "check must refuse impure write before internal jmp to fallback");
    assert.equal((JSON.parse(rImpJmpChk.stdout) as { code: string }).code, "patch-fallback-guard-impure");

    // Also verify apply refuses a hand-crafted manifest containing `impureViaJmp`!
    const impJmpLayout = readElf64LayoutForNewSegment(elfBytes, "linux-x86_64");
    assert.equal(impJmpLayout.ok, true);
    const impJmpMan: NativePatchManifest = {
      ...validMan,
      clobber_assumption: {
        basis: "verified-callers-dead",
        extra_clobbers: ["rdi", "rflags"],
        justification: "testing impure write before internal jmp to fallback",
      },
      append_pages: validMan.append_pages!.map((p) => {
        if (p.kind === "code_rx") return { ...p, length: impureViaJmp.length, hex: bytesToHexLower(impureViaJmp) };
        // Update pht_ro's rxCodeSize field to match impureViaJmp.length
        const ph = new Uint8Array(p.hex.length / 2);
        for (let b = 0; b < ph.length; b++) ph[b] = parseInt(p.hex.slice(b * 2, b * 2 + 2), 16);
        w64(ph, ph.length - 24, impureViaJmp.length);
        w64(ph, ph.length - 16, impureViaJmp.length);
        return { ...p, hex: bytesToHexLower(ph) };
      }),
    };
    const impJmpDigest = computeExpectedOutputDigest(elfBytes, impJmpMan.splices, impJmpMan.append_pages);
    assert.equal(impJmpDigest.ok, true);
    impJmpMan.expected_output_sha256 = impJmpDigest.sha256;
    impJmpMan.expected_output_bytes = impJmpDigest.outputBytes;
    const rImpJmpApp = applyNativePatch(elfBytes, impJmpMan);
    assert.equal(rImpJmpApp.ok, false, "apply must refuse impure write before internal jmp to fallback");
    if (rImpJmpApp.ok === false) assert.equal(rImpJmpApp.code, "patch-fallback-guard-impure");

    // 10b. AArch64 equivalent of Finding (1): write `x0` before internal unconditional `b` to fallback `b orig_va`
    const armCode = [
      0x00, 0x04, 0x00, 0x8b, 0xc0, 0x03, 0x5f, 0xd6,
      0xfe, 0xff, 0xff, 0x97, 0xc0, 0x03, 0x5f, 0xd6,
    ];
    const armElf = buildPhase3SyntheticPie({
      machine: 183,
      codeBytes: armCode,
      symbols: [
        { name: "fn_target", off: 0, size: 8, binding: "global" },
        { name: "caller", off: 8, size: 8, binding: "global" },
      ],
      bssMemsz: 0x12000, // rxVaddr = 0x50000
    });
    const armElfPath = join(dir, "arm-impure-b.elf");
    writeFileSync(armElfPath, armElf);
    // 0:  cbnz x0, +12 -> offset 12 (fast)       (0x35000060? use 64-bit cbnz x0, +12 = 0xb5000060)
    // 4:  movz x0, #0 (0xd2800000) -> corrupts x0!
    // 8:  b +12 -> offset 20 (0x14000003 -> internal unconditional b to fallback!)
    // 12: add x0, x0, x0, lsl #1 (0x8b000400)
    // 16: ret (0xd65f03c0)
    // 20: b 0x10000 (from 0x50014: delta = 0x10000 - 0x50014 = -0x40014)
    const armFbDelta = 0x10000 - (0x50000 + 20);
    const armFbW = (0x14000000 | (((armFbDelta / 4) | 0) & 0x03ffffff)) >>> 0;
    const armImpureViaB = [
      0x60, 0x00, 0x00, 0xb5, // 0:  cbnz x0, +12
      0x00, 0x00, 0x80, 0xd2, // 4:  movz x0, #0 (impure!)
      0x03, 0x00, 0x00, 0x14, // 8:  b +12 -> 20 (internal unconditional b!)
      0x00, 0x04, 0x00, 0x8b, // 12: add x0, x0, x0, lsl #1
      0xc0, 0x03, 0x5f, 0xd6, // 16: ret
      armFbW & 0xff, (armFbW >>> 8) & 0xff, (armFbW >>> 16) & 0xff, (armFbW >>> 24) & 0xff,
    ];
    const rArmImpB = runCli([
      "native-patch-check", "--elf", armElfPath, "--symbol", "fn_target",
      "--placement", "new-segment", "--hex", bytesToHexLower(armImpureViaB),
    ]);
    assert.equal(rArmImpB.status, 1, "AArch64 check must refuse impure write before internal b to fallback");
    assert.equal((JSON.parse(rArmImpB.stdout) as { code: string }).code, "patch-fallback-guard-impure");

    // 11. Security Review on c9b8e71 (2): branching into the operand/displacement bytes of a
    //     5-byte `jmp orig_va` (`e9 <rel32>`) MUST be refused with `patch-mid-instruction-branch`
    //     in BOTH check and apply (even when offset 13 is ALSO reachable from offset 11 so all
    //     bytes of the synthetic `nop*4; ret` would otherwise pass `verifyLeaf`!).
    //     0..4:   cmp rdi, 16 (48 83 ff 10)
    //     4..6:   je +9 -> offset 15 (74 09 -> lands INSIDE `e9`'s displacement bytes at 13..18!)
    //     6..8:   ja +5 -> offset 13 (77 05 -> reaches offset 13!)
    //     8..12:  lea rax, [rdi + rdi*2] (48 8d 04 7f)
    //     12..13: ret (c3)
    //     13..18: jmp orig_va (e9 <rel32>)  <-- offset 15 is byte +2 of `e9`!
    const midInsnRepl = [
      0x48, 0x83, 0xff, 0x10,
      0x74, 0x09, // 6 + 9 = 15 (inside 5-byte `e9` at 13..18!)
      0x77, 0x05, // 8 + 5 = 13 (fallback start!)
      0x48, 0x8d, 0x04, 0x7f,
      0xc3,
      0xe9, ...encodeI32LE(0x1000 - (fastVa + 13 + 5)),
    ];
    const rMidChk = runCli([
      "native-patch-check", "--elf", elfPath, "--symbol", "fn_target",
      "--placement", "new-segment", "--hex", bytesToHexLower(midInsnRepl),
      "--clobber-basis", "verified-callers-dead", "--extra-clobbers", "rflags",
      "--clobber-justification", "testing branch into fallback jmp displacement refusal",
    ]);
    assert.equal(rMidChk.status, 1, "check must refuse branch targeting displacement bytes of fallback jmp");
    assert.equal((JSON.parse(rMidChk.stdout) as { code: string }).code, "patch-mid-instruction-branch");

    const midMan: NativePatchManifest = {
      ...validMan,
      clobber_assumption: {
        basis: "verified-callers-dead",
        extra_clobbers: ["rflags"],
        justification: "testing branch into fallback jmp displacement refusal",
      },
      append_pages: validMan.append_pages!.map((p) => {
        if (p.kind === "code_rx") return { ...p, length: midInsnRepl.length, hex: bytesToHexLower(midInsnRepl) };
        const ph = new Uint8Array(p.hex.length / 2);
        for (let b = 0; b < ph.length; b++) ph[b] = parseInt(p.hex.slice(b * 2, b * 2 + 2), 16);
        w64(ph, ph.length - 24, midInsnRepl.length);
        w64(ph, ph.length - 16, midInsnRepl.length);
        return { ...p, hex: bytesToHexLower(ph) };
      }),
    };
    const midDigest = computeExpectedOutputDigest(elfBytes, midMan.splices, midMan.append_pages);
    assert.equal(midDigest.ok, true);
    midMan.expected_output_sha256 = midDigest.sha256;
    midMan.expected_output_bytes = midDigest.outputBytes;
    const rMidApp = applyNativePatch(elfBytes, midMan);
    assert.equal(rMidApp.ok, false, "apply must refuse branch targeting displacement bytes of fallback jmp");
    if (rMidApp.ok === false) assert.equal(rMidApp.code, "patch-mid-instruction-branch");

    // 12. Agent Review r5113107991: caller with a short tail jump (`jmp rel8`, `eb f4`) targeting
    //     `fn_target` MUST be refused fail-closed with `call-site-short-branch-unsupported`!
    //     0x1000..0x1005: fn_target (`lea rax, [rdi+rdi*2]; ret`)
    //     0x1008..0x1010: caller (`call 0x1000` at 0x1008 = `e8 f3 ff ff ff`; `jmp 0x1000` at 0x100d = `eb f1` -> 0x100f - 15 = 0x1000!)
    const shortJmpCode = [
      0x48, 0x8d, 0x04, 0x7f, 0xc3, 0x90, 0x90, 0x90,
      0xe8, 0xf3, 0xff, 0xff, 0xff,
      0xeb, 0xf1, // jmp rel8 (-15): 0x100f - 15 = 0x1000!
      0xc3,
    ];
    const shortJmpElf = buildPhase3SyntheticPie({
      machine: 62,
      codeBytes: shortJmpCode,
      symbols: [
        { name: "fn_target", off: 0, size: 5, binding: "local" },
        { name: "caller", off: 8, size: 8, binding: "global" },
      ],
    });
    const shortJmpPath = join(dir, "short-jmp.elf");
    writeFileSync(shortJmpPath, shortJmpElf);
    const rShortChk = runCli([
      "native-patch-check", "--elf", shortJmpPath, "--symbol", "fn_target",
      "--placement", "new-segment", "--hex", replHex,
    ]);
    assert.equal(rShortChk.status, 1, "check must refuse short tail-jump jmp rel8 to target");
    assert.equal((JSON.parse(rShortChk.stdout) as { code: string }).code, "call-site-short-branch-unsupported");

    // 12b. Short tail jump (`eb f8`) inside a 2-byte UNSYMBOLIZED gap targeting `fn_target` MUST
    //      also be refused fail-closed (`call-site-unsymbolized-caller`)!
    //      0x1000..0x1005: fn_target (5 B)
    //      0x1005..0x1008: 3-byte UNSYMBOLIZED gap holding `eb f9` at 0x1005 -> 0x1007 - 7 = 0x1000!
    //      0x1008..0x1010: symbolized caller with `call 0x1000`
    const gapShortCode = [
      0x48, 0x8d, 0x04, 0x7f, 0xc3,
      0xeb, 0xf9, 0x90, // unsymbolized 3-byte gap with `jmp 0x1000`!
      0xe8, 0xf3, 0xff, 0xff, 0xff, 0xc3, 0x90, 0x90,
    ];
    const gapShortElf = buildPhase3SyntheticPie({
      machine: 62,
      codeBytes: gapShortCode,
      symbols: [
        { name: "fn_target", off: 0, size: 5, binding: "local" },
        { name: "caller", off: 8, size: 8, binding: "global" },
      ],
    });
    const gapShortPath = join(dir, "gap-short-jmp.elf");
    writeFileSync(gapShortPath, gapShortElf);
    const rGapShort = runCli([
      "native-patch-check", "--elf", gapShortPath, "--symbol", "fn_target",
      "--placement", "new-segment", "--hex", replHex,
    ]);
    assert.equal(rGapShort.status, 1, "check must refuse short tail-jump in unsymbolized gap");
    assert.equal((JSON.parse(rGapShort.stdout) as { code: string }).code, "call-site-unsymbolized-caller");

    // 13. Agent Review r5113107995: manifest that omits a discovered direct call site MUST be
    //     refused by apply with `call-site-missing`!
    //     Two direct `call 0x1000` sites in `caller` (at 0x1008 and 0x100d).
    const twoCallCode = [
      0x48, 0x8d, 0x04, 0x7f, 0xc3, 0x90, 0x90, 0x90,
      0xe8, 0xf3, 0xff, 0xff, 0xff, // 0x1008: call 0x1000
      0xe8, 0xee, 0xff, 0xff, 0xff, // 0x100d: call 0x1000
      0xc3, 0x90,
    ];
    const twoCallElf = buildPhase3SyntheticPie({
      machine: 62,
      codeBytes: twoCallCode,
      symbols: [
        { name: "fn_target", off: 0, size: 5, binding: "local" },
        { name: "caller", off: 8, size: 12, binding: "global" },
      ],
    });
    const twoCallPath = join(dir, "two-calls.elf");
    writeFileSync(twoCallPath, twoCallElf);
    const rTwoChk = runCli([
      "native-patch-check", "--elf", twoCallPath, "--symbol", "fn_target",
      "--placement", "new-segment", "--hex", replHex,
    ]);
    assert.equal(rTwoChk.status, 0, rTwoChk.stdout + rTwoChk.stderr);
    const twoFullMan = (JSON.parse(rTwoChk.stdout) as { proposed_manifest: NativePatchManifest }).proposed_manifest;
    const callSplices = twoFullMan.splices.filter((s) => s.kind === "call_site");
    assert.equal(callSplices.length, 2);

    // Drop the second call_site splice and re-sign expected_output_sha256 -> apply MUST refuse `call-site-missing`!
    const partialSplices = twoFullMan.splices.filter((s) => s.label !== callSplices[1]!.label);
    const partialDigest = computeExpectedOutputDigest(twoCallElf, partialSplices, twoFullMan.append_pages);
    assert.equal(partialDigest.ok, true);
    const partialMan: NativePatchManifest = {
      ...twoFullMan,
      splices: partialSplices,
      expected_output_sha256: partialDigest.sha256,
      expected_output_bytes: partialDigest.outputBytes,
    };
    const rPartialApp = applyNativePatch(twoCallElf, partialMan);
    assert.equal(rPartialApp.ok, false, "apply must refuse manifest that omits a discovered direct call site");
    if (rPartialApp.ok === false) assert.equal(rPartialApp.code, "call-site-missing");
    void computeExpectedOutputDigest;
    void formatHexVa;
    void existsSync;
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("security sweep (patch/callsites): fallback guard clobbering live incoming flags (#5/#6) and AArch64 retargeting ignoring .rodata words (#7)", () => {
  const dir = fresh("sweep-p3");
  try {
    // #5/#6 (x86-64): `orig_va` reads incoming CF (`adc rax, rdi; ret` = `48 11 f8 c3`), so a guard
    // executing `cmp rdi, 16; jae orig_va` clobbers live incoming CF before fallback tail-jump!
    // MUST be refused in BOTH native-patch-check AND applyNativePatch, even with `--extra-clobbers rflags`!
    const adcX64Code = [
      0x48, 0x11, 0xf8, 0xc3, 0x90, 0x90, 0x90, 0x90, // 0x1000: adc_fn (`adc rax, rdi; ret`)
      0xe8, 0xf3, 0xff, 0xff, 0xff, 0xc3, 0x90, 0x90, // 0x1008: caller (`call 0x1000; ret`)
    ];
    const adcX64Elf = buildPhase3SyntheticPie({
      machine: 62,
      codeBytes: adcX64Code,
      symbols: [
        { name: "adc_fn", off: 0, size: 4, binding: "local" },
        { name: "caller", off: 8, size: 8, binding: "global" },
      ],
      bssMemsz: 0x4500, // rxVaddr = 0x8000
    });
    const adcX64Path = join(dir, "adc-x64.elf");
    writeFileSync(adcX64Path, adcX64Elf);
    const adcLayout = readElf64LayoutForNewSegment(adcX64Elf, "linux-x86_64");
    assert.equal(adcLayout.ok, true);
    const fastVaX64 = adcLayout.layout.rxVaddr;
    // Guard: `cmp rdi, 16 (48 83 ff 10); jae +5 (73 05); lea rax, [rdi+rdi] (48 8d 04 3f); ret (c3); jmp orig_va`
    const x64ClobberGuard = [
      0x48, 0x83, 0xff, 0x10,
      0x73, 0x05,
      0x48, 0x8d, 0x04, 0x3f,
      0xc3,
      0xe9, ...encodeI32LE(0x1000 - (fastVaX64 + 11 + 5)),
    ];
    const rX64FlagsChk = runCli([
      "native-patch-check", "--elf", adcX64Path, "--symbol", "adc_fn",
      "--placement", "new-segment", "--hex", bytesToHexLower(x64ClobberGuard),
      "--clobber-basis", "verified-callers-dead", "--extra-clobbers", "rflags",
      "--clobber-justification", "testing live incoming CF refusal across fallback guard",
    ]);
    assert.equal(rX64FlagsChk.status, 1, "check must refuse guard clobbering live incoming CF before fallback");
    assert.equal((JSON.parse(rX64FlagsChk.stdout) as { code: string }).code, "patch-fallback-guard-impure");

    // Also verify applyNativePatch refuses a hand-crafted manifest with that same clobbering guard!
    const okBaseChk = runCli([
      "native-patch-check", "--elf", adcX64Path, "--symbol", "adc_fn",
      "--placement", "new-segment", "--hex", "488d043fc3",
    ]);
    assert.equal(okBaseChk.status, 0, okBaseChk.stdout + okBaseChk.stderr);
    const baseMan = (JSON.parse(okBaseChk.stdout) as { proposed_manifest: NativePatchManifest }).proposed_manifest;
    const badFlagsMan: NativePatchManifest = {
      ...baseMan,
      clobber_assumption: {
        basis: "verified-callers-dead",
        extra_clobbers: ["rflags"],
        justification: "testing live incoming CF refusal in apply",
      },
      append_pages: baseMan.append_pages!.map((p) => {
        if (p.kind === "code_rx") return { ...p, length: x64ClobberGuard.length, hex: bytesToHexLower(x64ClobberGuard) };
        const ph = new Uint8Array(p.hex.length / 2);
        for (let b = 0; b < ph.length; b++) ph[b] = parseInt(p.hex.slice(b * 2, b * 2 + 2), 16);
        w64(ph, ph.length - 24, x64ClobberGuard.length);
        w64(ph, ph.length - 16, x64ClobberGuard.length);
        return { ...p, hex: bytesToHexLower(ph) };
      }),
    };
    const badFlagsDig = computeExpectedOutputDigest(adcX64Elf, badFlagsMan.splices, badFlagsMan.append_pages);
    assert.equal(badFlagsDig.ok, true);
    badFlagsMan.expected_output_sha256 = badFlagsDig.sha256;
    badFlagsMan.expected_output_bytes = badFlagsDig.outputBytes;
    const rX64FlagsApp = applyNativePatch(adcX64Elf, badFlagsMan);
    assert.equal(rX64FlagsApp.ok, false, "apply must refuse guard clobbering live incoming CF before fallback");
    if (rX64FlagsApp.ok === false) assert.equal(rX64FlagsApp.code, "patch-fallback-guard-impure");

    // #5/#6 (AArch64): `orig_va` reads incoming C flag (`adc x0, x0, x1; ret` = `00 00 01 9a c0 03 5f d6`).
    // Guard `cmp x0, #16; b.hs orig_va` clobbers NZCV -> refused! Flag-preserving `cbz x0, orig_va` -> passes!
    const adcArmCode = [
      0x00, 0x00, 0x01, 0x9a, // 0x10000: adc x0, x0, x1 (reads live incoming C flag!)
      0xc0, 0x03, 0x5f, 0xd6, // 0x10004: ret
      0xfe, 0xff, 0xff, 0x97, // 0x10008: bl 0x10000
      0xc0, 0x03, 0x5f, 0xd6, // 0x1000c: ret
    ];
    const adcArmElf = buildPhase3SyntheticPie({
      machine: 183,
      codeBytes: adcArmCode,
      symbols: [
        { name: "adc_arm", off: 0, size: 8, binding: "local" },
        { name: "caller", off: 8, size: 8, binding: "global" },
      ],
      bssMemsz: 0x12000, // rxVaddr = 0x50000
    });
    const adcArmPath = join(dir, "adc-arm.elf");
    writeFileSync(adcArmPath, adcArmElf);
    // 0: cmp x0, #16 (subs xzr, x0, #16 = 0xf100401f)
    // 4: b.hs +12 -> offset 16 (0x54000062)
    // 8: add x0, x0, x1 (0x8b010000)
    // 12: ret (0xd65f03c0)
    // 16: b 0x10000 (delta = 0x10000 - 0x50010 = -0x40010)
    const armFbW16 = (0x14000000 | ((((0x10000 - 0x50010) / 4) | 0) & 0x03ffffff)) >>> 0;
    const armCmpGuard = [
      0x1f, 0x40, 0x00, 0xf1, // cmp x0, #16 (clobbers NZCV!)
      0x62, 0x00, 0x00, 0x54, // b.hs +12 -> 16
      0x00, 0x00, 0x01, 0x8b, // add x0, x0, x1
      0xc0, 0x03, 0x5f, 0xd6, // ret
      armFbW16 & 0xff, (armFbW16 >>> 8) & 0xff, (armFbW16 >>> 16) & 0xff, (armFbW16 >>> 24) & 0xff,
    ];
    const rArmFlagsChk = runCli([
      "native-patch-check", "--elf", adcArmPath, "--symbol", "adc_arm",
      "--placement", "new-segment", "--hex", bytesToHexLower(armCmpGuard),
      "--clobber-basis", "verified-callers-dead", "--extra-clobbers", "nzcv",
      "--clobber-justification", "testing live incoming NZCV refusal on AArch64 fallback guard",
    ]);
    assert.equal(rArmFlagsChk.status, 1, "AArch64 check must refuse cmp guard clobbering live NZCV");
    assert.equal((JSON.parse(rArmFlagsChk.stdout) as { code: string }).code, "patch-fallback-guard-impure");

    // Positive check: flag-preserving `cbz x0, +12 -> b orig_va` does NOT clobber NZCV -> passes!
    const armFbW12 = (0x14000000 | ((((0x10000 - 0x5000c) / 4) | 0) & 0x03ffffff)) >>> 0;
    const armCbzGuard = [
      0x60, 0x00, 0x00, 0xb4, // cbz x0, +12 (no flag clobber!)
      0x00, 0x00, 0x01, 0x8b, // add x0, x0, x1
      0xc0, 0x03, 0x5f, 0xd6, // ret
      armFbW12 & 0xff, (armFbW12 >>> 8) & 0xff, (armFbW12 >>> 16) & 0xff, (armFbW12 >>> 24) & 0xff,
    ];
    const rArmCbzOk = runCli([
      "native-patch-check", "--elf", adcArmPath, "--symbol", "adc_arm",
      "--placement", "new-segment", "--hex", bytesToHexLower(armCbzGuard),
    ]);
    assert.equal(rArmCbzOk.status, 0, rArmCbzOk.stdout + rArmCbzOk.stderr);

    // #7: AArch64 retargeting MUST only decode executable code sections (SHF_EXECINSTR) and NEVER
    //     treat read-only data words in `.rodata` inside the same RX PT_LOAD segment as call sites!
    // Build an AArch64 PIE where PT_LOAD #0 RX (0x10000..0x10050) holds:
    //   - .text   @ 0x10000..0x10010 (`fn_target` @ 0x10000, `caller` @ 0x10008 calling 0x10000)
    //   - .rodata @ 0x10010..0x10018 (SHF_ALLOC only, NO SHF_EXECINSTR!) containing:
    //       0x10010: 0x97fffffc (exact encoding of `bl 0x10000`!)
    //       0x10014: 0xb4ffff60 (exact encoding of `cbz x0, 0x10000`!)
    const roDataBl = (0x94000000 | (((-0x10 / 4) | 0) & 0x03ffffff)) >>> 0;
    const roDataCbz = (0xb4000000 | (((((-0x14 / 4) | 0) & 0x7ffff) << 5) >>> 0)) >>> 0;
    const armCombined = new Uint8Array(0x4000);
    // Construct a minimal AArch64 ELF64 with .text (SHF_ALLOC|SHF_EXECINSTR) and .rodata (SHF_ALLOC only) inside RX PT_LOAD!
    const shstr = "\0.text\0.rodata\0.symtab\0.strtab\0.shstrtab\0";
    const strtab = "\0fn_target\0caller\0";
    const textOff = 0x1000;
    const roOff = 0x1010;
    const rwOff = 0x2000;
    const symOff = 0x2200;
    const strOff = 0x2300;
    const shstrOff = 0x2340;
    const shdrOff = 0x2400;
    armCombined[0] = 0x7f; armCombined[1] = 0x45; armCombined[2] = 0x4c; armCombined[3] = 0x46;
    armCombined[4] = 2; armCombined[5] = 1; armCombined[6] = 1;
    w16(armCombined, 16, 3); w16(armCombined, 18, 183); w32(armCombined, 20, 1);
    w64(armCombined, 24, 0x10000); w64(armCombined, 32, 64); w64(armCombined, 40, shdrOff);
    w16(armCombined, 52, 64); w16(armCombined, 54, 56); w16(armCombined, 56, 3);
    w16(armCombined, 58, 64); w16(armCombined, 60, 6); w16(armCombined, 62, 5);
    // PT_LOAD #0 RX (file 0x1000..0x1018 -> VA 0x10000..0x10018, covers both .text and .rodata!)
    w32(armCombined, 64, 1); w32(armCombined, 68, 5);
    w64(armCombined, 72, textOff); w64(armCombined, 80, 0x10000); w64(armCombined, 88, 0x10000);
    w64(armCombined, 96, 0x18); w64(armCombined, 104, 0x18); w64(armCombined, 112, 0x10000);
    // PT_LOAD #1 RW (file 0x2000..0x2100 -> VA 0x20000..0x32000)
    w32(armCombined, 120, 1); w32(armCombined, 124, 6);
    w64(armCombined, 128, rwOff); w64(armCombined, 136, 0x20000); w64(armCombined, 144, 0x20000);
    w64(armCombined, 152, 0x100); w64(armCombined, 160, 0x12000); w64(armCombined, 168, 0x10000);
    // PT_GNU_STACK RW
    w32(armCombined, 176, 0x6474e551); w32(armCombined, 180, 6); w64(armCombined, 224, 16);
    // Write .text (16 bytes): fn_target + caller
    armCombined.set([
      0x00, 0x04, 0x00, 0x8b, 0xc0, 0x03, 0x5f, 0xd6, // 0x10000: fn_target
      0xfe, 0xff, 0xff, 0x97, 0xc0, 0x03, 0x5f, 0xd6, // 0x10008: caller (`bl 0x10000; ret`)
    ], textOff);
    // Write .rodata (8 bytes): fake `bl 0x10000` and fake `cbz x0, 0x10000`!
    w32(armCombined, roOff, roDataBl);
    w32(armCombined, roOff + 4, roDataCbz);
    // Symbols: [0]=undef, [1]=fn_target (0x10000, 8B), [2]=caller (0x10008, 8B)
    w32(armCombined, symOff + 24, 1); armCombined[symOff + 28] = 0x12; w16(armCombined, symOff + 30, 1);
    w64(armCombined, symOff + 32, 0x10000); w64(armCombined, symOff + 40, 8);
    w32(armCombined, symOff + 48, 11); armCombined[symOff + 52] = 0x12; w16(armCombined, symOff + 54, 1);
    w64(armCombined, symOff + 56, 0x10008); w64(armCombined, symOff + 64, 8);
    for (let i = 0; i < strtab.length; i++) armCombined[strOff + i] = strtab.charCodeAt(i);
    for (let i = 0; i < shstr.length; i++) armCombined[shstrOff + i] = shstr.charCodeAt(i);
    const putSh = (idx: number, nameOff: number, type: number, flags: number, addr: number, off: number, size: number, link: number, info: number, align: number, ent: number): void => {
      const p = shdrOff + idx * 64;
      w32(armCombined, p, nameOff); w32(armCombined, p + 4, type); w64(armCombined, p + 8, flags);
      w64(armCombined, p + 16, addr); w64(armCombined, p + 24, off); w64(armCombined, p + 32, size);
      w32(armCombined, p + 40, link); w32(armCombined, p + 44, info); w64(armCombined, p + 48, align); w64(armCombined, p + 56, ent);
    };
    putSh(1, 1, 1, 6, 0x10000, textOff, 16, 0, 0, 4, 0);          // .text (SHF_ALLOC | SHF_EXECINSTR)
    putSh(2, 7, 1, 2, 0x10010, roOff, 8, 0, 0, 4, 0);             // .rodata (SHF_ALLOC only!)
    putSh(3, 15, 2, 0, 0, symOff, 3 * 24, 4, 1, 8, 24);           // .symtab
    putSh(4, 23, 3, 0, 0, strOff, strtab.length, 0, 0, 1, 0);     // .strtab
    putSh(5, 31, 3, 0, 0, shstrOff, shstr.length, 0, 0, 1, 0);    // .shstrtab
    const armRoPath = join(dir, "arm-rodata-word.elf");
    writeFileSync(armRoPath, armCombined);

    const rArmRo = runCli([
      "native-patch-check", "--elf", armRoPath, "--symbol", "fn_target",
      "--placement", "new-segment", "--hex", "0004008bc0035fd6",
    ]);
    assert.equal(rArmRo.status, 0, rArmRo.stdout + rArmRo.stderr);
    const armRoObj = JSON.parse(rArmRo.stdout) as { direct_call_sites: number; proposed_manifest: NativePatchManifest };
    assert.equal(armRoObj.direct_call_sites, 1, "only the real .text bl call site may be retargeted, NOT .rodata words");
    const appArmRo = applyNativePatch(armCombined, armRoObj.proposed_manifest);
    assert.equal(appArmRo.ok, true);
    if (appArmRo.ok) {
      // Confirm .rodata words at 0x1010..0x1018 are 100% UNCHANGED!
      assert.deepEqual(appArmRo.outputBytes.subarray(roOff, roOff + 8), armCombined.subarray(roOff, roOff + 8));
    }
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("AArch64 call-site retargeting skips inline literal pools inside STT_FUNC spans and honors $x/$d mapping symbols", () => {
  const dir = fresh("arm64-litpool");
  try {
    const encodeArmWord = (word: number): number[] => [
      word & 0xff,
      (word >>> 8) & 0xff,
      (word >>> 16) & 0xff,
      (word >>> 24) & 0xff,
    ];
    const encBl = (fromVa: number, toVa: number): number[] =>
      encodeArmWord((0x94000000 | ((((toVa - fromVa) / 4) | 0) & 0x03ffffff)) >>> 0);
    const encB = (fromVa: number, toVa: number): number[] =>
      encodeArmWord((0x14000000 | ((((toVa - fromVa) / 4) | 0) & 0x03ffffff)) >>> 0);
    const encCbzX0 = (fromVa: number, toVa: number): number[] =>
      encodeArmWord((0xb4000000 | ((((((toVa - fromVa) / 4) | 0) & 0x7ffff) << 5) >>> 0)) >>> 0);

    // 1. Inline literal pool AFTER `ret` inside `caller`'s STT_FUNC span (NO $x/$d mapping symbols):
    //    - 0x10000..0x10008: fn_target (`add x0, x0, x0, lsl #1; ret`)
    //    - 0x10008..0x1001c: caller (20 bytes):
    //        0x10008: ldr w0, [pc, #12] (reads literal at 0x10014)
    //        0x1000c: bl 0x10000        (REAL call site -> must be retargeted!)
    //        0x10010: ret
    //        0x10014: .word <bl 0x10000> (inline literal pool -> MUST NOT be rewritten!)
    //        0x10018: .word <cbz x0, 0x10000> (inline literal pool -> MUST NOT fail as cond branch!)
    const litPoolCode: number[] = [
      0x00, 0x04, 0x00, 0x8b, 0xc0, 0x03, 0x5f, 0xd6, // 0x10000: fn_target
      0x60, 0x00, 0x00, 0x18,                         // 0x10008: ldr w0, [pc, #12]
      ...encBl(0x1000c, 0x10000),                     // 0x1000c: bl 0x10000 (real call)
      0xc0, 0x03, 0x5f, 0xd6,                         // 0x10010: ret
      ...encBl(0x10014, 0x10000),                     // 0x10014: literal pool word mimicking `bl 0x10000`
      ...encCbzX0(0x10018, 0x10000),                  // 0x10018: literal pool word mimicking `cbz x0, 0x10000`
    ];
    const litElf = buildPhase3SyntheticPie({
      machine: 183,
      codeBytes: litPoolCode,
      symbols: [
        { name: "fn_target", off: 0, size: 8, binding: "local" },
        { name: "caller", off: 8, size: 20, binding: "global" },
      ],
      bssMemsz: 0x12000,
    });
    const litPath = join(dir, "arm-litpool-after-ret.elf");
    writeFileSync(litPath, litElf);

    const rLitChk = runCli([
      "native-patch-check", "--elf", litPath, "--symbol", "fn_target",
      "--placement", "new-segment", "--hex", "0004008bc0035fd6",
    ]);
    assert.equal(rLitChk.status, 0, rLitChk.stdout + rLitChk.stderr);
    const litObj = JSON.parse(rLitChk.stdout) as { direct_call_sites: number; proposed_manifest: NativePatchManifest };
    assert.equal(litObj.direct_call_sites, 1, "only the reachable bl at 0x1000c may be retargeted, NOT inline literal pool words");
    const appLit = applyNativePatch(litElf, litObj.proposed_manifest);
    assert.equal(appLit.ok, true);
    if (appLit.ok) {
      // Confirm literal pool bytes at file offsets 0x1014..0x101c are 100% UNCHANGED!
      assert.deepEqual(appLit.outputBytes.subarray(0x1014, 0x101c), litElf.subarray(0x1014, 0x101c));
    }

    // 2. Inline literal pool MID-FUNCTION jumped over by `b .Lafter` (NO mapping symbols):
    //    - 0x10008: ldr w0, [pc, #8] (reads 0x10010)
    //    - 0x1000c: b 0x10014        (jumps over literal pool at 0x10010!)
    //    - 0x10010: .word <bl 0x10000> (inline literal pool -> MUST NOT be rewritten!)
    //    - 0x10014: bl 0x10000       (REAL call site -> MUST be retargeted!)
    //    - 0x10018: ret
    const midPoolCode: number[] = [
      0x00, 0x04, 0x00, 0x8b, 0xc0, 0x03, 0x5f, 0xd6, // 0x10000: fn_target
      0x40, 0x00, 0x00, 0x18,                         // 0x10008: ldr w0, [pc, #8]
      ...encB(0x1000c, 0x10014),                      // 0x1000c: b 0x10014
      ...encBl(0x10010, 0x10000),                     // 0x10010: literal pool word mimicking `bl 0x10000`
      ...encBl(0x10014, 0x10000),                     // 0x10014: real bl 0x10000
      0xc0, 0x03, 0x5f, 0xd6,                         // 0x10018: ret
    ];
    const midElf = buildPhase3SyntheticPie({
      machine: 183,
      codeBytes: midPoolCode,
      symbols: [
        { name: "fn_target", off: 0, size: 8, binding: "local" },
        { name: "caller", off: 8, size: 20, binding: "global" },
      ],
      bssMemsz: 0x12000,
    });
    const midPath = join(dir, "arm-litpool-mid.elf");
    writeFileSync(midPath, midElf);

    const rMidChk = runCli([
      "native-patch-check", "--elf", midPath, "--symbol", "fn_target",
      "--placement", "new-segment", "--hex", "0004008bc0035fd6",
    ]);
    assert.equal(rMidChk.status, 0, rMidChk.stdout + rMidChk.stderr);
    const midObj = JSON.parse(rMidChk.stdout) as { direct_call_sites: number; proposed_manifest: NativePatchManifest };
    assert.equal(midObj.direct_call_sites, 1, "mid-function literal pool skipped by b must not be rewritten");
    const appMid = applyNativePatch(midElf, midObj.proposed_manifest);
    assert.equal(appMid.ok, true);
    if (appMid.ok) {
      assert.deepEqual(appMid.outputBytes.subarray(0x1010, 0x1014), midElf.subarray(0x1010, 0x1014));
    }

    // 3. Function with indirect `br x1` (switch jump table):
    //    - Unvisited `$x` words after `br x1` are NEVER trusted as call sites (fails closed with
    //      `call-site-ambiguous-indirect-cfg`), both with and without `$x`/`$d` mapping symbols.
    //    - When all call sites are reachable before `br x1` and unvisited branch-like words are
    //      explicitly marked `$d` data, patching succeeds while leaving `$d` untouched.
    const buildIndirectBrArmElf = (includeMappingSyms: boolean): Uint8Array => {
      const buf = new Uint8Array(0x4000);
      const shstr = "\0.text\0.symtab\0.strtab\0.shstrtab\0";
      const strtab = includeMappingSyms
        ? "\0fn_target\0caller\0$x\0$d\0"
        : "\0fn_target\0caller\0";
      const textOff = 0x1000;
      const rwOff = 0x2000;
      const symOff = 0x2200;
      const strOff = 0x2380;
      const shstrOff = 0x23e0;
      const shdrOff = 0x2440;
      buf[0] = 0x7f; buf[1] = 0x45; buf[2] = 0x4c; buf[3] = 0x46;
      buf[4] = 2; buf[5] = 1; buf[6] = 1;
      w16(buf, 16, 3); w16(buf, 18, 183); w32(buf, 20, 1);
      w64(buf, 24, 0x10000); w64(buf, 32, 64); w64(buf, 40, shdrOff);
      w16(buf, 52, 64); w16(buf, 54, 56); w16(buf, 56, 3);
      w16(buf, 58, 64); w16(buf, 60, 5); w16(buf, 62, 4);
      // PT_LOAD #0 RX (0x1000..0x1018 -> VA 0x10000..0x10018)
      w32(buf, 64, 1); w32(buf, 68, 5);
      w64(buf, 72, textOff); w64(buf, 80, 0x10000); w64(buf, 88, 0x10000);
      w64(buf, 96, 0x18); w64(buf, 104, 0x18); w64(buf, 112, 0x10000);
      // PT_LOAD #1 RW
      w32(buf, 120, 1); w32(buf, 124, 6);
      w64(buf, 128, rwOff); w64(buf, 136, 0x20000); w64(buf, 144, 0x20000);
      w64(buf, 152, 0x100); w64(buf, 160, 0x12000); w64(buf, 168, 0x10000);
      // PT_GNU_STACK RW
      w32(buf, 176, 0x6474e551); w32(buf, 180, 6); w64(buf, 224, 16);

      buf.set([
        0x00, 0x04, 0x00, 0x8b, 0xc0, 0x03, 0x5f, 0xd6, // 0x10000: fn_target
        0x20, 0x00, 0x1f, 0xd6,                         // 0x10008: br x1 (indirect branch!)
        ...encBl(0x1000c, 0x10000),                     // 0x1000c: $d data word mimicking `bl 0x10000`
        ...encBl(0x10010, 0x10000),                     // 0x10010: $x switch-case real `bl 0x10000`
        0xc0, 0x03, 0x5f, 0xd6,                         // 0x10014: ret
      ], textOff);

      const putSym = (idx: number, nameOff: number, info: number, shndx: number, val: number, size: number): void => {
        const p = symOff + idx * 24;
        w32(buf, p, nameOff); buf[p + 4] = info; w16(buf, p + 6, shndx);
        w64(buf, p + 8, val); w64(buf, p + 16, size);
      };
      // strtab offsets: "\0fn_target\0caller\0$x\0$d\0" -> fn_target=1, caller=11, $x=18, $d=21
      let symCount = 3;
      if (includeMappingSyms) {
        putSym(1, 18, 0x00, 1, 0x10000, 0); // $x @ 0x10000
        putSym(2, 21, 0x00, 1, 0x1000c, 0); // $d @ 0x1000c
        putSym(3, 18, 0x00, 1, 0x10010, 0); // $x @ 0x10010
        putSym(4, 1, 0x02, 1, 0x10000, 8);  // local STT_FUNC fn_target
        putSym(5, 11, 0x12, 1, 0x10008, 16); // global STT_FUNC caller
        symCount = 6;
      } else {
        putSym(1, 1, 0x02, 1, 0x10000, 8);  // local STT_FUNC fn_target
        putSym(2, 11, 0x12, 1, 0x10008, 16); // global STT_FUNC caller
      }
      for (let i = 0; i < strtab.length; i++) buf[strOff + i] = strtab.charCodeAt(i);
      for (let i = 0; i < shstr.length; i++) buf[shstrOff + i] = shstr.charCodeAt(i);
      const putSh = (idx: number, nameOff: number, type: number, flags: number, addr: number, off: number, size: number, link: number, info: number, align: number, ent: number): void => {
        const p = shdrOff + idx * 64;
        w32(buf, p, nameOff); w32(buf, p + 4, type); w64(buf, p + 8, flags);
        w64(buf, p + 16, addr); w64(buf, p + 24, off); w64(buf, p + 32, size);
        w32(buf, p + 40, link); w32(buf, p + 44, info); w64(buf, p + 48, align); w64(buf, p + 56, ent);
      };
      putSh(1, 1, 1, 6, 0x10000, textOff, 24, 0, 0, 4, 0);
      putSh(2, 7, 2, 0, 0, symOff, symCount * 24, 3, symCount - 1, 8, 24);
      putSh(3, 15, 3, 0, 0, strOff, strtab.length, 0, 0, 1, 0);
      putSh(4, 23, 3, 0, 0, shstrOff, shstr.length, 0, 0, 1, 0);
      return buf;
    };

    const mappedBrElf = buildIndirectBrArmElf(true);
    const mappedBrPath = join(dir, "arm-br-mapped.elf");
    writeFileSync(mappedBrPath, mappedBrElf);
    const rMappedBr = runCli([
      "native-patch-check", "--elf", mappedBrPath, "--symbol", "fn_target",
      "--placement", "new-segment", "--hex", "0004008bc0035fd6",
    ]);
    assert.equal(rMappedBr.status, 1, "indirect br with unvisited $x word must fail closed");
    assert.equal((JSON.parse(rMappedBr.stdout) as { code: string }).code, "call-site-ambiguous-indirect-cfg");

    const unmappedBrElf = buildIndirectBrArmElf(false);
    const unmappedBrPath = join(dir, "arm-br-unmapped.elf");
    writeFileSync(unmappedBrPath, unmappedBrElf);
    const rUnmappedBr = runCli([
      "native-patch-check", "--elf", unmappedBrPath, "--symbol", "fn_target",
      "--placement", "new-segment", "--hex", "0004008bc0035fd6",
    ]);
    assert.equal(rUnmappedBr.status, 1, "indirect br without $x/$d mapping symbols must fail closed");
    assert.equal((JSON.parse(rUnmappedBr.stdout) as { code: string }).code, "call-site-ambiguous-indirect-cfg");

    // 4. Security regression: many SHT_SYMTAB section headers aliasing one symtab.
    //    (a) 512 SHT_SYMTAB headers pointing at the exact same (offset, size) symtab with 2,000
    //        mapping symbols must dedupe by (offset, size) and succeed in check + apply (without
    //        deduping, 512 * 2,000 = 1,024,000 mapping symbols would exhaust heap / hit the cap).
    //    (b) 40 SHT_SYMTAB headers pointing at distinct shifted (offset, size) slices of the same
    //        symtab (~78,000 total mapping symbols > 65,536 global cap) must fail closed in both
    //        native-patch-check and applyNativePatch with `call-site-scan-limit`.
    const buildAliasedSymtabArmElf = (extraSymtabHeaders: number, shiftPerHeader: boolean): Uint8Array => {
      const shstr = "\0.text\0.symtab\0.strtab\0.shstrtab\0";
      const strtab = "\0fn_target\0caller\0$x\0$d\0";
      const textOff = 0x1000;
      const rwOff = 0x2000;
      const symOff = 0x2200;
      const padMappingCount = 2000;
      const totalSyms = 1 + padMappingCount + 5; // null + padding $x/$d + 3 real mapping syms + fn_target + caller
      const symSize = totalSyms * 24;
      const strOff = (symOff + symSize + 63) & ~63;
      const shstrOff = (strOff + strtab.length + 63) & ~63;
      const shdrOff = (shstrOff + shstr.length + 63) & ~63;
      const shnum = 5 + extraSymtabHeaders;
      const totalBytes = (shdrOff + shnum * 64 + 63) & ~63;
      const buf = new Uint8Array(totalBytes);

      buf[0] = 0x7f; buf[1] = 0x45; buf[2] = 0x4c; buf[3] = 0x46;
      buf[4] = 2; buf[5] = 1; buf[6] = 1;
      w16(buf, 16, 3); w16(buf, 18, 183); w32(buf, 20, 1);
      w64(buf, 24, 0x10000); w64(buf, 32, 64); w64(buf, 40, shdrOff);
      w16(buf, 52, 64); w16(buf, 54, 56); w16(buf, 56, 3);
      w16(buf, 58, 64); w16(buf, 60, shnum); w16(buf, 62, 4);
      // PT_LOAD #0 RX (0x1000..0x1018 -> VA 0x10000..0x10018)
      w32(buf, 64, 1); w32(buf, 68, 5);
      w64(buf, 72, textOff); w64(buf, 80, 0x10000); w64(buf, 88, 0x10000);
      w64(buf, 96, 0x18); w64(buf, 104, 0x18); w64(buf, 112, 0x10000);
      // PT_LOAD #1 RW
      w32(buf, 120, 1); w32(buf, 124, 6);
      w64(buf, 128, rwOff); w64(buf, 136, 0x20000); w64(buf, 144, 0x20000);
      w64(buf, 152, 0x100); w64(buf, 160, 0x12000); w64(buf, 168, 0x10000);
      // PT_GNU_STACK RW
      w32(buf, 176, 0x6474e551); w32(buf, 180, 6); w64(buf, 224, 16);

      buf.set([
        0x00, 0x04, 0x00, 0x8b, 0xc0, 0x03, 0x5f, 0xd6, // 0x10000: fn_target
        ...encBl(0x10008, 0x10000),                     // 0x10008: reachable `bl 0x10000`
        0xc0, 0x03, 0x5f, 0xd6,                         // 0x1000c: ret
        ...encBl(0x10010, 0x10000),                     // 0x10010: $d data word mimicking `bl 0x10000`
        0x1f, 0x20, 0x03, 0xd5,                         // 0x10014: nop
      ], textOff);

      const putSym = (idx: number, nameOff: number, info: number, shndx: number, val: number, size: number): void => {
        const p = symOff + idx * 24;
        w32(buf, p, nameOff); buf[p + 4] = info; w16(buf, p + 6, shndx);
        w64(buf, p + 8, val); w64(buf, p + 16, size);
      };
      // strtab offsets: "\0fn_target\0caller\0$x\0$d\0" -> fn_target=1, caller=11, $x=18, $d=21
      for (let m = 0; m < padMappingCount; m++) {
        putSym(1 + m, 18, 0x00, 1, 0x10000, 0); // $x @ 0x10000
      }
      const baseIdx = 1 + padMappingCount;
      putSym(baseIdx + 0, 18, 0x00, 1, 0x10000, 0); // $x @ 0x10000
      putSym(baseIdx + 1, 21, 0x00, 1, 0x10010, 0); // $d @ 0x10010
      putSym(baseIdx + 2, 18, 0x00, 1, 0x10014, 0); // $x @ 0x10014
      putSym(baseIdx + 3, 1, 0x02, 1, 0x10000, 8);  // local STT_FUNC fn_target
      putSym(baseIdx + 4, 11, 0x12, 1, 0x10008, 16); // global STT_FUNC caller

      for (let i = 0; i < strtab.length; i++) buf[strOff + i] = strtab.charCodeAt(i);
      for (let i = 0; i < shstr.length; i++) buf[shstrOff + i] = shstr.charCodeAt(i);
      const putSh = (idx: number, nameOff: number, type: number, flags: number, addr: number, off: number, size: number, link: number, info: number, align: number, ent: number): void => {
        const p = shdrOff + idx * 64;
        w32(buf, p, nameOff); w32(buf, p + 4, type); w64(buf, p + 8, flags);
        w64(buf, p + 16, addr); w64(buf, p + 24, off); w64(buf, p + 32, size);
        w32(buf, p + 40, link); w32(buf, p + 44, info); w64(buf, p + 48, align); w64(buf, p + 56, ent);
      };
      putSh(1, 1, 1, 6, 0x10000, textOff, 24, 0, 0, 4, 0);
      putSh(2, 7, 2, 0, 0, symOff, symSize, 3, totalSyms - 1, 8, 24);
      putSh(3, 15, 3, 0, 0, strOff, strtab.length, 0, 0, 1, 0);
      putSh(4, 23, 3, 0, 0, shstrOff, shstr.length, 0, 0, 1, 0);
      for (let e = 0; e < extraSymtabHeaders; e++) {
        const off = shiftPerHeader ? symOff + (e + 1) * 24 : symOff;
        const sz = shiftPerHeader ? symSize - (e + 1) * 24 : symSize;
        putSh(5 + e, 7, 2, 0, 0, off, sz, 3, totalSyms - 1, 8, 24);
      }
      return buf;
    };

    // (a) 512 SHT_SYMTAB headers aliasing the exact same (offset, size): deduped cleanly!
    const aliasedElf = buildAliasedSymtabArmElf(511, false);
    const aliasedPath = join(dir, "arm-br-aliased-symtab.elf");
    writeFileSync(aliasedPath, aliasedElf);
    const rAliased = runCli([
      "native-patch-check", "--elf", aliasedPath, "--symbol", "fn_target",
      "--placement", "new-segment", "--hex", "0004008bc0035fd6",
    ]);
    assert.equal(rAliased.status, 0, rAliased.stdout + rAliased.stderr);
    const aliasedObj = JSON.parse(rAliased.stdout) as { direct_call_sites: number; proposed_manifest: NativePatchManifest };
    assert.equal(aliasedObj.direct_call_sites, 1);
    const appAliased = applyNativePatch(aliasedElf, aliasedObj.proposed_manifest);
    assert.equal(appAliased.ok, true);
    if (appAliased.ok) {
      assert.deepEqual(appAliased.outputBytes.subarray(0x1010, 0x1014), aliasedElf.subarray(0x1010, 0x1014));
    }

    // (b) 40 distinct shifted (offset, size) slices exceeding global 65,536 mapping-symbol cap: fails closed!
    const capBypassElf = buildAliasedSymtabArmElf(511, true);
    const capBypassPath = join(dir, "arm-br-shifted-symtab-cap.elf");
    writeFileSync(capBypassPath, capBypassElf);
    const rCapChk = runCli([
      "native-patch-check", "--elf", capBypassPath, "--symbol", "fn_target",
      "--placement", "new-segment", "--hex", "0004008bc0035fd6",
    ]);
    assert.equal(rCapChk.status, 1, "shifted SHT_SYMTAB slices exceeding global mapping-symbol cap must fail closed");
    assert.equal((JSON.parse(rCapChk.stdout) as { code: string }).code, "call-site-scan-limit");

    // Verify applyNativePatch also fails closed on the same crafted ELF (same file size and layout as aliasedElf).
    const capMan: NativePatchManifest = {
      ...aliasedObj.proposed_manifest,
      input_binary_sha256: sha256Hex(capBypassElf),
    };
    const rCapApply = applyNativePatch(capBypassElf, capMan);
    assert.equal(rCapApply.ok, false);
    if (rCapApply.ok === false) assert.equal(rCapApply.code, "call-site-scan-limit");

    // 5. Function WITHOUT any indirect `br` that has an unvisited `$d` literal pool AND an
    //    unvisited `$x` word after `ret`: neither unvisited word may be approved as a call site,
    //    so with no reachable call sites left, `native-patch-check` refuses with `no-direct-call-sites`.
    const ehLandingElf = buildIndirectBrArmElf(true);
    // Replace `br x1` at 0x1008 (`0x10008`) with plain `ret` (`c0 03 5f d6`).
    ehLandingElf.set([0xc0, 0x03, 0x5f, 0xd6], 0x1008);
    const ehLandingPath = join(dir, "arm-eh-landing-mapped.elf");
    writeFileSync(ehLandingPath, ehLandingElf);
    const rEhLanding = runCli([
      "native-patch-check", "--elf", ehLandingPath, "--symbol", "fn_target",
      "--placement", "new-segment", "--hex", "0004008bc0035fd6",
    ]);
    assert.equal(rEhLanding.status, 1, "unvisited $x word after ret must not be approved as a call site");
    assert.equal((JSON.parse(rEhLanding.stdout) as { code: string }).code, "no-direct-call-sites");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("AArch64 call-site discovery fails closed on LDR literal words aliased by STT_FUNC (never rewrites constants or silently drops callers)", () => {
  const dir = fresh("arm64-sttfunc-lit-alias");
  try {
    const encodeArmWord = (word: number): number[] => [
      word & 0xff,
      (word >>> 8) & 0xff,
      (word >>> 16) & 0xff,
      (word >>> 24) & 0xff,
    ];
    const encBl = (fromVa: number, toVa: number): number[] =>
      encodeArmWord((0x94000000 | ((((toVa - fromVa) / 4) | 0) & 0x03ffffff)) >>> 0);
    // LDR Wt, [pc, #imm19*4]: opcode 0x18000000 | ((imm19 & 0x7ffff) << 5) | rt
    const encLdrWtLit = (rt: number, deltaBytes: number): number[] =>
      encodeArmWord((0x18000000 | ((((deltaBytes / 4) | 0) & 0x7ffff) << 5) | (rt & 31)) >>> 0);

    // Layout:
    //   0x10000..0x10008: fn_target (`add x0, x0, x0, lsl #1; ret`)
    //   0x10008..0x1000c: backward literal word `<bl 0x10000>`, ALIASED by STT_FUNC `lit_alias_lo` (sorted BEFORE caller!)
    //   0x1000c..0x10020: caller (20 bytes):
    //     0x1000c: ldr w0, [pc, #-4]  (reads backward literal at 0x10008)
    //     0x10010: ldr w1, [pc, #12]  (reads forward literal at 0x1001c)
    //     0x10014: bl 0x10000         (REAL call site #1)
    //     0x10018: ret
    //     0x1001c: .word <bl 0x10000> (forward literal, ALIASED by STT_FUNC `lit_alias_hi`)
    //   0x10020..0x10028: caller2 (legitimate STT_FUNC, NOT a literal):
    //     0x10020: bl 0x10000         (REAL call site #2)
    //     0x10024: ret
    const code: number[] = [
      0x00, 0x04, 0x00, 0x8b, 0xc0, 0x03, 0x5f, 0xd6, // 0x10000: fn_target
      ...encBl(0x10008, 0x10000),                     // 0x10008: backward LDR literal aliased by STT_FUNC
      ...encLdrWtLit(0, -4),                          // 0x1000c: ldr w0, [pc, #-4] -> 0x10008
      ...encLdrWtLit(1, 12),                          // 0x10010: ldr w1, [pc, #12] -> 0x1001c
      ...encBl(0x10014, 0x10000),                     // 0x10014: real bl 0x10000 (#1)
      0xc0, 0x03, 0x5f, 0xd6,                         // 0x10018: ret
      ...encBl(0x1001c, 0x10000),                     // 0x1001c: forward LDR literal aliased by STT_FUNC
      ...encBl(0x10020, 0x10000),                     // 0x10020: real bl 0x10000 (#2 in caller2)
      0xc0, 0x03, 0x5f, 0xd6,                         // 0x10024: ret
    ];

    const elf = buildPhase3SyntheticPie({
      machine: 183,
      codeBytes: code,
      symbols: [
        { name: "fn_target", off: 0, size: 8, binding: "local" },
        { name: "lit_alias_lo", off: 0x08, size: 4, binding: "local" },
        { name: "caller", off: 0x0c, size: 20, binding: "global" },
        { name: "lit_alias_hi", off: 0x1c, size: 4, binding: "local" },
        { name: "caller2", off: 0x20, size: 8, binding: "global" },
      ],
      bssMemsz: 0x12000,
    });
    const elfPath = join(dir, "arm-lit-alias.elf");
    writeFileSync(elfPath, elf);
    const res = runCli([
      "native-patch-check", "--elf", elfPath, "--symbol", "fn_target",
      "--placement", "new-segment", "--hex", "0004008bc0035fd6",
    ]);
    assert.equal(res.status, 1, "STT_FUNC aliasing an LDR literal must fail closed rather than approving a splice or silently excluding a symbol");
    assert.equal((JSON.parse(res.stdout) as { code: string }).code, "call-site-ambiguous-data-exec");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("AArch64 call-site discovery never trusts $x to approve unvisited words (computed-pointer pool & indirect br)", () => {
  const dir = fresh("arm64-dollar-x-unvisited");
  try {
    const encodeArmWord = (word: number): number[] => [
      word & 0xff,
      (word >>> 8) & 0xff,
      (word >>> 16) & 0xff,
      (word >>> 24) & 0xff,
    ];
    const encBl = (fromVa: number, toVa: number): number[] =>
      encodeArmWord((0x94000000 | ((((toVa - fromVa) / 4) | 0) & 0x03ffffff)) >>> 0);
    // ADR Xd, #imm: 0x10000000 | ((imm & 3) << 29) | (((imm >> 2) & 0x7ffff) << 5) | rd
    const encAdr = (rd: number, deltaBytes: number): number[] =>
      encodeArmWord(
        (0x10000000 | (((deltaBytes & 3) << 29) >>> 0) | ((((deltaBytes >> 2) & 0x7ffff) << 5) >>> 0) | (rd & 31)) >>> 0,
      );

    const buildMappedArmElf = (codeBytes: readonly number[], callerSize: number, mapSyms: readonly { name: "$x" | "$d"; va: number }[]): Uint8Array => {
      const buf = new Uint8Array(0x4000);
      const shstr = "\0.text\0.symtab\0.strtab\0.shstrtab\0";
      const strtab = "\0fn_target\0caller\0$x\0$d\0";
      const textOff = 0x1000;
      const rwOff = 0x2000;
      const symOff = 0x2200;
      const strOff = 0x2400;
      const shstrOff = 0x2480;
      const shdrOff = 0x2500;
      buf[0] = 0x7f; buf[1] = 0x45; buf[2] = 0x4c; buf[3] = 0x46;
      buf[4] = 2; buf[5] = 1; buf[6] = 1;
      w16(buf, 16, 3); w16(buf, 18, 183); w32(buf, 20, 1);
      w64(buf, 24, 0x10000); w64(buf, 32, 64); w64(buf, 40, shdrOff);
      w16(buf, 52, 64); w16(buf, 54, 56); w16(buf, 56, 3);
      w16(buf, 58, 64); w16(buf, 60, 5); w16(buf, 62, 4);
      w32(buf, 64, 1); w32(buf, 68, 5);
      w64(buf, 72, textOff); w64(buf, 80, 0x10000); w64(buf, 88, 0x10000);
      w64(buf, 96, codeBytes.length); w64(buf, 104, codeBytes.length); w64(buf, 112, 0x10000);
      w32(buf, 120, 1); w32(buf, 124, 6);
      w64(buf, 128, rwOff); w64(buf, 136, 0x20000); w64(buf, 144, 0x20000);
      w64(buf, 152, 0x100); w64(buf, 160, 0x12000); w64(buf, 168, 0x10000);
      w32(buf, 176, 0x6474e551); w32(buf, 180, 6); w64(buf, 224, 16);

      buf.set(codeBytes, textOff);
      const putSym = (idx: number, nameOff: number, info: number, shndx: number, val: number, size: number): void => {
        const p = symOff + idx * 24;
        w32(buf, p, nameOff); buf[p + 4] = info; w16(buf, p + 6, shndx);
        w64(buf, p + 8, val); w64(buf, p + 16, size);
      };
      // strtab: "\0fn_target\0caller\0$x\0$d\0" -> fn_target=1, caller=11, $x=18, $d=21
      let idx = 1;
      for (const ms of mapSyms) {
        putSym(idx++, ms.name === "$x" ? 18 : 21, 0x00, 1, ms.va, 0);
      }
      putSym(idx++, 1, 0x02, 1, 0x10000, 8);          // local STT_FUNC fn_target
      putSym(idx++, 11, 0x12, 1, 0x10008, callerSize); // global STT_FUNC caller
      const symCount = idx;
      for (let i = 0; i < strtab.length; i++) buf[strOff + i] = strtab.charCodeAt(i);
      for (let i = 0; i < shstr.length; i++) buf[shstrOff + i] = shstr.charCodeAt(i);
      const putSh = (sidx: number, nameOff: number, type: number, flags: number, addr: number, off: number, size: number, link: number, info: number, align: number, ent: number): void => {
        const p = shdrOff + sidx * 64;
        w32(buf, p, nameOff); w32(buf, p + 4, type); w64(buf, p + 8, flags);
        w64(buf, p + 16, addr); w64(buf, p + 24, off); w64(buf, p + 32, size);
        w32(buf, p + 40, link); w32(buf, p + 44, info); w64(buf, p + 48, align); w64(buf, p + 56, ent);
      };
      putSh(1, 1, 1, 6, 0x10000, textOff, codeBytes.length, 0, 0, 4, 0);
      putSh(2, 7, 2, 0, 0, symOff, symCount * 24, 3, symCount - 1, 8, 24);
      putSh(3, 15, 3, 0, 0, strOff, strtab.length, 0, 0, 1, 0);
      putSh(4, 23, 3, 0, 0, shstrOff, shstr.length, 0, 0, 1, 0);
      return buf;
    };

    // Case 1: Inline pool accessed via computed pointer (`adr x1, #16; ldr w0, [x1]`) under `$x` with NO `$d`.
    // Only the reachable `bl 0x10000` at 0x10010 may be approved; the unvisited pool word at 0x10018 must stay untouched!
    const poolCode = [
      0x00, 0x04, 0x00, 0x8b, 0xc0, 0x03, 0x5f, 0xd6, // 0x10000: fn_target
      ...encAdr(1, 16),                               // 0x10008: adr x1, #16 (-> 0x10018)
      0x20, 0x00, 0x40, 0xb9,                         // 0x1000c: ldr w0, [x1]
      ...encBl(0x10010, 0x10000),                     // 0x10010: reachable bl 0x10000
      0xc0, 0x03, 0x5f, 0xd6,                         // 0x10014: ret
      ...encBl(0x10018, 0x10000),                     // 0x10018: unvisited computed-pointer pool word under $x!
    ];
    const poolElf = buildMappedArmElf(poolCode, 20, [{ name: "$x", va: 0x10000 }]);
    const poolPath = join(dir, "arm-computed-pool-dollar-x.elf");
    writeFileSync(poolPath, poolElf);
    const rPool = runCli([
      "native-patch-check", "--elf", poolPath, "--symbol", "fn_target",
      "--placement", "new-segment", "--hex", "0004008bc0035fd6",
    ]);
    assert.equal(rPool.status, 0, rPool.stdout + rPool.stderr);
    const poolObj = JSON.parse(rPool.stdout) as { direct_call_sites: number; proposed_manifest: NativePatchManifest };
    assert.equal(poolObj.direct_call_sites, 1, "unvisited $x computed-pointer pool word at 0x10018 must not be approved as a call site");
    const appPool = applyNativePatch(poolElf, poolObj.proposed_manifest);
    assert.equal(appPool.ok, true, appPool.ok ? "" : appPool.message);
    if (appPool.ok) {
      assert.deepEqual(appPool.outputBytes.subarray(0x1018, 0x101c), poolElf.subarray(0x1018, 0x101c));
    }

    // Case 2: Indirect `br x1` with an unvisited `$x` word mimicking `bl 0x10000` must fail closed!
    const brCode = [
      0x00, 0x04, 0x00, 0x8b, 0xc0, 0x03, 0x5f, 0xd6, // 0x10000: fn_target
      0x20, 0x00, 0x1f, 0xd6,                         // 0x10008: br x1
      ...encBl(0x1000c, 0x10000),                     // 0x1000c: $d data word
      ...encBl(0x10010, 0x10000),                     // 0x10010: unvisited $x word mimicking bl 0x10000
      0xc0, 0x03, 0x5f, 0xd6,                         // 0x10014: ret
    ];
    const brElf = buildMappedArmElf(brCode, 16, [
      { name: "$x", va: 0x10000 },
      { name: "$d", va: 0x1000c },
      { name: "$x", va: 0x10010 },
    ]);
    const brPath = join(dir, "arm-br-dollar-x-unvisited.elf");
    writeFileSync(brPath, brElf);
    const rBr = runCli([
      "native-patch-check", "--elf", brPath, "--symbol", "fn_target",
      "--placement", "new-segment", "--hex", "0004008bc0035fd6",
    ]);
    assert.equal(rBr.status, 1, "indirect br with unvisited $x word must fail closed rather than approving via $x");
    assert.equal((JSON.parse(rBr.stdout) as { code: string }).code, "call-site-ambiguous-indirect-cfg");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("AArch64 call-site discovery fails closed on STT_FUNC aliases overlapping computed-pointer or LDR literal pools", () => {
  const encodeArmWord = (word: number): number[] => [
    word & 0xff,
    (word >>> 8) & 0xff,
    (word >>> 16) & 0xff,
    (word >>> 24) & 0xff,
  ];
  const encBl = (fromVa: number, toVa: number): number[] =>
    encodeArmWord((0x94000000 | ((((toVa - fromVa) / 4) | 0) & 0x03ffffff)) >>> 0);
  const encAdr = (rd: number, deltaBytes: number): number[] =>
    encodeArmWord(
      (0x10000000 | (((deltaBytes & 3) << 29) >>> 0) | ((((deltaBytes >> 2) & 0x7ffff) << 5) >>> 0) | (rd & 31)) >>> 0,
    );
  const encAdrp = (rd: number, deltaPages: number): number[] =>
    encodeArmWord(
      (0x90000000 | (((deltaPages & 3) << 29) >>> 0) | ((((deltaPages >> 2) & 0x7ffff) << 5) >>> 0) | (rd & 31)) >>> 0,
    );
  const encAddImm64 = (rd: number, rn: number, imm12: number): number[] =>
    encodeArmWord((0x91000000 | ((imm12 & 0xfff) << 10) | ((rn & 31) << 5) | (rd & 31)) >>> 0);
  const encLdrWImm = (rt: number, rn: number, byteOff: number): number[] =>
    encodeArmWord((0xb9400000 | ((((byteOff >>> 2) & 0xfff) << 10)) | ((rn & 31) << 5) | (rt & 31)) >>> 0);
  const encLdrWtLit = (rt: number, deltaBytes: number): number[] =>
    encodeArmWord((0x18000000 | ((((deltaBytes / 4) | 0) & 0x7ffff) << 5) | (rt & 31)) >>> 0);
  const replBytes = [0x00, 0x04, 0x00, 0x8b, 0xc0, 0x03, 0x5f, 0xd6];

  // 1. Overlapping STT_FUNC alias on `adr + ldr` computed-pointer literal pool must fail closed
  //    (never approve a call-site splice on constants and never silently drop a symbol).
  const adrAliasElf = buildPhase3SyntheticPie({
    machine: 183,
    codeBytes: [
      0x00, 0x04, 0x00, 0x8b, 0xc0, 0x03, 0x5f, 0xd6, // 0x10000: fn_target
      ...encAdr(1, 16),                               // 0x10008: adr x1, #16 (-> 0x10018)
      ...encLdrWImm(0, 1, 0),                         // 0x1000c: ldr w0, [x1]
      ...encBl(0x10010, 0x10000),                     // 0x10010: bl 0x10000
      0xc0, 0x03, 0x5f, 0xd6,                         // 0x10014: ret
      ...encBl(0x10018, 0x10000),                     // 0x10018: computed-pointer pool word aliased by STT_FUNC
      ...encBl(0x1001c, 0x10000),
    ],
    symbols: [
      { name: "fn_target", off: 0x00, size: 8, binding: "local" },
      { name: "caller_adr", off: 0x08, size: 24, binding: "global" },
      { name: "adr_pool_alias", off: 0x18, size: 8, binding: "local" },
    ],
    bssMemsz: 0x12000,
  });
  const rAdrAlias = checkNativePatch(adrAliasElf, { symbol: "fn_target", replacementBytes: replBytes, placement: "new-segment" });
  assert.equal(rAdrAlias.ok, false, "STT_FUNC alias on adr+ldr literal pool must fail closed");
  if (!rAdrAlias.ok) assert.equal(rAdrAlias.code, "call-site-ambiguous-data-exec");

  // 2. Overlapping STT_FUNC alias on `adrp + add + ldr` literal pool must fail closed.
  const adrpAddAliasElf = buildPhase3SyntheticPie({
    machine: 183,
    codeBytes: [
      0x00, 0x04, 0x00, 0x8b, 0xc0, 0x03, 0x5f, 0xd6, // 0x10000: fn_target
      ...encAdrp(2, 0),                               // 0x10008: adrp x2, 0x10000
      ...encAddImm64(2, 2, 0x1c),                     // 0x1000c: add x2, x2, #0x1c (-> 0x1001c)
      ...encLdrWImm(0, 2, 0),                         // 0x10010: ldr w0, [x2]
      ...encBl(0x10014, 0x10000),                     // 0x10014: bl 0x10000
      0xc0, 0x03, 0x5f, 0xd6,                         // 0x10018: ret
      ...encBl(0x1001c, 0x10000),                     // 0x1001c: adrp+add pool word aliased by STT_FUNC
      ...encodeArmWord(0xdeadbeef),
    ],
    symbols: [
      { name: "fn_target", off: 0x00, size: 8, binding: "local" },
      { name: "caller_adrp", off: 0x08, size: 28, binding: "global" },
      { name: "adrp_pool_alias", off: 0x1c, size: 8, binding: "local" },
    ],
    bssMemsz: 0x12000,
  });
  const rAdrpAddAlias = checkNativePatch(adrpAddAliasElf, { symbol: "fn_target", replacementBytes: replBytes, placement: "new-segment" });
  assert.equal(rAdrpAddAlias.ok, false, "STT_FUNC alias on adrp+add+ldr literal pool must fail closed");
  if (!rAdrpAddAlias.ok) assert.equal(rAdrpAddAlias.code, "call-site-ambiguous-data-exec");

  // 3. Overlapping STT_FUNC alias on `adrp + ldr` literal pool must fail closed.
  const adrpDirectAliasElf = buildPhase3SyntheticPie({
    machine: 183,
    codeBytes: [
      0x00, 0x04, 0x00, 0x8b, 0xc0, 0x03, 0x5f, 0xd6, // 0x10000: fn_target
      ...encAdrp(3, 0),                               // 0x10008: adrp x3, 0x10000
      ...encLdrWImm(0, 3, 0x18),                      // 0x1000c: ldr w0, [x3, #0x18]
      ...encBl(0x10010, 0x10000),                     // 0x10010: bl 0x10000
      0xc0, 0x03, 0x5f, 0xd6,                         // 0x10014: ret
      ...encBl(0x10018, 0x10000),                     // 0x10018: adrp+ldr pool word aliased by STT_FUNC
    ],
    symbols: [
      { name: "fn_target", off: 0x00, size: 8, binding: "local" },
      { name: "caller_adrp_direct", off: 0x08, size: 20, binding: "global" },
      { name: "adrp_direct_alias", off: 0x18, size: 4, binding: "local" },
    ],
    bssMemsz: 0x12000,
  });
  const rAdrpDirect = checkNativePatch(adrpDirectAliasElf, { symbol: "fn_target", replacementBytes: replBytes, placement: "new-segment" });
  assert.equal(rAdrpDirect.ok, false, "STT_FUNC alias on adrp+ldr literal pool must fail closed");
  if (!rAdrpDirect.ok) assert.equal(rAdrpDirect.code, "call-site-ambiguous-data-exec");

  // 4. Overlapping STT_FUNC alias whose entry is NOT itself read (read is at +4) must fail closed.
  const nonEntryElf = buildPhase3SyntheticPie({
    machine: 183,
    codeBytes: [
      0x00, 0x04, 0x00, 0x8b, 0xc0, 0x03, 0x5f, 0xd6, // 0x10000: fn_target
      ...encLdrWtLit(0, 20),                          // 0x10008: ldr w0, [pc, #20] -> 0x1001c
      ...encBl(0x1000c, 0x10000),                     // 0x1000c: bl 0x10000
      0xc0, 0x03, 0x5f, 0xd6,                         // 0x10010: ret
      ...encodeArmWord(0xd503201f),                   // 0x10014: nop
      ...encBl(0x10018, 0x10000),                     // 0x10018: non-entry alias start mimicking bl
      ...encodeArmWord(0x11223344),                   // 0x1001c: ldr literal target at +4
    ],
    symbols: [
      { name: "fn_target", off: 0x00, size: 8, binding: "local" },
      { name: "caller_ldr_span", off: 0x08, size: 24, binding: "global" },
      { name: "ldr_span_alias", off: 0x18, size: 8, binding: "local" },
    ],
    bssMemsz: 0x12000,
  });
  const rNonEntry = checkNativePatch(nonEntryElf, { symbol: "fn_target", replacementBytes: replBytes, placement: "new-segment" });
  assert.equal(rNonEntry.ok, false, "non-entry literal alias falling through into data must fail closed");
  if (!rNonEntry.ok) assert.equal(rNonEntry.code, "call-site-ambiguous-data-exec");
});

test("AArch64 call-site discovery preserves real calls in a function whose trailing literal pool is read only by a separate function", () => {
  const dir = fresh("arm64-cross-func-trailing-pool");
  try {
    const encodeArmWord = (word: number): number[] => [
      word & 0xff,
      (word >>> 8) & 0xff,
      (word >>> 16) & 0xff,
      (word >>> 24) & 0xff,
    ];
    const encBl = (fromVa: number, toVa: number): number[] =>
      encodeArmWord((0x94000000 | ((((toVa - fromVa) / 4) | 0) & 0x03ffffff)) >>> 0);
    const encAdr = (rd: number, deltaBytes: number): number[] =>
      encodeArmWord(
        (0x10000000 | (((deltaBytes & 3) << 29) >>> 0) | ((((deltaBytes >> 2) & 0x7ffff) << 5) >>> 0) | (rd & 31)) >>> 0,
      );
    const encLdrWImm = (rt: number, rn: number, byteOff: number): number[] =>
      encodeArmWord((0xb9400000 | ((((byteOff >>> 2) & 0xfff) << 10)) | ((rn & 31) << 5) | (rt & 31)) >>> 0);
    const encLdrWtLit = (rt: number, deltaBytes: number): number[] =>
      encodeArmWord((0x18000000 | ((((deltaBytes / 4) | 0) & 0x7ffff) << 5) | (rt & 31)) >>> 0);

    // Layout inside .text at VA 0x10000:
    //   0x10000..0x10008: fn_target (`add x0, x0, x0, lsl #1; ret`)
    //   0x10008..0x10018: funcA (16 B, non-overlapping with funcB):
    //     0x10008: bl 0x10000            (REAL call site #1 — MUST be retargeted!)
    //     0x1000c: ret
    //     0x10010: .word <bl 0x10000>    (trailing pool word read ONLY by funcB via ldr literal)
    //     0x10014: .word 0xdeadbeef      (trailing pool word read ONLY by funcB via adr+ldr)
    //   0x10018..0x1002c: funcB (20 B, separate non-overlapping function):
    //     0x10018: ldr w0, [pc, #-8]     (reads 0x10010 inside funcA!)
    //     0x1001c: adr x1, #-8           (-> 0x10014 inside funcA!)
    //     0x10020: ldr w2, [x1]          (reads 0x10014 inside funcA!)
    //     0x10024: bl 0x10000            (REAL call site #2 — MUST be retargeted!)
    //     0x10028: ret
    const code: number[] = [
      // 0x10000: fn_target
      0x00, 0x04, 0x00, 0x8b, 0xc0, 0x03, 0x5f, 0xd6,
      // 0x10008: funcA
      ...encBl(0x10008, 0x10000),
      0xc0, 0x03, 0x5f, 0xd6,
      ...encBl(0x10010, 0x10000),
      ...encodeArmWord(0xdeadbeef),
      // 0x10018: funcB
      ...encLdrWtLit(0, -8),
      ...encAdr(1, -8),
      ...encLdrWImm(2, 1, 0),
      ...encBl(0x10024, 0x10000),
      0xc0, 0x03, 0x5f, 0xd6,
    ];

    const elf = buildPhase3SyntheticPie({
      machine: 183,
      codeBytes: code,
      symbols: [
        { name: "fn_target", off: 0x00, size: 8, binding: "local" },
        { name: "funcA", off: 0x08, size: 16, binding: "global" },
        { name: "funcB", off: 0x18, size: 20, binding: "global" },
      ],
      bssMemsz: 0x12000,
    });
    const elfPath = join(dir, "arm-cross-func-pool.elf");
    writeFileSync(elfPath, elf);
    const res = runCli([
      "native-patch-check", "--elf", elfPath, "--symbol", "fn_target",
      "--placement", "new-segment", "--hex", "0004008bc0035fd6",
    ]);
    assert.equal(res.status, 0, res.stdout + res.stderr);
    const obj = JSON.parse(res.stdout) as { direct_call_sites: number; proposed_manifest: NativePatchManifest };
    assert.equal(
      obj.direct_call_sites,
      2,
      `both funcA (0x10008) and funcB (0x10024) real call sites must be retargeted while trailing pool stays untouched; got ${res.stdout}`,
    );
    const app = applyNativePatch(elf, obj.proposed_manifest);
    assert.equal(app.ok, true, app.ok ? "" : app.message);
    if (app.ok) {
      // Confirm BOTH real call sites (0x1008 and 0x1024) were rewritten to target fast_va!
      assert.notDeepEqual(app.outputBytes.subarray(0x1008, 0x100c), elf.subarray(0x1008, 0x100c), "funcA call site at 0x10008 must be retargeted");
      assert.notDeepEqual(app.outputBytes.subarray(0x1024, 0x1028), elf.subarray(0x1024, 0x1028), "funcB call site at 0x10024 must be retargeted");
      // Confirm funcA's trailing pool (0x1010..0x1018) remains byte-for-byte untouched!
      assert.deepEqual(app.outputBytes.subarray(0x1010, 0x1018), elf.subarray(0x1010, 0x1018), "funcA trailing pool bytes must stay untouched");
    }
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("AArch64 data reads (self-read or external entry-read) never silently exclude a real caller (fail closed instead of incomplete patch)", () => {
  const encodeArmWord = (word: number): number[] => [
    word & 0xff,
    (word >>> 8) & 0xff,
    (word >>> 16) & 0xff,
    (word >>> 24) & 0xff,
  ];
  const encBl = (fromVa: number, toVa: number): number[] =>
    encodeArmWord((0x94000000 | ((((toVa - fromVa) / 4) | 0) & 0x03ffffff)) >>> 0);
  const encAdr = (rd: number, deltaBytes: number): number[] =>
    encodeArmWord(
      (0x10000000 | (((deltaBytes & 3) << 29) >>> 0) | ((((deltaBytes >> 2) & 0x7ffff) << 5) >>> 0) | (rd & 31)) >>> 0,
    );
  const encLdrWImm = (rt: number, rn: number, byteOff: number): number[] =>
    encodeArmWord((0xb9400000 | ((((byteOff >>> 2) & 0xfff) << 10)) | ((rn & 31) << 5) | (rt & 31)) >>> 0);
  const encLdrWtLit = (rt: number, deltaBytes: number): number[] =>
    encodeArmWord((0x18000000 | ((((deltaBytes / 4) | 0) & 0x7ffff) << 5) | (rt & 31)) >>> 0);

  const replBytes = [0x00, 0x04, 0x00, 0x8b, 0xc0, 0x03, 0x5f, 0xd6];

  // Variant 1 (self-read via ldr literal): `self_reader` reads its own earlier non-entry instruction
  //           and also makes an unrelated direct `bl fn_target`, alongside `ordinary_caller`.
  const ldrSelfElf = buildPhase3SyntheticPie({
    machine: 183,
    codeBytes: [
      0x00, 0x04, 0x00, 0x8b, 0xc0, 0x03, 0x5f, 0xd6, // 0x10000: fn_target
      ...encBl(0x10008, 0x10000),                     // 0x10008: ordinary_caller: bl fn_target
      0xc0, 0x03, 0x5f, 0xd6,                         // 0x1000c: ret
      ...encodeArmWord(0xd503201f),                   // 0x10010: self_reader entry: nop
      ...encodeArmWord(0xd503201f),                   // 0x10014: non-entry instruction: nop
      ...encLdrWtLit(0, -4),                          // 0x10018: ldr w0, [pc, #-4] -> reads 0x10014!
      ...encBl(0x1001c, 0x10000),                     // 0x1001c: REAL direct call to fn_target!
      0xc0, 0x03, 0x5f, 0xd6,                         // 0x10020: ret
    ],
    symbols: [
      { name: "fn_target", off: 0x00, size: 8, binding: "local" },
      { name: "ordinary_caller", off: 0x08, size: 8, binding: "global" },
      { name: "self_reader", off: 0x10, size: 20, binding: "global" },
    ],
    bssMemsz: 0x12000,
  });
  const rLdrSelf = checkNativePatch(ldrSelfElf, { symbol: "fn_target", replacementBytes: replBytes, placement: "new-segment" });
  assert.equal(rLdrSelf.ok, false, "function reading its own non-entry instruction must not be silently excluded to produce an incomplete patch");
  if (!rLdrSelf.ok) assert.equal(rLdrSelf.code, "call-site-ambiguous-data-exec");

  // Variant 2 (self-read via computed pointer `adr + ldr`) of non-entry instruction + `bl fn_target`.
  const adrSelfElf = buildPhase3SyntheticPie({
    machine: 183,
    codeBytes: [
      0x00, 0x04, 0x00, 0x8b, 0xc0, 0x03, 0x5f, 0xd6, // 0x10000: fn_target
      ...encBl(0x10008, 0x10000),                     // 0x10008: ordinary_caller: bl fn_target
      0xc0, 0x03, 0x5f, 0xd6,                         // 0x1000c: ret
      ...encodeArmWord(0xd503201f),                   // 0x10010: self_reader entry: nop
      ...encodeArmWord(0xd503201f),                   // 0x10014: non-entry instruction: nop
      ...encAdr(1, -4),                               // 0x10018: adr x1, #-4 -> 0x10014
      ...encLdrWImm(0, 1, 0),                         // 0x1001c: ldr w0, [x1] -> reads 0x10014!
      ...encBl(0x10020, 0x10000),                     // 0x10020: REAL direct call to fn_target!
      0xc0, 0x03, 0x5f, 0xd6,                         // 0x10024: ret
    ],
    symbols: [
      { name: "fn_target", off: 0x00, size: 8, binding: "local" },
      { name: "ordinary_caller", off: 0x08, size: 8, binding: "global" },
      { name: "self_reader", off: 0x10, size: 24, binding: "global" },
    ],
    bssMemsz: 0x12000,
  });
  const rAdrSelf = checkNativePatch(adrSelfElf, { symbol: "fn_target", replacementBytes: replBytes, placement: "new-segment" });
  assert.equal(rAdrSelf.ok, false, "computed-pointer self-read of non-entry instruction must fail closed");
  if (!rAdrSelf.ok) assert.equal(rAdrSelf.code, "call-site-ambiguous-data-exec");

  // Variant 3 (self-read of own entry word): `bl fn_target; ldr w0, [pc, #-4]; ret` must fail closed.
  const entrySelfElf = buildPhase3SyntheticPie({
    machine: 183,
    codeBytes: [
      0x00, 0x04, 0x00, 0x8b, 0xc0, 0x03, 0x5f, 0xd6, // 0x10000: fn_target
      ...encBl(0x10008, 0x10000),                     // 0x10008: ordinary_caller: bl fn_target
      0xc0, 0x03, 0x5f, 0xd6,                         // 0x1000c: ret
      ...encBl(0x10010, 0x10000),                     // 0x10010: self_entry_reader entry: bl fn_target
      ...encLdrWtLit(0, -4),                          // 0x10014: ldr w0, [pc, #-4] -> reads its own entry 0x10010!
      0xc0, 0x03, 0x5f, 0xd6,                         // 0x10018: ret
    ],
    symbols: [
      { name: "fn_target", off: 0x00, size: 8, binding: "local" },
      { name: "ordinary_caller", off: 0x08, size: 8, binding: "global" },
      { name: "self_entry_reader", off: 0x10, size: 12, binding: "global" },
    ],
    bssMemsz: 0x12000,
  });
  const rEntrySelf = checkNativePatch(entrySelfElf, { symbol: "fn_target", replacementBytes: replBytes, placement: "new-segment" });
  assert.equal(rEntrySelf.ok, false, "function reading its own entry word must fail closed instead of dropping its call");
  if (!rEntrySelf.ok) assert.equal(rEntrySelf.code, "call-site-ambiguous-data-exec");

  // Variant 4 (external-entry-read via ldr literal): `inspector` reads `real_caller`'s entry word
  //           as data while `real_caller` makes an unrelated direct `bl fn_target` (alongside
  //           `ordinary_caller`). Must NEVER silently exclude `real_caller` into an incomplete patch!
  const extEntryLdrElf = buildPhase3SyntheticPie({
    machine: 183,
    codeBytes: [
      0x00, 0x04, 0x00, 0x8b, 0xc0, 0x03, 0x5f, 0xd6, // 0x10000: fn_target
      ...encBl(0x10008, 0x10000),                     // 0x10008: ordinary_caller: bl fn_target
      0xc0, 0x03, 0x5f, 0xd6,                         // 0x1000c: ret
      ...encodeArmWord(0xd503201f),                   // 0x10010: real_caller entry: nop (read by inspector!)
      ...encBl(0x10014, 0x10000),                     // 0x10014: real_caller: REAL direct call to fn_target!
      0xc0, 0x03, 0x5f, 0xd6,                         // 0x10018: ret
      ...encLdrWtLit(0, -12),                         // 0x1001c: inspector: ldr w0, [pc, #-12] -> reads 0x10010!
      0xc0, 0x03, 0x5f, 0xd6,                         // 0x10020: ret
    ],
    symbols: [
      { name: "fn_target", off: 0x00, size: 8, binding: "local" },
      { name: "ordinary_caller", off: 0x08, size: 8, binding: "global" },
      { name: "real_caller", off: 0x10, size: 12, binding: "global" },
      { name: "inspector", off: 0x1c, size: 8, binding: "global" },
    ],
    bssMemsz: 0x12000,
  });
  const rExtEntryLdr = checkNativePatch(extEntryLdrElf, { symbol: "fn_target", replacementBytes: replBytes, placement: "new-segment" });
  assert.equal(rExtEntryLdr.ok, false, "external ldr read of real_caller entry must fail closed instead of silently excluding real_caller");
  if (!rExtEntryLdr.ok) assert.equal(rExtEntryLdr.code, "call-site-ambiguous-data-exec");

  // Variant 5 (external-entry-read via computed pointer `adr + ldr`): `inspector` reads `real_caller`'s
  //           entry word via `adr + ldr` while `real_caller` calls `fn_target`. Must fail closed!
  const extEntryAdrElf = buildPhase3SyntheticPie({
    machine: 183,
    codeBytes: [
      0x00, 0x04, 0x00, 0x8b, 0xc0, 0x03, 0x5f, 0xd6, // 0x10000: fn_target
      ...encBl(0x10008, 0x10000),                     // 0x10008: ordinary_caller: bl fn_target
      0xc0, 0x03, 0x5f, 0xd6,                         // 0x1000c: ret
      ...encodeArmWord(0xd503201f),                   // 0x10010: real_caller entry: nop (read by inspector!)
      ...encBl(0x10014, 0x10000),                     // 0x10014: real_caller: REAL direct call to fn_target!
      0xc0, 0x03, 0x5f, 0xd6,                         // 0x10018: ret
      ...encAdr(1, -12),                              // 0x1001c: inspector: adr x1, #-12 -> 0x10010
      ...encLdrWImm(0, 1, 0),                         // 0x10020: ldr w0, [x1] -> reads 0x10010!
      0xc0, 0x03, 0x5f, 0xd6,                         // 0x10024: ret
    ],
    symbols: [
      { name: "fn_target", off: 0x00, size: 8, binding: "local" },
      { name: "ordinary_caller", off: 0x08, size: 8, binding: "global" },
      { name: "real_caller", off: 0x10, size: 12, binding: "global" },
      { name: "inspector", off: 0x1c, size: 12, binding: "global" },
    ],
    bssMemsz: 0x12000,
  });
  const rExtEntryAdr = checkNativePatch(extEntryAdrElf, { symbol: "fn_target", replacementBytes: replBytes, placement: "new-segment" });
  assert.equal(rExtEntryAdr.ok, false, "external adr+ldr read of real_caller entry must fail closed instead of silently excluding real_caller");
  if (!rExtEntryAdr.ok) assert.equal(rExtEntryAdr.code, "call-site-ambiguous-data-exec");
});

test("AArch64 literal-alias exclusion indexes literals in O((N+L) log L) and fails closed on work-budget overflow", () => {
  const encodeArmWord = (word: number): number[] => [
    word & 0xff,
    (word >>> 8) & 0xff,
    (word >>> 16) & 0xff,
    (word >>> 24) & 0xff,
  ];
  const encBl = (fromVa: number, toVa: number): number[] =>
    encodeArmWord((0x94000000 | ((((toVa - fromVa) / 4) | 0) & 0x03ffffff)) >>> 0);
  const encLdrWtLit = (rt: number, deltaBytes: number): number[] =>
    encodeArmWord((0x18000000 | ((((deltaBytes / 4) | 0) & 0x7ffff) << 5) | (rt & 31)) >>> 0);

  // 1. Positive scalability: 2,000 non-overlapping functions each with its own literal pool
  //    (4,000,000 (func, literal) pairs if unindexed) must resolve rapidly via binary search.
  const manyCode: number[] = [
    0x00, 0x04, 0x00, 0x8b, 0xc0, 0x03, 0x5f, 0xd6, // 0x10000: fn_target
    ...encBl(0x10008, 0x10000),                     // 0x10008: caller
    0xc0, 0x03, 0x5f, 0xd6,                         // 0x1000c: ret
  ];
  const manySyms: { name: string; off: number; size: number; binding: "local" | "global" }[] = [
    { name: "fn_target", off: 0, size: 8, binding: "local" },
    { name: "caller", off: 8, size: 8, binding: "global" },
  ];
  const numLitFuncs = 2000;
  for (let k = 0; k < numLitFuncs; k++) {
    const off = manyCode.length;
    manyCode.push(
      ...encLdrWtLit(0, 8),           // ldr w0, [pc, #8] -> off + 8
      0xc0, 0x03, 0x5f, 0xd6,         // ret
      ...encodeArmWord(0x11223344),   // literal word
    );
    manySyms.push({ name: `f_${String(k)}`, off, size: 12, binding: "local" });
  }
  const manyElf = buildPhase3SyntheticPie({
    machine: 183,
    codeBytes: manyCode,
    symbols: manySyms,
    bssMemsz: 0x12000,
  });
  const rMany = checkNativePatch(manyElf, {
    symbol: "fn_target",
    replacementBytes: [0x00, 0x04, 0x00, 0x8b, 0xc0, 0x03, 0x5f, 0xd6],
    placement: "new-segment",
  });
  assert.equal(rMany.ok, true, rMany.ok ? "" : `${rMany.code}: ${rMany.message}`);
  if (rMany.ok) {
    assert.equal(rMany.direct_call_sites, 1, "only caller's bl must be retargeted across 2,000 literal-pool functions");
  }

  // 2. Negative fail-closed work budget: compact ELF within MAX_SIBLING_SCAN_BYTES where 500
  //    co-entry symbols all share a single `ret` entry at 0x10008 and span 1,200 externally-read
  //    literals (500 * 1,200 = 600k base -> with 2,000 literals & 1,100 symbols -> > 2M audit steps)
  //    must fail closed with `call-site-scan-limit` instead of hanging.
  const numCoEntrySyms = 1100;
  const numLits = 2000;
  const overlapCode: number[] = [
    0x00, 0x04, 0x00, 0x8b, 0xc0, 0x03, 0x5f, 0xd6, // 0x10000: fn_target
    0xc0, 0x03, 0x5f, 0xd6,                         // 0x10008: shared ret entry (0x08)
  ];
  const overlapSyms: { name: string; off: number; size: number; binding: "local" | "global" }[] = [
    { name: "fn_target", off: 0, size: 8, binding: "local" },
  ];
  const litsBase = overlapCode.length; // 0x0c
  for (let l = 0; l < numLits; l++) {
    overlapCode.push(...encodeArmWord(0xdeadbeef));
  }
  // Distinct span sizes [0x08, litsBase + (numLits + k) * 4) so seenArmSpan keeps all 1,100 symbols
  // while keeping total scannedBytes well below MAX_SIBLING_SCAN_BYTES.
  for (let k = 0; k < numCoEntrySyms; k++) {
    overlapCode.push(...encodeArmWord(0x00000000));
    overlapSyms.push({ name: `ov_${String(k)}`, off: 0x08, size: overlapCode.length - 0x08, binding: "local" });
  }
  const readerOff = overlapCode.length;
  for (let l = 0; l < numLits; l++) {
    const curOff = overlapCode.length;
    overlapCode.push(...encLdrWtLit(0, (litsBase + l * 4) - curOff));
  }
  overlapCode.push(...encBl(0x10000 + overlapCode.length, 0x10000), 0xc0, 0x03, 0x5f, 0xd6);
  overlapSyms.push({ name: "ext_reader", off: readerOff, size: overlapCode.length - readerOff, binding: "global" });

  const overlapElf = buildPhase3SyntheticPie({
    machine: 183,
    codeBytes: overlapCode,
    symbols: overlapSyms,
    bssMemsz: 0x12000,
  });
  const rBudget = checkNativePatch(overlapElf, {
    symbol: "fn_target",
    replacementBytes: [0x00, 0x04, 0x00, 0x8b, 0xc0, 0x03, 0x5f, 0xd6],
    placement: "new-segment",
  });
  assert.equal(rBudget.ok, false, "adversarial overlapping symbol/literal fanout must fail closed on work budget");
  if (!rBudget.ok) {
    assert.equal(rBudget.code, "call-site-scan-limit", rBudget.message);
  }
});

test("AArch64 unsymbolized executable gap tail-call cannot be hidden by a literal-pool read (traverses direct gap branches and fails closed)", () => {
  const encodeArmWord = (word: number): number[] => [
    word & 0xff,
    (word >>> 8) & 0xff,
    (word >>> 16) & 0xff,
    (word >>> 24) & 0xff,
  ];
  const encB = (fromVa: number, toVa: number): number[] =>
    encodeArmWord((0x14000000 | ((((toVa - fromVa) / 4) | 0) & 0x03ffffff)) >>> 0);
  const encBl = (fromVa: number, toVa: number): number[] =>
    encodeArmWord((0x94000000 | ((((toVa - fromVa) / 4) | 0) & 0x03ffffff)) >>> 0);
  const encAdr = (rd: number, deltaBytes: number): number[] =>
    encodeArmWord(
      (0x10000000 | (((deltaBytes & 3) << 29) >>> 0) | ((((deltaBytes >> 2) & 0x7ffff) << 5) >>> 0) | (rd & 31)) >>> 0,
    );
  const encLdrWImm = (rt: number, rn: number, byteOff: number): number[] =>
    encodeArmWord((0xb9400000 | ((((byteOff >>> 2) & 0xfff) << 10)) | ((rn & 31) << 5) | (rt & 31)) >>> 0);
  const encLdrWtLit = (rt: number, deltaBytes: number): number[] =>
    encodeArmWord((0x18000000 | ((((deltaBytes / 4) | 0) & 0x7ffff) << 5) | (rt & 31)) >>> 0);
  const replBytes = [0x00, 0x04, 0x00, 0x8b, 0xc0, 0x03, 0x5f, 0xd6];

  // 1. Direct branch from symbolized `caller_via_gap` into unsymbolized gap `0x10018: b fn_target`,
  //    where `0x10018` is ALSO read as an `ldr (literal)` by `lit_reader`, alongside `ordinary_caller`.
  const directGapLitElf = buildPhase3SyntheticPie({
    machine: 183,
    codeBytes: [
      0x00, 0x04, 0x00, 0x8b, 0xc0, 0x03, 0x5f, 0xd6, // 0x10000: fn_target
      ...encBl(0x10008, 0x10000),                     // 0x10008: ordinary_caller: bl fn_target
      0xc0, 0x03, 0x5f, 0xd6,                         // 0x1000c: ret
      ...encB(0x10010, 0x10018),                      // 0x10010: caller_via_gap: b 0x10018 (into unsymbolized gap!)
      0xc0, 0x03, 0x5f, 0xd6,                         // 0x10014: ret
      ...encB(0x10018, 0x10000),                      // 0x10018: UNSYMBOLIZED GAP tail-call `b fn_target`!
      ...encLdrWtLit(0, -4),                          // 0x1001c: lit_reader: ldr w0, [pc, #-4] -> reads 0x10018!
      0xc0, 0x03, 0x5f, 0xd6,                         // 0x10020: ret
    ],
    symbols: [
      { name: "fn_target", off: 0x00, size: 8, binding: "local" },
      { name: "ordinary_caller", off: 0x08, size: 8, binding: "global" },
      { name: "caller_via_gap", off: 0x10, size: 8, binding: "global" },
      // 0x10018..0x1001c is an UNSYMBOLIZED executable gap!
      { name: "lit_reader", off: 0x1c, size: 8, binding: "global" },
    ],
    bssMemsz: 0x12000,
  });
  const rDirectGap = checkNativePatch(directGapLitElf, { symbol: "fn_target", replacementBytes: replBytes, placement: "new-segment" });
  assert.equal(rDirectGap.ok, false, "unsymbolized gap tail-call read as literal must fail closed");
  if (!rDirectGap.ok) assert.equal(rDirectGap.code, "call-site-unsymbolized-caller");

  // 2. Unsymbolized gap tail-call `0x10010: b fn_target` with NO direct branch from symbolized callers,
  //    read via BOTH `ldr (literal)` and computed pointer (`adr + ldr`), alongside `ordinary_caller`.
  const hiddenGapLitElf = buildPhase3SyntheticPie({
    machine: 183,
    codeBytes: [
      0x00, 0x04, 0x00, 0x8b, 0xc0, 0x03, 0x5f, 0xd6, // 0x10000: fn_target
      ...encBl(0x10008, 0x10000),                     // 0x10008: ordinary_caller: bl fn_target
      0xc0, 0x03, 0x5f, 0xd6,                         // 0x1000c: ret
      ...encB(0x10010, 0x10000),                      // 0x10010: UNSYMBOLIZED GAP tail-call `b fn_target`!
      ...encLdrWtLit(0, -4),                          // 0x10014: lit_reader: ldr w0, [pc, #-4] -> reads 0x10010!
      ...encAdr(1, -8),                               // 0x10018: adr x1, #-8 -> 0x10010
      ...encLdrWImm(2, 1, 0),                         // 0x1001c: ldr w2, [x1] -> reads 0x10010!
      0xc0, 0x03, 0x5f, 0xd6,                         // 0x10020: ret
    ],
    symbols: [
      { name: "fn_target", off: 0x00, size: 8, binding: "local" },
      { name: "ordinary_caller", off: 0x08, size: 8, binding: "global" },
      // 0x10010..0x10014 is an UNSYMBOLIZED executable gap!
      { name: "lit_reader", off: 0x14, size: 16, binding: "global" },
    ],
    bssMemsz: 0x12000,
  });
  const rHiddenGap = checkNativePatch(hiddenGapLitElf, { symbol: "fn_target", replacementBytes: replBytes, placement: "new-segment" });
  assert.equal(rHiddenGap.ok, false, "unsymbolized gap tail-call read by ldr/adr must not be skipped by gap scanner");
  if (!rHiddenGap.ok) assert.equal(rHiddenGap.code, "call-site-unsymbolized-caller");

  // 3. Positive control: symbolized caller branches to a clean unsymbolized gap stub (`nop; ret`)
  //    that neither targets `fn_target` nor overlaps any literal read -> still succeeds cleanly!
  const cleanGapStubElf = buildPhase3SyntheticPie({
    machine: 183,
    codeBytes: [
      0x00, 0x04, 0x00, 0x8b, 0xc0, 0x03, 0x5f, 0xd6, // 0x10000: fn_target
      ...encBl(0x10008, 0x10000),                     // 0x10008: ordinary_caller: bl fn_target
      ...encB(0x1000c, 0x10010),                      // 0x1000c: b 0x10010 (clean unsymbolized stub)
      ...encodeArmWord(0xd503201f),                   // 0x10010: nop (unsymbolized gap stub)
      0xc0, 0x03, 0x5f, 0xd6,                         // 0x10014: ret
    ],
    symbols: [
      { name: "fn_target", off: 0x00, size: 8, binding: "local" },
      { name: "ordinary_caller", off: 0x08, size: 8, binding: "global" },
    ],
    bssMemsz: 0x12000,
  });
  const rCleanStub = checkNativePatch(cleanGapStubElf, { symbol: "fn_target", replacementBytes: replBytes, placement: "new-segment" });
  assert.equal(rCleanStub.ok, true, rCleanStub.ok ? "" : `${rCleanStub.code}: ${rCleanStub.message}`);
  if (rCleanStub.ok) {
    assert.equal(rCleanStub.direct_call_sites, 1);
  }
});

test("AArch64 gap traversal indexes executable sections with binary search + caching and charges section lookups to the fail-closed budget", () => {
  const encodeArmWord = (word: number): number[] => [
    word & 0xff,
    (word >>> 8) & 0xff,
    (word >>> 16) & 0xff,
    (word >>> 24) & 0xff,
  ];
  const encB = (fromVa: number, toVa: number): number[] =>
    encodeArmWord((0x14000000 | ((((toVa - fromVa) / 4) | 0) & 0x03ffffff)) >>> 0);
  const encBl = (fromVa: number, toVa: number): number[] =>
    encodeArmWord((0x94000000 | ((((toVa - fromVa) / 4) | 0) & 0x03ffffff)) >>> 0);
  const replBytes = [0x00, 0x04, 0x00, 0x8b, 0xc0, 0x03, 0x5f, 0xd6];

  const buildManyExecSecArmElf = (
    codeBytes: readonly number[],
    symbols: readonly { name: string; off: number; size: number; binding: "local" | "global" }[],
    execSecs: readonly { off: number; size: number }[],
  ): Uint8Array => {
    const baseVa = 0x10000;
    const codeOff = 0x1000;
    const codeLen = codeBytes.length;
    const rwVa = 0x20000;
    const rwOff = Math.ceil((codeOff + codeLen) / 0x1000) * 0x1000;
    const rwFilesz = 0x100;
    const rwMemsz = 0x12000;

    const strtab: number[] = [0];
    const symNameOffs: number[] = [];
    for (let i = 0; i < symbols.length; i++) {
      symNameOffs.push(strtab.length);
      const n = symbols[i]!.name;
      for (let j = 0; j < n.length; j++) strtab.push(n.charCodeAt(j));
      strtab.push(0);
    }
    const shstrtab: number[] = [0];
    const addSh = (s: string): number => {
      const o = shstrtab.length;
      for (let i = 0; i < s.length; i++) shstrtab.push(s.charCodeAt(i));
      shstrtab.push(0);
      return o;
    };
    const shText = addSh(".text");
    const shSym = addSh(".symtab");
    const shStr = addSh(".strtab");
    const shShstr = addSh(".shstrtab");

    const align16 = (x: number): number => (x + 15) & ~15;
    let cursor = align16(rwOff + rwFilesz);
    const symtabOff = cursor;
    const symtabSize = (1 + symbols.length) * 24;
    cursor = align16(symtabOff + symtabSize);
    const strtabOff = cursor;
    cursor = align16(strtabOff + strtab.length);
    const shstrtabOff = cursor;
    cursor = align16(shstrtabOff + shstrtab.length);
    const shoff = cursor;
    const shnum = 1 + execSecs.length + 3; // null + execSecs + symtab + strtab + shstrtab
    const totalSize = shoff + shnum * 64;

    const buf = new Uint8Array(totalSize);
    buf[0] = 0x7f; buf[1] = 0x45; buf[2] = 0x4c; buf[3] = 0x46;
    buf[4] = 2; buf[5] = 1; buf[6] = 1;
    w16(buf, 16, 3); // ET_DYN
    w16(buf, 18, 183); // EM_AARCH64
    w32(buf, 20, 1);
    w64(buf, 24, baseVa);
    w64(buf, 32, 64);
    w64(buf, 40, shoff);
    w16(buf, 52, 64);
    w16(buf, 54, 56);
    w16(buf, 56, 3);
    w16(buf, 58, 64);
    w16(buf, 60, shnum);
    w16(buf, 62, shnum - 1);

    // PT_LOAD #0 RX
    w32(buf, 64, 1); w32(buf, 68, 5);
    w64(buf, 72, codeOff); w64(buf, 80, baseVa); w64(buf, 88, baseVa);
    w64(buf, 96, codeLen); w64(buf, 104, codeLen); w64(buf, 112, 0x10000);
    // PT_LOAD #1 RW + .bss
    w32(buf, 120, 1); w32(buf, 124, 6);
    w64(buf, 128, rwOff); w64(buf, 136, rwVa); w64(buf, 144, rwVa);
    w64(buf, 152, rwFilesz); w64(buf, 160, rwMemsz); w64(buf, 168, 0x10000);
    // PT_GNU_STACK RW (NX)
    w32(buf, 176, 0x6474e551); w32(buf, 180, 6); w64(buf, 224, 16);

    for (let i = 0; i < codeLen; i++) buf[codeOff + i] = codeBytes[i] as number;
    for (let i = 0; i < strtab.length; i++) buf[strtabOff + i] = strtab[i] as number;
    for (let i = 0; i < shstrtab.length; i++) buf[shstrtabOff + i] = shstrtab[i] as number;

    const orderedSyms = [
      ...symbols.map((s, idx) => ({ s, nameOff: symNameOffs[idx]! })).filter((x) => x.s.binding === "local"),
      ...symbols.map((s, idx) => ({ s, nameOff: symNameOffs[idx]! })).filter((x) => x.s.binding === "global"),
    ];
    let firstGlobal = 1;
    for (let i = 0; i < orderedSyms.length; i++) {
      const p = symtabOff + (1 + i) * 24;
      const item = orderedSyms[i]!;
      w32(buf, p, item.nameOff);
      buf[p + 4] = item.s.binding === "local" ? 0x02 : 0x12;
      w16(buf, p + 6, 1);
      w64(buf, p + 8, baseVa + item.s.off);
      w64(buf, p + 16, item.s.size);
      if (item.s.binding === "local") firstGlobal = 2 + i;
    }

    const writeSh = (
      idx: number,
      name: number,
      type: number,
      flags: number,
      addr: number,
      off: number,
      size: number,
      link: number,
      info: number,
      entsize: number,
    ): void => {
      const p = shoff + idx * 64;
      w32(buf, p, name);
      w32(buf, p + 4, type);
      w64(buf, p + 8, flags);
      w64(buf, p + 16, addr);
      w64(buf, p + 24, off);
      w64(buf, p + 32, size);
      w32(buf, p + 40, link);
      w32(buf, p + 44, info);
      w64(buf, p + 48, 8);
      w64(buf, p + 56, entsize);
    };

    for (let i = 0; i < execSecs.length; i++) {
      const es = execSecs[i]!;
      writeSh(1 + i, shText, 1, 6, baseVa + es.off, codeOff + es.off, es.size, 0, 0, 0);
    }
    const symIdx = 1 + execSecs.length;
    writeSh(symIdx, shSym, 2, 0, 0, symtabOff, symtabSize, symIdx + 1, firstGlobal, 24);
    writeSh(symIdx + 1, shStr, 3, 0, 0, strtabOff, strtab.length, 0, 0, 0);
    writeSh(symIdx + 2, shShstr, 3, 0, 0, shstrtabOff, shstrtab.length, 0, 0, 0);
    return buf;
  };

  // 1. Positive scalability: 2,000 executable sections + a 4,000-instruction reachable unsymbolized gap
  //    (16,000,000 comparisons if linear; resolves rapidly via sorted binary search + cached section).
  const code1: number[] = [
    0x00, 0x04, 0x00, 0x8b, 0xc0, 0x03, 0x5f, 0xd6, // 0x10000: fn_target
    ...encBl(0x10008, 0x10000),                     // 0x10008: caller: bl fn_target
    ...encB(0x1000c, 0x10010),                      // 0x1000c: b 0x10010 (into 4,000-word unsymbolized gap)
  ];
  for (let i = 0; i < 3999; i++) {
    code1.push(...encodeArmWord(0xd503201f)); // nop
  }
  code1.push(0xc0, 0x03, 0x5f, 0xd6); // ret at end of 4,000-word gap
  const padSecsStart = code1.length;
  const execSecs1: { off: number; size: number }[] = [{ off: 0, size: padSecsStart }];
  for (let i = 0; i < 1999; i++) {
    const off = code1.length;
    code1.push(...encodeArmWord(0xd503201f));
    execSecs1.push({ off, size: 4 });
  }
  const elf1 = buildManyExecSecArmElf(
    code1,
    [
      { name: "fn_target", off: 0, size: 8, binding: "local" },
      { name: "caller", off: 8, size: 8, binding: "global" },
    ],
    execSecs1,
  );
  const r1 = checkNativePatch(elf1, { symbol: "fn_target", replacementBytes: replBytes, placement: "new-segment" });
  assert.equal(r1.ok, true, r1.ok ? "" : `${r1.code}: ${r1.message}`);
  if (r1.ok) {
    assert.equal(r1.direct_call_sites, 1);
  }

  // 2. Negative fail-closed budget: 1,500 overlapping 2-byte executable section headers at `gapBOff`
  //    plus 1,500 distinct symbols starting at `gapBOff` forces > MAX_ARM64_LITERAL_AUDIT_WORK
  //    metered `inExecCodeRange` comparisons and must fail closed rapidly with `call-site-scan-limit`.
  const gapBOff = 0x10;
  const code2: number[] = [
    0x00, 0x04, 0x00, 0x8b, 0xc0, 0x03, 0x5f, 0xd6, // 0x10000: fn_target
    ...encBl(0x10008, 0x10000),                     // 0x10008: caller: bl fn_target
    0xc0, 0x03, 0x5f, 0xd6,                         // 0x1000c: ret
  ];
  for (let k = 0; k < 1500; k++) {
    code2.push(0xc0, 0x03, 0x5f, 0xd6); // ret words starting at gapBOff
  }
  const execSecs2: { off: number; size: number }[] = [{ off: 0, size: gapBOff }];
  for (let k = 0; k < 1500; k++) {
    // 2-byte overlapping sections at gapBOff: fail `va + size <= er.vaddr + er.size` for 4-byte+ lookups
    execSecs2.push({ off: gapBOff, size: 2 });
  }
  execSecs2.push({ off: gapBOff, size: 1500 * 4 });
  const syms2: { name: string; off: number; size: number; binding: "local" | "global" }[] = [
    { name: "fn_target", off: 0, size: 8, binding: "local" },
    { name: "caller", off: 8, size: 8, binding: "global" },
  ];
  for (let k = 0; k < 1500; k++) {
    syms2.push({ name: `s_${String(k)}`, off: gapBOff, size: (k + 1) * 4, binding: "local" });
  }

  const elf2 = buildManyExecSecArmElf(code2, syms2, execSecs2);
  const r2 = checkNativePatch(elf2, { symbol: "fn_target", replacementBytes: replBytes, placement: "new-segment" });
  assert.equal(r2.ok, false, "adversarial overlapping executable sections must fail closed on metered section-lookup budget");
  if (!r2.ok) {
    assert.equal(r2.code, "call-site-scan-limit", r2.message);
  }

  // 3. Linear gap-coverage sweep: 4,000 disjoint executable sections paired with 4,000 tiny 4-byte
  //    function symbols (16,000,000 comparisons if quadratic) must resolve rapidly via the merged
  //    moving-cursor sweep AND still detect an unsymbolized gap caller after all 4,000 sections.
  const numTiny = 4000;
  const code3: number[] = [
    0x00, 0x04, 0x00, 0x8b, 0xc0, 0x03, 0x5f, 0xd6, // 0x10000: fn_target
    ...encBl(0x10008, 0x10000),                     // 0x10008: caller: bl fn_target
    0xc0, 0x03, 0x5f, 0xd6,                         // 0x1000c: ret
  ];
  const execSecs3: { off: number; size: number }[] = [{ off: 0, size: 16 }];
  const syms3: { name: string; off: number; size: number; binding: "local" | "global" }[] = [
    { name: "fn_target", off: 0, size: 8, binding: "local" },
    { name: "caller", off: 8, size: 8, binding: "global" },
  ];
  for (let k = 0; k < numTiny; k++) {
    const off = code3.length;
    code3.push(0xc0, 0x03, 0x5f, 0xd6); // 4-byte `ret` function in its own section
    execSecs3.push({ off, size: 4 });
    syms3.push({ name: `t_${String(k)}`, off, size: 4, binding: "local" });
  }
  const elf3Clean = buildManyExecSecArmElf(code3, syms3, execSecs3);
  const r3Clean = checkNativePatch(elf3Clean, { symbol: "fn_target", replacementBytes: replBytes, placement: "new-segment" });
  assert.equal(r3Clean.ok, true, r3Clean.ok ? "" : `${r3Clean.code}: ${r3Clean.message}`);
  if (r3Clean.ok) {
    assert.equal(r3Clean.direct_call_sites, 1);
  }

  // Append one trailing unsymbolized executable section containing `b fn_target` -> MUST be caught!
  const tailGapOff = code3.length;
  code3.push(...encB(0x10000 + tailGapOff, 0x10000));
  execSecs3.push({ off: tailGapOff, size: 4 });
  const elf3Bad = buildManyExecSecArmElf(code3, syms3, execSecs3);
  const r3Bad = checkNativePatch(elf3Bad, { symbol: "fn_target", replacementBytes: replBytes, placement: "new-segment" });
  assert.equal(r3Bad.ok, false, "unsymbolized gap caller after 4,000 tiny sections must still fail closed");
  if (!r3Bad.ok) {
    assert.equal(r3Bad.code, "call-site-unsymbolized-caller", r3Bad.message);
  }
});

test("Security regression: decoy larger-stride .dynsym/.rela.dyn or DT_SYMTAB disagreement fails closed instead of bypassing export check", () => {
  // Base x86-64 PIE with an exported target in `.dynsym` (2 entries = 48 B: entry 0 null, entry 1 = fn_target @ 0x1000)
  // and a valid `.symtab` + direct caller at 0x1008.
  const baseCode = [
    0x48, 0x8d, 0x04, 0x3f, 0xc3, 0x90, 0x90, 0x90, // 0x1000: fn_target (8 B)
    0xe8, 0xf3, 0xff, 0xff, 0xff, 0xc3,             // 0x1008: caller (`call 0x1000; ret`)
  ];
  const replBytes = [0x48, 0x8d, 0x04, 0x3f, 0xc3];

  const baseElf = buildPhase3SyntheticPie({
    machine: 62,
    codeBytes: baseCode,
    symbols: [
      { name: "fn_target", off: 0, size: 8, binding: "local" },
      { name: "caller", off: 8, size: 6, binding: "global" },
    ],
    dynsymExportTarget: true,
    relaAddendVa: 0x1000,
  });

  // Confirm baseline refuses with target-address-taken (dynsym export + rela.dyn).
  const rBase = checkNativePatch(baseElf, { symbol: "fn_target", replacementBytes: replBytes, placement: "new-segment" });
  assert.equal(rBase.ok, false);
  if (!rBase.ok) assert.equal(rBase.code, "target-address-taken");

  // Helper to prepend a decoy section header BEFORE the real .dynsym or .rela.dyn (aliasing the
  // exact same sh_offset + sh_size with a larger sh_entsize = 48 so entry #1 at +24 would be skipped!).
  const insertDecoySectionBefore = (
    srcElf: Uint8Array,
    targetShType: number,
    decoyEntsize: number,
  ): Uint8Array => {
    const dv = new DataView(srcElf.buffer, srcElf.byteOffset, srcElf.byteLength);
    const shoff = Number(dv.getBigUint64(40, true));
    const shnum = dv.getUint16(60, true);
    const shstrndx = dv.getUint16(62, true);
    const newShnum = shnum + 1;
    const out = new Uint8Array(srcElf.length + 64);
    out.set(srcElf.subarray(0, shoff), 0);
    const outDv = new DataView(out.buffer);
    outDv.setUint16(60, newShnum, true);
    let inserted = false;
    let dstIdx = 0;
    let newShstrndx = shstrndx;
    for (let i = 0; i < shnum; i++) {
      const srcPos = shoff + i * 64;
      const shType = dv.getUint32(srcPos + 4, true);
      if (!inserted && shType === targetShType) {
        // Write decoy section header FIRST with larger sh_entsize, aliasing the exact same (sh_offset, sh_size)!
        const decoyPos = shoff + dstIdx * 64;
        out.set(srcElf.subarray(srcPos, srcPos + 64), decoyPos);
        outDv.setBigUint64(decoyPos + 56, BigInt(decoyEntsize), true);
        dstIdx++;
        inserted = true;
      }
      if (i === shstrndx) newShstrndx = dstIdx;
      out.set(srcElf.subarray(srcPos, srcPos + 64), shoff + dstIdx * 64);
      dstIdx++;
    }
    assert.equal(inserted, true, `target section type ${String(targetShType)} not found`);
    outDv.setUint16(62, newShstrndx, true);
    return out;
  };

  // 1. Decoy SHT_DYNSYM (type 11) with sh_entsize = 48 before real .dynsym (sh_entsize = 24) MUST fail closed!
  const dynsymOnlyElf = buildPhase3SyntheticPie({
    machine: 62,
    codeBytes: baseCode,
    symbols: [
      { name: "fn_target", off: 0, size: 8, binding: "local" },
      { name: "caller", off: 8, size: 6, binding: "global" },
    ],
    dynsymExportTarget: true,
  });
  const decoyDynsymElf = insertDecoySectionBefore(dynsymOnlyElf, 11, 48);
  const rDecoyDyn = checkNativePatch(decoyDynsymElf, { symbol: "fn_target", replacementBytes: replBytes, placement: "new-segment" });
  assert.equal(rDecoyDyn.ok, false, "decoy larger-stride .dynsym must fail closed, never bypass export check");
  if (!rDecoyDyn.ok) assert.equal(rDecoyDyn.code, "elf-malformed");

  // 2. Decoy non-SHF_ALLOC SHT_RELA (type 4) with sh_entsize = 48 before real .rela.dyn MUST fail closed!
  const relaOnlyElf = buildPhase3SyntheticPie({
    machine: 62,
    codeBytes: baseCode,
    symbols: [
      { name: "fn_target", off: 0, size: 8, binding: "local" },
      { name: "caller", off: 8, size: 6, binding: "global" },
    ],
    relaAddendVa: 0x1000,
  });
  const decoyRelaElf = insertDecoySectionBefore(relaOnlyElf, 4, 48);
  // Clear SHF_ALLOC on the decoy SHT_RELA so it passes parseForeignElf and exercises auditTargetAddressTaken directly.
  {
    const dv = new DataView(decoyRelaElf.buffer, decoyRelaElf.byteOffset, decoyRelaElf.byteLength);
    const shoff = Number(dv.getBigUint64(40, true));
    const shnum = dv.getUint16(60, true);
    for (let i = 0; i < shnum; i++) {
      const p = shoff + i * 64;
      if (dv.getUint32(p + 4, true) === 4 && Number(dv.getBigUint64(p + 56, true)) === 48) {
        dv.setBigUint64(p + 8, 0n, true);
        break;
      }
    }
  }
  const rDecoyRela = checkNativePatch(decoyRelaElf, { symbol: "fn_target", replacementBytes: replBytes, placement: "new-segment" });
  assert.equal(rDecoyRela.ok, false, "decoy larger-stride .rela.dyn must fail closed");
  if (!rDecoyRela.ok) assert.equal(rDecoyRela.code, "elf-malformed");

  // 3. Duplicate valid SHT_DYNSYM (both sh_entsize = 24) still detects exported target (`target-address-taken`).
  const dupValidDynsymElf = insertDecoySectionBefore(dynsymOnlyElf, 11, 24);
  const rDupValid = checkNativePatch(dupValidDynsymElf, { symbol: "fn_target", replacementBytes: replBytes, placement: "new-segment" });
  assert.equal(rDupValid.ok, false);
  if (!rDupValid.ok) assert.equal(rDupValid.code, "target-address-taken");

  // 4. Disagreement between PT_DYNAMIC DT_SYMTAB and SHT_DYNSYM MUST fail closed (`elf-malformed`).
  //    Add a PT_DYNAMIC phdr in `dynsymOnlyElf` pointing DT_SYMTAB at 0x2000 (RW segment) while
  //    SHT_DYNSYM sits at `dynsymOff` (> 0x2100).
  const withBadDtSymtab = (() => {
    const out = new Uint8Array(dynsymOnlyElf.length);
    out.set(dynsymOnlyElf);
    const dv = new DataView(out.buffer);
    // Replace phdr #2 (PT_GNU_STACK) -> wait, keep PT_GNU_STACK so hardening passes! Append PT_DYNAMIC as phdr #3
    // (free zero space right after phdr #2 at 64 + 3*56 = 232, well before codeOff = 0x1000!).
    const dynOff = 0x2040; // inside RW PT_LOAD [0x2000, 0x2100)
    // Dynamic entries: DT_SYMTAB (6) = 0x2000, DT_SYMENT (11) = 24, DT_NULL (0) = 0
    dv.setBigUint64(dynOff + 0, 6n, true);
    dv.setBigUint64(dynOff + 8, 0x2000n, true);
    dv.setBigUint64(dynOff + 16, 11n, true);
    dv.setBigUint64(dynOff + 24, 24n, true);
    dv.setBigUint64(dynOff + 32, 0n, true);
    dv.setBigUint64(dynOff + 40, 0n, true);
    const ph3 = 64 + 3 * 56;
    dv.setUint32(ph3 + 0, 2, true); // PT_DYNAMIC
    dv.setUint32(ph3 + 4, 6, true); // PF_R | PF_W
    dv.setBigUint64(ph3 + 8, BigInt(dynOff), true);
    dv.setBigUint64(ph3 + 16, BigInt(dynOff), true);
    dv.setBigUint64(ph3 + 24, BigInt(dynOff), true);
    dv.setBigUint64(ph3 + 32, 48n, true);
    dv.setBigUint64(ph3 + 40, 48n, true);
    dv.setBigUint64(ph3 + 48, 8n, true);
    dv.setUint16(56, 4, true); // e_phnum = 4
    return out;
  })();
  const rBadDtSym = checkNativePatch(withBadDtSymtab, { symbol: "fn_target", replacementBytes: replBytes, placement: "new-segment" });
  assert.equal(rBadDtSym.ok, false, "SHT_DYNSYM disagreeing with PT_DYNAMIC DT_SYMTAB must fail closed");
  if (!rBadDtSym.ok) assert.equal(rBadDtSym.code, "elf-malformed");
});

test("Security regression: PT_DYNAMIC loader export audit (DT_SYMTAB + DT_HASH/DT_GNU_HASH) cannot be shrunk by section headers", () => {
  const baseCode = [
    0x48, 0x8d, 0x04, 0x3f, 0xc3, 0x90, 0x90, 0x90, // 0x1000: fn_target (8 B)
    0xe8, 0xf3, 0xff, 0xff, 0xff, 0xc3,             // 0x1008: caller (`call 0x1000; ret`)
  ];
  const replBytes = [0x48, 0x8d, 0x04, 0x3f, 0xc3];

  // Builds a self-contained ELF64 x86-64 PIE with PT_LOAD #0 RX (0x1000), PT_LOAD #1 RW (0x2000,
  // holding the loader's dynsym table at 0x2000, DT_HASH at 0x2080, DT_GNU_HASH at 0x20c0, and
  // PT_DYNAMIC at 0x2120), PT_GNU_STACK (NX), plus configurable SHT_DYNSYM section headers.
  const buildDynPie = (opts: {
    exportTargetAtSym2: boolean;
    includeSysvHash?: boolean;
    sysvNchain?: number;
    sysvBucket0?: number;
    sysvChain1?: number;
    includeGnuHash?: boolean;
    gnuEmptyBuckets?: boolean;
    gnuTrailingUndef?: boolean;
    gnuSymOffset?: number;
    gnuChainLastIdx?: number;
    dtSyment?: number;
    dupConflictingDtSymtab?: boolean;
    secondPtDynamic?: boolean;
    shtDynsyms?: readonly { off: number; size: number; entsize: number }[];
  }): Uint8Array => {
    const codeOff = 0x1000;
    const rwOff = 0x2000;
    const rwVa = 0x2000;
    const rwFilesz = 0x200;
    const dynsymOff = rwOff + 0x00;   // 0x2000: 3 Elf64_Sym entries = 72 B (0=null, 1=caller, 2=fn_target or local)
    const hashOff = rwOff + 0x80;     // 0x2080: SysV DT_HASH
    const gnuHashOff = rwOff + 0xc0;  // 0x20c0: GNU DT_GNU_HASH
    const dynOff = rwOff + 0x120;     // 0x2120: PT_DYNAMIC

    const strtab = "\0fn_target\0caller\0";
    const shstr = "\0.text\0.symtab\0.strtab\0.shstrtab\0.dynsym\0";
    const symtabOff = 0x2400;
    const strtabOff = 0x2500;
    const shstrOff = 0x2580;
    const shoff = 0x2600;
    const shtDynsyms = opts.shtDynsyms ?? [];
    const shnum = 5 + shtDynsyms.length; // null, .text, .symtab, .strtab, .shstrtab, + dynsyms
    const phnum = opts.secondPtDynamic ? 5 : 4; // RX, RW, GNU_STACK, PT_DYNAMIC (+ optional 2nd PT_DYNAMIC)
    const buf = new Uint8Array(shoff + shnum * 64);

    buf[0] = 0x7f; buf[1] = 0x45; buf[2] = 0x4c; buf[3] = 0x46;
    buf[4] = 2; buf[5] = 1; buf[6] = 1;
    w16(buf, 16, 3); w16(buf, 18, 62); w32(buf, 20, 1);
    w64(buf, 24, 0x1000); w64(buf, 32, 64); w64(buf, 40, shoff);
    w16(buf, 52, 64); w16(buf, 54, 56); w16(buf, 56, phnum);
    w16(buf, 58, 64); w16(buf, 60, shnum); w16(buf, 62, 4);

    // PT_LOAD #0 RX
    w32(buf, 64, 1); w32(buf, 68, 5);
    w64(buf, 72, codeOff); w64(buf, 80, 0x1000); w64(buf, 88, 0x1000);
    w64(buf, 96, baseCode.length); w64(buf, 104, baseCode.length); w64(buf, 112, 0x1000);
    // PT_LOAD #1 RW + .bss
    w32(buf, 120, 1); w32(buf, 124, 6);
    w64(buf, 128, rwOff); w64(buf, 136, rwVa); w64(buf, 144, rwVa);
    w64(buf, 152, rwFilesz); w64(buf, 160, 0x4500); w64(buf, 168, 0x1000);
    // PT_GNU_STACK RW (NX)
    w32(buf, 176, 0x6474e551); w32(buf, 180, 6); w64(buf, 224, 16);

    // Populate code + loader dynsym (3 entries: 0=UND, 1=caller or UND, 2=fn_target or UND)
    buf.set(baseCode, codeOff);
    if (opts.gnuTrailingUndef) {
      // sym 1 & sym 2: SHN_UNDEF (st_shndx = 0) imported symbols (valid trailing undefined dynamic symbols!)
      w32(buf, dynsymOff + 24 + 0, 11);
      buf[dynsymOff + 24 + 4] = 0x12; // STB_GLOBAL, STT_FUNC, SHN_UNDEF
      w16(buf, dynsymOff + 24 + 6, 0);
      w32(buf, dynsymOff + 48 + 0, 1);
      buf[dynsymOff + 48 + 4] = 0x12; // STB_GLOBAL, STT_FUNC, SHN_UNDEF
      w16(buf, dynsymOff + 48 + 6, 0);
    } else {
      // sym 1: caller @ 0x1008 (STB_GLOBAL)
      w32(buf, dynsymOff + 24 + 0, 11);
      buf[dynsymOff + 24 + 4] = 0x12;
      w16(buf, dynsymOff + 24 + 6, 1);
      w64(buf, dynsymOff + 24 + 8, 0x1008);
      w64(buf, dynsymOff + 24 + 16, 6);
      // sym 2: fn_target @ 0x1000 (STB_GLOBAL if exportTargetAtSym2, else STB_LOCAL)
      w32(buf, dynsymOff + 48 + 0, 1);
      buf[dynsymOff + 48 + 4] = opts.exportTargetAtSym2 ? 0x12 : 0x02;
      w16(buf, dynsymOff + 48 + 6, 1);
      w64(buf, dynsymOff + 48 + 8, 0x1000);
      w64(buf, dynsymOff + 48 + 16, 8);
    }

    // Populate SysV DT_HASH: nbucket=1, nchain=sysvNchain (default 3)
    const nchain = opts.sysvNchain ?? 3;
    w32(buf, hashOff + 0, 1);
    w32(buf, hashOff + 4, nchain);
    w32(buf, hashOff + 8, opts.sysvBucket0 ?? 1); // bucket[0]
    if (opts.sysvChain1 !== undefined && nchain > 1) {
      w32(buf, hashOff + 12 + 4, opts.sysvChain1); // chain[1]
    }

    // Populate GNU DT_GNU_HASH: nbuckets=1, symoffset=1 (or override), bloom_size=1, bloom_shift=6
    const symoffset = opts.gnuSymOffset ?? 1;
    const lastIdx = opts.gnuChainLastIdx ?? 2;
    w32(buf, gnuHashOff + 0, 1); // nbuckets
    w32(buf, gnuHashOff + 4, symoffset);
    w32(buf, gnuHashOff + 8, 1); // bloom_size
    w32(buf, gnuHashOff + 12, 6); // bloom_shift
    w64(buf, gnuHashOff + 16, 1); // bloom[0]
    if (opts.gnuEmptyBuckets) {
      w32(buf, gnuHashOff + 24, 0); // empty bucket[0] = 0
    } else {
      w32(buf, gnuHashOff + 24, symoffset); // bucket[0] = symoffset
      for (let idx = symoffset; idx <= lastIdx; idx++) {
        w32(buf, gnuHashOff + 28 + (idx - symoffset) * 4, idx === lastIdx ? 1 : 0);
      }
    }

    // Build PT_DYNAMIC entries
    const dynEntries: [number, number][] = [
      [6, rwVa + (dynsymOff - rwOff)], // DT_SYMTAB
      [11, opts.dtSyment ?? 24],       // DT_SYMENT
    ];
    if (opts.dupConflictingDtSymtab) {
      dynEntries.push([6, rwVa + (dynsymOff - rwOff) + 24]);
    }
    if (opts.includeSysvHash) {
      dynEntries.push([4, rwVa + (hashOff - rwOff)]); // DT_HASH
    }
    if (opts.includeGnuHash) {
      dynEntries.push([0x6ffffef5, rwVa + (gnuHashOff - rwOff)]); // DT_GNU_HASH
    }
    dynEntries.push([0, 0]);
    for (let i = 0; i < dynEntries.length; i++) {
      w64(buf, dynOff + i * 16, dynEntries[i]![0]);
      w64(buf, dynOff + i * 16 + 8, dynEntries[i]![1]);
    }
    const dynBytes = dynEntries.length * 16;
    // PT_DYNAMIC phdr #3
    w32(buf, 232, 2); w32(buf, 236, 6);
    w64(buf, 240, dynOff); w64(buf, 248, dynOff); w64(buf, 256, dynOff);
    w64(buf, 264, dynBytes); w64(buf, 272, dynBytes); w64(buf, 280, 8);
    if (opts.secondPtDynamic) {
      w32(buf, 288, 2); w32(buf, 292, 6);
      w64(buf, 296, dynOff); w64(buf, 304, dynOff); w64(buf, 312, dynOff);
      w64(buf, 320, dynBytes); w64(buf, 328, dynBytes); w64(buf, 336, 8);
    }

    // Populate .symtab (fn_target local, caller global) + .strtab + .shstrtab
    for (let i = 0; i < strtab.length; i++) buf[strtabOff + i] = strtab.charCodeAt(i);
    for (let i = 0; i < shstr.length; i++) buf[shstrOff + i] = shstr.charCodeAt(i);
    // sym 1: fn_target (local)
    w32(buf, symtabOff + 24, 1); buf[symtabOff + 28] = 0x02; w16(buf, symtabOff + 30, 1);
    w64(buf, symtabOff + 32, 0x1000); w64(buf, symtabOff + 40, 8);
    // sym 2: caller (global)
    w32(buf, symtabOff + 48, 11); buf[symtabOff + 52] = 0x12; w16(buf, symtabOff + 54, 1);
    w64(buf, symtabOff + 56, 0x1008); w64(buf, symtabOff + 64, 6);

    const putSh = (idx: number, name: number, type: number, flags: number, addr: number, off: number, size: number, link: number, info: number, ent: number): void => {
      const p = shoff + idx * 64;
      w32(buf, p, name); w32(buf, p + 4, type); w64(buf, p + 8, flags);
      w64(buf, p + 16, addr); w64(buf, p + 24, off); w64(buf, p + 32, size);
      w32(buf, p + 40, link); w32(buf, p + 44, info); w64(buf, p + 48, 8); w64(buf, p + 56, ent);
    };
    putSh(1, 1, 1, 6, 0x1000, codeOff, baseCode.length, 0, 0, 0);
    putSh(2, 7, 2, 0, 0, symtabOff, 72, 3, 2, 24);
    putSh(3, 15, 3, 0, 0, strtabOff, strtab.length, 0, 0, 0);
    putSh(4, 23, 3, 0, 0, shstrOff, shstr.length, 0, 0, 0);
    for (let i = 0; i < shtDynsyms.length; i++) {
      const ds = shtDynsyms[i]!;
      putSh(5 + i, 33, 11, 2, ds.off, ds.off, ds.size, 3, 1, ds.entsize);
    }
    return buf;
  };

  // Case 1 (Finding 6): Truncated SHT_DYNSYM (sh_size=24) placed at DT_SYMTAB offset while loader
  //         exports fn_target at sym #2 (sized by DT_HASH=3) MUST fail closed (`elf-malformed`)!
  const truncDynSysv = buildDynPie({
    exportTargetAtSym2: true,
    includeSysvHash: true,
    shtDynsyms: [{ off: 0x2000, size: 24, entsize: 24 }],
  });
  const rTruncSysv = checkNativePatch(truncDynSysv, { symbol: "fn_target", replacementBytes: replBytes, placement: "new-segment" });
  assert.equal(rTruncSysv.ok, false, "truncated SHT_DYNSYM at DT_SYMTAB offset must fail closed");
  if (!rTruncSysv.ok) assert.equal(rTruncSysv.code, "elf-malformed");

  // Case 2: Truncated SHT_DYNSYM (sh_size=24) with DT_GNU_HASH ONLY (no DT_HASH) MUST fail closed!
  const truncDynGnu = buildDynPie({
    exportTargetAtSym2: true,
    includeGnuHash: true,
    shtDynsyms: [{ off: 0x2000, size: 24, entsize: 24 }],
  });
  const rTruncGnu = checkNativePatch(truncDynGnu, { symbol: "fn_target", replacementBytes: replBytes, placement: "new-segment" });
  assert.equal(rTruncGnu.ok, false, "truncated SHT_DYNSYM against DT_GNU_HASH must fail closed");
  if (!rTruncGnu.ok) assert.equal(rTruncGnu.code, "elf-malformed");

  // Case 3: DT_GNU_HASH ONLY with NO SHT_DYNSYM section header at all (section-stripped dynsym)
  //         exporting fn_target at sym #2 MUST refuse with `target-address-taken`!
  const gnuOnlyExport = buildDynPie({
    exportTargetAtSym2: true,
    includeGnuHash: true,
    shtDynsyms: [],
  });
  const rGnuExport = checkNativePatch(gnuOnlyExport, { symbol: "fn_target", replacementBytes: replBytes, placement: "new-segment" });
  assert.equal(rGnuExport.ok, false, "DT_GNU_HASH-only binary exporting target must refuse with target-address-taken");
  if (!rGnuExport.ok) assert.equal(rGnuExport.code, "target-address-taken");

  // Case 4 (Positive control): DT_GNU_HASH ONLY with matching SHT_DYNSYM (72 B) and local fn_target -> PASSES!
  const gnuOnlyClean = buildDynPie({
    exportTargetAtSym2: false,
    includeGnuHash: true,
    shtDynsyms: [{ off: 0x2000, size: 72, entsize: 24 }],
  });
  const rGnuClean = checkNativePatch(gnuOnlyClean, { symbol: "fn_target", replacementBytes: replBytes, placement: "new-segment" });
  assert.equal(rGnuClean.ok, true, rGnuClean.ok ? "" : `${rGnuClean.code}: ${rGnuClean.message}`);

  // Case 5: Missing hash tables (DT_SYMTAB present, NEITHER DT_HASH nor DT_GNU_HASH) -> FAIL CLOSED (`elf-malformed`)!
  const missingHash = buildDynPie({
    exportTargetAtSym2: true,
    shtDynsyms: [{ off: 0x2000, size: 72, entsize: 24 }],
  });
  const rMissingHash = checkNativePatch(missingHash, { symbol: "fn_target", replacementBytes: replBytes, placement: "new-segment" });
  assert.equal(rMissingHash.ok, false, "DT_SYMTAB without DT_HASH or DT_GNU_HASH must fail closed");
  if (!rMissingHash.ok) assert.equal(rMissingHash.code, "elf-malformed");

  // Case 6: DT_HASH vs DT_GNU_HASH symbol-count disagreement (nchain=2 vs gnu=3) -> FAIL CLOSED (`elf-malformed`)!
  const hashDisagree = buildDynPie({
    exportTargetAtSym2: true,
    includeSysvHash: true,
    sysvNchain: 2,
    includeGnuHash: true,
    gnuChainLastIdx: 2,
    shtDynsyms: [{ off: 0x2000, size: 72, entsize: 24 }],
  });
  const rHashDisagree = checkNativePatch(hashDisagree, { symbol: "fn_target", replacementBytes: replBytes, placement: "new-segment" });
  assert.equal(rHashDisagree.ok, false, "disagreeing DT_HASH and DT_GNU_HASH counts must fail closed");
  if (!rHashDisagree.ok) assert.equal(rHashDisagree.code, "elf-malformed");

  // Case 7: Zero sh_size SHT_DYNSYM (sh_size=0, sh_entsize=24) alongside non-empty DT_SYMTAB -> FAIL CLOSED (`elf-malformed`)!
  const zeroSizeDynsym = buildDynPie({
    exportTargetAtSym2: true,
    includeGnuHash: true,
    shtDynsyms: [{ off: 0x2000, size: 0, entsize: 24 }],
  });
  const rZeroSize = checkNativePatch(zeroSizeDynsym, { symbol: "fn_target", replacementBytes: replBytes, placement: "new-segment" });
  assert.equal(rZeroSize.ok, false, "zero sh_size SHT_DYNSYM must fail closed");
  if (!rZeroSize.ok) assert.equal(rZeroSize.code, "elf-malformed");

  // Case 8: Non-multiple-of-24 sh_size SHT_DYNSYM (sh_size=36) -> FAIL CLOSED (`elf-malformed`)!
  const oddSizeDynsym = buildDynPie({
    exportTargetAtSym2: true,
    includeGnuHash: true,
    shtDynsyms: [{ off: 0x2000, size: 36, entsize: 24 }],
  });
  const rOddSize = checkNativePatch(oddSizeDynsym, { symbol: "fn_target", replacementBytes: replBytes, placement: "new-segment" });
  assert.equal(rOddSize.ok, false, "non-multiple-of-24 SHT_DYNSYM size must fail closed");
  if (!rOddSize.ok) assert.equal(rOddSize.code, "elf-malformed");

  // Case 9: Overlapping / aliased conflicting SHT_DYNSYM sections (one 72 B, one 24 B) -> FAIL CLOSED (`elf-malformed`)!
  const aliasedDynsyms = buildDynPie({
    exportTargetAtSym2: true,
    includeGnuHash: true,
    shtDynsyms: [
      { off: 0x2000, size: 72, entsize: 24 },
      { off: 0x2000, size: 24, entsize: 24 },
    ],
  });
  const rAliased = checkNativePatch(aliasedDynsyms, { symbol: "fn_target", replacementBytes: replBytes, placement: "new-segment" });
  assert.equal(rAliased.ok, false, "conflicting aliased SHT_DYNSYM headers must fail closed");
  if (!rAliased.ok) assert.equal(rAliased.code, "elf-malformed");

  // Case 10: Invalid DT_SYMENT (48 != 24) -> FAIL CLOSED (`elf-malformed`)!
  const badDtSyment = buildDynPie({
    exportTargetAtSym2: true,
    includeGnuHash: true,
    dtSyment: 48,
    shtDynsyms: [{ off: 0x2000, size: 72, entsize: 24 }],
  });
  const rBadSyment = checkNativePatch(badDtSyment, { symbol: "fn_target", replacementBytes: replBytes, placement: "new-segment" });
  assert.equal(rBadSyment.ok, false, "DT_SYMENT != 24 must fail closed");
  if (!rBadSyment.ok) assert.equal(rBadSyment.code, "elf-malformed");

  // Case 11: Conflicting duplicate DT_SYMTAB tags inside one PT_DYNAMIC -> FAIL CLOSED (`elf-malformed`)!
  const dupDtSymtab = buildDynPie({
    exportTargetAtSym2: true,
    includeGnuHash: true,
    dupConflictingDtSymtab: true,
    shtDynsyms: [{ off: 0x2000, size: 72, entsize: 24 }],
  });
  const rDupDtSym = checkNativePatch(dupDtSymtab, { symbol: "fn_target", replacementBytes: replBytes, placement: "new-segment" });
  assert.equal(rDupDtSym.ok, false, "conflicting duplicate DT_SYMTAB tags must fail closed");
  if (!rDupDtSym.ok) assert.equal(rDupDtSym.code, "elf-malformed");

  // Case 12: Multiple PT_DYNAMIC program headers -> FAIL CLOSED in BOTH checkNativePatch AND direct auditTargetAddressTaken!
  const multiPtDyn = buildDynPie({
    exportTargetAtSym2: true,
    includeGnuHash: true,
    secondPtDynamic: true,
    shtDynsyms: [{ off: 0x2000, size: 72, entsize: 24 }],
  });
  const rMultiDyn = checkNativePatch(multiPtDyn, { symbol: "fn_target", replacementBytes: replBytes, placement: "new-segment" });
  assert.equal(rMultiDyn.ok, false, "multiple PT_DYNAMIC headers must fail closed");
  const parsedClean = parseForeignElf(gnuOnlyClean);
  assert.equal(parsedClean.ok, true);
  if (parsedClean.ok) {
    const directRes = auditTargetAddressTaken(multiPtDyn, parsedClean.elf, archById("linux-x86_64")!, 0x1000, 0x1008);
    assert.equal(directRes.ok, false, "auditTargetAddressTaken must fail closed directly on multiple PT_DYNAMIC headers");
    if (!directRes.ok) assert.equal(directRes.code, "elf-malformed");
  }

  // Case 13 (Review PRRT_kwDOSejWrM7LVXs7): Valid PIE with empty GNU-hash buckets (`buckets=[0]`,
  //         `symoffset=1`) and trailing SHN_UNDEF dynamic symbols (`sh_size=72`, 3 entries) MUST be accepted!
  const emptyBucketsValidPie = buildDynPie({
    exportTargetAtSym2: false,
    includeGnuHash: true,
    gnuEmptyBuckets: true,
    gnuTrailingUndef: true,
    gnuSymOffset: 1,
    shtDynsyms: [{ off: 0x2000, size: 72, entsize: 24 }],
  });
  const rEmptyBucketsValid = checkNativePatch(emptyBucketsValidPie, { symbol: "fn_target", replacementBytes: replBytes, placement: "new-segment" });
  assert.equal(rEmptyBucketsValid.ok, true, rEmptyBucketsValid.ok ? "" : `${rEmptyBucketsValid.code}: ${rEmptyBucketsValid.message}`);

  // Case 14: Valid PIE with BOTH DT_HASH (`nchain=3`) and empty-bucket DT_GNU_HASH (`symoffset=1`)
  //          and trailing SHN_UNDEF dynamic symbols MUST also be accepted!
  const emptyBucketsBothHashes = buildDynPie({
    exportTargetAtSym2: false,
    includeSysvHash: true,
    sysvNchain: 3,
    includeGnuHash: true,
    gnuEmptyBuckets: true,
    gnuTrailingUndef: true,
    gnuSymOffset: 1,
    shtDynsyms: [{ off: 0x2000, size: 72, entsize: 24 }],
  });
  const rEmptyBucketsBoth = checkNativePatch(emptyBucketsBothHashes, { symbol: "fn_target", replacementBytes: replBytes, placement: "new-segment" });
  assert.equal(rEmptyBucketsBoth.ok, true, rEmptyBucketsBoth.ok ? "" : `${rEmptyBucketsBoth.code}: ${rEmptyBucketsBoth.message}`);

  // Case 15: Empty GNU-hash buckets with a DEFINED trailing symbol past `symoffset` MUST still fail closed (`elf-malformed`)!
  const emptyBucketsDefinedTail = buildDynPie({
    exportTargetAtSym2: true,
    includeGnuHash: true,
    gnuEmptyBuckets: true,
    gnuTrailingUndef: false,
    gnuSymOffset: 1,
    shtDynsyms: [{ off: 0x2000, size: 72, entsize: 24 }],
  });
  const rEmptyBucketsDef = checkNativePatch(emptyBucketsDefinedTail, { symbol: "fn_target", replacementBytes: replBytes, placement: "new-segment" });
  assert.equal(rEmptyBucketsDef.ok, false, "defined trailing symbol past empty-bucket DT_GNU_HASH symoffset must fail closed");
  if (!rEmptyBucketsDef.ok) assert.equal(rEmptyBucketsDef.code, "elf-malformed");

  // Case 16 (Security Review on 545f348): Forged lowered SysV DT_HASH nchain=2 (with matching shrunk
  //         SHT_DYNSYM sh_size=48) where bucket[0]=2 still points past nchain to exported fn_target
  //         at sym #2 MUST fail closed (`elf-malformed`)!
  const forgedBucketElf = buildDynPie({
    exportTargetAtSym2: true,
    includeSysvHash: true,
    sysvNchain: 2,
    sysvBucket0: 2,
    shtDynsyms: [{ off: 0x2000, size: 48, entsize: 24 }],
  });
  const rForgedBucket = checkNativePatch(forgedBucketElf, { symbol: "fn_target", replacementBytes: replBytes, placement: "new-segment" });
  assert.equal(rForgedBucket.ok, false, "forged DT_HASH bucket[0] >= nchain hiding exported sym #2 must fail closed");
  if (!rForgedBucket.ok) assert.equal(rForgedBucket.code, "elf-malformed");

  // Case 17: Forged lowered SysV DT_HASH nchain=2 (with matching shrunk SHT_DYNSYM sh_size=48) where
  //         bucket[0]=1 is in bounds but chain[1]=2 points past nchain to exported sym #2 MUST fail closed!
  const forgedChainElf = buildDynPie({
    exportTargetAtSym2: true,
    includeSysvHash: true,
    sysvNchain: 2,
    sysvBucket0: 1,
    sysvChain1: 2,
    shtDynsyms: [{ off: 0x2000, size: 48, entsize: 24 }],
  });
  const rForgedChain = checkNativePatch(forgedChainElf, { symbol: "fn_target", replacementBytes: replBytes, placement: "new-segment" });
  assert.equal(rForgedChain.ok, false, "forged DT_HASH chain[1] >= nchain hiding exported sym #2 must fail closed");
  if (!rForgedChain.ok) assert.equal(rForgedChain.code, "elf-malformed");

  // Case 18 (DoS regression on be56052): 2,000 duplicate SHT_DYNSYM section headers aliasing an
  //         empty-bucket DT_GNU_HASH trailing-SHN_UNDEF table must deduplicate BEFORE the tail scan
  //         so the table is scanned only once and completes rapidly.
  const dupShtList: { off: number; size: number; entsize: number }[] = [];
  for (let i = 0; i < 2000; i++) {
    dupShtList.push({ off: 0x2000, size: 72, entsize: 24 });
  }
  const manyDupDynsymElf = buildDynPie({
    exportTargetAtSym2: false,
    includeGnuHash: true,
    gnuEmptyBuckets: true,
    gnuTrailingUndef: true,
    gnuSymOffset: 1,
    shtDynsyms: dupShtList,
  });
  const rManyDup = checkNativePatch(manyDupDynsymElf, { symbol: "fn_target", replacementBytes: replBytes, placement: "new-segment" });
  assert.equal(rManyDup.ok, true, rManyDup.ok ? "" : `${rManyDup.code}: ${rManyDup.message}`);
});
