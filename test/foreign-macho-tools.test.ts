/**
 * Toolchain-free unit + CLI tests for Mach-O 64-bit (`darwin-x86_64` and `darwin-aarch64`)
 * verify, inspect (`symbols`, `syscalls-inventory`), disassemble, and patch tools, plus
 * macOS x86-64 (`0x2000000+N` BSD / `0x1000000+N` Mach) and ARM64 (`svc #0x80`) syscall rules.
 */
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";

import {
  CPU_TYPE_ARM64,
  CPU_TYPE_X86_64,
  adHocResignMachO64,
  checkAndApplyMachOSymbolPatch,
  extractMachOSlice,
  parseForeignMachO,
  readForeignMachOFileBounded,
  resolveMachOSymbol,
  verifyMachOCodeDirectoryHashes,
} from "../src/foreign/macho-symbols.ts";
import {
  buildForeignMachOSyscallInventory,
  verifyForeignMachOContainer,
} from "../src/foreign/macho-syscall-inventory.ts";
import {
  ALLOWED_DARWIN_SYSTEM_DYLIBS,
  ALLOWED_DARWIN_SYSTEM_FRAMEWORKS,
  DARWIN_BSD_SYSCALL_CATALOG,
  DARWIN_MACH_TRAP_CATALOG,
  classifyDarwinImport,
  decodeDarwinArm64SyscallReg,
  decodeDarwinX64SyscallReg,
  impliedDarwinSyscallsForSymbol,
  isCallbackTakingDarwinImport,
  isMemoryWritingDarwinImport,
  isMemoryWritingDarwinSyscall,
  resolveAllowedDarwinFrameworks,
} from "../src/verify/darwin-syscalls.ts";
import { patchPinnedMachOAppImage } from "../src/xplat/app-image.ts";
import { packAppPayloadV1 } from "../src/xplat/app-payload.ts";
import { runCli } from "./harness.ts";

type FixtureSymbol = {
  readonly name: string;
  readonly bytes: readonly number[];
};

function writeFixedStr(buf: Uint8Array, off: number, str: string, len: number): void {
  for (let i = 0; i < len; i++) {
    buf[off + i] = i < str.length ? str.charCodeAt(i) : 0;
  }
}

/**
 * Builds a deterministic minimal 64-bit LE Mach-O MH_EXECUTE with:
 *   - LC_SEGMENT_64(__TEXT) containing `__text` (and optional `__stubs`)
 *   - LC_SYMTAB (`nlist_64` entries for defined text symbols + optional undefined imports)
 *   - Optional LC_DYSYMTAB indirect symbol table for `__stubs`
 *   - Optional LC_LOAD_DYLIB (`/usr/lib/libSystem.B.dylib`)
 */
function buildSyntheticMachO64(opts: {
  readonly cputype: number;
  readonly textSymbols: readonly FixtureSymbol[];
  readonly undefSymbols?: readonly string[];
  readonly stubSymbols?: readonly string[];
  readonly stubStride?: number;
  readonly wxSegment?: boolean;
  readonly includeDylib?: boolean;
  readonly dylibName?: string;
  readonly filetype?: number;
  readonly headerFlags?: number;
}): Uint8Array {
  const undefs = opts.undefSymbols ?? [];
  const stubSyms = opts.stubSymbols ?? [];
  const stubStride = opts.stubStride ?? 6;
  const hasStubs = stubSyms.length > 0;
  const nsects = hasStubs ? 2 : 1;

  // Layout:
  //   0x0000: mach_header_64 (32 B)
  //   0x0020: load commands
  //   0x1000: __TEXT,__text
  //   0x2000: __TEXT,__stubs (if hasStubs)
  //   0x3000: symtab + indirectsyms + strtab
  const textOff = 0x1000;
  const textVm = 0x100001000;
  const stubsOff = 0x2000;
  const stubsVm = 0x100002000;

  const textBytes: number[] = [];
  const symOffsets: number[] = [];
  for (const s of opts.textSymbols) {
    symOffsets.push(textBytes.length);
    for (const b of s.bytes) textBytes.push(b);
  }
  if (textBytes.length === 0) textBytes.push(0xc3);

  const stubsSize = stubSyms.length * stubStride;
  const allUndefs: string[] = [];
  const seenUndef = new Set<string>();
  for (const u of [...stubSyms, ...undefs]) {
    if (!seenUndef.has(u)) {
      seenUndef.add(u);
      allUndefs.push(u);
    }
  }

  // String table (starts with NUL byte)
  const strParts: number[] = [0];
  const symNameStrx = new Map<string, number>();
  const addStr = (s: string): number => {
    const existing = symNameStrx.get(s);
    if (existing !== undefined) return existing;
    const off = strParts.length;
    for (let i = 0; i < s.length; i++) strParts.push(s.charCodeAt(i));
    strParts.push(0);
    symNameStrx.set(s, off);
    return off;
  };
  for (const s of opts.textSymbols) addStr(s.name);
  for (const u of allUndefs) addStr(u);

  const totalSyms = opts.textSymbols.length + allUndefs.length;
  const symtabOff = 0x3000;
  const indirectOff = symtabOff + totalSyms * 16;
  const strtabOff = indirectOff + stubSyms.length * 4;
  const totalSize = Math.max(0x4000, strtabOff + strParts.length + 64);
  const out = new Uint8Array(totalSize);
  const dv = new DataView(out.buffer);

  // Load commands
  const segCmdSize = 72 + nsects * 80;
  const symtabCmdSize = 24;
  const dysymCmdSize = hasStubs ? 80 : 0;
  const dylibName = opts.dylibName ?? "/usr/lib/libSystem.B.dylib";
  const includeDylib = opts.includeDylib === true || (hasStubs && opts.includeDylib !== false);
  const dylibCmdSize = includeDylib ? ((24 + dylibName.length + 1 + 7) & ~7) : 0;
  const ncmds = 2 + (hasStubs ? 1 : 0) + (includeDylib ? 1 : 0);
  const sizeofcmds = segCmdSize + symtabCmdSize + dysymCmdSize + dylibCmdSize;

  // mach_header_64
  dv.setUint32(0, 0xfeedfacf, true);
  dv.setUint32(4, opts.cputype, true);
  dv.setUint32(8, opts.cputype === CPU_TYPE_X86_64 ? 3 : 0, true);
  dv.setUint32(12, opts.filetype ?? 2, true); // MH_EXECUTE default
  dv.setUint32(16, ncmds, true);
  dv.setUint32(20, sizeofcmds, true);
  dv.setUint32(24, opts.headerFlags ?? 0x200080, true); // MH_PIE | MH_TWOLEVEL
  dv.setUint32(28, 0, true);

  let cmdOff = 32;
  // LC_SEGMENT_64 (__TEXT)
  dv.setUint32(cmdOff, 0x19, true);
  dv.setUint32(cmdOff + 4, segCmdSize, true);
  writeFixedStr(out, cmdOff + 8, "__TEXT", 16);
  dv.setBigUint64(cmdOff + 24, 0x100000000n, true);
  dv.setBigUint64(cmdOff + 32, 0x3000n, true);
  dv.setBigUint64(cmdOff + 40, 0n, true);
  dv.setBigUint64(cmdOff + 48, 0x3000n, true);
  const prot = opts.wxSegment ? 7 : 5;
  dv.setUint32(cmdOff + 56, 7, true);
  dv.setUint32(cmdOff + 60, prot, true);
  dv.setUint32(cmdOff + 64, nsects, true);
  dv.setUint32(cmdOff + 68, 0, true);

  // section 1: __TEXT,__text
  const s1 = cmdOff + 72;
  writeFixedStr(out, s1, "__text", 16);
  writeFixedStr(out, s1 + 16, "__TEXT", 16);
  dv.setBigUint64(s1 + 32, BigInt(textVm), true);
  dv.setBigUint64(s1 + 40, BigInt(textBytes.length), true);
  dv.setUint32(s1 + 48, textOff, true);
  dv.setUint32(s1 + 52, 4, true);
  dv.setUint32(s1 + 64, 0x80000400, true); // S_ATTR_PURE_INSTRUCTIONS | S_ATTR_SOME_INSTRUCTIONS

  if (hasStubs) {
    const s2 = cmdOff + 72 + 80;
    writeFixedStr(out, s2, "__stubs", 16);
    writeFixedStr(out, s2 + 16, "__TEXT", 16);
    dv.setBigUint64(s2 + 32, BigInt(stubsVm), true);
    dv.setBigUint64(s2 + 40, BigInt(stubsSize), true);
    dv.setUint32(s2 + 48, stubsOff, true);
    dv.setUint32(s2 + 52, 2, true);
    dv.setUint32(s2 + 64, 0x80000408, true); // S_SYMBOL_STUBS | pure insns
    dv.setUint32(s2 + 68, 0, true); // reserved1 = indirect sym start index
    dv.setUint32(s2 + 72, stubStride, true); // reserved2 = stub stride
  }
  cmdOff += segCmdSize;

  // LC_SYMTAB
  dv.setUint32(cmdOff, 0x02, true);
  dv.setUint32(cmdOff + 4, symtabCmdSize, true);
  dv.setUint32(cmdOff + 8, symtabOff, true);
  dv.setUint32(cmdOff + 12, totalSyms, true);
  dv.setUint32(cmdOff + 16, strtabOff, true);
  dv.setUint32(cmdOff + 20, strParts.length, true);
  cmdOff += symtabCmdSize;

  // LC_DYSYMTAB
  if (hasStubs) {
    dv.setUint32(cmdOff, 0x0b, true);
    dv.setUint32(cmdOff + 4, dysymCmdSize, true);
    dv.setUint32(cmdOff + 56, indirectOff, true);
    dv.setUint32(cmdOff + 60, stubSyms.length, true);
    cmdOff += dysymCmdSize;
  }

  // LC_LOAD_DYLIB
  if (includeDylib) {
    dv.setUint32(cmdOff, 0x0c, true);
    dv.setUint32(cmdOff + 4, dylibCmdSize, true);
    dv.setUint32(cmdOff + 8, 24, true);
    writeFixedStr(out, cmdOff + 24, dylibName, dylibName.length + 1);
    cmdOff += dylibCmdSize;
  }

  // Write __text bytes
  for (let i = 0; i < textBytes.length; i++) out[textOff + i] = textBytes[i]!;
  // Write stub placeholder bytes (int3 or ret)
  for (let i = 0; i < stubsSize; i++) out[stubsOff + i] = 0x90;

  // Write nlist_64 entries
  for (let i = 0; i < opts.textSymbols.length; i++) {
    const s = opts.textSymbols[i]!;
    const off = symtabOff + i * 16;
    dv.setUint32(off, symNameStrx.get(s.name)!, true);
    out[off + 4] = 0x0f; // N_SECT | N_EXT
    out[off + 5] = 1; // section 1 (__text)
    dv.setUint16(off + 6, 0, true);
    dv.setBigUint64(off + 8, BigInt(textVm + symOffsets[i]!), true);
  }
  const undefIdxByName = new Map<string, number>();
  for (let i = 0; i < allUndefs.length; i++) {
    const name = allUndefs[i]!;
    const symIdx = opts.textSymbols.length + i;
    undefIdxByName.set(name, symIdx);
    const off = symtabOff + symIdx * 16;
    dv.setUint32(off, symNameStrx.get(name)!, true);
    out[off + 4] = 0x01; // N_UNDF | N_EXT
    out[off + 5] = 0;
    dv.setUint16(off + 6, includeDylib ? 0x0100 : 0, true); // two-level ordinal 1 when dylib present
    dv.setBigUint64(off + 8, 0n, true);
  }

  // Write indirect symbol indices for __stubs
  for (let i = 0; i < stubSyms.length; i++) {
    dv.setUint32(indirectOff + i * 4, undefIdxByName.get(stubSyms[i]!)!, true);
  }

  // Write strtab
  for (let i = 0; i < strParts.length; i++) out[strtabOff + i] = strParts[i]!;

  return out;
}

test("macOS x86-64 and ARM64 syscall rule decoders classify BSD, Mach, and forbidden traps", () => {
  const w = decodeDarwinX64SyscallReg(0x2000004);
  assert.equal(w.syscallClass, "bsd");
  assert.equal(w.number, 4);
  assert.equal(w.name, "write");
  assert.equal(w.permanentlyForbidden, false);

  const ex = decodeDarwinX64SyscallReg(0x200003b); // 59 = execve
  assert.equal(ex.syscallClass, "bsd");
  assert.equal(ex.name, "execve");
  assert.equal(ex.permanentlyForbidden, true);

  const tfp = decodeDarwinX64SyscallReg(0x100002d); // 45 = task_for_pid
  assert.equal(tfp.syscallClass, "mach");
  assert.equal(tfp.name, "task_for_pid");
  assert.equal(tfp.permanentlyForbidden, true);

  const armW = decodeDarwinArm64SyscallReg(4);
  assert.equal(armW.name, "write");
  assert.equal(armW.permanentlyForbidden, false);

  const armTfp = decodeDarwinArm64SyscallReg(-45);
  assert.equal(armTfp.syscallClass, "mach");
  assert.equal(armTfp.name, "task_for_pid");
  assert.equal(armTfp.permanentlyForbidden, true);

  assert.deepEqual(impliedDarwinSyscallsForSymbol("_open$UNIX2003"), ["open"]);
  assert.deepEqual(impliedDarwinSyscallsForSymbol("_posix_spawn"), ["posix_spawn"]);
});

test("Mach-O x86-64: symbols, disassemble, verify-leaf, syscalls-inventory, verify-macho, and macho-patch-check", () => {
  const dir = mkdtempSync(join(tmpdir(), "zerolang-macho-x64-"));
  try {
    // Clean leaf: `lea eax, [rdi + rsi]; ret` -> 8d 04 37 c3 + 4 bytes nop padding (8 bytes total)
    const addLeaf = [0x8d, 0x04, 0x37, 0xc3, 0x90, 0x90, 0x90, 0x90];
    // Embedded `0f 05` inside `movabs rax, 0x0000050f00000001; ret` (false positive MUST be filtered!)
    const embeddedImm = [0x48, 0xb8, 0x01, 0x00, 0x00, 0x00, 0x0f, 0x05, 0x00, 0x00, 0xc3];
    // Real macOS x86-64 BSD write syscall: `mov eax, 0x2000004; syscall; ret`
    const bsdWrite = [0xb8, 0x04, 0x00, 0x00, 0x02, 0x0f, 0x05, 0xc3];
    // Direct call to __stubs[0] (_puts) at VA 0x100002000 from VA (0x100001000 + 8 + 11 + 8 = 0x10000101b):
    // call rel32: next IP = 0x100001020, rel32 = 0x100002000 - 0x100001020 = 0xfe0
    const callPuts = [0xe8, 0xe0, 0x0f, 0x00, 0x00, 0xc3];

    const cleanMacho = buildSyntheticMachO64({
      cputype: CPU_TYPE_X86_64,
      textSymbols: [
        { name: "_add_u32", bytes: addLeaf },
        { name: "_has_embedded_0f05", bytes: embeddedImm },
        { name: "_do_bsd_write", bytes: bsdWrite },
        { name: "_call_puts", bytes: callPuts },
      ],
      stubSymbols: ["_puts"],
      includeDylib: true,
    });
    const cleanPath = join(dir, "clean_x64.macho");
    writeFileSync(cleanPath, cleanMacho);

    // 1. symbols --macho
    const symRes = runCli(["symbols", "--macho", cleanPath]);
    assert.equal(symRes.status, 0, symRes.stderr + symRes.stdout);
    const symJson = JSON.parse(symRes.stdout) as {
      ok: boolean;
      target: string;
      symbol_count: number;
      dylibs: string[];
      stub_count: number;
      symbols: { name: string; unprefixed_name: string; size: number }[];
    };
    assert.equal(symJson.ok, true);
    assert.equal(symJson.target, "darwin-x86_64");
    assert.equal(symJson.symbol_count, 4);
    assert.equal(symJson.stub_count, 1);
    assert.deepEqual(symJson.dylibs, ["/usr/lib/libSystem.B.dylib"]);

    // 2. disassemble --macho --symbol (unprefixed name resolves `_add_u32`!)
    const disRes = runCli(["disassemble", "--macho", cleanPath, "--symbol", "add_u32"]);
    assert.equal(disRes.status, 0, disRes.stderr + disRes.stdout);
    const disJson = JSON.parse(disRes.stdout) as {
      ok: boolean;
      target: string;
      instructions: { mnemonic: string }[];
      macho_symbol: { name: string };
    };
    assert.equal(disJson.ok, true);
    assert.equal(disJson.target, "darwin-x86_64");
    assert.equal(disJson.macho_symbol.name, "_add_u32");
    assert.equal(disJson.instructions[0]!.mnemonic, "lea");

    // 3. verify-leaf --macho --symbol
    const verLeafOk = runCli(["verify-leaf", "--macho", cleanPath, "--symbol", "add_u32"]);
    assert.equal(verLeafOk.status, 0, verLeafOk.stderr + verLeafOk.stdout);
    assert.equal((JSON.parse(verLeafOk.stdout) as { ok: boolean }).ok, true);

    // Negative: raw syscall symbol fails leaf verification
    const verLeafBad = runCli(["verify-leaf", "--macho", cleanPath, "--symbol", "do_bsd_write"]);
    assert.equal(verLeafBad.status, 1);

    // 4. syscalls-inventory --macho: filters embedded 0f 05, resolves 0x2000004 -> write, resolves _puts stub!
    const invRes = runCli(["syscalls-inventory", "--macho", cleanPath]);
    assert.equal(invRes.status, 0, invRes.stderr + invRes.stdout);
    const inv = JSON.parse(invRes.stdout) as {
      ok: boolean;
      verified: boolean;
      target: string;
      site_count: number;
      resolved_count: number;
      false_positive_bytes_filtered: number;
      stub_call_count: number;
      conditional_syscalls: string[];
      forbidden_syscalls: string[];
    };
    assert.equal(inv.ok, true);
    assert.equal(inv.verified, false);
    assert.equal(inv.target, "darwin-x86_64");
    assert.equal(inv.site_count, 1);
    assert.equal(inv.resolved_count, 1);
    assert.equal(inv.false_positive_bytes_filtered, 1);
    assert.equal(inv.stub_call_count, 1);
    assert.deepEqual(inv.conditional_syscalls, ["write"]);
    assert.deepEqual(inv.forbidden_syscalls, []);

    // 5. verify-macho: clean passes with --allow-syscalls write, refuses with --allow-syscalls read, refuses --require-code-signature
    const vmOk = runCli(["verify-macho", "--macho", cleanPath, "--allow-syscalls", "write"]);
    assert.equal(vmOk.status, 0, vmOk.stderr + vmOk.stdout);
    const vmDeny = runCli(["verify-macho", "--macho", cleanPath, "--allow-syscalls", "read"]);
    assert.equal(vmDeny.status, 1);
    const vmNoSig = runCli(["verify-macho", "--macho", cleanPath, "--require-code-signature"]);
    assert.equal(vmNoSig.status, 1);

    // 6. Negative: forbidden macOS x86-64 execve (0x200003b) and W^X segment are refused fail-closed!
    const forbidMacho = buildSyntheticMachO64({
      cputype: CPU_TYPE_X86_64,
      textSymbols: [{ name: "_spawn", bytes: [0xb8, 0x3b, 0x00, 0x00, 0x02, 0x0f, 0x05, 0xc3] }],
    });
    const forbidRes = verifyForeignMachOContainer(forbidMacho);
    assert.equal(forbidRes.ok, false);
    assert.equal(forbidRes.code, "macho-syscall-refused");

    const wxMacho = buildSyntheticMachO64({
      cputype: CPU_TYPE_X86_64,
      textSymbols: [{ name: "_add_u32", bytes: addLeaf }],
      wxSegment: true,
    });
    const wxRes = verifyForeignMachOContainer(wxMacho);
    assert.equal(wxRes.ok, false);
    assert.equal(wxRes.code, "macho-wx-violation");

    // 7. macho-patch-check: requires explicit native --abi & --signature, refuses dereferencing integer arg, patches cleanly
    const patchNoSig = runCli([
      "macho-patch-check",
      "--macho", cleanPath,
      "--symbol", "add_u32",
      "--replacement-hex", "b8 2a 00 00 00 c3",
    ]);
    assert.equal(patchNoSig.status, 2);

    // Dereferencing rdi (`mov eax, dword ptr [rdi]; ret` = 8b 07 c3) MUST fail under integer signature `u64-to-u64`!
    const patchBadDeref = runCli([
      "macho-patch-check",
      "--macho", cleanPath,
      "--symbol", "add_u32",
      "--abi", "sysv",
      "--signature", "u64-to-u64",
      "--replacement-hex", "8b 07 c3",
    ]);
    assert.equal(patchBadDeref.status, 1);

    const patchedPath = join(dir, "patched_x64.macho");
    const patchOk = runCli([
      "macho-patch-check",
      "--macho", cleanPath,
      "--symbol", "add_u32",
      "--abi", "sysv",
      "--signature", "u64-to-u64",
      "--replacement-hex", "b8 2a 00 00 00 c3",
      "--out", patchedPath,
    ]);
    assert.equal(patchOk.status, 0, patchOk.stderr + patchOk.stdout);
    const patchJson = JSON.parse(patchOk.stdout) as {
      ok: boolean;
      slack_bytes: number;
      outside_span_mutations: number;
    };
    assert.equal(patchJson.ok, true);
    assert.equal(patchJson.slack_bytes, 2);
    assert.equal(patchJson.outside_span_mutations, 0);
    const patchedBytes = readFileSync(patchedPath);
    assert.equal(patchedBytes[0x1000], 0xb8);
    assert.equal(patchedBytes[0x1006], 0xcc);
    assert.equal(patchedBytes[0x1007], 0xcc);

    // Negative patch checks: overflow & disallowed syscall replacement refused fail-closed!
    const patchOverflow = runCli([
      "macho-patch-check",
      "--macho", cleanPath,
      "--symbol", "add_u32",
      "--abi", "sysv",
      "--signature", "u64-to-u64",
      "--replacement-hex", "90 90 90 90 90 90 90 90 c3",
    ]);
    assert.equal(patchOverflow.status, 1);

    const patchUnsafe = runCli([
      "macho-patch-check",
      "--macho", cleanPath,
      "--symbol", "add_u32",
      "--abi", "sysv",
      "--signature", "u64-to-u64",
      "--replacement-hex", "0f 05 c3",
    ]);
    assert.equal(patchUnsafe.status, 1);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("Mach-O ARM64: verify-leaf, disassemble, syscalls-inventory (svc #0x80), and patch-check", () => {
  // ARM64 leaf: `add w0, w0, w1; ret` -> 00 00 01 0b c0 03 5f d6
  const addArm64 = [0x00, 0x00, 0x01, 0x0b, 0xc0, 0x03, 0x5f, 0xd6];
  // ARM64 macOS BSD write: `movz x16, #4; svc #0x80; ret` -> 90 00 80 d2 01 10 00 d4 c0 03 5f d6
  const armWrite = [0x90, 0x00, 0x80, 0xd2, 0x01, 0x10, 0x00, 0xd4, 0xc0, 0x03, 0x5f, 0xd6];

  const macho = buildSyntheticMachO64({
    cputype: CPU_TYPE_ARM64,
    textSymbols: [
      { name: "_add_arm64", bytes: addArm64 },
      { name: "_arm_write", bytes: armWrite },
    ],
  });

  const parsed = parseForeignMachO(macho);
  assert.equal(parsed.ok, true);
  assert.equal(parsed.macho.target, "darwin-aarch64");

  const inv = buildForeignMachOSyscallInventory(macho);
  assert.equal(inv.ok, true);
  assert.equal(inv.site_count, 1);
  assert.deepEqual(inv.conditional_syscalls, ["write"]);

  const patched = checkAndApplyMachOSymbolPatch(macho, parsed.macho, "add_arm64", [0xc0, 0x03, 0x5f, 0xd6]);
  assert.equal(patched.ok, true);
  assert.equal(patched.slack_bytes, 4);
  // Slack padded with `brk #0xf000` (00 00 3e d4)
  assert.equal(patched.patched_bytes[0x1004], 0x00);
  assert.equal(patched.patched_bytes[0x1007], 0xd4);

  // Unaligned replacement refused
  const badAlign = checkAndApplyMachOSymbolPatch(macho, parsed.macho, "add_arm64", [0xc0, 0x03]);
  assert.equal(badAlign.ok, false);
});

test("app-image patchPinnedMachOAppImage validates Mach-O cputype for both x86_64 and arm64", () => {
  // Build a minimal 32-byte header with bad cputype -> must fail closed with app-image-macho-unsupported-arch
  const badCpu = new Uint8Array(64);
  const dv = new DataView(badCpu.buffer);
  dv.setUint32(0, 0xfeedfacf, true);
  dv.setUint32(4, 0xdeadbeef, true);
  const x64Payload = packAppPayloadV1({
    isa: "x86_64",
    coreBytes: [0x31, 0xc0, 0xc3],
    allowedSlotIndices: [0],
  });
  assert.equal(x64Payload.ok, true);
  const res = patchPinnedMachOAppImage(badCpu, x64Payload.payload);
  assert.equal(res.ok, false);
  assert.equal(res.code, "app-image-macho-unsupported-arch");
});

test("security regression: jump-over constant-setup gadget and uncovered __text gap syscall are refused by verify-macho", () => {
  // 1. Jump-over gadget: `jmp +5` (eb 05) jumps over `mov eax, 0x2000004` (b8 04 00 00 02) straight onto `syscall; ret` (0f 05 c3)
  //    With basic-block leader tracking, `rax` MUST NOT be reported as constant `write`; verify-macho MUST refuse!
  const jumpOverMacho = buildSyntheticMachO64({
    cputype: CPU_TYPE_X86_64,
    textSymbols: [
      { name: "_spoof_write", bytes: [0xeb, 0x05, 0xb8, 0x04, 0x00, 0x00, 0x02, 0x0f, 0x05, 0xc3] },
    ],
  });
  const invJump = buildForeignMachOSyscallInventory(jumpOverMacho);
  assert.equal(invJump.ok, true);
  assert.equal(invJump.site_count, 1);
  assert.equal(invJump.unknown_count, 1);
  assert.equal(verifyForeignMachOContainer(jumpOverMacho, { allowedSyscalls: ["write"] }).ok, false);

  // 2. Hidden raw execve syscall placed in an uncovered __TEXT,__text tail gap outside named symbol `_clean`
  const hiddenGap = buildSyntheticMachO64({
    cputype: CPU_TYPE_X86_64,
    textSymbols: [{ name: "_clean", bytes: [0x31, 0xc0, 0xc3] }],
  });
  // Extend __text section size from 3 to 16 bytes and inject `mov eax, 0x200003b; syscall; ret` at offset 0x1004
  const dv = new DataView(hiddenGap.buffer);
  const s1Off = 32 + 72; // first section_64 inside LC_SEGMENT_64(__TEXT)
  dv.setBigUint64(s1Off + 40, 16n, true);
  const evil = [0x90, 0xb8, 0x3b, 0x00, 0x00, 0x02, 0x0f, 0x05, 0xc3];
  for (let i = 0; i < evil.length; i++) hiddenGap[0x1003 + i] = evil[i]!;
  // Note: `_clean` stays 16 B if no second symbol, so add a second clean symbol at +3 and place evil after it!
  const hiddenGap2 = buildSyntheticMachO64({
    cputype: CPU_TYPE_X86_64,
    textSymbols: [
      { name: "_clean1", bytes: [0x31, 0xc0, 0xc3] },
      { name: "_clean2", bytes: [0x31, 0xc0, 0xc3] },
    ],
  });
  // Place evil BEFORE `_clean1` by moving `_clean1` VA forward by 12 bytes (leaving an uncovered 12-byte prefix gap in __text!)
  const dv2 = new DataView(hiddenGap2.buffer);
  const s1Off2 = 32 + 72;
  dv2.setBigUint64(s1Off2 + 40, 24n, true);
  // Shift nlist_64 vaddr of _clean1 and _clean2 by +12 bytes so bytes 0..11 of __text are uncovered!
  dv2.setBigUint64(0x3000 + 8, 0x10000100cn, true);
  dv2.setBigUint64(0x3010 + 8, 0x10000100fn, true);
  const evilPrefix = [0xb8, 0x3b, 0x00, 0x00, 0x02, 0x0f, 0x05, 0xc3, 0x90, 0x90, 0x90, 0x90];
  for (let i = 0; i < evilPrefix.length; i++) hiddenGap2[0x1000 + i] = evilPrefix[i]!;
  hiddenGap2[0x100c] = 0x31; hiddenGap2[0x100d] = 0xc0; hiddenGap2[0x100e] = 0xc3;
  hiddenGap2[0x100f] = 0x31; hiddenGap2[0x1010] = 0xc0; hiddenGap2[0x1011] = 0xc3;
  const verGap = verifyForeignMachOContainer(hiddenGap2);
  assert.equal(verGap.ok, false);
  assert.equal(verGap.code, "macho-syscall-refused");

  // 3. Trojanized executable stub labeled `_puts` containing raw `execve` (0x200003b) MUST be refused by verify-macho!
  const trojanStub = buildSyntheticMachO64({
    cputype: CPU_TYPE_X86_64,
    textSymbols: [{ name: "_clean", bytes: [0x31, 0xc0, 0xc3] }],
    stubSymbols: ["_puts"],
    stubStride: 8,
  });
  const evilStub = [0xb8, 0x3b, 0x00, 0x00, 0x02, 0x0f, 0x05, 0xc3]; // mov eax, 0x200003b; syscall; ret
  for (let i = 0; i < evilStub.length; i++) trojanStub[0x2000 + i] = evilStub[i]!;
  const verStub = verifyForeignMachOContainer(trojanStub, { allowedSyscalls: ["write"] });
  assert.equal(verStub.ok, false);
  assert.equal(verStub.code, "macho-syscall-refused");

  // 4. Split-symbol traps (`0f | 05` on x86-64 and `01 10 | 00 d4` on ARM64) MUST be caught fail-closed!
  const splitX64 = buildSyntheticMachO64({
    cputype: CPU_TYPE_X86_64,
    textSymbols: [
      { name: "_part1", bytes: [0x90, 0x0f] },
      { name: "_part2", bytes: [0x05, 0xc3] },
    ],
  });
  const verSplitX64 = verifyForeignMachOContainer(splitX64);
  assert.equal(verSplitX64.ok, false);
  assert.equal(verSplitX64.code, "macho-syscall-refused");

  const splitArm64 = buildSyntheticMachO64({
    cputype: CPU_TYPE_ARM64,
    textSymbols: [
      { name: "_arm_p1", bytes: [0x01, 0x10] },
      { name: "_arm_p2", bytes: [0x00, 0xd4] },
    ],
  });
  const verSplitArm64 = verifyForeignMachOContainer(splitArm64);
  assert.equal(verSplitArm64.ok, false);
  assert.equal(verSplitArm64.code, "macho-syscall-refused");

  // 5. Cross-range branch gadget: `_trampoline` sets x16=59 (execve) and branches directly onto `svc #0x80`
  //    inside `_helper` (skipping `_helper`'s `movz x16, #4`) -> MUST classify as unknown & fail verify-macho!
  //    Layout @ 0x100001000:
  //      _trampoline (8 B @ +0): `movz x16, #59` (70 07 80 d2), `b +8` (02 00 00 14 -> target +12 = svc!)
  //      _helper    (12 B @ +8): `movz x16, #4`  (90 00 80 d2), `svc #0x80` (01 10 00 d4), `ret` (c0 03 5f d6)
  const crossRangeArm64 = buildSyntheticMachO64({
    cputype: CPU_TYPE_ARM64,
    textSymbols: [
      { name: "_trampoline", bytes: [0x70, 0x07, 0x80, 0xd2, 0x02, 0x00, 0x00, 0x14] },
      { name: "_helper", bytes: [0x90, 0x00, 0x80, 0xd2, 0x01, 0x10, 0x00, 0xd4, 0xc0, 0x03, 0x5f, 0xd6] },
    ],
  });
  const invCross = buildForeignMachOSyscallInventory(crossRangeArm64);
  assert.equal(invCross.ok, true);
  assert.equal(invCross.unknown_count, 1);
  assert.equal(verifyForeignMachOContainer(crossRangeArm64, { allowedSyscalls: ["write"] }).ok, false);

  // 6. Unaligned ARM64 executable section (+2 offset) MUST be refused fail-closed (`macho-unaligned-section`).
  const unalignedArm64 = buildSyntheticMachO64({
    cputype: CPU_TYPE_ARM64,
    textSymbols: [{ name: "_ok", bytes: [0xc0, 0x03, 0x5f, 0xd6] }],
  });
  const udv = new DataView(unalignedArm64.buffer);
  udv.setUint32(32 + 72 + 48, 0x1002, true); // section.offset = 0x1002 (not 4-byte aligned!)
  const parsedUnaligned = parseForeignMachO(unalignedArm64);
  assert.equal(parsedUnaligned.ok, false);
  assert.equal(parsedUnaligned.code, "macho-unaligned-section");

  // 7. Overlapping executable sections MUST be refused fail-closed (`macho-overlapping-sections`).
  const overlapSecs = buildSyntheticMachO64({
    cputype: CPU_TYPE_X86_64,
    textSymbols: [{ name: "_ok", bytes: [0x31, 0xc0, 0xc3] }],
    stubSymbols: ["_puts"],
  });
  const odv = new DataView(overlapSecs.buffer);
  // Make section 2 (__stubs) share the same VA & file offset as section 1 (__text)
  const s2Off = 32 + 72 + 80;
  odv.setBigUint64(s2Off + 32, 0x100001000n, true);
  odv.setUint32(s2Off + 48, 0x1000, true);
  const parsedOverlapSecs = parseForeignMachO(overlapSecs);
  assert.equal(parsedOverlapSecs.ok, false);
  assert.equal(parsedOverlapSecs.code, "macho-overlapping-sections");

  // 8. Out-of-section nlist_64 vaddr MUST NOT enlarge preceding symbol's size past section end!
  const outOfSecSym = buildSyntheticMachO64({
    cputype: CPU_TYPE_X86_64,
    textSymbols: [
      { name: "_in_sec", bytes: [0x31, 0xc0, 0xc3] },
      { name: "_bogus_oob", bytes: [0xc3] },
    ],
  });
  const bdv = new DataView(outOfSecSym.buffer);
  // Move _bogus_oob's n_value past the end of __text (0x100001000 + 4 -> 0x100002000)
  bdv.setBigUint64(0x3000 + 16 + 8, 0x100002000n, true);
  const parsedOob = parseForeignMachO(outOfSecSym);
  assert.equal(parsedOob.ok, true);
  assert.equal(parsedOob.macho.symbols.length, 1);
  assert.equal(parsedOob.macho.symbols[0]!.size, 4); // clamped to __text size (4), NOT 0x1000!

  // 9. Symlinked Mach-O path refused & bad-magic error never echoes raw file bytes!
  const sdir = mkdtempSync(join(tmpdir(), "zerolang-macho-sec7-"));
  try {
    const secretFile = join(sdir, "secret.txt");
    writeFileSync(secretFile, "SECRET_MAGIC_BYTES_" + "x".repeat(48));
    const linkFile = join(sdir, "link.macho");
    symlinkSync(secretFile, linkFile);
    const linkRead = readForeignMachOFileBounded(linkFile);
    assert.equal(linkRead.ok, false);

    const secretRead = readForeignMachOFileBounded(secretFile);
    assert.equal(secretRead.ok, true);
    const badMagic = parseForeignMachO(secretRead.bytes);
    assert.equal(badMagic.ok, false);
    assert.equal(badMagic.code, "macho-bad-magic");
    // Must not echo raw bytes ("52434553" / "53454352") from the file!
    assert.equal(badMagic.message.includes("52434553"), false);
    assert.equal(badMagic.message.includes("53454352"), false);
  } finally {
    rmSync(sdir, { recursive: true, force: true });
  }

  // 10. Undecodable range (`ud2` = `0f 0b` after a branch) drops CFG -> MUST mark CFG incomplete and refuse!
  const undecRange = buildSyntheticMachO64({
    cputype: CPU_TYPE_X86_64,
    textSymbols: [
      { name: "_tramp_undec", bytes: [0xeb, 0x07, 0x0f, 0x0b] }, // jmp +7; ud2 (fails decode!)
      { name: "_helper", bytes: [0xb8, 0x04, 0x00, 0x00, 0x02, 0x0f, 0x05, 0xc3] },
    ],
  });
  const invUndec = buildForeignMachOSyscallInventory(undecRange);
  assert.equal(invUndec.ok, true);
  assert.equal(invUndec.unknown_count, 1);
  assert.equal(verifyForeignMachOContainer(undecRange, { allowedSyscalls: ["write"] }).ok, false);

  // 11. Non-canonical stub in S_SYMBOL_STUBS (`jmp rax` gadget, not `jmp [rip+disp]`) MUST NOT be exempted!
  const badStubMacho = buildSyntheticMachO64({
    cputype: CPU_TYPE_X86_64,
    textSymbols: [{ name: "_helper", bytes: [0xb8, 0x04, 0x00, 0x00, 0x02, 0x0f, 0x05, 0xc3] }],
    stubSymbols: ["_puts"],
    stubStride: 8,
  });
  // Write `mov eax, 0x200003b; jmp rax; nop` inside __TEXT,__stubs @ 0x2000
  const gadgetStub = [0xb8, 0x3b, 0x00, 0x00, 0x02, 0xff, 0xe0, 0x90];
  for (let i = 0; i < gadgetStub.length; i++) badStubMacho[0x2000 + i] = gadgetStub[i]!;
  assert.equal(verifyForeignMachOContainer(badStubMacho, { allowedSyscalls: ["write"] }).ok, false);

  // 12. Two adjacent file-offset executable sections with DIFFERENT file->VA mappings MUST NOT merge
  //     (no false cross-section fallthrough of `mov eax, 0x2000004` into `syscall` at a different VA!).
  const diffMapMacho = buildSyntheticMachO64({
    cputype: CPU_TYPE_X86_64,
    textSymbols: [{ name: "_only_setup", bytes: [0xb8, 0x04, 0x00, 0x00, 0x02] }],
    stubSymbols: ["_puts"],
    stubStride: 3,
  });
  const dmdv = new DataView(diffMapMacho.buffer);
  // Make section 2 a regular executable section (`S_REGULAR | S_ATTR_PURE_INSTRUCTIONS`) adjacent in file
  // right at 0x1005 (after 5-byte section 1 @ 0x1000..0x1005) but mapped at a DIFFERENT VA 0x100005000!
  const sec2Off = 32 + 72 + 80;
  dmdv.setBigUint64(sec2Off + 32, 0x100005000n, true); // addr = 0x100005000 (vaBase - start != sec1!)
  dmdv.setBigUint64(sec2Off + 40, 3n, true); // size = 3
  dmdv.setUint32(sec2Off + 48, 0x1005, true); // file offset right after section 1!
  dmdv.setUint32(sec2Off + 64, 0x80000400, true); // S_REGULAR | pure insns
  // Clear LC_SYMTAB nsyms to 0 so both sections are scanned via the disjoint gap sweep!
  dmdv.setUint32(32 + (72 + 2 * 80) + 12, 0, true);
  // Place `syscall; ret` (0f 05 c3) at file offset 0x1005 (VA 0x100005000)
  diffMapMacho[0x1005] = 0x0f;
  diffMapMacho[0x1006] = 0x05;
  diffMapMacho[0x1007] = 0xc3;
  assert.equal(verifyForeignMachOContainer(diffMapMacho, { allowedSyscalls: ["write"] }).ok, false);

  // 13. Unmapped LC_FUNCTION_STARTS entry (lands in no section) MUST fail closed (`macho-bad-func-starts`).
  const badFs = new Uint8Array(0x2000);
  const fdv = new DataView(badFs.buffer);
  const segSz = 72 + 80;
  fdv.setUint32(0, 0xfeedfacf, true);
  fdv.setUint32(4, CPU_TYPE_X86_64, true);
  fdv.setUint32(12, 2, true); // MH_EXECUTE
  fdv.setUint32(16, 2, true); // 2 cmds: LC_SEGMENT_64 + LC_FUNCTION_STARTS
  fdv.setUint32(20, segSz + 16, true);
  // LC_SEGMENT_64 (__TEXT @ 0x100000000)
  fdv.setUint32(32, 0x19, true);
  fdv.setUint32(36, segSz, true);
  writeFixedStr(badFs, 40, "__TEXT", 16);
  fdv.setBigUint64(56, 0x100000000n, true);
  fdv.setBigUint64(64, 0x2000n, true);
  fdv.setBigUint64(72, 0n, true);
  fdv.setBigUint64(80, 0x2000n, true);
  fdv.setUint32(92, 5, true);
  fdv.setUint32(96, 1, true);
  writeFixedStr(badFs, 104, "__text", 16);
  writeFixedStr(badFs, 120, "__TEXT", 16);
  fdv.setBigUint64(136, 0x100001000n, true);
  fdv.setBigUint64(144, 4n, true);
  fdv.setUint32(152, 0x1000, true);
  fdv.setUint32(168, 0x80000400, true);
  // LC_FUNCTION_STARTS @ 32 + segSz pointing to ULEB128 delta 0x5000 (-> 0x100005000, outside all sections!)
  const fsCmd = 32 + segSz;
  fdv.setUint32(fsCmd, 0x26, true);
  fdv.setUint32(fsCmd + 4, 16, true);
  fdv.setUint32(fsCmd + 8, 0x1800, true);
  fdv.setUint32(fsCmd + 12, 4, true);
  // ULEB128(0x5000) = [0x80, 0xa0, 0x01, 0x00]
  badFs[0x1800] = 0x80; badFs[0x1801] = 0xa0; badFs[0x1802] = 0x01; badFs[0x1803] = 0x00;
  const parsedBadFs = parseForeignMachO(badFs);
  assert.equal(parsedBadFs.ok, false);
  assert.equal(parsedBadFs.code, "macho-bad-func-starts");

  // 14. Security regression: x86-64 `syscall` (`0f | 05`) straddling file- & VA-contiguous `__TEXT,__text` -> `__TEXT,__stubs`
  //     boundary MUST be caught and refused by verify-macho even with empty allowlist!
  const textStubStraddle = buildSyntheticMachO64({
    cputype: CPU_TYPE_X86_64,
    textSymbols: [{ name: "_end_0f", bytes: [0x90, 0x0f] }],
    stubSymbols: ["_puts"],
    stubStride: 6,
  });
  const tsdv = new DataView(textStubStraddle.buffer);
  // Make __TEXT,__stubs immediately follow __TEXT,__text at BOTH file offset 0x1002 AND VA 0x100001002
  const tsSec2 = 32 + 72 + 80;
  tsdv.setBigUint64(tsSec2 + 32, 0x100001002n, true);
  tsdv.setUint32(tsSec2 + 48, 0x1002, true);
  // Put `05` as first byte of __stubs (completing `0f 05` across text->stubs!) and clear symtab nsyms to 0
  tsdv.setUint32(32 + (72 + 2 * 80) + 12, 0, true);
  textStubStraddle[0x1002] = 0x05;
  textStubStraddle[0x1003] = 0xc3;
  const verTextStub = verifyForeignMachOContainer(textStubStraddle, { allowedSyscalls: [] });
  assert.equal(verTextStub.ok, false);
  assert.equal(verTextStub.code, "macho-syscall-refused");

  // 15. Security regression: canonical stub `jmp qword ptr [rip + disp32]` in S_SYMBOL_STUBS whose pointer
  //     slot is NOT bound to an external symbol (e.g. points to an internal helper address skipping setup)
  //     MUST NOT be exempted and verify-macho MUST refuse!
  const spoofSlotMacho = buildSyntheticMachO64({
    cputype: CPU_TYPE_X86_64,
    textSymbols: [{ name: "_helper", bytes: [0xb8, 0x04, 0x00, 0x00, 0x02, 0x0f, 0x05, 0xc3] }],
    stubSymbols: ["_puts"],
    stubStride: 6,
  });
  // Write canonical `jmp qword ptr [rip + 0x100]` (`ff 25 00 01 00 00`) in __TEXT,__stubs @ 0x2000 (VA 0x100002000),
  // targeting slot VA 0x100002106 (not in any verified S_NON_LAZY_SYMBOL_POINTERS/S_LAZY_SYMBOL_POINTERS external slot!)
  const jmpRip = [0xff, 0x25, 0x00, 0x01, 0x00, 0x00];
  for (let i = 0; i < jmpRip.length; i++) spoofSlotMacho[0x2000 + i] = jmpRip[i]!;
  // Write internal address `_helper + 5` (0x100001005, skipping `mov eax, 0x2000004`!) into the fake slot @ 0x2106
  new DataView(spoofSlotMacho.buffer).setBigUint64(0x2106, 0x100001005n, true);
  assert.equal(verifyForeignMachOContainer(spoofSlotMacho, { allowedSyscalls: ["write"] }).ok, false);

  // 16. Security regression (Finding #1): ARM64 `orr x16, x1, #4; svc #0x80; ret` MUST NOT recover
  //     constant syscall #4 (`write`) because source reg `x1` is non-zero -> verify-macho refuses!
  const orrNonZeroArm64 = buildSyntheticMachO64({
    cputype: CPU_TYPE_ARM64,
    textSymbols: [
      {
        name: "_orr_sneaky",
        bytes: [
          0x30, 0x00, 0x7e, 0xb2, // orr x16, x1, #4 (non-zero source register x1!)
          0x01, 0x10, 0x00, 0xd4, // svc #0x80
          0xc0, 0x03, 0x5f, 0xd6, // ret
        ],
      },
    ],
  });
  const invOrr = buildForeignMachOSyscallInventory(orrNonZeroArm64);
  assert.equal(invOrr.ok, true);
  assert.equal(invOrr.unknown_count, 1);
  assert.equal(verifyForeignMachOContainer(orrNonZeroArm64, { allowedSyscalls: ["write"] }).ok, false);

  // 17. Security regression (Finding #2): x86-64 `mov eax, 0x050f9090; ret` where a direct `jmp` lands
  //     directly on the embedded `0f 05` bytes (+3 inside `_tricky`) MUST NOT be exempted -> refused!
  const midJmpMacho = buildSyntheticMachO64({
    cputype: CPU_TYPE_X86_64,
    textSymbols: [
      { name: "_caller", bytes: [0xeb, 0x04, 0xc3] }, // VA 0x100001000: jmp +4 -> 0x100001006 (mid-insn 0f 05!)
      { name: "_tricky", bytes: [0xb8, 0x90, 0x90, 0x0f, 0x05, 0xc3] }, // VA 0x100001003: +3 = 0x100001006!
    ],
  });
  const verMidJmpMacho = verifyForeignMachOContainer(midJmpMacho, { allowedSyscalls: [] });
  assert.equal(verMidJmpMacho.ok, false);
  assert.equal(verMidJmpMacho.code, "macho-syscall-refused");

  // 18. Security regression (Finding #3): raw `0f 05` hidden in UNSECTIONED executable bytes of `__TEXT`
  //     (file offset 0x800, between load commands and `__TEXT,__text` @ 0x1000) MUST be caught and refused!
  const unsectionedExec = buildSyntheticMachO64({
    cputype: CPU_TYPE_X86_64,
    textSymbols: [{ name: "_clean", bytes: [0x31, 0xc0, 0xc3] }],
  });
  unsectionedExec[0x800] = 0x0f;
  unsectionedExec[0x801] = 0x05;
  const verUnsec = verifyForeignMachOContainer(unsectionedExec, { allowedSyscalls: [] });
  assert.equal(verUnsec.ok, false);
  assert.equal(verUnsec.code, "macho-syscall-refused");

  // 19. Security regression (Finding #4): canonical stub `jmp qword ptr [rip+disp]` pointing to a fake
  //     `S_NON_LAZY_SYMBOL_POINTERS` slot with `LC_DYSYMTAB` `indirectsym` pointing to external `_puts`
  //     and 0 bytes on disk, WITHOUT an actual `LC_DYLD_CHAINED_FIXUPS`/`LC_DYLD_INFO` binding, MUST NOT
  //     be exempted -> verify-macho refuses!
  const fakeGotMacho = buildSyntheticMachO64({
    cputype: CPU_TYPE_X86_64,
    textSymbols: [{ name: "_helper", bytes: [0xb8, 0x04, 0x00, 0x00, 0x02, 0x0f, 0x05, 0xc3] }],
    stubSymbols: ["_puts"],
    stubStride: 6,
  });
  // Place `jmp qword ptr [rip + 0]` (`ff 25 00 00 00 00`) in __TEXT,__stubs @ 0x2000 -> slot 0x100002006
  // (no LC_DYLD_CHAINED_FIXUPS / LC_DYLD_INFO binding exists in synthetic Mach-O, so external_pointer_slots is empty!)
  const jmpStub = [0xff, 0x25, 0x00, 0x00, 0x00, 0x00];
  for (let i = 0; i < jmpStub.length; i++) fakeGotMacho[0x2000 + i] = jmpStub[i]!;
  const parsedFakeGot = parseForeignMachO(fakeGotMacho);
  assert.equal(parsedFakeGot.ok, true);
  assert.equal(parsedFakeGot.macho.external_pointer_slots.length, 0);
  assert.equal(verifyForeignMachOContainer(fakeGotMacho, { allowedSyscalls: ["write"] }).ok, false);

  // 20. Security regression (Finding #6): ARM64 `movn x16, #43; svc #0x80; ret` loads x16 = -44
  //     (Mach trap `task_name_for_pid`, permanently forbidden), NOT +43 (`getegid`)!
  const movnMach = buildSyntheticMachO64({
    cputype: CPU_TYPE_ARM64,
    textSymbols: [
      {
        name: "_mach_task_name",
        bytes: [
          0x70, 0x05, 0x80, 0x92, // movn x16, #43 -> x16 = -44 (task_name_for_pid!)
          0x01, 0x10, 0x00, 0xd4, // svc #0x80
          0xc0, 0x03, 0x5f, 0xd6, // ret
        ],
      },
    ],
  });
  const invMovn = buildForeignMachOSyscallInventory(movnMach);
  assert.equal(invMovn.ok, true);
  assert.equal(invMovn.sites[0]!.raw_syscall_number, -44);
  assert.equal(invMovn.sites[0]!.syscall_name, "task_name_for_pid");
  assert.equal(invMovn.sites[0]!.permanently_forbidden, true);
  assert.equal(verifyForeignMachOContainer(movnMach, { allowedSyscalls: ["getegid"] }).ok, false);

  // 21. Security regression (Finding #2): caller placed in UNSECTIONED RX bytes of `__TEXT` (at 0x800,
  //     before `__TEXT,__text` @ 0x1000) jumping past `_helper`'s `mov eax, 0x2000004` straight onto
  //     `syscall` (@ 0x100001005) MUST be discovered and force `_helper`'s syscall to `unknown` -> refused!
  const unsecCaller = buildSyntheticMachO64({
    cputype: CPU_TYPE_X86_64,
    textSymbols: [{ name: "_helper", bytes: [0xb8, 0x04, 0x00, 0x00, 0x02, 0x0f, 0x05, 0xc3] }],
  });
  // At file offset 0x800 (VA 0x100000800), place `jmp rel32` (e9 00 08 00 00 -> 0x100000805 + 0x800 = 0x100001005!)
  unsecCaller[0x800] = 0xe9;
  unsecCaller[0x801] = 0x00;
  unsecCaller[0x802] = 0x08;
  unsecCaller[0x803] = 0x00;
  unsecCaller[0x804] = 0x00;
  const invUnsecCaller = buildForeignMachOSyscallInventory(unsecCaller);
  assert.equal(invUnsecCaller.ok, true);
  assert.equal(invUnsecCaller.unknown_count, 1);
  assert.equal(verifyForeignMachOContainer(unsecCaller, { allowedSyscalls: ["write"] }).ok, false);

  // 22. Security regression (Finding #3): indirect call (`call rax` = `ff d0`) OR undecodable executable
  //     data section inside `__TEXT` MUST disable embedded-opcode `0f 05` exemption -> refused!
  const indirectCallEmb = buildSyntheticMachO64({
    cputype: CPU_TYPE_X86_64,
    textSymbols: [
      { name: "_ind_call", bytes: [0xff, 0xd0, 0xc3] }, // call rax; ret
      { name: "_emb_const", bytes: [0xb8, 0x90, 0x90, 0x0f, 0x05, 0xc3] },
    ],
  });
  assert.equal(verifyForeignMachOContainer(indirectCallEmb, { allowedSyscalls: [] }).ok, false);

  // Undecodable executable data section (__TEXT,__const) alongside embedded `0f 05` in __text:
  const undecDataEmb = buildSyntheticMachO64({
    cputype: CPU_TYPE_X86_64,
    textSymbols: [{ name: "_emb_const", bytes: [0xb8, 0x90, 0x90, 0x0f, 0x05, 0xc3] }],
    stubSymbols: ["_puts"],
    stubStride: 8,
  });
  // Convert section 2 to non-instruction data section (S_REGULAR, flags=0) with undecodable bytes (`0f 0b ...`)
  new DataView(undecDataEmb.buffer).setUint32(32 + 72 + 80 + 64, 0, true);
  undecDataEmb[0x2000] = 0x0f;
  undecDataEmb[0x2001] = 0x0b; // ud2 (fails decode!)
  assert.equal(verifyForeignMachOContainer(undecDataEmb, { allowedSyscalls: [] }).ok, false);

  // 23. Security regression (Findings #1, #4, #5): LC_DYLD_CHAINED_FIXUPS self-import (`lib_ordinal = 0`)
  //     MUST NOT validate a stub pointer slot, and giant all-empty page tables / classic dyld bind loops
  //     MUST stay strictly work-bounded (< 200ms)!
  const selfImportMacho = new Uint8Array(0x4000);
  const sidv = new DataView(selfImportMacho.buffer);
  // Header: 3 load cmds: LC_SEGMENT_64(__TEXT, 1 sec), LC_SEGMENT_64(__DATA_CONST, 1 GOT sec),
  // LC_DYLD_CHAINED_FIXUPS (with lib_ordinal = 0 SELF!) + LC_LOAD_DYLIB + LC_SYMTAB + LC_DYSYMTAB
  const seg1Sz = 72 + 80;
  const seg2Sz = 72 + 80;
  const dylibSz = 56;
  const cfSz = 16;
  const symCmdSz = 24;
  const dysymCmdSz = 80;
  const totalCmdSz = seg1Sz + seg2Sz + dylibSz + cfSz + symCmdSz + dysymCmdSz;
  sidv.setUint32(0, 0xfeedfacf, true);
  sidv.setUint32(4, CPU_TYPE_X86_64, true);
  sidv.setUint32(12, 2, true);
  sidv.setUint32(16, 6, true);
  sidv.setUint32(20, totalCmdSz, true);
  let co = 32;
  // Seg 1: __TEXT
  sidv.setUint32(co, 0x19, true); sidv.setUint32(co + 4, seg1Sz, true);
  writeFixedStr(selfImportMacho, co + 8, "__TEXT", 16);
  sidv.setBigUint64(co + 24, 0x100000000n, true); sidv.setBigUint64(co + 32, 0x2000n, true);
  sidv.setBigUint64(co + 40, 0n, true); sidv.setBigUint64(co + 48, 0x2000n, true);
  sidv.setUint32(co + 56, 5, true); sidv.setUint32(co + 60, 5, true); sidv.setUint32(co + 64, 1, true);
  writeFixedStr(selfImportMacho, co + 72, "__text", 16); writeFixedStr(selfImportMacho, co + 88, "__TEXT", 16);
  sidv.setBigUint64(co + 104, 0x100001000n, true); sidv.setBigUint64(co + 112, 4n, true);
  sidv.setUint32(co + 120, 0x1000, true); sidv.setUint32(co + 136, 0x80000400, true);
  co += seg1Sz;
  // Seg 2: __DATA_CONST with SG_READ_ONLY (0x10) and S_NON_LAZY_SYMBOL_POINTERS (0x6) @ 0x2000 (VA 0x100002000)
  sidv.setUint32(co, 0x19, true); sidv.setUint32(co + 4, seg2Sz, true);
  writeFixedStr(selfImportMacho, co + 8, "__DATA_CONST", 16);
  sidv.setBigUint64(co + 24, 0x100002000n, true); sidv.setBigUint64(co + 32, 0x1000n, true);
  sidv.setBigUint64(co + 40, 0x2000n, true); sidv.setBigUint64(co + 48, 0x1000n, true);
  sidv.setUint32(co + 56, 3, true); sidv.setUint32(co + 60, 3, true); sidv.setUint32(co + 64, 1, true);
  sidv.setUint32(co + 68, 0x10, true); // SG_READ_ONLY!
  writeFixedStr(selfImportMacho, co + 72, "__got", 16); writeFixedStr(selfImportMacho, co + 88, "__DATA_CONST", 16);
  sidv.setBigUint64(co + 104, 0x100002000n, true); sidv.setBigUint64(co + 112, 8n, true);
  sidv.setUint32(co + 120, 0x2000, true); sidv.setUint32(co + 136, 0x06, true); // S_NON_LAZY_SYMBOL_POINTERS
  co += seg2Sz;
  // LC_LOAD_DYLIB (1 dylib)
  sidv.setUint32(co, 0x0c, true); sidv.setUint32(co + 4, dylibSz, true);
  sidv.setUint32(co + 8, 24, true);
  writeFixedStr(selfImportMacho, co + 24, "/usr/lib/libSystem.B.dylib", 32);
  co += dylibSz;
  // LC_DYLD_CHAINED_FIXUPS @ 0x3000 (size 0x200)
  sidv.setUint32(co, 0x80000034, true); sidv.setUint32(co + 4, cfSz, true);
  sidv.setUint32(co + 8, 0x3000, true); sidv.setUint32(co + 12, 0x200, true);
  co += cfSz;
  // LC_SYMTAB (1 undefined external symbol @ 0x3400, strtab @ 0x3500)
  sidv.setUint32(co, 0x02, true); sidv.setUint32(co + 4, symCmdSz, true);
  sidv.setUint32(co + 8, 0x3400, true); sidv.setUint32(co + 12, 1, true);
  sidv.setUint32(co + 16, 0x3500, true); sidv.setUint32(co + 20, 16, true);
  co += symCmdSz;
  // LC_DYSYMTAB (1 indirectsym @ 0x3600 pointing to sym 0)
  sidv.setUint32(co, 0x0b, true); sidv.setUint32(co + 4, dysymCmdSz, true);
  sidv.setUint32(co + 56, 0x3600, true); sidv.setUint32(co + 60, 1, true);
  // Populate sym 0 (`_self`, N_UNDF | N_EXT) and indirectsym[0] = 0
  sidv.setUint32(0x3400, 1, true);
  selfImportMacho[0x3404] = 0x01; // N_EXT | N_UNDF
  writeFixedStr(selfImportMacho, 0x3501, "_self", 6);
  sidv.setUint32(0x3600, 0, true);
  // Populate GOT slot @ 0x2000 with bind=1 (hi = 0x80000000, ordinal = 0)
  sidv.setUint32(0x2000, 0, true);
  sidv.setUint32(0x2004, 0x80000000, true);
  // Populate LC_DYLD_CHAINED_FIXUPS @ 0x3000: starts_off=32, imports_off=96, symbols_off=104, imports_count=1, imports_fmt=1
  sidv.setUint32(0x3004, 32, true);
  sidv.setUint32(0x3008, 96, true);
  sidv.setUint32(0x300c, 104, true); // symbols_off
  sidv.setUint32(0x3010, 1, true);
  sidv.setUint32(0x3014, 1, true);
  // starts @ 0x3020: seg_count=2, seg[0]=0, seg[1]=16 -> base=0x3030
  sidv.setUint32(0x3020, 2, true);
  sidv.setUint32(0x3028, 16, true);
  sidv.setUint16(0x3030 + 4, 4096, true); // page_size
  sidv.setUint16(0x3030 + 6, 6, true); // DYLD_CHAINED_PTR_64_OFFSET
  sidv.setBigUint64(0x3030 + 8, 0x2000n, true); // segment_offset
  sidv.setUint16(0x3030 + 20, 1, true); // page_count=1
  sidv.setUint16(0x3030 + 22, 0, true); // page_start[0]=0
  // Symbols pool @ 0x3068: `\0_self\0` (name_offset = 1 -> `_self` matching symtab!)
  writeFixedStr(selfImportMacho, 0x3069, "_self", 6);
  // Import entry 0 @ 0x3060: lib_ordinal = 0 (BIND_SPECIAL_DYLIB_SELF!), name_offset = 1 -> MUST BE REJECTED!
  sidv.setUint32(0x3060, 0x00000200, true); // lib_ordinal=0!
  const parsedSelfImp = parseForeignMachO(selfImportMacho);
  assert.equal(parsedSelfImp.ok, true);
  assert.equal(parsedSelfImp.macho.external_pointer_slots.length, 0);
  // Now flip lib_ordinal to 1 (real external dylib #1, name_offset = 1 -> "_self" matching symtab) -> accepted!
  sidv.setUint32(0x3060, 0x00000201, true);
  const parsedExtImp = parseForeignMachO(selfImportMacho);
  assert.equal(parsedExtImp.ok, true);
  assert.deepEqual(parsedExtImp.macho.external_pointer_slots, [0x100002000]);

  // Finding #4 DoS test: 128 segment entries pointing to an all-0xffff page table MUST stay work-bounded (< 200ms)!
  const emptyPgBuf = new Uint8Array(0x4000);
  emptyPgBuf.set(selfImportMacho);
  const epdv = new DataView(emptyPgBuf.buffer);
  epdv.setUint32(32 + seg1Sz + seg2Sz + dylibSz + 12, 0x1000, true); // cf datasize = 0x1000
  epdv.setUint32(0x3020, 128, true); // 128 seg entries all reusing segInfoRel = 0x220!
  for (let s = 0; s < 128; s++) epdv.setUint32(0x3024 + s * 4, 0x220, true);
  const pgBase = 0x3020 + 0x220;
  epdv.setUint16(pgBase + 4, 4096, true);
  epdv.setUint16(pgBase + 6, 6, true);
  epdv.setBigUint64(pgBase + 8, 0x2000n, true);
  epdv.setUint16(pgBase + 20, 1000, true); // 1000 empty pages * 128 segs = 128,000 -> capped at 65536!
  for (let p = 0; p < 1000; p++) epdv.setUint16(pgBase + 22 + p * 2, 0xffff, true);
  const tPg = Date.now();
  const resPg = parseForeignMachO(emptyPgBuf);
  assert.equal(resPg.ok, false);
  assert.equal(resPg.code, "macho-bind-truncated");
  assert.equal(Date.now() - tPg < 500, true);

  // Finding #5 DoS test: LC_DYLD_INFO_ONLY with DO_BIND_ULEB_TIMES_SKIPPING_ULEB (0xc0, count=0x40000)
  // MUST fail closed (`macho-bind-truncated`) rather than silently truncating (< 500ms)!
  const dyldDosBuf = new Uint8Array(0x4000);
  dyldDosBuf.set(selfImportMacho);
  const dddv = new DataView(dyldDosBuf.buffer);
  // Replace LC_DYLD_CHAINED_FIXUPS (cmd #4 @ 32+seg1Sz+seg2Sz+dylibSz, size 16) -> make a clean 48-byte LC_DYLD_INFO_ONLY
  // by shifting totalCmdSz and writing LC_DYLD_INFO_ONLY cleanly at a fresh buffer
  const dyldInfoCmd = new Uint8Array(0x4000);
  const didv = new DataView(dyldInfoCmd.buffer);
  const diTotal = seg1Sz + seg2Sz + dylibSz + 48;
  didv.setUint32(0, 0xfeedfacf, true);
  didv.setUint32(4, CPU_TYPE_X86_64, true);
  didv.setUint32(12, 2, true);
  didv.setUint32(16, 4, true);
  didv.setUint32(20, diTotal, true);
  dyldInfoCmd.set(selfImportMacho.subarray(32, 32 + seg1Sz + seg2Sz + dylibSz), 32);
  const diOff = 32 + seg1Sz + seg2Sz + dylibSz;
  didv.setUint32(diOff, 0x80000022, true); // LC_DYLD_INFO_ONLY
  didv.setUint32(diOff + 4, 48, true);
  didv.setUint32(diOff + 16, 0x3000, true); // bind_off
  didv.setUint32(diOff + 20, 64, true); // bind_size
  // Write bind stream: SET_DYLIB_ORDINAL_IMM(1)=0x11, SET_SEGMENT_AND_OFFSET(seg=1, off=0)=0x71 0x00,
  // repeated 0xc0 (DO_BIND_ULEB_TIMES_SKIPPING_ULEB) count=0x40000 (ULEB: 80 80 10), skip=0 (0x00)
  let bp = 0x3000;
  dyldInfoCmd[bp++] = 0x11;
  dyldInfoCmd[bp++] = 0x71; dyldInfoCmd[bp++] = 0x00;
  for (let k = 0; k < 10; k++) {
    dyldInfoCmd[bp++] = 0xc0;
    dyldInfoCmd[bp++] = 0x80; dyldInfoCmd[bp++] = 0x80; dyldInfoCmd[bp++] = 0x10;
    dyldInfoCmd[bp++] = 0x00;
  }
  const tDi = Date.now();
  const resDi = parseForeignMachO(dyldInfoCmd);
  assert.equal(resDi.ok, false);
  assert.equal(resDi.code, "macho-bind-truncated");
  assert.equal(Date.now() - tDi < 500, true);

  // 24. Security regression (Finding #1): direct branch landing MID-INSTRUCTION inside an intervening
  //     instruction (`cmp eax, 0x90909090` at `_helper+5..+10`) skips decoy `mov eax, 0x2000004` and
  //     executes `90 90 90 90; syscall` with caller's forbidden rax -> MUST mark syscall `unknown` & refuse!
  const midSkipMacho = buildSyntheticMachO64({
    cputype: CPU_TYPE_X86_64,
    textSymbols: [
      { name: "_caller_mid", bytes: [0xeb, 0x07, 0xc3] }, // VA 0x100001000: jmp +7 -> 0x100001009 (_helper + 6!)
      {
        name: "_helper", // VA 0x100001003
        bytes: [
          0xb8, 0x04, 0x00, 0x00, 0x02, // +0..+5: mov eax, 0x2000004 (write)
          0x3d, 0x90, 0x90, 0x90, 0x90, // +5..+10: cmp eax, 0x90909090 (+6 = 0x100001009 is 4 NOPs!)
          0x0f, 0x05, 0xc3,             // +10..+13: syscall; ret
        ],
      },
    ],
  });
  const invMidSkip = buildForeignMachOSyscallInventory(midSkipMacho);
  assert.equal(invMidSkip.ok, true);
  assert.equal(invMidSkip.unknown_count, 1);
  assert.equal(verifyForeignMachOContainer(midSkipMacho, { allowedSyscalls: ["write"] }).ok, false);

  // 25. Security regression (Finding #2, ARM64): caller in unsectioned RX bytes of `__TEXT` (@ 0x800)
  //     branching past `_helper`'s `movz x16, #4` straight to `svc #0x80` (@ 0x100001004) -> refused!
  const unsecArmCaller = buildSyntheticMachO64({
    cputype: CPU_TYPE_ARM64,
    textSymbols: [
      {
        name: "_helper",
        bytes: [
          0x90, 0x00, 0x80, 0xd2, // 0x100001000: movz x16, #4 (write)
          0x01, 0x10, 0x00, 0xd4, // 0x100001004: svc #0x80
          0xc0, 0x03, 0x5f, 0xd6, // 0x100001008: ret
        ],
      },
    ],
  });
  // At 0x800 (VA 0x100000800), place ARM64 `b +0x804` (imm26 = 0x804 / 4 = 0x201 -> 0x14000201) -> 0x100001004!
  new DataView(unsecArmCaller.buffer).setUint32(0x800, 0x14000201, true);
  const invUnsecArm = buildForeignMachOSyscallInventory(unsecArmCaller);
  assert.equal(invUnsecArm.ok, true);
  assert.equal(invUnsecArm.unknown_count, 1);
  assert.equal(verifyForeignMachOContainer(unsecArmCaller, { allowedSyscalls: ["write"] }).ok, false);

  // 26. Security regression (Finding #3): 128 executable LC_SEGMENT_64 segments all aliasing a 512 KiB
  //     zero tail MUST deduplicate raw pre-scan work and complete quickly (< 500ms)!
  const aliasSegCount = 128;
  const aliasTailSz = 512 * 1024;
  const aliasSegHdrSz = 32 + aliasSegCount * 72;
  const aliasSegBuf = new Uint8Array(0x4000 + aliasTailSz);
  const asdv = new DataView(aliasSegBuf.buffer);
  asdv.setUint32(0, 0xfeedfacf, true);
  asdv.setUint32(4, CPU_TYPE_X86_64, true);
  asdv.setUint32(12, 2, true);
  asdv.setUint32(16, aliasSegCount, true);
  asdv.setUint32(20, aliasSegCount * 72, true);
  for (let s = 0; s < aliasSegCount; s++) {
    const so = 32 + s * 72;
    asdv.setUint32(so, 0x19, true); // LC_SEGMENT_64
    asdv.setUint32(so + 4, 72, true);
    writeFixedStr(aliasSegBuf, so + 8, `__RX${String(s)}`, 16);
    asdv.setBigUint64(so + 24, BigInt(0x100000000 + s * 0x100000), true);
    asdv.setBigUint64(so + 32, BigInt(aliasTailSz), true);
    asdv.setBigUint64(so + 40, 0x4000n, true); // ALL 128 segments alias fileoff 0x4000!
    asdv.setBigUint64(so + 48, BigInt(aliasTailSz), true);
    asdv.setUint32(so + 56, 5, true);
    asdv.setUint32(so + 60, 5, true);
  }
  const tAs = Date.now();
  const invAs = buildForeignMachOSyscallInventory(aliasSegBuf);
  const asMs = Date.now() - tAs;
  assert.equal(invAs.ok, false);
  assert.equal(invAs.code, "macho-overlapping-exec-segments");
  assert.equal(asMs < 500, true, `aliased segment check took too long: ${String(asMs)}ms`);
  assert.equal(aliasSegHdrSz > 0, true);

  // 27. Security regression (Finding #1): LC_DYLD_CHAINED_FIXUPS binding forbidden `_fork` when
  //     LC_SYMTAB is stripped (0 symbols) MUST be caught by denylist; AND symtab `_self` vs dyld
  //     bind `_fork` mismatch MUST fail closed (`macho-bind-name-mismatch`)!
  const mismatchMacho = new Uint8Array(selfImportMacho);
  // Overwrite symbols pool @ 0x3069 with `_fork\0` while symtab still claims `_self`!
  writeFixedStr(mismatchMacho, 0x3069, "_fork", 6);
  const parsedMismatch = parseForeignMachO(mismatchMacho);
  assert.equal(parsedMismatch.ok, false);
  assert.equal(parsedMismatch.code, "macho-bind-name-mismatch");
  // Now strip LC_SYMTAB nsyms=0 so `_fork` ONLY exists in LC_DYLD_CHAINED_FIXUPS imports!
  const strippedFork = new Uint8Array(mismatchMacho);
  new DataView(strippedFork.buffer).setUint32(32 + seg1Sz + seg2Sz + dylibSz + cfSz + 12, 0, true);
  const verStrippedFork = verifyForeignMachOContainer(strippedFork, { allowedSyscalls: ["write"] });
  assert.equal(verStrippedFork.ok, false);

  // 28. Security regression (Finding #2): `push rax; ret` ROP gadget can jump past `_helper`'s
  //     `mov eax, 0x2000004` straight onto `syscall` -> unverified `ret` stack discipline MUST
  //     mark syscall `unknown` and verify-macho refuses fail-closed!
  const ropRetMacho = buildSyntheticMachO64({
    cputype: CPU_TYPE_X86_64,
    textSymbols: [
      { name: "_rop_gadget", bytes: [0x50, 0xc3] }, // push rax; ret (crafts arbitrary return target!)
      { name: "_helper", bytes: [0xb8, 0x04, 0x00, 0x00, 0x02, 0x0f, 0x05, 0xc3] },
    ],
  });
  const invRop = buildForeignMachOSyscallInventory(ropRetMacho);
  assert.equal(invRop.ok, true);
  assert.equal(invRop.unknown_count, 1);
  assert.equal(verifyForeignMachOContainer(ropRetMacho, { allowedSyscalls: ["write"] }).ok, false);

  // 29. Security regression (Finding #3): two executable segments aliasing the SAME unsectioned file
  //     bytes at different VAs (`__RX0` @ 0x100000000, `__RX1` @ 0x100004000) where `__RX1`'s relative
  //     `jmp` at 0x100004800 lands on `_helper`'s `syscall` at 0x100005005 MUST NOT be deduped away!
  const dualVaMacho = new Uint8Array(0x3000);
  const dvdv = new DataView(dualVaMacho.buffer);
  const s1Sz = 72 + 80; // __TEXT @ VA 0x100005000..0x100006000 (file 0x1000..0x2000) with __text
  const s2Sz = 72;      // __RX0 @ VA 0x100000000 (file 0x0..0x1000)
  const s3Sz = 72;      // __RX1 @ VA 0x100004000 (SAME file 0x0..0x1000!)
  const symSz = 24;
  dvdv.setUint32(0, 0xfeedfacf, true);
  dvdv.setUint32(4, CPU_TYPE_X86_64, true);
  dvdv.setUint32(12, 2, true);
  dvdv.setUint32(16, 4, true);
  dvdv.setUint32(20, s1Sz + s2Sz + s3Sz + symSz, true);
  let dc = 32;
  // Seg __TEXT (file 0x1000..0x2000 -> VA 0x100005000) with __text @ 0x1000 (VA 0x100005000, size 8)
  dvdv.setUint32(dc, 0x19, true); dvdv.setUint32(dc + 4, s1Sz, true);
  writeFixedStr(dualVaMacho, dc + 8, "__TEXT", 16);
  dvdv.setBigUint64(dc + 24, 0x100005000n, true); dvdv.setBigUint64(dc + 32, 0x1000n, true);
  dvdv.setBigUint64(dc + 40, 0x1000n, true); dvdv.setBigUint64(dc + 48, 0x1000n, true);
  dvdv.setUint32(dc + 56, 5, true); dvdv.setUint32(dc + 60, 5, true); dvdv.setUint32(dc + 64, 1, true);
  writeFixedStr(dualVaMacho, dc + 72, "__text", 16); writeFixedStr(dualVaMacho, dc + 88, "__TEXT", 16);
  dvdv.setBigUint64(dc + 104, 0x100005000n, true); dvdv.setBigUint64(dc + 112, 8n, true);
  dvdv.setUint32(dc + 120, 0x1000, true); dvdv.setUint32(dc + 136, 0x80000400, true);
  dc += s1Sz;
  // Seg __RX0 (file 0x800..0x900 -> VA 0x100000800)
  dvdv.setUint32(dc, 0x19, true); dvdv.setUint32(dc + 4, s2Sz, true);
  writeFixedStr(dualVaMacho, dc + 8, "__RX0", 16);
  dvdv.setBigUint64(dc + 24, 0x100000800n, true); dvdv.setBigUint64(dc + 32, 0x100n, true);
  dvdv.setBigUint64(dc + 40, 0x800n, true); dvdv.setBigUint64(dc + 48, 0x100n, true);
  dvdv.setUint32(dc + 56, 5, true); dvdv.setUint32(dc + 60, 5, true);
  dc += s2Sz;
  // Seg __RX1 (SAME file 0x800..0x900 -> VA 0x100004800!)
  dvdv.setUint32(dc, 0x19, true); dvdv.setUint32(dc + 4, s3Sz, true);
  writeFixedStr(dualVaMacho, dc + 8, "__RX1", 16);
  dvdv.setBigUint64(dc + 24, 0x100004800n, true); dvdv.setBigUint64(dc + 32, 0x100n, true);
  dvdv.setBigUint64(dc + 40, 0x800n, true); dvdv.setBigUint64(dc + 48, 0x100n, true);
  dvdv.setUint32(dc + 56, 5, true); dvdv.setUint32(dc + 60, 5, true);
  dc += s3Sz;
  // LC_SYMTAB (1 symbol `_helper` @ 0x100005000)
  dvdv.setUint32(dc, 0x02, true); dvdv.setUint32(dc + 4, symSz, true);
  dvdv.setUint32(dc + 8, 0x2000, true); dvdv.setUint32(dc + 12, 1, true);
  dvdv.setUint32(dc + 16, 0x2100, true); dvdv.setUint32(dc + 20, 16, true);
  dvdv.setUint32(0x2000, 1, true); dualVaMacho[0x2004] = 0x0f; dualVaMacho[0x2005] = 1;
  dvdv.setBigUint64(0x2008, 0x100005000n, true);
  writeFixedStr(dualVaMacho, 0x2101, "_helper", 8);
  // `_helper` @ file 0x1000 (VA 0x100005000): `mov eax, 0x2000004; syscall; ret`
  const hBytes = [0xb8, 0x04, 0x00, 0x00, 0x02, 0x0f, 0x05, 0xc3];
  for (let i = 0; i < hBytes.length; i++) dualVaMacho[0x1000 + i] = hBytes[i]!;
  // File 0x800: `jmp +0x800` (`e9 00 08 00 00`):
  //   from __RX0 (0x100000800) -> 0x100001005 (harmless)
  //   from __RX1 (0x100004800) -> 0x100005005 (lands right on `_helper`'s `syscall`!)
  dualVaMacho[0x800] = 0xe9; dualVaMacho[0x801] = 0x00; dualVaMacho[0x802] = 0x08; dualVaMacho[0x803] = 0x00; dualVaMacho[0x804] = 0x00;
  const invDualVa = buildForeignMachOSyscallInventory(dualVaMacho);
  assert.equal(invDualVa.ok, false);
  assert.equal(invDualVa.code, "macho-overlapping-exec-segments");
  assert.equal(verifyForeignMachOContainer(dualVaMacho, { allowedSyscalls: ["write"] }).ok, false);

  // 30. Security regression (Finding #4): narrow 8-bit/16-bit writes to AL/AX (`mov eax, 0x200003b;
  //     mov al, 0x04; syscall` or `add al, ...`) MUST fail closed as `unknown` instead of misclassifying
  //     a narrow partial-register write as full 32-bit RAX!
  const narrowRaxMacho = buildSyntheticMachO64({
    cputype: CPU_TYPE_X86_64,
    textSymbols: [
      {
        name: "_narrow_al",
        bytes: [
          0xb8, 0x00, 0x00, 0x00, 0x02, // mov eax, 0x2000000
          0xb0, 0x04,                   // mov al, 4 (8-bit narrow write!)
          0x0f, 0x05, 0xc3,             // syscall; ret
        ],
      },
    ],
  });
  const invNarrow = buildForeignMachOSyscallInventory(narrowRaxMacho);
  assert.equal(invNarrow.ok, true);
  assert.equal(invNarrow.unknown_count, 1);
  assert.equal(verifyForeignMachOContainer(narrowRaxMacho, { allowedSyscalls: ["write"] }).ok, false);

  // 31. Security regression (Finding #5): pointer section with huge declared `size = 0x7fffffff`
  //     and small `nindirectsyms = 1` MUST clamp before looping & respect global budget (< 200ms)!
  const hugePtrMacho = new Uint8Array(selfImportMacho);
  // Set __got section size (in Seg 2 @ 32 + seg1Sz + 112) to 0x7fffffff!
  new DataView(hugePtrMacho.buffer).setBigUint64(32 + seg1Sz + 112, 0x7fffffffn, true);
  const tHugePtr = Date.now();
  const parsedHugePtr = parseForeignMachO(hugePtrMacho);
  const hugePtrMs = Date.now() - tHugePtr;
  assert.equal(hugePtrMs < 500, true, `huge pointer section took too long: ${String(hugePtrMs)}ms`);
  assert.equal(typeof parsedHugePtr.ok, "boolean");

  // 32. Security regression (Finding #1): forged return (`push rax; ret`) alongside embedded `0f 05`
  //     inside `mov eax, 0x050f9090; ret` MUST disable ALL embedded-opcode exemptions whole-image -> refused!
  const forgedRetEmb = buildSyntheticMachO64({
    cputype: CPU_TYPE_X86_64,
    textSymbols: [
      { name: "_forged_ret", bytes: [0x50, 0xc3] }, // push rax; ret
      { name: "_emb_holder", bytes: [0xb8, 0x90, 0x90, 0x0f, 0x05, 0xc3] },
    ],
  });
  const verForgedRetEmb = verifyForeignMachOContainer(forgedRetEmb, { allowedSyscalls: [] });
  assert.equal(verForgedRetEmb.ok, false);
  assert.equal(verForgedRetEmb.code, "macho-syscall-refused");

  // 33. Security regression (Finding #2): splitting `push rax` and `ret` across two adjacent symbols
  //     (`_push_only` falls through into `_ret_only`) MUST trigger whole-image unverified-return guard
  //     and force `_helper`'s syscall to `unknown` -> verify-macho refuses fail-closed!
  const splitRetMacho = buildSyntheticMachO64({
    cputype: CPU_TYPE_X86_64,
    textSymbols: [
      { name: "_push_only", bytes: [0x50] }, // push rax (falls through!)
      { name: "_ret_only", bytes: [0xc3] },  // ret (in separate symbol!)
      { name: "_helper", bytes: [0xb8, 0x04, 0x00, 0x00, 0x02, 0x0f, 0x05, 0xc3] },
    ],
  });
  const invSplitRet = buildForeignMachOSyscallInventory(splitRetMacho);
  assert.equal(invSplitRet.ok, true);
  assert.equal(invSplitRet.unknown_count, 1);
  assert.equal(verifyForeignMachOContainer(splitRetMacho, { allowedSyscalls: ["write"] }).ok, false);

  // 34. Security regression (ARM64 `ret x9`, `retaa`, `blr x9`, `braaz x9`): RET through any register
  //     other than x30 (`ret x9` = 0xd65f0120), PAC return (`retaa` = 0xd65f0bff), indirect call
  //     (`blr x9` = 0xd63f0120), and PAC branch (`braaz x9` = 0xd61f093f) MUST all be treated as
  //     unverified indirect control flow -> `_helper`'s syscall becomes `unknown` and verify-macho refuses!
  const armHelperBytes = [
    0x90, 0x00, 0x80, 0xd2, // movz x16, #4 (write)
    0x01, 0x10, 0x00, 0xd4, // svc #0x80
    0xc0, 0x03, 0x5f, 0xd6, // ret (x30)
  ];
  for (const [label, gadgetWord] of [
    ["ret_x9", 0xd65f0120],
    ["retaa", 0xd65f0bff],
    ["retab", 0xd65f0fff],
    ["blr_x9", 0xd63f0120],
    ["braaz_x9", 0xd61f093f],
  ] as const) {
    const gadgetBytes = [
      gadgetWord & 0xff,
      (gadgetWord >>> 8) & 0xff,
      (gadgetWord >>> 16) & 0xff,
      (gadgetWord >>> 24) & 0xff,
    ];
    const armIndirect = buildSyntheticMachO64({
      cputype: CPU_TYPE_ARM64,
      textSymbols: [
        { name: `_${label}`, bytes: gadgetBytes },
        { name: "_helper", bytes: armHelperBytes },
      ],
    });
    const invArmInd = buildForeignMachOSyscallInventory(armIndirect);
    assert.equal(invArmInd.ok, true, label);
    assert.equal(invArmInd.unknown_count, 1, `${label} must mark helper syscall unknown`);
    assert.equal(
      verifyForeignMachOContainer(armIndirect, { allowedSyscalls: ["write"] }).ok,
      false,
      `${label} must be refused by verify-macho`,
    );
  }

  // 35. Security regression (Finding #1): generic `_syscall` dispatcher AND any unmodeled external
  //     import MUST be refused fail-closed by verify-macho even with an empty or allowlisted policy!
  const genericSyscallImp = buildSyntheticMachO64({
    cputype: CPU_TYPE_X86_64,
    textSymbols: [{ name: "_clean", bytes: [0x31, 0xc0, 0xc3] }],
    stubSymbols: ["_syscall"],
    stubStride: 6,
  });
  const verGenSyscall = verifyForeignMachOContainer(genericSyscallImp, { allowedSyscalls: [] });
  assert.equal(verGenSyscall.ok, false);
  assert.equal(verGenSyscall.code, "macho-syscall-refused");

  const unmodeledImp = buildSyntheticMachO64({
    cputype: CPU_TYPE_X86_64,
    textSymbols: [{ name: "_clean", bytes: [0x31, 0xc0, 0xc3] }],
    stubSymbols: ["_mystery_vendor_fn"],
    stubStride: 6,
  });
  const verUnmodeled = verifyForeignMachOContainer(unmodeledImp, { allowedSyscalls: [] });
  assert.equal(verUnmodeled.ok, false);
  assert.equal(verUnmodeled.code, "macho-syscall-refused");

  // 36. Security regression (Finding #2): branch placed inside the executable-mapped Mach-O header /
  //     load-command prefix [0, cmds_end) (e.g. inside segment name padding bytes) jumping past
  //     `_helper`'s allowlisted constant setup straight onto `syscall`/`svc` MUST be discovered and refused!
  const hdrJmpX64 = buildSyntheticMachO64({
    cputype: CPU_TYPE_X86_64,
    textSymbols: [{ name: "_helper", bytes: [0xb8, 0x04, 0x00, 0x00, 0x02, 0x0f, 0x05, 0xc3] }],
  });
  // Place `e9 <rel32>` at offset 48 (inside __TEXT segment name padding bytes [40..56], well inside [0, cmds_end)!):
  //   VA = 0x100000000 + 48 = 0x100000030; target = 0x100001005 (`syscall`!) -> rel32 = 0x1005 - (48 + 5) = 0xfd0!
  hdrJmpX64[48] = 0xe9;
  new DataView(hdrJmpX64.buffer).setInt32(49, 0x1005 - 53, true);
  const invHdrX64 = buildForeignMachOSyscallInventory(hdrJmpX64);
  assert.equal(invHdrX64.ok, true);
  assert.equal(invHdrX64.unknown_count, 1);
  assert.equal(verifyForeignMachOContainer(hdrJmpX64, { allowedSyscalls: ["write"] }).ok, false);

  const hdrBranchArm64 = buildSyntheticMachO64({
    cputype: CPU_TYPE_ARM64,
    textSymbols: [{ name: "_helper", bytes: armHelperBytes }],
  });
  // Place ARM64 `b` at 4-byte-aligned offset 48 (inside __TEXT segname padding [40..56]):
  //   target = 0x100001004 (`svc #0x80`!) -> imm26 = (0x1004 - 48) / 4 = 0x3f5 -> 0x140003f5!
  new DataView(hdrBranchArm64.buffer).setUint32(48, 0x140003f5, true);
  const invHdrArm64 = buildForeignMachOSyscallInventory(hdrBranchArm64);
  assert.equal(invHdrArm64.ok, true);
  assert.equal(invHdrArm64.unknown_count, 1);
  assert.equal(verifyForeignMachOContainer(hdrBranchArm64, { allowedSyscalls: ["write"] }).ok, false);

  // 37. Security regression (Finding #1): x86-64 LOOP/LOOPE/LOOPNE/JRCXZ (E0..E3) rel8 branch placed
  //     in executable Mach-O header bytes jumping straight onto `_helper`'s `syscall` MUST be caught!
  const hdrJrcxz = new Uint8Array(0x1000);
  const hjdv = new DataView(hdrJrcxz.buffer);
  const hjSegSz = 72 + 80;
  const hjSymSz = 24;
  // Place __text right after load commands at offset 0x100 (VA 0x100000100), so `jrcxz` (E3 rel8)
  // placed at offset 0xc0 inside header/load-command space reaches `_helper+5` (0x100000105, rel8 = 0x43)!
  hjdv.setUint32(0, 0xfeedfacf, true);
  hjdv.setUint32(4, CPU_TYPE_X86_64, true);
  hjdv.setUint32(12, 2, true);
  hjdv.setUint32(16, 2, true);
  hjdv.setUint32(20, hjSegSz + hjSymSz + 40, true); // cmds_end = 32 + 152 + 24 + 40 = 248 (0xf8)
  hjdv.setUint32(32, 0x19, true); hjdv.setUint32(36, hjSegSz, true);
  writeFixedStr(hdrJrcxz, 40, "__TEXT", 16);
  hjdv.setBigUint64(56, 0x100000000n, true); hjdv.setBigUint64(64, 0x1000n, true);
  hjdv.setBigUint64(72, 0n, true); hjdv.setBigUint64(80, 0x1000n, true);
  hjdv.setUint32(88, 5, true); hjdv.setUint32(92, 5, true); hjdv.setUint32(96, 1, true);
  writeFixedStr(hdrJrcxz, 104, "__text", 16); writeFixedStr(hdrJrcxz, 120, "__TEXT", 16);
  hjdv.setBigUint64(136, 0x100000100n, true); hjdv.setBigUint64(144, 8n, true);
  hjdv.setUint32(152, 0x100, true); hjdv.setUint32(168, 0x80000400, true);
  // LC_SYMTAB @ 184 (size 24 + 40 padding bytes = 64 -> still inside [0, cmds_end)!)
  hjdv.setUint32(184, 0x02, true); hjdv.setUint32(188, hjSymSz + 40, true);
  hjdv.setUint32(192, 0x400, true); hjdv.setUint32(196, 1, true);
  hjdv.setUint32(200, 0x500, true); hjdv.setUint32(204, 16, true);
  // Place `jrcxz +0x25` (`e3 25`) at offset 0xde (222, inside LC_SYMTAB padding < cmds_end=248):
  //   VA 0x1000000de + 2 + 0x25 = 0x100000105 (`syscall` inside `_helper`!)
  hdrJrcxz[0xde] = 0xe3;
  hdrJrcxz[0xdf] = 0x25;
  // `_helper` @ 0x100: mov eax, 0x2000004; syscall; ret
  const hjCode = [0xb8, 0x04, 0x00, 0x00, 0x02, 0x0f, 0x05, 0xc3];
  for (let i = 0; i < hjCode.length; i++) hdrJrcxz[0x100 + i] = hjCode[i]!;
  hjdv.setUint32(0x400, 1, true); hdrJrcxz[0x404] = 0x0f; hdrJrcxz[0x405] = 1;
  hjdv.setBigUint64(0x408, 0x100000100n, true);
  writeFixedStr(hdrJrcxz, 0x501, "_helper", 8);
  const invHdrJrcxz = buildForeignMachOSyscallInventory(hdrJrcxz);
  assert.equal(invHdrJrcxz.ok, true);
  assert.equal(invHdrJrcxz.unknown_count, 1);
  assert.equal(verifyForeignMachOContainer(hdrJrcxz, { allowedSyscalls: ["write"] }).ok, false);

  // 38. Security regression (Finding #2 DoS): >256 LC_SEGMENT_64 commands MUST fail closed (`macho-too-many-segments`)!
  const manySegCount = 300;
  const manySegBuf = new Uint8Array(32 + manySegCount * 72 + 0x100);
  const msdv = new DataView(manySegBuf.buffer);
  msdv.setUint32(0, 0xfeedfacf, true);
  msdv.setUint32(4, CPU_TYPE_X86_64, true);
  msdv.setUint32(12, 2, true);
  msdv.setUint32(16, manySegCount, true);
  msdv.setUint32(20, manySegCount * 72, true);
  for (let s = 0; s < manySegCount; s++) {
    const so = 32 + s * 72;
    msdv.setUint32(so, 0x19, true);
    msdv.setUint32(so + 4, 72, true);
    writeFixedStr(manySegBuf, so + 8, `__S${String(s)}`, 16);
    msdv.setBigUint64(so + 24, BigInt(0x100000000 + s * 0x1000), true);
    msdv.setBigUint64(so + 32, 0x1000n, true);
    msdv.setUint32(so + 56, 5, true);
    msdv.setUint32(so + 60, 5, true);
  }
  const parsedManySegs = parseForeignMachO(manySegBuf);
  assert.equal(parsedManySegs.ok, false);
  assert.equal(parsedManySegs.code, "macho-too-many-segments");

  // 39. Security regression (straddling `cmds_end` boundary, x86-64 AND ARM64):
  //     (a) x86-64 `jmp rel32` (`e9` at `cmds_end - 1`, 4-byte displacement at `cmds_end..cmds_end+3`)
  //         straddling the Mach-O header/code boundary straight onto `_helper`'s `syscall` MUST be caught!
  const straddleHdrX64 = new Uint8Array(hdrJrcxz);
  // Clear earlier `e3 25` at 0xde and place `e9` at cmds_end - 1 = 247 (0xf7), displacement at 248..251 (0xf8..0xfb):
  //   VA = 0x1000000f7, nextIp = 0x1000000fc, target = 0x100000105 (`syscall`) -> rel32 = 0x105 - 0xfc = 9!
  straddleHdrX64[0xde] = 0;
  straddleHdrX64[0xdf] = 0;
  straddleHdrX64[247] = 0xe9;
  new DataView(straddleHdrX64.buffer).setInt32(248, 0x105 - 252, true);
  const invStradX64 = buildForeignMachOSyscallInventory(straddleHdrX64);
  assert.equal(invStradX64.ok, true);
  assert.equal(invStradX64.unknown_count, 1);
  assert.equal(verifyForeignMachOContainer(straddleHdrX64, { allowedSyscalls: ["write"] }).ok, false);

  //     (b) ARM64 `b` straddling `cmds_end` (`cmds_end - 2..cmds_end + 1`) targeting `_helper`'s `svc #0x80`
  //         (and ARM64 `b` placed right at `cmds_end - 4` targeting `_helper + 4`) MUST be caught!
  const straddleHdrArm = new Uint8Array(0x1000);
  const shadv = new DataView(straddleHdrArm.buffer);
  shadv.setUint32(0, 0xfeedfacf, true);
  shadv.setUint32(4, CPU_TYPE_ARM64, true);
  shadv.setUint32(12, 2, true);
  shadv.setUint32(16, 2, true);
  shadv.setUint32(20, hjSegSz + hjSymSz + 40, true); // cmds_end = 248 (0xf8)
  shadv.setUint32(32, 0x19, true); shadv.setUint32(36, hjSegSz, true);
  writeFixedStr(straddleHdrArm, 40, "__TEXT", 16);
  shadv.setBigUint64(56, 0x100000000n, true); shadv.setBigUint64(64, 0x1000n, true);
  shadv.setBigUint64(72, 0n, true); shadv.setBigUint64(80, 0x1000n, true);
  shadv.setUint32(88, 5, true); shadv.setUint32(92, 5, true); shadv.setUint32(96, 1, true);
  writeFixedStr(straddleHdrArm, 104, "__text", 16); writeFixedStr(straddleHdrArm, 120, "__TEXT", 16);
  shadv.setBigUint64(136, 0x100000100n, true); shadv.setBigUint64(144, 12n, true);
  shadv.setUint32(152, 0x100, true); shadv.setUint32(168, 0x80000400, true);
  shadv.setUint32(184, 0x02, true); shadv.setUint32(188, hjSymSz + 40, true);
  shadv.setUint32(192, 0x400, true); shadv.setUint32(196, 1, true);
  shadv.setUint32(200, 0x500, true); shadv.setUint32(204, 16, true);
  // Write `_helper` @ 0x100: `movz x16, #4; svc #0x80; ret`
  for (let i = 0; i < armHelperBytes.length; i++) straddleHdrArm[0x100 + i] = armHelperBytes[i]!;
  shadv.setUint32(0x400, 1, true); straddleHdrArm[0x404] = 0x0f; straddleHdrArm[0x405] = 1;
  shadv.setBigUint64(0x408, 0x100000100n, true);
  writeFixedStr(straddleHdrArm, 0x501, "_helper", 8);
  // Place ARM64 `b` straddling `cmds_end = 248` at bytes 246..249 targeting 0x100000104 (actually delta = +18 -> unaligned,
  // OR place `b` at 246..249 with imm26 = +4 -> 246+16 = 262 inside `_helper` + `svc #0x80` at 260..264!):
  // Specifically, 246 + 4*4 = 262 = 0x106 (mid-instruction inside `_helper`'s `svc #0x80` 0x104..0x108 -> fails closed!)
  shadv.setUint32(246, 0x14000004, true);
  const invStradArm = buildForeignMachOSyscallInventory(straddleHdrArm);
  assert.equal(invStradArm.ok, true);
  assert.equal(invStradArm.unknown_count, 1);
  assert.equal(verifyForeignMachOContainer(straddleHdrArm, { allowedSyscalls: ["write"] }).ok, false);

  // 40. Adversarial pass — Path A (ordering): unsectioned RX code at 0x800 jumping INTO the
  //     Mach-O header [0, cmds_end+15) MUST be caught by the post-Pass-1 fixed-point guard!
  const unsecToHdr = buildSyntheticMachO64({
    cputype: CPU_TYPE_X86_64,
    textSymbols: [{ name: "_helper", bytes: [0xb8, 0x04, 0x00, 0x00, 0x02, 0x0f, 0x05, 0xc3] }],
  });
  // At 0x800 (VA 0x100000800), place `jmp 0x100000040` (`e9` rel32 = 0x40 - 0x805 = -0x7c5)!
  unsecToHdr[0x800] = 0xe9;
  new DataView(unsecToHdr.buffer).setInt32(0x801, 0x40 - 0x805, true);
  const invUnsecToHdr = buildForeignMachOSyscallInventory(unsecToHdr);
  assert.equal(invUnsecToHdr.ok, true);
  assert.equal(invUnsecToHdr.unknown_count, 1);
  assert.equal(verifyForeignMachOContainer(unsecToHdr, { allowedSyscalls: ["write"] }).ok, false);

  // 41. Adversarial pass — Path B (VA ordering): executable segment `__LOW` at a LOWER VA
  //     (0x100000000) than `__TEXT` (0x100010000, which maps the Mach-O header) where a header
  //     `jmp rel32` in `__TEXT` jumps BACKWARD to `__LOW`'s `_helper + 5` (`syscall`) MUST be caught!
  const lowVaSegMacho = new Uint8Array(0x2000);
  const lvdv = new DataView(lowVaSegMacho.buffer);
  const lvSeg1Sz = 72; // __TEXT (higher VA 0x100010000, file 0..0x1000, maps header)
  const lvSeg2Sz = 72 + 80; // __LOW (lower VA 0x100000000, file 0x1000..0x2000, holds __text)
  const lvSymSz = 24;
  lvdv.setUint32(0, 0xfeedfacf, true);
  lvdv.setUint32(4, CPU_TYPE_X86_64, true);
  lvdv.setUint32(12, 2, true);
  lvdv.setUint32(16, 3, true);
  lvdv.setUint32(20, lvSeg1Sz + lvSeg2Sz + lvSymSz, true);
  // Seg 1: __TEXT @ VA 0x100010000 (file 0..0x1000)
  lvdv.setUint32(32, 0x19, true); lvdv.setUint32(36, lvSeg1Sz, true);
  writeFixedStr(lowVaSegMacho, 40, "__TEXT", 16);
  lvdv.setBigUint64(56, 0x100010000n, true); lvdv.setBigUint64(64, 0x1000n, true);
  lvdv.setBigUint64(72, 0n, true); lvdv.setBigUint64(80, 0x1000n, true);
  lvdv.setUint32(88, 5, true); lvdv.setUint32(92, 5, true);
  // Seg 2: __LOW @ VA 0x100000000 (LOWER VA!, file 0x1000..0x2000) with __text @ 0x1000 (VA 0x100000000)
  const lv2 = 32 + lvSeg1Sz;
  lvdv.setUint32(lv2, 0x19, true); lvdv.setUint32(lv2 + 4, lvSeg2Sz, true);
  writeFixedStr(lowVaSegMacho, lv2 + 8, "__LOW", 16);
  lvdv.setBigUint64(lv2 + 24, 0x100000000n, true); lvdv.setBigUint64(lv2 + 32, 0x1000n, true);
  lvdv.setBigUint64(lv2 + 40, 0x1000n, true); lvdv.setBigUint64(lv2 + 48, 0x1000n, true);
  lvdv.setUint32(lv2 + 56, 5, true); lvdv.setUint32(lv2 + 60, 5, true); lvdv.setUint32(lv2 + 64, 1, true);
  writeFixedStr(lowVaSegMacho, lv2 + 72, "__text", 16); writeFixedStr(lowVaSegMacho, lv2 + 88, "__LOW", 16);
  lvdv.setBigUint64(lv2 + 104, 0x100000000n, true); lvdv.setBigUint64(lv2 + 112, 8n, true);
  lvdv.setUint32(lv2 + 120, 0x1000, true); lvdv.setUint32(lv2 + 136, 0x80000400, true);
  // LC_SYMTAB (1 symbol `_helper` @ 0x100000000)
  const lvSym = lv2 + lvSeg2Sz;
  lvdv.setUint32(lvSym, 0x02, true); lvdv.setUint32(lvSym + 4, lvSymSz, true);
  lvdv.setUint32(lvSym + 8, 0x1800, true); lvdv.setUint32(lvSym + 12, 1, true);
  lvdv.setUint32(lvSym + 16, 0x1900, true); lvdv.setUint32(lvSym + 20, 16, true);
  lvdv.setUint32(0x1800, 1, true); lowVaSegMacho[0x1804] = 0x0f; lowVaSegMacho[0x1805] = 1;
  lvdv.setBigUint64(0x1808, 0x100000000n, true);
  writeFixedStr(lowVaSegMacho, 0x1901, "_helper", 8);
  for (let i = 0; i < hjCode.length; i++) lowVaSegMacho[0x1000 + i] = hjCode[i]!;
  // In __TEXT header padding (offset 48 -> VA 0x100010030), place `jmp` BACKWARD to 0x100000005 (`syscall`!):
  //   rel32 = 0x100000005 - (0x100010030 + 5) = -0x10030!
  lowVaSegMacho[48] = 0xe9;
  lvdv.setInt32(49, -0x10030, true);
  const invLowVa = buildForeignMachOSyscallInventory(lowVaSegMacho);
  assert.equal(invLowVa.ok, true);
  assert.equal(invLowVa.unknown_count, 1);
  assert.equal(verifyForeignMachOContainer(lowVaSegMacho, { allowedSyscalls: ["write"] }).ok, false);

  // 42. Adversarial pass — Path C (partial header mapping `0 < fileoff < cmds_end`): executable
  //     segment starting at fileoff = 32 (mapping load commands without mach_header_64) MUST STILL
  //     be scanned by `scanHeaderPrefixBranches`!
  const partHdrMacho = new Uint8Array(hdrJrcxz);
  const phdv = new DataView(partHdrMacho.buffer);
  // Shift __TEXT segment to start at fileoff = 32, vmaddr = 0x100000020 (so `e3 25` at 0xde stays at VA 0x1000000de!)
  phdv.setBigUint64(56, 0x100000020n, true);
  phdv.setBigUint64(64, 0xfe0n, true);
  phdv.setBigUint64(72, 32n, true);
  phdv.setBigUint64(80, 0xfe0n, true);
  const invPartHdr = buildForeignMachOSyscallInventory(partHdrMacho);
  assert.equal(invPartHdr.ok, true);
  assert.equal(invPartHdr.unknown_count, 1);
  assert.equal(verifyForeignMachOContainer(partHdrMacho, { allowedSyscalls: ["write"] }).ok, false);

  // 43. Adversarial pass — Path F (target outside all mapped executable segments): direct `jmp` to
  //     unmapped VA alongside `_helper` MUST fail closed (`unknown_count === 1`, verify-macho refuses)!
  const unmappedTgt = buildSyntheticMachO64({
    cputype: CPU_TYPE_X86_64,
    textSymbols: [
      { name: "_wild_jmp", bytes: [0xe9, 0x00, 0x00, 0x50, 0x00, 0xc3] }, // jmp +0x500000 (outside all exec segs!)
      { name: "_helper", bytes: hjCode },
    ],
  });
  const invUnmapped = buildForeignMachOSyscallInventory(unmappedTgt);
  assert.equal(invUnmapped.ok, true);
  assert.equal(invUnmapped.unknown_count, 1);
  assert.equal(verifyForeignMachOContainer(unmappedTgt, { allowedSyscalls: ["write"] }).ok, false);

  // 44. Security regression (Finding #1): non-system dylib dependency (`/tmp/libevil.dylib`) exporting
  //     `_puts`, AND flat-namespace (`MH_FORCE_FLAT` or `n_desc` ordinal 0) imports MUST be refused!
  const evilDylibMacho = buildSyntheticMachO64({
    cputype: CPU_TYPE_X86_64,
    textSymbols: [{ name: "_clean", bytes: [0x31, 0xc0, 0xc3] }],
    stubSymbols: ["_puts"],
    stubStride: 6,
    includeDylib: true,
    dylibName: "/tmp/libevil.dylib",
  });
  const verEvilDylib = verifyForeignMachOContainer(evilDylibMacho, { allowedSyscalls: ["write"] });
  assert.equal(verEvilDylib.ok, false);
  assert.equal(verEvilDylib.code, "macho-untrusted-dylib");

  const flatNsMacho = buildSyntheticMachO64({
    cputype: CPU_TYPE_X86_64,
    textSymbols: [{ name: "_clean", bytes: [0x31, 0xc0, 0xc3] }],
    stubSymbols: ["_puts"],
    stubStride: 6,
    includeDylib: true,
    headerFlags: 0x200100, // MH_PIE | MH_FORCE_FLAT (no MH_TWOLEVEL!)
  });
  const verFlatNs = verifyForeignMachOContainer(flatNsMacho, { allowedSyscalls: ["write"] });
  assert.equal(verFlatNs.ok, false);
  assert.equal(verFlatNs.code, "macho-flat-namespace-refused");

  const zeroOrdMacho = buildSyntheticMachO64({
    cputype: CPU_TYPE_X86_64,
    textSymbols: [{ name: "_clean", bytes: [0x31, 0xc0, 0xc3] }],
    stubSymbols: ["_puts"],
    stubStride: 6,
    includeDylib: false, // no dylib -> ordinal 0 (flat/self) on `_puts`!
  });
  const verZeroOrd = verifyForeignMachOContainer(zeroOrdMacho, { allowedSyscalls: ["write"] });
  assert.equal(verZeroOrd.ok, false);
  assert.equal(verZeroOrd.code, "macho-untrusted-import");

  // 45. Security regression (Finding #2): WRITABLE GOT slot (no `SG_READ_ONLY` flag on `__DATA_CONST`
  //     or lazy `S_LAZY_SYMBOL_POINTERS` slot) MUST NEVER be trusted as a canonical stub target!
  const writableGot = new Uint8Array(selfImportMacho);
  // Clear SG_READ_ONLY (0x10) on Seg 2 (__DATA_CONST) @ 32 + seg1Sz + 68 so slot 0x100002000 stays RW!
  new DataView(writableGot.buffer).setUint32(32 + seg1Sz + 68, 0, true);
  const parsedWritableGot = parseForeignMachO(writableGot);
  assert.equal(parsedWritableGot.ok, true);
  assert.equal(parsedWritableGot.macho.external_pointer_slots.length, 0);

  // 46. Security regression (Finding #3): macho-patch-check / checkAndApplyMachOSymbolPatch MUST refuse
  //     `MH_OBJECT` relocatable objects (`macho-patch-object-unsupported`) AND sections with `nreloc > 0`!
  const objMacho = buildSyntheticMachO64({
    cputype: CPU_TYPE_X86_64,
    filetype: 1, // MH_OBJECT!
    textSymbols: [{ name: "_add_u32", bytes: [0x8d, 0x04, 0x37, 0xc3] }],
  });
  const parsedObjM = parseForeignMachO(objMacho);
  assert.equal(parsedObjM.ok, true);
  const patchObjRes = checkAndApplyMachOSymbolPatch(objMacho, parsedObjM.macho, "_add_u32", [0x31, 0xc0, 0xc3]);
  assert.equal(patchObjRes.ok, false);
  assert.equal(patchObjRes.code, "macho-patch-object-unsupported");

  const relocExecMacho = buildSyntheticMachO64({
    cputype: CPU_TYPE_X86_64,
    filetype: 2, // MH_EXECUTE
    textSymbols: [{ name: "_add_u32", bytes: [0x8d, 0x04, 0x37, 0xc3] }],
  });
  // Set nreloc = 1 on __TEXT,__text section header (32 + 72 + 60)
  new DataView(relocExecMacho.buffer).setUint32(32 + 72 + 60, 1, true);
  const parsedRelocExec = parseForeignMachO(relocExecMacho);
  assert.equal(parsedRelocExec.ok, true);
  const patchRelocRes = checkAndApplyMachOSymbolPatch(relocExecMacho, parsedRelocExec.macho, "_add_u32", [0x31, 0xc0, 0xc3]);
  assert.equal(patchRelocRes.ok, false);
  assert.equal(patchRelocRes.code, "macho-patch-reloc-overlap");

  // 47. Security regression: load-time fixups targeting executable __TEXT MUST be refused fail-closed
  //     by BOTH verify-macho AND macho-patch-check across ALL 4 fixup sources:
  //     (a) LC_DYLD_CHAINED_FIXUPS rebase/bind targeting __TEXT,
  //     (b) LC_DYLD_CHAINED_FIXUPS unknown pointer_format -> parse failure,
  //     (c) LC_DYLD_INFO_ONLY rebase targeting __TEXT,
  //     (d) LC_DYLD_INFO_ONLY bind targeting __TEXT,
  //     (e) LC_DYSYMTAB nextrel / nlocrel > 0.
  const buildTextFixupMachO = (kind: "chained-text" | "chained-unknown-fmt" | "dyld-rebase-text" | "dyld-bind-text" | "dysym-extrel" | "dysym-locrel"): Uint8Array => {
    const out = new Uint8Array(0x4000);
    const dv = new DataView(out.buffer);
    const segSz = 72 + 80;
    const symSz = 24;
    const dysymSz = 80;
    const extraSz = kind.startsWith("chained") ? 16 : kind.startsWith("dyld-") ? 48 : 0;
    const ncmds = 3 + (extraSz > 0 ? 1 : 0);
    dv.setUint32(0, 0xfeedfacf, true);
    dv.setUint32(4, CPU_TYPE_X86_64, true);
    dv.setUint32(8, 3, true);
    dv.setUint32(12, 2, true); // MH_EXECUTE
    dv.setUint32(16, ncmds, true);
    dv.setUint32(20, segSz + symSz + dysymSz + extraSz, true);
    dv.setUint32(24, 0x200080, true); // MH_PIE | MH_TWOLEVEL
    let co = 32;
    // LC_SEGMENT_64 __TEXT @ fileoff 0..0x2000, VA 0x100000000..0x100002000, initprot=5, maxprot=7
    dv.setUint32(co, 0x19, true); dv.setUint32(co + 4, segSz, true);
    writeFixedStr(out, co + 8, "__TEXT", 16);
    dv.setBigUint64(co + 24, 0x100000000n, true); dv.setBigUint64(co + 32, 0x2000n, true);
    dv.setBigUint64(co + 40, 0n, true); dv.setBigUint64(co + 48, 0x2000n, true);
    dv.setUint32(co + 56, 7, true); dv.setUint32(co + 60, 5, true); dv.setUint32(co + 64, 1, true);
    const s1 = co + 72;
    writeFixedStr(out, s1, "__text", 16); writeFixedStr(out, s1 + 16, "__TEXT", 16);
    dv.setBigUint64(s1 + 32, 0x100001000n, true); dv.setBigUint64(s1 + 40, 16n, true);
    dv.setUint32(s1 + 48, 0x1000, true); dv.setUint32(s1 + 52, 4, true); dv.setUint32(s1 + 64, 0x80000400, true);
    // Clean leaf `_add_u32` @ 0x1000
    out.set([0x8d, 0x04, 0x37, 0xc3, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90], 0x1000);
    co += segSz;
    // LC_SYMTAB (1 defined symbol `_add_u32` @ 0x100001000)
    dv.setUint32(co, 0x02, true); dv.setUint32(co + 4, symSz, true);
    dv.setUint32(co + 8, 0x2200, true); dv.setUint32(co + 12, 1, true);
    dv.setUint32(co + 16, 0x2300, true); dv.setUint32(co + 20, 16, true);
    dv.setUint32(0x2200, 1, true); out[0x2204] = 0x0f; out[0x2205] = 1;
    dv.setBigUint64(0x2208, 0x100001000n, true);
    writeFixedStr(out, 0x2301, "_add_u32", 9);
    co += symSz;
    // LC_DYSYMTAB (extreloff=+64, nextrel=+68, locreloff=+72, nlocrel=+76)
    dv.setUint32(co, 0x0b, true); dv.setUint32(co + 4, dysymSz, true);
    if (kind === "dysym-extrel") {
      // nextrel = 1 only, nlocrel = 0
      dv.setUint32(co + 64, 0x2400, true); dv.setUint32(co + 68, 1, true);
      dv.setUint32(co + 72, 0, true); dv.setUint32(co + 76, 0, true);
    } else if (kind === "dysym-locrel") {
      // nextrel = 0, nlocrel = 1 only
      dv.setUint32(co + 64, 0, true); dv.setUint32(co + 68, 0, true);
      dv.setUint32(co + 72, 0x2400, true); dv.setUint32(co + 76, 1, true);
    }
    co += dysymSz;
    if (kind === "chained-text" || kind === "chained-unknown-fmt") {
      dv.setUint32(co, 0x80000034, true); dv.setUint32(co + 4, 16, true);
      dv.setUint32(co + 8, 0x3000, true); dv.setUint32(co + 12, 0x200, true);
      // dyld_chained_fixups_header @ 0x3000
      dv.setUint32(0x3000, 0, true); // fixups_version
      dv.setUint32(0x3004, 32, true); // starts_offset
      dv.setUint32(0x3008, 0x100, true); // imports_offset
      dv.setUint32(0x300c, 0x140, true); // symbols_offset
      dv.setUint32(0x3010, 0, true); // imports_count
      dv.setUint32(0x3014, 1, true); // imports_format
      // dyld_chained_starts_in_image @ 0x3020: seg_count = 1, seg_info_offset[0] = 8
      dv.setUint32(0x3020, 1, true);
      dv.setUint32(0x3024, 8, true);
      // dyld_chained_starts_in_segment @ 0x3028 (targeting seg 0 __TEXT @ fileoff 0, page 1 = 0x1000!)
      dv.setUint32(0x3028, 26, true); // size
      dv.setUint16(0x302c, 0x1000, true); // page_size = 4096
      dv.setUint16(0x302e, kind === "chained-unknown-fmt" ? 99 : 6, true); // pointer_format
      dv.setBigUint64(0x3030, 0n, true); // segment_offset = 0 (__TEXT)
      dv.setUint16(0x303c, 2, true); // page_count = 2
      dv.setUint16(0x303e, 0xffff, true); // page 0: none
      dv.setUint16(0x3040, 0, true); // page 1 (0x1000 = _add_u32!): fixup at offset 0!
    } else if (kind === "dyld-rebase-text") {
      dv.setUint32(co, 0x80000022, true); dv.setUint32(co + 4, 48, true);
      dv.setUint32(co + 8, 0x3000, true); dv.setUint32(co + 12, 6, true); // rebase_off, rebase_size
      // SET_TYPE_IMM(1), SET_SEGMENT_AND_OFFSET_ULEB(seg=0, off=0x1000 = 0x80 0x20), DO_REBASE_IMM_TIMES(1), DONE
      out.set([0x11, 0x20, 0x80, 0x20, 0x51, 0x00], 0x3000);
    } else if (kind === "dyld-bind-text") {
      dv.setUint32(co, 0x80000022, true); dv.setUint32(co + 4, 48, true);
      dv.setUint32(co + 16, 0x3000, true); dv.setUint32(co + 20, 12, true); // bind_off, bind_size
      // SET_DYLIB_ORDINAL_IMM(1), SET_SYMBOL "_x\0", SET_SEGMENT_AND_OFFSET_ULEB(0, 0x1000), DO_BIND, DONE
      out.set([0x11, 0x40, 0x5f, 0x78, 0x00, 0x70, 0x80, 0x20, 0x90, 0x00], 0x3000);
    }
    return out;
  };

  // (a) Chained fixup targeting __TEXT -> refused by BOTH verify-macho and macho-patch-check
  const chainedText = buildTextFixupMachO("chained-text");
  const pChainedText = parseForeignMachO(chainedText);
  assert.equal(pChainedText.ok, true);
  assert.equal(pChainedText.macho.exec_fixup_violations.length > 0, true);
  assert.equal(verifyForeignMachOContainer(chainedText).code, "macho-exec-fixup-refused");
  assert.equal(checkAndApplyMachOSymbolPatch(chainedText, pChainedText.macho, "_add_u32", [0x31, 0xc0, 0xc3]).code, "macho-exec-fixup-refused");

  // (b) Chained fixup with unknown pointer_format -> fails closed at parse
  const chainedUnknownFmt = buildTextFixupMachO("chained-unknown-fmt");
  const pChainedUnk = parseForeignMachO(chainedUnknownFmt);
  assert.equal(pChainedUnk.ok, false);
  assert.equal(pChainedUnk.code, "macho-bad-chained-fixups");

  // (c) LC_DYLD_INFO_ONLY rebase targeting __TEXT -> refused by BOTH verify-macho and macho-patch-check
  const dyldRebaseText = buildTextFixupMachO("dyld-rebase-text");
  const pRebaseText = parseForeignMachO(dyldRebaseText);
  assert.equal(pRebaseText.ok, true);
  assert.equal(verifyForeignMachOContainer(dyldRebaseText).code, "macho-exec-fixup-refused");
  assert.equal(checkAndApplyMachOSymbolPatch(dyldRebaseText, pRebaseText.macho, "_add_u32", [0x31, 0xc0, 0xc3]).code, "macho-exec-fixup-refused");

  // (d) LC_DYLD_INFO_ONLY bind targeting __TEXT -> refused by BOTH verify-macho and macho-patch-check
  const dyldBindText = buildTextFixupMachO("dyld-bind-text");
  const pBindText = parseForeignMachO(dyldBindText);
  assert.equal(pBindText.ok, true);
  assert.equal(verifyForeignMachOContainer(dyldBindText).code, "macho-exec-fixup-refused");
  assert.equal(checkAndApplyMachOSymbolPatch(dyldBindText, pBindText.macho, "_add_u32", [0x31, 0xc0, 0xc3]).code, "macho-exec-fixup-refused");

  // (e) LC_DYSYMTAB nextrel-only (nextrel=1, nlocrel=0 @ +68) AND nlocrel-only (nextrel=0, nlocrel=1 @ +76)
  //     MUST BOTH be refused by verify-macho AND macho-patch-check!
  const dysymExtOnly = buildTextFixupMachO("dysym-extrel");
  const pDysymExt = parseForeignMachO(dysymExtOnly);
  assert.equal(pDysymExt.ok, true);
  assert.equal(pDysymExt.macho.exec_fixup_violations.some((m) => m.includes("1 external and 0 local")), true);
  assert.equal(verifyForeignMachOContainer(dysymExtOnly).code, "macho-exec-fixup-refused");
  assert.equal(checkAndApplyMachOSymbolPatch(dysymExtOnly, pDysymExt.macho, "_add_u32", [0x31, 0xc0, 0xc3]).code, "macho-exec-fixup-refused");

  const dysymLocOnly = buildTextFixupMachO("dysym-locrel");
  const pDysymLoc = parseForeignMachO(dysymLocOnly);
  assert.equal(pDysymLoc.ok, true);
  assert.equal(pDysymLoc.macho.exec_fixup_violations.some((m) => m.includes("0 external and 1 local")), true);
  assert.equal(verifyForeignMachOContainer(dysymLocOnly).code, "macho-exec-fixup-refused");
  assert.equal(checkAndApplyMachOSymbolPatch(dysymLocOnly, pDysymLoc.macho, "_add_u32", [0x31, 0xc0, 0xc3]).code, "macho-exec-fixup-refused");
});

test("security sweep (Mach-O): shared tails (#1), init/term entries (#2), qsort/bsearch (#3), bind addends (#4), segment mapping (#9), kernel/signal returns (#10), verify-leaf cputype mismatch (#11)", () => {
  const dir = mkdtempSync(join(tmpdir(), "zerolang-macho-sweep-"));
  try {
    // #1: macho-patch-check rejects retained branch/call into interior of replaced span (shared tail), x86-64 & ARM64
    // x86-64: `_target` @ 0x100001000 (8 B: `nop*4; xor eax, eax; ret; nop`), `_sibling` @ 0x100001008 (`jmp -6` -> 0x100001004, interior!)
    const sharedTailX64 = buildSyntheticMachO64({
      cputype: CPU_TYPE_X86_64,
      textSymbols: [
        { name: "_target", bytes: [0x90, 0x90, 0x90, 0x90, 0x31, 0xc0, 0xc3, 0x90] },
        { name: "_sibling", bytes: [0xeb, 0xfa, 0xc3] }, // 0x100001008 + 2 - 6 = 0x100001004 (inside _target!)
      ],
    });
    const pSharedX64 = parseForeignMachO(sharedTailX64);
    assert.equal(pSharedX64.ok, true);
    const patchSharedX64 = checkAndApplyMachOSymbolPatch(sharedTailX64, pSharedX64.macho, "_target", [0x31, 0xc0, 0xc3]);
    assert.equal(patchSharedX64.ok, false);
    assert.equal(patchSharedX64.code, "macho-patch-interior-target");

    // Positive check: `_sibling` calling `_target + 0` (exact entry: 0x100001008 + 5 - 13 = 0x100001000) MUST succeed
    const entryCallX64 = buildSyntheticMachO64({
      cputype: CPU_TYPE_X86_64,
      textSymbols: [
        { name: "_target", bytes: [0x90, 0x90, 0x90, 0x90, 0x31, 0xc0, 0xc3, 0x90] },
        { name: "_sibling", bytes: [0xe8, 0xf3, 0xff, 0xff, 0xff, 0xc3] }, // call 0x100001000 (entry!)
      ],
    });
    const pEntryX64 = parseForeignMachO(entryCallX64);
    assert.equal(pEntryX64.ok, true);
    assert.equal(checkAndApplyMachOSymbolPatch(entryCallX64, pEntryX64.macho, "_target", [0x31, 0xc0, 0xc3]).ok, true);

    // Positive check: unprefixed `e8 rel32` in raw scan (after `ud2` = `0f 0b`) whose low 16 bits
    // would land inside `_target` if misinterpreted as `rel16`, while true `rel32` targets far away,
    // MUST NOT falsely reject a valid patch; prefixed `66 e9 rel16` targeting interior MUST still fail!
    // `_target` @ 0x100001000..0x100001008; `_raw_sib` @ 0x100001008: `ud2 (0f 0b); call +0x0001fff5`
    //   at pc = 0x10000100a: rel32 = 0x0001fff5 -> 0x100011004 (outside _target!),
    //   low16 = 0xfff5 (-11) -> pc + 3 - 11 = 0x100001002 (would be INSIDE _target if treated as rel16!)
    const unprefixedNearX64 = buildSyntheticMachO64({
      cputype: CPU_TYPE_X86_64,
      textSymbols: [
        { name: "_target", bytes: [0x90, 0x90, 0x90, 0x90, 0x31, 0xc0, 0xc3, 0x90] },
        { name: "_raw_sib", bytes: [0x0f, 0x0b, 0xe8, 0xf5, 0xff, 0x01, 0x00, 0xc3] },
      ],
    });
    const pUnprefNear = parseForeignMachO(unprefixedNearX64);
    assert.equal(pUnprefNear.ok, true);
    assert.equal(checkAndApplyMachOSymbolPatch(unprefixedNearX64, pUnprefNear.macho, "_target", [0x31, 0xc0, 0xc3]).ok, true);

    const prefixedRel16X64 = buildSyntheticMachO64({
      cputype: CPU_TYPE_X86_64,
      textSymbols: [
        { name: "_target", bytes: [0x90, 0x90, 0x90, 0x90, 0x31, 0xc0, 0xc3, 0x90] },
        // `ud2; 66 e9 f4 ff` at 0x10000100b -> pc + 3 - 12 = 0x100001002 (interior!)
        { name: "_rel16_sib", bytes: [0x0f, 0x0b, 0x66, 0xe9, 0xf4, 0xff, 0xc3] },
      ],
    });
    const pPrefRel16 = parseForeignMachO(prefixedRel16X64);
    assert.equal(pPrefRel16.ok, true);
    assert.equal(checkAndApplyMachOSymbolPatch(prefixedRel16X64, pPrefRel16.macho, "_target", [0x31, 0xc0, 0xc3]).code, "macho-patch-interior-target");

    // ARM64: `_target` @ 0x100001000 (8 B: `nop; ret`), `_sibling` @ 0x100001008 (`b -4` -> 0x100001004, interior!)
    const sharedTailArm = buildSyntheticMachO64({
      cputype: CPU_TYPE_ARM64,
      textSymbols: [
        { name: "_target", bytes: [0x1f, 0x20, 0x03, 0xd5, 0xc0, 0x03, 0x5f, 0xd6] },
        { name: "_sibling", bytes: [0xff, 0xff, 0xff, 0x17] }, // b -4 -> 0x100001004 (shared tail!)
      ],
    });
    const pSharedArm = parseForeignMachO(sharedTailArm);
    assert.equal(pSharedArm.ok, true);
    const patchSharedArm = checkAndApplyMachOSymbolPatch(sharedTailArm, pSharedArm.macho, "_target", [0xc0, 0x03, 0x5f, 0xd6]);
    assert.equal(patchSharedArm.ok, false);
    assert.equal(patchSharedArm.code, "macho-patch-interior-target");

    // #2: module initializer/terminator pointers (`S_MOD_INIT_FUNC_POINTERS`, `S_MOD_TERM_FUNC_POINTERS`,
    //     `S_INIT_FUNC_OFFSETS`, `LC_ROUTINES_64`) targeting mid-instruction `0f 05` MUST be refused!
    const buildInitTermMachO = (
      mode: "mod-init" | "mod-term" | "init-offsets" | "routines64",
      targetVa: number,
    ): Uint8Array => {
      const out = new Uint8Array(0x4000);
      const dv = new DataView(out.buffer);
      const hasDataSec = mode !== "routines64";
      const seg1Sz = 72 + 80;
      const seg2Sz = hasDataSec ? 72 + 80 : 0;
      const symSz = 24;
      const routSz = mode === "routines64" ? 72 : 0;
      const ncmds = 2 + (hasDataSec ? 1 : 0) + (routSz > 0 ? 1 : 0);
      dv.setUint32(0, 0xfeedfacf, true);
      dv.setUint32(4, CPU_TYPE_X86_64, true);
      dv.setUint32(8, 3, true);
      dv.setUint32(12, 2, true);
      dv.setUint32(16, ncmds, true);
      dv.setUint32(20, seg1Sz + seg2Sz + symSz + routSz, true);
      dv.setUint32(24, 0x200080, true);
      let co = 32;
      // __TEXT with __text @ 0x1000 (VA 0x100001000): `mov eax, 0x050f9090; ret` (`b8 90 90 0f 05 c3`)
      dv.setUint32(co, 0x19, true); dv.setUint32(co + 4, seg1Sz, true);
      writeFixedStr(out, co + 8, "__TEXT", 16);
      dv.setBigUint64(co + 24, 0x100000000n, true); dv.setBigUint64(co + 32, 0x2000n, true);
      dv.setBigUint64(co + 40, 0n, true); dv.setBigUint64(co + 48, 0x2000n, true);
      dv.setUint32(co + 56, 5, true); dv.setUint32(co + 60, 5, true); dv.setUint32(co + 64, 1, true);
      writeFixedStr(out, co + 72, "__text", 16); writeFixedStr(out, co + 88, "__TEXT", 16);
      dv.setBigUint64(co + 104, 0x100001000n, true); dv.setBigUint64(co + 112, 6n, true);
      dv.setUint32(co + 120, 0x1000, true); dv.setUint32(co + 136, 0x80000400, true);
      out.set([0xb8, 0x90, 0x90, 0x0f, 0x05, 0xc3], 0x1000);
      co += seg1Sz;
      if (hasDataSec) {
        dv.setUint32(co, 0x19, true); dv.setUint32(co + 4, seg2Sz, true);
        writeFixedStr(out, co + 8, "__DATA_CONST", 16);
        dv.setBigUint64(co + 24, 0x100002000n, true); dv.setBigUint64(co + 32, 0x1000n, true);
        dv.setBigUint64(co + 40, 0x2000n, true); dv.setBigUint64(co + 48, 0x1000n, true);
        dv.setUint32(co + 56, 3, true); dv.setUint32(co + 60, 3, true); dv.setUint32(co + 64, 1, true);
        dv.setUint32(co + 68, 0x10, true);
        const sName = mode === "mod-init" ? "__mod_init_func" : mode === "mod-term" ? "__mod_term_func" : "__init_offsets";
        const sType = mode === "mod-init" ? 0x09 : mode === "mod-term" ? 0x0a : 0x16;
        const sSize = mode === "init-offsets" ? 4n : 8n;
        writeFixedStr(out, co + 72, sName, 16); writeFixedStr(out, co + 88, "__DATA_CONST", 16);
        dv.setBigUint64(co + 104, 0x100002000n, true); dv.setBigUint64(co + 112, sSize, true);
        dv.setUint32(co + 120, 0x2000, true); dv.setUint32(co + 136, sType, true);
        if (mode === "init-offsets") {
          dv.setUint32(0x2000, targetVa - 0x100000000, true);
        } else {
          dv.setBigUint64(0x2000, BigInt(targetVa), true);
        }
        co += seg2Sz;
      }
      if (mode === "routines64") {
        dv.setUint32(co, 0x1b, true); dv.setUint32(co + 4, 72, true);
        dv.setBigUint64(co + 8, BigInt(targetVa), true);
        co += 72;
      }
      dv.setUint32(co, 0x02, true); dv.setUint32(co + 4, symSz, true);
      dv.setUint32(co + 8, 0x3000, true); dv.setUint32(co + 12, 1, true);
      dv.setUint32(co + 16, 0x3100, true); dv.setUint32(co + 20, 16, true);
      dv.setUint32(0x3000, 1, true); out[0x3004] = 0x0f; out[0x3005] = 1;
      dv.setBigUint64(0x3008, 0x100001000n, true);
      writeFixedStr(out, 0x3101, "_emb", 5);
      return out;
    };
    for (const mode of ["mod-init", "mod-term", "init-offsets", "routines64"] as const) {
      // Mid-instruction target (+3 = 0x100001003 lands directly on `0f 05`!) -> MUST fail closed!
      const badInit = buildInitTermMachO(mode, 0x100001003);
      const verBadInit = verifyForeignMachOContainer(badInit, { allowedSyscalls: [] });
      assert.equal(verBadInit.ok, false, `${mode} mid-insn target must be refused`);
      assert.equal(verBadInit.code, "macho-syscall-refused");
      // Valid function-entry target (+0 = 0x100001000) -> MUST pass!
      const okInit = buildInitTermMachO(mode, 0x100001000);
      assert.equal(verifyForeignMachOContainer(okInit, { allowedSyscalls: [] }).ok, true, `${mode} entry target should pass`);
    }

    // #3: callback-taking imports (`qsort` / `bsearch`) MUST be refused by verify-macho and disable
    //     embedded `0f 05` false-positive filtering!
    for (const cbSym of ["_qsort", "_bsearch"] as const) {
      const cbMacho = buildSyntheticMachO64({
        cputype: CPU_TYPE_X86_64,
        textSymbols: [
          { name: "_emb_holder", bytes: [0xb8, 0x90, 0x90, 0x0f, 0x05, 0xc3] },
        ],
        stubSymbols: [cbSym],
        includeDylib: true,
      });
      const invCb = buildForeignMachOSyscallInventory(cbMacho);
      assert.equal(invCb.ok, true);
      assert.equal(invCb.site_count >= 1, true, `${cbSym} must prevent embedded 0f 05 filtering`);
      const verCb = verifyForeignMachOContainer(cbMacho, { allowedSyscalls: [] });
      assert.equal(verCb.ok, false, `${cbSym} must be refused by verify-macho`);
      assert.equal(verCb.code, "macho-syscall-refused");
    }

    // #4: non-zero dyld bind addends across ALL 3 paths (classic bind stream, chained import addend, inline chained bind)
    const buildBindAddendMachO = (kind: "classic" | "chained-fmt2" | "chained-fmt3" | "inline-ptr64" | "inline-arm64e"): Uint8Array => {
      const out = new Uint8Array(0x4000);
      const dv = new DataView(out.buffer);
      const seg1Sz = 72 + 80;
      const seg2Sz = 72 + 80;
      const dylibSz = 56;
      const extraSz = kind === "classic" ? 48 : 16;
      dv.setUint32(0, 0xfeedfacf, true);
      dv.setUint32(4, kind === "inline-arm64e" ? CPU_TYPE_ARM64 : CPU_TYPE_X86_64, true);
      dv.setUint32(12, 2, true);
      dv.setUint32(16, 4, true);
      dv.setUint32(20, seg1Sz + seg2Sz + dylibSz + extraSz, true);
      dv.setUint32(24, 0x200080, true);
      let co = 32;
      dv.setUint32(co, 0x19, true); dv.setUint32(co + 4, seg1Sz, true);
      writeFixedStr(out, co + 8, "__TEXT", 16);
      dv.setBigUint64(co + 24, 0x100000000n, true); dv.setBigUint64(co + 32, 0x2000n, true);
      dv.setBigUint64(co + 40, 0n, true); dv.setBigUint64(co + 48, 0x2000n, true);
      dv.setUint32(co + 56, 5, true); dv.setUint32(co + 60, 5, true); dv.setUint32(co + 64, 1, true);
      writeFixedStr(out, co + 72, "__text", 16); writeFixedStr(out, co + 88, "__TEXT", 16);
      dv.setBigUint64(co + 104, 0x100001000n, true); dv.setBigUint64(co + 112, 4n, true);
      dv.setUint32(co + 120, 0x1000, true); dv.setUint32(co + 136, 0x80000400, true);
      co += seg1Sz;
      dv.setUint32(co, 0x19, true); dv.setUint32(co + 4, seg2Sz, true);
      writeFixedStr(out, co + 8, "__DATA_CONST", 16);
      dv.setBigUint64(co + 24, 0x100002000n, true); dv.setBigUint64(co + 32, 0x1000n, true);
      dv.setBigUint64(co + 40, 0x2000n, true); dv.setBigUint64(co + 48, 0x1000n, true);
      dv.setUint32(co + 56, 3, true); dv.setUint32(co + 60, 3, true); dv.setUint32(co + 64, 1, true);
      dv.setUint32(co + 68, 0x10, true);
      writeFixedStr(out, co + 72, "__got", 16); writeFixedStr(out, co + 88, "__DATA_CONST", 16);
      dv.setBigUint64(co + 104, 0x100002000n, true); dv.setBigUint64(co + 112, 8n, true);
      dv.setUint32(co + 120, 0x2000, true); dv.setUint32(co + 136, 0x06, true);
      co += seg2Sz;
      dv.setUint32(co, 0x0c, true); dv.setUint32(co + 4, dylibSz, true);
      dv.setUint32(co + 8, 24, true);
      writeFixedStr(out, co + 24, "/usr/lib/libSystem.B.dylib", 32);
      co += dylibSz;
      if (kind === "classic") {
        dv.setUint32(co, 0x80000022, true); dv.setUint32(co + 4, 48, true);
        dv.setUint32(co + 16, 0x3000, true); dv.setUint32(co + 20, 14, true);
        // SET_DYLIB_ORDINAL_IMM(1), SET_SYMBOL "_puts\0", SET_ADDEND_SLEB(+8), SET_SEGMENT_AND_OFFSET(1, 0), DO_BIND, DONE
        out.set([0x11, 0x40, 0x5f, 0x70, 0x75, 0x74, 0x73, 0x00, 0x60, 0x08, 0x71, 0x00, 0x90, 0x00], 0x3000);
      } else {
        dv.setUint32(co, 0x80000034, true); dv.setUint32(co + 4, 16, true);
        dv.setUint32(co + 8, 0x3000, true); dv.setUint32(co + 12, 0x200, true);
        const impFmt = kind === "chained-fmt2" ? 2 : kind === "chained-fmt3" ? 3 : 1;
        dv.setUint32(0x3004, 32, true); // starts_off
        dv.setUint32(0x3008, 96, true); // imports_off
        dv.setUint32(0x300c, 128, true); // symbols_off
        dv.setUint32(0x3010, 1, true); // imports_count
        dv.setUint32(0x3014, impFmt, true);
        dv.setUint32(0x3020, 2, true);
        dv.setUint32(0x3028, 16, true);
        dv.setUint16(0x3030 + 4, 4096, true);
        dv.setUint16(0x3030 + 6, kind === "inline-arm64e" ? 1 : 6, true);
        dv.setBigUint64(0x3030 + 8, 0x2000n, true);
        dv.setUint16(0x3030 + 20, 1, true);
        dv.setUint16(0x3030 + 22, 0, true);
        writeFixedStr(out, 0x3081, "_puts", 6);
        if (kind === "chained-fmt2") {
          dv.setUint32(0x3060, 0x00000201, true); // lib_ordinal=1, name_offset=1
          dv.setInt32(0x3064, 16, true); // non-zero addend!
          dv.setUint32(0x2000, 0, true); dv.setUint32(0x2004, 0x80000000, true);
        } else if (kind === "chained-fmt3") {
          dv.setUint16(0x3060, 1, true); // lib_ordinal=1
          dv.setUint32(0x3064, 1, true); // name_offset=1
          dv.setBigInt64(0x3068, 32n, true); // non-zero 64-bit addend!
          dv.setUint32(0x2000, 0, true); dv.setUint32(0x2004, 0x80000000, true);
        } else if (kind === "inline-ptr64") {
          dv.setUint32(0x3060, 0x00000201, true);
          dv.setUint32(0x2000, 0x04000000, true); // inline addend = 4 in bits [31:24]!
          dv.setUint32(0x2004, 0x80000000, true); // bind=1
        } else {
          // inline-arm64e: auth=0 (bit 63=0), bind=1 (bit 62=1), inline addend=8 in bits [50:32]
          dv.setUint32(0x3060, 0x00000201, true);
          dv.setUint32(0x2000, 0, true);
          dv.setUint32(0x2004, 0x40000008, true);
        }
      }
      return out;
    };
    for (const kind of ["classic", "chained-fmt2", "chained-fmt3", "inline-ptr64", "inline-arm64e"] as const) {
      const res = parseForeignMachO(buildBindAddendMachO(kind));
      assert.equal(res.ok, false, `bind addend ${kind} must fail closed`);
      assert.equal(res.code, "macho-nonzero-bind-addend");
    }

    // #9: Mach-O symbol resolution MUST resolve bytes through LC_SEGMENT_64 mapping and refuse
    //     section_64.offset pointing at decoy bytes instead of what's mapped at the symbol's VA!
    const decoyMacho = buildSyntheticMachO64({
      cputype: CPU_TYPE_X86_64,
      textSymbols: [{ name: "_decoy_fn", bytes: [0xb8, 0x3b, 0x00, 0x00, 0x02, 0x0f, 0x05, 0xc3] }], // real mapped bytes @ 0x1000 = execve!
    });
    // Put benign `xor eax, eax; ret` at file offset 0x2000 and point section_64.offset there while keeping addr = 0x100001000!
    decoyMacho.set([0x31, 0xc0, 0xc3, 0x90, 0x90, 0x90, 0x90, 0x90], 0x2000);
    new DataView(decoyMacho.buffer).setUint32(32 + 72 + 48, 0x2000, true);
    const decoyPath = join(dir, "decoy_seg.macho");
    writeFileSync(decoyPath, decoyMacho);
    const verDecoyLeaf = runCli(["verify-leaf", "--macho", decoyPath, "--symbol", "decoy_fn"]);
    assert.equal(verDecoyLeaf.status, 1);
    assert.equal((JSON.parse(verDecoyLeaf.stdout) as { code: string }).code, "macho-section-segment-mismatch");

    // #10: Kernel-written return addresses (`read` syscall + `ret`, zero userspace stores) and
    //      signal/trampoline syscalls (`sigaction` / `sigreturn`) MUST NOT allow embedded `0f 05` filtering!
    const readRetMacho = buildSyntheticMachO64({
      cputype: CPU_TYPE_X86_64,
      textSymbols: [
        { name: "_do_read", bytes: [0xb8, 0x03, 0x00, 0x00, 0x02, 0x0f, 0x05, 0xc3] }, // read(fd, rsp, 8); ret
        { name: "_emb_holder", bytes: [0xb8, 0x90, 0x90, 0x0f, 0x05, 0xc3] },
      ],
    });
    assert.equal(verifyForeignMachOContainer(readRetMacho, { allowedSyscalls: ["read"] }).ok, false);

    const sigRetMacho = buildSyntheticMachO64({
      cputype: CPU_TYPE_X86_64,
      textSymbols: [
        { name: "_do_sigret", bytes: [0xb8, 0xb8, 0x00, 0x00, 0x02, 0x0f, 0x05, 0xc3] }, // sigreturn (184)
        { name: "_emb_holder", bytes: [0xb8, 0x90, 0x90, 0x0f, 0x05, 0xc3] },
      ],
    });
    assert.equal(verifyForeignMachOContainer(sigRetMacho, { allowedSyscalls: ["sigreturn"] }).ok, false);

    // #11: verify-leaf --macho MUST refuse a Mach-O whose cputype conflicts with --target!
    const x64Path = join(dir, "leaf_x64.macho");
    writeFileSync(
      x64Path,
      buildSyntheticMachO64({
        cputype: CPU_TYPE_X86_64,
        textSymbols: [{ name: "_add_u32", bytes: [0x8d, 0x04, 0x37, 0xc3] }],
      }),
    );
    const armPath = join(dir, "leaf_arm64.macho");
    writeFileSync(
      armPath,
      buildSyntheticMachO64({
        cputype: CPU_TYPE_ARM64,
        textSymbols: [{ name: "_add_arm64", bytes: [0x00, 0x00, 0x01, 0x0b, 0xc0, 0x03, 0x5f, 0xd6] }],
      }),
    );
    const mis1 = runCli(["verify-leaf", "--macho", x64Path, "--symbol", "add_u32", "--target", "linux-aarch64"]);
    assert.equal(mis1.status, 2, "x86-64 Mach-O with --target linux-aarch64 must be refused");
    const mis2 = runCli(["verify-leaf", "--macho", armPath, "--symbol", "add_arm64", "--target", "linux-x86_64"]);
    assert.equal(mis2.status, 2, "ARM64 Mach-O with --target linux-x86_64 must be refused");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("expanded Darwin syscall/import catalogs: x86-64 & ARM64 parity, anti-evasion preservation, and opt-in --allow-frameworks", () => {
  // 1. Catalog uniqueness & XNU x86-64/ARM64 parity across newly added BSD syscalls & Mach traps
  const bsdNrs = new Set<number>();
  const bsdNames = new Set<string>();
  for (const e of DARWIN_BSD_SYSCALL_CATALOG) {
    assert.equal(bsdNrs.has(e.nr), false, `duplicate BSD nr ${String(e.nr)}`);
    assert.equal(bsdNames.has(e.name), false, `duplicate BSD name ${e.name}`);
    bsdNrs.add(e.nr);
    bsdNames.add(e.name);
  }
  const machNrs = new Set<number>();
  const machNames = new Set<string>();
  for (const e of DARWIN_MACH_TRAP_CATALOG) {
    assert.equal(machNrs.has(e.nr), false, `duplicate Mach trap nr ${String(e.nr)}`);
    assert.equal(machNames.has(e.name), false, `duplicate Mach trap name ${e.name}`);
    machNrs.add(e.nr);
    machNames.add(e.name);
  }

  const parityBsd: readonly [number, string, boolean][] = [
    [9, "link", false],
    [27, "recvmsg", false],
    [28, "sendmsg", false],
    [57, "symlink", false],
    [138, "utimes", false],
    [234, "getxattr", false],
    [306, "psynch_rw_rdlock", false],
    [337, "sendfile", false],
    [345, "statfs64", false],
    [414, "pread_nocancel", false],
    [417, "poll_nocancel", false],
    [469, "fstatat", false],
    [470, "fstatat64", false],
    [540, "preadv", false],
    [544, "ulock_wait2", false],
    // Permanently forbidden BSD syscalls MUST stay forbidden on both architectures
    [2, "fork", true],
    [26, "ptrace", true],
    [59, "execve", true],
    [244, "posix_spawn", true],
    [381, "mac_syscall", true],
  ];
  for (const [nr, expectedName, expectedForbidden] of parityBsd) {
    const x64 = decodeDarwinX64SyscallReg(0x2000000 + nr);
    const arm = decodeDarwinArm64SyscallReg(nr);
    assert.equal(x64.syscallClass, "bsd");
    assert.equal(arm.syscallClass, "bsd");
    assert.equal(x64.name, expectedName);
    assert.equal(arm.name, expectedName);
    assert.equal(x64.permanentlyForbidden, expectedForbidden);
    assert.equal(arm.permanentlyForbidden, expectedForbidden);
  }

  const parityMach: readonly [number, string, boolean][] = [
    [3, "mach_absolute_time_trap", false],
    [4, "mach_continuous_time_trap", false],
    [38, "semaphore_timedwait_trap", false],
    [94, "mk_timer_cancel_trap", false],
    // Permanently forbidden Mach traps MUST stay forbidden on both architectures
    [44, "task_name_for_pid", true],
    [45, "task_for_pid", true],
    [46, "pid_for_task", true],
  ];
  for (const [nr, expectedName, expectedForbidden] of parityMach) {
    const x64 = decodeDarwinX64SyscallReg(0x1000000 + nr);
    const arm = decodeDarwinArm64SyscallReg(-nr);
    assert.equal(x64.syscallClass, "mach");
    assert.equal(arm.syscallClass, "mach");
    assert.equal(x64.name, expectedName);
    assert.equal(arm.name, expectedName);
    assert.equal(x64.permanentlyForbidden, expectedForbidden);
    assert.equal(arm.permanentlyForbidden, expectedForbidden);
  }

  // 2. Expanded libSystem pure-userspace & wrapper imports (`__error`, `libm`, `ctype`, `stdio`, CommonCrypto, zlib)
  //    verify cleanly on BOTH x86-64 and ARM64 Mach-O images!
  const pureImports = [
    "___error",
    "_sin",
    "_cos",
    "_sqrt",
    "_pow",
    "_isspace",
    "___maskrune",
    "___stdinp",
    "___stdoutp",
    "___stderrp",
    "___chkstk_darwin",
    "_strlcpy",
    "_crc32",
    "_CC_SHA256",
  ];
  for (const cputype of [CPU_TYPE_X86_64, CPU_TYPE_ARM64] as const) {
    const cleanCode =
      cputype === CPU_TYPE_X86_64 ? [0x31, 0xc0, 0xc3] : [0x00, 0x00, 0x80, 0xd2, 0xc0, 0x03, 0x5f, 0xd6];
    const libcMacho = buildSyntheticMachO64({
      cputype,
      textSymbols: [{ name: "_entry", bytes: cleanCode }],
      undefSymbols: pureImports,
      includeDylib: true,
      dylibName: "/usr/lib/libSystem.B.dylib",
    });
    const res = verifyForeignMachOContainer(libcMacho, { allowedSyscalls: [] });
    assert.equal(res.ok, true, `cputype ${String(cputype)} pure libc/libm/ctype/errno imports must verify`);

    // Also verify expanded system dylibs (`/usr/lib/system/libsystem_m.dylib`, `/usr/lib/libz.1.dylib`)
    assert.equal(ALLOWED_DARWIN_SYSTEM_DYLIBS.has("/usr/lib/system/libsystem_m.dylib"), true);
    const libmMacho = buildSyntheticMachO64({
      cputype,
      textSymbols: [{ name: "_entry", bytes: cleanCode }],
      undefSymbols: ["_sin", "_cos", "_fma"],
      includeDylib: true,
      dylibName: "/usr/lib/system/libsystem_m.dylib",
    });
    assert.equal(verifyForeignMachOContainer(libmMacho, { allowedSyscalls: [] }).ok, true);

    // Negative: unmodeled symbol STILL fails closed!
    const unmodeledMacho = buildSyntheticMachO64({
      cputype,
      textSymbols: [{ name: "_entry", bytes: cleanCode }],
      undefSymbols: ["___error", "_mystery_unmodeled_sym"],
      includeDylib: true,
    });
    const badUnmod = verifyForeignMachOContainer(unmodeledMacho, { allowedSyscalls: [] });
    assert.equal(badUnmod.ok, false);
    assert.equal(badUnmod.code, "macho-syscall-refused");
  }

  // 3. Anti-evasion preservation: newly added memory-writing Darwin syscalls & imports MUST STILL
  //    set wholeImageMutatesReturnControl and refuse embedded `0f 05` + `ret` fail-closed!
  for (const sc of ["pread_nocancel", "recvmsg", "fstatat", "statfs64", "getxattr", "sendfile", "mk_timer_cancel_trap"]) {
    assert.equal(isMemoryWritingDarwinSyscall(sc), true, `${sc} must be marked memory-writing`);
  }
  for (const imp of ["_strlcpy", "_sscanf", "_modf", "_strerror_r", "_CC_SHA256", "_SecRandomCopyBytes", "_vDSP_vadd"]) {
    assert.equal(isMemoryWritingDarwinImport(imp), true, `${imp} must be marked memory-writing`);
  }
  // Concrete x86-64 anti-evasion check: `_strlcpy` + embedded `0f 05` + `ret` MUST fail closed!
  const memWriteEvade = buildSyntheticMachO64({
    cputype: CPU_TYPE_X86_64,
    textSymbols: [{ name: "_emb_holder", bytes: [0xb8, 0x90, 0x90, 0x0f, 0x05, 0xc3] }],
    undefSymbols: ["_strlcpy"],
    includeDylib: true,
  });
  assert.equal(verifyForeignMachOContainer(memWriteEvade, { allowedSyscalls: [] }).ok, false);

  // Security regression: Darwin DIR* directory APIs (`opendir`/`fdopendir`/`readdir`/`closedir`/
  // `rewinddir`/`seekdir`/`telldir`/`dirfd`) and other pointer-mutating newly added APIs (`getopt`,
  // `pthread_detach`, `freeaddrinfo`, `reallocf`) MUST disable embedded `0f 05` + `ret` exemptions!
  const dirAndMutatorSyms: readonly [string, readonly string[]][] = [
    ["_opendir", ["open", "mmap"]],
    ["_fdopendir", ["open", "mmap"]],
    ["_readdir", ["getdirentries64"]],
    ["_closedir", ["close", "munmap"]],
    ["_rewinddir", ["lseek"]],
    ["_seekdir", ["lseek"]],
    ["_telldir", ["lseek"]],
    ["_dirfd", ["fcntl"]],
    ["_getopt", ["write"]],
    ["_pthread_detach", ["psynch_mutexwait"]],
    ["_freeaddrinfo", ["munmap"]],
    ["_reallocf", ["mmap"]],
  ];
  for (const [sym, allowed] of dirAndMutatorSyms) {
    assert.equal(isMemoryWritingDarwinImport(sym), true, `${sym} must be marked memory-writing`);
    const dirEvade = buildSyntheticMachO64({
      cputype: CPU_TYPE_X86_64,
      textSymbols: [{ name: "_emb_holder", bytes: [0xb8, 0x90, 0x90, 0x0f, 0x05, 0xc3] }],
      undefSymbols: [sym],
      includeDylib: true,
    });
    const invDir = buildForeignMachOSyscallInventory(dirEvade);
    assert.equal(invDir.ok, true);
    assert.equal(invDir.site_count >= 1, true, `${sym} must disable embedded 0f 05 exemption`);
    const verDir = verifyForeignMachOContainer(dirEvade, { allowedSyscalls: allowed });
    assert.equal(verDir.ok, false, `${sym} + embedded 0f 05 + ret must fail verify-macho`);
    assert.equal(verDir.code, "macho-syscall-refused");
  }
  assert.equal(isMemoryWritingDarwinSyscall("ulock_wait"), true);
  assert.equal(isMemoryWritingDarwinSyscall("ulock_wait2"), true);
  assert.equal(isMemoryWritingDarwinSyscall("ulock_wake"), true);

  // Concrete x86-64 kernel-write anti-evasion check: `pread_nocancel` (414 = 0x19e) + embedded `0f 05` + `ret` MUST fail closed!
  const preadEvade = buildSyntheticMachO64({
    cputype: CPU_TYPE_X86_64,
    textSymbols: [
      { name: "_do_pread_nc", bytes: [0xb8, 0x9e, 0x01, 0x00, 0x02, 0x0f, 0x05, 0xc3] },
      { name: "_emb_holder", bytes: [0xb8, 0x90, 0x90, 0x0f, 0x05, 0xc3] },
    ],
  });
  assert.equal(verifyForeignMachOContainer(preadEvade, { allowedSyscalls: ["pread_nocancel"] }).ok, false);

  // Security regression: `getopt` / `getopt_long` / `getopt_long_only` write diagnostics to stderr
  // (`write(2)`), and `mktime`/`strftime`/`gmtime*`/`memset_s`/`strcoll`/`CCCrypt` perform hidden
  // libc I/O or allocation syscalls -> MUST NOT pass an empty allowlist!
  for (const getoptSym of ["_getopt", "_getopt_long", "_getopt_long_only"]) {
    const getoptMacho = buildSyntheticMachO64({
      cputype: CPU_TYPE_X86_64,
      textSymbols: [{ name: "_entry", bytes: [0x31, 0xc0, 0xc3] }],
      undefSymbols: [getoptSym],
      includeDylib: true,
    });
    const invG = buildForeignMachOSyscallInventory(getoptMacho);
    assert.equal(invG.ok, true);
    assert.equal(invG.conditional_syscalls.includes("write"), true, `${getoptSym} must imply write(2)`);
    const denyEmpty = verifyForeignMachOContainer(getoptMacho, { allowedSyscalls: [] });
    assert.equal(denyEmpty.ok, false, `${getoptSym} must fail an empty --allow-syscalls policy`);
    assert.equal(denyEmpty.code, "macho-syscall-refused");
    const allowWrite = verifyForeignMachOContainer(getoptMacho, { allowedSyscalls: ["write"] });
    assert.equal(allowWrite.ok, true, `${getoptSym} should pass when write is allowed`);
  }
  for (const tzSym of ["_mktime", "_strftime", "_gmtime", "_gmtime_r", "_timegm"]) {
    assert.deepEqual(impliedDarwinSyscallsForSymbol(tzSym), ["open", "read", "close"]);
    const tzMacho = buildSyntheticMachO64({
      cputype: CPU_TYPE_ARM64,
      textSymbols: [{ name: "_entry", bytes: [0x00, 0x00, 0x80, 0xd2, 0xc0, 0x03, 0x5f, 0xd6] }],
      undefSymbols: [tzSym],
      includeDylib: true,
    });
    assert.equal(verifyForeignMachOContainer(tzMacho, { allowedSyscalls: [] }).ok, false, `${tzSym} must fail empty allowlist`);
  }
  assert.deepEqual(impliedDarwinSyscallsForSymbol("_memset_s"), ["write", "kill"]);
  assert.deepEqual(impliedDarwinSyscallsForSymbol("_strcoll"), ["mmap", "munmap"]);
  assert.deepEqual(impliedDarwinSyscallsForSymbol("_CCCrypt"), ["mmap", "munmap"]);

  // Security regression: zlib `z_stream` APIs hold caller-supplied `zalloc`/`zfree` function-pointer
  // callbacks! Even in a NO-RETURN x86-64 image (zero `ret` instructions, zero memory stores), calling
  // any `z_stream` API MUST disable embedded `0f 05` exemptions and fail closed in `verify-macho`!
  const zlibStreamSyms = [
    "_deflateInit_",
    "_deflateInit2_",
    "_deflate",
    "_deflateEnd",
    "_inflateInit_",
    "_inflateInit2_",
    "_inflate",
    "_inflateEnd",
  ];
  for (const zSym of zlibStreamSyms) {
    assert.equal(isCallbackTakingDarwinImport(zSym), true, `${zSym} must be classified as callback-taking`);
    // No-return x86-64 image: `mov eax, 0x050f9090; jmp -2` (infinite self-loop, ZERO `ret` instructions)
    const noRetZlibMacho = buildSyntheticMachO64({
      cputype: CPU_TYPE_X86_64,
      textSymbols: [{ name: "_no_ret_emb", bytes: [0xb8, 0x90, 0x90, 0x0f, 0x05, 0xeb, 0xfe] }],
      undefSymbols: [zSym],
      includeDylib: true,
      dylibName: "/usr/lib/libz.1.dylib",
    });
    const invZ = buildForeignMachOSyscallInventory(noRetZlibMacho);
    assert.equal(invZ.ok, true);
    assert.equal(invZ.site_count >= 1, true, `${zSym} must disable embedded 0f 05 exemption in no-return image`);
    const verZ = verifyForeignMachOContainer(noRetZlibMacho, { allowedSyscalls: [] });
    assert.equal(verZ.ok, false, `${zSym} must be refused by verify-macho`);
    assert.equal(verZ.code, "macho-syscall-refused");
  }

  // 4. Opt-in `--allow-frameworks`: default-deny, audited opt-in, narrowed subset, CLI + x64/ARM64 parity,
  //    and negative tests for non-system/private/rpath/traversal/unmodeled/callback/forbidden imports!
  const dir = mkdtempSync(join(tmpdir(), "zerolang-macho-fw-"));
  try {
    const cfPath = ALLOWED_DARWIN_SYSTEM_FRAMEWORKS.get("CoreFoundation")!;
    const secPath = ALLOWED_DARWIN_SYSTEM_FRAMEWORKS.get("Security")!;
    assert.equal(cfPath, "/System/Library/Frameworks/CoreFoundation.framework/Versions/A/CoreFoundation");
    assert.equal(secPath, "/System/Library/Frameworks/Security.framework/Versions/A/Security");

    for (const cputype of [CPU_TYPE_X86_64, CPU_TYPE_ARM64] as const) {
      const cleanCode =
        cputype === CPU_TYPE_X86_64 ? [0x31, 0xc0, 0xc3] : [0x00, 0x00, 0x80, 0xd2, 0xc0, 0x03, 0x5f, 0xd6];
      const cfMacho = buildSyntheticMachO64({
        cputype,
        textSymbols: [{ name: "_entry", bytes: cleanCode }],
        undefSymbols: ["_CFStringGetTypeID", "_CFBooleanGetValue", "_kCFBooleanTrue"],
        includeDylib: true,
        dylibName: cfPath,
      });

      // Default (no --allow-frameworks): MUST refuse with macho-untrusted-dylib
      const defRes = verifyForeignMachOContainer(cfMacho, { allowedSyscalls: [] });
      assert.equal(defRes.ok, false);
      assert.equal(defRes.code, "macho-untrusted-dylib");

      // Opt-in boolean & narrowed matching framework: MUST pass
      assert.equal(verifyForeignMachOContainer(cfMacho, { allowedSyscalls: [], allowFrameworks: true }).ok, true);
      assert.equal(
        verifyForeignMachOContainer(cfMacho, { allowedSyscalls: [], allowFrameworks: ["CoreFoundation"] }).ok,
        true,
      );

      // Narrowed non-matching framework: MUST fail closed
      const wrongFw = verifyForeignMachOContainer(cfMacho, { allowedSyscalls: [], allowFrameworks: ["Security"] });
      assert.equal(wrongFw.ok, false);
      assert.equal(wrongFw.code, "macho-untrusted-dylib");

      // Security.framework `_SecRandomCopyBytes` implies `getentropy` -> enforced by `--allow-syscalls`!
      const secMacho = buildSyntheticMachO64({
        cputype,
        textSymbols: [{ name: "_entry", bytes: cleanCode }],
        undefSymbols: ["_SecRandomCopyBytes"],
        includeDylib: true,
        dylibName: secPath,
      });
      assert.equal(
        verifyForeignMachOContainer(secMacho, { allowedSyscalls: ["getentropy"], allowFrameworks: ["Security"] }).ok,
        true,
      );
      const secNoEntropy = verifyForeignMachOContainer(secMacho, {
        allowedSyscalls: [],
        allowFrameworks: ["Security"],
      });
      assert.equal(secNoEntropy.ok, false);
      assert.equal(secNoEntropy.code, "macho-syscall-refused");
    }

    // Negative: memory-writing framework import (`_SecRandomCopyBytes`) + embedded `0f 05` + `ret` MUST fail closed!
    const fwMemEvade = buildSyntheticMachO64({
      cputype: CPU_TYPE_X86_64,
      textSymbols: [{ name: "_emb_holder", bytes: [0xb8, 0x90, 0x90, 0x0f, 0x05, 0xc3] }],
      undefSymbols: ["_SecRandomCopyBytes"],
      includeDylib: true,
      dylibName: secPath,
    });
    assert.equal(
      verifyForeignMachOContainer(fwMemEvade, { allowedSyscalls: ["getentropy"], allowFrameworks: true }).ok,
      false,
    );

    // Negative: non-system, PrivateFrameworks, @rpath, and path-traversal framework paths ALWAYS fail closed!
    const badFrameworkPaths = [
      "/Library/Frameworks/Evil.framework/Versions/A/Evil",
      "/System/Library/PrivateFrameworks/MobileKeyBag.framework/Versions/A/MobileKeyBag",
      "@rpath/CoreFoundation.framework/Versions/A/CoreFoundation",
      "/System/Library/Frameworks/CoreFoundation.framework/Versions/A/../../Evil",
    ];
    for (const badPath of badFrameworkPaths) {
      const badFwMacho = buildSyntheticMachO64({
        cputype: CPU_TYPE_X86_64,
        textSymbols: [{ name: "_entry", bytes: [0x31, 0xc0, 0xc3] }],
        undefSymbols: ["_CFStringGetTypeID"],
        includeDylib: true,
        dylibName: badPath,
      });
      const r = verifyForeignMachOContainer(badFwMacho, { allowedSyscalls: [], allowFrameworks: true });
      assert.equal(r.ok, false, `must refuse untrusted framework path ${badPath}`);
      assert.equal(r.code, "macho-untrusted-dylib");
    }

    // Negative: invalid framework names in policy fail closed with macho-framework-policy-invalid
    assert.equal(resolveAllowedDarwinFrameworks(["EvilFramework"]).ok, false);
    assert.equal(
      resolveAllowedDarwinFrameworks(["/System/Library/PrivateFrameworks/Foo.framework/Versions/A/Foo"]).ok,
      false,
    );

    // Negative: callback-taking / struct-callback / ObjC-bridged / unmodeled symbols & forbidden imports
    // STILL fail closed even with `allowFrameworks: true`!
    const allFwNames = new Set<string>(ALLOWED_DARWIN_SYSTEM_FRAMEWORKS.keys());
    assert.equal(classifyDarwinImport("_dlopen", allFwNames).kind, "forbidden");
    assert.equal(classifyDarwinImport("_posix_spawn", allFwNames).kind, "forbidden");
    assert.equal(classifyDarwinImport("_CFArrayApplyFunction", allFwNames).kind, "unmodeled");
    assert.equal(classifyDarwinImport("_CFRelease", allFwNames).kind, "unmodeled");
    assert.equal(classifyDarwinImport("_CFStringCreateWithCString", allFwNames).kind, "unmodeled");
    assert.equal(classifyDarwinImport("_CFDataCreateWithBytesNoCopy", allFwNames).kind, "unmodeled");
    assert.equal(classifyDarwinImport("_CFDictionaryGetValue", allFwNames).kind, "unmodeled");
    assert.equal(classifyDarwinImport("_fputc", allFwNames).kind, "unmodeled");
    assert.equal(classifyDarwinImport("_freopen", allFwNames).kind, "unmodeled");
    assert.equal(isCallbackTakingDarwinImport("_qsort"), true);
    assert.equal(isCallbackTakingDarwinImport("_pthread_create"), true);
    assert.equal(isCallbackTakingDarwinImport("_at_quick_exit"), true);

    for (const badFwSym of ["_CFArrayApplyFunction", "_CFRelease", "_CFDataCreateWithBytesNoCopy"]) {
      const cbWithFw = buildSyntheticMachO64({
        cputype: CPU_TYPE_X86_64,
        textSymbols: [{ name: "_no_ret", bytes: [0xb8, 0x90, 0x90, 0x0f, 0x05, 0xeb, 0xfe] }],
        undefSymbols: ["_CFStringGetTypeID", badFwSym],
        includeDylib: true,
        dylibName: cfPath,
      });
      const r = verifyForeignMachOContainer(cbWithFw, { allowedSyscalls: [], allowFrameworks: true });
      assert.equal(r.ok, false, `${badFwSym} must fail closed even with --allow-frameworks`);
      assert.equal(r.code, "macho-syscall-refused");
    }

    // Negative: flat-namespace (`MH_FORCE_FLAT`) Mach-O linking CoreFoundation STILL fails closed with --allow-frameworks!
    const flatFw = buildSyntheticMachO64({
      cputype: CPU_TYPE_X86_64,
      textSymbols: [{ name: "_entry", bytes: [0x31, 0xc0, 0xc3] }],
      undefSymbols: ["_CFStringGetTypeID"],
      includeDylib: true,
      dylibName: cfPath,
      headerFlags: 0x200100, // MH_PIE | MH_FORCE_FLAT
    });
    const flatRes = verifyForeignMachOContainer(flatFw, { allowedSyscalls: [], allowFrameworks: true });
    assert.equal(flatRes.ok, false);
    assert.equal(flatRes.code, "macho-flat-namespace-refused");

    // CLI round-trip for `verify-macho --allow-frameworks` (boolean, named list, `=` form, unknown, empty)
    const cfBin = buildSyntheticMachO64({
      cputype: CPU_TYPE_ARM64,
      textSymbols: [{ name: "_entry", bytes: [0x00, 0x00, 0x80, 0xd2, 0xc0, 0x03, 0x5f, 0xd6] }],
      undefSymbols: ["_CFStringGetTypeID", "_CFBooleanGetValue"],
      includeDylib: true,
      dylibName: cfPath,
    });
    const cfBinPath = join(dir, "cf_arm64.macho");
    writeFileSync(cfBinPath, cfBin);

    assert.equal(runCli(["verify-macho", "--macho", cfBinPath]).status, 1);
    assert.equal(runCli(["verify-macho", "--macho", cfBinPath, "--allow-frameworks"]).status, 0);
    assert.equal(runCli(["verify-macho", "--allow-frameworks", "--macho", cfBinPath]).status, 0);
    assert.equal(runCli(["verify-macho", "--macho", cfBinPath, "--allow-frameworks", "CoreFoundation"]).status, 0);
    assert.equal(runCli(["verify-macho", "--macho", cfBinPath, "--allow-frameworks=CoreFoundation"]).status, 0);
    assert.equal(runCli(["verify-macho", "--macho", cfBinPath, "--allow-frameworks", "Security"]).status, 1);

    const badFwCli = runCli(["verify-macho", "--macho", cfBinPath, "--allow-frameworks", "EvilFramework"]);
    assert.equal(badFwCli.status, 1);
    assert.equal((JSON.parse(badFwCli.stdout) as { code: string }).code, "macho-framework-policy-invalid");

    const emptyFwCli = runCli(["verify-macho", "--macho", cfBinPath, "--allow-frameworks="]);
    assert.equal(emptyFwCli.status, 2);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("Mach-O patch isolation catches hidden two-hop mid-instruction branches inside decoded x64 symbols and verify-macho rejects decoy initializer section offsets", () => {
  const dir = mkdtempSync(join(tmpdir(), "zerolang-macho-reg-"));
  try {
    // 1. Mach-O x64 patch isolation: a linearly decodable retained symbol `_twohop` jumps
    //    into the operand bytes of `mov eax, imm32`, where `eb f5` jumps directly into the
    //    interior of `_target` (0x100001002 inside [0x100001000, 0x100001008)).
    const hiddenBranchMacho = buildSyntheticMachO64({
      cputype: CPU_TYPE_X86_64,
      textSymbols: [
        { name: "_target", bytes: [0x8d, 0x04, 0x37, 0xc3, 0x90, 0x90, 0x90, 0x90] }, // 0x100001000..0x100001008
        // 0x100001008: eb 01             -> jmp 0x10000100b (mid-instruction!)
        // 0x10000100a: b8 eb f5 90 90    -> mov eax, 0x9090f5eb (bytes at 0x10000100b are `eb f5` -> jmp 0x100001002!)
        // 0x10000100f: c3                -> ret
        { name: "_twohop", bytes: [0xeb, 0x01, 0xb8, 0xeb, 0xf5, 0x90, 0x90, 0xc3] },
      ],
    });
    const parsedHidden = parseForeignMachO(hiddenBranchMacho);
    assert.equal(parsedHidden.ok, true);
    if (parsedHidden.ok) {
      const patchRes = checkAndApplyMachOSymbolPatch(hiddenBranchMacho, parsedHidden.macho, "_target", [0x89, 0xf8, 0xc3]);
      assert.equal(patchRes.ok, false, "two-hop mid-instruction branch into target interior must be refused");
      if (patchRes.ok === false) {
        assert.equal(patchRes.code, "macho-patch-interior-target");
      }
    }

    // Positive control: clean retained symbol without any interior branch passes.
    const cleanMacho = buildSyntheticMachO64({
      cputype: CPU_TYPE_X86_64,
      textSymbols: [
        { name: "_target", bytes: [0x8d, 0x04, 0x37, 0xc3, 0x90, 0x90, 0x90, 0x90] },
        { name: "_helper", bytes: [0x31, 0xc0, 0xc3] },
      ],
    });
    const parsedClean = parseForeignMachO(cleanMacho);
    assert.equal(parsedClean.ok, true);
    if (parsedClean.ok) {
      const okPatch = checkAndApplyMachOSymbolPatch(cleanMacho, parsedClean.macho, "_target", [0x89, 0xf8, 0xc3]);
      assert.equal(okPatch.ok, true, "clean retained symbol should allow patching");
    }

    // 2. verify-macho initializer entrypoints: a dylib with __DATA_CONST,__mod_init_func (or
    //    __init_offsets / __mod_term_func / __thread_init) whose section_64.offset points at a
    //    benign decoy pointer while the segment VM mapping dyld uses holds a mid-instruction
    //    syscall pointer MUST be rejected fail-closed (`macho-section-segment-mismatch`).
    const buildDecoyInitDylib = (
      mode: "mod-init" | "mod-term" | "thread-init" | "init-offsets",
      tamperOffset: boolean,
    ): Uint8Array => {
      const out = new Uint8Array(0x4000);
      const dv = new DataView(out.buffer);
      const seg1Sz = 72 + 80;
      const seg2Sz = 72 + 80;
      const symSz = 24;
      dv.setUint32(0, 0xfeedfacf, true);
      dv.setUint32(4, CPU_TYPE_X86_64, true);
      dv.setUint32(8, 3, true);
      dv.setUint32(12, 6, true); // MH_DYLIB
      dv.setUint32(16, 3, true);
      dv.setUint32(20, seg1Sz + seg2Sz + symSz, true);
      dv.setUint32(24, 0x200080, true);
      let co = 32;
      // __TEXT: VA 0x100000000..0x100002000, file 0x0..0x2000
      dv.setUint32(co, 0x19, true); dv.setUint32(co + 4, seg1Sz, true);
      writeFixedStr(out, co + 8, "__TEXT", 16);
      dv.setBigUint64(co + 24, 0x100000000n, true); dv.setBigUint64(co + 32, 0x2000n, true);
      dv.setBigUint64(co + 40, 0n, true); dv.setBigUint64(co + 48, 0x2000n, true);
      dv.setUint32(co + 56, 5, true); dv.setUint32(co + 60, 5, true); dv.setUint32(co + 64, 1, true);
      writeFixedStr(out, co + 72, "__text", 16); writeFixedStr(out, co + 88, "__TEXT", 16);
      dv.setBigUint64(co + 104, 0x100001000n, true); dv.setBigUint64(co + 112, 6n, true);
      dv.setUint32(co + 120, 0x1000, true); dv.setUint32(co + 136, 0x80000400, true);
      // `_emb` @ 0x100001000: `mov eax, 0x050f9090; ret` -> +3 (0x100001003) is `0f 05` (`syscall`)!
      out.set([0xb8, 0x90, 0x90, 0x0f, 0x05, 0xc3], 0x1000);
      co += seg1Sz;
      // __DATA_CONST: VA 0x100002000..0x100003000, file 0x2000..0x3000
      dv.setUint32(co, 0x19, true); dv.setUint32(co + 4, seg2Sz, true);
      writeFixedStr(out, co + 8, "__DATA_CONST", 16);
      dv.setBigUint64(co + 24, 0x100002000n, true); dv.setBigUint64(co + 32, 0x1000n, true);
      dv.setBigUint64(co + 40, 0x2000n, true); dv.setBigUint64(co + 48, 0x1000n, true);
      dv.setUint32(co + 56, 3, true); dv.setUint32(co + 60, 3, true); dv.setUint32(co + 64, 1, true);
      dv.setUint32(co + 68, 0x10, true);
      const sName =
        mode === "mod-init"
          ? "__mod_init_func"
          : mode === "mod-term"
            ? "__mod_term_func"
            : mode === "thread-init"
              ? "__thread_init"
              : "__init_offsets";
      const sType = mode === "mod-init" ? 0x09 : mode === "mod-term" ? 0x0a : mode === "thread-init" ? 0x15 : 0x16;
      const sSize = mode === "init-offsets" ? 4n : 8n;
      writeFixedStr(out, co + 72, sName, 16); writeFixedStr(out, co + 88, "__DATA_CONST", 16);
      dv.setBigUint64(co + 104, 0x100002000n, true); dv.setBigUint64(co + 112, sSize, true);
      // When tampered, section_64.offset points to 0x2100 (still inside segment [0x2000, 0x3000)!)
      // while dyld maps VA 0x100002000 from file offset 0x2000!
      dv.setUint32(co + 120, tamperOffset ? 0x2100 : 0x2000, true);
      dv.setUint32(co + 136, sType, true);
      if (mode === "init-offsets") {
        // Real segment-mapped slot (0x2000): mid-insn syscall target when tampered, benign entry otherwise
        dv.setUint32(0x2000, tamperOffset ? 0x1003 : 0x1000, true);
        // Decoy section-offset slot (0x2100): benign entry 0x1000
        dv.setUint32(0x2100, 0x1000, true);
      } else {
        dv.setBigUint64(0x2000, tamperOffset ? 0x100001003n : 0x100001000n, true);
        dv.setBigUint64(0x2100, 0x100001000n, true);
      }
      co += seg2Sz;
      // LC_SYMTAB
      dv.setUint32(co, 0x02, true); dv.setUint32(co + 4, symSz, true);
      dv.setUint32(co + 8, 0x3000, true); dv.setUint32(co + 12, 1, true);
      dv.setUint32(co + 16, 0x3100, true); dv.setUint32(co + 20, 16, true);
      dv.setUint32(0x3000, 1, true); out[0x3004] = 0x0f; out[0x3005] = 1;
      dv.setBigUint64(0x3008, 0x100001000n, true);
      writeFixedStr(out, 0x3101, "_emb", 5);
      return out;
    };

    for (const mode of ["mod-init", "mod-term", "thread-init", "init-offsets"] as const) {
      const decoyDylib = buildDecoyInitDylib(mode, true);
      const verBad = verifyForeignMachOContainer(decoyDylib, { allowedSyscalls: [] });
      assert.equal(verBad.ok, false, `decoy ${mode} section offset must be rejected`);
      assert.equal(verBad.code, "macho-section-segment-mismatch");

      const decoyPath = join(dir, `decoy-${mode}.dylib`);
      writeFileSync(decoyPath, decoyDylib);
      const cliBad = runCli(["verify-macho", "--macho", decoyPath]);
      assert.equal(cliBad.status, 1, `verify-macho CLI must reject decoy ${mode} dylib`);
      assert.equal((JSON.parse(cliBad.stdout) as { code: string }).code, "macho-section-segment-mismatch");

      const cleanDylib = buildDecoyInitDylib(mode, false);
      assert.equal(
        verifyForeignMachOContainer(cleanDylib, { allowedSyscalls: [] }).ok,
        true,
        `aligned ${mode} dylib pointing at valid function entry should pass`,
      );
    }
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

/** Builds a deterministic big-endian Universal/Fat Mach-O (`FAT_MAGIC` 32-bit or `FAT_MAGIC_64` 64-bit). */
function buildSyntheticFatMachO(
  slices: readonly { readonly cputype: number; readonly cpusubtype?: number; readonly bytes: Uint8Array; readonly align?: number }[],
  fat64: boolean = false,
): Uint8Array {
  const entrySize = fat64 ? 32 : 20;
  const headerEnd = 8 + slices.length * entrySize;
  const offsets: number[] = [];
  let cursor = headerEnd;
  for (const s of slices) {
    const shift = s.align ?? 12;
    const alignBytes = 1 << shift;
    const rem = cursor % alignBytes;
    if (rem !== 0) cursor += alignBytes - rem;
    offsets.push(cursor);
    cursor += s.bytes.length;
  }
  const out = new Uint8Array(cursor);
  const dv = new DataView(out.buffer);
  dv.setUint32(0, fat64 ? 0xcafebabf : 0xcafebabe, false); // big-endian FAT_MAGIC(_64)
  dv.setUint32(4, slices.length, false);
  for (let i = 0; i < slices.length; i++) {
    const s = slices[i]!;
    const off = 8 + i * entrySize;
    const sliceOff = offsets[i]!;
    const shift = s.align ?? 12;
    dv.setUint32(off, s.cputype, false);
    dv.setUint32(off + 4, s.cpusubtype ?? (s.cputype === CPU_TYPE_X86_64 ? 3 : 0), false);
    if (fat64) {
      dv.setBigUint64(off + 8, BigInt(sliceOff), false);
      dv.setBigUint64(off + 16, BigInt(s.bytes.length), false);
      dv.setUint32(off + 24, shift, false);
      dv.setUint32(off + 28, 0, false);
    } else {
      dv.setUint32(off + 8, sliceOff, false);
      dv.setUint32(off + 12, s.bytes.length, false);
      dv.setUint32(off + 16, shift, false);
    }
    out.set(s.bytes, sliceOff);
  }
  return out;
}

test("Universal/Fat Mach-O (FAT_MAGIC & FAT_MAGIC_64): --arch slice extraction positive & fail-closed negative tests", () => {
  const x64Slice = buildSyntheticMachO64({
    cputype: CPU_TYPE_X86_64,
    textSymbols: [
      { name: "_add_u32", bytes: [0x8d, 0x04, 0x37, 0xc3, 0x90, 0x90, 0x90, 0x90] },
      { name: "_x64_write", bytes: [0xb8, 0x04, 0x00, 0x00, 0x02, 0x0f, 0x05, 0xc3] },
    ],
  });
  const arm64Slice = buildSyntheticMachO64({
    cputype: CPU_TYPE_ARM64,
    textSymbols: [
      { name: "_add_arm64", bytes: [0x00, 0x00, 0x01, 0x0b, 0xc0, 0x03, 0x5f, 0xd6] },
      { name: "_arm_write", bytes: [0x90, 0x00, 0x80, 0xd2, 0x01, 0x10, 0x00, 0xd4, 0xc0, 0x03, 0x5f, 0xd6] },
    ],
  });

  const fat32 = buildSyntheticFatMachO([
    { cputype: CPU_TYPE_X86_64, bytes: x64Slice, align: 12 },
    { cputype: CPU_TYPE_ARM64, bytes: arm64Slice, align: 14 },
  ], false);
  const fat64 = buildSyntheticFatMachO([
    { cputype: CPU_TYPE_X86_64, bytes: x64Slice, align: 12 },
    { cputype: CPU_TYPE_ARM64, bytes: arm64Slice, align: 14 },
  ], true);

  // Without --arch: MUST fail closed with macho-universal-unsupported and name available slices
  const noArch = parseForeignMachO(fat32);
  assert.equal(noArch.ok, false);
  assert.equal(noArch.code, "macho-universal-unsupported");
  assert.match(noArch.message, /x86_64.*arm64/);

  // With arch selector: both FAT_MAGIC (32-bit) and FAT_MAGIC_64 (64-bit) extract exact thin slices
  for (const fat of [fat32, fat64]) {
    const px = parseForeignMachO(fat, { arch: "x86_64" });
    assert.equal(px.ok, true);
    assert.equal(px.macho.target, "darwin-x86_64");
    assert.ok(px.macho.fat_slice !== undefined);
    assert.deepEqual(px.macho.fat_slice.available_arches, ["x86_64", "arm64"]);

    const pa = parseForeignMachO(fat, { arch: "arm64" });
    assert.equal(pa.ok, true);
    assert.equal(pa.macho.target, "darwin-aarch64");
    assert.ok(pa.macho.fat_slice !== undefined);
    assert.equal(pa.macho.macho_sha256, parseForeignMachO(arm64Slice).ok ? (parseForeignMachO(arm64Slice) as { ok: true; macho: { macho_sha256: string } }).macho.macho_sha256 : "");
  }

  // CLI end-to-end across symbols, disassemble, verify-leaf, infer-contract, syscalls-inventory, verify-macho, macho-patch-check
  const dir = mkdtempSync(join(tmpdir(), "zero-fat-macho-"));
  try {
    const fatPath = join(dir, "universal.bin");
    writeFileSync(fatPath, fat32);

    // Without --arch -> rejected (exit 1, macho-universal-unsupported)
    const symNoArch = runCli(["symbols", "--macho", fatPath]);
    assert.equal(symNoArch.status, 1);
    assert.equal((JSON.parse(symNoArch.stdout) as { code: string }).code, "macho-universal-unsupported");

    // symbols --arch arm64
    const symArm = runCli(["symbols", "--macho", fatPath, "--arch", "arm64"]);
    assert.equal(symArm.status, 0, symArm.stderr + symArm.stdout);
    const symArmJson = JSON.parse(symArm.stdout) as { ok: boolean; target: string; fat_slice?: { available_arches: string[] }; symbols: { name: string }[] };
    assert.equal(symArmJson.ok, true);
    assert.equal(symArmJson.target, "darwin-aarch64");
    assert.deepEqual(symArmJson.fat_slice?.available_arches, ["x86_64", "arm64"]);
    assert.ok(symArmJson.symbols.some((s) => s.name === "_add_arm64"));

    // symbols --extract on Fat slice
    const extArm = runCli(["symbols", "--macho", fatPath, "--arch", "arm64", "--extract", "add_arm64"]);
    assert.equal(extArm.status, 0, extArm.stderr + extArm.stdout);
    assert.equal((JSON.parse(extArm.stdout) as { hex: string }).hex, "00 00 01 0b c0 03 5f d6");

    // disassemble --arch arm64
    const disArm = runCli(["disassemble", "--macho", fatPath, "--arch", "arm64", "--symbol", "add_arm64"]);
    assert.equal(disArm.status, 0, disArm.stderr + disArm.stdout);
    assert.equal((JSON.parse(disArm.stdout) as { ok: boolean }).ok, true);

    // verify-leaf --arch x86_64 & arm64
    const vlX64 = runCli(["verify-leaf", "--macho", fatPath, "--arch", "x86_64", "--symbol", "add_u32", "--abi", "sysv", "--signature", "u64-to-u64"]);
    assert.equal(vlX64.status, 0, vlX64.stderr + vlX64.stdout);
    const vlArm = runCli(["verify-leaf", "--macho", fatPath, "--arch", "arm64", "--symbol", "add_arm64", "--abi", "aapcs64", "--signature", "u64-to-u64"]);
    assert.equal(vlArm.status, 0, vlArm.stderr + vlArm.stdout);

    // infer-contract --arch arm64
    const icArm = runCli(["infer-contract", "--macho", fatPath, "--arch", "arm64", "--symbol", "add_arm64", "--abi", "aapcs64", "--signature", "u64-to-u64"]);
    assert.equal(icArm.status, 0, icArm.stderr + icArm.stdout);

    // syscalls-inventory --arch arm64
    const invArm = runCli(["syscalls-inventory", "--macho", fatPath, "--arch", "arm64"]);
    assert.equal(invArm.status, 0, invArm.stderr + invArm.stdout);
    assert.deepEqual((JSON.parse(invArm.stdout) as { conditional_syscalls: string[] }).conditional_syscalls, ["write"]);

    // verify-macho --arch arm64
    const vmArm = runCli(["verify-macho", "--macho", fatPath, "--arch", "arm64", "--allow-syscalls", "write"]);
    assert.equal(vmArm.status, 0, vmArm.stderr + vmArm.stdout);
    const vmArmJson = JSON.parse(vmArm.stdout) as { ok: boolean; target: string; fat_slice?: { available_arches: string[] } };
    assert.equal(vmArmJson.ok, true);
    assert.equal(vmArmJson.target, "darwin-aarch64");
    assert.deepEqual(vmArmJson.fat_slice?.available_arches, ["x86_64", "arm64"]);

    // macho-patch-check on Fat binary with --arch arm64 --ad-hoc-resign -> emits valid signed thin arm64 slice!
    const patchedArmPath = join(dir, "patched_arm64.macho");
    const patchFat = runCli([
      "macho-patch-check",
      "--macho", fatPath,
      "--arch", "arm64",
      "--symbol", "add_arm64",
      "--abi", "aapcs64",
      "--signature", "u64-to-u64",
      "--replacement-hex", "40 05 80 52 c0 03 5f d6",
      "--ad-hoc-resign",
      "--out", patchedArmPath,
    ]);
    assert.equal(patchFat.status, 0, patchFat.stderr + patchFat.stdout);
    const patchFatJson = JSON.parse(patchFat.stdout) as {
      ok: boolean;
      extracted_from_fat: boolean;
      ad_hoc_resigned: boolean;
      ad_hoc_resigned_identity_stripped: boolean;
    };
    assert.equal(patchFatJson.ok, true);
    assert.equal(patchFatJson.extracted_from_fat, true);
    assert.equal(patchFatJson.ad_hoc_resigned, true);
    assert.equal(patchFatJson.ad_hoc_resigned_identity_stripped, true);

    const vmPatched = runCli([
      "verify-macho",
      "--macho", patchedArmPath,
      "--allow-syscalls", "write",
      "--require-code-signature",
    ]);
    assert.equal(vmPatched.status, 0, vmPatched.stderr + vmPatched.stdout);

    // Invalid --arch value -> usage error (exit 2)
    const badArchCli = runCli(["verify-macho", "--macho", fatPath, "--arch", "riscv64"]);
    assert.equal(badArchCli.status, 2);

    // --arch without --macho -> usage error (exit 2)
    const archNoMacho = runCli(["symbols", "--elf", fatPath, "--arch", "arm64"]);
    assert.equal(archNoMacho.status, 2);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }

  // Negative Fat tests (every unsound container must fail closed):
  // 1. Little-endian swapped Fat header
  const leFat = new Uint8Array(64);
  new DataView(leFat.buffer).setUint32(0, 0xcafebabe, true);
  assert.equal(extractMachOSlice(leFat, "x86_64").ok, false);
  assert.equal((extractMachOSlice(leFat, "x86_64") as { ok: false; code: string }).code, "macho-bad-fat-header");

  // 2. Java .class file (`0xcafebabe`, minor=0, major=65 -> nfat_arch=65 > MAX_FAT_ARCHES)
  const javaClass = new Uint8Array(64);
  new DataView(javaClass.buffer).setUint32(0, 0xcafebabe, false);
  new DataView(javaClass.buffer).setUint32(4, 65, false);
  const javaRes = extractMachOSlice(javaClass, "x86_64");
  assert.equal(javaRes.ok, false);
  assert.equal(javaRes.code, "macho-bad-fat-header");

  // 3. nfat_arch === 0
  const zeroArch = new Uint8Array(64);
  new DataView(zeroArch.buffer).setUint32(0, 0xcafebabe, false);
  new DataView(zeroArch.buffer).setUint32(4, 0, false);
  assert.equal((extractMachOSlice(zeroArch, "x86_64") as { ok: false; code: string }).code, "macho-bad-fat-header");

  // 4. Overlapping slices
  const overlapFat = fat32.slice();
  // Set slice 1 offset equal to slice 0 offset + 0x1000 (overlaps slice 0!)
  const s0Off = new DataView(overlapFat.buffer).getUint32(8 + 8, false);
  new DataView(overlapFat.buffer).setUint32(8 + 20 + 8, s0Off + 0x1000, false);
  new DataView(overlapFat.buffer).setUint32(8 + 20 + 16, 12, false); // keep aligned
  assert.equal((extractMachOSlice(overlapFat, "arm64") as { ok: false; code: string }).code, "macho-fat-overlapping-slices");

  // 5. Slice overlapping Fat header (offset < headerEnd)
  const hdrOverlap = fat32.slice();
  new DataView(hdrOverlap.buffer).setUint32(8 + 8, 16, false);
  new DataView(hdrOverlap.buffer).setUint32(8 + 16, 0, false);
  assert.equal((extractMachOSlice(hdrOverlap, "x86_64") as { ok: false; code: string }).code, "macho-fat-slice-oob");

  // 6. Unaligned slice offset
  const unalignedFat = fat32.slice();
  new DataView(unalignedFat.buffer).setUint32(8 + 8, s0Off + 1, false);
  assert.equal((extractMachOSlice(unalignedFat, "x86_64") as { ok: false; code: string }).code, "macho-bad-fat-header");

  // 7. Requested arch missing
  const x64OnlyFat = buildSyntheticFatMachO([{ cputype: CPU_TYPE_X86_64, bytes: x64Slice }]);
  assert.equal((extractMachOSlice(x64OnlyFat, "arm64") as { ok: false; code: string }).code, "macho-fat-arch-not-found");

  // 8. Duplicate slices for same arch (ambiguous)
  const dupArmFat = buildSyntheticFatMachO([
    { cputype: CPU_TYPE_ARM64, bytes: arm64Slice },
    { cputype: CPU_TYPE_ARM64, bytes: arm64Slice },
  ]);
  assert.equal((extractMachOSlice(dupArmFat, "arm64") as { ok: false; code: string }).code, "macho-fat-ambiguous-arch");

  // 9. Nested Fat header inside a slice
  const nestedFat = buildSyntheticFatMachO([{ cputype: CPU_TYPE_ARM64, bytes: x64OnlyFat }]);
  assert.equal((extractMachOSlice(nestedFat, "arm64") as { ok: false; code: string }).code, "macho-bad-fat-header");

  // 10. Spoofed fat_arch.cputype (claims ARM64, inner mach_header_64 is x86_64)
  const spoofFat = buildSyntheticFatMachO([{ cputype: CPU_TYPE_ARM64, bytes: x64Slice }]);
  assert.equal((extractMachOSlice(spoofFat, "arm64") as { ok: false; code: string }).code, "macho-fat-cputype-mismatch");

  // 11. Thin x86_64 binary passed with --arch arm64
  assert.equal((extractMachOSlice(x64Slice, "arm64") as { ok: false; code: string }).code, "macho-arch-mismatch");

  // 12. Unselected Fat slice defects (nested Fat header, mismatched inner cputype, > 16 MiB) MUST still fail closed even when selecting the valid arm64 slice!
  const unselNested = buildSyntheticFatMachO([
    { cputype: CPU_TYPE_X86_64, bytes: x64OnlyFat, align: 12 },
    { cputype: CPU_TYPE_ARM64, bytes: arm64Slice, align: 14 },
  ]);
  const vmUnselNested = verifyForeignMachOContainer(unselNested, { arch: "arm64", allowedSyscalls: ["write"] });
  assert.equal(vmUnselNested.ok, false);
  assert.equal(vmUnselNested.code, "macho-bad-fat-header");

  const unselMismatch = buildSyntheticFatMachO([
    { cputype: CPU_TYPE_X86_64, bytes: arm64Slice, align: 12 },
    { cputype: CPU_TYPE_ARM64, bytes: arm64Slice, align: 14 },
  ]);
  const vmUnselMismatch = verifyForeignMachOContainer(unselMismatch, { arch: "arm64", allowedSyscalls: ["write"] });
  assert.equal(vmUnselMismatch.ok, false);
  assert.equal(vmUnselMismatch.code, "macho-fat-cputype-mismatch");

  const oversizedX64 = new Uint8Array(16 * 1024 * 1024 + 4096);
  oversizedX64.set(x64Slice, 0);
  const unselTooBig = buildSyntheticFatMachO([
    { cputype: CPU_TYPE_X86_64, bytes: oversizedX64, align: 12 },
    { cputype: CPU_TYPE_ARM64, bytes: arm64Slice, align: 14 },
  ]);
  const vmUnselTooBig = verifyForeignMachOContainer(unselTooBig, { arch: "arm64", allowedSyscalls: ["write"] });
  assert.equal(vmUnselTooBig.ok, false);
  assert.equal(vmUnselTooBig.code, "macho-too-large");
});

test("LC_DYLD_CHAINED_FIXUPS DYLD_CHAINED_PTR_START_MULTI: positive multi-start bind extraction & fail-closed negatives", () => {
  const buildMultiStartMachO = (opts: {
    readonly execTarget?: boolean;
    readonly missingLast?: boolean;
    readonly badOverflowIndex?: boolean;
    readonly badStartInPage?: boolean;
    readonly nonZeroAddend?: boolean;
    readonly zeroSegInfoSize?: boolean;
  }): Uint8Array => {
    const out = new Uint8Array(0x4000);
    const dv = new DataView(out.buffer);
    const textSegSz = 72 + 80;
    const dataSegSz = 72 + 80;
    const symSz = 24;
    const dysymSz = 80;
    const dylibName = "/usr/lib/libSystem.B.dylib";
    const dylibSz = (24 + dylibName.length + 1 + 7) & ~7;
    const chainedSz = 16;
    dv.setUint32(0, 0xfeedfacf, true);
    dv.setUint32(4, CPU_TYPE_X86_64, true);
    dv.setUint32(8, 3, true);
    dv.setUint32(12, 2, true); // MH_EXECUTE
    dv.setUint32(16, 6, true);
    dv.setUint32(20, textSegSz + dataSegSz + symSz + dysymSz + dylibSz + chainedSz, true);
    dv.setUint32(24, 0x200080, true); // MH_PIE | MH_TWOLEVEL

    let co = 32;
    // Segment 0: __TEXT @ file 0..0x2000, VA 0x100000000..0x100002000
    dv.setUint32(co, 0x19, true); dv.setUint32(co + 4, textSegSz, true);
    writeFixedStr(out, co + 8, "__TEXT", 16);
    dv.setBigUint64(co + 24, 0x100000000n, true); dv.setBigUint64(co + 32, 0x2000n, true);
    dv.setBigUint64(co + 40, 0n, true); dv.setBigUint64(co + 48, 0x2000n, true);
    dv.setUint32(co + 56, 7, true); dv.setUint32(co + 60, 5, true); dv.setUint32(co + 64, 1, true);
    const s1 = co + 72;
    writeFixedStr(out, s1, "__text", 16); writeFixedStr(out, s1 + 16, "__TEXT", 16);
    dv.setBigUint64(s1 + 32, 0x100001000n, true); dv.setBigUint64(s1 + 40, 8n, true);
    dv.setUint32(s1 + 48, 0x1000, true); dv.setUint32(s1 + 52, 4, true); dv.setUint32(s1 + 64, 0x80000400, true);
    out.set([0x8d, 0x04, 0x37, 0xc3, 0x90, 0x90, 0x90, 0x90], 0x1000);
    co += textSegSz;

    // Segment 1: __DATA_CONST (SG_READ_ONLY = 0x10) @ file 0x2000..0x3000, VA 0x100002000..0x100003000
    dv.setUint32(co, 0x19, true); dv.setUint32(co + 4, dataSegSz, true);
    writeFixedStr(out, co + 8, "__DATA_CONST", 16);
    dv.setBigUint64(co + 24, 0x100002000n, true); dv.setBigUint64(co + 32, 0x1000n, true);
    dv.setBigUint64(co + 40, 0x2000n, true); dv.setBigUint64(co + 48, 0x1000n, true);
    dv.setUint32(co + 56, 3, true); dv.setUint32(co + 60, 1, true); dv.setUint32(co + 64, 1, true); dv.setUint32(co + 68, 0x10, true);
    const s2 = co + 72;
    writeFixedStr(out, s2, "__got", 16); writeFixedStr(out, s2 + 16, "__DATA_CONST", 16);
    dv.setBigUint64(s2 + 32, 0x100002000n, true); dv.setBigUint64(s2 + 40, 0x40n, true);
    dv.setUint32(s2 + 48, 0x2000, true); dv.setUint32(s2 + 52, 3, true); dv.setUint32(s2 + 64, 0x06, true); // S_NON_LAZY_SYMBOL_POINTERS
    co += dataSegSz;

    // LC_SYMTAB: 1 defined text symbol `_add_u32` (idx 0) + 2 undefined imports `_write` (idx 1), `_read` (idx 2)
    dv.setUint32(co, 0x02, true); dv.setUint32(co + 4, symSz, true);
    dv.setUint32(co + 8, 0x3800, true); dv.setUint32(co + 12, 3, true);
    dv.setUint32(co + 16, 0x3900, true); dv.setUint32(co + 20, 32, true);
    // sym 0: _add_u32
    dv.setUint32(0x3800, 1, true); out[0x3804] = 0x0f; out[0x3805] = 1;
    dv.setBigUint64(0x3808, 0x100001000n, true);
    // sym 1: _write (N_UNDF | N_EXT, lib ordinal 1 in n_desc high byte)
    dv.setUint32(0x3810, 10, true); out[0x3814] = 0x01; out[0x3815] = 0; dv.setUint16(0x3816, 0x0100, true);
    // sym 2: _read (N_UNDF | N_EXT, lib ordinal 1 in n_desc high byte)
    dv.setUint32(0x3820, 17, true); out[0x3824] = 0x01; out[0x3825] = 0; dv.setUint16(0x3826, 0x0100, true);
    writeFixedStr(out, 0x3901, "_add_u32", 9);
    writeFixedStr(out, 0x390a, "_write", 7);
    writeFixedStr(out, 0x3911, "_read", 6);
    co += symSz;

    // LC_DYSYMTAB: 8 indirect symbol slots matching 64-byte `__got` (slot 0 -> sym 1 `_write`, slot 4 -> sym 2 `_read`)
    dv.setUint32(co, 0x0b, true); dv.setUint32(co + 4, dysymSz, true);
    dv.setUint32(co + 56, 0x3a00, true); // indirectsymoff
    dv.setUint32(co + 60, 8, true); // nindirectsyms
    dv.setUint32(0x3a00, 1, true); // slot 0 (+0x00) -> _write
    dv.setUint32(0x3a04, 0x80000000, true); // slot 1 -> LOCAL
    dv.setUint32(0x3a08, 0x80000000, true); // slot 2 -> LOCAL
    dv.setUint32(0x3a0c, 0x80000000, true); // slot 3 -> LOCAL
    dv.setUint32(0x3a10, 2, true); // slot 4 (+0x20) -> _read
    dv.setUint32(0x3a14, 0x80000000, true);
    dv.setUint32(0x3a18, 0x80000000, true);
    dv.setUint32(0x3a1c, 0x80000000, true);
    co += dysymSz;

    // LC_LOAD_DYLIB `/usr/lib/libSystem.B.dylib`
    dv.setUint32(co, 0x0c, true); dv.setUint32(co + 4, dylibSz, true);
    dv.setUint32(co + 8, 24, true);
    writeFixedStr(out, co + 24, dylibName, dylibName.length + 1);
    co += dylibSz;

    // LC_DYLD_CHAINED_FIXUPS @ 0x3000 (size 0x200)
    dv.setUint32(co, 0x80000034, true); dv.setUint32(co + 4, 16, true);
    dv.setUint32(co + 8, 0x3000, true); dv.setUint32(co + 12, 0x200, true);
    dv.setUint32(0x3000, 0, true); // fixups_version
    dv.setUint32(0x3004, 32, true); // starts_offset -> 0x3020
    dv.setUint32(0x3008, 0x100, true); // imports_offset -> 0x3100
    dv.setUint32(0x300c, 0x120, true); // symbols_offset -> 0x3120
    dv.setUint32(0x3010, 2, true); // imports_count = 2 (_write, _read)
    dv.setUint32(0x3014, 1, true); // DYLD_CHAINED_IMPORT

    // Imports @ 0x3100, Symbols @ 0x3120 (`\0_write\0_read\0`)
    writeFixedStr(out, 0x3121, "_write", 7);
    writeFixedStr(out, 0x3128, "_read", 6);
    dv.setUint32(0x3100, (1 << 9) | 1, true); // ord 0: lib_ordinal=1, name_offset=1 (_write)
    dv.setUint32(0x3104, (8 << 9) | 1, true); // ord 1: lib_ordinal=1, name_offset=8 (_read)

    // dyld_chained_starts_in_image @ 0x3020: seg_count = 2
    dv.setUint32(0x3020, 2, true);
    const targetSegIdx = opts.execTarget ? 0 : 1;
    dv.setUint32(0x3024 + targetSegIdx * 4, 16, true); // -> base = 0x3030

    // dyld_chained_starts_in_segment @ 0x3030:
    // header = 22 bytes, page_count = 1 -> page_start[0] @ +22, overflow starts at index 1 (+24, +26)
    const segInfoSize = opts.zeroSegInfoSize ? 0 : 28; // 22 + 2*(1 page + 2 overflow entries) = 28
    dv.setUint32(0x3030 + 0, segInfoSize, true);
    dv.setUint16(0x3030 + 4, 4096, true); // page_size
    dv.setUint16(0x3030 + 6, 6, true); // DYLD_CHAINED_PTR_64_OFFSET
    dv.setBigUint64(0x3030 + 8, opts.execTarget ? 0n : 0x2000n, true);
    dv.setUint16(0x3030 + 20, 1, true); // page_count = 1
    // page_start[0]: DYLD_CHAINED_PTR_START_MULTI (0x8000) | overflowIndex
    dv.setUint16(0x3030 + 22, 0x8000 | (opts.badOverflowIndex ? 0 : 1), true);
    // overflow[0] (page_start[1]): start offset 0x0000 (not last)
    dv.setUint16(0x3030 + 24, opts.badStartInPage ? 4096 : 0x0000, true);
    // overflow[1] (page_start[2]): start offset 0x0020 (with DYLD_CHAINED_PTR_START_LAST unless missingLast)
    dv.setUint16(0x3030 + 26, (opts.missingLast ? 0 : 0x8000) | 0x0020, true);

    // Chained pointer at 0x2000 (slot 0: bind=1, next=0, ord=0 -> _write)
    dv.setUint32(0x2000, opts.nonZeroAddend ? 0x04000000 : 0, true);
    dv.setUint32(0x2004, 0x80000000, true);
    // Chained pointer at 0x2020 (slot 1: bind=1, next=0, ord=1 -> _read)
    dv.setUint32(0x2020, 1, true);
    dv.setUint32(0x2024, 0x80000000, true);
    return out;
  };

  // Positive: both multi-start GOT slots (0x100002000 and 0x100002020) are parsed cleanly!
  const good = buildMultiStartMachO({});
  const pGood = parseForeignMachO(good);
  assert.equal(pGood.ok, true);
  assert.deepEqual(pGood.macho.external_pointer_slots, [0x100002000, 0x100002020]);
  assert.equal(pGood.macho.exec_fixup_violations.length, 0);

  // Negative 1: multi-start targeting executable __TEXT MUST be refused!
  const execMulti = buildMultiStartMachO({ execTarget: true });
  const pExec = parseForeignMachO(execMulti);
  assert.equal(pExec.ok, true);
  assert.ok(pExec.macho.exec_fixup_violations.length > 0);
  const vmExec = verifyForeignMachOContainer(execMulti);
  assert.equal(vmExec.ok, false);
  assert.equal(vmExec.code, "macho-exec-fixup-refused");

  // Negative 2: missing DYLD_CHAINED_PTR_START_LAST terminator -> macho-bind-truncated
  const noLast = parseForeignMachO(buildMultiStartMachO({ missingLast: true }));
  assert.equal(noLast.ok, false);
  assert.equal(noLast.code, "macho-bind-truncated");

  // Negative 3: overflowIndex pointing inside page_start[] -> macho-bad-chained-fixups
  const badIdx = parseForeignMachO(buildMultiStartMachO({ badOverflowIndex: true }));
  assert.equal(badIdx.ok, false);
  assert.equal(badIdx.code, "macho-bad-chained-fixups");

  // Negative 4: startInPage >= pageSize -> macho-bad-chained-fixups
  const badStart = parseForeignMachO(buildMultiStartMachO({ badStartInPage: true }));
  assert.equal(badStart.ok, false);
  assert.equal(badStart.code, "macho-bad-chained-fixups");

  // Negative 5: non-zero bind addend inside multi-start chain -> macho-nonzero-bind-addend (safety limit intact!)
  const badAddend = parseForeignMachO(buildMultiStartMachO({ nonZeroAddend: true }));
  assert.equal(badAddend.ok, false);
  assert.equal(badAddend.code, "macho-nonzero-bind-addend");

  // Negative 6: zero/invalid segInfoSize for multi-start -> macho-bind-truncated
  const zeroSz = parseForeignMachO(buildMultiStartMachO({ zeroSegInfoSize: true }));
  assert.equal(zeroSz.ok, false);
  assert.equal(zeroSz.code, "macho-bind-truncated");
});

test("macho-patch-check explicit opt-in --ad-hoc-resign: preserves original identity by default, strips & re-hashes only on opt-in, fails closed on bad layouts", () => {
  /** Builds a signed Mach-O with __LINKEDIT + LC_CODE_SIGNATURE carrying Developer ID CMS + entitlements + teamId. */
  const buildDeveloperSignedMachO = (cputype: number): Uint8Array => {
    const isArm = cputype === CPU_TYPE_ARM64;
    const fnBytes = isArm
      ? [0x00, 0x00, 0x01, 0x0b, 0xc0, 0x03, 0x5f, 0xd6] // add w0, w0, w1; ret
      : [0x8d, 0x04, 0x37, 0xc3, 0x90, 0x90, 0x90, 0x90]; // lea eax, [rdi+rsi]; ret
    const codeLimit = 0x4000;
    const pageSize = 4096;
    const nCodeSlots = codeLimit / pageSize; // 4 pages
    const ident = "com.example.dev-signed\0";
    const team = "TEAM123456\0";
    const cdHeaderSize = 88;
    const identOff = cdHeaderSize;
    const teamOff = identOff + ident.length;
    const hashOff = teamOff + team.length;
    const cdLen = hashOff + nCodeSlots * 32;
    const entXml = "<plist><dict/></plist>\0";
    const entBlobLen = 8 + entXml.length;
    const cmsPayload = new Uint8Array([0x30, 0x82, 0x00, 0x10, 0xde, 0xad, 0xbe, 0xef]); // non-empty CMS blob
    const cmsBlobLen = 8 + cmsPayload.length;
    const sbHeaderLen = 12 + 3 * 8; // 3 slots: CodeDirectory, Entitlements, CMS
    const sbLen = sbHeaderLen + cdLen + entBlobLen + cmsBlobLen;
    const sigAlloc = (sbLen + 15) & ~15;
    const totalSize = codeLimit + sigAlloc;

    const out = new Uint8Array(totalSize);
    const dv = new DataView(out.buffer);
    const textSegSz = 72 + 80;
    const linkSegSz = 72;
    const symSz = 24;
    const sigCmdSz = 16;
    dv.setUint32(0, 0xfeedfacf, true);
    dv.setUint32(4, cputype, true);
    dv.setUint32(8, isArm ? 0 : 3, true);
    dv.setUint32(12, 2, true); // MH_EXECUTE
    dv.setUint32(16, 4, true);
    dv.setUint32(20, textSegSz + linkSegSz + symSz + sigCmdSz, true);
    dv.setUint32(24, 0x200080, true);

    let co = 32;
    // __TEXT @ 0..0x3000
    dv.setUint32(co, 0x19, true); dv.setUint32(co + 4, textSegSz, true);
    writeFixedStr(out, co + 8, "__TEXT", 16);
    dv.setBigUint64(co + 24, 0x100000000n, true); dv.setBigUint64(co + 32, 0x3000n, true);
    dv.setBigUint64(co + 40, 0n, true); dv.setBigUint64(co + 48, 0x3000n, true);
    dv.setUint32(co + 56, 7, true); dv.setUint32(co + 60, 5, true); dv.setUint32(co + 64, 1, true);
    const s1 = co + 72;
    writeFixedStr(out, s1, "__text", 16); writeFixedStr(out, s1 + 16, "__TEXT", 16);
    dv.setBigUint64(s1 + 32, 0x100001000n, true); dv.setBigUint64(s1 + 40, BigInt(fnBytes.length), true);
    dv.setUint32(s1 + 48, 0x1000, true); dv.setUint32(s1 + 52, 4, true); dv.setUint32(s1 + 64, 0x80000400, true);
    out.set(fnBytes, 0x1000);
    co += textSegSz;

    // __LINKEDIT @ 0x3000..totalSize
    const linkFilesize = totalSize - 0x3000;
    const vmPage = isArm ? 0x4000 : 0x1000;
    const linkVmsize = Math.ceil(linkFilesize / vmPage) * vmPage;
    dv.setUint32(co, 0x19, true); dv.setUint32(co + 4, linkSegSz, true);
    writeFixedStr(out, co + 8, "__LINKEDIT", 16);
    dv.setBigUint64(co + 24, 0x100004000n, true); dv.setBigUint64(co + 32, BigInt(linkVmsize), true);
    dv.setBigUint64(co + 40, 0x3000n, true); dv.setBigUint64(co + 48, BigInt(linkFilesize), true);
    dv.setUint32(co + 56, 1, true); dv.setUint32(co + 60, 1, true);
    co += linkSegSz;

    // LC_SYMTAB inside __LINKEDIT (0x3100..0x3220)
    dv.setUint32(co, 0x02, true); dv.setUint32(co + 4, symSz, true);
    dv.setUint32(co + 8, 0x3100, true); dv.setUint32(co + 12, 1, true);
    dv.setUint32(co + 16, 0x3200, true); dv.setUint32(co + 20, 16, true);
    dv.setUint32(0x3100, 1, true); out[0x3104] = 0x0f; out[0x3105] = 1;
    dv.setBigUint64(0x3108, 0x100001000n, true);
    writeFixedStr(out, 0x3201, "_add_fn", 8);
    co += symSz;

    // LC_CODE_SIGNATURE @ codeLimit..totalSize
    dv.setUint32(co, 0x1d, true); dv.setUint32(co + 4, sigCmdSz, true);
    dv.setUint32(co + 8, codeLimit, true); dv.setUint32(co + 12, sigAlloc, true);

    // SuperBlob @ codeLimit
    const sb = codeLimit;
    dv.setUint32(sb + 0, 0xfade0cc0, false); // CSMAGIC_EMBEDDED_SIGNATURE
    dv.setUint32(sb + 4, sbLen, false);
    dv.setUint32(sb + 8, 3, false);
    const cdRel = sbHeaderLen;
    const entRel = cdRel + cdLen;
    const cmsRel = entRel + entBlobLen;
    dv.setUint32(sb + 12, 0, false); dv.setUint32(sb + 16, cdRel, false);
    dv.setUint32(sb + 20, 5, false); dv.setUint32(sb + 24, entRel, false); // CSSLOT_ENTITLEMENTS
    dv.setUint32(sb + 28, 0x10000, false); dv.setUint32(sb + 32, cmsRel, false); // CSSLOT_SIGNATURES

    const cd = sb + cdRel;
    dv.setUint32(cd + 0, 0xfade0c02, false);
    dv.setUint32(cd + 4, cdLen, false);
    dv.setUint32(cd + 8, 0x20400, false);
    dv.setUint32(cd + 12, 0x0, false); // non-ad-hoc (Developer ID)
    dv.setUint32(cd + 16, hashOff, false);
    dv.setUint32(cd + 20, identOff, false);
    dv.setUint32(cd + 24, 0, false);
    dv.setUint32(cd + 28, nCodeSlots, false);
    dv.setUint32(cd + 32, codeLimit, false);
    out[cd + 36] = 32; out[cd + 37] = 2; out[cd + 38] = 0; out[cd + 39] = 12;
    dv.setUint32(cd + 48, teamOff, false);
    dv.setBigUint64(cd + 72, 0x3000n, false);
    dv.setBigUint64(cd + 80, 1n, false);
    writeFixedStr(out, cd + identOff, ident, ident.length);
    writeFixedStr(out, cd + teamOff, team, team.length);
    for (let p = 0; p < nCodeSlots; p++) {
      const digest = createHash("sha256").update(out.subarray(p * pageSize, (p + 1) * pageSize)).digest();
      out.set(digest, cd + hashOff + p * 32);
    }

    const ent = sb + entRel;
    dv.setUint32(ent + 0, 0xfade7171, false);
    dv.setUint32(ent + 4, entBlobLen, false);
    writeFixedStr(out, ent + 8, entXml, entXml.length);

    const cms = sb + cmsRel;
    dv.setUint32(cms + 0, 0xfade0b01, false);
    dv.setUint32(cms + 4, cmsBlobLen, false);
    out.set(cmsPayload, cms + 8);
    return out;
  };

  for (const cputype of [CPU_TYPE_X86_64, CPU_TYPE_ARM64]) {
    const signed = buildDeveloperSignedMachO(cputype);
    const repl = cputype === CPU_TYPE_ARM64 ? [0xc0, 0x03, 0x5f, 0xd6] : [0x31, 0xc0, 0xc3];

    // Pre-patch signed binary passes verify-macho --require-code-signature
    const preVer = verifyForeignMachOContainer(signed, { requireCodeSignature: true });
    assert.equal(preVer.ok, true);

    const parsed = parseForeignMachO(signed);
    assert.equal(parsed.ok, true);

    // 1. WITHOUT --ad-hoc-resign: NEVER silently strips Developer ID / entitlements; outside_span_mutations === 0!
    const noResign = checkAndApplyMachOSymbolPatch(signed, parsed.macho, "_add_fn", repl, null);
    assert.equal(noResign.ok, true);
    assert.equal(noResign.outside_span_mutations, 0);
    assert.equal(noResign.ad_hoc_resigned, undefined);
    assert.equal(noResign.ad_hoc_resigned_identity_stripped, undefined);
    // Original signature bytes at 0x4000 are untouched, so page 1 hash is now stale -> verify-macho --require-code-signature MUST fail closed!
    assert.deepEqual(noResign.patched_bytes.subarray(0x4000), signed.subarray(0x4000));
    const staleCheck = verifyForeignMachOContainer(noResign.patched_bytes, { requireCodeSignature: true });
    assert.equal(staleCheck.ok, false);
    assert.equal(staleCheck.code, "macho-invalid-code-signature");

    // 2. WITH explicit opt-in adHocResign: strips Developer ID/CMS/entitlements, writes valid CS_ADHOC hashes, records receipt!
    const resigned = checkAndApplyMachOSymbolPatch(signed, parsed.macho, "_add_fn", repl, null, { adHocResign: true });
    assert.equal(resigned.ok, true);
    assert.equal(resigned.ad_hoc_resigned, true);
    assert.equal(resigned.ad_hoc_resigned_identity_stripped, true);
    assert.ok(resigned.outside_span_mutations > 0);
    assert.deepEqual(resigned.previous_code_signature, {
      present: true,
      was_ad_hoc: false,
      had_cms_signature: true,
      had_entitlements: true,
      had_team_id: true,
    });
    assert.equal(resigned.code_signature?.present, true);
    assert.equal(resigned.code_signature?.superblob_valid, true);
    assert.equal(resigned.code_signature?.cs_flags, 0x2); // CS_ADHOC

    const cdRes = verifyMachOCodeDirectoryHashes(resigned.patched_bytes);
    assert.equal(cdRes.ok, true);
    assert.equal(cdRes.csFlags, 0x2);
    assert.equal(cdRes.nSpecialSlots, 0);
    assert.equal(cdRes.pageSize, 4096);

    const postVer = verifyForeignMachOContainer(resigned.patched_bytes, { requireCodeSignature: true });
    assert.equal(postVer.ok, true);

    // Tampering 1 byte after resigning MUST fail hash verification fail-closed!
    const tampered = resigned.patched_bytes.slice();
    tampered[0x1000] = (tampered[0x1000]! ^ 0xff) & 0xff;
    const tamperRes = verifyMachOCodeDirectoryHashes(tampered);
    assert.equal(tamperRes.ok, false);
    assert.equal(tamperRes.code, "macho-invalid-code-signature");
  }

  // Unsigned Mach-O without __LINKEDIT (Case B2: creates __LINKEDIT + LC_CODE_SIGNATURE on opt-in)
  const unsignedArm = buildSyntheticMachO64({
    cputype: CPU_TYPE_ARM64,
    textSymbols: [{ name: "_add_arm64", bytes: [0x00, 0x00, 0x01, 0x0b, 0xc0, 0x03, 0x5f, 0xd6] }],
  });
  const parsedUnsigned = parseForeignMachO(unsignedArm);
  assert.equal(parsedUnsigned.ok, true);
  const resignedNew = checkAndApplyMachOSymbolPatch(
    unsignedArm,
    parsedUnsigned.macho,
    "_add_arm64",
    [0xc0, 0x03, 0x5f, 0xd6],
    null,
    { adHocResign: true },
  );
  assert.equal(resignedNew.ok, true);
  assert.equal(resignedNew.ad_hoc_resigned, true);
  assert.equal(resignedNew.ad_hoc_resigned_identity_stripped, true);
  assert.equal(resignedNew.previous_code_signature?.present, false);
  assert.equal(verifyForeignMachOContainer(resignedNew.patched_bytes, { requireCodeSignature: true }).ok, true);

  // Negative resign tests (unsound layouts fail closed):
  // 1. Non-EOF LC_CODE_SIGNATURE (trailing bytes after signature) -> macho-resign-unsupported-layout
  const signedX64 = buildDeveloperSignedMachO(CPU_TYPE_X86_64);
  const withTrailer = new Uint8Array(signedX64.length + 32);
  withTrailer.set(signedX64, 0);
  const pTrailer = parseForeignMachO(withTrailer);
  assert.equal(pTrailer.ok, true);
  const resTrailer = checkAndApplyMachOSymbolPatch(withTrailer, pTrailer.macho, "_add_fn", [0x31, 0xc0, 0xc3], null, { adHocResign: true });
  assert.equal(resTrailer.ok, false);
  assert.equal(resTrailer.code, "macho-resign-unsupported-layout");

  // 2. Non-zero header padding after load commands when inserting LC_CODE_SIGNATURE -> macho-resign-unsupported-layout
  const dirtyHdr = unsignedArm.slice();
  dirtyHdr[parsedUnsigned.macho.cmds_end + 4] = 0x42;
  const pDirty = parseForeignMachO(dirtyHdr);
  assert.equal(pDirty.ok, true);
  const resDirty = checkAndApplyMachOSymbolPatch(dirtyHdr, pDirty.macho, "_add_arm64", [0xc0, 0x03, 0x5f, 0xd6], null, { adHocResign: true });
  assert.equal(resDirty.ok, false);
  assert.equal(resDirty.code, "macho-resign-unsupported-layout");

  // 3. Invalid code-sign identifier -> macho-resign-bad-ident
  const resBadIdent = checkAndApplyMachOSymbolPatch(
    unsignedArm,
    parsedUnsigned.macho,
    "_add_arm64",
    [0xc0, 0x03, 0x5f, 0xd6],
    null,
    { adHocResign: true, codeSignIdentifier: "bad\x01ident" },
  );
  assert.equal(resBadIdent.ok, false);
  assert.equal(resBadIdent.code, "macho-resign-bad-ident");
});

test("security regression: Mach-O header/load-command overlapping symbols and resigner corrupted ncmds/cmdsize fail closed", () => {
  const cleanX64 = buildSyntheticMachO64({
    cputype: CPU_TYPE_X86_64,
    textSymbols: [{ name: "_add_u32", bytes: [0x8d, 0x04, 0x37, 0xc3, 0x90, 0x90, 0x90, 0x90] }],
  });
  const parsedClean = parseForeignMachO(cleanX64);
  assert.equal(parsedClean.ok, true);
  assert.ok(parsedClean.macho.cmds_end > 32);

  // 1. Crafted Mach-O where __TEXT,__text overlaps mach_header_64 (offset = 16 -> ncmds) and load commands (offset = 48):
  for (const overlapOff of [16, 48]) {
    const crafted = cleanX64.slice();
    const dv = new DataView(crafted.buffer);
    const sec1Off = 32 + 72; // __TEXT,__text section_64 header
    dv.setBigUint64(sec1Off + 32, BigInt(0x100000000 + overlapOff), true); // addr
    dv.setUint32(sec1Off + 48, overlapOff, true); // offset inside header/load commands!
    // Point symbol _add_u32 n_value to 0x100000000 + overlapOff
    dv.setBigUint64(0x3000 + 8, BigInt(0x100000000 + overlapOff), true);

    const parsedCrafted = parseForeignMachO(crafted);
    assert.equal(parsedCrafted.ok, false, `section at offset ${String(overlapOff)} overlapping header/load commands must fail closed`);
    assert.equal(parsedCrafted.code, "macho-section-header-overlap");

    // End-to-end CLI macho-patch-check --ad-hoc-resign MUST refuse it fail-closed!
    const dir = mkdtempSync(join(tmpdir(), "zero-hdr-overlap-"));
    try {
      const p = join(dir, "crafted_hdr_overlap.macho");
      writeFileSync(p, crafted);
      const cli = runCli([
        "macho-patch-check",
        "--macho", p,
        "--symbol", "add_u32",
        "--abi", "sysv",
        "--signature", "u64-to-u64",
        "--replacement-hex", "b8 ff ff ff ff c3",
        "--ad-hoc-resign",
      ]);
      assert.equal(cli.status, 1);
      assert.equal((JSON.parse(cli.stdout) as { code: string }).code, "macho-section-header-overlap");
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  }

  // 2. Direct resolveMachOSymbol & checkAndApplyMachOSymbolPatch defense-in-depth: even a pre-built
  //    ParsedForeignMachO with a symbol overlapping `[0, cmds_end)` MUST be refused fail-closed!
  const cleanSym = parsedClean.macho.symbols[0]!;
  const forgedMacho = {
    ...parsedClean.macho,
    symbols: [
      {
        ...cleanSym,
        vaddr: 0x100000010,
        file_offset: 16,
      },
    ],
  };
  const resolvedForged = resolveMachOSymbol(cleanX64, forgedMacho, "_add_u32");
  assert.equal(resolvedForged.ok, false);
  assert.equal(resolvedForged.code, "macho-symbol-header-overlap");

  const patchForged = checkAndApplyMachOSymbolPatch(
    cleanX64,
    forgedMacho,
    "_add_u32",
    [0x31, 0xc0, 0xc3],
    null,
    { adHocResign: true },
  );
  assert.equal(patchForged.ok, false);
  assert.equal(patchForged.code, "macho-symbol-header-overlap");

  // 3. Direct adHocResignMachO64 defense-in-depth: corrupted ncmds (0xffffffff), OOB sizeofcmds,
  //    mismatched sizeofcmds, zero cmdsize, OOB cmdsize, and header-overlapping sym MUST all fail
  //    closed immediately without looping!
  const corruptNcmds = cleanX64.slice();
  new DataView(corruptNcmds.buffer).setUint32(16, 0xffffffff, true); // 4.29B load commands!
  const rNcmds = adHocResignMachO64(corruptNcmds, parsedClean.macho, cleanSym, "zerolang-ad-hoc");
  assert.equal(rNcmds.ok, false);
  assert.equal(rNcmds.code, "macho-too-many-load-cmds");

  const corruptSizeofOob = cleanX64.slice();
  new DataView(corruptSizeofOob.buffer).setUint32(20, 0x7fffffff, true);
  const rSizeOob = adHocResignMachO64(corruptSizeofOob, parsedClean.macho, cleanSym, "zerolang-ad-hoc");
  assert.equal(rSizeOob.ok, false);
  assert.equal(rSizeOob.code, "macho-bad-load-cmds");

  const corruptSizeofDrift = cleanX64.slice();
  new DataView(corruptSizeofDrift.buffer).setUint32(20, parsedClean.macho.cmds_end - 32 + 16, true);
  const rSizeDrift = adHocResignMachO64(corruptSizeofDrift, parsedClean.macho, cleanSym, "zerolang-ad-hoc");
  assert.equal(rSizeDrift.ok, false);
  assert.equal(rSizeDrift.code, "macho-bad-load-cmds");

  const corruptZeroCmdsize = cleanX64.slice();
  new DataView(corruptZeroCmdsize.buffer).setUint32(32 + 4, 0, true); // cmdsize = 0!
  const rZeroCmd = adHocResignMachO64(corruptZeroCmdsize, parsedClean.macho, cleanSym, "zerolang-ad-hoc");
  assert.equal(rZeroCmd.ok, false);
  assert.equal(rZeroCmd.code, "macho-bad-load-cmds");

  const corruptOobCmdsize = cleanX64.slice();
  new DataView(corruptOobCmdsize.buffer).setUint32(32 + 4, 0x1000, true); // cmdsize > cmdsEnd
  const rOobCmd = adHocResignMachO64(corruptOobCmdsize, parsedClean.macho, cleanSym, "zerolang-ad-hoc");
  assert.equal(rOobCmd.ok, false);
  assert.equal(rOobCmd.code, "macho-bad-load-cmds");

  const rSymOverlap = adHocResignMachO64(
    cleanX64,
    parsedClean.macho,
    { ...cleanSym, file_offset: 16, vaddr: 0x100000010 },
    "zerolang-ad-hoc",
  );
  assert.equal(rSymOverlap.ok, false);
  assert.equal(rSymOverlap.code, "macho-patch-header-overlap");
});
