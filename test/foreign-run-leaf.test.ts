/**
 * Toolchain-free execution tests for PR 7 (`run-leaf` / `trace-leaf --elf --symbol`,
 * native entry stubs for `sysv`/`aapcs64`/`go-internal`/`go-abi0`, verified read-only
 * RODATA mapping at preserved relative VAs, and `ForeignSymbolSubject` digest enforcement
 * at `guest-exec.ts`'s second verification boundary).
 */
import assert from "node:assert/strict";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import test from "node:test";
import { runGuest, DEFAULT_LIMITS } from "../src/host/guest-exec.ts";
import { LEAF_PROFILE } from "../src/verify/index.ts";
import { parseForeignElf, resolveElfSymbol, buildSymbolSubjectAndProvenance } from "../src/foreign/elf-symbols.ts";
import { resolveForeignAbiContext } from "../src/foreign/abi.ts";

const CLI_PATH = fileURLToPath(new URL("../src/cli.ts", import.meta.url));

function hexBytes(hex: string): number[] {
  const cleaned = hex.replace(/\s+/g, "");
  assert.equal(cleaned.length % 2, 0);
  const out: number[] = [];
  for (let i = 0; i < cleaned.length; i += 2) {
    out.push(Number.parseInt(cleaned.slice(i, i + 2), 16));
  }
  return out;
}

function arm64Words(words: readonly number[]): number[] {
  const out: number[] = [];
  for (const w of words) {
    out.push(w & 0xff, (w >>> 8) & 0xff, (w >>> 16) & 0xff, (w >>> 24) & 0xff);
  }
  return out;
}

function runCli(args: readonly string[]): { status: number; stdout: string; stderr: string } {
  const res = spawnSync(process.execPath, [CLI_PATH, ...args], { encoding: "utf8" });
  return { status: res.status ?? -1, stdout: res.stdout ?? "", stderr: res.stderr ?? "" };
}

function withTempDir<T>(fn: (dir: string) => T): T {
  const dir = mkdtempSync(join(tmpdir(), "zero-foreign-run-"));
  try {
    return fn(dir);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

/**
 * Builds a valid ELF64 ET_DYN binary containing one executable PT_LOAD with `symbolName`
 * at `codeVa` and an optional read-only PT_LOAD segment at `roVa` holding `roBytes`.
 */
function buildElf64WithOptionalRodata(opts: {
  machine: "x64" | "arm64";
  symbolName: string;
  codeVa: number;
  codeBytes: readonly number[];
  roVa?: number;
  roBytes?: readonly number[];
}): Uint8Array {
  const eMachine = opts.machine === "x64" ? 62 : 183;
  const hasRo = opts.roVa !== undefined && opts.roBytes !== undefined && opts.roBytes.length > 0;
  const codePageOff = opts.codeVa & 0xfff;
  const codeFilePage = 0x1000;
  const codeFileOff = codeFilePage + codePageOff;
  const codeSegSize = codePageOff + opts.codeBytes.length;

  const roPageOff = hasRo ? (opts.roVa as number) & 0xfff : 0;
  const roFilePage = 0x2000;
  const roFileOff = roFilePage + roPageOff;
  const roSegSize = hasRo ? roPageOff + (opts.roBytes as readonly number[]).length : 0;

  const symtabOff = 0x3000;
  const strtabOff = 0x3100;
  const shstrtabOff = 0x3200;
  const shdrOff = 0x3300;
  const totalSize = 0x3700;
  const buf = new Uint8Array(totalSize);
  const dv = new DataView(buf.buffer);

  const phnum = hasRo ? 2 : 1;
  const shnum = hasRo ? 6 : 5;
  const shstrndx = shnum - 1;

  // ELF header
  buf.set([0x7f, 0x45, 0x4c, 0x46, 2, 1, 1, 0], 0);
  dv.setUint16(16, 3, true); // ET_DYN
  dv.setUint16(18, eMachine, true);
  dv.setUint32(20, 1, true);
  dv.setBigUint64(24, BigInt(opts.codeVa), true);
  dv.setBigUint64(32, 64n, true);
  dv.setBigUint64(40, BigInt(shdrOff), true);
  dv.setUint16(52, 64, true);
  dv.setUint16(54, 56, true);
  dv.setUint16(56, phnum, true);
  dv.setUint16(58, 64, true);
  dv.setUint16(60, shnum, true);
  dv.setUint16(62, shstrndx, true);

  // PHDR 0: RX PT_LOAD for code
  const writePh = (idx: number, flags: number, foff: number, va: number, fsz: number) => {
    const p = 64 + idx * 56;
    dv.setUint32(p + 0, 1, true); // PT_LOAD
    dv.setUint32(p + 4, flags, true);
    dv.setBigUint64(p + 8, BigInt(foff), true);
    dv.setBigUint64(p + 16, BigInt(va), true);
    dv.setBigUint64(p + 24, BigInt(va), true);
    dv.setBigUint64(p + 32, BigInt(fsz), true);
    dv.setBigUint64(p + 40, BigInt(fsz), true);
    dv.setBigUint64(p + 48, 0x1000n, true);
  };
  writePh(0, 5, codeFilePage, opts.codeVa & ~0xfff, Math.max(codeSegSize, 16));
  buf.set(opts.codeBytes, codeFileOff);

  if (hasRo) {
    writePh(1, 4, roFilePage, (opts.roVa as number) & ~0xfff, Math.max(roSegSize, 16));
    buf.set(opts.roBytes as readonly number[], roFileOff);
  }

  // .strtab
  const nameBytes = Buffer.from(opts.symbolName + "\0", "utf8");
  buf.set(nameBytes, strtabOff + 1);

  // .symtab
  const sym1 = symtabOff + 24;
  dv.setUint32(sym1 + 0, 1, true);
  buf[sym1 + 4] = (1 << 4) | 2; // STB_GLOBAL | STT_FUNC
  dv.setUint16(sym1 + 6, 1, true); // .text
  dv.setBigUint64(sym1 + 8, BigInt(opts.codeVa), true);
  dv.setBigUint64(sym1 + 16, BigInt(opts.codeBytes.length), true);

  // .shstrtab
  const shNames = hasRo
    ? "\0.text\0.rodata\0.symtab\0.strtab\0.shstrtab\0"
    : "\0.text\0.symtab\0.strtab\0.shstrtab\0";
  buf.set(Buffer.from(shNames, "utf8"), shstrtabOff);
  const offOf = (s: string) => shNames.indexOf(s);

  const writeShdr = (
    idx: number,
    nameOff: number,
    type: number,
    flags: bigint,
    addr: bigint,
    off: bigint,
    size: bigint,
    link: number,
    info: number,
    entsize: bigint,
  ) => {
    const base = shdrOff + idx * 64;
    dv.setUint32(base + 0, nameOff, true);
    dv.setUint32(base + 4, type, true);
    dv.setBigUint64(base + 8, flags, true);
    dv.setBigUint64(base + 16, addr, true);
    dv.setBigUint64(base + 24, off, true);
    dv.setBigUint64(base + 32, size, true);
    dv.setUint32(base + 40, link, true);
    dv.setUint32(base + 44, info, true);
    dv.setBigUint64(base + 48, 8n, true);
    dv.setBigUint64(base + 56, entsize, true);
  };
  writeShdr(1, offOf(".text"), 1, 6n, BigInt(opts.codeVa), BigInt(codeFileOff), BigInt(opts.codeBytes.length), 0, 0, 0n);
  if (hasRo) {
    writeShdr(2, offOf(".rodata"), 1, 2n, BigInt(opts.roVa as number), BigInt(roFileOff), BigInt((opts.roBytes as readonly number[]).length), 0, 0, 0n);
    writeShdr(3, offOf(".symtab"), 2, 0n, 0n, BigInt(symtabOff), 48n, 4, 1, 24n);
    writeShdr(4, offOf(".strtab"), 3, 0n, 0n, BigInt(strtabOff), BigInt(nameBytes.length + 2), 0, 0, 0n);
    writeShdr(5, offOf(".shstrtab"), 3, 0n, 0n, BigInt(shstrtabOff), BigInt(shNames.length), 0, 0, 0n);
  } else {
    writeShdr(2, offOf(".symtab"), 2, 0n, 0n, BigInt(symtabOff), 48n, 3, 1, 24n);
    writeShdr(3, offOf(".strtab"), 3, 0n, 0n, BigInt(strtabOff), BigInt(nameBytes.length + 2), 0, 0, 0n);
    writeShdr(4, offOf(".shstrtab"), 3, 0n, 0n, BigInt(shstrtabOff), BigInt(shNames.length), 0, 0, 0n);
  }
  return buf;
}

const CAN_RUN_NATIVE_X64 = process.platform === "linux" && process.arch === "x64";

test("foreign run-leaf / trace-leaf (x86-64 native): sysv, go-internal, go-abi0, and u64-to-u64", { skip: !CAN_RUN_NATIVE_X64 }, () => {
  withTempDir((dir) => {
    // 1. Go ABIInternal `bytes-slice-to-u64` (`rax = buf`, `rbx = len`, `rcx = cap`):
    //    Spills `rax`/`rbx` into `[rsp+8]`/`[rsp+16]`, reloads, sums bytes, adds `cap` (`rcx`)!
    // 0x00: 48 89 44 24 08   mov [rsp+8], rax
    // 0x05: 48 89 5c 24 10   mov [rsp+16], rbx
    // 0x0a: 48 8b 7c 24 08   mov rdi, [rsp+8]
    // 0x0f: 48 8b 74 24 10   mov rsi, [rsp+16]
    // 0x14: 48 89 c8         mov rax, rcx        (start acc = cap = len!)
    // 0x17: 31 db            xor ebx, ebx
    // 0x19: 48 39 f3         cmp rbx, rsi
    // 0x1c: 73 0d            jae +13 (-> 0x2b)
    // 0x1e: 0f b6 14 1f      movzx edx, byte ptr [rdi + rbx]
    // 0x22: 48 01 d0         add rax, rdx
    // 0x25: 48 83 c3 01      add rbx, 1
    // 0x29: eb ee            jmp -18 (-> 0x19)
    // 0x2b: c3               ret
    const goInternalBytes = hexBytes(
      "48 89 44 24 08 48 89 5c 24 10 48 8b 7c 24 08 48 8b 74 24 10 " +
      "48 89 c8 31 db 48 39 f3 73 0d 0f b6 14 1f 48 01 d0 48 83 c3 01 eb ee c3",
    );
    const goElf = join(dir, "go-internal.elf");
    writeFileSync(goElf, buildElf64WithOptionalRodata({ machine: "x64", symbolName: "pkg.SumWithCap", codeVa: 0x1000, codeBytes: goInternalBytes }));

    // Input bytes: [10, 20, 30] -> sum = 60, cap = 3 -> expected result = 63!
    const rGo = runCli([
      "run-leaf",
      "--allow-no-namespaces",
      "--elf", goElf,
      "--symbol", "pkg.SumWithCap",
      "--abi", "go-internal",
      "--signature", "bytes-slice-to-u64",
      "--caller-stack-bytes", "32",
      "--stdin-hex", "0a141e",
    ]);
    assert.equal(rGo.status, 0, rGo.stderr || rGo.stdout);
    const jGo = JSON.parse(rGo.stdout);
    assert.equal(jGo.ok, true);
    assert.equal(jGo.verified, true);
    assert.equal(jGo.outcome, "returned");
    assert.equal(jGo.resultDec, "63");
    assert.equal(jGo.elf_symbol.abi_id, "go-internal");
    assert.equal(jGo.elf_symbol.signature_id, "bytes-slice-to-u64");
    assert.equal(jGo.elf_symbol.caller_stack_bytes, 32);

    // 2. `trace-leaf --elf --symbol` produces a non-empty instruction trace starting at offset 0.
    const tGo = runCli([
      "trace-leaf",
      "--allow-no-namespaces",
      "--elf", goElf,
      "--symbol", "pkg.SumWithCap",
      "--abi", "go-internal",
      "--signature", "bytes-slice-to-u64",
      "--caller-stack-bytes", "32",
      "--stdin-hex", "0507",
    ]);
    assert.equal(tGo.status, 0, tGo.stderr || tGo.stdout);
    const jtGo = JSON.parse(tGo.stdout);
    assert.equal(jtGo.ok, true);
    assert.equal(jtGo.resultDec, "14"); // 5 + 7 + cap(2)
    assert.ok(jtGo.steps > 10 && jtGo.trace.length > 10);
    assert.equal(jtGo.trace[0].offset, 0);

    // 3. Go ABI0 `buf-len-to-u64` (`[rsp+8]=buf`, `[rsp+16]=len`, `[rsp+24]=ret`)
    const goAbi0Bytes = hexBytes(
      "48 8b 7c 24 08 48 8b 74 24 10 31 c0 31 c9 " +
      "48 39 f1 73 0d 0f b6 14 0f 48 01 d0 48 83 c1 01 eb ee 48 89 44 24 18 c3",
    );
    const abi0Elf = join(dir, "go-abi0.elf");
    writeFileSync(abi0Elf, buildElf64WithOptionalRodata({ machine: "x64", symbolName: "pkg.Abi0Sum", codeVa: 0x1000, codeBytes: goAbi0Bytes }));
    const rAbi0 = runCli([
      "run-leaf",
      "--allow-no-namespaces",
      "--elf", abi0Elf,
      "--symbol", "pkg.Abi0Sum",
      "--abi", "go-abi0",
      "--signature", "buf-len-to-u64",
      "--caller-stack-bytes", "24",
      "--stdin-hex", "01020304",
    ]);
    assert.equal(rAbi0.status, 0, rAbi0.stderr || rAbi0.stdout);
    const jAbi0 = JSON.parse(rAbi0.stdout);
    assert.equal(jAbi0.ok, true);
    assert.equal(jAbi0.verified, true);
    assert.equal(jAbi0.resultDec, "10");

    // 4. SysV `u64-to-u64` (`lea rax, [rdi + 7]; ret`)
    const add7Bytes = hexBytes("48 8d 47 07 c3");
    const u64Elf = join(dir, "sysv-u64.elf");
    writeFileSync(u64Elf, buildElf64WithOptionalRodata({ machine: "x64", symbolName: "add_seven", codeVa: 0x1000, codeBytes: add7Bytes }));
    const rU64 = runCli([
      "run-leaf",
      "--allow-no-namespaces",
      "--elf", u64Elf,
      "--symbol", "add_seven",
      "--signature", "u64-to-u64",
      "--u64-arg", "35",
    ]);
    assert.equal(rU64.status, 0, rU64.stderr || rU64.stdout);
    const jU64 = JSON.parse(rU64.stdout);
    assert.equal(jU64.ok, true);
    assert.equal(jU64.verified, true);
    assert.equal(jU64.resultDec, "42");

    // Review regression 1 (PRRT_kwDOSejWrM7ITCP0): explicit `--abi zerolang-leaf-v1 --signature u64-to-u64 --u64-arg 35`
    // must forward the integer argument instead of the input buffer pointer.
    const rLeafAbiU64 = runCli([
      "run-leaf",
      "--allow-no-namespaces",
      "--elf", u64Elf,
      "--symbol", "add_seven",
      "--abi", "zerolang-leaf-v1",
      "--signature", "u64-to-u64",
      "--u64-arg", "35",
    ]);
    assert.equal(rLeafAbiU64.status, 0, rLeafAbiU64.stderr || rLeafAbiU64.stdout);
    assert.equal(JSON.parse(rLeafAbiU64.stdout).resultDec, "42");

    // Review regression 2 (PRRT_kwDOSejWrM7ITCP6): full unsigned 64-bit `--u64-arg` values above
    // `Number.MAX_SAFE_INTEGER` (both hex and decimal) execute without precision loss, and >= 2^64 is refused.
    const rHighHex = runCli([
      "run-leaf",
      "--allow-no-namespaces",
      "--elf", u64Elf,
      "--symbol", "add_seven",
      "--signature", "u64-to-u64",
      "--u64-arg", "0xfffffffffffffff0",
    ]);
    assert.equal(rHighHex.status, 0, rHighHex.stderr || rHighHex.stdout);
    assert.equal(JSON.parse(rHighHex.stdout).result, "0xfffffffffffffff7");

    const rHighDec = runCli([
      "run-leaf",
      "--allow-no-namespaces",
      "--elf", u64Elf,
      "--symbol", "add_seven",
      "--signature", "u64-to-u64",
      "--u64-arg", "18446744073709551600",
    ]);
    assert.equal(rHighDec.status, 0, rHighDec.stderr || rHighDec.stdout);
    assert.equal(JSON.parse(rHighDec.stdout).result, "0xfffffffffffffff7");

    const rOverflow = runCli([
      "run-leaf",
      "--allow-no-namespaces",
      "--elf", u64Elf,
      "--symbol", "add_seven",
      "--signature", "u64-to-u64",
      "--u64-arg", "18446744073709551616",
    ]);
    assert.equal(rOverflow.status, 2);
  });
});

test("foreign run-leaf (x86-64 native): RODATA mapped at preserved relative VA (above & below code) and write faults cleanly", { skip: !CAN_RUN_NATIVE_X64 }, () => {
  withTempDir((dir) => {
    // Table of 8 u64 constants at roVa = 0x2080, code at codeVa = 0x1140:
    // `mov rax, qword ptr [rip + disp32]; ret`
    // Instruction: `48 8b 05 <disp32> c3` (length 7 -> next RIP = 0x1147).
    // Target = 0x2080 -> disp32 = 0x2080 - 0x1147 = 0x0f39!
    const roConst = [0xef, 0xbe, 0xad, 0xde, 0x00, 0x00, 0x00, 0x00]; // 0xdeadbeef
    const readAboveCode = hexBytes("48 8b 05 39 0f 00 00 c3");
    const elfAbove = join(dir, "ro-above.elf");
    writeFileSync(
      elfAbove,
      buildElf64WithOptionalRodata({
        machine: "x64",
        symbolName: "read_const",
        codeVa: 0x1140,
        codeBytes: readAboveCode,
        roVa: 0x2080,
        roBytes: roConst,
      }),
    );

    const rAbove = runCli([
      "run-leaf",
      "--allow-no-namespaces",
      "--elf", elfAbove,
      "--symbol", "read_const",
      "--signature", "u64-to-u64",
    ]);
    assert.equal(rAbove.status, 0, rAbove.stderr || rAbove.stdout);
    const jAbove = JSON.parse(rAbove.stdout);
    assert.equal(jAbove.ok, true);
    assert.equal(jAbove.verified, true);
    assert.equal(jAbove.result, "0xdeadbeef");
    assert.ok(jAbove.regions.some((r: { name: string; perms: string }) => r.name === "rodata" && r.perms === "r"));

    // RODATA BELOW code: roVa = 0x1040, codeVa = 0x2120 -> next RIP = 0x2127, disp = 0x1040 - 0x2127 = -0x10e7 = 0xffffef19!
    const readBelowCode = hexBytes("48 8b 05 19 ef ff ff c3");
    const elfBelow = join(dir, "ro-below.elf");
    writeFileSync(
      elfBelow,
      buildElf64WithOptionalRodata({
        machine: "x64",
        symbolName: "read_const_below",
        codeVa: 0x2120,
        codeBytes: readBelowCode,
        roVa: 0x1040,
        roBytes: roConst,
      }),
    );
    const rBelow = runCli([
      "run-leaf",
      "--allow-no-namespaces",
      "--elf", elfBelow,
      "--symbol", "read_const_below",
      "--signature", "u64-to-u64",
    ]);
    assert.equal(rBelow.status, 0, rBelow.stderr || rBelow.stdout);
    assert.equal(JSON.parse(rBelow.stdout).result, "0xdeadbeef");

    // Negative: writing to mapped RODATA (`mov byte ptr [rip + 0x0f39], 0x42; ret` under `--unverified`)
    // MUST fault cleanly with SIGSEGV inside `faultRegion: "rodata"`!
    // `c6 05 38 0f 00 00 42 c3` (length 7 -> next RIP = 0x1147; target = 0x1147 + 0x0f39 = 0x2080, wait: 7 bytes is `c6 05 <4B disp> <1B imm>` -> next RIP = 0x1147 -> disp = 0x0f39!)
    const writeRoCode = hexBytes("c6 05 39 0f 00 00 42 c3");
    const elfWriteRo = join(dir, "ro-write.elf");
    writeFileSync(
      elfWriteRo,
      buildElf64WithOptionalRodata({
        machine: "x64",
        symbolName: "write_ro",
        codeVa: 0x1140,
        codeBytes: writeRoCode,
        roVa: 0x2080,
        roBytes: roConst,
      }),
    );
    // First confirm verifier refuses it without --unverified!
    const rRefused = runCli([
      "run-leaf",
      "--allow-no-namespaces",
      "--elf", elfWriteRo,
      "--symbol", "write_ro",
      "--signature", "u64-to-u64",
    ]);
    assert.equal(rRefused.status, 1);
    assert.equal(JSON.parse(rRefused.stdout).error, "unverified");

    // Under --unverified, hardware PROT_READ catches the write with SIGSEGV in `rodata`!
    const rFault = runCli([
      "run-leaf",
      "--allow-no-namespaces",
      "--unverified",
      "--elf", elfWriteRo,
      "--symbol", "write_ro",
      "--signature", "u64-to-u64",
    ]);
    assert.equal(rFault.status, 1);
    const jFault = JSON.parse(rFault.stdout);
    assert.equal(jFault.ok, false);
    assert.equal(jFault.outcome, "fault");
    assert.equal(jFault.signalName, "SIGSEGV");
    assert.equal(jFault.faultRegion.name, "rodata");
    assert.equal(jFault.faultRegion.perms, "r");
  });
});

test("foreign run-leaf (AArch64): Go ABIInternal, Go ABI0, and RODATA write fault", () => {
  withTempDir((dir) => {
    // 1. Go ABIInternal AArch64 `bytes-slice-to-u64` (`x0 = buf`, `x1 = len`, `x2 = cap`):
    //    Spills x0/x1 into [sp, #8]/[sp, #16], reloads, sums bytes + cap (`x2`)!
    const goArmBytes = arm64Words([
      0xf90007e0, // str x0, [sp, #8]
      0xf9000be1, // str x1, [sp, #16]
      0xf94007e3, // ldr x3, [sp, #8]
      0xf9400be4, // ldr x4, [sp, #16]
      0xaa0203e0, // mov x0, x2       (acc = cap = len!)
      0xd2800005, // mov x5, #0
      0xeb0400bf, // cmp x5, x4
      0x540000a2, // b.cs +20
      0x38656866, // ldrb w6, [x3, x5]
      0x8b060000, // add x0, x0, x6
      0x910004a5, // add x5, x5, #1
      0x17fffffb, // b -20
      0xd65f03c0, // ret
    ]);
    const goArmElf = join(dir, "go-arm64.elf");
    writeFileSync(goArmElf, buildElf64WithOptionalRodata({ machine: "arm64", symbolName: "pkg.ArmSumWithCap", codeVa: 0x1000, codeBytes: goArmBytes }));

    const rArm = runCli([
      "run-leaf",
      "--allow-no-namespaces",
      "--elf", goArmElf,
      "--symbol", "pkg.ArmSumWithCap",
      "--abi", "go-internal",
      "--signature", "bytes-slice-to-u64",
      "--caller-stack-bytes", "32",
      "--stdin-hex", "0a141e",
    ]);
    assert.equal(rArm.status, 0, rArm.stderr || rArm.stdout);
    const jArm = JSON.parse(rArm.stdout);
    assert.equal(jArm.ok, true);
    assert.equal(jArm.verified, true);
    assert.equal(jArm.resultDec, "63");
    assert.equal(jArm.elf_symbol.abi_id, "go-internal");

    // 2. Go ABI0 AArch64 `u64-to-u64` (`[sp, #8] = arg`, `[sp, #16] = ret`):
    //    `ldr x0, [sp, #8]; add x0, x0, #13; str x0, [sp, #16]; ret`
    const abi0ArmBytes = arm64Words([
      0xf94007e0, // ldr x0, [sp, #8]
      0x91003400, // add x0, x0, #13
      0xf9000be0, // str x0, [sp, #16]
      0xd65f03c0, // ret
    ]);
    const abi0ArmElf = join(dir, "go-abi0-arm64.elf");
    writeFileSync(abi0ArmElf, buildElf64WithOptionalRodata({ machine: "arm64", symbolName: "pkg.ArmAbi0Add13", codeVa: 0x1000, codeBytes: abi0ArmBytes }));
    const rArm0 = runCli([
      "run-leaf",
      "--allow-no-namespaces",
      "--elf", abi0ArmElf,
      "--symbol", "pkg.ArmAbi0Add13",
      "--abi", "go-abi0",
      "--signature", "u64-to-u64",
      "--caller-stack-bytes", "16",
      "--u64-arg", "29",
    ]);
    assert.equal(rArm0.status, 0, rArm0.stderr || rArm0.stdout);
    assert.equal(JSON.parse(rArm0.stdout).resultDec, "42");

    // Full 64-bit `--u64-arg` above `Number.MAX_SAFE_INTEGER` on AArch64 emulator too:
    const rArmHigh = runCli([
      "run-leaf",
      "--allow-no-namespaces",
      "--elf", abi0ArmElf,
      "--symbol", "pkg.ArmAbi0Add13",
      "--abi", "go-abi0",
      "--signature", "u64-to-u64",
      "--caller-stack-bytes", "16",
      "--u64-arg", "0xdeadbeefcafebabe",
    ]);
    assert.equal(rArmHigh.status, 0, rArmHigh.stderr || rArmHigh.stdout);
    assert.equal(JSON.parse(rArmHigh.stdout).result, "0xdeadbeefcafebacb");

    // 3. AArch64 RODATA write under --unverified (`adrp x1, +0x1000; add x1, x1, #0x40; str x0, [x1]; ret`) faults in `rodata`!
    //    codeVa = 0x1000, roVa = 0x2040 -> adrp imm = +1 page (0xb0000001: immlo=1 -> bit 29 = 1 -> 0xb0000001).
    const writeRoArm = arm64Words([
      0xb0000001, // adrp x1, +0x1000 (0x2000)
      0x91010021, // add x1, x1, #0x40 (0x2040)
      0xf9000020, // str x0, [x1]
      0xd65f03c0, // ret
    ]);
    const armRoElf = join(dir, "arm64-ro.elf");
    writeFileSync(
      armRoElf,
      buildElf64WithOptionalRodata({
        machine: "arm64",
        symbolName: "arm_write_ro",
        codeVa: 0x1000,
        codeBytes: writeRoArm,
        roVa: 0x2040,
        roBytes: [1, 2, 3, 4, 5, 6, 7, 8],
      }),
    );
    const rArmFault = runCli([
      "run-leaf",
      "--allow-no-namespaces",
      "--unverified",
      "--elf", armRoElf,
      "--symbol", "arm_write_ro",
      "--signature", "u64-to-u64",
    ]);
    assert.equal(rArmFault.status, 1);
    const jArmFault = JSON.parse(rArmFault.stdout);
    assert.equal(jArmFault.outcome, "fault");
    assert.equal(jArmFault.faultRegion.name, "rodata");
    assert.equal(jArmFault.faultRegion.perms, "r");
  });
});

test("foreign run-leaf: fail-closed negatives, subject-digest verification boundary, and default .hex unchanged", () => {
  withTempDir((dir) => {
    const code = hexBytes("48 8d 47 01 c3"); // lea rax, [rdi + 1]; ret
    const elfBytes = buildElf64WithOptionalRodata({ machine: "x64", symbolName: "inc_u64", codeVa: 0x1000, codeBytes: code });
    const elfPath = join(dir, "inc.elf");
    writeFileSync(elfPath, elfBytes);

    // 1. Unsupported signature exits 2 with `unsupported-foreign-signature`.
    const badSig = runCli([
      "run-leaf",
      "--allow-no-namespaces",
      "--elf", elfPath,
      "--symbol", "inc_u64",
      "--signature", "struct-by-value",
    ]);
    assert.equal(badSig.status, 2);
    assert.equal(JSON.parse(badSig.stderr).error, "unsupported-foreign-signature");

    // 2. Wrong ABI for target exits 2 with `unsupported-foreign-abi`.
    const badAbi = runCli([
      "run-leaf",
      "--allow-no-namespaces",
      "--elf", elfPath,
      "--symbol", "inc_u64",
      "--abi", "aapcs64",
    ]);
    assert.equal(badAbi.status, 2);
    assert.equal(JSON.parse(badAbi.stderr).error, "unsupported-foreign-abi");

    // 3. Tampered `ForeignSymbolSubject.verification_subject_digest` is caught at `runGuest`'s second boundary.
    const parsedElf = parseForeignElf(elfBytes);
    assert.equal(parsedElf.ok, true);
    if (!parsedElf.ok) return;
    const sym = resolveElfSymbol(elfBytes, parsedElf.elf, "inc_u64", null);
    assert.equal(sym.ok, true);
    if (!sym.ok) return;
    const abiRes = resolveForeignAbiContext({
      abi: "sysv",
      target: "linux-x86_64",
      signature: "u64-to-u64",
      callerStackBytes: 0,
      profile: LEAF_PROFILE,
      hasExplicitContract: false,
    });
    assert.equal(abiRes.ok, true);
    if (!abiRes.ok) return;
    const { subject, provenance } = buildSymbolSubjectAndProvenance(sym.resolved, {
      profileId: LEAF_PROFILE.id,
      abiId: "sysv",
      signatureId: "u64-to-u64",
      callerStackBytes: 0,
    });
    const tamperedReply = runGuest({
      code: Uint8Array.from(sym.resolved.codeBytes),
      stdin: new Uint8Array(0),
      limits: DEFAULT_LIMITS,
      trace: false,
      maxSteps: 1024,
      unverified: false,
      requireNamespaces: false,
      targetArch: "linux-x86_64",
      profileId: LEAF_PROFILE.id,
      foreign: {
        resolvedSymbol: sym.resolved,
        abiId: "sysv",
        signatureId: "u64-to-u64",
        callerStackBytes: 0,
        abiCtx: abiRes.verifyCtx,
        subject: { ...subject, verification_subject_digest: "sha256:0000000000000000000000000000000000000000000000000000000000000000" },
        provenance,
      },
    });
    assert.equal(tamperedReply.error, "subject-digest-mismatch");

    // 4. Default `.hex` `run-leaf` emits no `elf_symbol` field and behaves identically.
    if (CAN_RUN_NATIVE_X64) {
      const hexRun = runCli(["run-leaf", "--allow-no-namespaces", "--code-hex", "b82a000000c3"]);
      assert.equal(hexRun.status, 0, hexRun.stderr || hexRun.stdout);
      const jHex = JSON.parse(hexRun.stdout);
      assert.equal(jHex.ok, true);
      assert.equal(jHex.resultDec, "42");
      assert.equal("elf_symbol" in jHex, false);
    }
  });
});

test("foreign run-leaf security regression: ET_EXEC absolute jump tables are refused and BR to ARM64 return sentinel faults", () => {
  withTempDir((dir) => {
    // 1. Crafted AArch64 ET_EXEC whose `abs64` jump-table entry 0 equals `0x18000000` (ARM64 emulator
    //    `RETURN_SENTINEL`). Because foreign symbols are relocated at runtime, verified execution MUST
    //    refuse `abs64` jump tables (`unproven-indirect-jump`), and even `--unverified` `br x2` to
    //    `0x18000000` MUST fault rather than reporting `outcome: "returned"`.
    const adrX1 = (imm: number) => (((imm & 3) << 29) | (0x10 << 24) | (((imm >>> 2) & 0x7ffff) << 5) | 1) >>> 0;
    const armCode = arm64Words([
      0x92400000,      // 0x00 (0x17fffff0): and x0, x0, #1
      adrX1(0x100c),   // 0x04 (0x17fffff4): adr x1, +0x100c (-> 0x18001000)
      0xf8607822,      // 0x08 (0x17fffff8): ldr x2, [x1, x0, lsl #3]
      0xd61f0040,      // 0x0c (0x17fffffc): br x2
      0xd2800540,      // 0x10 (0x18000000): mov x0, #42
      0xd65f03c0,      // 0x14 (0x18000004): ret
    ]);
    const armRo = [
      0x00, 0x00, 0x00, 0x18, 0x00, 0x00, 0x00, 0x00, // 0x18000000
      0x04, 0x00, 0x00, 0x18, 0x00, 0x00, 0x00, 0x00, // 0x18000004
    ];
    const armBuf = new Uint8Array(0x4000);
    const dv = new DataView(armBuf.buffer);
    armBuf.set([0x7f, 0x45, 0x4c, 0x46, 2, 1, 1, 0], 0);
    dv.setUint16(16, 2, true); // ET_EXEC
    dv.setUint16(18, 183, true); // EM_AARCH64
    dv.setUint32(20, 1, true);
    dv.setBigUint64(24, 0x17fffff0n, true);
    dv.setBigUint64(32, 64n, true);
    dv.setBigUint64(40, 0x3500n, true);
    dv.setUint16(52, 64, true);
    dv.setUint16(54, 56, true);
    dv.setUint16(56, 2, true);
    dv.setUint16(58, 64, true);
    dv.setUint16(60, 6, true);
    dv.setUint16(62, 5, true);

    dv.setUint32(64 + 0, 1, true);
    dv.setUint32(64 + 4, 5, true);
    dv.setBigUint64(64 + 8, 0x1000n, true);
    dv.setBigUint64(64 + 16, 0x17fff000n, true);
    dv.setBigUint64(64 + 24, 0x17fff000n, true);
    dv.setBigUint64(64 + 32, 0x1008n, true);
    dv.setBigUint64(64 + 40, 0x1008n, true);
    dv.setBigUint64(64 + 48, 0x1000n, true);
    armBuf.set(armCode, 0x1ff0);

    dv.setUint32(64 + 56 + 0, 1, true);
    dv.setUint32(64 + 56 + 4, 4, true);
    dv.setBigUint64(64 + 56 + 8, 0x3000n, true);
    dv.setBigUint64(64 + 56 + 16, 0x18001000n, true);
    dv.setBigUint64(64 + 56 + 24, 0x18001000n, true);
    dv.setBigUint64(64 + 56 + 32, 0x10n, true);
    dv.setBigUint64(64 + 56 + 40, 0x10n, true);
    dv.setBigUint64(64 + 56 + 48, 0x1000n, true);
    armBuf.set(armRo, 0x3000);

    armBuf.set(Buffer.from("abs_jump\0"), 0x3201);
    dv.setUint32(0x3100 + 24, 1, true);
    armBuf[0x3100 + 28] = (1 << 4) | 2;
    dv.setUint16(0x3100 + 30, 1, true);
    dv.setBigUint64(0x3100 + 32, 0x17fffff0n, true);
    dv.setBigUint64(0x3100 + 40, BigInt(armCode.length), true);
    const shn = "\0.text\0.rodata\0.symtab\0.strtab\0.shstrtab\0";
    armBuf.set(Buffer.from(shn), 0x3300);
    const wSh = (i: number, n: number, t: number, fl: bigint, a: bigint, o: bigint, s: bigint, l: number, inf: number, es: bigint) => {
      const b = 0x3500 + i * 64;
      dv.setUint32(b, n, true);
      dv.setUint32(b + 4, t, true);
      dv.setBigUint64(b + 8, fl, true);
      dv.setBigUint64(b + 16, a, true);
      dv.setBigUint64(b + 24, o, true);
      dv.setBigUint64(b + 32, s, true);
      dv.setUint32(b + 40, l, true);
      dv.setUint32(b + 44, inf, true);
      dv.setBigUint64(b + 48, 8n, true);
      dv.setBigUint64(b + 56, es, true);
    };
    wSh(1, shn.indexOf(".text"), 1, 6n, 0x17fffff0n, 0x1ff0n, BigInt(armCode.length), 0, 0, 0n);
    wSh(2, shn.indexOf(".rodata"), 1, 2n, 0x18001000n, 0x3000n, 16n, 0, 0, 0n);
    wSh(3, shn.indexOf(".symtab"), 2, 0n, 0n, 0x3100n, 48n, 4, 1, 24n);
    wSh(4, shn.indexOf(".strtab"), 3, 0n, 0n, 0x3200n, 16n, 0, 0, 0n);
    wSh(5, shn.indexOf(".shstrtab"), 3, 0n, 0n, 0x3300n, BigInt(shn.length), 0, 0, 0n);

    const armElfPath = join(dir, "et-exec-abs-arm64.elf");
    writeFileSync(armElfPath, armBuf);

    // Verified run MUST refuse the ET_EXEC `abs64` jump table before execution.
    const rVerified = runCli([
      "run-leaf",
      "--allow-no-namespaces",
      "--elf", armElfPath,
      "--symbol", "abs_jump",
      "--signature", "u64-to-u64",
      "--u64-arg", "0",
    ]);
    assert.equal(rVerified.status, 1);
    const jVerified = JSON.parse(rVerified.stdout);
    assert.equal(jVerified.ok, false);
    assert.equal(jVerified.error, "unverified");
    assert.equal(jVerified.code, "unproven-indirect-jump");

    // Defense-in-depth: even under `--unverified`, `br x2` jumping to `0x18000000` (`RETURN_SENTINEL`)
    // MUST fault cleanly instead of reporting `outcome: "returned"`.
    const rUnverified = runCli([
      "run-leaf",
      "--allow-no-namespaces",
      "--unverified",
      "--elf", armElfPath,
      "--symbol", "abs_jump",
      "--signature", "u64-to-u64",
      "--u64-arg", "0",
    ]);
    assert.equal(rUnverified.status, 1);
    const jUnverified = JSON.parse(rUnverified.stdout);
    assert.equal(jUnverified.ok, false);
    assert.equal(jUnverified.outcome, "fault");

    // 2. Crafted x86-64 ET_EXEC with an `abs64` jump table (`and rdi, 1; lea rax, [rip + disp32]; jmp qword ptr [rax + rdi*8]`):
    //    `codeVa = 0x401000`, `roVa = 0x402000`.
    //    0x00: 48 83 e7 01             and rdi, 1
    //    0x04: 48 8d 05 f5 0f 00 00    lea rax, [rip + 0xff5] (-> 0x40100b + 0xff5 = 0x402000)
    //    0x0b: ff 24 f8                jmp qword ptr [rax + rdi*8]
    //    0x0e: b8 2a 00 00 00          mov eax, 42
    //    0x13: c3                      ret
    const x64Code = hexBytes("48 83 e7 01 48 8d 05 f5 0f 00 00 ff 24 f8 b8 2a 00 00 00 c3");
    const x64Ro = [
      0x0e, 0x10, 0x40, 0x00, 0x00, 0x00, 0x00, 0x00, // 0x40100e
      0x13, 0x10, 0x40, 0x00, 0x00, 0x00, 0x00, 0x00, // 0x401013
    ];
    const x64Elf = buildElf64WithOptionalRodata({
      machine: "x64",
      symbolName: "x64_abs_jump",
      codeVa: 0x401000,
      codeBytes: x64Code,
      roVa: 0x402000,
      roBytes: x64Ro,
    });
    // Flip e_type from ET_DYN (3) to ET_EXEC (2)
    new DataView(x64Elf.buffer).setUint16(16, 2, true);
    const x64ElfPath = join(dir, "et-exec-abs-x64.elf");
    writeFileSync(x64ElfPath, x64Elf);

    const rX64 = runCli([
      "run-leaf",
      "--allow-no-namespaces",
      "--elf", x64ElfPath,
      "--symbol", "x64_abs_jump",
      "--signature", "u64-to-u64",
      "--u64-arg", "0",
    ]);
    assert.equal(rX64.status, 1);
    const jX64 = JSON.parse(rX64.stdout);
    assert.equal(jX64.ok, false);
    assert.equal(jX64.error, "unverified");
    assert.equal(jX64.code, "unproven-indirect-jump");
  });
});
