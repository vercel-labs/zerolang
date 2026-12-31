import test from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { spawnSync } from "node:child_process";
import { resolveSolver } from "../src/experimental/prove/solver.ts";
import {
  MAX_RESOLVE_MACHO_SYMBOL_BYTES,
  parseForeignMachO,
  resolveMachOSymbol,
} from "../src/foreign/macho-symbols.ts";

const CLI_PATH = resolve(process.cwd(), "src/cli.ts");

function runCli(args: readonly string[]): { readonly status: number; readonly stdout: string; readonly stderr: string } {
  const res = spawnSync(process.execPath, [CLI_PATH, ...args], {
    encoding: "utf8",
    timeout: 60_000,
  });
  return {
    status: res.status ?? -1,
    stdout: res.stdout ?? "",
    stderr: res.stderr ?? "",
  };
}

function writeFixedStr(buf: Uint8Array, off: number, s: string, maxLen: number): void {
  for (let i = 0; i < Math.min(s.length, maxLen); i++) {
    buf[off + i] = s.charCodeAt(i);
  }
}

function writeCStr(buf: Uint8Array, off: number, s: string): number {
  for (let i = 0; i < s.length; i++) buf[off + i] = s.charCodeAt(i);
  buf[off + s.length] = 0;
  return off + s.length + 1;
}

const IMAGE_FILE_MACHINE_AMD64 = 0x8664;
const IMAGE_FILE_MACHINE_ARM64 = 0xaa64;
const CPU_TYPE_X86_64 = 0x01000007;
const CPU_TYPE_ARM64 = 0x0100000c;

function buildSyntheticPe32Plus(opts: {
  readonly machine: number;
  readonly functions: readonly { readonly name: string; readonly bytes: readonly number[] }[];
}): Uint8Array {
  const out = new Uint8Array(0x4000);
  const dv = new DataView(out.buffer);
  out[0] = 0x4d;
  out[1] = 0x5a;
  dv.setUint32(0x3c, 0x80, true);

  out[0x80] = 0x50;
  out[0x81] = 0x45;
  dv.setUint16(0x84, opts.machine, true);
  dv.setUint16(0x86, 2, true); // .text + .rdata
  dv.setUint16(0x94, 240, true); // OptionalHeader64 size
  dv.setUint16(0x96, 0x2022, true); // DLL | EXECUTABLE

  const opt = 0x98;
  dv.setUint16(opt, 0x20b, true); // PE32+
  dv.setUint32(opt + 16, 0x1000, true); // AddressOfEntryPoint
  dv.setBigUint64(opt + 24, 0x140000000n, true); // ImageBase
  dv.setUint32(opt + 32, 0x1000, true); // SectionAlignment
  dv.setUint32(opt + 36, 0x200, true); // FileAlignment
  dv.setUint32(opt + 56, 0x4000, true); // SizeOfImage
  dv.setUint32(opt + 60, 0x400, true); // SizeOfHeaders
  dv.setUint16(opt + 70, 0x0160, true); // HIGH_ENTROPY_VA | DYNAMIC_BASE | NX_COMPAT
  dv.setUint32(opt + 108, 16, true); // NumberOfRvaAndSizes

  // Export directory at RVA 0x2000 (file 0x2000)
  dv.setUint32(opt + 112, 0x2000, true);
  dv.setUint32(opt + 116, 0x400, true);

  const secOff = opt + 240;
  // Section 0: .text @ RVA 0x1000, file 0x1000, size 0x1000
  writeFixedStr(out, secOff, ".text", 8);
  dv.setUint32(secOff + 8, 0x1000, true);
  dv.setUint32(secOff + 12, 0x1000, true);
  dv.setUint32(secOff + 16, 0x1000, true);
  dv.setUint32(secOff + 20, 0x1000, true);
  dv.setUint32(secOff + 36, 0x60000020, true); // R | X | CODE

  // Section 1: .rdata @ RVA 0x2000, file 0x2000, size 0x1000
  const s1 = secOff + 40;
  writeFixedStr(out, s1, ".rdata", 8);
  dv.setUint32(s1 + 8, 0x1000, true);
  dv.setUint32(s1 + 12, 0x2000, true);
  dv.setUint32(s1 + 16, 0x1000, true);
  dv.setUint32(s1 + 20, 0x2000, true);
  dv.setUint32(s1 + 36, 0x40000040, true); // R | INITIALIZED_DATA

  // Write functions at 16-byte aligned slots in .text
  const fnRvas: number[] = [];
  let textPos = 0;
  for (let i = 0; i < opts.functions.length; i++) {
    const fn = opts.functions[i]!;
    fnRvas.push(0x1000 + textPos);
    for (let j = 0; j < fn.bytes.length; j++) out[0x1000 + textPos + j] = fn.bytes[j]!;
    // Pad gap with NOPs (`0x90` x64 or `d503201f` ARM64)
    const aligned = (textPos + fn.bytes.length + 15) & ~15;
    if (opts.machine === IMAGE_FILE_MACHINE_ARM64) {
      for (let p = textPos + fn.bytes.length; p + 4 <= aligned; p += 4) {
        dv.setUint32(0x1000 + p, 0xd503201f, true);
      }
    } else {
      for (let p = textPos + fn.bytes.length; p < aligned; p++) out[0x1000 + p] = 0x90;
    }
    textPos = aligned;
  }

  // Export directory @ 0x2000
  const n = opts.functions.length;
  dv.setUint32(0x2010, 1, true); // OrdinalBase
  dv.setUint32(0x2014, n, true); // NumberOfFunctions
  dv.setUint32(0x2018, n, true); // NumberOfNames
  dv.setUint32(0x201c, 0x2040, true); // AddressOfFunctions
  dv.setUint32(0x2020, 0x2080, true); // AddressOfNames
  dv.setUint32(0x2024, 0x20c0, true); // AddressOfNameOrdinals
  let strPos = 0x2100;
  for (let i = 0; i < n; i++) {
    dv.setUint32(0x2040 + i * 4, fnRvas[i]!, true);
    dv.setUint32(0x2080 + i * 4, strPos, true);
    dv.setUint16(0x20c0 + i * 2, i, true);
    strPos = writeCStr(out, strPos, opts.functions[i]!.name);
  }
  return out;
}

function buildSyntheticMachO64(opts: {
  readonly cputype: number;
  readonly functions: readonly { readonly name: string; readonly bytes: readonly number[] }[];
}): Uint8Array {
  const out = new Uint8Array(0x4000);
  const dv = new DataView(out.buffer);
  const segSz = 72 + 80;
  const symSz = 24;
  dv.setUint32(0, 0xfeedfacf, true);
  dv.setUint32(4, opts.cputype, true);
  dv.setUint32(8, opts.cputype === CPU_TYPE_X86_64 ? 3 : 0, true);
  dv.setUint32(12, 2, true); // MH_EXECUTE
  dv.setUint32(16, 2, true);
  dv.setUint32(20, segSz + symSz, true);
  dv.setUint32(24, 0x200080, true); // MH_PIE | MH_TWOLEVEL

  let textPos = 0;
  const fnVas: number[] = [];
  for (let i = 0; i < opts.functions.length; i++) {
    const fn = opts.functions[i]!;
    fnVas.push(0x100001000 + textPos);
    for (let j = 0; j < fn.bytes.length; j++) out[0x1000 + textPos + j] = fn.bytes[j]!;
    const aligned = (textPos + fn.bytes.length + 15) & ~15;
    if (opts.cputype === CPU_TYPE_ARM64) {
      for (let p = textPos + fn.bytes.length; p + 4 <= aligned; p += 4) {
        dv.setUint32(0x1000 + p, 0xd503201f, true);
      }
    } else {
      for (let p = textPos + fn.bytes.length; p < aligned; p++) out[0x1000 + p] = 0x90;
    }
    textPos = aligned;
  }

  // LC_SEGMENT_64 __TEXT
  let co = 32;
  dv.setUint32(co, 0x19, true);
  dv.setUint32(co + 4, segSz, true);
  writeFixedStr(out, co + 8, "__TEXT", 16);
  dv.setBigUint64(co + 24, 0x100000000n, true);
  dv.setBigUint64(co + 32, 0x2000n, true);
  dv.setBigUint64(co + 40, 0n, true);
  dv.setBigUint64(co + 48, 0x2000n, true);
  dv.setUint32(co + 56, 7, true);
  dv.setUint32(co + 60, 5, true);
  dv.setUint32(co + 64, 1, true);
  const s1 = co + 72;
  writeFixedStr(out, s1, "__text", 16);
  writeFixedStr(out, s1 + 16, "__TEXT", 16);
  dv.setBigUint64(s1 + 32, 0x100001000n, true);
  dv.setBigUint64(s1 + 40, BigInt(textPos), true);
  dv.setUint32(s1 + 48, 0x1000, true);
  dv.setUint32(s1 + 52, 4, true);
  dv.setUint32(s1 + 64, 0x80000400, true);
  co += segSz;

  // LC_SYMTAB
  const symOff = 0x2200;
  const strOff = 0x2600;
  let strPos = 1;
  for (let i = 0; i < opts.functions.length; i++) {
    const off = symOff + i * 16;
    dv.setUint32(off, strPos, true);
    out[off + 4] = 0x0f; // N_SECT | N_EXT
    out[off + 5] = 1; // section 1
    dv.setBigUint64(off + 8, BigInt(fnVas[i]!), true);
    strPos = writeCStr(out, strOff + strPos, opts.functions[i]!.name) - strOff;
  }
  dv.setUint32(co, 0x02, true);
  dv.setUint32(co + 4, symSz, true);
  dv.setUint32(co + 8, symOff, true);
  dv.setUint32(co + 12, opts.functions.length, true);
  dv.setUint32(co + 16, strOff, true);
  dv.setUint32(co + 20, strPos, true);
  return out;
}

const INC_SPEC_JSON = JSON.stringify({
  schema: "zerolang-spec-v1",
  params: [{ name: "n", kind: "int", sort: "u64" }],
  returns: [{ name: "out", sort: "u64" }],
  requires: [],
  ensures: [
    {
      op: "eq",
      a: { op: "result", name: "out" },
      b: { op: "add", a: { op: "param", name: "n" }, b: { op: "lit", sort: "u64", v: "1" } },
    },
  ],
});

test("prove & infer-contract --pe (win32-x86_64 & win32-aarch64) and --macho (darwin-x86_64 & darwin-aarch64)", () => {
  const z3Info = resolveSolver("z3");
  const bwInfo = resolveSolver("bitwuzla");
  const solver = z3Info.ok ? "z3" : bwInfo.ok ? "bitwuzla" : null;

  const dir = mkdtempSync(join(tmpdir(), "zerolang-prove-pe-macho-"));
  try {
    const specPath = join(dir, "inc.spec.json");
    writeFileSync(specPath, INC_SPEC_JSON, "utf8");

    // 1. Windows x86-64 PE32+ (`win32-x86_64`, Win64 ABI `rcx -> rax`)
    const peX64Path = join(dir, "win64.dll");
    writeFileSync(
      peX64Path,
      buildSyntheticPe32Plus({
        machine: IMAGE_FILE_MACHINE_AMD64,
        functions: [
          // lea rax, [rcx + 1]; ret
          { name: "inc_win64", bytes: [0x48, 0x8d, 0x41, 0x01, 0xc3] },
          // lea rax, [rdi + 1]; ret (wrong ABI: SysV instead of Win64!)
          { name: "inc_sysv_wrong", bytes: [0x48, 0x8d, 0x47, 0x01, 0xc3] },
          // lea rax, [rcx + 2]; ret (buggy implementation)
          { name: "inc_bad", bytes: [0x48, 0x8d, 0x41, 0x02, 0xc3] },
          // mov [rsp - 8], rcx; lea rax, [rcx + 1]; ret (illegal red-zone access on Win64!)
          { name: "inc_redzone", bytes: [0x48, 0x89, 0x4c, 0x24, 0xf8, 0x48, 0x8d, 0x41, 0x01, 0xc3] },
        ],
      }),
    );

    // 2. Windows ARM64 PE32+ (`win32-aarch64`, AAPCS64 `x0 -> x0`)
    const peArm64Path = join(dir, "win_arm64.dll");
    writeFileSync(
      peArm64Path,
      buildSyntheticPe32Plus({
        machine: IMAGE_FILE_MACHINE_ARM64,
        functions: [
          // add x0, x0, #1; ret
          { name: "inc_arm64", bytes: [0x00, 0x04, 0x00, 0x91, 0xc0, 0x03, 0x5f, 0xd6] },
          // add x0, x0, #2; ret
          { name: "inc_arm64_bad", bytes: [0x00, 0x08, 0x00, 0x91, 0xc0, 0x03, 0x5f, 0xd6] },
        ],
      }),
    );

    // 3. macOS x86-64 Mach-O (`darwin-x86_64`, SysV `rdi -> rax`)
    const machoX64Path = join(dir, "darwin_x64.macho");
    writeFileSync(
      machoX64Path,
      buildSyntheticMachO64({
        cputype: CPU_TYPE_X86_64,
        functions: [
          { name: "_inc_x64", bytes: [0x48, 0x8d, 0x47, 0x01, 0xc3] },
          { name: "_inc_win64_wrong", bytes: [0x48, 0x8d, 0x41, 0x01, 0xc3] },
        ],
      }),
    );

    // 4. macOS ARM64 Mach-O (`darwin-aarch64`, AAPCS64 `x0 -> x0`)
    const machoArm64Path = join(dir, "darwin_arm64.macho");
    writeFileSync(
      machoArm64Path,
      buildSyntheticMachO64({
        cputype: CPU_TYPE_ARM64,
        functions: [
          { name: "_inc_arm64", bytes: [0x00, 0x04, 0x00, 0x91, 0xc0, 0x03, 0x5f, 0xd6] },
          { name: "_inc_arm64_bad", bytes: [0x00, 0x08, 0x00, 0x91, 0xc0, 0x03, 0x5f, 0xd6] },
        ],
      }),
    );

    // Negative CLI / ABI / safety checks (run regardless of solver availability)
    // (a) Mutual exclusion: --pe + --macho -> exit 2
    assert.equal(
      runCli([
        "--experimental=prove", "prove",
        "--pe", peX64Path, "--macho", machoX64Path,
        "--symbol", "inc_win64", "--spec", specPath, "--solver", "none",
      ]).status,
      2,
    );
    // (b) Win64 PE refuses --abi sysv and --abi zerolang-leaf-v1 -> exit 2
    assert.equal(
      runCli([
        "--experimental=prove", "prove",
        "--pe", peX64Path, "--symbol", "inc_win64",
        "--abi", "sysv", "--signature", "u64-to-u64", "--spec", specPath, "--solver", "none",
      ]).status,
      2,
    );
    assert.equal(
      runCli([
        "--experimental=prove", "prove",
        "--pe", peX64Path, "--symbol", "inc_win64",
        "--abi", "zerolang-leaf-v1", "--signature", "u64-to-u64", "--spec", specPath, "--solver", "none",
      ]).status,
      2,
    );
    // (c) PE & Mach-O refuse missing --signature / --contract -> exit 2
    assert.equal(
      runCli([
        "--experimental=prove", "prove",
        "--pe", peX64Path, "--symbol", "inc_win64", "--spec", specPath, "--solver", "none",
      ]).status,
      2,
    );
    assert.equal(
      runCli([
        "--experimental=prove", "prove",
        "--macho", machoArm64Path, "--symbol", "inc_arm64", "--spec", specPath, "--solver", "none",
      ]).status,
      2,
    );
    // (d) macOS Mach-O refuses --abi win64 and --abi zerolang-leaf-v1 -> exit 2
    assert.equal(
      runCli([
        "--experimental=prove", "prove",
        "--macho", machoX64Path, "--symbol", "inc_x64",
        "--abi", "win64", "--signature", "u64-to-u64", "--spec", specPath, "--solver", "none",
      ]).status,
      2,
    );
    assert.equal(
      runCli([
        "--experimental=prove", "prove",
        "--macho", machoX64Path, "--symbol", "inc_x64",
        "--abi", "zerolang-leaf-v1", "--signature", "u64-to-u64", "--spec", specPath, "--solver", "none",
      ]).status,
      2,
    );
    // (e) Conflicting --target fails closed -> exit 2
    assert.equal(
      runCli([
        "--experimental=prove", "prove",
        "--pe", peX64Path, "--symbol", "inc_win64",
        "--target", "linux-aarch64", "--abi", "win64", "--signature", "u64-to-u64",
        "--spec", specPath, "--solver", "none",
      ]).status,
      2,
    );
    // (f) Symlinked PE / Mach-O refused fail-closed -> exit 2
    const symPe = join(dir, "link.dll");
    const symMacho = join(dir, "link.macho");
    symlinkSync(peX64Path, symPe);
    symlinkSync(machoX64Path, symMacho);
    assert.equal(
      runCli([
        "--experimental=prove", "prove",
        "--pe", symPe, "--symbol", "inc_win64",
        "--abi", "win64", "--signature", "u64-to-u64", "--spec", specPath, "--solver", "none",
      ]).status,
      2,
    );
    assert.equal(
      runCli([
        "--experimental=prove", "prove",
        "--macho", symMacho, "--symbol", "inc_x64",
        "--abi", "sysv", "--signature", "u64-to-u64", "--spec", specPath, "--solver", "none",
      ]).status,
      2,
    );

    // (g) infer-contract --pe & --macho across all 4 targets + ABI refusal
    const infPeX64 = runCli([
      "infer-contract", "--pe", peX64Path, "--symbol", "inc_win64",
      "--abi", "win64", "--signature", "u64-to-u64",
    ]);
    assert.equal(infPeX64.status, 0, infPeX64.stderr || infPeX64.stdout);
    const infPeX64J = JSON.parse(infPeX64.stdout);
    assert.equal(infPeX64J.ok, true);
    assert.equal(infPeX64J.pe_symbol.target, "win32-x86_64");
    assert.equal(infPeX64J.pe_symbol.abi, "win64");

    assert.equal(
      runCli(["infer-contract", "--pe", peX64Path, "--symbol", "inc_win64", "--abi", "sysv", "--signature", "u64-to-u64"]).status,
      2,
    );

    const infPeArm = runCli([
      "infer-contract", "--pe", peArm64Path, "--symbol", "inc_arm64",
      "--abi", "aapcs64", "--signature", "u64-to-u64",
    ]);
    assert.equal(infPeArm.status, 0, infPeArm.stderr || infPeArm.stdout);
    assert.equal(JSON.parse(infPeArm.stdout).pe_symbol.target, "win32-aarch64");

    const infMachoX64 = runCli([
      "infer-contract", "--macho", machoX64Path, "--symbol", "inc_x64",
      "--abi", "sysv", "--signature", "u64-to-u64",
    ]);
    assert.equal(infMachoX64.status, 0, infMachoX64.stderr || infMachoX64.stdout);
    assert.equal(JSON.parse(infMachoX64.stdout).macho_symbol.target, "darwin-x86_64");

    assert.equal(
      runCli(["infer-contract", "--macho", machoX64Path, "--symbol", "inc_x64", "--abi", "win64", "--signature", "u64-to-u64"]).status,
      2,
    );

    const infMachoArm = runCli([
      "infer-contract", "--macho", machoArm64Path, "--symbol", "inc_arm64",
      "--abi", "aapcs64", "--signature", "u64-to-u64",
    ]);
    assert.equal(infMachoArm.status, 0, infMachoArm.stderr || infMachoArm.stdout);
    assert.equal(JSON.parse(infMachoArm.stdout).macho_symbol.target, "darwin-aarch64");

    // (h) Live SMT proofs across ALL 4 non-Linux native targets when z3/bitwuzla is present
    if (solver !== null) {
      // Win64 PE x86-64: PROVED (auto-defaults ABI to win64 when --signature passed!)
      const pWin64 = runCli([
        "--experimental=prove", "prove",
        "--pe", peX64Path, "--symbol", "inc_win64",
        "--signature", "u64-to-u64", "--spec", specPath, "--solver", solver, "--no-cache",
      ]);
      assert.equal(pWin64.status, 0, pWin64.stderr || pWin64.stdout);
      const jWin64 = JSON.parse(pWin64.stdout);
      assert.equal(jWin64.ok, true);
      assert.equal(jWin64.verdict, "PROVED");
      assert.equal(jWin64.pe_symbol.target, "win32-x86_64");
      assert.equal(jWin64.pe_symbol.abi, "win64");
      assert.equal(jWin64.pe_symbol.signature, "u64-to-u64");
      assert.equal(jWin64.pe_symbol.symbol, "inc_win64");

      // Win64 PE x86-64 wrong ABI (reads rdi instead of rcx) -> COUNTEREXAMPLE
      const pWin64WrongAbi = runCli([
        "--experimental=prove", "prove",
        "--pe", peX64Path, "--symbol", "inc_sysv_wrong",
        "--abi", "win64", "--signature", "u64-to-u64", "--spec", specPath, "--solver", solver, "--no-cache",
      ]);
      assert.notEqual(pWin64WrongAbi.status, 0);
      assert.equal(JSON.parse(pWin64WrongAbi.stdout).ok, false);

      // Win64 PE x86-64 buggy (+2 instead of +1) -> REFUTED with counterexample
      const pWin64Bad = runCli([
        "--experimental=prove", "prove",
        "--pe", peX64Path, "--symbol", "inc_bad",
        "--abi", "win64", "--signature", "u64-to-u64", "--spec", specPath, "--solver", solver, "--no-cache",
      ]);
      assert.notEqual(pWin64Bad.status, 0);
      assert.equal(JSON.parse(pWin64Bad.stdout).verdict, "REFUTED");

      // Win64 PE x86-64 red-zone access below RSP -> REFUSED fail-closed
      const pWin64RedZone = runCli([
        "--experimental=prove", "prove",
        "--pe", peX64Path, "--symbol", "inc_redzone",
        "--abi", "win64", "--signature", "u64-to-u64", "--spec", specPath, "--solver", solver, "--no-cache",
      ]);
      assert.notEqual(pWin64RedZone.status, 0);
      assert.equal(JSON.parse(pWin64RedZone.stdout).ok, false);

      // Windows ARM64 PE: PROVED & REFUTED
      const pWinArm = runCli([
        "--experimental=prove", "prove",
        "--pe", peArm64Path, "--symbol", "inc_arm64",
        "--abi", "aapcs64", "--signature", "u64-to-u64", "--spec", specPath, "--solver", solver, "--no-cache",
      ]);
      assert.equal(pWinArm.status, 0, pWinArm.stderr || pWinArm.stdout);
      const jWinArm = JSON.parse(pWinArm.stdout);
      assert.equal(jWinArm.ok, true);
      assert.equal(jWinArm.verdict, "PROVED");
      assert.equal(jWinArm.pe_symbol.target, "win32-aarch64");

      const pWinArmBad = runCli([
        "--experimental=prove", "prove",
        "--pe", peArm64Path, "--symbol", "inc_arm64_bad",
        "--abi", "aapcs64", "--signature", "u64-to-u64", "--spec", specPath, "--solver", solver, "--no-cache",
      ]);
      assert.notEqual(pWinArmBad.status, 0);
      assert.equal(JSON.parse(pWinArmBad.stdout).verdict, "REFUTED");

      // macOS x86-64 Mach-O: PROVED (accepts unprefixed `inc_x64`) & wrong ABI rejected
      const pMacX64 = runCli([
        "--experimental=prove", "prove",
        "--macho", machoX64Path, "--symbol", "inc_x64",
        "--abi", "sysv", "--signature", "u64-to-u64", "--spec", specPath, "--solver", solver, "--no-cache",
      ]);
      assert.equal(pMacX64.status, 0, pMacX64.stderr || pMacX64.stdout);
      const jMacX64 = JSON.parse(pMacX64.stdout);
      assert.equal(jMacX64.ok, true);
      assert.equal(jMacX64.verdict, "PROVED");
      assert.equal(jMacX64.macho_symbol.target, "darwin-x86_64");
      assert.equal(jMacX64.macho_symbol.abi, "sysv");

      const pMacX64WrongAbi = runCli([
        "--experimental=prove", "prove",
        "--macho", machoX64Path, "--symbol", "inc_win64_wrong",
        "--abi", "sysv", "--signature", "u64-to-u64", "--spec", specPath, "--solver", solver, "--no-cache",
      ]);
      assert.notEqual(pMacX64WrongAbi.status, 0);
      assert.equal(JSON.parse(pMacX64WrongAbi.stdout).ok, false);

      // macOS ARM64 Mach-O: PROVED & REFUTED
      const pMacArm = runCli([
        "--experimental=prove", "prove",
        "--macho", machoArm64Path, "--symbol", "inc_arm64",
        "--abi", "aapcs64", "--signature", "u64-to-u64", "--spec", specPath, "--solver", solver, "--no-cache",
      ]);
      assert.equal(pMacArm.status, 0, pMacArm.stderr || pMacArm.stdout);
      const jMacArm = JSON.parse(pMacArm.stdout);
      assert.equal(jMacArm.ok, true);
      assert.equal(jMacArm.verdict, "PROVED");
      assert.equal(jMacArm.macho_symbol.target, "darwin-aarch64");

      const pMacArmBad = runCli([
        "--experimental=prove", "prove",
        "--macho", machoArm64Path, "--symbol", "inc_arm64_bad",
        "--abi", "aapcs64", "--signature", "u64-to-u64", "--spec", specPath, "--solver", solver, "--no-cache",
      ]);
      assert.notEqual(pMacArmBad.status, 0);
      assert.equal(JSON.parse(pMacArmBad.stdout).verdict, "REFUTED");
    }
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("resolveMachOSymbol enforces MAX_RESOLVE_MACHO_SYMBOL_BYTES cap fail-closed", () => {
  const bigSize = MAX_RESOLVE_MACHO_SYMBOL_BYTES + 64;
  const totalLen = 0x2000 + bigSize + 0x200;
  const out = new Uint8Array(totalLen);
  const dv = new DataView(out.buffer);
  const segSz = 72 + 80;
  const symSz = 24;
  dv.setUint32(0, 0xfeedfacf, true);
  dv.setUint32(4, CPU_TYPE_X86_64, true);
  dv.setUint32(8, 3, true);
  dv.setUint32(12, 2, true);
  dv.setUint32(16, 2, true);
  dv.setUint32(20, segSz + symSz, true);
  dv.setUint32(24, 0x200080, true);
  let co = 32;
  dv.setUint32(co, 0x19, true);
  dv.setUint32(co + 4, segSz, true);
  writeFixedStr(out, co + 8, "__TEXT", 16);
  dv.setBigUint64(co + 24, 0x100000000n, true);
  dv.setBigUint64(co + 32, BigInt(0x1000 + bigSize), true);
  dv.setBigUint64(co + 40, 0n, true);
  dv.setBigUint64(co + 48, BigInt(0x1000 + bigSize), true);
  dv.setUint32(co + 56, 7, true);
  dv.setUint32(co + 60, 5, true);
  dv.setUint32(co + 64, 1, true);
  const s1 = co + 72;
  writeFixedStr(out, s1, "__text", 16);
  writeFixedStr(out, s1 + 16, "__TEXT", 16);
  dv.setBigUint64(s1 + 32, 0x100001000n, true);
  dv.setBigUint64(s1 + 40, BigInt(bigSize), true);
  dv.setUint32(s1 + 48, 0x1000, true);
  dv.setUint32(s1 + 52, 4, true);
  dv.setUint32(s1 + 64, 0x80000400, true);
  out.fill(0x90, 0x1000, 0x1000 + bigSize);
  co += segSz;
  const symOff = 0x1000 + bigSize + 0x10;
  const strOff = symOff + 0x40;
  dv.setUint32(co, 0x02, true);
  dv.setUint32(co + 4, symSz, true);
  dv.setUint32(co + 8, symOff, true);
  dv.setUint32(co + 12, 1, true);
  dv.setUint32(co + 16, strOff, true);
  dv.setUint32(co + 20, 16, true);
  dv.setUint32(symOff, 1, true);
  out[symOff + 4] = 0x0f;
  out[symOff + 5] = 1;
  dv.setBigUint64(symOff + 8, 0x100001000n, true);
  writeCStr(out, strOff + 1, "_giant");

  const parsed = parseForeignMachO(out);
  assert.equal(parsed.ok, true);
  const t0 = Date.now();
  const res = resolveMachOSymbol(out, parsed.macho, "_giant");
  assert.equal(res.ok, false);
  assert.equal(res.code, "macho-symbol-too-large");
  assert.equal(Date.now() - t0 < 500, true);
});

test("security regression: prove and infer-contract refuse PE relocations & Mach-O fixups overlapping symbol bytes (x86-64 & ARM64)", () => {
  const dir = mkdtempSync(join(tmpdir(), "zerolang-prove-reloc-"));
  try {
    const specPath = join(dir, "inc.spec.json");
    writeFileSync(specPath, INC_SPEC_JSON, "utf8");

    // Helper: attach a DataDirectory[5] (.reloc) DIR64 relocation targeting `targetPageRva + targetOff`
    const withPeBaseReloc = (basePe: Uint8Array, targetPageRva: number, targetOff: number): Uint8Array => {
      const out = new Uint8Array(basePe);
      const dv = new DataView(out.buffer);
      // Place 12-byte base-relocation block inside .rdata @ RVA/file 0x2800
      const opt = 0x98;
      dv.setUint32(opt + 112 + 5 * 8, 0x2800, true); // DataDirectory[5].VirtualAddress
      dv.setUint32(opt + 112 + 5 * 8 + 4, 12, true); // Size = 12 (8B header + 2B DIR64 + 2B ABSOLUTE pad)
      dv.setUint32(0x2800, targetPageRva, true);
      dv.setUint32(0x2804, 12, true);
      dv.setUint16(0x2808, (10 << 12) | (targetOff & 0xfff), true); // IMAGE_REL_BASED_DIR64
      dv.setUint16(0x280a, 0, true); // IMAGE_REL_BASED_ABSOLUTE padding
      return out;
    };

    // 1. PE32+ x86-64 AND ARM64: base relocation overlapping symbol @ RVA 0x1000 MUST be refused in BOTH prove & infer-contract
    for (const cfg of [
      {
        label: "win32-x86_64",
        machine: IMAGE_FILE_MACHINE_AMD64,
        abi: "win64",
        bytes: [0x48, 0x8d, 0x41, 0x01, 0xc3],
      },
      {
        label: "win32-aarch64",
        machine: IMAGE_FILE_MACHINE_ARM64,
        abi: "aapcs64",
        bytes: [0x00, 0x04, 0x00, 0x91, 0xc0, 0x03, 0x5f, 0xd6],
      },
    ] as const) {
      const cleanPe = buildSyntheticPe32Plus({
        machine: cfg.machine,
        functions: [
          { name: "inc_fn", bytes: cfg.bytes },
          { name: "sentinel_fn", bytes: cfg.bytes },
        ],
      });

      // (a) Overlapping base relocation at RVA 0x1000 -> REFUSED fail-closed (`pe-symbol-reloc-overlap`)
      const relocInTextPath = join(dir, `${cfg.label}-reloc-text.dll`);
      writeFileSync(relocInTextPath, withPeBaseReloc(cleanPe, 0x1000, 0));
      const pRef = runCli([
        "--experimental=prove", "prove",
        "--pe", relocInTextPath, "--symbol", "inc_fn",
        "--abi", cfg.abi, "--signature", "u64-to-u64", "--spec", specPath, "--solver", "none",
      ]);
      assert.equal(pRef.status, 1, pRef.stdout + pRef.stderr);
      assert.equal(JSON.parse(pRef.stdout).code, "pe-symbol-reloc-overlap");

      const iRef = runCli([
        "infer-contract",
        "--pe", relocInTextPath, "--symbol", "inc_fn",
        "--abi", cfg.abi, "--signature", "u64-to-u64",
      ]);
      assert.equal(iRef.status, 1, iRef.stdout + iRef.stderr);
      assert.equal(JSON.parse(iRef.stdout).code, "pe-symbol-reloc-overlap");

      // (b) COFF section NumberOfRelocations > 0 on .text -> REFUSED fail-closed (`pe-symbol-reloc-overlap`)
      const coffRelPe = new Uint8Array(cleanPe);
      new DataView(coffRelPe.buffer).setUint16(0x98 + 240 + 32, 1, true); // section 0 (.text) NumberOfRelocations = 1
      const coffRelPath = join(dir, `${cfg.label}-coff-reloc.dll`);
      writeFileSync(coffRelPath, coffRelPe);
      assert.equal(
        JSON.parse(
          runCli([
            "--experimental=prove", "prove",
            "--pe", coffRelPath, "--symbol", "inc_fn",
            "--abi", cfg.abi, "--signature", "u64-to-u64", "--spec", specPath, "--solver", "none",
          ]).stdout,
        ).code,
        "pe-symbol-reloc-overlap",
      );
      assert.equal(
        JSON.parse(
          runCli([
            "infer-contract",
            "--pe", coffRelPath, "--symbol", "inc_fn",
            "--abi", cfg.abi, "--signature", "u64-to-u64",
          ]).stdout,
        ).code,
        "pe-symbol-reloc-overlap",
      );

      // (c) Positive control: base relocation in .rdata (RVA 0x2600, OUTSIDE inc_fn) does NOT trigger false rejection!
      const relocInDataPath = join(dir, `${cfg.label}-reloc-rdata.dll`);
      writeFileSync(relocInDataPath, withPeBaseReloc(cleanPe, 0x2000, 0x600));
      const iClean = runCli([
        "infer-contract",
        "--pe", relocInDataPath, "--symbol", "inc_fn",
        "--abi", cfg.abi, "--signature", "u64-to-u64",
      ]);
      assert.equal(iClean.status, 0, iClean.stdout + iClean.stderr);
      assert.equal(JSON.parse(iClean.stdout).ok, true);
    }

    // 2. Mach-O x86-64 AND ARM64: load-time fixups (LC_DYLD_CHAINED_FIXUPS, LC_DYLD_INFO rebase/bind,
    //    LC_DYSYMTAB nlocrel) and MH_OBJECT / section nreloc > 0 MUST be refused in BOTH prove & infer-contract!
    const buildMachOWithFixup = (
      cputype: number,
      codeBytes: readonly number[],
      kind: "chained-text" | "dyld-rebase-text" | "dyld-bind-text" | "dysym-locrel" | "mh-object",
    ): Uint8Array => {
      const out = new Uint8Array(0x4000);
      const dv = new DataView(out.buffer);
      const segSz = 72 + 80;
      const symSz = 24;
      const dysymSz = kind === "dysym-locrel" ? 80 : 0;
      const extraSz = kind === "chained-text" ? 16 : kind === "dyld-rebase-text" || kind === "dyld-bind-text" ? 48 : 0;
      const ncmds = 2 + (dysymSz > 0 ? 1 : 0) + (extraSz > 0 ? 1 : 0);
      dv.setUint32(0, 0xfeedfacf, true);
      dv.setUint32(4, cputype, true);
      dv.setUint32(8, cputype === CPU_TYPE_X86_64 ? 3 : 0, true);
      dv.setUint32(12, kind === "mh-object" ? 1 : 2, true); // MH_OBJECT or MH_EXECUTE
      dv.setUint32(16, ncmds, true);
      dv.setUint32(20, segSz + symSz + dysymSz + extraSz, true);
      dv.setUint32(24, 0x200080, true);
      let co = 32;
      dv.setUint32(co, 0x19, true);
      dv.setUint32(co + 4, segSz, true);
      writeFixedStr(out, co + 8, "__TEXT", 16);
      dv.setBigUint64(co + 24, 0x100000000n, true);
      dv.setBigUint64(co + 32, 0x2000n, true);
      dv.setBigUint64(co + 40, 0n, true);
      dv.setBigUint64(co + 48, 0x2000n, true);
      dv.setUint32(co + 56, 7, true);
      dv.setUint32(co + 60, 5, true);
      dv.setUint32(co + 64, 1, true);
      const s1 = co + 72;
      writeFixedStr(out, s1, "__text", 16);
      writeFixedStr(out, s1 + 16, "__TEXT", 16);
      dv.setBigUint64(s1 + 32, 0x100001000n, true);
      dv.setBigUint64(s1 + 40, 16n, true);
      dv.setUint32(s1 + 48, 0x1000, true);
      dv.setUint32(s1 + 52, 4, true);
      dv.setUint32(s1 + 64, 0x80000400, true);
      out.set(codeBytes, 0x1000);
      co += segSz;
      // LC_SYMTAB (`_inc_fn` @ 0x100001000)
      dv.setUint32(co, 0x02, true);
      dv.setUint32(co + 4, symSz, true);
      dv.setUint32(co + 8, 0x2200, true);
      dv.setUint32(co + 12, 1, true);
      dv.setUint32(co + 16, 0x2300, true);
      dv.setUint32(co + 20, 16, true);
      dv.setUint32(0x2200, 1, true);
      out[0x2204] = 0x0f;
      out[0x2205] = 1;
      dv.setBigUint64(0x2208, 0x100001000n, true);
      writeCStr(out, 0x2301, "_inc_fn");
      co += symSz;
      if (kind === "dysym-locrel") {
        dv.setUint32(co, 0x0b, true);
        dv.setUint32(co + 4, 80, true);
        dv.setUint32(co + 72, 0x2400, true); // locreloff
        dv.setUint32(co + 76, 1, true); // nlocrel = 1
        co += 80;
      } else if (kind === "chained-text") {
        dv.setUint32(co, 0x80000034, true);
        dv.setUint32(co + 4, 16, true);
        dv.setUint32(co + 8, 0x3000, true);
        dv.setUint32(co + 12, 0x200, true);
        dv.setUint32(0x3004, 32, true); // starts_offset
        dv.setUint32(0x3008, 0x100, true);
        dv.setUint32(0x300c, 0x140, true);
        dv.setUint32(0x3014, 1, true);
        dv.setUint32(0x3020, 1, true);
        dv.setUint32(0x3024, 8, true);
        dv.setUint32(0x3028, 26, true);
        dv.setUint16(0x302c, 0x1000, true);
        dv.setUint16(0x302e, 6, true);
        dv.setBigUint64(0x3030, 0n, true);
        dv.setUint16(0x303c, 2, true);
        dv.setUint16(0x303e, 0xffff, true);
        dv.setUint16(0x3040, 0, true); // page 1 (0x1000 = _inc_fn!)
      } else if (kind === "dyld-rebase-text") {
        dv.setUint32(co, 0x80000022, true);
        dv.setUint32(co + 4, 48, true);
        dv.setUint32(co + 8, 0x3000, true);
        dv.setUint32(co + 12, 6, true);
        out.set([0x11, 0x20, 0x80, 0x20, 0x51, 0x00], 0x3000);
      } else if (kind === "dyld-bind-text") {
        dv.setUint32(co, 0x80000022, true);
        dv.setUint32(co + 4, 48, true);
        dv.setUint32(co + 16, 0x3000, true);
        dv.setUint32(co + 20, 10, true);
        out.set([0x11, 0x40, 0x5f, 0x78, 0x00, 0x70, 0x80, 0x20, 0x90, 0x00], 0x3000);
      }
      return out;
    };

    for (const cfg of [
      {
        label: "darwin-x86_64",
        cputype: CPU_TYPE_X86_64,
        abi: "sysv",
        bytes: [0x48, 0x8d, 0x47, 0x01, 0xc3],
      },
      {
        label: "darwin-aarch64",
        cputype: CPU_TYPE_ARM64,
        abi: "aapcs64",
        bytes: [0x00, 0x04, 0x00, 0x91, 0xc0, 0x03, 0x5f, 0xd6],
      },
    ] as const) {
      for (const kind of ["chained-text", "dyld-rebase-text", "dyld-bind-text", "dysym-locrel", "mh-object"] as const) {
        const p = join(dir, `${cfg.label}-${kind}.macho`);
        writeFileSync(p, buildMachOWithFixup(cfg.cputype, cfg.bytes, kind));
        const pRef = runCli([
          "--experimental=prove", "prove",
          "--macho", p, "--symbol", "inc_fn",
          "--abi", cfg.abi, "--signature", "u64-to-u64", "--spec", specPath, "--solver", "none",
        ]);
        assert.equal(pRef.status, 1, `${cfg.label}/${kind} prove: ${pRef.stdout + pRef.stderr}`);
        assert.equal(JSON.parse(pRef.stdout).code, "macho-symbol-fixup-overlap");

        const iRef = runCli([
          "infer-contract",
          "--macho", p, "--symbol", "inc_fn",
          "--abi", cfg.abi, "--signature", "u64-to-u64",
        ]);
        assert.equal(iRef.status, 1, `${cfg.label}/${kind} infer-contract: ${iRef.stdout + iRef.stderr}`);
        assert.equal(JSON.parse(iRef.stdout).code, "macho-symbol-fixup-overlap");
      }
    }

    // 3. PE loader-written TLS (`IMAGE_TLS_DIRECTORY64.AddressOfIndex`), Load Config (`SecurityCookie`),
    //    and writable+executable `.text` section MUST be refused in BOTH prove & infer-contract!
    const peCleanX64 = buildSyntheticPe32Plus({
      machine: IMAGE_FILE_MACHINE_AMD64,
      functions: [
        { name: "inc_fn", bytes: [0x48, 0x8d, 0x41, 0x01, 0xc3] },
        { name: "sentinel_fn", bytes: [0x48, 0x8d, 0x41, 0x01, 0xc3] },
      ],
    });
    // (a) IMAGE_TLS_DIRECTORY64.AddressOfIndex targeting `inc_fn` @ VA 0x140001000 (even without W+X)
    const peTlsIdx = new Uint8Array(peCleanX64);
    {
      const dv = new DataView(peTlsIdx.buffer);
      dv.setUint32(0x98 + 112 + 9 * 8, 0x2900, true); // DataDirectory[9].VirtualAddress
      dv.setUint32(0x98 + 112 + 9 * 8 + 4, 40, true); // Size = 40
      dv.setBigUint64(0x2900 + 16, 0x140001000n, true); // AddressOfIndex -> inc_fn!
    }
    const peTlsPath = join(dir, "pe-tls-index.dll");
    writeFileSync(peTlsPath, peTlsIdx);
    assert.equal(
      JSON.parse(
        runCli([
          "--experimental=prove", "prove",
          "--pe", peTlsPath, "--symbol", "inc_fn",
          "--abi", "win64", "--signature", "u64-to-u64", "--spec", specPath, "--solver", "none",
        ]).stdout,
      ).code,
      "pe-symbol-reloc-overlap",
    );
    assert.equal(
      JSON.parse(
        runCli([
          "infer-contract",
          "--pe", peTlsPath, "--symbol", "inc_fn",
          "--abi", "win64", "--signature", "u64-to-u64",
        ]).stdout,
      ).code,
      "pe-symbol-reloc-overlap",
    );

    // (b) IMAGE_LOAD_CONFIG_DIRECTORY64.SecurityCookie targeting `inc_fn` @ VA 0x140001000
    const peCookie = new Uint8Array(peCleanX64);
    {
      const dv = new DataView(peCookie.buffer);
      dv.setUint32(0x98 + 112 + 10 * 8, 0x2900, true); // DataDirectory[10].VirtualAddress
      dv.setUint32(0x98 + 112 + 10 * 8 + 4, 112, true);
      dv.setUint32(0x2900, 112, true); // Size = 112 >= 96
      dv.setBigUint64(0x2900 + 88, 0x140001000n, true); // SecurityCookie -> inc_fn!
    }
    const peCookiePath = join(dir, "pe-sec-cookie.dll");
    writeFileSync(peCookiePath, peCookie);
    assert.equal(
      JSON.parse(
        runCli([
          "--experimental=prove", "prove",
          "--pe", peCookiePath, "--symbol", "inc_fn",
          "--abi", "win64", "--signature", "u64-to-u64", "--spec", specPath, "--solver", "none",
        ]).stdout,
      ).code,
      "pe-symbol-reloc-overlap",
    );

    // (c) Writable+executable `.text` section (IMAGE_SCN_MEM_WRITE | EXECUTE) -> REFUSED fail-closed
    const peWx = new Uint8Array(peCleanX64);
    new DataView(peWx.buffer).setUint32(0x98 + 240 + 36, 0xe0000020, true); // R | W | X | CODE
    const peWxPath = join(dir, "pe-wx.dll");
    writeFileSync(peWxPath, peWx);
    assert.equal(
      JSON.parse(
        runCli([
          "--experimental=prove", "prove",
          "--pe", peWxPath, "--symbol", "inc_fn",
          "--abi", "win64", "--signature", "u64-to-u64", "--spec", specPath, "--solver", "none",
        ]).stdout,
      ).code,
      "pe-symbol-reloc-overlap",
    );

    // 4. Mach-O `S_THREAD_LOCAL_VARIABLES` (0x13) section overlapping symbol AND W+X segment -> REFUSED!
    const machoCleanX64 = buildSyntheticMachO64({
      cputype: CPU_TYPE_X86_64,
      functions: [{ name: "_inc_fn", bytes: [0x48, 0x8d, 0x47, 0x01, 0xc3] }],
    });
    // (a) Mark `__TEXT,__text` as `S_THREAD_LOCAL_VARIABLES` (0x13) | S_ATTR_PURE_INSTRUCTIONS
    const machoTlv = new Uint8Array(machoCleanX64);
    new DataView(machoTlv.buffer).setUint32(32 + 72 + 64, 0x80000413, true);
    const machoTlvPath = join(dir, "macho-tlv.macho");
    writeFileSync(machoTlvPath, machoTlv);
    assert.equal(
      JSON.parse(
        runCli([
          "--experimental=prove", "prove",
          "--macho", machoTlvPath, "--symbol", "inc_fn",
          "--abi", "sysv", "--signature", "u64-to-u64", "--spec", specPath, "--solver", "none",
        ]).stdout,
      ).code,
      "macho-symbol-fixup-overlap",
    );
    assert.equal(
      JSON.parse(
        runCli([
          "infer-contract",
          "--macho", machoTlvPath, "--symbol", "inc_fn",
          "--abi", "sysv", "--signature", "u64-to-u64",
        ]).stdout,
      ).code,
      "macho-symbol-fixup-overlap",
    );

    // (b) W+X `__TEXT` segment (`initprot = 7`) -> REFUSED fail-closed
    const machoWx = new Uint8Array(machoCleanX64);
    new DataView(machoWx.buffer).setUint32(32 + 60, 7, true);
    const machoWxPath = join(dir, "macho-wx.macho");
    writeFileSync(machoWxPath, machoWx);
    assert.equal(
      JSON.parse(
        runCli([
          "--experimental=prove", "prove",
          "--macho", machoWxPath, "--symbol", "inc_fn",
          "--abi", "sysv", "--signature", "u64-to-u64", "--spec", specPath, "--solver", "none",
        ]).stdout,
      ).code,
      "macho-symbol-fixup-overlap",
    );
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
