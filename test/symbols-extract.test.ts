import assert from "node:assert/strict";
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, statSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";

import { writeExtractedHexAtomically } from "../src/evaluator.ts";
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

/** Minimal ET_DYN ELF64 with one RX PT_LOAD and `.symtab`/`.strtab`. */
function buildDynamicElf(
  machine: number,
  codeBytes: readonly number[],
  symbols: readonly { name: string; vaddr: number; size: number }[],
  codeVa = 0x1000,
): Uint8Array {
  const phOff = 64;
  const codeOff = 0x1000;
  const strParts: number[] = [0];
  const symNameOffs: number[] = [];
  for (const s of symbols) {
    symNameOffs.push(strParts.length);
    for (let i = 0; i < s.name.length; i++) strParts.push(s.name.charCodeAt(i));
    strParts.push(0);
  }
  const shstrParts: number[] = [0];
  const addShStr = (name: string): number => {
    const start = shstrParts.length;
    for (let i = 0; i < name.length; i++) shstrParts.push(name.charCodeAt(i));
    shstrParts.push(0);
    return start;
  };
  const shTextName = addShStr(".text");
  const shSymtabName = addShStr(".symtab");
  const shStrtabName = addShStr(".strtab");
  const shShstrtabName = addShStr(".shstrtab");

  const symCount = 1 + symbols.length;
  const symtabSize = symCount * 24;
  const align8 = (n: number): number => (n + 7) & ~7;
  const symtabOff = align8(codeOff + Math.max(codeBytes.length, 16));
  const strtabOff = align8(symtabOff + symtabSize);
  const shstrtabOff = align8(strtabOff + strParts.length);
  const shOff = align8(shstrtabOff + shstrParts.length);
  const shCount = 5;
  const buf = new Uint8Array(shOff + shCount * 64);

  buf[0] = 0x7f; buf[1] = 0x45; buf[2] = 0x4c; buf[3] = 0x46;
  buf[4] = 2; buf[5] = 1; buf[6] = 1;
  w16(buf, 16, 3); // ET_DYN
  w16(buf, 18, machine);
  w32(buf, 20, 1);
  w64(buf, 24, codeVa);
  w64(buf, 32, phOff);
  w64(buf, 40, shOff);
  w16(buf, 52, 64);
  w16(buf, 54, 56);
  w16(buf, 56, 1);
  w16(buf, 58, 64);
  w16(buf, 60, shCount);
  w16(buf, 62, 4);

  w32(buf, phOff + 0, 1); // PT_LOAD
  w32(buf, phOff + 4, 5); // PF_R | PF_X
  w64(buf, phOff + 8, codeOff);
  w64(buf, phOff + 16, codeVa);
  w64(buf, phOff + 24, codeVa);
  w64(buf, phOff + 32, Math.max(codeBytes.length, 16));
  w64(buf, phOff + 40, Math.max(codeBytes.length, 16));
  w64(buf, phOff + 48, 0x1000);

  for (let i = 0; i < codeBytes.length; i++) buf[codeOff + i] = codeBytes[i]!;
  for (let i = 0; i < symbols.length; i++) {
    const s = symbols[i]!;
    const off = symtabOff + (i + 1) * 24;
    w32(buf, off + 0, symNameOffs[i]!);
    buf[off + 4] = (1 << 4) | 2; // STB_GLOBAL | STT_FUNC
    buf[off + 5] = 0;
    w16(buf, off + 6, 1);
    w64(buf, off + 8, s.vaddr);
    w64(buf, off + 16, s.size);
  }
  for (let i = 0; i < strParts.length; i++) buf[strtabOff + i] = strParts[i]!;
  for (let i = 0; i < shstrParts.length; i++) buf[shstrtabOff + i] = shstrParts[i]!;

  const writeSh = (idx: number, name: number, type: number, flags: number, addr: number, off: number, size: number, link: number, info: number, entsize: number): void => {
    const s = shOff + idx * 64;
    w32(buf, s + 0, name);
    w32(buf, s + 4, type);
    w64(buf, s + 8, flags);
    w64(buf, s + 16, addr);
    w64(buf, s + 24, off);
    w64(buf, s + 32, size);
    w32(buf, s + 40, link);
    w32(buf, s + 44, info);
    w64(buf, s + 48, 8);
    w64(buf, s + 56, entsize);
  };
  writeSh(1, shTextName, 1, 6, codeVa, codeOff, Math.max(codeBytes.length, 16), 0, 0, 0);
  writeSh(2, shSymtabName, 2, 0, 0, symtabOff, symtabSize, 3, 1, 24);
  writeSh(3, shStrtabName, 3, 0, 0, strtabOff, strParts.length, 0, 0, 0);
  writeSh(4, shShstrtabName, 3, 0, 0, shstrtabOff, shstrParts.length, 0, 0, 0);
  return buf;
}

const SUM_LEAF_X64: number[] = [
  0x31, 0xc0, 0x48, 0x85, 0xf6, 0x74, 0x11, 0x31, 0xd2, 0x0f, 0xb6, 0x0c, 0x17,
  0x48, 0x01, 0xc8, 0x48, 0xff, 0xc2, 0x48, 0x39, 0xf2, 0x72, 0xf1, 0xc3,
];

const RET42_ARM64: number[] = [0x40, 0x05, 0x80, 0xd2, 0xc0, 0x03, 0x5f, 0xd6];

test("zero symbols --extract pulls a verified leaf from a dynamic x86-64 ELF and matches verify-leaf --elf --symbol", () => {
  const dir = mkdtempSync(join(tmpdir(), "zero-sym-extract-x64-"));
  try {
    const elfPath = join(dir, "dyn_x64.elf");
    writeFileSync(
      elfPath,
      buildDynamicElf(62, SUM_LEAF_X64, [{ name: "sum_bytes", vaddr: 0x1000, size: SUM_LEAF_X64.length }], 0x1000),
    );

    const outPath = join(dir, "sum_bytes.hex");
    const extArgs =
      process.platform === "linux"
        ? ["symbols", "--elf", elfPath, "--extract", "sum_bytes", "--out", outPath]
        : ["symbols", "--elf", elfPath, "--extract", "sum_bytes"];
    const ext = runCli(extArgs);
    assert.equal(ext.status, 0, ext.stderr + ext.stdout);
    const extJson = JSON.parse(ext.stdout) as {
      ok: boolean;
      code: string;
      target: string;
      elf_type: string;
      symbol: string;
      vaddr: string;
      size: number;
      code_sha256: string;
      out: string | null;
      hex: string;
    };
    assert.equal(extJson.ok, true);
    assert.equal(extJson.code, "extracted");
    assert.equal(extJson.target, "linux-x86_64");
    assert.equal(extJson.elf_type, "ET_DYN");
    assert.equal(extJson.symbol, "sum_bytes");
    assert.equal(extJson.vaddr, "0x1000");
    assert.equal(extJson.size, SUM_LEAF_X64.length);
    if (process.platform === "linux") {
      assert.equal(extJson.out, outPath);
      assert.equal(readFileSync(outPath, "utf8"), extJson.hex);

      // Extracted .hex verifies cleanly with verify-leaf --file.
      const verFile = runCli(["verify-leaf", "--file", outPath]);
      assert.equal(verFile.status, 0, verFile.stderr + verFile.stdout);
      assert.equal((JSON.parse(verFile.stdout) as { ok: boolean }).ok, true);
    } else {
      assert.equal(extJson.out, null);
    }

    // Direct verify-leaf --elf --symbol verifies the same symbol with matching code_sha256.
    const verDirect = runCli(["verify-leaf", "--elf", elfPath, "--symbol", "sum_bytes"]);
    assert.equal(verDirect.status, 0, verDirect.stderr + verDirect.stdout);
    const verDirectJson = JSON.parse(verDirect.stdout) as {
      ok: boolean;
      elf_symbol: { code_sha256: string };
    };
    assert.equal(verDirectJson.ok, true);
    assert.equal(verDirectJson.elf_symbol.code_sha256, extJson.code_sha256);

    // --raw writes canonical .hex directly to stdout.
    const raw = runCli(["symbols", "--elf", elfPath, "--extract", "sum_bytes", "--raw"]);
    assert.equal(raw.status, 0, raw.stderr + raw.stdout);
    assert.equal(raw.stdout, extJson.hex);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("zero symbols --extract handles AArch64 dynamic ELF and --symbol-va disambiguation", () => {
  const dir = mkdtempSync(join(tmpdir(), "zero-sym-extract-arm64-"));
  try {
    const code = [...RET42_ARM64, ...RET42_ARM64];
    const elfPath = join(dir, "dyn_arm64.elf");
    writeFileSync(
      elfPath,
      buildDynamicElf(
        183,
        code,
        [
          { name: "dup_fn", vaddr: 0x2000, size: 8 },
          { name: "dup_fn", vaddr: 0x2008, size: 8 },
        ],
        0x2000,
      ),
    );

    // Ambiguous without --symbol-va fails closed.
    const amb = runCli(["symbols", "--elf", elfPath, "--extract", "dup_fn"]);
    assert.equal(amb.status, 1);
    assert.equal((JSON.parse(amb.stdout) as { code: string }).code, "elf-symbol-ambiguous");

    // Disambiguated with --symbol-va succeeds and verifies under linux-aarch64.
    const outPath = join(dir, "dup_fn.hex");
    const extArgs =
      process.platform === "linux"
        ? ["symbols", "--elf", elfPath, "--extract", "dup_fn", "--symbol-va", "0x2008", "--out", outPath]
        : ["symbols", "--elf", elfPath, "--extract", "dup_fn", "--symbol-va", "0x2008"];
    const ext = runCli(extArgs);
    assert.equal(ext.status, 0, ext.stderr + ext.stdout);
    const extJson = JSON.parse(ext.stdout) as { ok: boolean; target: string; vaddr: string };
    assert.equal(extJson.ok, true);
    assert.equal(extJson.target, "linux-aarch64");
    assert.equal(extJson.vaddr, "0x2008");

    if (process.platform === "linux") {
      const ver = runCli(["verify-leaf", "--target", "linux-aarch64", "--file", outPath]);
      assert.equal(ver.status, 0, ver.stderr + ver.stdout);
      assert.equal((JSON.parse(ver.stdout) as { ok: boolean }).ok, true);
    }
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("zero symbols --extract: negative and usage checks fail closed", () => {
  const dir = mkdtempSync(join(tmpdir(), "zero-sym-extract-neg-"));
  try {
    const elfPath = join(dir, "dyn_x64.elf");
    writeFileSync(
      elfPath,
      buildDynamicElf(62, SUM_LEAF_X64, [{ name: "sum_bytes", vaddr: 0x1000, size: SUM_LEAF_X64.length }], 0x1000),
    );

    assert.equal(runCli(["symbols", "--elf", elfPath, "--match", "sum", "--extract", "sum_bytes"]).status, 2);
    assert.equal(runCli(["symbols", "--elf", elfPath, "--raw"]).status, 2);
    assert.equal(runCli(["symbols", "--elf", elfPath, "--out", join(dir, "x.hex")]).status, 2);
    assert.equal(runCli(["symbols", "--elf", elfPath, "--extract", "sum_bytes", "--symbol-va", "bad"]).status, 2);

    const missing = runCli(["symbols", "--elf", elfPath, "--extract", "missing_fn"]);
    assert.equal(missing.status, 1);
    assert.equal((JSON.parse(missing.stdout) as { code: string }).code, "elf-symbol-not-found");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("zero symbols --extract refuses --out symlink targets and sanitizes control chars in symbol names", () => {
  const dir = mkdtempSync(join(tmpdir(), "zero-sym-extract-sec-"));
  try {
    const elfPath = join(dir, "dyn_x64.elf");
    writeFileSync(
      elfPath,
      buildDynamicElf(62, SUM_LEAF_X64, [{ name: "sum_bytes", vaddr: 0x1000, size: SUM_LEAF_X64.length }], 0x1000),
    );

    // 1. Non-Linux hosts without /proc/self/fd confinement fail closed rather than falling back to path writes.
    const nonLinuxTarget = join(dir, "nonlinux.hex");
    const darwinRes = writeExtractedHexAtomically(nonLinuxTarget, "90\n", "darwin");
    assert.equal(darwinRes.ok, false);
    if (darwinRes.ok === false) assert.equal(darwinRes.code, "unsupported-platform");
    const winRes = writeExtractedHexAtomically(nonLinuxTarget, "90\n", "win32");
    assert.equal(winRes.ok, false);
    if (winRes.ok === false) assert.equal(winRes.code, "unsupported-platform");
    assert.equal(existsSync(nonLinuxTarget), false);

    // 2. ELF symbol name with embedded newline + fake hex bytes cannot inject bytes into emitted .hex.
    const evilName = "evil\n90 90 ; injected";
    const evilElf = join(dir, "evil_sym.elf");
    writeFileSync(
      evilElf,
      buildDynamicElf(62, SUM_LEAF_X64, [{ name: evilName, vaddr: 0x1000, size: SUM_LEAF_X64.length }], 0x1000),
    );
    const cleanOut = join(dir, "evil.hex");
    const extRes = runCli(
      process.platform === "linux"
        ? ["symbols", "--elf", evilElf, "--extract", evilName, "--out", cleanOut]
        : ["symbols", "--elf", evilElf, "--extract", evilName],
    );
    assert.equal(extRes.status, 0, extRes.stderr + extRes.stdout);
    const extJson = JSON.parse(extRes.stdout) as { ok: boolean; size: number; hex: string; code_sha256: string };
    assert.equal(extJson.ok, true);
    assert.equal(extJson.size, SUM_LEAF_X64.length);
    const firstLine = extJson.hex.split("\n")[0] ?? "";
    assert.ok(firstLine.startsWith("; symbol evil\\x0a90 90 ; injected "), `unexpected header: ${firstLine}`);
    assert.equal(extJson.hex.includes("\n90 90"), false);

    if (process.platform !== "linux") {
      // On non-Linux, CLI --out fails closed with unsupported-platform.
      const nonLinuxCli = runCli(["symbols", "--elf", elfPath, "--extract", "sum_bytes", "--out", nonLinuxTarget]);
      assert.equal(nonLinuxCli.status, 1);
      assert.equal((JSON.parse(nonLinuxCli.stdout) as { code: string }).code, "unsupported-platform");
      return;
    }

    // Extracted file verifies with exact original byte count (no injected 90 90 bytes).
    const ver = runCli(["verify-leaf", "--file", cleanOut]);
    assert.equal(ver.status, 0, ver.stderr + ver.stdout);
    const verJson = JSON.parse(ver.stdout) as { ok: boolean; leaf?: { bytes: number } };
    assert.equal(verJson.ok, true);
    assert.equal(verJson.leaf?.bytes, SUM_LEAF_X64.length);

    // 3. Planted symlink at --out must be refused and victim file untouched.
    const victimPath = join(dir, "victim.txt");
    writeFileSync(victimPath, "do-not-overwrite\n", "utf8");
    const linkPath = join(dir, "out-link.hex");
    symlinkSync(victimPath, linkPath);

    const symRes = runCli(["symbols", "--elf", elfPath, "--extract", "sum_bytes", "--out", linkPath]);
    assert.equal(symRes.status, 1);
    const symJson = JSON.parse(symRes.stdout) as { ok: boolean; code: string };
    assert.equal(symJson.ok, false);
    assert.equal(symJson.code, "symlink-refused");
    assert.equal(readFileSync(victimPath, "utf8"), "do-not-overwrite\n");

    // 4. Symlinked parent directory in --out must be refused and victim outside dir untouched.
    const outsideDir = join(dir, "outside");
    mkdirSync(outsideDir);
    const outsideVictim = join(outsideDir, "escaped.hex");
    writeFileSync(outsideVictim, "untouched-outside\n", "utf8");
    const parentLink = join(dir, "sub-link");
    symlinkSync(outsideDir, parentLink);
    const parentEscapeRes = runCli([
      "symbols",
      "--elf",
      elfPath,
      "--extract",
      "sum_bytes",
      "--out",
      join(parentLink, "escaped.hex"),
    ]);
    assert.equal(parentEscapeRes.status, 1);
    const parentEscapeJson = JSON.parse(parentEscapeRes.stdout) as { ok: boolean; code: string };
    assert.equal(parentEscapeJson.ok, false);
    assert.equal(parentEscapeJson.code, "symlink-refused");
    assert.equal(readFileSync(outsideVictim, "utf8"), "untouched-outside\n");

    // 4b. Symlink followed by '..' must be refused before lexical normalization (no silent overwrite).
    const dotDotVictim = join(dir, "dotdot-victim.hex");
    writeFileSync(dotDotVictim, "untouched-dotdot\n", "utf8");
    const dotDotRes = runCli([
      "symbols",
      "--elf",
      elfPath,
      "--extract",
      "sum_bytes",
      "--out",
      parentLink + "/../dotdot-victim.hex",
    ]);
    assert.equal(dotDotRes.status, 1);
    const dotDotJson = JSON.parse(dotDotRes.stdout) as { ok: boolean; code: string };
    assert.equal(dotDotJson.ok, false);
    assert.equal(dotDotJson.code, "symlink-refused");
    assert.equal(readFileSync(dotDotVictim, "utf8"), "untouched-dotdot\n");

    // 5. Temp/new files default to 0600 and overwriting an existing 0600 file never widens mode.
    const freshOut = join(dir, "fresh.hex");
    const freshRes = runCli(["symbols", "--elf", elfPath, "--extract", "sum_bytes", "--out", freshOut]);
    assert.equal(freshRes.status, 0, freshRes.stderr + freshRes.stdout);
    assert.equal(statSync(freshOut).mode & 0o777, 0o600);

    const restrictedOut = join(dir, "restricted.hex");
    writeFileSync(restrictedOut, "old\n", "utf8");
    chmodSync(restrictedOut, 0o600);
    const overwriteRes = runCli(["symbols", "--elf", elfPath, "--extract", "sum_bytes", "--out", restrictedOut]);
    assert.equal(overwriteRes.status, 0, overwriteRes.stderr + overwriteRes.stdout);
    assert.equal(statSync(restrictedOut).mode & 0o777, 0o600);

    // 6. Backslash-named directory symlink is treated as a single POSIX component and refused.
    const backslashLink = join(dir, "sub\\link");
    symlinkSync(outsideDir, backslashLink);
    const bsRes = runCli([
      "symbols",
      "--elf",
      elfPath,
      "--extract",
      "sum_bytes",
      "--out",
      join(backslashLink, "escaped.hex"),
    ]);
    assert.equal(bsRes.status, 1);
    assert.equal((JSON.parse(bsRes.stdout) as { code: string }).code, "symlink-refused");
    assert.equal(readFileSync(outsideVictim, "utf8"), "untouched-outside\n");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
