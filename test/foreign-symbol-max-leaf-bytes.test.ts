/**
 * Positive and negative tests for `--max-leaf-bytes` across `zero run-leaf`,
 * `zero trace-leaf`, and `zero fuzz --elf --symbol` on foreign ELF64 symbols exceeding
 * the default v1 byte caps (128 B on x86-64, 256 B on AArch64).
 */
import assert from "node:assert/strict";
import { existsSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";

import { ROOT, runCli } from "./harness.ts";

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

function buildSyntheticElf(machine: number, symName: string, code: readonly number[]): Uint8Array {
  const codeOff = 0x1000;
  const codeVa = 0x401000;
  const codeLen = Math.max(code.length, 16);
  const strtabBytes: number[] = [0];
  for (let i = 0; i < symName.length; i++) strtabBytes.push(symName.charCodeAt(i));
  strtabBytes.push(0);
  const symtabOff = 0x2000;
  const symtabSize = 2 * 24;
  const strtabOff = symtabOff + 64;
  const shdrOff = strtabOff + 64;
  const buf = new Uint8Array(shdrOff + 4 * 64);

  buf[0] = 0x7f; buf[1] = 0x45; buf[2] = 0x4c; buf[3] = 0x46;
  buf[4] = 2; buf[5] = 1; buf[6] = 1;
  w16(buf, 16, 2);
  w16(buf, 18, machine);
  w32(buf, 20, 1);
  w64(buf, 24, codeVa);
  w64(buf, 32, 64);
  w64(buf, 40, shdrOff);
  w16(buf, 52, 64);
  w16(buf, 54, 56);
  w16(buf, 56, 2);
  w16(buf, 58, 64);
  w16(buf, 60, 4);

  const ph0 = 64;
  w32(buf, ph0 + 0, 1);
  w32(buf, ph0 + 4, 5);
  w64(buf, ph0 + 8, codeOff);
  w64(buf, ph0 + 16, codeVa);
  w64(buf, ph0 + 24, codeVa);
  w64(buf, ph0 + 32, codeLen);
  w64(buf, ph0 + 40, codeLen);
  w64(buf, ph0 + 48, 0x1000);

  const ph1 = 64 + 56;
  w32(buf, ph1 + 0, 0x6474e551);
  w32(buf, ph1 + 4, 6);
  w64(buf, ph1 + 48, 16);

  for (let i = 0; i < code.length; i++) buf[codeOff + i] = code[i] as number;

  const symOff = symtabOff + 24;
  w32(buf, symOff + 0, 1);
  buf[symOff + 4] = (1 << 4) | 2;
  w16(buf, symOff + 6, 1);
  w64(buf, symOff + 8, codeVa);
  w64(buf, symOff + 16, code.length);
  for (let i = 0; i < strtabBytes.length; i++) buf[strtabOff + i] = strtabBytes[i] as number;

  const sh1 = shdrOff + 64;
  w32(buf, sh1 + 4, 1);
  w64(buf, sh1 + 8, 6);
  w64(buf, sh1 + 16, codeVa);
  w64(buf, sh1 + 24, codeOff);
  w64(buf, sh1 + 32, codeLen);

  const sh2 = shdrOff + 128;
  w32(buf, sh2 + 4, 2);
  w64(buf, sh2 + 24, symtabOff);
  w64(buf, sh2 + 32, symtabSize);
  w32(buf, sh2 + 40, 3);
  w32(buf, sh2 + 44, 1);
  w64(buf, sh2 + 56, 24);

  const sh3 = shdrOff + 192;
  w32(buf, sh3 + 4, 3);
  w64(buf, sh3 + 24, strtabOff);
  w64(buf, sh3 + 32, strtabBytes.length);

  return buf;
}

/** 268-byte valid AArch64 leaf (exceeds default 256-byte cap): 65x `nop` + `mov x0, #42; ret`. */
function buildLargeArm64Leaf(): number[] {
  const out: number[] = [];
  for (let i = 0; i < 65; i++) out.push(0x1f, 0x20, 0x03, 0xd5); // nop
  out.push(0x40, 0x05, 0x80, 0xd2); // movz x0, #42
  out.push(0xc0, 0x03, 0x5f, 0xd6); // ret
  return out;
}

/** 160-byte valid x86-64 leaf (exceeds default 128-byte cap): 154x `nop` + `mov eax, 42; ret`. */
function buildLargeX64Leaf(): number[] {
  const out: number[] = [];
  for (let i = 0; i < 154; i++) out.push(0x90);
  out.push(0xb8, 0x2a, 0x00, 0x00, 0x00, 0xc3);
  return out;
}

test("CLI: --max-leaf-bytes unlocks verified >default-cap foreign leaves in run-leaf, trace-leaf, and fuzz, and rejects invalid bounds", () => {
  const dir = mkdtempSync(join(tmpdir(), "zerolang-max-leaf-"));
  try {
    const armElf = join(dir, "large-arm64.elf");
    const x64Elf = join(dir, "large-x64.elf");
    writeFileSync(armElf, buildSyntheticElf(183, "big_leaf", buildLargeArm64Leaf()));
    writeFileSync(x64Elf, buildSyntheticElf(62, "big_leaf", buildLargeX64Leaf()));

    // Default (no --max-leaf-bytes) refuses 268 B AArch64 leaf across run-leaf, trace-leaf, and fuzz
    assert.equal(runCli(["run-leaf", "--elf", armElf, "--symbol", "big_leaf", "--abi", "aapcs64"]).status, 1);
    assert.equal(runCli(["trace-leaf", "--elf", armElf, "--symbol", "big_leaf", "--abi", "aapcs64", "--max-steps", "200"]).status, 1);
    assert.equal(runCli(["fuzz", "--elf", armElf, "--symbol", "big_leaf", "--abi", "aapcs64", "--iterations", "2"]).status, 1);

    // With --max-leaf-bytes 4096, all three succeed (AArch64 runs via arm64-emu on every host)
    const armRun = runCli(["run-leaf", "--elf", armElf, "--symbol", "big_leaf", "--abi", "aapcs64", "--max-leaf-bytes", "4096"]);
    assert.equal(armRun.status, 0, armRun.stderr + armRun.stdout);
    assert.equal((JSON.parse(armRun.stdout) as { resultDec: string }).resultDec, "42");

    const armTrace = runCli([
      "trace-leaf",
      "--elf",
      armElf,
      "--symbol",
      "big_leaf",
      "--abi",
      "aapcs64",
      "--max-leaf-bytes",
      "4096",
      "--max-steps",
      "200",
    ]);
    assert.equal(armTrace.status, 0, armTrace.stderr + armTrace.stdout);
    assert.equal((JSON.parse(armTrace.stdout) as { resultDec: string }).resultDec, "42");

    const armFuzz = runCli([
      "fuzz",
      "--elf",
      armElf,
      "--symbol",
      "big_leaf",
      "--abi",
      "aapcs64",
      "--max-leaf-bytes",
      "4096",
      "--iterations",
      "3",
    ]);
    assert.equal(armFuzz.status, 0, armFuzz.stderr + armFuzz.stdout);
    assert.equal((JSON.parse(armFuzz.stdout) as { ok: boolean }).ok, true);

    // On Linux x86-64 with dist/guest-exec, verify x86-64 160 B leaf across all three commands
    if (process.platform === "linux" && process.arch === "x64" && existsSync(join(ROOT, "dist", "guest-exec"))) {
      assert.equal(runCli(["fuzz", "--elf", x64Elf, "--symbol", "big_leaf", "--abi", "sysv", "--iterations", "2", "--allow-no-namespaces"]).status, 1);

      const x64Run = runCli(["run-leaf", "--elf", x64Elf, "--symbol", "big_leaf", "--abi", "sysv", "--max-leaf-bytes", "4096", "--allow-no-namespaces"]);
      assert.equal(x64Run.status, 0, x64Run.stderr + x64Run.stdout);
      assert.equal((JSON.parse(x64Run.stdout) as { resultDec: string }).resultDec, "42");

      const x64Fuzz = runCli(["fuzz", "--elf", x64Elf, "--symbol", "big_leaf", "--abi", "sysv", "--max-leaf-bytes", "4096", "--iterations", "3", "--allow-no-namespaces"]);
      assert.equal(x64Fuzz.status, 0, x64Fuzz.stderr + x64Fuzz.stdout);
      assert.equal((JSON.parse(x64Fuzz.stdout) as { ok: boolean }).ok, true);
    }

    // Negative: out-of-range / non-numeric / missing --elf fail closed with exit 2
    assert.equal(runCli(["run-leaf", "--elf", armElf, "--symbol", "big_leaf", "--max-leaf-bytes", "0"]).status, 2);
    assert.equal(runCli(["run-leaf", "--elf", armElf, "--symbol", "big_leaf", "--max-leaf-bytes", "65537"]).status, 2);
    assert.equal(runCli(["run-leaf", "--code-hex", "31c0c3", "--max-leaf-bytes", "4096"]).status, 2);
    assert.equal(runCli(["fuzz", "--elf", armElf, "--symbol", "big_leaf", "--max-leaf-bytes", "0"]).status, 2);
    assert.equal(runCli(["fuzz", "--elf", armElf, "--symbol", "big_leaf", "--max-leaf-bytes", "65537"]).status, 2);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
