/**
 * Toolchain-free unit and CLI tests for foreign ELF symbol fuzzing (`zero fuzz --elf --symbol`).
 *
 * Covers:
 * - AArch64 foreign symbol fuzzing (`arm64-emu`, works on all hosts) with `buf-len-to-u64` and `u64-to-u64`
 * - x86-64 foreign symbol fuzzing (`guest-exec` on Linux x86-64)
 * - Subject-digest provenance (`verification_subject_digest`, `elf_symbol`), `verified: false`, `whole_image_verified: false`
 * - Fail-closed refusal on unverified syscall symbols, cross-arch profiles/ABIs, and `--project --symbol` conflict
 */
import assert from "node:assert/strict";
import { existsSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";

import { ROOT, runCli } from "./harness.ts";

const SUM_LEAF_X64: number[] = [
  0x31, 0xc0, 0x48, 0x85, 0xf6, 0x74, 0x11, 0x31, 0xd2, 0x0f, 0xb6, 0x0c, 0x17,
  0x48, 0x01, 0xc8, 0x48, 0xff, 0xc2, 0x48, 0x39, 0xf2, 0x72, 0xf1, 0xc3,
];
const SYSCALL_LEAF_X64: number[] = [0x0f, 0x05, 0xc3];
const ADD_ONE_ARM64: number[] = [0x00, 0x04, 0x00, 0x91, 0xc0, 0x03, 0x5f, 0xd6];
const BRANCH_ARM64: number[] = [
  0x61, 0x00, 0x00, 0xb4,
  0x20, 0x00, 0x80, 0xd2,
  0xc0, 0x03, 0x5f, 0xd6,
  0x00, 0x00, 0x80, 0xd2,
  0xc0, 0x03, 0x5f, 0xd6,
];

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

function buildSyntheticElf(opts: {
  machine: number;
  symbols: readonly { name: string; bytes: readonly number[] }[];
}): Uint8Array {
  const codeOff = 0x1000;
  const codeVa = 0x401000;
  const codeChunks: number[] = [];
  const symMeta: { name: string; vaddr: number; size: number }[] = [];
  for (const s of opts.symbols) {
    while (codeChunks.length % 16 !== 0) codeChunks.push(0x90);
    symMeta.push({ name: s.name, vaddr: codeVa + codeChunks.length, size: s.bytes.length });
    for (const byte of s.bytes) codeChunks.push(byte);
  }
  const codeLen = Math.max(codeChunks.length, 16);
  const strtabBytes: number[] = [0];
  const nameOffsets: number[] = [];
  for (const s of symMeta) {
    nameOffsets.push(strtabBytes.length);
    for (let i = 0; i < s.name.length; i++) strtabBytes.push(s.name.charCodeAt(i));
    strtabBytes.push(0);
  }
  const symtabSize = (1 + symMeta.length) * 24;
  const symtabOff = 0x2000;
  const strtabOff = symtabOff + ((symtabSize + 15) & ~15);
  const shdrOff = strtabOff + ((strtabBytes.length + 15) & ~15);
  const buf = new Uint8Array(shdrOff + 4 * 64);

  buf[0] = 0x7f; buf[1] = 0x45; buf[2] = 0x4c; buf[3] = 0x46;
  buf[4] = 2; buf[5] = 1; buf[6] = 1;
  w16(buf, 16, 2); w16(buf, 18, opts.machine); w32(buf, 20, 1);
  w64(buf, 24, codeVa); w64(buf, 32, 64); w64(buf, 40, shdrOff);
  w16(buf, 52, 64); w16(buf, 54, 56); w16(buf, 56, 1); w16(buf, 58, 64); w16(buf, 60, 4);

  w32(buf, 64, 1); w32(buf, 68, 5);
  w64(buf, 72, codeOff); w64(buf, 80, codeVa); w64(buf, 88, codeVa);
  w64(buf, 96, codeLen); w64(buf, 104, codeLen); w64(buf, 112, 0x1000);
  for (let i = 0; i < codeChunks.length; i++) buf[codeOff + i] = codeChunks[i] as number;

  for (let i = 0; i < symMeta.length; i++) {
    const s = symMeta[i]!;
    const off = symtabOff + (i + 1) * 24;
    w32(buf, off, nameOffsets[i] as number);
    buf[off + 4] = (1 << 4) | 2;
    w16(buf, off + 6, 1);
    w64(buf, off + 8, s.vaddr);
    w64(buf, off + 16, s.size);
  }
  for (let i = 0; i < strtabBytes.length; i++) buf[strtabOff + i] = strtabBytes[i] as number;

  const sh1 = shdrOff + 64;
  w32(buf, sh1 + 4, 1); w64(buf, sh1 + 8, 6); w64(buf, sh1 + 16, codeVa); w64(buf, sh1 + 24, codeOff); w64(buf, sh1 + 32, codeLen);
  const sh2 = shdrOff + 128;
  w32(buf, sh2 + 4, 2); w64(buf, sh2 + 24, symtabOff); w64(buf, sh2 + 32, symtabSize); w32(buf, sh2 + 40, 3); w64(buf, sh2 + 56, 24);
  const sh3 = shdrOff + 192;
  w32(buf, sh3 + 4, 3); w64(buf, sh3 + 24, strtabOff); w64(buf, sh3 + 32, strtabBytes.length);
  return buf;
}

test("CLI: zero fuzz --elf --symbol works on AArch64 ELF (buf-len-to-u64 and u64-to-u64) and refuses bad profile/ABI", () => {
  const dir = mkdtempSync(join(tmpdir(), "zerolang-foreign-fuzz-"));
  try {
    const elfPath = join(dir, "arm64.elf");
    writeFileSync(
      elfPath,
      buildSyntheticElf({
        machine: 183,
        symbols: [
          { name: "branch_fn", bytes: BRANCH_ARM64 },
          { name: "add_one", bytes: ADD_ONE_ARM64 },
        ],
      }),
    );

    const r1 = runCli([
      "fuzz",
      "--elf", elfPath,
      "--symbol", "branch_fn",
      "--abi", "aapcs64",
      "--signature", "buf-len-to-u64",
      "--iterations", "15",
      "--seed", "7",
    ]);
    assert.equal(r1.status, 0, r1.stderr + r1.stdout);
    const j1 = JSON.parse(r1.stdout) as {
      ok: boolean;
      mode: string;
      iterations: number;
      crashes: number;
      verified: boolean;
      symbol_verified: boolean;
      whole_image_verified: boolean;
      verification_subject_digest: string;
      elf_symbol: { symbol: string; abi_id: string };
    };
    assert.equal(j1.ok, true);
    assert.equal(j1.mode, "foreign-symbol");
    assert.equal(j1.iterations, 15);
    assert.equal(j1.crashes, 0);
    assert.equal(j1.verified, false);
    assert.equal(j1.symbol_verified, true);
    assert.equal(j1.whole_image_verified, false);
    assert.match(j1.verification_subject_digest, /^sha256:[0-9a-f]{64}$/);
    assert.equal(j1.elf_symbol.symbol, "branch_fn");

    const r2 = runCli([
      "fuzz",
      "--elf", elfPath,
      "--symbol", "add_one",
      "--abi", "aapcs64",
      "--signature", "u64-to-u64",
      "--iterations", "10",
      "--seed", "3",
    ]);
    assert.equal(r2.status, 0, r2.stderr + r2.stdout);
    const j2 = JSON.parse(r2.stdout) as { ok: boolean; crashes: number; verified: boolean };
    assert.equal(j2.ok, true);
    assert.equal(j2.crashes, 0);
    assert.equal(j2.verified, false);

    // Omitting both --abi and --signature defaults consistently without subject-digest-mismatch.
    const defaultAbiRun = runCli([
      "fuzz",
      "--elf", elfPath,
      "--symbol", "branch_fn",
      "--iterations", "5",
      "--seed", "9",
    ]);
    assert.equal(defaultAbiRun.status, 0, defaultAbiRun.stderr + defaultAbiRun.stdout);
    const defaultAbiJson = JSON.parse(defaultAbiRun.stdout) as { ok: boolean; crashes: number; verified: boolean };
    assert.equal(defaultAbiJson.ok, true);
    assert.equal(defaultAbiJson.crashes, 0);
    assert.equal(defaultAbiJson.verified, false);

    // --max-input exceeding profile.maxInputBytes (4096) fails closed with exit 2.
    const overInput = runCli([
      "fuzz",
      "--elf", elfPath,
      "--symbol", "branch_fn",
      "--max-input", "8192",
      "--iterations", "5",
    ]);
    assert.equal(overInput.status, 2);

    // Oversized --iterations fails closed with exit 2.
    const overIter = runCli([
      "fuzz",
      "--elf", elfPath,
      "--symbol", "branch_fn",
      "--iterations", "9999999",
    ]);
    assert.equal(overIter.status, 2);

    // Cross-arch profile fails closed with exit 2.
    const badProf = runCli([
      "fuzz",
      "--elf", elfPath,
      "--symbol", "add_one",
      "--abi", "aapcs64",
      "--profile", "zerolang-func-v2",
      "--iterations", "5",
    ]);
    assert.equal(badProf.status, 2);

    // Cross-arch ABI fails closed with exit 2.
    const badAbi = runCli([
      "fuzz",
      "--elf", elfPath,
      "--symbol", "add_one",
      "--abi", "sysv",
      "--iterations", "5",
    ]);
    assert.equal(badAbi.status, 2);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("CLI: zero fuzz --elf --symbol works on x86-64 ELF and refuses unverified syscall symbols", () => {
  const guestPath = join(ROOT, "dist", "guest-exec");
  const dir = mkdtempSync(join(tmpdir(), "zerolang-foreign-fuzz-x64-"));
  try {
    const elfPath = join(dir, "x64.elf");
    writeFileSync(
      elfPath,
      buildSyntheticElf({
        machine: 62,
        symbols: [
          { name: "sum_bytes", bytes: SUM_LEAF_X64 },
          { name: "bad_sys", bytes: SYSCALL_LEAF_X64 },
        ],
      }),
    );

    const bad = runCli([
      "fuzz",
      "--allow-no-namespaces",
      "--elf", elfPath,
      "--symbol", "bad_sys",
      "--abi", "sysv",
      "--iterations", "5",
    ]);
    assert.equal(bad.status, 1);
    const badJson = JSON.parse(bad.stdout) as { ok: boolean; error: string };
    assert.equal(badJson.ok, false);
    assert.equal(badJson.error, "unverified");

    if (process.platform === "linux" && process.arch === "x64" && existsSync(guestPath)) {
      const ok = runCli([
        "fuzz",
        "--allow-no-namespaces",
        "--elf", elfPath,
        "--symbol", "sum_bytes",
        "--abi", "sysv",
        "--signature", "buf-len-to-u64",
        "--iterations", "10",
        "--seed", "42",
      ]);
      assert.equal(ok.status, 0, ok.stderr + ok.stdout);
      const j = JSON.parse(ok.stdout) as {
        ok: boolean;
        mode: string;
        crashes: number;
        verified: boolean;
        whole_image_verified: boolean;
      };
      assert.equal(j.ok, true);
      assert.equal(j.mode, "foreign-symbol");
      assert.equal(j.crashes, 0);
      assert.equal(j.verified, false);
      assert.equal(j.whole_image_verified, false);
      // Omitting both --abi and --signature on a buffer-reading x86-64 symbol seeds buf-len-to-u64.
      const defaultBufRun = runCli([
        "fuzz",
        "--allow-no-namespaces",
        "--elf", elfPath,
        "--symbol", "sum_bytes",
        "--iterations", "5",
        "--seed", "11",
      ]);
      assert.equal(defaultBufRun.status, 0, defaultBufRun.stderr + defaultBufRun.stdout);
      const defaultBufJson = JSON.parse(defaultBufRun.stdout) as { ok: boolean; crashes: number; verified: boolean };
      assert.equal(defaultBufJson.ok, true);
      assert.equal(defaultBufJson.crashes, 0);
      assert.equal(defaultBufJson.verified, false);
    }
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
