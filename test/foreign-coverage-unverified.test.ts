/**
 * Toolchain-free unit and CLI tests for opt-in unverified foreign ELF64 coverage collection
 * (`zero coverage --elf <path> --unverified`).
 *
 * Covers:
 * - `buildForeignDecodedCoverageMap` on symbols that fail `verifyLeaf` (e.g. `push rax` on x86-64,
 *   `svc #0` on AArch64) with zero fabricated `verification_subject_digest`.
 * - `CoverageAccumulator.recordForeignDebugStepsCoverage` PIE `loadBias` VA -> fileOffset mapping,
 *   branch arm hits, and routine entries.
 * - Isolated unverified leaf coverage (`--elf <path> --symbol <name> --unverified`) on AArch64
 *   (via `arm64-emu`, cross-host) and x86-64 (via `guest-exec` when built on Linux x64).
 * - Multi-symbol whole-ELF `--unverified` coverage on AArch64 (`arm64-emu` debug backend).
 * - Fail-closed refusals: `--require-sealed` with `--unverified`, `--elf-mode dynamic-pie` without
 *   `--unverified`, `--match`/`--step-from` without `--unverified`, undecodable symbol, missing
 *   `--step-from` symbol, and malformed ELF.
 */
import assert from "node:assert/strict";
import { existsSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";

import { CoverageAccumulator } from "../src/coverage/collect.ts";
import { buildForeignDecodedCoverageMap } from "../src/coverage/map.ts";
import type { CoverageSummaryReport } from "../src/coverage/types.ts";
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

function buildSyntheticElf(opts: {
  machine: number;
  elfType?: number;
  entryOffset?: number;
  symbols: readonly { name: string; bytes: readonly number[] }[];
}): Uint8Array {
  const codeOff = 0x1000;
  const codeVa = opts.elfType === 3 ? 0x1000 : 0x401000;
  const padByte = opts.machine === 183 ? 0x00 : 0x90;
  const codeChunks: number[] = [];
  const symMeta: { name: string; vaddr: number; size: number }[] = [];
  for (const s of opts.symbols) {
    while (codeChunks.length % 16 !== 0) codeChunks.push(padByte);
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
  const symCount = 1 + symMeta.length;
  const symtabSize = symCount * 24;
  const strtabSize = strtabBytes.length;

  const symtabOff = 0x2000;
  const strtabOff = symtabOff + ((symtabSize + 15) & ~15);
  const shdrOff = strtabOff + ((strtabSize + 15) & ~15);
  const shnum = 4;
  const buf = new Uint8Array(shdrOff + shnum * 64);

  buf[0] = 0x7f;
  buf[1] = 0x45;
  buf[2] = 0x4c;
  buf[3] = 0x46;
  buf[4] = 2;
  buf[5] = 1;
  buf[6] = 1;
  w16(buf, 16, opts.elfType ?? 2);
  w16(buf, 18, opts.machine);
  w32(buf, 20, 1);
  w64(buf, 24, codeVa + (opts.entryOffset ?? 0));
  w64(buf, 32, 64);
  w64(buf, 40, shdrOff);
  w16(buf, 52, 64);
  w16(buf, 54, 56);
  w16(buf, 56, 2);
  w16(buf, 58, 64);
  w16(buf, 60, shnum);
  w16(buf, 62, 0);

  // PT_LOAD (PF_R | PF_X)
  const ph0 = 64;
  w32(buf, ph0 + 0, 1);
  w32(buf, ph0 + 4, 5);
  w64(buf, ph0 + 8, codeOff);
  w64(buf, ph0 + 16, codeVa);
  w64(buf, ph0 + 24, codeVa);
  w64(buf, ph0 + 32, codeLen);
  w64(buf, ph0 + 40, codeLen);
  w64(buf, ph0 + 48, 0x1000);

  // PT_GNU_STACK (NX)
  const ph1 = 64 + 56;
  w32(buf, ph1 + 0, 0x6474e551);
  w32(buf, ph1 + 4, 6);
  w64(buf, ph1 + 48, 16);

  for (let i = 0; i < codeChunks.length; i++) {
    buf[codeOff + i] = codeChunks[i] as number;
  }

  for (let i = 0; i < symMeta.length; i++) {
    const s = symMeta[i]!;
    const off = symtabOff + (i + 1) * 24;
    w32(buf, off + 0, nameOffsets[i] as number);
    buf[off + 4] = (1 << 4) | 2;
    buf[off + 5] = 0;
    w16(buf, off + 6, 1);
    w64(buf, off + 8, s.vaddr);
    w64(buf, off + 16, s.size);
  }
  for (let i = 0; i < strtabBytes.length; i++) {
    buf[strtabOff + i] = strtabBytes[i] as number;
  }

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
  w64(buf, sh3 + 32, strtabSize);

  return buf;
}

/**
 * x86-64 function that fails v1 `verifyLeaf` (`push rax` is disallowed) but decodes and runs
 * cleanly: `push rax; test rsi, rsi; jz +3; mov eax, 1; pop rcx; ret; xor eax, eax; pop rcx; ret`
 */
const X64_UNVERIFIED_LEAF: readonly number[] = [
  0x50,             // 0: push rax (disallowed in v1 leaf)
  0x48, 0x85, 0xf6, // 1: test rsi, rsi
  0x74, 0x07,       // 4: jz +7 -> off 13
  0xb8, 0x01, 0x00, 0x00, 0x00, // 6: mov eax, 1
  0x59,             // 11: pop rcx
  0xc3,             // 12: ret
  0x31, 0xc0,       // 13: xor eax, eax
  0x59,             // 15: pop rcx
  0xc3,             // 16: ret
];

/** x86-64 undecodable byte sequence (`0x06` invalid in 64-bit mode). */
const X64_UNDECODABLE: readonly number[] = [0x06, 0xc3];

/**
 * AArch64 static program `_start`:
 *   0x00: mov x0, #0    (00 00 80 d2)
 *   0x04: mov x8, #93   (a8 0b 80 d2)   // SYS_exit
 *   0x08: svc #0        (01 00 00 d4)   // fails verifyLeaf, runs cleanly in arm64-emu!
 */
const ARM64_START_EXIT0: readonly number[] = [
  0x00, 0x00, 0x80, 0xd2,
  0xa8, 0x0b, 0x80, 0xd2,
  0x01, 0x00, 0x00, 0xd4,
];

/** AArch64 leaf with branch (`cbz x1, +8; mov x0, #1; ret; mov x0, #0; ret`). */
const ARM64_BRANCH_LEAF: readonly number[] = [
  0x41, 0x00, 0x00, 0xb4, // cbz x1, +8 -> off 12
  0x20, 0x00, 0x80, 0xd2, // mov x0, #1
  0xc0, 0x03, 0x5f, 0xd6, // ret
  0x00, 0x00, 0x80, 0xd2, // mov x0, #0
  0xc0, 0x03, 0x5f, 0xd6, // ret
];

test("buildForeignDecodedCoverageMap + recordForeignDebugStepsCoverage maps PIE loadBias steps without verifyLeaf", () => {
  const elf = buildSyntheticElf({
    machine: 62,
    elfType: 3, // ET_DYN PIE at vaddr 0x1000, fileOffset 0x1000
    symbols: [
      { name: "push_rax_fn", bytes: X64_UNVERIFIED_LEAF },
      { name: "bad_fn", bytes: X64_UNDECODABLE },
    ],
  });

  const built = buildForeignDecodedCoverageMap(elf);
  if (built.ok === false) assert.fail(built.message);

  assert.equal(built.map.verification_subject_digest ?? null, null);
  assert.equal(built.map.routines.length, 1);
  assert.equal(built.skippedSymbols, 1);
  assert.equal(built.map.routines[0]?.range_id, "push_rax_fn");

  const acc = new CoverageAccumulator(built.map);
  acc.beginCase();
  // Simulate PIE loadBias = 0x555555554000, executing fallthrough path: off 0, 1, 4, 6, 11, 12
  const bias = 0x555555554000;
  const pcs = [0, 1, 4, 6, 11, 12].map((o) => "0x" + (bias + 0x1000 + o).toString(16));
  const mappedSteps = acc.recordForeignDebugStepsCoverage(pcs, "0x" + bias.toString(16), "ET_DYN", built.loadSegments);
  assert.equal(mappedSteps, 6);
  acc.commitCase("test");

  const raw = acc.finalize({
    provenance: "direct",
    sliceOffset: 0,
    sliceLength: elf.length,
    wasmFuncIndex: null,
    exclusionsDigest: null,
    manifest: {
      tests_digest: null,
      expected_cases: 1,
      completed_cases: 1,
      expected_shards: 1,
      completed_shards: 1,
      all_cases_passed: true,
      complete: true,
      truncated: false,
      tool_version: "0.15.0",
      backend: "test",
      whole_run_complete: false,
    },
    evaluatorKey: null,
  });
  assert.equal(raw.entries.length, 1);
  assert.equal(raw.entries[0]?.test_entries, 1);
  assert.equal(raw.insns.length, 6);
  assert.equal(raw.branches.length, 1);
  assert.equal(raw.branches[0]?.test_hits, 1);
});

test("CLI: zero coverage --elf --unverified collects coverage on AArch64 whole-ELF and unverified leaves, and refuses invalid/sealed invocations", () => {
  const dir = mkdtempSync(join(tmpdir(), "zerolang-foreign-cov-unv-"));
  try {
    const x64Elf = join(dir, "x64.elf");
    const armElf = join(dir, "arm64.elf");
    const badElf = join(dir, "bad.elf");
    writeFileSync(
      x64Elf,
      buildSyntheticElf({
        machine: 62,
        symbols: [
          { name: "push_rax_fn", bytes: X64_UNVERIFIED_LEAF },
          { name: "bad_fn", bytes: X64_UNDECODABLE },
        ],
      }),
    );
    writeFileSync(
      armElf,
      buildSyntheticElf({
        machine: 183,
        symbols: [
          { name: "_start", bytes: ARM64_START_EXIT0 },
          { name: "branch_leaf", bytes: ARM64_BRANCH_LEAF },
        ],
      }),
    );
    writeFileSync(badElf, Buffer.from("not an elf"));

    // 1. AArch64 whole-ELF --unverified runs via arm64-emu debug backend on any host (ET_EXEC & static-PIE ET_DYN)
    const armWhole = runCli(["coverage", "--elf", armElf, "--unverified", "--allow-no-namespaces"]);
    assert.equal(armWhole.status, 0, armWhole.stderr + armWhole.stdout);
    const armReport = JSON.parse(armWhole.stdout) as CoverageSummaryReport;
    assert.equal(armReport.ok, true);
    assert.equal(armReport.unverified, true);
    assert.equal(armReport.whole_image_verified, false);
    assert.equal(armReport.whole_run_complete, false);
    assert.equal(armReport.verification_subject_digest, null);
    assert.ok(armReport.summary.instructions.covered >= 3, "expected _start instructions covered");

    const armPieElf = join(dir, "arm64-pie.elf");
    writeFileSync(
      armPieElf,
      buildSyntheticElf({
        machine: 183,
        elfType: 3, // static-PIE ET_DYN: verifies PIE stepFrom relocates via fileOffset
        symbols: [
          { name: "_start", bytes: ARM64_START_EXIT0 },
          { name: "branch_leaf", bytes: ARM64_BRANCH_LEAF },
        ],
      }),
    );
    const armPieWhole = runCli(["coverage", "--elf", armPieElf, "--unverified", "--allow-no-namespaces"]);
    assert.equal(armPieWhole.status, 0, armPieWhole.stderr + armPieWhole.stdout);
    const armPieReport = JSON.parse(armPieWhole.stdout) as CoverageSummaryReport;
    assert.equal(armPieReport.ok, true);
    assert.equal(armPieReport.unverified, true);
    assert.ok(armPieReport.summary.instructions.covered >= 3, "expected static-PIE _start instructions covered");

    // 2. AArch64 isolated leaf --unverified with two stdin cases hits both branch arms
    const armLeaf = runCli([
      "coverage",
      "--elf",
      armElf,
      "--symbol",
      "branch_leaf",
      "--unverified",
      "--stdin-hex",
      "",
      "--stdin-hex",
      "616263",
      "--allow-no-namespaces",
    ]);
    assert.equal(armLeaf.status, 0, armLeaf.stderr + armLeaf.stdout);
    const armLeafReport = JSON.parse(armLeaf.stdout) as CoverageSummaryReport;
    assert.equal(armLeafReport.ok, true);
    assert.equal(armLeafReport.unverified, true);
    assert.equal(armLeafReport.summary.branches.covered, 2);

    // 3. x86-64 isolated unverified leaf (when guest-exec is available on Linux x64)
    const guestPath = join(ROOT, "dist", "guest-exec");
    if (process.platform === "linux" && process.arch === "x64" && existsSync(guestPath)) {
      const x64Leaf = runCli([
        "coverage",
        "--elf",
        x64Elf,
        "--symbol",
        "push_rax_fn",
        "--unverified",
        "--stdin-hex",
        "",
        "--stdin-hex",
        "6162",
        "--allow-no-namespaces",
      ]);
      assert.equal(x64Leaf.status, 0, x64Leaf.stderr + x64Leaf.stdout);
      const x64Report = JSON.parse(x64Leaf.stdout) as CoverageSummaryReport;
      assert.equal(x64Report.ok, true);
      assert.equal(x64Report.unverified, true);
      assert.equal(x64Report.whole_image_verified, false);
      assert.equal(x64Report.verification_subject_digest, null);
      assert.equal(x64Report.summary.branches.covered, 2);
    }

    // 4. Negative: --require-sealed with --unverified must fail closed (exit 1)
    const sealed = runCli(["coverage", "--elf", armElf, "--unverified", "--require-sealed", "--allow-no-namespaces"]);
    assert.equal(sealed.status, 1);
    const sealedJson = JSON.parse(sealed.stdout) as { ok: boolean; code: string };
    assert.equal(sealedJson.ok, false);
    assert.equal(sealedJson.code, "cov-unverified-cannot-seal");

    // 5. Negative: --elf-mode dynamic-pie WITHOUT --unverified must fail closed (exit 2)
    const dynNoUnv = runCli(["coverage", "--elf", x64Elf, "--symbol", "push_rax_fn", "--run-elf", "--elf-mode", "dynamic-pie"]);
    assert.equal(dynNoUnv.status, 2);

    // 6. Negative: --match / --step-from WITHOUT --unverified must fail closed (exit 2)
    assert.equal(runCli(["coverage", "--elf", x64Elf, "--match", "push"]).status, 2);
    assert.equal(runCli(["coverage", "--elf", x64Elf, "--symbol", "push_rax_fn", "--step-from", "entry"]).status, 2);

    // 7. Negative: single undecodable symbol fails closed (exit 1)
    const undec = runCli(["coverage", "--elf", x64Elf, "--symbol", "bad_fn", "--unverified", "--allow-no-namespaces"]);
    assert.equal(undec.status, 1);

    // 8. Negative: missing --step-from symbol fails closed (exit 1)
    const badStep = runCli(["coverage", "--elf", armElf, "--unverified", "--step-from", "sym:no_such_fn", "--allow-no-namespaces"]);
    assert.equal(badStep.status, 1);
    const badStepJson = JSON.parse(badStep.stdout) as { ok: boolean; code: string };
    assert.equal(badStepJson.code, "elf-symbol-not-found");

    // 9. Negative: malformed ELF fails closed (exit 1)
    const bad = runCli(["coverage", "--elf", badElf, "--unverified", "--allow-no-namespaces"]);
    assert.equal(bad.status, 1);

    // 10. Negative: --u64-arg, --abi, and --signature fail closed under --unverified (exit 2)
    assert.equal(
      runCli(["coverage", "--elf", armElf, "--symbol", "branch_leaf", "--unverified", "--u64-arg", "42"]).status,
      2,
    );
    assert.equal(
      runCli(["coverage", "--elf", armElf, "--symbol", "branch_leaf", "--unverified", "--abi", "aapcs64"]).status,
      2,
    );
    assert.equal(
      runCli(["coverage", "--elf", armElf, "--symbol", "branch_leaf", "--unverified", "--signature", "u64-to-u64"]).status,
      2,
    );
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

function buildAliasFloodElf(opts: {
  count: number;
  mode: "same-name" | "distinct-names-same-va" | "undecodable";
  extraNormalSymbol?: boolean;
}): Uint8Array {
  const codeOff = 0x1000;
  const codeVa = 0x401000;
  const codeBytes: number[] = [];
  const syms: { name: string; vaddr: number; size: number }[] = [];

  if (opts.mode === "undecodable") {
    for (let i = 0; i < opts.count; i++) {
      const off = codeBytes.length;
      // 0x06 is invalid in 64-bit x86-64 mode, forcing decode failure per symbol
      codeBytes.push(0x06, 0x06, 0x06, 0x06);
      syms.push({ name: "bad_" + String(i), vaddr: codeVa + off, size: 4 });
    }
  } else {
    // Valid x86-64 body: xor eax, eax; ret
    codeBytes.push(0x31, 0xc0, 0xc3, 0x90);
    for (let i = 0; i < opts.count; i++) {
      syms.push({
        name: opts.mode === "same-name" ? "flood_fn" : "alias_" + String(i),
        vaddr: codeVa,
        size: 3,
      });
    }
    if (opts.extraNormalSymbol) {
      const off = codeBytes.length;
      codeBytes.push(0xb8, 0x01, 0x00, 0x00, 0x00, 0xc3);
      syms.push({ name: "second_fn", vaddr: codeVa + off, size: 6 });
    }
  }

  const strtabBytes: number[] = [0];
  const nameToOff = new Map<string, number>();
  const nameOffsets: number[] = [];
  for (let i = 0; i < syms.length; i++) {
    const nm = syms[i]!.name;
    let off = nameToOff.get(nm);
    if (off === undefined) {
      off = strtabBytes.length;
      nameToOff.set(nm, off);
      for (let j = 0; j < nm.length; j++) strtabBytes.push(nm.charCodeAt(j));
      strtabBytes.push(0);
    }
    nameOffsets.push(off);
  }

  const codeLen = Math.max(codeBytes.length, 16);
  const symCount = 1 + syms.length;
  const symtabSize = symCount * 24;
  const strtabSize = strtabBytes.length;
  const symtabOff = codeOff + ((codeLen + 0xfff) & ~0xfff);
  const strtabOff = symtabOff + ((symtabSize + 15) & ~15);
  const shdrOff = strtabOff + ((strtabSize + 15) & ~15);
  const shnum = 4;
  const buf = new Uint8Array(shdrOff + shnum * 64);

  buf[0] = 0x7f;
  buf[1] = 0x45;
  buf[2] = 0x4c;
  buf[3] = 0x46;
  buf[4] = 2;
  buf[5] = 1;
  buf[6] = 1;
  w16(buf, 16, 2); // ET_EXEC
  w16(buf, 18, 62); // EM_X86_64
  w32(buf, 20, 1);
  w64(buf, 24, codeVa);
  w64(buf, 32, 64);
  w64(buf, 40, shdrOff);
  w16(buf, 52, 64);
  w16(buf, 54, 56);
  w16(buf, 56, 1);
  w16(buf, 58, 64);
  w16(buf, 60, shnum);
  w16(buf, 62, 0);

  // PT_LOAD covering code
  w32(buf, 64, 1);
  w32(buf, 68, 5);
  w64(buf, 72, codeOff);
  w64(buf, 80, codeVa);
  w64(buf, 88, codeVa);
  w64(buf, 96, codeLen);
  w64(buf, 104, codeLen);
  w64(buf, 112, 0x1000);

  for (let i = 0; i < codeBytes.length; i++) buf[codeOff + i] = codeBytes[i]!;
  for (let i = 0; i < syms.length; i++) {
    const pos = symtabOff + (i + 1) * 24;
    w32(buf, pos, nameOffsets[i]!);
    buf[pos + 4] = (1 << 4) | 2; // STB_GLOBAL | STT_FUNC
    buf[pos + 5] = 0;
    w16(buf, pos + 6, 1);
    w64(buf, pos + 8, syms[i]!.vaddr);
    w64(buf, pos + 16, syms[i]!.size);
  }
  for (let i = 0; i < strtabBytes.length; i++) buf[strtabOff + i] = strtabBytes[i]!;

  // Section 1: .text
  const sh1 = shdrOff + 64;
  w32(buf, sh1 + 4, 1);
  w64(buf, sh1 + 8, 6);
  w64(buf, sh1 + 16, codeVa);
  w64(buf, sh1 + 24, codeOff);
  w64(buf, sh1 + 32, codeLen);
  // Section 2: .symtab
  const sh2 = shdrOff + 128;
  w32(buf, sh2 + 4, 2);
  w64(buf, sh2 + 24, symtabOff);
  w64(buf, sh2 + 32, symtabSize);
  w32(buf, sh2 + 40, 3);
  w32(buf, sh2 + 44, 1);
  w64(buf, sh2 + 56, 24);
  // Section 3: .strtab
  const sh3 = shdrOff + 192;
  w32(buf, sh3 + 4, 3);
  w64(buf, sh3 + 24, strtabOff);
  w64(buf, sh3 + 32, strtabSize);

  return buf;
}

test("buildForeignDecodedCoverageMap bounds symbol alias floods and fails closed cleanly", () => {
  // 1. Small legitimate set of duplicate aliases succeeds and maps each unique span once.
  const smallOk = buildAliasFloodElf({ count: 10, mode: "same-name", extraNormalSymbol: true });
  const okRes = buildForeignDecodedCoverageMap(smallOk);
  assert.equal(okRes.ok, true, okRes.ok ? "" : okRes.message);
  if (okRes.ok) {
    assert.equal(okRes.routinesMeta.length, 2);
    assert.equal(okRes.routinesMeta[0]?.symbol, "flood_fn");
    assert.equal(okRes.routinesMeta[1]?.symbol, "second_fn");
  }

  // 2. Large same-name alias flood (10,000 identical entries) stops immediately under bucket budget.
  const sameNameFlood = buildAliasFloodElf({ count: 10000, mode: "same-name" });
  const t0 = Date.now();
  const r1 = buildForeignDecodedCoverageMap(sameNameFlood);
  const dt1 = Date.now() - t0;
  assert.equal(r1.ok, false);
  if (r1.ok === false) {
    assert.equal(r1.code, "cov-symbol-budget-exceeded");
  }
  assert.ok(dt1 < 2000, `same-name alias flood took too long: ${String(dt1)}ms`);

  // 3. Large distinct-name same-address alias flood (10,000 aliases at one VA) stops cleanly.
  const distinctNameFlood = buildAliasFloodElf({ count: 10000, mode: "distinct-names-same-va" });
  const t1 = Date.now();
  const r2 = buildForeignDecodedCoverageMap(distinctNameFlood);
  const dt2 = Date.now() - t1;
  assert.equal(r2.ok, false);
  if (r2.ok === false) {
    assert.equal(r2.code, "cov-symbol-budget-exceeded");
  }
  assert.ok(dt2 < 2000, `distinct-name alias flood took too long: ${String(dt2)}ms`);

  // 4. Undecodable distinct-address symbol flood trips resolution-attempt budget cleanly.
  const badFlood = buildAliasFloodElf({ count: 400, mode: "undecodable" });
  const t2 = Date.now();
  const r3 = buildForeignDecodedCoverageMap(badFlood, { maxSymbols: 16 });
  const dt3 = Date.now() - t2;
  assert.equal(r3.ok, false);
  if (r3.ok === false) {
    assert.equal(r3.code, "cov-symbol-budget-exceeded");
  }
  assert.ok(dt3 < 2000, `undecodable symbol flood took too long: ${String(dt3)}ms`);
});

/**
 * Builds a minimal ELF64 x86-64 binary with many distinct executable symbols, many read-only
 * PT_LOAD segments, and a large allocated `.rela.dyn` table so repeated per-symbol ELF-wide
 * relocation scans trigger quadratic/multiplicative work blowup.
 */
function buildRelocStressElf(opts: {
  symbolCount: number;
  roSegmentCount: number;
  relocCount: number;
  hitRoSegment?: boolean;
}): Uint8Array {
  const PAGE = 0x1000;
  const codeVa = 0x401000;
  const codeOff = PAGE;
  const codeBytes: number[] = [];
  const syms: { name: string; vaddr: number; size: number }[] = [];
  for (let i = 0; i < opts.symbolCount; i++) {
    const off = codeBytes.length;
    codeBytes.push(0xb8, i & 0xff, 0x00, 0x00, 0x00, 0xc3); // mov eax, i; ret
    syms.push({ name: "fn_" + String(i), vaddr: codeVa + off, size: 6 });
  }
  const codeLen = Math.max(codeBytes.length, 16);
  const codeSpanPages = Math.ceil(codeLen / PAGE);

  const roBaseOff = codeOff + codeSpanPages * PAGE;
  const roBaseVa = 0x500000;
  const roSegSize = PAGE;

  const rwBaseOff = roBaseOff + opts.roSegmentCount * roSegSize;
  const rwBaseVa = 0x900000;
  const relaSize = opts.relocCount * 24;
  const rwFileSize = Math.max(PAGE, Math.ceil(relaSize / PAGE) * PAGE);

  const strtabBytes: number[] = [0];
  const nameOffsets: number[] = [];
  for (let i = 0; i < syms.length; i++) {
    const nm = syms[i]!.name;
    nameOffsets.push(strtabBytes.length);
    for (let j = 0; j < nm.length; j++) strtabBytes.push(nm.charCodeAt(j));
    strtabBytes.push(0);
  }
  const symCount = 1 + syms.length;
  const symtabSize = symCount * 24;
  const strtabSize = strtabBytes.length;

  const symtabOff = rwBaseOff + rwFileSize;
  const strtabOff = symtabOff + ((symtabSize + 15) & ~15);
  const shdrOff = strtabOff + ((strtabSize + 15) & ~15);

  const phnum = 1 + opts.roSegmentCount + 1; // RX + N*RO + RW(.rela)
  const shnum = 5; // NULL, .text, .symtab, .strtab, .rela.dyn
  const buf = new Uint8Array(shdrOff + shnum * 64);

  // ELF64 header
  buf[0] = 0x7f;
  buf[1] = 0x45;
  buf[2] = 0x4c;
  buf[3] = 0x46;
  buf[4] = 2; // ELFCLASS64
  buf[5] = 1; // ELFDATA2LSB
  buf[6] = 1; // EV_CURRENT
  w16(buf, 16, 2); // ET_EXEC
  w16(buf, 18, 62); // EM_X86_64
  w32(buf, 20, 1);
  w64(buf, 24, codeVa);
  w64(buf, 32, 64); // e_phoff
  w64(buf, 40, shdrOff);
  w16(buf, 52, 64);
  w16(buf, 54, 56);
  w16(buf, 56, phnum);
  w16(buf, 58, 64);
  w16(buf, 60, shnum);
  w16(buf, 62, 0);

  let ph = 64;
  // PT_LOAD 0: RX code
  w32(buf, ph + 0, 1);
  w32(buf, ph + 4, 5); // PF_R | PF_X
  w64(buf, ph + 8, codeOff);
  w64(buf, ph + 16, codeVa);
  w64(buf, ph + 24, codeVa);
  w64(buf, ph + 32, codeLen);
  w64(buf, ph + 40, codeLen);
  w64(buf, ph + 48, PAGE);
  ph += 56;

  // PT_LOAD 1..N: RO segments
  for (let i = 0; i < opts.roSegmentCount; i++) {
    const off = roBaseOff + i * roSegSize;
    const va = roBaseVa + i * roSegSize;
    w32(buf, ph + 0, 1);
    w32(buf, ph + 4, 4); // PF_R
    w64(buf, ph + 8, off);
    w64(buf, ph + 16, va);
    w64(buf, ph + 24, va);
    w64(buf, ph + 32, roSegSize);
    w64(buf, ph + 40, roSegSize);
    w64(buf, ph + 48, PAGE);
    ph += 56;
  }

  // PT_LOAD N+1: RW segment holding .rela.dyn
  w32(buf, ph + 0, 1);
  w32(buf, ph + 4, 6); // PF_R | PF_W
  w64(buf, ph + 8, rwBaseOff);
  w64(buf, ph + 16, rwBaseVa);
  w64(buf, ph + 24, rwBaseVa);
  w64(buf, ph + 32, rwFileSize);
  w64(buf, ph + 40, rwFileSize + PAGE);
  w64(buf, ph + 48, PAGE);

  // Code bytes
  for (let i = 0; i < codeBytes.length; i++) buf[codeOff + i] = codeBytes[i]!;

  // .rela.dyn entries (R_X86_64_RELATIVE = 8)
  const targetDataVa = rwBaseVa + rwFileSize;
  for (let i = 0; i < opts.relocCount; i++) {
    const rPos = rwBaseOff + i * 24;
    const rOffset =
      opts.hitRoSegment && i === opts.relocCount - 1
        ? roBaseVa + (opts.roSegmentCount - 1) * roSegSize + 16
        : targetDataVa + (i % 512) * 8;
    w64(buf, rPos + 0, rOffset);
    w64(buf, rPos + 8, 8); // R_X86_64_RELATIVE
    w64(buf, rPos + 16, 0);
  }

  // .symtab & .strtab
  for (let i = 0; i < syms.length; i++) {
    const pos = symtabOff + (i + 1) * 24;
    w32(buf, pos, nameOffsets[i]!);
    buf[pos + 4] = (1 << 4) | 2; // STB_GLOBAL | STT_FUNC
    buf[pos + 5] = 0;
    w16(buf, pos + 6, 1);
    w64(buf, pos + 8, syms[i]!.vaddr);
    w64(buf, pos + 16, syms[i]!.size);
  }
  for (let i = 0; i < strtabBytes.length; i++) buf[strtabOff + i] = strtabBytes[i]!;

  // Section 1: .text
  const sh1 = shdrOff + 64;
  w32(buf, sh1 + 4, 1); // SHT_PROGBITS
  w64(buf, sh1 + 8, 6); // SHF_ALLOC | SHF_EXECINSTR
  w64(buf, sh1 + 16, codeVa);
  w64(buf, sh1 + 24, codeOff);
  w64(buf, sh1 + 32, codeLen);
  // Section 2: .symtab
  const sh2 = shdrOff + 128;
  w32(buf, sh2 + 4, 2); // SHT_SYMTAB
  w64(buf, sh2 + 24, symtabOff);
  w64(buf, sh2 + 32, symtabSize);
  w32(buf, sh2 + 40, 3); // sh_link = .strtab
  w32(buf, sh2 + 44, 1);
  w64(buf, sh2 + 56, 24);
  // Section 3: .strtab
  const sh3 = shdrOff + 192;
  w32(buf, sh3 + 4, 3); // SHT_STRTAB
  w64(buf, sh3 + 24, strtabOff);
  w64(buf, sh3 + 32, strtabSize);
  // Section 4: .rela.dyn (SHF_ALLOC | SHT_RELA)
  const sh4 = shdrOff + 256;
  w32(buf, sh4 + 4, 4); // SHT_RELA
  w64(buf, sh4 + 8, 2); // SHF_ALLOC
  w64(buf, sh4 + 16, rwBaseVa);
  w64(buf, sh4 + 24, rwBaseOff);
  w64(buf, sh4 + 32, relaSize);
  w64(buf, sh4 + 56, 24);

  return buf;
}

test("buildForeignDecodedCoverageMap validates ELF-wide relocations once per file instead of repeating across 256 symbols", () => {
  // 1. Valid 256-symbol ELF with 60 RO segments and 30,000 relocations must map all 256 symbols
  //    quickly without repeating ELF-wide RO relocation scans or SHA-256 hashing per symbol.
  const validStress = buildRelocStressElf({ symbolCount: 256, roSegmentCount: 60, relocCount: 30000 });
  const t0 = Date.now();
  const resOk = buildForeignDecodedCoverageMap(validStress, { maxSymbols: 256 });
  const dtOk = Date.now() - t0;
  assert.equal(resOk.ok, true, resOk.ok ? "" : resOk.message);
  if (resOk.ok) {
    assert.equal(resOk.routinesMeta.length, 256);
  }
  assert.ok(dtOk < 500, `256-symbol ELF with 30k relocations took too long (${String(dtOk)}ms); ELF-wide relocation work must be reused`);

  // 2. Hostile ELF where a dynamic relocation hits an RO segment fails closed immediately on the
  //    single ELF-wide RO validation instead of looping 256 times and masking the error.
  const hostileRo = buildRelocStressElf({ symbolCount: 256, roSegmentCount: 60, relocCount: 30000, hitRoSegment: true });
  const t1 = Date.now();
  const resBad = buildForeignDecodedCoverageMap(hostileRo, { maxSymbols: 256 });
  const dtBad = Date.now() - t1;
  assert.equal(resBad.ok, false);
  if (resBad.ok === false) {
    assert.equal(resBad.code, "elf-reloc-in-slice");
  }
  assert.ok(dtBad < 500, `hostile RO-reloc ELF took too long (${String(dtBad)}ms)`);
});
