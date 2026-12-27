/**
 * Toolchain-free unit and CLI tests for foreign ELF symbol coverage:
 * - subject-digest binding into coverage maps and `covraw` files
 * - entry-gated counter ingestion (`recordForeignLeafEntryGatedCoverage`, `recordForeignElfEntryGatedCoverage`)
 * - `whole_run_complete: false` and `whole_image_verified: false` guarantees
 * - target-valid AArch64 profile selection and cross-arch profile refusal
 * - end-to-end `zero coverage --elf <path> --symbol <name>` on x86-64 and AArch64 ELF64 binaries
 */
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { existsSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";

import { CoverageAccumulator } from "../src/coverage/collect.ts";
import { parseCovRawJson, serializeCovRawFile } from "../src/coverage/covraw.ts";
import { buildForeignSymbolCoverageMap } from "../src/coverage/map.ts";
import { mergeCovRawFiles } from "../src/coverage/merge.ts";
import { summarizeCoverage } from "../src/coverage/summary.ts";
import { ROOT, runCli } from "./harness.ts";

/** Hand-authored x86-64 byte-sum leaf (25 bytes): `sum_bytes(rdi=ptr, rsi=len) -> rax`. */
const SUM_LEAF_X64: number[] = [
  0x31, 0xc0, 0x48, 0x85, 0xf6, 0x74, 0x11, 0x31, 0xd2, 0x0f, 0xb6, 0x0c, 0x17,
  0x48, 0x01, 0xc8, 0x48, 0xff, 0xc2, 0x48, 0x39, 0xf2, 0x72, 0xf1, 0xc3,
];

/** Hand-authored x86-64 syscall leaf (`syscall; ret`), refused by leaf verifier. */
const SYSCALL_LEAF_X64: number[] = [0x0f, 0x05, 0xc3];

/** Hand-authored AArch64 leaf: `add x0, x0, #1; ret` (8 bytes). */
const ADD_ONE_ARM64: number[] = [0x00, 0x04, 0x00, 0x91, 0xc0, 0x03, 0x5f, 0xd6];

/** Hand-authored AArch64 branchy leaf: `cbz x1, +8; mov x0, #1; ret; mov x0, #0; ret` (20 bytes). */
const BRANCH_ARM64: number[] = [
  0x61, 0x00, 0x00, 0xb4, // cbz x1, +12 (to mov x0, #0)
  0x20, 0x00, 0x80, 0xd2, // mov x0, #1
  0xc0, 0x03, 0x5f, 0xd6, // ret
  0x00, 0x00, 0x80, 0xd2, // mov x0, #0
  0xc0, 0x03, 0x5f, 0xd6, // ret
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

/** Builds a minimal valid ELF64 binary with one RX PT_LOAD segment and a `.symtab` + `.strtab`. */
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

  // Build strtab: "\0" + each symbol name + "\0"
  const strtabBytes: number[] = [0];
  const nameOffsets: number[] = [];
  for (const s of symMeta) {
    nameOffsets.push(strtabBytes.length);
    for (let i = 0; i < s.name.length; i++) strtabBytes.push(s.name.charCodeAt(i));
    strtabBytes.push(0);
  }
  const symCount = 1 + symMeta.length; // STN_UNDEF + symbols
  const symtabSize = symCount * 24;
  const strtabSize = strtabBytes.length;

  const symtabOff = 0x2000;
  const strtabOff = symtabOff + ((symtabSize + 15) & ~15);
  const shdrOff = strtabOff + ((strtabSize + 15) & ~15);
  const shnum = 4; // NULL, .text, .symtab, .strtab
  const totalSize = shdrOff + shnum * 64;
  const buf = new Uint8Array(totalSize);

  // ELF64 header
  buf[0] = 0x7f; buf[1] = 0x45; buf[2] = 0x4c; buf[3] = 0x46;
  buf[4] = 2; // ELFCLASS64
  buf[5] = 1; // ELFDATA2LSB
  buf[6] = 1; // EV_CURRENT
  w16(buf, 16, 2); // ET_EXEC
  w16(buf, 18, opts.machine);
  w32(buf, 20, 1);
  w64(buf, 24, codeVa); // e_entry
  w64(buf, 32, 64); // e_phoff
  w64(buf, 40, shdrOff); // e_shoff
  w16(buf, 52, 64); // e_ehsize
  w16(buf, 54, 56); // e_phentsize
  w16(buf, 56, 1); // e_phnum
  w16(buf, 58, 64); // e_shentsize
  w16(buf, 60, shnum); // e_shnum
  w16(buf, 62, 0); // e_shstrndx

  // PT_LOAD (PF_R | PF_X)
  const ph = 64;
  w32(buf, ph + 0, 1); // PT_LOAD
  w32(buf, ph + 4, 5); // PF_R | PF_X
  w64(buf, ph + 8, codeOff);
  w64(buf, ph + 16, codeVa);
  w64(buf, ph + 24, codeVa);
  w64(buf, ph + 32, codeLen);
  w64(buf, ph + 40, codeLen);
  w64(buf, ph + 48, 0x1000);

  // Code bytes
  for (let i = 0; i < codeChunks.length; i++) {
    buf[codeOff + i] = codeChunks[i] as number;
  }

  // .symtab
  for (let i = 0; i < symMeta.length; i++) {
    const s = symMeta[i]!;
    const off = symtabOff + (i + 1) * 24;
    w32(buf, off + 0, nameOffsets[i] as number);
    buf[off + 4] = (1 << 4) | 2; // STB_GLOBAL | STT_FUNC
    buf[off + 5] = 0;
    w16(buf, off + 6, 1); // shndx = .text
    w64(buf, off + 8, s.vaddr);
    w64(buf, off + 16, s.size);
  }

  // .strtab
  for (let i = 0; i < strtabBytes.length; i++) {
    buf[strtabOff + i] = strtabBytes[i] as number;
  }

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
  w64(buf, sh2 + 56, 24); // sh_entsize

  // Section 3: .strtab
  const sh3 = shdrOff + 192;
  w32(buf, sh3 + 4, 3); // SHT_STRTAB
  w64(buf, sh3 + 24, strtabOff);
  w64(buf, sh3 + 32, strtabSize);

  return buf;
}

function withTempDir(fn: (dir: string) => void): void {
  const dir = mkdtempSync(join(tmpdir(), "zerolang-foreign-cov-"));
  try {
    fn(dir);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

test("foreign coverage map binds verification_subject_digest into map_digest and rejects drift", () => {
  const elf = buildSyntheticElf({
    machine: 62,
    symbols: [{ name: "sum_bytes", bytes: SUM_LEAF_X64 }],
  });

  const m1 = buildForeignSymbolCoverageMap(elf, {
    symbol: "sum_bytes",
    abi: "sysv",
    signature: "buf-len-to-u64",
    profile: "zerolang-leaf-v1",
  });
  assert.equal(m1.ok, true);
  if (!m1.ok) return;

  assert.equal(m1.map.verification_subject_digest, m1.subject.verification_subject_digest);
  assert.match(m1.map.verification_subject_digest ?? "", /^sha256:[0-9a-f]{64}$/);

  // Changing caller_stack_bytes or profile changes verification_subject_digest AND map_digest.
  const m2 = buildForeignSymbolCoverageMap(elf, {
    symbol: "sum_bytes",
    abi: "sysv",
    signature: "buf-len-to-u64",
    profile: "zerolang-func-v2",
  });
  assert.equal(m2.ok, true);
  if (!m2.ok) return;
  assert.notEqual(m1.map.verification_subject_digest, m2.map.verification_subject_digest);
  assert.notEqual(m1.map.map_digest, m2.map.map_digest);

  // Counters finalized against m1 fail closed when validated or merged against m2.
  const acc = new CoverageAccumulator(m1.map);
  acc.recordForeignLeafEntryGatedCoverage(
    { insns: [[0, 1]], edges: [], steps: 1, truncated: false, saturated: false },
    m1.resolvedSymbol.fileOffset,
  );
  acc.commitCase("test");
  const raw = acc.finalize({
    provenance: "direct",
    sliceOffset: m1.resolvedSymbol.fileOffset,
    sliceLength: m1.resolvedSymbol.size,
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
      backend: "guest-exec-foreign",
      whole_run_complete: false,
    },
    evaluatorKey: null,
  });

  assert.equal(raw.subject.verification_subject_digest, m1.subject.verification_subject_digest);
  assert.equal(raw.manifest.whole_run_complete, false);

  const text = serializeCovRawFile(raw);
  const okParse = parseCovRawJson(text, m1.map);
  assert.equal(okParse.ok, true);

  const badParse = parseCovRawJson(text, m2.map);
  assert.equal(badParse.ok, false);

  const badMerge = mergeCovRawFiles([raw], { map: m2.map });
  assert.equal(badMerge.ok, false);
  if (!badMerge.ok) assert.equal(badMerge.code, "cov-merge-incompatible");

  const summary = summarizeCoverage(m1.map, raw);
  assert.equal(summary.whole_run_complete, false);
  assert.equal(summary.whole_image_verified, false);
  assert.equal(summary.verification_subject_digest, m1.subject.verification_subject_digest);
});

test("entry-gated foreign coverage credits zero hits when symbol entry is not reached", () => {
  const elf = buildSyntheticElf({
    machine: 62,
    symbols: [{ name: "sum_bytes", bytes: SUM_LEAF_X64 }],
  });
  const built = buildForeignSymbolCoverageMap(elf, {
    symbol: "sum_bytes",
    abi: "sysv",
    signature: "buf-len-to-u64",
  });
  assert.equal(built.ok, true);
  if (!built.ok) return;

  const entryOff = built.resolvedSymbol.fileOffset;
  const interiorOff = entryOff + 2; // 48 85 f6 (test rsi, rsi)
  const outsideOff = entryOff + 0x400;

  // Case 1: interior + outside offsets hit, but entry NOT hit -> gated out!
  const accGated = new CoverageAccumulator(built.map);
  const entered1 = accGated.recordForeignElfEntryGatedCoverage({
    insns: [
      [interiorOff, 5],
      [outsideOff, 99],
    ],
    edges: [],
    steps: 104,
    truncated: false,
    saturated: false,
  });
  assert.equal(entered1, false);
  accGated.commitCase("test");
  const rawGated = accGated.finalize({
    provenance: "direct",
    sliceOffset: entryOff,
    sliceLength: built.resolvedSymbol.size,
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
      backend: "guest-exec-foreign-elf",
      whole_run_complete: false,
    },
    evaluatorKey: null,
  });
  assert.equal(rawGated.insns.length, 0);
  assert.equal(rawGated.entries.length, 0);

  // Case 2: entry IS hit -> symbol insns credited, outside offset still ignored!
  const accHit = new CoverageAccumulator(built.map);
  const entered2 = accHit.recordForeignElfEntryGatedCoverage({
    insns: [
      [entryOff, 1],
      [interiorOff, 1],
      [outsideOff, 99],
    ],
    edges: [[outsideOff, entryOff, 1]],
    steps: 101,
    truncated: false,
    saturated: false,
  });
  assert.equal(entered2, true);
  accHit.commitCase("test");
  const rawHit = accHit.finalize({
    provenance: "direct",
    sliceOffset: entryOff,
    sliceLength: built.resolvedSymbol.size,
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
      backend: "guest-exec-foreign-elf",
      whole_run_complete: false,
    },
    evaluatorKey: null,
  });
  assert.equal(rawHit.insns.length, 2);
  assert.equal(rawHit.entries.length, 1);
  assert.equal(rawHit.entries[0]!.test_entries, 1);
});

test("target-valid arm64 profile auto-selection and cross-arch profile/ABI refusal", () => {
  const armElf = buildSyntheticElf({
    machine: 183,
    symbols: [{ name: "add_one", bytes: ADD_ONE_ARM64 }],
  });

  // Omitting --profile selects target-valid `zerolang-leaf-arm64-v1`.
  const okArm = buildForeignSymbolCoverageMap(armElf, {
    symbol: "add_one",
    abi: "aapcs64",
    signature: "u64-to-u64",
  });
  assert.equal(okArm.ok, true);
  if (okArm.ok) {
    assert.equal(okArm.profile.id, "zerolang-leaf-arm64-v1");
    assert.equal(okArm.map.target, "linux-aarch64");
  }

  // Passing x86-64 profile on arm64 ELF fails closed.
  const badProf = buildForeignSymbolCoverageMap(armElf, {
    symbol: "add_one",
    abi: "aapcs64",
    signature: "u64-to-u64",
    profile: "zerolang-func-v2",
  });
  assert.equal(badProf.ok, false);
  if (!badProf.ok) {
    assert.equal(badProf.code, "cov-profile-mismatch");
    assert.equal(badProf.isUsage, true);
  }

  // Passing sysv ABI on arm64 ELF fails closed.
  const badAbi = buildForeignSymbolCoverageMap(armElf, {
    symbol: "add_one",
    abi: "sysv",
    signature: "u64-to-u64",
  });
  assert.equal(badAbi.ok, false);
  if (!badAbi.ok) {
    assert.equal(badAbi.code, "unsupported-foreign-abi");
  }
});

test("CLI: zero coverage --elf --symbol works on AArch64 ELF (arm64-emu) and enforces whole_run_complete=false", () => {
  withTempDir((dir) => {
    const elfPath = join(dir, "arm64_leaf.elf");
    const covDir = join(dir, "cov");
    writeFileSync(
      elfPath,
      buildSyntheticElf({
        machine: 183,
        symbols: [{ name: "branch_fn", bytes: BRANCH_ARM64 }],
      }),
    );

    // Whole ELF without --symbol must be refused (exit 2).
    const noSym = runCli(["coverage", "--elf", elfPath]);
    assert.equal(noSym.status, 2);

    // Omitting both --abi and --signature defaults cleanly without subject-digest-mismatch.
    const defaultAbiRun = runCli([
      "coverage",
      "--elf", elfPath,
      "--symbol", "branch_fn",
      "--stdin-hex", "01",
      "--format", "json",
    ]);
    assert.equal(defaultAbiRun.status, 0, defaultAbiRun.stderr + defaultAbiRun.stdout);
    const defaultAbiJson = JSON.parse(defaultAbiRun.stdout) as { ok: boolean; whole_run_complete: boolean };
    assert.equal(defaultAbiJson.ok, true);
    assert.equal(defaultAbiJson.whole_run_complete, false);

    // --run-elf with --u64-arg fails closed with exit 2.
    const badRunElfU64 = runCli([
      "coverage",
      "--elf", elfPath,
      "--symbol", "branch_fn",
      "--run-elf",
      "--u64-arg", "1",
    ]);
    assert.equal(badRunElfU64.status, 2);

    // Permanently forbidden syscall in --run-elf --allow-syscalls fails closed with exit 1.
    const badRunElfSc = runCli([
      "coverage",
      "--elf", elfPath,
      "--symbol", "branch_fn",
      "--run-elf",
      "--allow-syscalls", "execve",
    ]);
    assert.equal(badRunElfSc.status, 1);

    // Remap/reprotect syscalls and profiles that admit mremap/mmap/mprotect fail closed on --run-elf coverage.
    for (const badSpec of [
      "runtime-libc",
      "runtime-go",
      "elf-static",
      "read,write,mremap,exit_group",
      "read,write,mmap,exit_group",
      "read,write,mprotect,exit_group",
    ]) {
      const badRemap = runCli([
        "coverage",
        "--elf", elfPath,
        "--symbol", "branch_fn",
        "--run-elf",
        "--allow-syscalls", badSpec,
      ]);
      assert.equal(badRemap.status, 1, `expected refusal for --allow-syscalls ${badSpec}`);
      const badRemapJson = JSON.parse(badRemap.stdout) as { ok: boolean; code: string };
      assert.equal(badRemapJson.ok, false);
      assert.equal(badRemapJson.code, "cov-code-remap-disallowed");
    }

    // Two inputs hitting both branch arms of `branch_fn` (empty vs non-empty stdin).
    const run = runCli([
      "coverage",
      "--elf", elfPath,
      "--symbol", "branch_fn",
      "--abi", "aapcs64",
      "--signature", "buf-len-to-u64",
      "--stdin-hex", "",
      "--stdin-hex", "0102",
      "--coverage-dir", covDir,
      "--format", "json",
    ]);
    assert.equal(run.status, 0, run.stderr + run.stdout);
    const report = JSON.parse(run.stdout) as {
      ok: boolean;
      target: string;
      whole_run_complete: boolean;
      whole_image_verified: boolean;
      verification_subject_digest: string;
      elf_symbol: { symbol: string; abi_id: string; verification_subject_digest: string };
      summary: {
        instructions: { covered: number; total: number; pct_covered: number };
        branches: { covered: number; total: number; pct_covered: number };
        routines: { covered: number; total: number };
      };
    };
    assert.equal(report.ok, true);
    assert.equal(report.target, "linux-aarch64");
    assert.equal(report.whole_run_complete, false);
    assert.equal(report.whole_image_verified, false);
    assert.equal(report.verification_subject_digest, report.elf_symbol.verification_subject_digest);
    assert.equal(report.elf_symbol.symbol, "branch_fn");
    assert.equal(report.elf_symbol.abi_id, "aapcs64");
    assert.equal(report.summary.instructions.covered, report.summary.instructions.total);
    assert.equal(report.summary.branches.covered, 2);
    assert.equal(report.summary.branches.total, 2);
    assert.equal(report.summary.routines.covered, 1);

    // Verify covraw file on disk carries verification_subject_digest and whole_run_complete: false.
    const covFiles = readdirSync(covDir).filter((f) => f.endsWith(".covraw.json"));
    assert.equal(covFiles.length, 1);
    const rawJson = JSON.parse(readFileSync(join(covDir, covFiles[0]!), "utf8")) as {
      subject: { verification_subject_digest: string };
      manifest: { whole_run_complete: boolean };
    };
    assert.equal(rawJson.subject.verification_subject_digest, report.verification_subject_digest);
    assert.equal(rawJson.manifest.whole_run_complete, false);

    // Round-trip `zero coverage report --elf ... --symbol ... --counters <covDir>` succeeds.
    const rep = runCli([
      "coverage", "report",
      "--elf", elfPath,
      "--symbol", "branch_fn",
      "--abi", "aapcs64",
      "--signature", "buf-len-to-u64",
      "--counters", covDir,
      "--format", "json",
    ]);
    assert.equal(rep.status, 0, rep.stderr + rep.stdout);
    const repJson = JSON.parse(rep.stdout) as { ok: boolean; whole_run_complete: boolean; whole_image_verified: boolean };
    assert.equal(repJson.ok, true);
    assert.equal(repJson.whole_run_complete, false);
    assert.equal(repJson.whole_image_verified, false);

    // Reporting those counters with a different --profile fails closed (subject digest mismatch).
    const repDrift = runCli([
      "coverage", "report",
      "--elf", elfPath,
      "--symbol", "branch_fn",
      "--abi", "aapcs64",
      "--signature", "buf-len-to-u64",
      "--profile", "zerolang-func-arm64-v2",
      "--counters", covDir,
      "--format", "json",
    ]);
    assert.equal(repDrift.status, 1);
  });
});

test("CLI: zero coverage --elf --symbol works on x86-64 ELF and refuses unverified syscall symbols", () => {
  const guestPath = join(ROOT, "dist", "guest-exec");
  withTempDir((dir) => {
    const elfPath = join(dir, "x64_leaves.elf");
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

    // Unverified syscall symbol fails closed with exit 1 before any execution.
    const bad = runCli([
      "coverage",
      "--elf", elfPath,
      "--symbol", "bad_sys",
      "--abi", "sysv",
      "--signature", "buf-len-to-u64",
      "--allow-no-namespaces",
    ]);
    assert.equal(bad.status, 1);
    const badJson = JSON.parse(bad.stdout) as { ok: boolean; code: string };
    assert.equal(badJson.ok, false);
    assert.equal(badJson.code, "opcode-not-allowed");

    // Whitespace-padded, whitespace-only, comma-only, madvise/process_madvise, or numeric --allow-syscalls specs fail closed.
    for (const badSpec of [" elf-static ", "   ", ",,,", "read,elf-static", "madvise", "read,madvise,exit_group", "process_madvise", "9", "216"]) {
      const padded = runCli([
        "coverage",
        "--elf", elfPath,
        "--symbol", "sum_bytes",
        "--run-elf",
        "--allow-syscalls", badSpec,
        "--allow-no-namespaces",
      ]);
      assert.equal(padded.status, 1, `expected failure for --allow-syscalls=${JSON.stringify(badSpec)}`);
      assert.equal((JSON.parse(padded.stdout) as { code: string }).code, "cov-code-remap-disallowed");
    }

    // Native guest-exec --coverage also refuses madvise/mremap directly even outside the TS CLI.
    if (process.platform === "linux" && process.arch === "x64" && existsSync(guestPath)) {
      const directMadv = spawnSync(
        guestPath,
        ["--elf", elfPath, "--coverage", "--allow-syscalls", "madvise,exit_group", "--allow-no-namespaces"],
        { encoding: "utf8" },
      );
      assert.equal(directMadv.status, 1, directMadv.stdout + directMadv.stderr);
      assert.equal((JSON.parse(directMadv.stdout) as { error: string }).error, "cov-code-remap-disallowed");
    }

    // Omitting both --abi and --signature on a buffer-reading x86-64 symbol seeds buf-len-to-u64 cleanly.
    const defaultBufMap = buildForeignSymbolCoverageMap(
      buildSyntheticElf({ machine: 62, symbols: [{ name: "sum_bytes", bytes: SUM_LEAF_X64 }] }),
      { symbol: "sum_bytes" },
    );
    assert.equal(defaultBufMap.ok, true);

    if (process.platform === "linux" && process.arch === "x64" && existsSync(guestPath)) {
      const ok = runCli([
        "coverage",
        "--elf", elfPath,
        "--symbol", "sum_bytes",
        "--abi", "sysv",
        "--signature", "buf-len-to-u64",
        "--stdin-hex", "",
        "--stdin-hex", "010203",
        "--allow-no-namespaces",
        "--format", "json",
      ]);
      assert.equal(ok.status, 0, ok.stderr + ok.stdout);
      const report = JSON.parse(ok.stdout) as {
        ok: boolean;
        whole_run_complete: boolean;
        whole_image_verified: boolean;
        verification_subject_digest: string;
        summary: {
          instructions: { covered: number; total: number };
          branches: { covered: number; total: number };
        };
      };
      assert.equal(report.ok, true);
      assert.equal(report.whole_run_complete, false);
      assert.equal(report.whole_image_verified, false);
      assert.match(report.verification_subject_digest, /^sha256:[0-9a-f]{64}$/);
      assert.equal(report.summary.instructions.covered, report.summary.instructions.total);
      assert.equal(report.summary.branches.covered, report.summary.branches.total);
    }
  });
});
