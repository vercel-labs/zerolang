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

  const symtabOff = codeOff + ((codeLen + 0xfff) & ~0xfff);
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

test("security regression: --run-elf coverage refuses exec p_memsz > p_filesz zero-fill aliasing and ignores intra-page tail", () => {
  if (process.platform !== "linux" || process.arch !== "x64") return;
  const guestPath = join(ROOT, "dist", "guest-exec");
  if (!existsSync(guestPath)) return;

  withTempDir((dir: string) => {
    const w16 = (b: Uint8Array, o: number, v: number): void => {
      b[o] = v & 0xff;
      b[o + 1] = (v >>> 8) & 0xff;
    };
    const w32 = (b: Uint8Array, o: number, v: number): void => {
      b[o] = v & 0xff;
      b[o + 1] = (v >>> 8) & 0xff;
      b[o + 2] = (v >>> 16) & 0xff;
      b[o + 3] = (v >>> 24) & 0xff;
    };
    const w64 = (b: Uint8Array, o: number, v: number): void => {
      w32(b, o, v >>> 0);
      w32(b, o + 4, Math.floor(v / 0x100000000) >>> 0);
    };

    // 1. Crafted ELF with exec PT_LOAD 0 having p_memsz=0x3000 > p_filesz=0x1000 (zero-fill tail
    // at 0x401000..0x403000 aliasing file offset 0x2000), while verified symbol `target_leaf`
    // lives in PT_LOAD 1 at vaddr 0x500000 / file offset 0x2000. `_start` executes in 0x402000
    // and exits 0 without ever calling 0x500000.
    const bssElf = new Uint8Array(0x4000);
    bssElf[0] = 0x7f; bssElf[1] = 0x45; bssElf[2] = 0x4c; bssElf[3] = 0x46;
    bssElf[4] = 2; bssElf[5] = 1; bssElf[6] = 1;
    w16(bssElf, 16, 2); // ET_EXEC
    w16(bssElf, 18, 62); // EM_X86_64
    w32(bssElf, 20, 1);
    const startOff = 0x100;
    const startVa = 0x400000 + startOff;
    w64(bssElf, 24, startVa); // e_entry
    w64(bssElf, 32, 64); // e_phoff
    const shoff = 0x3800;
    w64(bssElf, 40, shoff); // e_shoff
    w16(bssElf, 52, 64);
    w16(bssElf, 54, 56);
    w16(bssElf, 56, 3); // 3 PT_LOADs
    w16(bssElf, 58, 64);
    w16(bssElf, 60, 4); // null, .text2, .symtab, .strtab
    w16(bssElf, 62, 3); // e_shstrndx

    const writePhdr = (idx: number, flags: number, off: number, va: number, fsz: number, msz: number): void => {
      const p = 64 + idx * 56;
      w32(bssElf, p + 0, 1); // PT_LOAD
      w32(bssElf, p + 4, flags);
      w64(bssElf, p + 8, off);
      w64(bssElf, p + 16, va);
      w64(bssElf, p + 24, va);
      w64(bssElf, p + 32, fsz);
      w64(bssElf, p + 40, msz);
      w64(bssElf, p + 48, 0x1000);
    };
    writePhdr(0, 5, 0x0, 0x400000, 0x1000, 0x3000); // PF_R|PF_X with 2-page zero-fill BSS tail!
    writePhdr(1, 5, 0x2000, 0x500000, 0x1000, 0x1000); // PF_R|PF_X holding verified `target_leaf`
    writePhdr(2, 6, 0x3000, 0x600000, 0x1000, 0x1000); // PF_R|PF_W scratch page

    // `_start` at 0x400100: mov eax, 231 (exit_group); xor edi, edi; syscall
    const startCode = [0xb8, 0xe7, 0x00, 0x00, 0x00, 0x31, 0xff, 0x0f, 0x05];
    for (let i = 0; i < startCode.length; i++) bssElf[startOff + i] = startCode[i]!;

    // Verified symbol `target_leaf` at file offset 0x2000 (vaddr 0x500000): xor eax, eax; ret
    bssElf[0x2000] = 0x31;
    bssElf[0x2001] = 0xc0;
    bssElf[0x2002] = 0xc3;

    // .strtab at 0x3200: "\0target_leaf\0"
    const strOff = 0x3200;
    const strData = "\0target_leaf\0";
    for (let i = 0; i < strData.length; i++) bssElf[strOff + i] = strData.charCodeAt(i);
    // .symtab at 0x3300 (entry 1 = target_leaf at 0x500000, size 3, STT_FUNC, shndx 1)
    const symOff = 0x3300;
    w32(bssElf, symOff + 24 + 0, 1);
    bssElf[symOff + 24 + 4] = (1 << 4) | 2;
    w16(bssElf, symOff + 24 + 6, 1);
    w64(bssElf, symOff + 24 + 8, 0x500000);
    w64(bssElf, symOff + 24 + 16, 3);

    // Section headers at shoff: 0=null, 1=.text2, 2=.symtab, 3=.strtab
    const s1 = shoff + 64;
    w32(bssElf, s1 + 4, 1); w64(bssElf, s1 + 8, 6); w64(bssElf, s1 + 16, 0x500000);
    w64(bssElf, s1 + 24, 0x2000); w64(bssElf, s1 + 32, 0x1000);
    const s2 = shoff + 128;
    w32(bssElf, s2 + 4, 2); w64(bssElf, s2 + 24, symOff); w64(bssElf, s2 + 32, 48);
    w32(bssElf, s2 + 40, 3); w64(bssElf, s2 + 56, 24);
    const s3 = shoff + 192;
    w32(bssElf, s3 + 4, 3); w64(bssElf, s3 + 24, strOff); w64(bssElf, s3 + 32, strData.length);

    const bssElfPath = join(dir, "exec-bss-alias.elf");
    writeFileSync(bssElfPath, bssElf);

    // Both CLI --run-elf coverage AND direct guest-exec --coverage MUST refuse fail-closed.
    const cliRes = runCli([
      "coverage",
      "--elf", bssElfPath,
      "--symbol", "target_leaf",
      "--run-elf",
      "--allow-no-namespaces",
      "--format", "json",
    ]);
    assert.equal(cliRes.status, 1, cliRes.stderr + cliRes.stdout);
    const cliJson = JSON.parse(cliRes.stdout) as { ok: boolean; code: string };
    assert.equal(cliJson.ok, false);
    assert.equal(cliJson.code, "cov-exec-bss-disallowed");

    const directRes = spawnSync(
      guestPath,
      ["--elf", bssElfPath, "--coverage", "--allow-no-namespaces", "--allow-syscalls", "exit_group"],
      { encoding: "utf8" },
    );
    assert.equal(directRes.status, 1, directRes.stderr + directRes.stdout);
    const directJson = JSON.parse(directRes.stdout) as { ok: boolean; error: string };
    assert.equal(directJson.ok, false);
    assert.equal(directJson.error, "cov-exec-bss-disallowed");

    // 2. Intra-page zero-fill padding test: PT_LOAD 0 has p_filesz == p_memsz == 0x200 (mapped
    // as a 4 KiB page with zero bytes at 0x400200..0x400fff). `_start` runs `add [rax], al`
    // (00 00) at 0x400200 (past p_filesz!) then hits SIGSEGV or exits — verify text_file_offset_of
    // NEVER translates any address >= p_vaddr + p_filesz (0 hits at file offsets >= 0x200).
    const padElf = new Uint8Array(0x2000);
    padElf[0] = 0x7f; padElf[1] = 0x45; padElf[2] = 0x4c; padElf[3] = 0x46;
    padElf[4] = 2; padElf[5] = 1; padElf[6] = 1;
    w16(padElf, 16, 2);
    w16(padElf, 18, 62);
    w32(padElf, 20, 1);
    w64(padElf, 24, 0x4001f0); // e_entry right before 0x400200
    w64(padElf, 32, 64);
    w16(padElf, 52, 64);
    w16(padElf, 54, 56);
    w16(padElf, 56, 2); // PT_LOAD 0 (RX, filesz=memsz=0x200) + PT_LOAD 1 (RW scratch at 0x600000)
    // PT_LOAD 0: vaddr=0x400000, off=0, filesz=0x200, memsz=0x200
    w32(padElf, 64 + 0, 1); w32(padElf, 64 + 4, 5);
    w64(padElf, 64 + 8, 0); w64(padElf, 64 + 16, 0x400000); w64(padElf, 64 + 24, 0x400000);
    w64(padElf, 64 + 32, 0x200); w64(padElf, 64 + 40, 0x200); w64(padElf, 64 + 48, 0x1000);
    // PT_LOAD 1: vaddr=0x600000, off=0x1000, filesz=0x1000, memsz=0x1000
    w32(padElf, 120 + 0, 1); w32(padElf, 120 + 4, 6);
    w64(padElf, 120 + 8, 0x1000); w64(padElf, 120 + 16, 0x600000); w64(padElf, 120 + 24, 0x600000);
    w64(padElf, 120 + 32, 0x1000); w64(padElf, 120 + 40, 0x1000); w64(padElf, 120 + 48, 0x1000);

    // At 0x4001f0: `mov eax, 0x600000` (b8 00 00 60 00) + 11 NOPs -> falls straight into 0x400200 (00 00...)!
    // Executes zero-fill bytes at 0x400200..0x400ffe until hitting the guard page at 0x401000.
    padElf[0x1f0] = 0xb8; padElf[0x1f1] = 0x00; padElf[0x1f2] = 0x00; padElf[0x1f3] = 0x60; padElf[0x1f4] = 0x00;
    for (let k = 0x1f5; k < 0x200; k++) padElf[k] = 0x90;

    const padElfPath = join(dir, "intra-page-tail.elf");
    writeFileSync(padElfPath, padElf);
    const padRes = spawnSync(
      guestPath,
      ["--elf", padElfPath, "--coverage", "--max-coverage-steps", "50", "--allow-no-namespaces", "--allow-syscalls", "exit_group"],
      { encoding: "utf8" },
    );
    const padJson = JSON.parse(padRes.stdout) as { coverage?: { insns: [number, number][] } };
    assert.ok(padJson.coverage, padRes.stdout);
    const tailHits = padJson.coverage.insns.filter(([off]) => off >= 0x200);
    assert.equal(tailHits.length, 0, "intra-page zero-fill past p_filesz must record 0 coverage hits");
  });
});

test("CLI: coverage --elf supports --max-leaf-bytes and --elf-calls with fail-closed bounds", () => {
  withTempDir((dir: string) => {
    // Build a minimal x86-64 ELF with a >4 KiB leaf symbol (`big_leaf`: 4200 NOPs + xor eax,eax; ret)
    // and verify buildForeignSymbolCoverageMap respects default cap vs --max-leaf-bytes, plus CLI usage bounds.
    const bigBytes: number[] = [];
    for (let i = 0; i < 4200; i++) bigBytes.push(0x90);
    bigBytes.push(0x31, 0xc0, 0xc3);
    const bigElf = buildSyntheticElf({
      machine: 62,
      symbols: [
        { name: "big_leaf", bytes: bigBytes },
        // caller_fn (14 bytes, padded to 16 by buildSyntheticElf): sub rsp, 8; call +7 (helper_zero at +16); add rsp, 8; ret
        { name: "caller_fn", bytes: [0x48, 0x83, 0xec, 0x08, 0xe8, 0x07, 0x00, 0x00, 0x00, 0x48, 0x83, 0xc4, 0x08, 0xc3] },
        { name: "helper_zero", bytes: [0x31, 0xc0, 0xc3] },
      ],
    });
    const bigPath = join(dir, "big.elf");
    writeFileSync(bigPath, bigElf);

    // Default cap (4096) refuses 4203-byte symbol with capacity-overflow.
    const defRes = buildForeignSymbolCoverageMap(bigElf, {
      symbol: "big_leaf",
      abi: "sysv",
      signature: "buf-len-to-u64",
      profile: "zerolang-func-v2",
    });
    assert.equal(defRes.ok, false);
    if (!defRes.ok) assert.equal(defRes.code, "capacity-overflow");

    // Raised maxLeafBytes=8192 verifies and maps cleanly.
    const raisedRes = buildForeignSymbolCoverageMap(bigElf, {
      symbol: "big_leaf",
      abi: "sysv",
      signature: "buf-len-to-u64",
      profile: "zerolang-func-v2",
      maxLeafBytes: 8192,
    });
    assert.equal(raisedRes.ok, true, raisedRes.ok ? "" : raisedRes.message);

    // --elf-calls auto resolves internal helper_zero callee cleanly.
    const callNoOpt = buildForeignSymbolCoverageMap(bigElf, {
      symbol: "caller_fn",
      abi: "sysv",
      signature: "buf-len-to-u64",
      profile: "zerolang-func-v2",
    });
    assert.equal(callNoOpt.ok, false);
    const callAuto = buildForeignSymbolCoverageMap(bigElf, {
      symbol: "caller_fn",
      abi: "sysv",
      signature: "buf-len-to-u64",
      profile: "zerolang-func-v2",
      elfCalls: "auto",
    });
    assert.equal(callAuto.ok, true, callAuto.ok ? "" : callAuto.message);

    // CLI rejects out-of-range --max-leaf-bytes, empty --elf-calls, and --elf-calls in isolated leaf mode with exit 2.
    assert.equal(runCli(["coverage", "--elf", bigPath, "--symbol", "big_leaf", "--max-leaf-bytes", "999999"]).status, 2);
    assert.equal(runCli(["coverage", "--elf", bigPath, "--symbol", "big_leaf", "--elf-calls", ""]).status, 2);
    assert.equal(
      runCli(["coverage", "--elf", bigPath, "--symbol", "caller_fn", "--elf-calls", "auto", "--stdin-hex", ""]).status,
      2,
    );

    // Live leaf collection with --max-leaf-bytes 8192 succeeds end-to-end on Linux x86-64.
    if (process.platform === "linux" && process.arch === "x64") {
      const liveBig = runCli([
        "coverage",
        "--elf", bigPath,
        "--symbol", "big_leaf",
        "--abi", "sysv",
        "--signature", "buf-len-to-u64",
        "--profile", "zerolang-func-v2",
        "--max-leaf-bytes", "8192",
        "--stdin-hex", "",
        "--allow-no-namespaces",
        "--format", "json",
      ]);
      assert.equal(liveBig.status, 0, liveBig.stderr + liveBig.stdout);
      const liveJson = JSON.parse(liveBig.stdout) as { ok: boolean; summary: { instructions: { covered: number; total: number } } };
      assert.equal(liveJson.ok, true);
      assert.equal(liveJson.summary.instructions.covered, liveJson.summary.instructions.total);
    }
  });
});
