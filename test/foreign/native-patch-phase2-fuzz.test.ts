/**
 * Phase 2 (PR 2.2) tests for the preregistered Differential Fuzz Gate (`zero native-patch-fuzz`),
 * counterexample shrinking, 100% CFG basic-block coverage enforcement, and strict 3-tier
 * assurance receipt enforcement (`safety-only` / `differential-tested` / `proved-equivalent`)
 * with evaluator-keyed HMAC-SHA256 verification.
 *
 * Runs under both Node 24 (`src/cli.ts`) and `scriptc --strict` (`ZERO_BIN=dist/zero`).
 */
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { existsSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";

import {
  NATIVE_PATCH_FUZZ_SCHEMA,
  NATIVE_PATCH_PROOF_SCHEMA,
  PREREGISTERED_DIFF_FUZZ_MIN_CASES,
  computeCodeSpliceSha256,
  computeFuzzEvidenceSha256,
  computeProofEvidenceSha256,
  sealEvidenceDigest,
} from "../../src/foreign/native-patch-evidence.ts";
import {
  bytesToHexLower,
  type NativePatchManifest,
} from "../../src/foreign/native-patch-manifest.ts";

const ZERO_BIN = process.env.ZERO_BIN;

function runCli(
  args: readonly string[],
  extraEnv?: Record<string, string>,
): { status: number | null; stdout: string; stderr: string } {
  const env = extraEnv !== undefined ? { ...process.env, ...extraEnv } : process.env;
  if (ZERO_BIN !== undefined && ZERO_BIN.length > 0) {
    const res = spawnSync(ZERO_BIN, args, { encoding: "utf8", env });
    return { status: res.status, stdout: res.stdout, stderr: res.stderr };
  }
  const res = spawnSync(process.execPath, ["src/cli.ts", ...args], { encoding: "utf8", env });
  return { status: res.status, stdout: res.stdout, stderr: res.stderr };
}

function fresh(): string {
  return mkdtempSync(join(tmpdir(), "zero-native-patch-p2-2-"));
}

function w16(buf: Uint8Array, off: number, val: number): void {
  buf[off] = val & 0xff;
  buf[off + 1] = (val >>> 8) & 0xff;
}

function w32(buf: Uint8Array, off: number, val: number): void {
  buf[off] = val & 0xff;
  buf[off + 1] = (val >>> 8) & 0xff;
  buf[off + 2] = (val >>> 16) & 0xff;
  buf[off + 3] = (val >>> 24) & 0xff;
}

function w64(buf: Uint8Array, off: number, val: number): void {
  const lo = val >>> 0;
  const hi = Math.floor(val / 4294967296) >>> 0;
  w32(buf, off, lo);
  w32(buf, off + 4, hi);
}

function buildPieElf(machine: 62 | 183, symbolName: string, codeBytes: readonly number[]): Uint8Array {
  const codeBaseVa = 0x1000;
  const codeFileOff = 0x1000;
  const codeLen = Math.max(codeBytes.length, 48);
  const symtabOff = codeFileOff + ((codeLen + 0xfff) & ~0xfff);

  const strtab: number[] = [0];
  const nameOff = strtab.length;
  for (let i = 0; i < symbolName.length; i++) strtab.push(symbolName.charCodeAt(i));
  strtab.push(0);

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

  const symtabSize = 2 * 24;
  const strtabOff = symtabOff + 64;
  const shstrOff = strtabOff + ((strtab.length + 15) & ~15);
  const shdrOff = shstrOff + ((shstrtab.length + 15) & ~15);
  const buf = new Uint8Array(shdrOff + 5 * 64);

  buf[0] = 0x7f; buf[1] = 0x45; buf[2] = 0x4c; buf[3] = 0x46;
  buf[4] = 2; buf[5] = 1; buf[6] = 1;
  w16(buf, 16, 3); w16(buf, 18, machine); w32(buf, 20, 1);
  w64(buf, 24, codeBaseVa); w64(buf, 32, 64); w64(buf, 40, shdrOff);
  w16(buf, 52, 64); w16(buf, 54, 56); w16(buf, 56, 2);
  w16(buf, 58, 64); w16(buf, 60, 5); w16(buf, 62, 4);

  w32(buf, 64 + 0, 1); w32(buf, 64 + 4, 5);
  w64(buf, 64 + 8, codeFileOff); w64(buf, 64 + 16, codeBaseVa); w64(buf, 64 + 24, codeBaseVa);
  w64(buf, 64 + 32, codeLen); w64(buf, 64 + 40, codeLen); w64(buf, 64 + 48, 0x1000);
  w32(buf, 120 + 0, 0x6474e551); w32(buf, 120 + 4, 6); w64(buf, 120 + 48, 0x10);

  for (let i = 0; i < codeBytes.length; i++) buf[codeFileOff + i] = codeBytes[i]!;

  const sOff = symtabOff + 24;
  w32(buf, sOff + 0, nameOff);
  buf[sOff + 4] = (1 << 4) | 2;
  w16(buf, sOff + 6, 1);
  w64(buf, sOff + 8, codeBaseVa);
  w64(buf, sOff + 16, codeBytes.length);

  for (let i = 0; i < strtab.length; i++) buf[strtabOff + i] = strtab[i]!;
  for (let i = 0; i < shstrtab.length; i++) buf[shstrOff + i] = shstrtab[i]!;

  const writeSh = (
    idx: number, name: number, type: number, flags: number,
    addr: number, off: number, size: number, link: number, info: number, align: number, entsize: number,
  ): void => {
    const p = shdrOff + idx * 64;
    w32(buf, p + 0, name); w32(buf, p + 4, type); w64(buf, p + 8, flags);
    w64(buf, p + 16, addr); w64(buf, p + 24, off); w64(buf, p + 32, size);
    w32(buf, p + 40, link); w32(buf, p + 44, info); w64(buf, p + 48, align); w64(buf, p + 56, entsize);
  };
  writeSh(1, shText, 1, 6, codeBaseVa, codeFileOff, codeLen, 0, 0, 16, 0);
  writeSh(2, shSym, 2, 0, 0, symtabOff, symtabSize, 3, 1, 8, 24);
  writeSh(3, shStr, 3, 0, 0, strtabOff, strtab.length, 0, 0, 1, 0);
  writeSh(4, shShstr, 3, 0, 0, shstrOff, shstrtab.length, 0, 0, 1, 0);
  return buf;
}

// x86-64: push rbp; mov rbp, rsp; lea rax, [rdi + rdi*2]; nop*16; pop rbp; ret (26 B)
const X64_MUL3_ORIG = [
  0x55, 0x48, 0x89, 0xe5,
  0x48, 0x8d, 0x04, 0x7f,
  0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90,
  0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90,
  0x5d, 0xc3,
];
// Equivalent: lea rax, [rdi + rdi*2]; ret
const X64_MUL3_GOOD = [0x48, 0x8d, 0x04, 0x7f, 0xc3];
// 1-bit bug: lea rax, [rdi + rdi*2 + 1]; ret
const X64_MUL3_BUG = [0x48, 0x8d, 0x44, 0x7f, 0x01, 0xc3];
// Conditional bug only for rdi >= 8:
//   lea rax, [rdi + rdi*2] (48 8d 04 7f)
//   cmp rdi, 8 (48 83 ff 08)
//   jb +3 (72 03)
//   xor eax, 1 (83 f0 01)
//   ret (c3)
const X64_MUL3_COND_BUG = [
  0x48, 0x8d, 0x04, 0x7f,
  0x48, 0x83, 0xff, 0x08,
  0x72, 0x03,
  0x83, 0xf0, 0x01,
  0xc3,
];
// Semantically identical but contains an unhit cold basic block (`cmp rdi, 0x13371337; je cold`):
//   0:  48 81 ff 37 13 37 13   cmp rdi, 0x13371337
//   7:  74 05                  je +5 (offset 14)
//   9:  48 8d 04 7f            lea rax, [rdi + rdi*2]
//   13: c3                     ret
//   14: 48 8d 04 7f            lea rax, [rdi + rdi*2]  <-- cold block never hit!
//   18: c3                     ret
const X64_MUL3_UNCOVERED_BLOCK = [
  0x48, 0x81, 0xff, 0x37, 0x13, 0x37, 0x13,
  0x74, 0x05,
  0x48, 0x8d, 0x04, 0x7f,
  0xc3,
  0x48, 0x8d, 0x04, 0x7f,
  0xc3,
];

// Buffer leaf (`buf-len-to-u64`): returns first byte or 0 if empty
//   test rsi, rsi (48 85 f6); jz +4 (74 04); movzx eax, byte ptr [rdi] (0f b6 07); ret (c3); xor eax, eax (31 c0); ret (c3)
const X64_BUF_ORIG = [0x48, 0x85, 0xf6, 0x74, 0x04, 0x0f, 0xb6, 0x07, 0xc3, 0x31, 0xc0, 0xc3, 0x90, 0x90, 0x90, 0x90];
const X64_BUF_GOOD = [0x48, 0x85, 0xf6, 0x74, 0x04, 0x0f, 0xb6, 0x07, 0xc3, 0x31, 0xc0, 0xc3];
// Buffer bug: xor eax, 1 on non-empty buffer (jz +7 skips 3+3+1 = 7 bytes)
const X64_BUF_BUG = [0x48, 0x85, 0xf6, 0x74, 0x07, 0x0f, 0xb6, 0x07, 0x83, 0xf0, 0x01, 0xc3, 0x31, 0xc0, 0xc3];

// AArch64 scalar leaf: add x0, x0, x0; add x0, x0, x0; ret (x * 4)
const ARM64_MUL4_ORIG = [0x00, 0x00, 0x00, 0x8b, 0x00, 0x00, 0x00, 0x8b, 0xc0, 0x03, 0x5f, 0xd6];
// Equivalent: lsl x0, x0, #2 (ubfm x0, x0, #62, #61 = 0xd37ef400); ret
const ARM64_MUL4_GOOD = [0x00, 0xf4, 0x7e, 0xd3, 0xc0, 0x03, 0x5f, 0xd6];

test("Phase 2.2: native-patch-fuzz enforces preregistered 1M floor, passes x86-64 scalar/buffer & AArch64 leaves with 100% block coverage", () => {
  const dir = fresh();
  try {
    const elfPath = join(dir, "mul3.elf");
    writeFileSync(elfPath, buildPieElf(62, "mul3", X64_MUL3_ORIG));

    const chk = runCli(["native-patch-check", "--elf", elfPath, "--symbol", "mul3", "--hex", bytesToHexLower(X64_MUL3_GOOD)]);
    assert.equal(chk.status, 0, chk.stdout + chk.stderr);
    const chkObj = JSON.parse(chk.stdout) as { proposed_manifest: NativePatchManifest };
    const manPath = join(dir, "mul3-manifest.json");
    writeFileSync(manPath, JSON.stringify(chkObj.proposed_manifest, null, 2));

    // 1. Missing --seed -> exit 2
    const rNoSeed = runCli(["native-patch-fuzz", "--elf", elfPath, "--manifest", manPath, "--cases", "64", "--allow-reduced-cases"]);
    assert.equal(rNoSeed.status, 2);

    // 2. --cases < 1,000,000 without --allow-reduced-cases -> refused with fuzz-below-preregistered-floor
    const rBelowFloor = runCli(["native-patch-fuzz", "--elf", elfPath, "--manifest", manPath, "--seed", "42", "--cases", "128"]);
    assert.equal(rBelowFloor.status, 1);
    assert.equal((JSON.parse(rBelowFloor.stdout) as { code: string }).code, "fuzz-below-preregistered-floor");

    // 3. Reduced-case lab run passes differential check + 100% CFG block coverage, stays unsealed
    const reducedEvPath = join(dir, "reduced-ev.json");
    const rReduced = runCli([
      "native-patch-fuzz", "--elf", elfPath, "--manifest", manPath,
      "--seed", "42", "--cases", "128", "--allow-reduced-cases", "--out", reducedEvPath,
    ]);
    assert.equal(rReduced.status, 0, rReduced.stdout + rReduced.stderr);
    const redObj = JSON.parse(rReduced.stdout) as {
      ok: boolean;
      code: string;
      gate_passed: boolean;
      preregistered_gate_met: boolean;
      cases_executed: number;
      mismatches: number;
      total_blocks: number;
      covered_blocks: number;
      block_coverage_pct: number;
      seal_hmac_sha256: string | null;
    };
    assert.equal(redObj.ok, true);
    assert.equal(redObj.code, "fuzz-reduced-passed");
    assert.equal(redObj.gate_passed, true);
    assert.equal(redObj.preregistered_gate_met, false);
    assert.equal(redObj.cases_executed, 128);
    assert.equal(redObj.mismatches, 0);
    assert.equal(redObj.covered_blocks, redObj.total_blocks);
    assert.equal(redObj.block_coverage_pct, 100);
    assert.equal(redObj.seal_hmac_sha256, null);
    assert.equal(existsSync(reducedEvPath), true);

    // 4. Buffer leaf (`buf-len-to-u64`) passes with 100% multi-block CFG coverage (empty + non-empty paths)
    const bufElfPath = join(dir, "buf.elf");
    writeFileSync(bufElfPath, buildPieElf(62, "first_byte", X64_BUF_ORIG));
    const bufChk = runCli([
      "native-patch-check", "--elf", bufElfPath, "--symbol", "first_byte",
      "--hex", bytesToHexLower(X64_BUF_GOOD),
      "--signature", "buf-len-to-u64",
      "--contract-justification", "first_byte takes (const uint8_t *buf, size_t len)",
    ]);
    assert.equal(bufChk.status, 0, bufChk.stdout + bufChk.stderr);
    const bufManPath = join(dir, "buf-manifest.json");
    writeFileSync(bufManPath, JSON.stringify((JSON.parse(bufChk.stdout) as { proposed_manifest: NativePatchManifest }).proposed_manifest));
    const rBufFuzz = runCli([
      "native-patch-fuzz", "--elf", bufElfPath, "--manifest", bufManPath,
      "--seed", "99", "--cases", "32", "--allow-reduced-cases",
    ]);
    assert.equal(rBufFuzz.status, 0, rBufFuzz.stdout + rBufFuzz.stderr);
    const bufFuzzObj = JSON.parse(rBufFuzz.stdout) as { total_blocks: number; covered_blocks: number; block_coverage_pct: number; mismatches: number };
    assert.ok(bufFuzzObj.total_blocks >= 2);
    assert.equal(bufFuzzObj.covered_blocks, bufFuzzObj.total_blocks);
    assert.equal(bufFuzzObj.block_coverage_pct, 100);
    assert.equal(bufFuzzObj.mismatches, 0);

    // 5. AArch64 leaf passes via built-in emulator with 100% block coverage
    const armElfPath = join(dir, "arm-mul4.elf");
    writeFileSync(armElfPath, buildPieElf(183, "mul4", ARM64_MUL4_ORIG));
    const armChk = runCli(["native-patch-check", "--elf", armElfPath, "--symbol", "mul4", "--hex", bytesToHexLower(ARM64_MUL4_GOOD)]);
    assert.equal(armChk.status, 0, armChk.stdout + armChk.stderr);
    const armManPath = join(dir, "arm-man.json");
    writeFileSync(armManPath, JSON.stringify((JSON.parse(armChk.stdout) as { proposed_manifest: NativePatchManifest }).proposed_manifest));
    const rArmFuzz = runCli([
      "native-patch-fuzz", "--elf", armElfPath, "--manifest", armManPath,
      "--seed", "7", "--cases", "64", "--allow-reduced-cases",
    ]);
    assert.equal(rArmFuzz.status, 0, rArmFuzz.stdout + rArmFuzz.stderr);
    const armFuzzObj = JSON.parse(rArmFuzz.stdout) as { ok: boolean; mismatches: number; block_coverage_pct: number };
    assert.equal(armFuzzObj.ok, true);
    assert.equal(armFuzzObj.mismatches, 0);
    assert.equal(armFuzzObj.block_coverage_pct, 100);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("Phase 2.2: 1-bit injected bug fails fuzz gate with minimized counterexample (scalar & buffer), and <100% block coverage fails closed", () => {
  const dir = fresh();
  try {
    const elfPath = join(dir, "mul3.elf");
    writeFileSync(elfPath, buildPieElf(62, "mul3", X64_MUL3_ORIG));

    // 1. Always-off-by-1 scalar bug -> fuzz-mismatch at rdi=0
    const bugChk = runCli(["native-patch-check", "--elf", elfPath, "--symbol", "mul3", "--hex", bytesToHexLower(X64_MUL3_BUG)]);
    assert.equal(bugChk.status, 0);
    const bugManPath = join(dir, "bug-man.json");
    writeFileSync(bugManPath, JSON.stringify((JSON.parse(bugChk.stdout) as { proposed_manifest: NativePatchManifest }).proposed_manifest));
    const rBug = runCli([
      "native-patch-fuzz", "--elf", elfPath, "--manifest", bugManPath,
      "--seed", "123", "--cases", "64", "--allow-reduced-cases",
    ]);
    assert.equal(rBug.status, 1);
    const bugObj = JSON.parse(rBug.stdout) as {
      ok: boolean;
      code: string;
      mismatches: number;
      counterexample: { input_regs: Record<string, string>; orig_result: string; new_result: string } | null;
    };
    assert.equal(bugObj.ok, false);
    assert.equal(bugObj.code, "fuzz-mismatch");
    assert.equal(bugObj.mismatches, 1);
    assert.equal(bugObj.counterexample?.orig_result, "0x0");
    assert.equal(bugObj.counterexample?.new_result, "0x1");

    // 2. Conditional bug (only for rdi >= 8) -> detected & shrunk
    const condChk = runCli([
      "native-patch-check", "--elf", elfPath, "--symbol", "mul3", "--hex", bytesToHexLower(X64_MUL3_COND_BUG),
      "--clobber-basis", "stb-global-sysv-c-abi", "--extra-clobbers", "rflags",
      "--clobber-justification", "test fixture branching replacement modifies rflags",
    ]);
    assert.equal(condChk.status, 0, condChk.stdout + condChk.stderr);
    const condManPath = join(dir, "cond-man.json");
    writeFileSync(condManPath, JSON.stringify((JSON.parse(condChk.stdout) as { proposed_manifest: NativePatchManifest }).proposed_manifest));
    const rCond = runCli([
      "native-patch-fuzz", "--elf", elfPath, "--manifest", condManPath,
      "--seed", "123", "--cases", "64", "--allow-reduced-cases",
    ]);
    assert.equal(rCond.status, 1);
    const condObj = JSON.parse(rCond.stdout) as {
      code: string;
      counterexample: { input_regs: Record<string, string>; orig_result: string; new_result: string } | null;
    };
    assert.equal(condObj.code, "fuzz-mismatch");
    assert.equal(condObj.counterexample?.input_regs.rdi, "0x8");

    // 3. Buffer bug -> detected & shrunk to 1-byte buffer
    const bufElfPath = join(dir, "buf.elf");
    writeFileSync(bufElfPath, buildPieElf(62, "first_byte", X64_BUF_ORIG));
    const bufBugChk = runCli([
      "native-patch-check", "--elf", bufElfPath, "--symbol", "first_byte",
      "--hex", bytesToHexLower(X64_BUF_BUG),
      "--signature", "buf-len-to-u64",
      "--contract-justification", "first_byte takes (const uint8_t *buf, size_t len)",
    ]);
    assert.equal(bufBugChk.status, 0);
    const bufBugMan = join(dir, "buf-bug-man.json");
    writeFileSync(bufBugMan, JSON.stringify((JSON.parse(bufBugChk.stdout) as { proposed_manifest: NativePatchManifest }).proposed_manifest));
    const rBufBug = runCli([
      "native-patch-fuzz", "--elf", bufElfPath, "--manifest", bufBugMan,
      "--seed", "77", "--cases", "32", "--allow-reduced-cases",
    ]);
    assert.equal(rBufBug.status, 1);
    const bufBugObj = JSON.parse(rBufBug.stdout) as { code: string; counterexample: { input_hex: string } | null };
    assert.equal(bufBugObj.code, "fuzz-mismatch");
    assert.equal(bufBugObj.counterexample?.input_hex.length, 2); // minimized to 1 byte!

    // 4. < 100% replacement basic-block coverage -> refused with fuzz-incomplete-block-coverage
    const covChk = runCli([
      "native-patch-check", "--elf", elfPath, "--symbol", "mul3", "--hex", bytesToHexLower(X64_MUL3_UNCOVERED_BLOCK),
      "--clobber-basis", "stb-global-sysv-c-abi", "--extra-clobbers", "rflags",
      "--clobber-justification", "test fixture branching replacement modifies rflags",
    ]);
    assert.equal(covChk.status, 0, covChk.stdout + covChk.stderr);
    const covManPath = join(dir, "cov-man.json");
    writeFileSync(covManPath, JSON.stringify((JSON.parse(covChk.stdout) as { proposed_manifest: NativePatchManifest }).proposed_manifest));
    const rUncov = runCli([
      "native-patch-fuzz", "--elf", elfPath, "--manifest", covManPath,
      "--seed", "55", "--cases", "64", "--allow-reduced-cases",
    ]);
    assert.equal(rUncov.status, 1);
    const uncovObj = JSON.parse(rUncov.stdout) as {
      code: string;
      mismatches: number;
      total_blocks: number;
      covered_blocks: number;
      block_coverage_pct: number;
      uncovered_block_offsets: number[];
    };
    assert.equal(uncovObj.code, "fuzz-incomplete-block-coverage");
    assert.equal(uncovObj.mismatches, 0);
    assert.ok(uncovObj.covered_blocks < uncovObj.total_blocks);
    assert.ok(uncovObj.block_coverage_pct < 100);
    assert.deepEqual(uncovObj.uncovered_block_offsets, [14]);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("Phase 2.2: strict 3-tier receipt enforcement (safety-only / differential-tested / proved-equivalent) with evaluator-keyed HMAC", () => {
  const dir = fresh();
  try {
    const keyPath = join(dir, "eval.key");
    const evalKey = "a".repeat(64);
    writeFileSync(keyPath, evalKey + "\n", { mode: 0o600 });
    const envWithKey = { ZEROLANG_KEY_FILE: keyPath };

    const elfPath = join(dir, "mul3.elf");
    writeFileSync(elfPath, buildPieElf(62, "mul3", X64_MUL3_ORIG));
    const chk = runCli(["native-patch-check", "--elf", elfPath, "--symbol", "mul3", "--hex", bytesToHexLower(X64_MUL3_GOOD)], envWithKey);
    assert.equal(chk.status, 0);
    const chkObj = JSON.parse(chk.stdout) as {
      proposed_manifest: NativePatchManifest;
      verification_subject_digest: string;
    };
    const baseMan = chkObj.proposed_manifest;
    const codeSplice = baseMan.splices.find((s) => s.kind === "code")!;
    const codeSpliceSha = computeCodeSpliceSha256(
      codeSplice.file_offset,
      codeSplice.vaddr,
      codeSplice.expected_hex,
      codeSplice.new_hex,
    );

    const noOut = join(dir, "no-out.elf");

    // Helper: create a sealed 1M-case fuzz evidence bound to baseMan
    const makeFuzzEvidence = (overrides?: Partial<Record<string, unknown>>, keyForSeal: string | null = evalKey) => {
      const ev = {
        schema: "zerolang-native-patch-fuzz-v1" as const,
        ok: true,
        code: "fuzz-gate-passed",
        message: "differential fuzz gate passed",
        gate_passed: true,
        preregistered_min_cases: PREREGISTERED_DIFF_FUZZ_MIN_CASES,
        preregistered_gate_met: true,
        target: baseMan.target,
        abi: baseMan.abi,
        arg_contract_kind: baseMan.arg_contract.kind,
        target_symbol: baseMan.target_symbol,
        target_vaddr: baseMan.target_vaddr,
        input_binary_sha256: baseMan.input_binary_sha256,
        expected_output_sha256: baseMan.expected_output_sha256,
        code_splice_sha256: codeSpliceSha,
        verification_subject_digest: chkObj.verification_subject_digest,
        seed: 0x5eed1234,
        cases_requested: PREREGISTERED_DIFF_FUZZ_MIN_CASES,
        cases_executed: PREREGISTERED_DIFF_FUZZ_MIN_CASES,
        mismatches: 0,
        total_blocks: 1,
        covered_blocks: 1,
        block_coverage_pct: 100,
        uncovered_block_offsets: [] as number[],
        counterexample: null,
        ...overrides,
      };
      const evSha = computeFuzzEvidenceSha256(ev);
      const seal = keyForSeal !== null ? sealEvidenceDigest(evSha, keyForSeal) : null;
      return { ...ev, evidence_sha256: evSha, seal_hmac_sha256: seal };
    };

    // 1. Manifest claiming "differential-tested" WITHOUT --fuzz-evidence -> refused
    const diffManPath = join(dir, "diff-man.json");
    writeFileSync(diffManPath, JSON.stringify({ ...baseMan, assurance_tier: "differential-tested" }));
    const rMissing = runCli(["native-patch-apply", "--elf", elfPath, "--manifest", diffManPath, "--out", noOut], envWithKey);
    assert.equal(rMissing.status, 1);
    assert.equal((JSON.parse(rMissing.stdout) as { code: string }).code, "assurance-evidence-required");
    assert.equal(existsSync(noOut), false);

    // 2. Forged HMAC key -> refused with fuzz-evidence-unsealed-or-forged
    const forgedEvPath = join(dir, "forged-ev.json");
    writeFileSync(forgedEvPath, JSON.stringify(makeFuzzEvidence({}, "b".repeat(64))));
    const rForged = runCli(["native-patch-apply", "--elf", elfPath, "--manifest", diffManPath, "--fuzz-evidence", forgedEvPath, "--out", noOut], envWithKey);
    assert.equal(rForged.status, 1);
    assert.equal((JSON.parse(rForged.stdout) as { code: string }).code, "fuzz-evidence-unsealed-or-forged");

    // 3. Reduced cases (< 1,000,000) -> refused with fuzz-evidence-below-preregistered-floor
    const lowCasesPath = join(dir, "low-cases-ev.json");
    writeFileSync(lowCasesPath, JSON.stringify(makeFuzzEvidence({ cases_executed: 128, preregistered_gate_met: false })));
    const rLowCases = runCli(["native-patch-apply", "--elf", elfPath, "--manifest", diffManPath, "--fuzz-evidence", lowCasesPath, "--out", noOut], envWithKey);
    assert.equal(rLowCases.status, 1);
    assert.equal((JSON.parse(rLowCases.stdout) as { code: string }).code, "fuzz-evidence-below-preregistered-floor");

    // 4. Incomplete coverage -> refused with fuzz-evidence-incomplete-coverage
    const lowCovPath = join(dir, "low-cov-ev.json");
    writeFileSync(lowCovPath, JSON.stringify(makeFuzzEvidence({ total_blocks: 2, covered_blocks: 1, block_coverage_pct: 50, uncovered_block_offsets: [14] })));
    const rLowCov = runCli(["native-patch-apply", "--elf", elfPath, "--manifest", diffManPath, "--fuzz-evidence", lowCovPath, "--out", noOut], envWithKey);
    assert.equal(rLowCov.status, 1);
    assert.equal((JSON.parse(rLowCov.stdout) as { code: string }).code, "fuzz-evidence-incomplete-coverage");

    // 5. Tampered digest -> refused with fuzz-evidence-digest-mismatch
    const tamperedEv = makeFuzzEvidence();
    tamperedEv.seed = 999; // modified after evidence_sha256 computed
    const tamperedPath = join(dir, "tampered-ev.json");
    writeFileSync(tamperedPath, JSON.stringify(tamperedEv));
    const rTampered = runCli(["native-patch-apply", "--elf", elfPath, "--manifest", diffManPath, "--fuzz-evidence", tamperedPath, "--out", noOut], envWithKey);
    assert.equal(rTampered.status, 1);
    assert.equal((JSON.parse(rTampered.stdout) as { code: string }).code, "fuzz-evidence-digest-mismatch");

    // 6. Mismatched binary binding & mismatched ABI/arg_contract_kind -> refused with fuzz-evidence-binding-mismatch
    const wrongBinPath = join(dir, "wrong-bin-ev.json");
    writeFileSync(wrongBinPath, JSON.stringify(makeFuzzEvidence({ input_binary_sha256: "sha256:" + "f".repeat(64) })));
    const rWrongBin = runCli(["native-patch-apply", "--elf", elfPath, "--manifest", diffManPath, "--fuzz-evidence", wrongBinPath, "--out", noOut], envWithKey);
    assert.equal(rWrongBin.status, 1);
    assert.equal((JSON.parse(rWrongBin.stdout) as { code: string }).code, "fuzz-evidence-binding-mismatch");

    const wrongAbiPath = join(dir, "wrong-abi-ev.json");
    writeFileSync(wrongAbiPath, JSON.stringify(makeFuzzEvidence({ abi: "go-internal" })));
    const rWrongAbi = runCli(["native-patch-apply", "--elf", elfPath, "--manifest", diffManPath, "--fuzz-evidence", wrongAbiPath, "--out", noOut], envWithKey);
    assert.equal(rWrongAbi.status, 1);
    assert.equal((JSON.parse(rWrongAbi.stdout) as { code: string }).code, "fuzz-evidence-binding-mismatch");

    const wrongContractPath = join(dir, "wrong-contract-ev.json");
    writeFileSync(wrongContractPath, JSON.stringify(makeFuzzEvidence({ arg_contract_kind: "bytes-slice-to-u64" })));
    const rWrongContract = runCli(["native-patch-apply", "--elf", elfPath, "--manifest", diffManPath, "--fuzz-evidence", wrongContractPath, "--out", noOut], envWithKey);
    assert.equal(rWrongContract.status, 1);
    assert.equal((JSON.parse(rWrongContract.stdout) as { code: string }).code, "fuzz-evidence-binding-mismatch");

    // 7. Valid bound evaluator-sealed 1M-case evidence -> receipt promoted to "differential-tested"!
    const goodFuzzPath = join(dir, "good-fuzz-ev.json");
    const goodOut = join(dir, "patched-diff.elf");
    const goodEv = makeFuzzEvidence();
    writeFileSync(goodFuzzPath, JSON.stringify(goodEv));
    const rDiffOk = runCli(["native-patch-apply", "--elf", elfPath, "--manifest", diffManPath, "--fuzz-evidence", goodFuzzPath, "--out", goodOut], envWithKey);
    assert.equal(rDiffOk.status, 0, rDiffOk.stdout + rDiffOk.stderr);
    const diffRes = JSON.parse(rDiffOk.stdout) as {
      receipt: {
        assurance_tier: string;
        fuzz_evidence_sha256: string | null;
        fuzz_summary: { cases_executed: number; mismatches: number; block_coverage_pct: number } | null;
      };
    };
    assert.equal(diffRes.receipt.assurance_tier, "differential-tested");
    assert.equal(diffRes.receipt.fuzz_evidence_sha256, goodEv.evidence_sha256);
    assert.equal(diffRes.receipt.fuzz_summary?.cases_executed, PREREGISTERED_DIFF_FUZZ_MIN_CASES);
    assert.equal(diffRes.receipt.fuzz_summary?.mismatches, 0);
    assert.equal(diffRes.receipt.fuzz_summary?.block_coverage_pct, 100);

    // 8. "safety-only" manifest rejecting unexpected --fuzz-evidence
    const safetyManPath = join(dir, "safety-man.json");
    writeFileSync(safetyManPath, JSON.stringify(baseMan));
    const rUnexp = runCli(["native-patch-apply", "--elf", elfPath, "--manifest", safetyManPath, "--fuzz-evidence", goodFuzzPath, "--out", noOut], envWithKey);
    assert.equal(rUnexp.status, 1);
    assert.equal((JSON.parse(rUnexp.stdout) as { code: string }).code, "unexpected-assurance-evidence");

    // 9. "proved-equivalent" manifest enforcement (missing -> refused, forged -> refused, valid sealed -> promoted!)
    const proofManPath = join(dir, "proof-man.json");
    writeFileSync(proofManPath, JSON.stringify({ ...baseMan, assurance_tier: "proved-equivalent" }));
    const rProofMissing = runCli(["native-patch-apply", "--elf", elfPath, "--manifest", proofManPath, "--out", noOut], envWithKey);
    assert.equal(rProofMissing.status, 1);
    assert.equal((JSON.parse(rProofMissing.stdout) as { code: string }).code, "assurance-evidence-required");

    const proofBase = {
      schema: "zerolang-native-patch-proof-v1" as const,
      ok: true,
      verdict: "proved" as const,
      solver: "z3-4.13.0",
      prover_version: "zerolang-prove-v1",
      target: baseMan.target,
      abi: baseMan.abi,
      arg_contract_kind: baseMan.arg_contract.kind,
      target_symbol: baseMan.target_symbol,
      target_vaddr: baseMan.target_vaddr,
      input_binary_sha256: baseMan.input_binary_sha256,
      expected_output_sha256: baseMan.expected_output_sha256,
      code_splice_sha256: codeSpliceSha,
      verification_subject_digest: chkObj.verification_subject_digest,
    };
    const proofSha = computeProofEvidenceSha256(proofBase);
    const forgedProofPath = join(dir, "forged-proof.json");
    writeFileSync(forgedProofPath, JSON.stringify({ ...proofBase, evidence_sha256: proofSha, seal_hmac_sha256: sealEvidenceDigest(proofSha, "c".repeat(64)) }));
    const rProofForged = runCli(["native-patch-apply", "--elf", elfPath, "--manifest", proofManPath, "--proof-evidence", forgedProofPath, "--out", noOut], envWithKey);
    assert.equal(rProofForged.status, 1);
    assert.equal((JSON.parse(rProofForged.stdout) as { code: string }).code, "proof-evidence-unsealed-or-forged");

    const goodProofPath = join(dir, "good-proof.json");
    const goodProofOut = join(dir, "patched-proof.elf");
    writeFileSync(goodProofPath, JSON.stringify({ ...proofBase, evidence_sha256: proofSha, seal_hmac_sha256: sealEvidenceDigest(proofSha, evalKey) }));
    const rProofOk = runCli(["native-patch-apply", "--elf", elfPath, "--manifest", proofManPath, "--proof-evidence", goodProofPath, "--out", goodProofOut], envWithKey);
    assert.equal(rProofOk.status, 0, rProofOk.stdout + rProofOk.stderr);
    const proofRes = JSON.parse(rProofOk.stdout) as {
      receipt: {
        assurance_tier: string;
        proof_evidence_sha256: string | null;
        proof_summary: { verdict: string; solver: string } | null;
      };
    };
    assert.equal(proofRes.receipt.assurance_tier, "proved-equivalent");
    assert.equal(proofRes.receipt.proof_evidence_sha256, proofSha);
    assert.equal(proofRes.receipt.proof_summary?.verdict, "proved");
    assert.equal(proofRes.receipt.proof_summary?.solver, "z3-4.13.0");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("Phase 2.2 security & review fixes: bytes-slice cap register (rdx), go-internal refusal/arm64 support, and late-hit block coverage past case 127", () => {
  const dir = fresh();
  try {
    // 1. bytes-slice-to-u64 capacity register (`rdx`): orig returns len (`mov rax, rsi; ret`),
    //    buggy new returns cap (`mov rax, rdx; ret`). Because fuzz populates full (ptr, len, cap)
    //    with cap >= len actively varied, this bug MUST be caught as fuzz-mismatch!
    const sliceOrig = [0x48, 0x89, 0xf0, 0x90, 0x90, 0x90, 0x90, 0xc3]; // mov rax, rsi; nop*4; ret
    const sliceBugNew = [0x48, 0x89, 0xd0, 0xc3]; // mov rax, rdx; ret (differs ONLY in cap register rdx!)
    const sliceElfPath = join(dir, "slice.elf");
    writeFileSync(sliceElfPath, buildPieElf(62, "slice_len", sliceOrig));
    const sliceChk = runCli([
      "native-patch-check", "--elf", sliceElfPath, "--symbol", "slice_len",
      "--hex", bytesToHexLower(sliceBugNew),
      "--signature", "bytes-slice-to-u64",
      "--contract-justification", "slice_len takes (ptr, len, cap) slice triple",
    ]);
    assert.equal(sliceChk.status, 0, sliceChk.stdout + sliceChk.stderr);
    const sliceManPath = join(dir, "slice-man.json");
    writeFileSync(sliceManPath, JSON.stringify((JSON.parse(sliceChk.stdout) as { proposed_manifest: NativePatchManifest }).proposed_manifest));

    const rSliceBug = runCli([
      "native-patch-fuzz", "--elf", sliceElfPath, "--manifest", sliceManPath,
      "--seed", "42", "--cases", "32", "--allow-reduced-cases",
    ]);
    assert.equal(rSliceBug.status, 1);
    const sliceBugObj = JSON.parse(rSliceBug.stdout) as {
      code: string;
      abi: string;
      arg_contract_kind: string;
      counterexample: { orig_result: string; new_result: string; input_regs: Record<string, string> } | null;
    };
    assert.equal(sliceBugObj.code, "fuzz-mismatch");
    assert.equal(sliceBugObj.abi, "sysv");
    assert.equal(sliceBugObj.arg_contract_kind, "bytes-slice-to-u64");
    assert.notEqual(sliceBugObj.counterexample?.orig_result, sliceBugObj.counterexample?.new_result);

    // 2. x86-64 `go-internal` requires `rbx` (unsupported by guest-exec) -> MUST fail closed
    //    with fuzz-unsupported-convention instead of leaving rax/rbx zeroed!
    const goX64Orig = [0x48, 0x89, 0xc0, 0x90, 0x90, 0x90, 0xc3]; // mov rax, rax; ret
    const goX64Elf = join(dir, "go-x64.elf");
    writeFileSync(goX64Elf, buildPieElf(62, "go_x64_fn", goX64Orig));
    const goX64Chk = runCli([
      "native-patch-check", "--elf", goX64Elf, "--symbol", "go_x64_fn",
      "--abi", "go-internal", "--hex", "4889c0c3",
    ]);
    assert.equal(goX64Chk.status, 0, goX64Chk.stdout + goX64Chk.stderr);
    const goX64Man = join(dir, "go-x64-man.json");
    writeFileSync(goX64Man, JSON.stringify((JSON.parse(goX64Chk.stdout) as { proposed_manifest: NativePatchManifest }).proposed_manifest));
    const rGoX64 = runCli([
      "native-patch-fuzz", "--elf", goX64Elf, "--manifest", goX64Man,
      "--seed", "1", "--cases", "32", "--allow-reduced-cases",
    ]);
    assert.equal(rGoX64.status, 1);
    assert.equal((JSON.parse(rGoX64.stdout) as { code: string }).code, "fuzz-unsupported-convention");

    // 3. AArch64 `go-internal` (all x0..x7 supported!) catches bug differing ONLY in x5 (`add x0, x0, x5`)
    const goArmOrig = [0x00, 0x00, 0x00, 0x8b, 0x1f, 0x20, 0x03, 0xd5, 0xc0, 0x03, 0x5f, 0xd6]; // add x0, x0, x0; nop; ret
    const goArmBug = [0x00, 0x00, 0x05, 0x8b, 0xc0, 0x03, 0x5f, 0xd6]; // add x0, x0, x5; ret
    const goArmElf = join(dir, "go-arm.elf");
    writeFileSync(goArmElf, buildPieElf(183, "go_arm_fn", goArmOrig));
    const goArmChk = runCli([
      "native-patch-check", "--elf", goArmElf, "--symbol", "go_arm_fn",
      "--abi", "go-internal", "--hex", bytesToHexLower(goArmBug),
    ]);
    assert.equal(goArmChk.status, 0, goArmChk.stdout + goArmChk.stderr);
    const goArmMan = join(dir, "go-arm-man.json");
    writeFileSync(goArmMan, JSON.stringify((JSON.parse(goArmChk.stdout) as { proposed_manifest: NativePatchManifest }).proposed_manifest));
    const rGoArm = runCli([
      "native-patch-fuzz", "--elf", goArmElf, "--manifest", goArmMan,
      "--seed", "7", "--cases", "16", "--allow-reduced-cases",
    ]);
    assert.equal(rGoArm.status, 1);
    assert.equal((JSON.parse(rGoArm.stdout) as { code: string }).code, "fuzz-mismatch");

    // 4. r5105450897: block first reached after case 127 MUST still be counted toward 100% coverage!
    //    For seed=1, bucket=0/1/2 generates `edi & 0x3f === 0x2a` with probability 1/64; we verify a
    //    rare condition `(rdi & 0xff) === 0xa5 && (rsi & 1) === 1` (never hit in boundary cases 0..23)
    //    gets covered across 1,024 cases even when first hit well past case 127!
    //    0:  89 f8             mov eax, edi
    //    2:  25 ff 00 00 00    and eax, 0xff
    //    7:  3d a5 00 00 00    cmp eax, 0xa5
    //    12: 74 05             je +5 (offset 19)
    //    14: 48 8d 04 7f       lea rax, [rdi + rdi*2]
    //    18: c3                ret
    //    19: 48 8d 04 7f       lea rax, [rdi + rdi*2]  <-- rare block hit after case 127!
    //    23: c3                ret
    const lateHitRepl = [
      0x89, 0xf8,
      0x25, 0xff, 0x00, 0x00, 0x00,
      0x3d, 0xa5, 0x00, 0x00, 0x00,
      0x74, 0x05,
      0x48, 0x8d, 0x04, 0x7f,
      0xc3,
      0x48, 0x8d, 0x04, 0x7f,
      0xc3,
    ];
    const lateElf = join(dir, "late-cov.elf");
    writeFileSync(lateElf, buildPieElf(62, "mul3_late", X64_MUL3_ORIG));
    const lateChk = runCli([
      "native-patch-check", "--elf", lateElf, "--symbol", "mul3_late", "--hex", bytesToHexLower(lateHitRepl),
      "--clobber-basis", "stb-global-sysv-c-abi", "--extra-clobbers", "rflags",
      "--clobber-justification", "test fixture branching replacement modifies rflags",
    ]);
    assert.equal(lateChk.status, 0, lateChk.stdout + lateChk.stderr);
    const lateMan = join(dir, "late-man.json");
    writeFileSync(lateMan, JSON.stringify((JSON.parse(lateChk.stdout) as { proposed_manifest: NativePatchManifest }).proposed_manifest));
    const rLate = runCli([
      "native-patch-fuzz", "--elf", lateElf, "--manifest", lateMan,
      "--seed", "1", "--cases", "1024", "--allow-reduced-cases",
    ]);
    assert.equal(rLate.status, 0, rLate.stdout + rLate.stderr);
    const lateObj = JSON.parse(rLate.stdout) as { total_blocks: number; covered_blocks: number; block_coverage_pct: number };
    assert.equal(lateObj.total_blocks, 3);
    assert.equal(lateObj.covered_blocks, 3);
    assert.equal(lateObj.block_coverage_pct, 100);

    // 5. Security Review on eaa9f09: outcome kind (return vs exit), exit code, and stdout/stderr
    //    MUST match byte-for-byte between orig and new on every input!
    // 5a. Original exits on invalid input (rdi === 0 -> exit_group(0) / exit_group(1)); replacement
    //     drops the exit and returns normally -> MUST FAIL with fuzz-mismatch!
    for (const exitCode of [0, 1]) {
      // test rdi, rdi (48 85 ff); jnz +12 (75 0c);
      // mov eax, 231 (b8 e7 00 00 00); mov edi, exitCode (bf <code> 00 00 00); syscall (0f 05);
      // lea rax, [rdi + rdi*2] (48 8d 04 7f); ret (c3)
      const origExitBytes = [
        0x48, 0x85, 0xff,
        0x75, 0x0c,
        0xb8, 0xe7, 0x00, 0x00, 0x00,
        0xbf, exitCode, 0x00, 0x00, 0x00,
        0x0f, 0x05,
        0x48, 0x8d, 0x04, 0x7f,
        0xc3,
      ];
      const exElf = join(dir, `exit-${String(exitCode)}.elf`);
      writeFileSync(exElf, buildPieElf(62, "abort_fn", origExitBytes));
      const exChk = runCli([
        "native-patch-check", "--elf", exElf, "--symbol", "abort_fn", "--hex", bytesToHexLower(X64_MUL3_GOOD),
        "--clobber-basis", "stb-global-sysv-c-abi", "--extra-clobbers", "rax",
        "--clobber-justification", "test fixture syscall orig is undecodable",
      ]);
      assert.equal(exChk.status, 0, exChk.stdout + exChk.stderr);
      const exMan = join(dir, `exit-${String(exitCode)}.json`);
      writeFileSync(exMan, JSON.stringify((JSON.parse(exChk.stdout) as { proposed_manifest: NativePatchManifest }).proposed_manifest));
      const rEx = runCli([
        "native-patch-fuzz", "--elf", exElf, "--manifest", exMan,
        "--seed", "7", "--cases", "64", "--allow-reduced-cases",
      ]);
      assert.equal(rEx.status, 1, `expected exit_group(${String(exitCode)}) vs return to fail fuzz gate`);
      const exObj = JSON.parse(rEx.stdout) as {
        ok: boolean;
        code: string;
        gate_passed: boolean;
        seal_hmac_sha256: string | null;
        counterexample: { orig_status: string; new_status: string; input_regs: Record<string, string> } | null;
      };
      assert.equal(exObj.ok, false);
      assert.equal(exObj.code, "fuzz-mismatch");
      assert.equal(exObj.gate_passed, false);
      assert.equal(exObj.seal_hmac_sha256, null);
      assert.equal(exObj.counterexample?.orig_status, `exited:${String(exitCode)}`);
      assert.equal(exObj.counterexample?.new_status, "returned");
      assert.equal(exObj.counterexample?.input_regs.rdi, "0x0");
    }

    // 5b. Original writes an audit byte ('!' = 0x21) to stdout (fd=1) or stderr (fd=2) and returns 0;
    //     replacement drops the write and returns 0 -> MUST FAIL with fuzz-mismatch!
    for (const fd of [1, 2]) {
      // push 0x21 (6a 21); mov eax, 1 (b8 01 00 00 00); mov edi, fd (bf <fd> 00 00 00);
      // mov rsi, rsp (48 89 e6); mov edx, 1 (ba 01 00 00 00); syscall (0f 05);
      // pop rcx (59); xor eax, eax (31 c0); ret (c3)
      const origWriteBytes = [
        0x6a, 0x21,
        0xb8, 0x01, 0x00, 0x00, 0x00,
        0xbf, fd, 0x00, 0x00, 0x00,
        0x48, 0x89, 0xe6,
        0xba, 0x01, 0x00, 0x00, 0x00,
        0x0f, 0x05,
        0x59,
        0x31, 0xc0,
        0xc3,
      ];
      const replZero = [0x31, 0xc0, 0xc3]; // xor eax, eax; ret (drops write, same return value 0!)
      const wrElf = join(dir, `write-fd${String(fd)}.elf`);
      writeFileSync(wrElf, buildPieElf(62, "audit_fn", origWriteBytes));
      const wrChk = runCli([
        "native-patch-check", "--elf", wrElf, "--symbol", "audit_fn", "--hex", bytesToHexLower(replZero),
        "--clobber-basis", "stb-global-sysv-c-abi", "--extra-clobbers", "rax,rflags",
        "--clobber-justification", "test fixture syscall orig is undecodable",
      ]);
      assert.equal(wrChk.status, 0, wrChk.stdout + wrChk.stderr);
      const wrMan = join(dir, `write-fd${String(fd)}.json`);
      writeFileSync(wrMan, JSON.stringify((JSON.parse(wrChk.stdout) as { proposed_manifest: NativePatchManifest }).proposed_manifest));
      const rWr = runCli([
        "native-patch-fuzz", "--elf", wrElf, "--manifest", wrMan,
        "--seed", "9", "--cases", "64", "--allow-reduced-cases",
      ]);
      assert.equal(rWr.status, 1, `expected dropped write(fd=${String(fd)}) to fail fuzz gate`);
      const wrObj = JSON.parse(rWr.stdout) as {
        ok: boolean;
        code: string;
        gate_passed: boolean;
        seal_hmac_sha256: string | null;
        counterexample: { orig_status: string; new_status: string } | null;
      };
      assert.equal(wrObj.ok, false);
      assert.equal(wrObj.code, "fuzz-mismatch");
      assert.equal(wrObj.gate_passed, false);
      assert.equal(wrObj.seal_hmac_sha256, null);
      const expectedStream = fd === 1 ? "stdout=21" : "stderr=21";
      assert.ok(
        wrObj.counterexample?.orig_status.includes(expectedStream),
        `expected ${expectedStream} in orig_status=${String(wrObj.counterexample?.orig_status)}`,
      );
      assert.equal(wrObj.counterexample?.new_status, "returned");
    }

    // 6. Agent Review r5112073114: manifest with `clobber_assumption` produces IDENTICAL
    //    `verification_subject_digest` in check, fuzz, and apply, so passing sealed fuzz evidence
    //    promotes apply to `differential-tested` (NOT `fuzz-evidence-binding-mismatch`)!
    const keyPath = join(dir, "eval-r511.key");
    const evalKey = "b".repeat(64);
    writeFileSync(keyPath, evalKey + "\n", { mode: 0o600 });
    const envWithKey = { ZEROLANG_KEY_FILE: keyPath };

    const lateCheckObj = JSON.parse(lateChk.stdout) as {
      proposed_manifest: NativePatchManifest;
      verification_subject_digest: string;
    };
    const lateFuzzObj = JSON.parse(rLate.stdout) as {
      verification_subject_digest: string;
      code_splice_sha256: string;
      total_blocks: number;
      covered_blocks: number;
      block_coverage_pct: number;
    };
    assert.equal(
      lateFuzzObj.verification_subject_digest,
      lateCheckObj.verification_subject_digest,
      "fuzz verification_subject_digest must match check/apply when clobber_assumption is present",
    );
    const sealedLatePayload = {
      ok: true,
      code: "ok",
      gate_passed: true,
      preregistered_min_cases: PREREGISTERED_DIFF_FUZZ_MIN_CASES,
      preregistered_gate_met: true,
      target: "linux-x86_64" as const,
      abi: lateCheckObj.proposed_manifest.abi,
      arg_contract_kind: lateCheckObj.proposed_manifest.arg_contract.kind,
      target_symbol: "mul3_late",
      target_vaddr: lateCheckObj.proposed_manifest.target_vaddr,
      input_binary_sha256: lateCheckObj.proposed_manifest.input_binary_sha256,
      expected_output_sha256: lateCheckObj.proposed_manifest.expected_output_sha256,
      code_splice_sha256: lateFuzzObj.code_splice_sha256,
      verification_subject_digest: lateFuzzObj.verification_subject_digest,
      seed: 1,
      cases_requested: PREREGISTERED_DIFF_FUZZ_MIN_CASES,
      cases_executed: PREREGISTERED_DIFF_FUZZ_MIN_CASES,
      mismatches: 0,
      total_blocks: lateFuzzObj.total_blocks,
      covered_blocks: lateFuzzObj.covered_blocks,
      block_coverage_pct: lateFuzzObj.block_coverage_pct,
      uncovered_block_offsets: [] as number[],
    };
    const lateEvSha = computeFuzzEvidenceSha256(sealedLatePayload);
    const lateEvDoc = {
      schema: NATIVE_PATCH_FUZZ_SCHEMA,
      ...sealedLatePayload,
      message: "ok",
      counterexample: null,
      evidence_sha256: lateEvSha,
      seal_hmac_sha256: sealEvidenceDigest(lateEvSha, evalKey),
    };
    const lateDiffMan = join(dir, "late-diff-man.json");
    writeFileSync(lateDiffMan, JSON.stringify({
      ...lateCheckObj.proposed_manifest,
      assurance_tier: "differential-tested",
    }, null, 2));
    const lateEvPath = join(dir, "late-ev.json");
    const lateOut = join(dir, "late-out.elf");
    writeFileSync(lateEvPath, JSON.stringify(lateEvDoc, null, 2));
    const rLateApply = runCli(
      ["native-patch-apply", "--elf", lateElf, "--manifest", lateDiffMan, "--out", lateOut, "--fuzz-evidence", lateEvPath],
      envWithKey,
    );
    assert.equal(rLateApply.status, 0, rLateApply.stdout + rLateApply.stderr);
    const lateApplyObj = JSON.parse(rLateApply.stdout) as { receipt: { assurance_tier: string } };
    assert.equal(lateApplyObj.receipt.assurance_tier, "differential-tested");

    // 7. Agent Review r5112220103: x86-64 case counts congruent to 1 mod 64 (cases=1, cases=65)
    //    must use the single-call path (`result` instead of `calls[]`) and pass cleanly!
    const mul3Elf = join(dir, "mul3-mod64.elf");
    writeFileSync(mul3Elf, buildPieElf(62, "mul3_m64", X64_MUL3_ORIG));
    const mul3Chk = runCli(["native-patch-check", "--elf", mul3Elf, "--symbol", "mul3_m64", "--hex", bytesToHexLower(X64_MUL3_GOOD)]);
    assert.equal(mul3Chk.status, 0, mul3Chk.stdout + mul3Chk.stderr);
    const mul3Man = join(dir, "mul3-mod64.json");
    writeFileSync(mul3Man, JSON.stringify((JSON.parse(mul3Chk.stdout) as { proposed_manifest: NativePatchManifest }).proposed_manifest));
    for (const c of [1, 65]) {
      const rMod1 = runCli([
        "native-patch-fuzz", "--elf", mul3Elf, "--manifest", mul3Man,
        "--seed", "42", "--cases", String(c), "--allow-reduced-cases",
      ]);
      assert.equal(rMod1.status, 0, `cases=${String(c)} failed: ${rMod1.stdout}${rMod1.stderr}`);
      const m1Obj = JSON.parse(rMod1.stdout) as { ok: boolean; cases_executed: number; mismatches: number };
      assert.equal(m1Obj.ok, true);
      assert.equal(m1Obj.cases_executed, c);
      assert.equal(m1Obj.mismatches, 0);
    }

    // 8. Security Review on ab9bcc9: struct-bound manifests MUST fail closed for differential
    //    fuzzing & `differential-tested` apply (never allowing a constant-zero replacement of a
    //    null-tolerant struct-reading function to earn differential-tested without valid struct inputs).
    //    orig: test rdi, rdi (48 85 ff); jz +4 (74 04); mov rax, [rdi] (48 8b 07); ret (c3);
    //          xor eax, eax (31 c0); ret (c3)
    const nullTolerantStructOrig = [
      0x48, 0x85, 0xff,
      0x74, 0x04,
      0x48, 0x8b, 0x07,
      0xc3,
      0x31, 0xc0,
      0xc3,
    ];
    const constZeroRepl = [0x31, 0xc0, 0xc3]; // xor eax, eax; ret (ignores non-null struct!)
    const sbElf = join(dir, "struct-null-tol.elf");
    const sbBoundsFile = join(dir, "struct-bounds.json");
    writeFileSync(sbElf, buildPieElf(62, "read_struct_or_zero", nullTolerantStructOrig));
    writeFileSync(sbBoundsFile, JSON.stringify({
      params: [{ reg: "rdi", size: 8, access: "read", align: 8 }],
      justification: "rdi points to readable 8-byte struct when non-null",
    }));

    const sbChk = runCli([
      "native-patch-check", "--elf", sbElf, "--symbol", "read_struct_or_zero",
      "--hex", bytesToHexLower(constZeroRepl),
      "--struct-bounds", sbBoundsFile,
    ]);
    assert.equal(sbChk.status, 0, sbChk.stdout + sbChk.stderr);
    const sbChkObj = JSON.parse(sbChk.stdout) as {
      proposed_manifest: NativePatchManifest;
      verification_subject_digest: string;
    };
    const sbMan = join(dir, "struct-man.json");
    writeFileSync(sbMan, JSON.stringify(sbChkObj.proposed_manifest, null, 2));

    // 8a. native-patch-fuzz MUST refuse struct_bounds with fuzz-unsupported-convention!
    const rSbFuzz = runCli([
      "native-patch-fuzz", "--elf", sbElf, "--manifest", sbMan,
      "--seed", "1", "--cases", "64", "--allow-reduced-cases",
    ]);
    assert.equal(rSbFuzz.status, 1);
    const sbFuzzObj = JSON.parse(rSbFuzz.stdout) as {
      ok: boolean;
      code: string;
      gate_passed: boolean;
      seal_hmac_sha256: string | null;
      verification_subject_digest: string;
    };
    assert.equal(sbFuzzObj.ok, false);
    assert.equal(sbFuzzObj.code, "fuzz-unsupported-convention");
    assert.equal(sbFuzzObj.gate_passed, false);
    assert.equal(sbFuzzObj.seal_hmac_sha256, null);
    assert.equal(sbFuzzObj.verification_subject_digest, sbChkObj.verification_subject_digest);

    // 8b. Defense in depth: native-patch-apply MUST ALSO refuse `differential-tested` for
    //     a struct_bounds manifest even if presented with a validly sealed fuzz evidence file!
    const sbCodeSplice = sbChkObj.proposed_manifest.splices.find((s) => s.kind === "code")!;
    const sbCodeSpliceSha = computeCodeSpliceSha256(
      sbCodeSplice.file_offset,
      sbCodeSplice.vaddr,
      sbCodeSplice.expected_hex,
      sbCodeSplice.new_hex,
    );
    const forgedSbPayload = {
      ok: true,
      code: "ok",
      gate_passed: true,
      preregistered_min_cases: PREREGISTERED_DIFF_FUZZ_MIN_CASES,
      preregistered_gate_met: true,
      target: "linux-x86_64" as const,
      abi: sbChkObj.proposed_manifest.abi,
      arg_contract_kind: sbChkObj.proposed_manifest.arg_contract.kind,
      target_symbol: "read_struct_or_zero",
      target_vaddr: sbChkObj.proposed_manifest.target_vaddr,
      input_binary_sha256: sbChkObj.proposed_manifest.input_binary_sha256,
      expected_output_sha256: sbChkObj.proposed_manifest.expected_output_sha256,
      code_splice_sha256: sbCodeSpliceSha,
      verification_subject_digest: sbChkObj.verification_subject_digest,
      seed: 1,
      cases_requested: PREREGISTERED_DIFF_FUZZ_MIN_CASES,
      cases_executed: PREREGISTERED_DIFF_FUZZ_MIN_CASES,
      mismatches: 0,
      total_blocks: 1,
      covered_blocks: 1,
      block_coverage_pct: 100,
      uncovered_block_offsets: [] as number[],
    };
    const forgedSbSha = computeFuzzEvidenceSha256(forgedSbPayload);
    const sbEvPath = join(dir, "struct-ev.json");
    writeFileSync(sbEvPath, JSON.stringify({
      schema: NATIVE_PATCH_FUZZ_SCHEMA,
      ...forgedSbPayload,
      message: "ok",
      counterexample: null,
      evidence_sha256: forgedSbSha,
      seal_hmac_sha256: sealEvidenceDigest(forgedSbSha, evalKey),
    }, null, 2));
    const sbDiffMan = join(dir, "struct-diff-man.json");
    writeFileSync(sbDiffMan, JSON.stringify({
      ...sbChkObj.proposed_manifest,
      assurance_tier: "differential-tested",
    }, null, 2));
    const sbNoOut = join(dir, "struct-no-out.elf");
    const rSbApply = runCli(
      ["native-patch-apply", "--elf", sbElf, "--manifest", sbDiffMan, "--out", sbNoOut, "--fuzz-evidence", sbEvPath],
      envWithKey,
    );
    assert.equal(rSbApply.status, 1);
    assert.equal((JSON.parse(rSbApply.stdout) as { code: string }).code, "fuzz-unsupported-convention");
    assert.equal(existsSync(sbNoOut), false);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("security sweep (#13): native-patch-fuzz maps adjacent ELF data so behavior-changing patches cannot pass on omitted data", () => {
  const dir = fresh();
  try {
    // 1. x86-64: `read_const` @ 0x1000 (7 bytes: `mov eax, dword ptr [rip + 1]; ret` = `8b 05 01 00 00 00 c3`)
    //    reads 4-byte constant `0x12345678` stored immediately after `read_const` at 0x1007 inside `.text` PT_LOAD!
    //    Previously, fuzzing omitted adjacent bytes (0x00000000), so `xor eax, eax; ret` falsely passed!
    const x64Elf = buildPieElf(62, "read_const", [0x8b, 0x05, 0x01, 0x00, 0x00, 0x00, 0xc3]);
    // Write `0x12345678` at file offset 0x1007 (VA 0x1007, right after 7-byte `read_const`, inside 48-byte PT_LOAD!)
    w32(x64Elf, 0x1007, 0x12345678);
    const x64Path = join(dir, "read_const_x64.elf");
    writeFileSync(x64Path, x64Elf);

    // Negative: behavior-changing patch `xor eax, eax; ret` (`31 c0 c3`) MUST fail with `fuzz-mismatch`!
    const rBadChk = runCli([
      "native-patch-check", "--elf", x64Path, "--symbol", "read_const", "--hex", "31c0c3",
      "--clobber-basis", "verified-callers-dead", "--extra-clobbers", "rflags",
      "--clobber-justification", "testing fuzz gate adjacent ELF data mismatch",
    ]);
    assert.equal(rBadChk.status, 0, rBadChk.stdout + rBadChk.stderr);
    const badManPath = join(dir, "bad-x64-man.json");
    writeFileSync(badManPath, JSON.stringify((JSON.parse(rBadChk.stdout) as { proposed_manifest: NativePatchManifest }).proposed_manifest, null, 2));
    const rBadFuzz = runCli([
      "native-patch-fuzz", "--elf", x64Path, "--manifest", badManPath,
      "--seed", "42", "--cases", "64", "--allow-reduced-cases",
    ]);
    assert.equal(rBadFuzz.status, 1, "behavior-changing patch omitting adjacent ELF data must fail fuzz gate");
    assert.equal((JSON.parse(rBadFuzz.stdout) as { code: string }).code, "fuzz-mismatch");

    // Positive: genuinely equivalent patch `mov eax, 0x12345678; ret` (`b8 78 56 34 12 c3`) MUST pass!
    const rOkChk = runCli([
      "native-patch-check", "--elf", x64Path, "--symbol", "read_const", "--hex", "b878563412c3",
    ]);
    assert.equal(rOkChk.status, 0, rOkChk.stdout + rOkChk.stderr);
    const okManPath = join(dir, "ok-x64-man.json");
    writeFileSync(okManPath, JSON.stringify((JSON.parse(rOkChk.stdout) as { proposed_manifest: NativePatchManifest }).proposed_manifest, null, 2));
    const rOkFuzz = runCli([
      "native-patch-fuzz", "--elf", x64Path, "--manifest", okManPath,
      "--seed", "42", "--cases", "64", "--allow-reduced-cases",
    ]);
    assert.equal(rOkFuzz.status, 0, rOkFuzz.stdout + rOkFuzz.stderr);

    // 2. AArch64: `read_const_arm` @ 0x1000 (`ldr w0, [pc, #8]; ret` = `40 00 00 18 c0 03 5f d6`)
    //    reads `0x12345678` at 0x1008 -> behavior-changing patch returning `0xd4200000` (trap pattern!) MUST fail!
    const armElf = buildPieElf(183, "read_const_arm", [0x40, 0x00, 0x00, 0x18, 0xc0, 0x03, 0x5f, 0xd6]);
    w32(armElf, 0x1008, 0x12345678);
    const armPath = join(dir, "read_const_arm.elf");
    writeFileSync(armPath, armElf);
    // Replacement returning 0xd4200000 (`movz w0, #0xd420, lsl #16; ret` = `00 84 ba 52 c0 03 5f d6`)
    const rBadArmChk = runCli([
      "native-patch-check", "--elf", armPath, "--symbol", "read_const_arm", "--hex", "0084ba52c0035fd6",
    ]);
    assert.equal(rBadArmChk.status, 0, rBadArmChk.stdout + rBadArmChk.stderr);
    const badArmManPath = join(dir, "bad-arm-man.json");
    writeFileSync(badArmManPath, JSON.stringify((JSON.parse(rBadArmChk.stdout) as { proposed_manifest: NativePatchManifest }).proposed_manifest, null, 2));
    const rBadArmFuzz = runCli([
      "native-patch-fuzz", "--elf", armPath, "--manifest", badArmManPath,
      "--seed", "42", "--cases", "32", "--allow-reduced-cases",
    ]);
    assert.equal(rBadArmFuzz.status, 1, "AArch64 behavior-changing patch must fail fuzz gate");
    assert.equal((JSON.parse(rBadArmFuzz.stdout) as { code: string }).code, "fuzz-mismatch");

    // 3. Unmapped RIP-relative read outside mapped read-only ELF data (`mov eax, [rip + 0x5000]; ret`) -> fails closed (`fuzz-unmapped-elf-data`)!
    const unmappedElf = buildPieElf(62, "read_unmapped", [0x8b, 0x05, 0x00, 0x50, 0x00, 0x00, 0xc3]);
    const unmappedPath = join(dir, "read_unmapped.elf");
    writeFileSync(unmappedPath, unmappedElf);
    const rUnmapChk = runCli([
      "native-patch-check", "--elf", unmappedPath, "--symbol", "read_unmapped", "--hex", "b800000000c3",
    ]);
    assert.equal(rUnmapChk.status, 0, rUnmapChk.stdout + rUnmapChk.stderr);
    const unmapManPath = join(dir, "unmap-man.json");
    writeFileSync(unmapManPath, JSON.stringify((JSON.parse(rUnmapChk.stdout) as { proposed_manifest: NativePatchManifest }).proposed_manifest, null, 2));
    const rUnmapFuzz = runCli([
      "native-patch-fuzz", "--elf", unmappedPath, "--manifest", unmapManPath,
      "--seed", "42", "--cases", "32", "--allow-reduced-cases",
    ]);
    assert.equal(rUnmapFuzz.status, 1);
    assert.equal((JSON.parse(rUnmapFuzz.stdout) as { code: string }).code, "fuzz-unmapped-elf-data");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("native-patch-fuzz restores preceding code-page bytes before the symbol so backward-adjusted pointers read real ELF bytes", () => {
  const dir = fresh();
  try {
    // Helper that places a symbol at a non-page-aligned offset (`symOffset > 0`) inside the RX
    // PT_LOAD page starting at 0x1000, with real constant data stored BEFORE the symbol on the
    // same page (`0x1010`).
    const buildOffsetSymbolPie = (
      machine: 62 | 183,
      symbolName: string,
      symOffset: number,
      codeBytes: readonly number[],
      prevConstOff: number,
      prevConstVal: number,
    ): Uint8Array => {
      const codeBaseVa = 0x1000;
      const codeFileOff = 0x1000;
      const codeLen = Math.max(symOffset + codeBytes.length + 16, 0x80);
      const symtabOff = codeFileOff + ((codeLen + 0xfff) & ~0xfff);
      const strtab: number[] = [0];
      const nameOff = strtab.length;
      for (let i = 0; i < symbolName.length; i++) strtab.push(symbolName.charCodeAt(i));
      strtab.push(0);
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
      const strtabOff = symtabOff + 64;
      const shstrOff = strtabOff + ((strtab.length + 15) & ~15);
      const shdrOff = shstrOff + ((shstrtab.length + 15) & ~15);
      const buf = new Uint8Array(shdrOff + 5 * 64);

      buf[0] = 0x7f; buf[1] = 0x45; buf[2] = 0x4c; buf[3] = 0x46;
      buf[4] = 2; buf[5] = 1; buf[6] = 1;
      w16(buf, 16, 3); w16(buf, 18, machine); w32(buf, 20, 1);
      w64(buf, 24, codeBaseVa + symOffset); w64(buf, 32, 64); w64(buf, 40, shdrOff);
      w16(buf, 52, 64); w16(buf, 54, 56); w16(buf, 56, 2);
      w16(buf, 58, 64); w16(buf, 60, 5); w16(buf, 62, 4);

      w32(buf, 64 + 0, 1); w32(buf, 64 + 4, 5);
      w64(buf, 64 + 8, codeFileOff); w64(buf, 64 + 16, codeBaseVa); w64(buf, 64 + 24, codeBaseVa);
      w64(buf, 64 + 32, codeLen); w64(buf, 64 + 40, codeLen); w64(buf, 64 + 48, 0x1000);
      w32(buf, 120 + 0, 0x6474e551); w32(buf, 120 + 4, 6); w64(buf, 120 + 48, 0x10);

      // Write preceding data constant at codeFileOff + prevConstOff, and function at codeFileOff + symOffset.
      w32(buf, codeFileOff + prevConstOff, prevConstVal);
      for (let i = 0; i < codeBytes.length; i++) buf[codeFileOff + symOffset + i] = codeBytes[i]!;

      const sOff = symtabOff + 24;
      w32(buf, sOff + 0, nameOff);
      buf[sOff + 4] = (1 << 4) | 2;
      w16(buf, sOff + 6, 1);
      w64(buf, sOff + 8, codeBaseVa + symOffset);
      w64(buf, sOff + 16, codeBytes.length);

      for (let i = 0; i < strtab.length; i++) buf[strtabOff + i] = strtab[i]!;
      for (let i = 0; i < shstrtab.length; i++) buf[shstrOff + i] = shstrtab[i]!;

      const putSh = (idx: number, name: number, type: number, flags: number, addr: number, off: number, size: number, link: number, info: number, align: number, ent: number): void => {
        const p = shdrOff + idx * 64;
        w32(buf, p + 0, name); w32(buf, p + 4, type); w64(buf, p + 8, flags);
        w64(buf, p + 16, addr); w64(buf, p + 24, off); w64(buf, p + 32, size);
        w32(buf, p + 40, link); w32(buf, p + 44, info); w64(buf, p + 48, align); w64(buf, p + 56, ent);
      };
      putSh(1, shText, 1, 6, codeBaseVa, codeFileOff, codeLen, 0, 0, 16, 0);
      putSh(2, shSym, 2, 0, 0, symtabOff, 2 * 24, 3, 1, 8, 24);
      putSh(3, shStr, 3, 0, 0, strtabOff, strtab.length, 0, 0, 1, 0);
      putSh(4, shShstr, 3, 0, 0, shstrOff, shstrtab.length, 0, 0, 1, 0);
      return buf;
    };

    // 1. x86-64: `read_prev_x64` @ 0x1020 computes `lea rax, [rip + 0]` (0x1027, inside restored
    //    range), then adjusts backwards `[rax - 0x17]` to read 0x12345678 from 0x1010 (before the
    //    symbol on the same code page). Previously `[0x1000, 0x1020)` held 0xcc trap bytes so a
    //    patch returning 0xcccccccc falsely passed!
    const x64PrevElf = buildOffsetSymbolPie(
      62,
      "read_prev_x64",
      0x20,
      [
        0x48, 0x8d, 0x05, 0x00, 0x00, 0x00, 0x00, // lea rax, [rip + 0] -> 0x1027
        0x8b, 0x40, 0xe9,                         // mov eax, dword ptr [rax - 0x17] -> reads 0x1010
        0xc3,                                     // ret
      ],
      0x10,
      0x12345678,
    );
    const x64PrevPath = join(dir, "read_prev_x64.elf");
    writeFileSync(x64PrevPath, x64PrevElf);

    // Malicious patch returning trap bytes `0xcccccccc` (`b8 cc cc cc cc c3`) MUST fail with `fuzz-mismatch`!
    const rBadX64Chk = runCli([
      "native-patch-check", "--elf", x64PrevPath, "--symbol", "read_prev_x64", "--hex", "b8ccccccccc3",
    ]);
    assert.equal(rBadX64Chk.status, 0, rBadX64Chk.stdout + rBadX64Chk.stderr);
    const badX64Man = join(dir, "bad-prev-x64.json");
    writeFileSync(badX64Man, JSON.stringify((JSON.parse(rBadX64Chk.stdout) as { proposed_manifest: NativePatchManifest }).proposed_manifest, null, 2));
    const rBadX64Fuzz = runCli([
      "native-patch-fuzz", "--elf", x64PrevPath, "--manifest", badX64Man,
      "--seed", "7", "--cases", "64", "--allow-reduced-cases",
    ]);
    assert.equal(rBadX64Fuzz.status, 1, "patch matching trap bytes in pre-symbol code page must fail fuzz gate");
    assert.equal((JSON.parse(rBadX64Fuzz.stdout) as { code: string }).code, "fuzz-mismatch");

    // Positive control: equivalent patch returning `0x12345678` (`b8 78 56 34 12 c3`) MUST pass!
    const rOkX64Chk = runCli([
      "native-patch-check", "--elf", x64PrevPath, "--symbol", "read_prev_x64", "--hex", "b878563412c3",
    ]);
    assert.equal(rOkX64Chk.status, 0, rOkX64Chk.stdout + rOkX64Chk.stderr);
    const okX64Man = join(dir, "ok-prev-x64.json");
    writeFileSync(okX64Man, JSON.stringify((JSON.parse(rOkX64Chk.stdout) as { proposed_manifest: NativePatchManifest }).proposed_manifest, null, 2));
    const rOkX64Fuzz = runCli([
      "native-patch-fuzz", "--elf", x64PrevPath, "--manifest", okX64Man,
      "--seed", "7", "--cases", "64", "--allow-reduced-cases",
    ]);
    assert.equal(rOkX64Fuzz.status, 0, rOkX64Fuzz.stdout + rOkX64Fuzz.stderr);

    // 2. AArch64: `read_prev_arm` @ 0x1020 computes `adr x1, +0; sub x1, x1, #0x10; ldr w0, [x1]; ret`
    //    to read `0x12345678` from 0x1010. Previously `[0x1000, 0x1020)` held `0xd4200000` trap words!
    const armPrevElf = buildOffsetSymbolPie(
      183,
      "read_prev_arm",
      0x20,
      [
        0x01, 0x00, 0x00, 0x10, // adr x1, +0 -> 0x1020
        0x21, 0x40, 0x00, 0xd1, // sub x1, x1, #0x10 -> 0x1010
        0x20, 0x00, 0x40, 0xb9, // ldr w0, [x1]
        0xc0, 0x03, 0x5f, 0xd6, // ret
      ],
      0x10,
      0x12345678,
    );
    const armPrevPath = join(dir, "read_prev_arm.elf");
    writeFileSync(armPrevPath, armPrevElf);

    // Malicious patch returning `0xd4200000` (`movz w0, #0xd420, lsl #16; ret`) MUST fail!
    const rBadArmChk = runCli([
      "native-patch-check", "--elf", armPrevPath, "--symbol", "read_prev_arm", "--hex", "0084ba52c0035fd6",
    ]);
    assert.equal(rBadArmChk.status, 0, rBadArmChk.stdout + rBadArmChk.stderr);
    const badArmMan = join(dir, "bad-prev-arm.json");
    writeFileSync(badArmMan, JSON.stringify((JSON.parse(rBadArmChk.stdout) as { proposed_manifest: NativePatchManifest }).proposed_manifest, null, 2));
    const rBadArmFuzz = runCli([
      "native-patch-fuzz", "--elf", armPrevPath, "--manifest", badArmMan,
      "--seed", "7", "--cases", "32", "--allow-reduced-cases",
    ]);
    assert.equal(rBadArmFuzz.status, 1, "AArch64 patch matching pre-symbol trap words must fail fuzz gate");
    assert.equal((JSON.parse(rBadArmFuzz.stdout) as { code: string }).code, "fuzz-mismatch");

    // Positive control: equivalent patch returning `0x12345678` (`movz w0, #0x5678; movk w0, #0x1234, lsl #16; ret`) MUST pass!
    const rOkArmChk = runCli([
      "native-patch-check", "--elf", armPrevPath, "--symbol", "read_prev_arm", "--hex", "00cf8a528046a272c0035fd6",
    ]);
    assert.equal(rOkArmChk.status, 0, rOkArmChk.stdout + rOkArmChk.stderr);
    const okArmMan = join(dir, "ok-prev-arm.json");
    writeFileSync(okArmMan, JSON.stringify((JSON.parse(rOkArmChk.stdout) as { proposed_manifest: NativePatchManifest }).proposed_manifest, null, 2));
    const rOkArmFuzz = runCli([
      "native-patch-fuzz", "--elf", armPrevPath, "--manifest", okArmMan,
      "--seed", "7", "--cases", "32", "--allow-reduced-cases",
    ]);
    assert.equal(rOkArmFuzz.status, 0, rOkArmFuzz.stdout + rOkArmFuzz.stderr);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("native-patch-fuzz restores real file bytes from page start for PT_LOAD with unaligned p_vaddr", () => {
  const dir = fresh();
  try {
    // Build a PIE ELF whose RX PT_LOAD has unaligned `p_vaddr = 0x1040` and `p_offset = 0x1040`
    // (`(p_vaddr & 0xfff) === (p_offset & 0xfff) === 0x40`). Linux maps `[0x1000, 0x1040)` from
    // real file bytes `[0x1000, 0x1040)`, NOT zeros! Place constant `0x12345678` at file offset
    // `0x1010` (VA `0x1010`, before `p_vaddr`).
    const buildUnalignedLoadPie = (
      machine: 62 | 183,
      symbolName: string,
      codeBytes: readonly number[],
      preLoadConstOff: number,
      preLoadConstVal: number,
    ): Uint8Array => {
      const pageBase = 0x1000;
      const segVaddr = 0x1040;
      const segFileOff = 0x1040;
      const segLen = Math.max(codeBytes.length + 16, 0x40);
      const symtabOff = pageBase + 0x1000;
      const strtab: number[] = [0];
      const nameOff = strtab.length;
      for (let i = 0; i < symbolName.length; i++) strtab.push(symbolName.charCodeAt(i));
      strtab.push(0);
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
      const strtabOff = symtabOff + 64;
      const shstrOff = strtabOff + ((strtab.length + 15) & ~15);
      const shdrOff = shstrOff + ((shstrtab.length + 15) & ~15);
      const buf = new Uint8Array(shdrOff + 5 * 64);

      buf[0] = 0x7f; buf[1] = 0x45; buf[2] = 0x4c; buf[3] = 0x46;
      buf[4] = 2; buf[5] = 1; buf[6] = 1;
      w16(buf, 16, 3); w16(buf, 18, machine); w32(buf, 20, 1);
      w64(buf, 24, segVaddr); w64(buf, 32, 64); w64(buf, 40, shdrOff);
      w16(buf, 52, 64); w16(buf, 54, 56); w16(buf, 56, 2);
      w16(buf, 58, 64); w16(buf, 60, 5); w16(buf, 62, 4);

      // PT_LOAD #0 RX with unaligned p_vaddr = p_offset = 0x1040, p_align = 0x1000.
      w32(buf, 64 + 0, 1); w32(buf, 64 + 4, 5);
      w64(buf, 64 + 8, segFileOff); w64(buf, 64 + 16, segVaddr); w64(buf, 64 + 24, segVaddr);
      w64(buf, 64 + 32, segLen); w64(buf, 64 + 40, segLen); w64(buf, 64 + 48, 0x1000);
      w32(buf, 120 + 0, 0x6474e551); w32(buf, 120 + 4, 6); w64(buf, 120 + 48, 0x10);

      // Write real file constant at pageBase + preLoadConstOff (0x1010, before p_vaddr 0x1040).
      w32(buf, pageBase + preLoadConstOff, preLoadConstVal);
      for (let i = 0; i < codeBytes.length; i++) buf[segFileOff + i] = codeBytes[i]!;

      const sOff = symtabOff + 24;
      w32(buf, sOff + 0, nameOff);
      buf[sOff + 4] = (1 << 4) | 2;
      w16(buf, sOff + 6, 1);
      w64(buf, sOff + 8, segVaddr);
      w64(buf, sOff + 16, codeBytes.length);

      for (let i = 0; i < strtab.length; i++) buf[strtabOff + i] = strtab[i]!;
      for (let i = 0; i < shstrtab.length; i++) buf[shstrOff + i] = shstrtab[i]!;

      const putSh = (idx: number, name: number, type: number, flags: number, addr: number, off: number, size: number, link: number, info: number, align: number, ent: number): void => {
        const p = shdrOff + idx * 64;
        w32(buf, p + 0, name); w32(buf, p + 4, type); w64(buf, p + 8, flags);
        w64(buf, p + 16, addr); w64(buf, p + 24, off); w64(buf, p + 32, size);
        w32(buf, p + 40, link); w32(buf, p + 44, info); w64(buf, p + 48, align); w64(buf, p + 56, ent);
      };
      putSh(1, shText, 1, 6, segVaddr, segFileOff, segLen, 0, 0, 16, 0);
      putSh(2, shSym, 2, 0, 0, symtabOff, 2 * 24, 3, 1, 8, 24);
      putSh(3, shStr, 3, 0, 0, strtabOff, strtab.length, 0, 0, 1, 0);
      putSh(4, shShstr, 3, 0, 0, shstrOff, shstrtab.length, 0, 0, 1, 0);
      return buf;
    };

    // 1. x86-64: symbol @ 0x1040 computes `lea rax, [rip + 0]` (0x1047), then reads `[rax - 0x37]` -> VA 0x1010 (0x12345678).
    const x64Elf = buildUnalignedLoadPie(
      62,
      "read_unaligned_x64",
      [
        0x48, 0x8d, 0x05, 0x00, 0x00, 0x00, 0x00, // lea rax, [rip + 0] -> 0x1047
        0x8b, 0x40, 0xc9,                         // mov eax, dword ptr [rax - 0x37] -> reads 0x1010
        0xc3,                                     // ret
      ],
      0x10,
      0x12345678,
    );
    const x64Path = join(dir, "unaligned_x64.elf");
    writeFileSync(x64Path, x64Elf);

    // Bad case: patch returning zero (`mov eax, 0; ret` = `b8 00 00 00 00 c3`) must fail with `fuzz-mismatch`!
    const rBadX64Chk = runCli([
      "native-patch-check", "--elf", x64Path, "--symbol", "read_unaligned_x64", "--hex", "b800000000c3",
    ]);
    assert.equal(rBadX64Chk.status, 0, rBadX64Chk.stdout + rBadX64Chk.stderr);
    const badX64Man = join(dir, "bad-unaligned-x64.json");
    writeFileSync(badX64Man, JSON.stringify((JSON.parse(rBadX64Chk.stdout) as { proposed_manifest: NativePatchManifest }).proposed_manifest, null, 2));
    const rBadX64Fuzz = runCli([
      "native-patch-fuzz", "--elf", x64Path, "--manifest", badX64Man,
      "--seed", "7", "--cases", "64", "--allow-reduced-cases",
    ]);
    assert.equal(rBadX64Fuzz.status, 1, "patch returning zero must fail when Linux maps real file bytes before unaligned p_vaddr");
    assert.equal((JSON.parse(rBadX64Fuzz.stdout) as { code: string }).code, "fuzz-mismatch");

    // Good case: equivalent patch returning `0x12345678` (`b8 78 56 34 12 c3`) must pass!
    const rOkX64Chk = runCli([
      "native-patch-check", "--elf", x64Path, "--symbol", "read_unaligned_x64", "--hex", "b878563412c3",
    ]);
    assert.equal(rOkX64Chk.status, 0, rOkX64Chk.stdout + rOkX64Chk.stderr);
    const okX64Man = join(dir, "ok-unaligned-x64.json");
    writeFileSync(okX64Man, JSON.stringify((JSON.parse(rOkX64Chk.stdout) as { proposed_manifest: NativePatchManifest }).proposed_manifest, null, 2));
    const rOkX64Fuzz = runCli([
      "native-patch-fuzz", "--elf", x64Path, "--manifest", okX64Man,
      "--seed", "7", "--cases", "64", "--allow-reduced-cases",
    ]);
    assert.equal(rOkX64Fuzz.status, 0, rOkX64Fuzz.stdout + rOkX64Fuzz.stderr);

    // 2. AArch64: symbol @ 0x1040 computes `adr x1, +0; sub x1, x1, #0x30; ldr w0, [x1]; ret` -> reads 0x1010 (0x12345678).
    const armElf = buildUnalignedLoadPie(
      183,
      "read_unaligned_arm",
      [
        0x01, 0x00, 0x00, 0x10, // adr x1, +0 -> 0x1040
        0x21, 0xc0, 0x00, 0xd1, // sub x1, x1, #0x30 -> 0x1010
        0x20, 0x00, 0x40, 0xb9, // ldr w0, [x1]
        0xc0, 0x03, 0x5f, 0xd6, // ret
      ],
      0x10,
      0x12345678,
    );
    const armPath = join(dir, "unaligned_arm.elf");
    writeFileSync(armPath, armElf);

    // Bad case: patch returning 0 (`movz w0, #0; ret` = `00 00 80 52 c0 03 5f d6`) must fail with `fuzz-mismatch`!
    const rBadArmChk = runCli([
      "native-patch-check", "--elf", armPath, "--symbol", "read_unaligned_arm", "--hex", "00008052c0035fd6",
    ]);
    assert.equal(rBadArmChk.status, 0, rBadArmChk.stdout + rBadArmChk.stderr);
    const badArmMan = join(dir, "bad-unaligned-arm.json");
    writeFileSync(badArmMan, JSON.stringify((JSON.parse(rBadArmChk.stdout) as { proposed_manifest: NativePatchManifest }).proposed_manifest, null, 2));
    const rBadArmFuzz = runCli([
      "native-patch-fuzz", "--elf", armPath, "--manifest", badArmMan,
      "--seed", "7", "--cases", "32", "--allow-reduced-cases",
    ]);
    assert.equal(rBadArmFuzz.status, 1, "AArch64 patch returning zero must fail on unaligned PT_LOAD prefix");
    assert.equal((JSON.parse(rBadArmFuzz.stdout) as { code: string }).code, "fuzz-mismatch");

    // Good case: equivalent patch returning `0x12345678` (`00cf8a528046a272c0035fd6`) must pass!
    const rOkArmChk = runCli([
      "native-patch-check", "--elf", armPath, "--symbol", "read_unaligned_arm", "--hex", "00cf8a528046a272c0035fd6",
    ]);
    assert.equal(rOkArmChk.status, 0, rOkArmChk.stdout + rOkArmChk.stderr);
    const okArmMan = join(dir, "ok-unaligned-arm.json");
    writeFileSync(okArmMan, JSON.stringify((JSON.parse(rOkArmChk.stdout) as { proposed_manifest: NativePatchManifest }).proposed_manifest, null, 2));
    const rOkArmFuzz = runCli([
      "native-patch-fuzz", "--elf", armPath, "--manifest", okArmMan,
      "--seed", "7", "--cases", "32", "--allow-reduced-cases",
    ]);
    assert.equal(rOkArmFuzz.status, 0, rOkArmFuzz.stdout + rOkArmFuzz.stderr);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
