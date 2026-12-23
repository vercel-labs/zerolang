/**
 * Tests for the closed `ArchDescriptor` and static dispatch layer.
 */
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import {
  AARCH64_ARCH,
  DEFAULT_ARCH,
  DEFAULT_ARCH_ID,
  SUPPORTED_ARCHS,
  X86_64_ARCH,
  archById,
  archForLeaf,
  archGprIndex,
  archNormalizeReg,
  archRegName64,
  archWidthOfReg,
  fillTrapPadding,
  firstNonTrapOffset,
  isLeafTarget,
  isSupportedArch,
  resolveArch,
  trapByteAt,
} from "../src/arch/descriptor.ts";
import { archBranchCommentKind, archReadDirectBranch } from "../src/arch/branch-bytes.ts";
import {
  crossCheckForArch,
  decodeForArch,
  decodeOracleForArch,
  defaultProfileForArch,
  highByteTrapForArch,
  isMnemonicForArch,
  profileByIdForArch,
  profileForAbiForArch,
  profileVerdictForArch,
  rebaseOperandsForArch,
  relocatableFieldsForArch,
  sameMnemonicForArch,
  shorterEncodingForArch,
} from "../src/arch/dispatch.ts";
import { findTemplate, templatesForArch } from "../src/templates/templates.ts";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");

test("default target is linux-x86_64 and ArchDescriptor carries plain data only", () => {
  assert.equal(DEFAULT_ARCH_ID, "linux-x86_64");
  assert.equal(DEFAULT_ARCH, X86_64_ARCH);
  assert.deepEqual(SUPPORTED_ARCHS, ["linux-x86_64", "linux-aarch64"]);
  assert.equal(DEFAULT_ARCH.os, "linux");
  assert.equal(DEFAULT_ARCH.elfMachine, 62);
  assert.equal(DEFAULT_ARCH.codeBinFile, "x86_64/code.bin");
  assert.equal(DEFAULT_ARCH.codeHexFile, "x86_64/code.hex");
  assert.deepEqual(DEFAULT_ARCH.trapPattern, [0xcc]);

  for (const [key, value] of Object.entries(DEFAULT_ARCH)) {
    assert.notEqual(typeof value, "function", `ArchDescriptor.${key} must not hold a function`);
  }
  const arm64 = archById("linux-aarch64");
  assert.notEqual(arm64, null);
  if (arm64 !== null) {
    assert.equal(arm64.os, "linux");
    assert.equal(arm64.elfMachine, 183);
    assert.deepEqual(arm64.trapPattern, [0x00, 0x00, 0x20, 0xd4]);
    for (const [key, value] of Object.entries(arm64)) {
      assert.notEqual(typeof value, "function", `AARCH64_ARCH.${key} must not hold a function`);
    }
  }
});

test("arch resolution accepts linux-x86_64 and linux-aarch64 and refuses unknown or non-Linux targets", () => {
  assert.equal(isSupportedArch("linux-x86_64"), true);
  assert.equal(isSupportedArch("linux-aarch64"), true);
  assert.equal(archById("linux-x86_64"), X86_64_ARCH);
  assert.equal(archById("linux-aarch64")?.id, "linux-aarch64");
  assert.equal(resolveArch(null), X86_64_ARCH);
  assert.equal(resolveArch(undefined), X86_64_ARCH);
  assert.equal(resolveArch(""), X86_64_ARCH);

  assert.equal(isLeafTarget("darwin-aarch64"), true);
  assert.equal(archForLeaf("darwin-aarch64"), AARCH64_ARCH);
  assert.equal(isLeafTarget("darwin-x86_64"), false);
  for (const rejected of ["darwin-aarch64", "darwin-arm64", "darwin-x86_64", "windows-x86_64", "bogus"]) {
    assert.equal(isSupportedArch(rejected), false, rejected);
    assert.equal(archById(rejected), null, rejected);
    assert.equal(resolveArch(rejected), null, rejected);
  }
});

test("register helpers and trap-padding helpers work through ArchDescriptor", () => {
  assert.equal(archGprIndex(DEFAULT_ARCH, "rax"), 0);
  assert.equal(archGprIndex(DEFAULT_ARCH, "ah"), 0);
  assert.equal(archGprIndex(DEFAULT_ARCH, "r15b"), 15);
  assert.equal(archGprIndex(DEFAULT_ARCH, "xmm0"), -1);
  assert.equal(archRegName64(DEFAULT_ARCH, 7), "rdi");
  assert.equal(archNormalizeReg(DEFAULT_ARCH, "edi"), "rdi");
  assert.equal(archNormalizeReg(DEFAULT_ARCH, "xmm0"), "xmm0");
  assert.equal(archWidthOfReg(DEFAULT_ARCH, "al"), 8);
  assert.equal(archWidthOfReg(DEFAULT_ARCH, "eax"), 32);
  assert.equal(archWidthOfReg(DEFAULT_ARCH, "rax"), 64);
  assert.equal(archWidthOfReg(DEFAULT_ARCH, "xmm0"), 128);

  const buf: number[] = [0x90, 0x90, 0x00, 0x00, 0x00];
  fillTrapPadding(DEFAULT_ARCH, buf, 2, 3);
  assert.deepEqual(buf, [0x90, 0x90, 0xcc, 0xcc, 0xcc]);
  assert.equal(firstNonTrapOffset(DEFAULT_ARCH, buf, 2, 5), -1);
  assert.equal(firstNonTrapOffset(DEFAULT_ARCH, buf, 0, 5), 0);
  assert.equal(trapByteAt(DEFAULT_ARCH, 0), 0xcc);
});

test("static dispatch decodes, cross-checks, verifies verdicts, and fails closed on invalid bytes", () => {
  const leaf = [0x31, 0xc0, 0xc3]; // xor eax, eax; ret
  const decoded = decodeForArch(DEFAULT_ARCH, leaf);
  assert.equal(decoded.ok, true);
  if (!decoded.ok) return;
  assert.equal(decoded.insns.length, 2);

  const oracle = decodeOracleForArch(DEFAULT_ARCH, leaf);
  assert.equal(oracle.ok, true);
  if (oracle.ok) {
    assert.equal(oracle.insns.length, 2);
  }

  const cross = crossCheckForArch(DEFAULT_ARCH, leaf, decoded.insns);
  assert.equal(cross.ok, true);

  const profile = defaultProfileForArch(DEFAULT_ARCH);
  assert.equal(profile.id, "zerolang-leaf-v1");
  assert.equal(profileByIdForArch(DEFAULT_ARCH, "zerolang-func-v2")?.id, "zerolang-func-v2");
  assert.equal(profileByIdForArch(DEFAULT_ARCH, "unknown-profile"), null);
  assert.equal(profileForAbiForArch(DEFAULT_ARCH, "zerolang-simd-v1")?.id, "zerolang-simd-v1");
  assert.equal(profileForAbiForArch(DEFAULT_ARCH, "unknown-abi"), null);

  for (const insn of decoded.insns) {
    assert.equal(profileVerdictForArch(DEFAULT_ARCH, profile.id, insn).ok, true);
  }

  // Negative: trap byte refused by decoder, syscall refused by v1 leaf profile.
  const badDecode = decodeForArch(DEFAULT_ARCH, [0xcc]);
  assert.equal(badDecode.ok, false);
  const syscall = decodeForArch(DEFAULT_ARCH, [0x0f, 0x05]);
  assert.equal(syscall.ok, true);
  if (syscall.ok) {
    const verdict = profileVerdictForArch(DEFAULT_ARCH, profile.id, syscall.insns[0]!);
    assert.equal(verdict.ok, false);
  }
});

test("static dispatch handles branch inspection, lint, offset relocation, LSP rebasing, and templates", () => {
  assert.equal(archBranchCommentKind(DEFAULT_ARCH, "jne"), "cond");
  assert.equal(archBranchCommentKind(DEFAULT_ARCH, "call"), "call");
  assert.equal(archBranchCommentKind(DEFAULT_ARCH, "mov"), "");

  const jmpShort = archReadDirectBranch(DEFAULT_ARCH, [0xeb, 0x04], 0, 2);
  assert.equal(jmpShort.kind, "branch");
  if (jmpShort.kind === "branch") {
    assert.equal(jmpShort.branchKind, "jmp");
    assert.equal(jmpShort.disp, 4);
    assert.equal(jmpShort.length, 2);
  }
  assert.equal(archReadDirectBranch(DEFAULT_ARCH, [0xeb], 0, 1).kind, "truncated");
  assert.equal(archReadDirectBranch(DEFAULT_ARCH, [0x90], 0, 1).kind, "none");

  assert.equal(isMnemonicForArch(DEFAULT_ARCH, "mov"), true);
  assert.equal(isMnemonicForArch(DEFAULT_ARCH, "jne"), true);
  assert.equal(isMnemonicForArch(DEFAULT_ARCH, "proseword"), false);

  const longJmp = decodeForArch(DEFAULT_ARCH, [0xe9, 0x02, 0x00, 0x00, 0x00, 0x90, 0x90, 0xc3]);
  assert.equal(longJmp.ok, true);
  if (longJmp.ok) {
    const first = longJmp.insns[0]!;
    assert.equal(sameMnemonicForArch(DEFAULT_ARCH, "jmp", first), true);
    assert.notEqual(shorterEncodingForArch(DEFAULT_ARCH, first), null);
    const fields = relocatableFieldsForArch(DEFAULT_ARCH, [0xe9, 0x02, 0x00, 0x00, 0x00, 0x90, 0x90, 0xc3], first);
    assert.equal(fields.ok, true);
    if (fields.ok) {
      assert.equal(fields.fields.length, 1);
      assert.equal(fields.fields[0]!.length, 4);
    }
  }

  const highByteInsn = decodeForArch(DEFAULT_ARCH, [0x40, 0x80, 0xfc, 0x00]); // cmp spl, 0
  assert.equal(highByteInsn.ok, true);
  if (highByteInsn.ok) {
    const trap = highByteTrapForArch(DEFAULT_ARCH, ["cmp", "ah", "0"], highByteInsn.insns[0]!);
    assert.deepEqual(trap, { stated: "ah", actual: "spl" });
  }

  assert.equal(rebaseOperandsForArch(DEFAULT_ARCH, "jmp", "0x10", 0x100), "0x110");
  assert.equal(rebaseOperandsForArch(DEFAULT_ARCH, "mov", "rax, rdi", 0x100), "rax, rdi");
  assert.equal(rebaseOperandsForArch(AARCH64_ARCH, "b", "0x10", 0x100), "0x110");
  assert.equal(rebaseOperandsForArch(AARCH64_ARCH, "b.ne", "0x10", 0x100), "0x110");
  assert.equal(rebaseOperandsForArch(AARCH64_ARCH, "cbz", "x1, 0x10", 0x100), "x1, 0x110");
  assert.equal(rebaseOperandsForArch(AARCH64_ARCH, "tbz", "x1, #0, 0x10", 0x100), "x1, #0, 0x110");
  assert.equal(archBranchCommentKind(AARCH64_ARCH, "b"), "jmp");
  assert.equal(archBranchCommentKind(AARCH64_ARCH, "bl"), "call");
  assert.equal(archBranchCommentKind(AARCH64_ARCH, "cbz"), "cond");
  assert.equal(archBranchCommentKind(AARCH64_ARCH, "b.ne"), "cond");
  const armCbz = archReadDirectBranch(AARCH64_ARCH, [0xe1, 0x00, 0x00, 0xb4], 0, 4);
  assert.equal(armCbz.kind, "branch");
  if (armCbz.kind === "branch") {
    assert.equal(armCbz.branchKind, "cond");
    assert.equal(armCbz.disp, 0x1c);
    assert.equal(armCbz.length, 4);
  }

  assert.equal(templatesForArch(DEFAULT_ARCH).length >= 1, true);
  assert.equal(findTemplate("elf64-pie", DEFAULT_ARCH)?.target, "linux-x86_64");
  assert.equal(findTemplate("no-such-template", DEFAULT_ARCH), null);
});

test("descriptor and branch-bytes modules keep decoder-free boundary", () => {
  for (const rel of ["src/arch/descriptor.ts", "src/arch/branch-bytes.ts"]) {
    const text = readFileSync(join(ROOT, rel), "utf8");
    assert.equal(text.includes("decode-x64"), false, `${rel} must not import decode-x64`);
    assert.equal(text.includes("oracle-x64"), false, `${rel} must not import oracle-x64`);
    assert.equal(text.includes("arch/dispatch"), false, `${rel} must not import arch/dispatch`);
  }
});
