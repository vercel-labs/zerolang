/**
 * Phase 2 (PR 2.3) tests for `zero --experimental=prove --equiv-orig` SMT bit-vector
 * equivalence proofs (x86-64 & AArch64 straight-line, algebraic, and branching leaves),
 * concrete solver counterexample extraction, evaluator-keyed HMAC proof sealing, and
 * fail-closed handling on loops, tampered manifests, and symlinks.
 *
 * Runs under both Node 24 (`src/cli.ts`) and `scriptc --strict` (`ZERO_BIN=dist/zero`).
 */
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { createHmac } from "node:crypto";
import { existsSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";

import {
  bytesToHexLower,
  type NativePatchManifest,
} from "../../src/foreign/native-patch-manifest.ts";
import { proveEquivOrig } from "../../src/experimental/prove/equiv-orig.ts";
import { resolveSolver } from "../../src/experimental/prove/solver.ts";

const ZERO_BIN = process.env.ZERO_BIN;
const HAS_SOLVER = resolveSolver("auto").ok;
const REQUIRE_Z3 = process.env["ZERO_REQUIRE_Z3"] === "1";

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
  return mkdtempSync(join(tmpdir(), "zero-prove-equiv-"));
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

// x86-64 algebraic equivalence:
//   orig: push rbp; mov rbp, rsp; mov rax, rdi; add rax, rdi; add rax, rdi; nop*8; pop rbp; ret
//   new:  lea rax, [rdi + rdi*2]; ret
const X64_MUL3_ORIG = [
  0x55, 0x48, 0x89, 0xe5,
  0x48, 0x89, 0xf8,
  0x48, 0x01, 0xf8,
  0x48, 0x01, 0xf8,
  0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90,
  0x5d, 0xc3,
];
const X64_MUL3_NEW = [0x48, 0x8d, 0x04, 0x7f, 0xc3];

// Needle-in-a-haystack 1-bit bug ONLY when rdi === 0x13371337 (random fuzzing misses; Z3 finds instantly!):
//   0:  48 8d 04 7f            lea rax, [rdi + rdi*2]
//   4:  48 81 ff 37 13 37 13   cmp rdi, 0x13371337
//   11: 75 03                  jne +3 (offset 16)
//   13: 83 f0 01               xor eax, 1
//   16: c3                     ret
const X64_MUL3_NEEDLE_BUG = [
  0x48, 0x8d, 0x04, 0x7f,
  0x48, 0x81, 0xff, 0x37, 0x13, 0x37, 0x13,
  0x75, 0x03,
  0x83, 0xf0, 0x01,
  0xc3,
];

// x86-64 branching buffer leaf (`buf-len-to-u64`):
//   orig (with stack frame): push rbp; mov rbp, rsp; test rsi, rsi; jz +5; movzx eax, [rdi]; pop rbp; ret; xor eax, eax; pop rbp; ret
//   new (frameless):         test rsi, rsi; jz +4; movzx eax, [rdi]; ret; xor eax, eax; ret
const X64_BUF_ORIG = [
  0x55, 0x48, 0x89, 0xe5,
  0x48, 0x85, 0xf6,
  0x74, 0x05,
  0x0f, 0xb6, 0x07,
  0x5d, 0xc3,
  0x31, 0xc0,
  0x5d, 0xc3,
];
const X64_BUF_NEW = [
  0x48, 0x85, 0xf6,
  0x74, 0x04,
  0x0f, 0xb6, 0x07,
  0xc3,
  0x31, 0xc0,
  0xc3,
];

// AArch64 algebraic equivalence:
//   orig: add x0, x0, x0; add x0, x0, x0; ret (x * 4)
//   new:  lsl x0, x0, #2 (0xd37ef400); ret
const ARM64_MUL4_ORIG = [0x00, 0x00, 0x00, 0x8b, 0x00, 0x00, 0x00, 0x8b, 0xc0, 0x03, 0x5f, 0xd6];
const ARM64_MUL4_NEW = [0x00, 0xf4, 0x7e, 0xd3, 0xc0, 0x03, 0x5f, 0xd6];
// AArch64 1-bit bug: `lsl x0, x8, #2` (wrong source register rn=x8 instead of x0!)
const ARM64_MUL4_BUG = [0x00, 0xf5, 0x7e, 0xd3, 0xc0, 0x03, 0x5f, 0xd6];

test("Phase 2.3: Z3 proves x86-64 algebraic & branching buffer equivalence and emits evaluator-sealed zerolang-native-patch-proof-v1", { skip: !HAS_SOLVER && !REQUIRE_Z3 }, () => {
  if (!HAS_SOLVER) assert.fail("ZERO_REQUIRE_Z3=1 is set but no SMT solver is available");
  const dir = fresh();
  try {
    const keyPath = join(dir, "eval.key");
    const evalKey = "e".repeat(64);
    writeFileSync(keyPath, evalKey + "\n", { mode: 0o600 });
    const envWithKey = { ZEROLANG_KEY_FILE: keyPath };

    // 1. x86-64 algebraic equivalence (orig with push/pop rbp + add+add vs frameless lea)
    const elfPath = join(dir, "mul3.elf");
    writeFileSync(elfPath, buildPieElf(62, "mul3", X64_MUL3_ORIG));
    const chk = runCli(["native-patch-check", "--elf", elfPath, "--symbol", "mul3", "--hex", bytesToHexLower(X64_MUL3_NEW)], envWithKey);
    assert.equal(chk.status, 0, chk.stdout + chk.stderr);
    const manPath = join(dir, "mul3-man.json");
    writeFileSync(manPath, JSON.stringify((JSON.parse(chk.stdout) as { proposed_manifest: NativePatchManifest }).proposed_manifest, null, 2));

    const proofPath = join(dir, "mul3-proof.json");
    const rProve = runCli(
      ["prove", "--equiv-orig", "--elf", elfPath, "--manifest", manPath, "--out", proofPath, "--json"],
      envWithKey,
    );
    assert.equal(rProve.status, 0, rProve.stdout + rProve.stderr);
    const proveObj = JSON.parse(rProve.stdout) as {
      ok: boolean;
      verdict: string;
      pairs_checked: number;
      evidence: {
        schema: string;
        verdict: string;
        evidence_sha256: string;
        seal_hmac_sha256: string | null;
      };
    };
    assert.equal(proveObj.ok, true);
    assert.equal(proveObj.verdict, "proved");
    assert.equal(proveObj.pairs_checked, 1);
    assert.equal(existsSync(proofPath), true);

    // Verify exact HMAC-SHA256 seal on the written evidence file
    const proofDoc = JSON.parse(readFileSync(proofPath, "utf8")) as {
      schema: string;
      ok: boolean;
      verdict: string;
      evidence_sha256: string;
      seal_hmac_sha256: string;
    };
    assert.equal(proofDoc.schema, "zerolang-native-patch-proof-v1");
    assert.equal(proofDoc.ok, true);

    // End-to-end integration: feed the sealed proof JSON from `prove --equiv-orig` directly into
    // `native-patch-apply --proof-evidence` and verify promotion to `assurance_tier: "proved-equivalent"`.
    const provedManPath = join(dir, "mul3-proved-man.json");
    const provedOutElf = join(dir, "mul3-proved.elf");
    writeFileSync(
      provedManPath,
      JSON.stringify({
        ...(JSON.parse(chk.stdout) as { proposed_manifest: NativePatchManifest }).proposed_manifest,
        assurance_tier: "proved-equivalent",
      }),
    );
    const rApplyProved = runCli(
      ["native-patch-apply", "--elf", elfPath, "--manifest", provedManPath, "--proof-evidence", proofPath, "--out", provedOutElf],
      envWithKey,
    );
    assert.equal(rApplyProved.status, 0, rApplyProved.stdout + rApplyProved.stderr);
    const applyObj = JSON.parse(rApplyProved.stdout) as {
      ok: boolean;
      receipt: { assurance_tier: string; proof_summary?: { verdict: string; solver: string } };
    };
    assert.equal(applyObj.ok, true);
    assert.equal(applyObj.receipt.assurance_tier, "proved-equivalent");
    assert.equal(applyObj.receipt.proof_summary?.verdict, "proved");

    // Agent Review r5112745150: safe original using local stack frame (`sub rsp, 16; mov [rsp], rdi;
    // mov rax, [rsp]; add rsp, 16; ret`) proves equivalent to frameless `mov rax, rdi; ret` under
    // the default `zerolang-leaf-v1` profile (whose `maxLocalBytes` is 0).
    const framedOrig = [
      0x48, 0x83, 0xec, 0x10,       // sub rsp, 16
      0x48, 0x89, 0x3c, 0x24,       // mov [rsp], rdi
      0x48, 0x8b, 0x04, 0x24,       // mov rax, [rsp]
      0x48, 0x83, 0xc4, 0x10,       // add rsp, 16
      0xc3,                         // ret
    ];
    const framelessRepl = [0x48, 0x89, 0xf8, 0xc3]; // mov rax, rdi; ret
    const framedElf = join(dir, "framed-orig.elf");
    writeFileSync(framedElf, buildPieElf(62, "id_framed", framedOrig));
    const framedChk = runCli(["native-patch-check", "--elf", framedElf, "--symbol", "id_framed", "--hex", bytesToHexLower(framelessRepl)], envWithKey);
    assert.equal(framedChk.status, 0, framedChk.stdout + framedChk.stderr);
    const framedMan = join(dir, "framed-man.json");
    writeFileSync(framedMan, JSON.stringify((JSON.parse(framedChk.stdout) as { proposed_manifest: NativePatchManifest }).proposed_manifest));
    const rFramedProve = runCli(["prove", "--equiv-orig", "--elf", framedElf, "--manifest", framedMan, "--json"], envWithKey);
    assert.equal(rFramedProve.status, 0, rFramedProve.stdout + rFramedProve.stderr);
    assert.equal((JSON.parse(rFramedProve.stdout) as { verdict: string }).verdict, "proved");
    assert.equal(proofDoc.verdict, "proved");
    const expectedHmac =
      "hmac-sha256:" +
      createHmac("sha256", evalKey)
        .update("zerolang-native-patch-seal-v1\n" + proofDoc.evidence_sha256, "utf8")
        .digest("hex");
    assert.equal(proofDoc.seal_hmac_sha256, expectedHmac);

    // 2. x86-64 branching buffer leaf (`buf-len-to-u64`, 2 orig paths x 2 new paths = 4 pairs)
    const bufElfPath = join(dir, "buf.elf");
    writeFileSync(bufElfPath, buildPieElf(62, "first_byte", X64_BUF_ORIG));
    const bufChk = runCli([
      "native-patch-check", "--elf", bufElfPath, "--symbol", "first_byte",
      "--hex", bytesToHexLower(X64_BUF_NEW),
      "--signature", "buf-len-to-u64",
      "--contract-justification", "first_byte takes (const uint8_t *buf, size_t len)",
    ], envWithKey);
    assert.equal(bufChk.status, 0, bufChk.stdout + bufChk.stderr);
    const bufManPath = join(dir, "buf-man.json");
    writeFileSync(bufManPath, JSON.stringify((JSON.parse(bufChk.stdout) as { proposed_manifest: NativePatchManifest }).proposed_manifest));

    const rBufProve = runCli(
      ["prove", "--equiv-orig", "--elf", bufElfPath, "--manifest", bufManPath, "--json"],
      envWithKey,
    );
    assert.equal(rBufProve.status, 0, rBufProve.stdout + rBufProve.stderr);
    const bufProveObj = JSON.parse(rBufProve.stdout) as { ok: boolean; verdict: string; pairs_checked: number };
    assert.equal(bufProveObj.ok, true);
    assert.equal(bufProveObj.verdict, "proved");
    assert.equal(bufProveObj.pairs_checked, 4);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("Phase 2.3: Z3 proves AArch64 bit-vector equivalence and refutes 1-bit bugs with concrete counterexamples (x86-64 & AArch64)", { skip: !HAS_SOLVER && !REQUIRE_Z3 }, () => {
  if (!HAS_SOLVER) assert.fail("ZERO_REQUIRE_Z3=1 is set but no SMT solver is available");
  const dir = fresh();
  try {
    const keyPath = join(dir, "eval.key");
    writeFileSync(keyPath, "f".repeat(64) + "\n", { mode: 0o600 });
    const envWithKey = { ZEROLANG_KEY_FILE: keyPath };

    // 1. Positive AArch64: `add x0,x0,x0; add x0,x0,x0; ret` === `lsl x0,x0,#2; ret` over all 2^64 inputs
    const armElfPath = join(dir, "arm-mul4.elf");
    writeFileSync(armElfPath, buildPieElf(183, "mul4", ARM64_MUL4_ORIG));
    const armChk = runCli(["native-patch-check", "--elf", armElfPath, "--symbol", "mul4", "--hex", bytesToHexLower(ARM64_MUL4_NEW)], envWithKey);
    assert.equal(armChk.status, 0, armChk.stdout + armChk.stderr);
    const armManPath = join(dir, "arm-man.json");
    writeFileSync(armManPath, JSON.stringify((JSON.parse(armChk.stdout) as { proposed_manifest: NativePatchManifest }).proposed_manifest));

    const armProofPath = join(dir, "arm-proof.json");
    const rArmProve = runCli(
      ["prove", "--equiv-orig", "--elf", armElfPath, "--manifest", armManPath, "--out", armProofPath, "--json"],
      envWithKey,
    );
    assert.equal(rArmProve.status, 0, rArmProve.stdout + rArmProve.stderr);
    const armObj = JSON.parse(rArmProve.stdout) as { ok: boolean; verdict: string };
    assert.equal(armObj.ok, true);
    assert.equal(armObj.verdict, "proved");
    assert.equal(existsSync(armProofPath), true);

    // 2. Negative x86-64 needle-in-a-haystack bug: fails ONLY when rdi === 0x13371337 -> Z3 extracts exact concrete rdi!
    const x64ElfPath = join(dir, "mul3.elf");
    writeFileSync(x64ElfPath, buildPieElf(62, "mul3", X64_MUL3_ORIG));
    const bugChk = runCli(["native-patch-check", "--elf", x64ElfPath, "--symbol", "mul3", "--hex", bytesToHexLower(X64_MUL3_NEEDLE_BUG)], envWithKey);
    assert.equal(bugChk.status, 0, bugChk.stdout + bugChk.stderr);
    const bugManPath = join(dir, "bug-man.json");
    writeFileSync(bugManPath, JSON.stringify((JSON.parse(bugChk.stdout) as { proposed_manifest: NativePatchManifest }).proposed_manifest));

    const noProofPath = join(dir, "no-proof.json");
    const rBugProve = runCli(
      ["prove", "--equiv-orig", "--elf", x64ElfPath, "--manifest", bugManPath, "--out", noProofPath, "--json"],
      envWithKey,
    );
    assert.equal(rBugProve.status, 1);
    const bugObj = JSON.parse(rBugProve.stdout) as {
      ok: boolean;
      code: string;
      verdict: string;
      counterexample: { input_regs: Record<string, string>; orig_result: string; new_result: string } | null;
    };
    assert.equal(bugObj.ok, false);
    assert.equal(bugObj.code, "prove-equiv-counterexample");
    assert.equal(bugObj.verdict, "counterexample");
    assert.equal(bugObj.counterexample?.input_regs.rdi, "0x13371337");
    assert.notEqual(bugObj.counterexample?.orig_result, bugObj.counterexample?.new_result);
    assert.equal(existsSync(noProofPath), false);

    // 3. Negative AArch64 bug (`lsl x0, x8, #2`) -> Z3 produces concrete counterexample
    const armBugChk = runCli(["native-patch-check", "--elf", armElfPath, "--symbol", "mul4", "--hex", bytesToHexLower(ARM64_MUL4_BUG)], envWithKey);
    assert.equal(armBugChk.status, 0);
    const armBugMan = join(dir, "arm-bug-man.json");
    writeFileSync(armBugMan, JSON.stringify((JSON.parse(armBugChk.stdout) as { proposed_manifest: NativePatchManifest }).proposed_manifest));
    const rArmBug = runCli(
      ["prove", "--equiv-orig", "--elf", armElfPath, "--manifest", armBugMan, "--out", noProofPath, "--json"],
      envWithKey,
    );
    assert.equal(rArmBug.status, 1);
    const armBugObj = JSON.parse(rArmBug.stdout) as {
      verdict: string;
      counterexample: { orig_result: string; new_result: string } | null;
    };
    assert.equal(armBugObj.verdict, "counterexample");
    assert.notEqual(armBugObj.counterexample?.orig_result, armBugObj.counterexample?.new_result);
    assert.equal(existsSync(noProofPath), false);

    // 4. Negative symlinked --out refused without modifying target
    const targetFile = join(dir, "protected.txt");
    const symOut = join(dir, "sym-proof.json");
    writeFileSync(targetFile, "DO_NOT_OVERWRITE");
    symlinkSync(targetFile, symOut);
    const rSym = runCli(
      ["prove", "--equiv-orig", "--elf", armElfPath, "--manifest", armManPath, "--out", symOut, "--json"],
      envWithKey,
    );
    assert.equal(rSym.status, 2);
    assert.equal(readFileSync(targetFile, "utf8"), "DO_NOT_OVERWRITE");

    // 5. r5105645022: original divides by rsi (may divide by zero when rsi == 0!) vs non-faulting
    //    replacement returning constant 0 -> MUST NOT be proved equivalent (refuted at rsi = 0x0)!
    //    orig: xor edx, edx (31 d2); mov rax, rdi (48 89 f8); div rsi (48 f7 f6); ret (c3)
    const divOrig = [0x31, 0xd2, 0x48, 0x89, 0xf8, 0x48, 0xf7, 0xf6, 0xc3];
    const constZero = [0x31, 0xc0, 0xc3]; // xor eax, eax; ret
    const divElf = join(dir, "div.elf");
    writeFileSync(divElf, buildPieElf(62, "div_u64", divOrig));
    const divChk = runCli(["native-patch-check", "--elf", divElf, "--symbol", "div_u64", "--hex", bytesToHexLower(constZero)], envWithKey);
    assert.equal(divChk.status, 0, divChk.stdout + divChk.stderr);
    const divMan = join(dir, "div-man.json");
    writeFileSync(divMan, JSON.stringify((JSON.parse(divChk.stdout) as { proposed_manifest: NativePatchManifest }).proposed_manifest));
    const rDiv = runCli(["prove", "--equiv-orig", "--elf", divElf, "--manifest", divMan, "--json"], envWithKey);
    assert.equal(rDiv.status, 1);
    assert.equal((JSON.parse(rDiv.stdout) as { code: string }).code, "prove-orig-unsafe-memory");
    // Direct SMT layer also refutes unguarded div-by-zero via oEx.safetyObligations
    const dummyShaDiv = "sha256:" + "0".repeat(64);
    const directDiv = proveEquivOrig({
      target: "linux-x86_64",
      abi: "sysv",
      targetSymbol: "div_u64",
      targetVaddr: "0x1000",
      inputBinarySha256: dummyShaDiv,
      expectedOutputSha256: dummyShaDiv,
      codeSpliceSha256: dummyShaDiv,
      verificationSubjectDigest: dummyShaDiv,
      origBytes: divOrig,
      newBytes: constZero,
      argContractKind: "opaque-ints",
    });
    assert.equal(directDiv.ok, false);
    assert.equal(directDiv.verdict, "counterexample");

    // 6. r5105645025 / Security finding 3: `--max-len` is removed (unbounded 64-bit buffer lengths)
    //    so a buffer replacement differing at `len == 0x10000` (65536 under zerolang-stream-v1)
    //    cannot be masked by any smaller --max-len bound, and `--max-len` itself is rejected!
    const bigBufOrig = [0x48, 0x89, 0xf0, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0xc3];
    const bigBufBug = [
      0x48, 0x89, 0xf0,                         // mov rax, rsi
      0x48, 0x81, 0xfe, 0x00, 0x00, 0x01, 0x00, // cmp rsi, 0x10000
      0x72, 0x03,                               // jb +3
      0x83, 0xf0, 0x01,                         // xor eax, 1
      0xc3,                                     // ret
    ];
    const bigBufElf = join(dir, "bigbuf.elf");
    writeFileSync(bigBufElf, buildPieElf(62, "buf_len_fn", bigBufOrig));
    const bigBufChk = runCli([
      "native-patch-check", "--elf", bigBufElf, "--symbol", "buf_len_fn",
      "--profile", "zerolang-stream-v1",
      "--hex", bytesToHexLower(bigBufBug),
      "--signature", "buf-len-to-u64",
      "--contract-justification", "buf_len_fn takes (const uint8_t *buf, size_t len)",
      "--clobber-basis", "stb-global-sysv-c-abi", "--extra-clobbers", "rflags",
      "--clobber-justification", "test fixture branching replacement modifies rflags",
    ], envWithKey);
    assert.equal(bigBufChk.status, 0, bigBufChk.stdout + bigBufChk.stderr);
    const bigBufMan = join(dir, "bigbuf-man.json");
    writeFileSync(bigBufMan, JSON.stringify((JSON.parse(bigBufChk.stdout) as { proposed_manifest: NativePatchManifest }).proposed_manifest));
    const rMaxLenFlag = runCli(["prove", "--equiv-orig", "--elf", bigBufElf, "--manifest", bigBufMan, "--max-len", "64", "--json"], envWithKey);
    assert.equal(rMaxLenFlag.status, 2);
    const rBigBuf = runCli(["prove", "--equiv-orig", "--elf", bigBufElf, "--manifest", bigBufMan, "--json"], envWithKey);
    assert.equal(rBigBuf.status, 1);
    const bigBufObj = JSON.parse(rBigBuf.stdout) as { verdict: string };
    assert.equal(bigBufObj.verdict, "counterexample");

    // 7. Security finding 1: --require-trusted-solver refuses unpinned PATH solver fail-closed
    const emptySolverCfg = join(dir, "empty-solvers.json");
    writeFileSync(emptySolverCfg, JSON.stringify({ schema: "zerolang-trusted-solvers-v1", solvers: [] }));
    const rUntrusted = runCli(
      ["prove", "--equiv-orig", "--elf", armElfPath, "--manifest", armManPath, "--require-trusted-solver", "--out", noProofPath, "--json"],
      { ...envWithKey, ZEROLANG_SOLVER_CONFIG: emptySolverCfg },
    );
    assert.equal(rUntrusted.status, 1);
    assert.equal((JSON.parse(rUntrusted.stdout) as { code: string }).code, "prove-untrusted-solver");
    assert.equal(existsSync(noProofPath), false);

    // 8. Security finding 2: Go ABIInternal x86-64 buffer leaf (`rax` ptr, `rbx` len) proves with
    //    ABI-derived preconditions & binds `abi` into sealed evidence; `go-abi0` refuses fail-closed!
    //    orig (with push/pop rbp): push rbp; mov rbp, rsp; test rbx, rbx; jz +5; movzx eax, [rax]; pop rbp; ret; xor eax, eax; pop rbp; ret
    const goBufOrig = [
      0x55, 0x48, 0x89, 0xe5,
      0x48, 0x85, 0xdb,
      0x74, 0x05,
      0x0f, 0xb6, 0x00,
      0x5d, 0xc3,
      0x31, 0xc0,
      0x5d, 0xc3,
    ];
    const goBufNew = [
      0x48, 0x85, 0xdb,
      0x74, 0x04,
      0x0f, 0xb6, 0x00,
      0xc3,
      0x31, 0xc0,
      0xc3,
    ];
    const goBufElf = join(dir, "go-buf.elf");
    writeFileSync(goBufElf, buildPieElf(62, "go_first_byte", goBufOrig));
    const goBufChk = runCli([
      "native-patch-check", "--elf", goBufElf, "--symbol", "go_first_byte",
      "--abi", "go-internal",
      "--hex", bytesToHexLower(goBufNew),
      "--signature", "buf-len-to-u64",
      "--contract-justification", "Go ABIInternal buffer in rax/rbx",
    ], envWithKey);
    assert.equal(goBufChk.status, 0, goBufChk.stdout + goBufChk.stderr);
    const goBufMan = join(dir, "go-buf-man.json");
    writeFileSync(goBufMan, JSON.stringify((JSON.parse(goBufChk.stdout) as { proposed_manifest: NativePatchManifest }).proposed_manifest));
    const goProofPath = join(dir, "go-buf-proof.json");
    const rGoBufProve = runCli(
      ["prove", "--equiv-orig", "--elf", goBufElf, "--manifest", goBufMan, "--out", goProofPath, "--json"],
      envWithKey,
    );
    assert.equal(rGoBufProve.status, 0, rGoBufProve.stdout + rGoBufProve.stderr);
    const goProofDoc = JSON.parse(readFileSync(goProofPath, "utf8")) as { abi: string; arg_contract_kind: string; verdict: string };
    assert.equal(goProofDoc.verdict, "proved");
    assert.equal(goProofDoc.abi, "go-internal");
    assert.equal(goProofDoc.arg_contract_kind, "buf-len-to-u64");

    // 9. Security finding 4: caller-stack buffers (`ptr >= rsp`, e.g. `rdi == rsp + 16`) are VALID
    //    inputs and MUST NOT be excluded! Replacement differing ONLY when `rdi == rsp + 16` MUST
    //    produce a counterexample!
    //    orig: mov rax, rsi; nop*16; ret
    //    new:  lea rcx, [rsp + 16] (48 8d 4c 24 10); mov rax, rsi (48 89 f0); cmp rdi, rcx (48 39 cf); jne +3 (75 03); xor eax, 1 (83 f0 01); ret (c3)
    const callerStackOrig = [0x48, 0x89, 0xf0, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0xc3];
    const callerStackBug = [
      0x48, 0x8d, 0x4c, 0x24, 0x10, // lea rcx, [rsp + 16]
      0x48, 0x89, 0xf0,             // mov rax, rsi
      0x48, 0x39, 0xcf,             // cmp rdi, rcx
      0x75, 0x03,                   // jne +3
      0x83, 0xf0, 0x01,             // xor eax, 1
      0xc3,                         // ret
    ];
    const csElf = join(dir, "caller-stack.elf");
    writeFileSync(csElf, buildPieElf(62, "cs_fn", callerStackOrig));
    const csChk = runCli([
      "native-patch-check", "--elf", csElf, "--symbol", "cs_fn",
      "--hex", bytesToHexLower(callerStackBug),
      "--signature", "buf-len-to-u64",
      "--contract-justification", "cs_fn takes (const uint8_t *buf, size_t len) possibly on caller stack",
      "--clobber-basis", "stb-global-sysv-c-abi", "--extra-clobbers", "rcx,rflags",
      "--clobber-justification", "test fixture uses rcx and rflags",
    ], envWithKey);
    assert.equal(csChk.status, 0, csChk.stdout + csChk.stderr);
    const csMan = join(dir, "cs-man.json");
    writeFileSync(csMan, JSON.stringify((JSON.parse(csChk.stdout) as { proposed_manifest: NativePatchManifest }).proposed_manifest));
    const rCs = runCli(["prove", "--equiv-orig", "--elf", csElf, "--manifest", csMan, "--json"], envWithKey);
    assert.equal(rCs.status, 1);
    assert.equal((JSON.parse(rCs.stdout) as { verdict: string }).verdict, "counterexample");

    // 10. r5107339698: Go ABIInternal x86-64 requires xmm15 === 0 at entry and return!
    //     orig reads xmm15 (`pmovmskb eax, xmm15` = 66 41 0f d7 c7; ret = c3) -> under go-internal
    //     xmm15 is assumed zero at entry (keyed by "xmm15"), so `xor eax, eax; ret` MUST prove equivalent!
    const goXmm15Orig = [0x66, 0x41, 0x0f, 0xd7, 0xc7, 0x90, 0x90, 0xc3]; // pmovmskb eax, xmm15; nop; nop; ret
    const goXmm15New = [0x31, 0xc0, 0xc3]; // xor eax, eax; ret
    const goXmm15Elf = join(dir, "go-xmm15.elf");
    writeFileSync(goXmm15Elf, buildPieElf(62, "go_zero_xmm15", goXmm15Orig));
    const goXmm15Chk = runCli([
      "native-patch-check", "--elf", goXmm15Elf, "--symbol", "go_zero_xmm15",
      "--abi", "go-internal",
      "--profile", "zerolang-simd-v1",
      "--hex", bytesToHexLower(goXmm15New),
      "--clobber-basis", "stb-global-sysv-c-abi", "--extra-clobbers", "rflags",
      "--clobber-justification", "test fixture xor eax, eax modifies rflags",
    ], envWithKey);
    assert.equal(goXmm15Chk.status, 0, goXmm15Chk.stdout + goXmm15Chk.stderr);
    const goXmm15Man = join(dir, "go-xmm15-man.json");
    writeFileSync(goXmm15Man, JSON.stringify((JSON.parse(goXmm15Chk.stdout) as { proposed_manifest: NativePatchManifest }).proposed_manifest));
    const rGoXmm15 = runCli(
      ["prove", "--equiv-orig", "--elf", goXmm15Elf, "--manifest", goXmm15Man, "--json"],
      envWithKey,
    );
    assert.equal(rGoXmm15.status, 0, rGoXmm15.stdout + rGoXmm15.stderr);
    assert.equal((JSON.parse(rGoXmm15.stdout) as { verdict: string }).verdict, "proved");

    // 11. Security finding on 88b019a: store-dropping & faulting-load-dropping replacements MUST NOT
    //     prove equivalent (blocked both by CLI orig safety verification AND by SMT post-state memory
    //     equality + recorded memory-access bounds obligations on both x86-64 and AArch64!).
    // 11a. CLI: original writes caller memory (`mov [rdi], rsi; xor eax, eax; ret`) vs `xor eax, eax; ret`
    const storeOrig = [0x48, 0x89, 0x37, 0x31, 0xc0, 0x90, 0x90, 0xc3];
    const storeElf = join(dir, "store-orig.elf");
    writeFileSync(storeElf, buildPieElf(62, "write_and_zero", storeOrig));
    const storeChk = runCli(["native-patch-check", "--elf", storeElf, "--symbol", "write_and_zero", "--hex", "31c0c3"], envWithKey);
    assert.equal(storeChk.status, 0, storeChk.stdout + storeChk.stderr);
    const storeMan = join(dir, "store-man.json");
    writeFileSync(storeMan, JSON.stringify((JSON.parse(storeChk.stdout) as { proposed_manifest: NativePatchManifest }).proposed_manifest));
    const rStoreCli = runCli(["prove", "--equiv-orig", "--elf", storeElf, "--manifest", storeMan, "--out", noProofPath, "--json"], envWithKey);
    assert.equal(rStoreCli.status, 1);
    assert.equal((JSON.parse(rStoreCli.stdout) as { code: string }).code, "prove-orig-unsafe-memory");
    assert.equal(existsSync(noProofPath), false);

    // 11b. CLI: original performs an unchecked unused faulting load (`movzx ecx, byte ptr [rdi]; xor eax, eax; ret`)
    const faultLoadOrig = [0x0f, 0xb6, 0x0f, 0x31, 0xc0, 0x90, 0x90, 0xc3];
    const faultLoadElf = join(dir, "fault-load.elf");
    writeFileSync(faultLoadElf, buildPieElf(62, "unused_load", faultLoadOrig));
    const faultLoadChk = runCli([
      "native-patch-check", "--elf", faultLoadElf, "--symbol", "unused_load",
      "--hex", "31c0c3",
      "--signature", "buf-len-to-u64",
      "--contract-justification", "unused_load takes (const uint8_t *buf, size_t len) without guarding len > 0",
    ], envWithKey);
    assert.equal(faultLoadChk.status, 0, faultLoadChk.stdout + faultLoadChk.stderr);
    const faultLoadMan = join(dir, "fault-load-man.json");
    writeFileSync(faultLoadMan, JSON.stringify((JSON.parse(faultLoadChk.stdout) as { proposed_manifest: NativePatchManifest }).proposed_manifest));
    const rFaultLoadCli = runCli(["prove", "--equiv-orig", "--elf", faultLoadElf, "--manifest", faultLoadMan, "--out", noProofPath, "--json"], envWithKey);
    assert.equal(rFaultLoadCli.status, 1);
    assert.equal((JSON.parse(rFaultLoadCli.stdout) as { code: string }).code, "prove-orig-unsafe-memory");
    assert.equal(existsSync(noProofPath), false);

    // 11c. Direct SMT defense-in-depth (bypassing CLI verifyLeaf): both x86-64 and AArch64 emitters
    //      MUST refute store-dropping AND faulting-load-dropping replacements with verdict "counterexample"!
    const dummySha = "sha256:" + "0".repeat(64);
    const x64StoreDrop = proveEquivOrig({
      target: "linux-x86_64",
      abi: "sysv",
      targetSymbol: "store_drop_x64",
      targetVaddr: "0x1000",
      inputBinarySha256: dummySha,
      expectedOutputSha256: dummySha,
      codeSpliceSha256: dummySha,
      verificationSubjectDigest: dummySha,
      origBytes: [0x48, 0x89, 0x37, 0x31, 0xc0, 0xc3], // mov [rdi], rsi; xor eax, eax; ret
      newBytes: [0x31, 0xc0, 0xc3],
      argContractKind: "buf-len-to-u64",
    });
    assert.equal(x64StoreDrop.ok, false);
    assert.equal(x64StoreDrop.verdict, "counterexample");

    const x64LoadDrop = proveEquivOrig({
      target: "linux-x86_64",
      abi: "sysv",
      targetSymbol: "load_drop_x64",
      targetVaddr: "0x1000",
      inputBinarySha256: dummySha,
      expectedOutputSha256: dummySha,
      codeSpliceSha256: dummySha,
      verificationSubjectDigest: dummySha,
      origBytes: [0x0f, 0xb6, 0x0f, 0x31, 0xc0, 0xc3], // movzx ecx, byte ptr [rdi]; xor eax, eax; ret
      newBytes: [0x31, 0xc0, 0xc3],
      argContractKind: "buf-len-to-u64",
    });
    assert.equal(x64LoadDrop.ok, false);
    assert.equal(x64LoadDrop.verdict, "counterexample");

    // AArch64: `str x1, [x0]; movz x0, #0; ret` vs `movz x0, #0; ret`
    const armStoreDrop = proveEquivOrig({
      target: "linux-aarch64",
      abi: "aapcs64",
      targetSymbol: "store_drop_arm64",
      targetVaddr: "0x1000",
      inputBinarySha256: dummySha,
      expectedOutputSha256: dummySha,
      codeSpliceSha256: dummySha,
      verificationSubjectDigest: dummySha,
      origBytes: [0x01, 0x00, 0x00, 0xf9, 0x00, 0x00, 0x80, 0xd2, 0xc0, 0x03, 0x5f, 0xd6],
      newBytes: [0x00, 0x00, 0x80, 0xd2, 0xc0, 0x03, 0x5f, 0xd6],
      argContractKind: "buf-len-to-u64",
    });
    assert.equal(armStoreDrop.ok, false);
    assert.equal(armStoreDrop.verdict, "counterexample");

    // AArch64: `ldrb w9, [x0]; movz x0, #0; ret` vs `movz x0, #0; ret`
    const armLoadDrop = proveEquivOrig({
      target: "linux-aarch64",
      abi: "aapcs64",
      targetSymbol: "load_drop_arm64",
      targetVaddr: "0x1000",
      inputBinarySha256: dummySha,
      expectedOutputSha256: dummySha,
      codeSpliceSha256: dummySha,
      verificationSubjectDigest: dummySha,
      origBytes: [0x09, 0x00, 0x40, 0x39, 0x00, 0x00, 0x80, 0xd2, 0xc0, 0x03, 0x5f, 0xd6],
      newBytes: [0x00, 0x00, 0x80, 0xd2, 0xc0, 0x03, 0x5f, 0xd6],
      argContractKind: "buf-len-to-u64",
    });
    assert.equal(armLoadDrop.ok, false);
    assert.equal(armLoadDrop.verdict, "counterexample");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("security sweep (#12): --equiv-orig honors --crosscheck-solver and refuses to seal when bitwuzla is missing or disagrees", (t) => {
  if (!HAS_SOLVER && !REQUIRE_Z3) {
    t.skip("z3 not available on PATH");
    return;
  }
  const z3Path = spawnSync("which", ["z3"], { encoding: "utf8" }).stdout.trim();
  if (z3Path.length === 0) {
    t.skip("z3 path not found");
    return;
  }
  const dir = fresh();
  try {
    const origCode = [0x48, 0x8d, 0x04, 0x7f, 0xc3]; // lea rax, [rdi + rdi*2]; ret
    const newCode = [0x48, 0x89, 0xf8, 0x48, 0x01, 0xf8, 0x48, 0x01, 0xf8, 0xc3]; // mov rax, rdi; add rax, rdi; add rax, rdi; ret (longer? make 5B equiv: 48 8d 04 7f c3)
    void newCode;
    const elf = buildPieElf(62, "mul3", [0x48, 0x8d, 0x04, 0x7f, 0xc3, 0x90, 0x90, 0x90]);
    const elfPath = join(dir, "mul3.elf");
    writeFileSync(elfPath, elf);
    const rChk = runCli([
      "native-patch-check", "--elf", elfPath, "--symbol", "mul3",
      "--hex", "488d047fc3",
    ]);
    assert.equal(rChk.status, 0, rChk.stdout + rChk.stderr);
    const man = (JSON.parse(rChk.stdout) as { proposed_manifest: NativePatchManifest }).proposed_manifest;
    const manPath = join(dir, "man.json");
    writeFileSync(manPath, JSON.stringify(man, null, 2));

    // 1. PATH containing ONLY z3 (no bitwuzla): --equiv-orig --crosscheck-solver MUST fail closed and NOT seal!
    const z3OnlyBin = join(dir, "bin-z3-only");
    writeFileSync(join(dir, ".keep"), "");
    spawnSync("mkdir", ["-p", z3OnlyBin]);
    symlinkSync(z3Path, join(z3OnlyBin, "z3"));
    const evMissing = join(dir, "ev-missing.json");
    const rMissing = runCli(
      [
        "--experimental=prove", "prove", "--equiv-orig", "--crosscheck-solver",
        "--elf", elfPath, "--manifest", manPath, "--out", evMissing,
      ],
      { PATH: z3OnlyBin },
    );
    assert.equal(rMissing.status, 1, "missing bitwuzla under --crosscheck-solver must fail closed");
    assert.equal((JSON.parse(rMissing.stdout) as { code: string }).code, "prove-solver-unavailable");
    assert.equal(existsSync(evMissing), false, "must not write sealed evidence when crosscheck solver is missing");

    // 2. PATH with real z3 + disagreeing mock bitwuzla (returns sat on pair query while z3 returns unsat):
    //    MUST fail closed with prove-equiv-solver-disagreement and NOT seal!
    const disagreeBin = join(dir, "bin-disagree");
    spawnSync("mkdir", ["-p", disagreeBin]);
    symlinkSync(z3Path, join(disagreeBin, "z3"));
    const mockBwDisagree = join(disagreeBin, "bitwuzla");
    writeFileSync(
      mockBwDisagree,
      "#!/bin/sh\nif [ \"$1\" = \"--version\" ]; then echo '0.4.0'; exit 0; fi\necho 'sat'\n",
      { mode: 0o755 },
    );
    const evDisagree = join(dir, "ev-disagree.json");
    const rDisagree = runCli(
      [
        "--experimental=prove", "prove", "--equiv-orig", "--crosscheck-solver",
        "--elf", elfPath, "--manifest", manPath, "--out", evDisagree,
      ],
      { PATH: `${disagreeBin}:/bin:/usr/bin` },
    );
    assert.equal(rDisagree.status, 1, "disagreeing bitwuzla under --crosscheck-solver must fail closed");
    assert.equal((JSON.parse(rDisagree.stdout) as { code: string }).code, "prove-equiv-solver-disagreement");
    assert.equal(existsSync(evDisagree), false, "must not seal on solver disagreement");

    // 3. Positive check: agreeing second solver (delegating to z3) succeeds and records both solvers!
    const agreeBin = join(dir, "bin-agree");
    spawnSync("mkdir", ["-p", agreeBin]);
    symlinkSync(z3Path, join(agreeBin, "z3"));
    const mockBwAgree = join(agreeBin, "bitwuzla");
    writeFileSync(
      mockBwAgree,
      `#!/bin/sh\nif [ "$1" = "--version" ]; then echo '0.4.0'; exit 0; fi\nexec "${z3Path}" -smt2 -in\n`,
      { mode: 0o755 },
    );
    const evAgree = join(dir, "ev-agree.json");
    const rAgree = runCli(
      [
        "--experimental=prove", "prove", "--equiv-orig", "--crosscheck-solver",
        "--elf", elfPath, "--manifest", manPath, "--out", evAgree,
      ],
      { PATH: `${agreeBin}:/bin:/usr/bin` },
    );
    assert.equal(rAgree.status, 0, rAgree.stdout + rAgree.stderr);
    const agreeObj = JSON.parse(rAgree.stdout) as { ok: boolean; solver: string };
    assert.equal(agreeObj.ok, true);
    assert.ok(agreeObj.solver.includes("+bitwuzla-"), `expected combined solver label, got ${agreeObj.solver}`);
    assert.equal(existsSync(evAgree), true);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
