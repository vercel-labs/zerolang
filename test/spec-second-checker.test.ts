import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { test } from "node:test";

import { arbitrateKernelCheckedVerdicts, type SingleCheckerVerdict } from "../src/verify/checker-arbiter.ts";
import { decodeLeaf } from "../src/verify/decode-x64.ts";
import { verifyLeaf } from "../src/verify/index.ts";
import { LEAF_ARM64_PROFILE } from "../src/verify/isa-arm64.ts";
import { LEAF_PROFILE } from "../src/verify/isa-profile.ts";
import { parseHexWithMap } from "../src/verify/source-map.ts";
import {
  runSpecSecondChecker,
  SPEC_SECOND_CHECKER_ID,
} from "../src/verify/spec-second-checker.ts";
import { runCli } from "./harness.ts";

const REPO_ROOT = join(import.meta.dirname, "..");
const STMT_ID = "a".repeat(64);

function sha(bytes: readonly number[]): string {
  return createHash("sha256").update(Uint8Array.from(bytes)).digest("hex");
}

function loadHex(rel: string): readonly number[] {
  const full = join(REPO_ROOT, rel);
  const parsed = parseHexWithMap(readFileSync(full, "utf8"), full);
  assert.equal(parsed.ok, true);
  if (!parsed.ok) throw new Error("unreachable");
  return parsed.map.bytes;
}

test("spec-second-checker imports zero primary decoders or verifiers (strict independence)", () => {
  const src = readFileSync(join(REPO_ROOT, "src/verify/spec-second-checker.ts"), "utf8");
  assert.equal(/from\s+["'][^"']*decode-/.test(src), false, "spec-second-checker must never import decode-*.ts");
  assert.equal(/from\s+["'][^"']*cross-check/.test(src), false, "spec-second-checker must never import cross-check*.ts");
  assert.equal(/from\s+["'][^"']*\/index\.ts["']/.test(src), false, "spec-second-checker must never import verify/index.ts");
});

test("runSpecSecondChecker agrees with verifyLeaf on real x86-64 and AArch64 scalar catalog routines and passes arbitrateKernelCheckedVerdicts", () => {
  // Real x86-64 pure scalar catalog routine (`codec/hex_nibble@0.0.0`)
  const x64Bytes = loadHex("catalog/codec/hex_nibble@0.0.0/x86_64/code.hex");
  const primaryX64 = verifyLeaf(x64Bytes, LEAF_PROFILE);
  assert.equal(primaryX64.ok, true);

  const secondX64 = runSpecSecondChecker({
    arch: "linux-x86_64",
    bytes: x64Bytes,
    statement_id: STMT_ID,
  });
  assert.equal(secondX64.verdict.accepted, true, secondX64.reason ?? "");
  assert.equal(secondX64.verdict.checker_id, SPEC_SECOND_CHECKER_ID);
  assert.equal(secondX64.verdict.runtime, "independent_spec");

  const imgShaX64 = sha(x64Bytes);
  const arbX64 = arbitrateKernelCheckedVerdicts({
    expected_statement_id: STMT_ID,
    expected_image_sha256: imgShaX64,
    checker1_node: {
      checker_id: "zerolang-primary-verify-v1",
      runtime: "node",
      accepted: primaryX64.ok,
      statement_id: STMT_ID,
      image_sha256: imgShaX64,
      code: "ok",
    },
    checker1_strict: {
      checker_id: "zerolang-primary-verify-v1",
      runtime: "scriptc_strict",
      accepted: primaryX64.ok,
      statement_id: STMT_ID,
      image_sha256: imgShaX64,
      code: "ok",
    },
    checker2_spec: secondX64.verdict,
  });
  assert.equal(arbX64.ok, true, JSON.stringify(arbX64.reasons));
  assert.equal(arbX64.label, "kernel_checked_dual_runtime");

  // Real AArch64 pure scalar routine (`add x0, x0, x1; ret`)
  const armBytes = [0x00, 0x00, 0x01, 0x8b, 0xc0, 0x03, 0x5f, 0xd6];
  const primaryArm = verifyLeaf(armBytes, LEAF_ARM64_PROFILE);
  assert.equal(primaryArm.ok, true);

  const secondArm = runSpecSecondChecker({
    arch: "linux-aarch64",
    bytes: armBytes,
    statement_id: STMT_ID,
  });
  assert.equal(secondArm.verdict.accepted, true, secondArm.reason ?? "");
});

test("runSpecSecondChecker catches mutants that a compromised primary checker wrongly accepts and forces arbitrateKernelCheckedVerdicts fail-closed", () => {
  const cases: ReadonlyArray<{
    readonly label: string;
    readonly arch: "linux-x86_64" | "linux-aarch64";
    readonly bytes: readonly number[];
    readonly expectedCode: string;
  }> = [
    { label: "x64 syscall", arch: "linux-x86_64", bytes: [0x0f, 0x05, 0xc3], expectedCode: "spec2-disallowed-mnemonic" },
    { label: "x64 memory load", arch: "linux-x86_64", bytes: [0x48, 0x8b, 0x07, 0xc3], expectedCode: "spec2-memory-operand-forbidden" },
    { label: "x64 RIP-relative lea", arch: "linux-x86_64", bytes: [0x48, 0x8d, 0x05, 0x00, 0x00, 0x00, 0x00, 0xc3], expectedCode: "spec2-rip-relative-lea" },
    { label: "x64 OOB jmp", arch: "linux-x86_64", bytes: [0xeb, 0x40, 0xc3], expectedCode: "spec2-bad-branch-target" },
    { label: "x64 self-loop", arch: "linux-x86_64", bytes: [0xeb, 0xfe], expectedCode: "spec2-self-infinite-loop" },
    { label: "x64 fallthrough", arch: "linux-x86_64", bytes: [0x31, 0xc0], expectedCode: "spec2-unclosed-cfg" },
    { label: "arm64 svc", arch: "linux-aarch64", bytes: [0x01, 0x00, 0x00, 0xd4, 0xc0, 0x03, 0x5f, 0xd6], expectedCode: "spec2-disallowed-mnemonic" },
    { label: "arm64 ldr", arch: "linux-aarch64", bytes: [0x20, 0x00, 0x40, 0xf9, 0xc0, 0x03, 0x5f, 0xd6], expectedCode: "spec2-disallowed-mnemonic" },
    { label: "arm64 write x30", arch: "linux-aarch64", bytes: [0xfe, 0x03, 0x00, 0xaa, 0xc0, 0x03, 0x5f, 0xd6], expectedCode: "spec2-forbidden-reg-write" },
    { label: "arm64 ret x1", arch: "linux-aarch64", bytes: [0x20, 0x00, 0x5f, 0xd6], expectedCode: "spec2-disallowed-ret" },
    { label: "arm64 OOB branch", arch: "linux-aarch64", bytes: [0x10, 0x00, 0x00, 0x14, 0xc0, 0x03, 0x5f, 0xd6], expectedCode: "spec2-bad-branch-target" },
    { label: "arm64 fallthrough", arch: "linux-aarch64", bytes: [0x00, 0x00, 0x01, 0x8b], expectedCode: "spec2-unclosed-cfg" },
    { label: "arm64 NEON add v8.16b (callee-saved SIMD clobber)", arch: "linux-aarch64", bytes: [0x28, 0x85, 0x2a, 0x4e, 0xc0, 0x03, 0x5f, 0xd6], expectedCode: "spec2-simd-operand-forbidden" },
    { label: "arm64 NEON orr v8.16b (callee-saved SIMD clobber)", arch: "linux-aarch64", bytes: [0x28, 0x1d, 0xaa, 0x4e, 0xc0, 0x03, 0x5f, 0xd6], expectedCode: "spec2-simd-operand-forbidden" },
    { label: "arm64 NEON mov v8.16b, v0.16b", arch: "linux-aarch64", bytes: [0x08, 0x1c, 0xa0, 0x4e, 0xc0, 0x03, 0x5f, 0xd6], expectedCode: "spec2-simd-operand-forbidden" },
    // Termination regressions (x86-64 & AArch64): 2-instruction loop, conditional self-loop, and loop with conditional exit.
    { label: "x64 2-insn loop (nop; jmp -3)", arch: "linux-x86_64", bytes: [0x90, 0xeb, 0xfd, 0xc3], expectedCode: "spec2-non-terminating-cfg" },
    { label: "x64 conditional self-loop (jne -2; ret)", arch: "linux-x86_64", bytes: [0x75, 0xfe, 0xc3], expectedCode: "spec2-non-terminating-cfg" },
    { label: "x64 loop with conditional exit (test edi, edi; je +4; dec edi; jmp -6; ret)", arch: "linux-x86_64", bytes: [0x85, 0xff, 0x74, 0x04, 0xff, 0xcf, 0xeb, 0xf8, 0xc3], expectedCode: "spec2-non-terminating-cfg" },
    { label: "arm64 2-insn loop (nop; b -4; ret)", arch: "linux-aarch64", bytes: [0x1f, 0x20, 0x03, 0xd5, 0xff, 0xff, 0xff, 0x17, 0xc0, 0x03, 0x5f, 0xd6], expectedCode: "spec2-non-terminating-cfg" },
    { label: "arm64 conditional self-loop (cbnz x0, +0; ret)", arch: "linux-aarch64", bytes: [0x00, 0x00, 0x00, 0xb5, 0xc0, 0x03, 0x5f, 0xd6], expectedCode: "spec2-non-terminating-cfg" },
    { label: "arm64 loop with conditional exit (cbz x0, +12; sub x0, x0, #1; b -8; ret)", arch: "linux-aarch64", bytes: [0x60, 0x00, 0x00, 0xb4, 0x00, 0x04, 0x00, 0xd1, 0xfe, 0xff, 0xff, 0x17, 0xc0, 0x03, 0x5f, 0xd6], expectedCode: "spec2-non-terminating-cfg" },
    // Security hardening regressions
    { label: "x64 clobber rsp", arch: "linux-x86_64", bytes: [0x48, 0x31, 0xe4, 0xc3], expectedCode: "spec2-forbidden-reg-write" },
    { label: "x64 clobber rbx", arch: "linux-x86_64", bytes: [0x48, 0x31, 0xdb, 0xc3], expectedCode: "spec2-forbidden-reg-write" },
    { label: "x64 xchg rax r12", arch: "linux-x86_64", bytes: [0x49, 0x94, 0xc3], expectedCode: "spec2-forbidden-reg-write" },
    { label: "x64 trapping div", arch: "linux-x86_64", bytes: [0x48, 0xf7, 0xf6, 0xc3], expectedCode: "spec2-disallowed-mnemonic" },
    { label: "x64 2-insn infinite loop", arch: "linux-x86_64", bytes: [0x90, 0xeb, 0xfd], expectedCode: "spec2-non-terminating-cfg" },
    { label: "arm64 read x18", arch: "linux-aarch64", bytes: [0xe0, 0x03, 0x12, 0xaa, 0xc0, 0x03, 0x5f, 0xd6], expectedCode: "spec2-forbidden-reg-write" },
    { label: "arm64 write x19", arch: "linux-aarch64", bytes: [0xf3, 0x03, 0x00, 0xaa, 0xc0, 0x03, 0x5f, 0xd6], expectedCode: "spec2-forbidden-reg-write" },
    { label: "arm64 2-insn infinite loop", arch: "linux-aarch64", bytes: [0x1f, 0x20, 0x03, 0xd5, 0xff, 0xff, 0xff, 0x17], expectedCode: "spec2-non-terminating-cfg" },
  ];

  for (const tc of cases) {
    const res = runSpecSecondChecker({ arch: tc.arch, bytes: tc.bytes, statement_id: STMT_ID });
    assert.equal(res.verdict.accepted, false, `${tc.label} must be refused by checker2_spec`);
    assert.equal(res.verdict.code, tc.expectedCode, `${tc.label}: got ${res.verdict.code}`);

    // Simulate a buggy primary checker wrongly accepting the mutant: arbiter MUST reject!
    const imgSha = sha(tc.bytes);
    const buggyPrimary = (runtime: "node" | "scriptc_strict"): SingleCheckerVerdict => ({
      checker_id: "buggy-primary-mutant",
      runtime,
      accepted: true,
      statement_id: STMT_ID,
      image_sha256: imgSha,
      code: "ok",
    });
    const arb = arbitrateKernelCheckedVerdicts({
      expected_statement_id: STMT_ID,
      expected_image_sha256: imgSha,
      checker1_node: buggyPrimary("node"),
      checker1_strict: buggyPrimary("scriptc_strict"),
      checker2_spec: res.verdict,
    });
    assert.equal(arb.ok, false, `${tc.label}: arbiter must reject when checker2_spec catches mutant`);
    assert.equal(arb.label, "rejected");
  }

  // Input size ceiling and statement_id validation
  const oversized = new Array<number>(65_537).fill(0x90);
  const resOver = runSpecSecondChecker({ arch: "linux-x86_64", bytes: oversized, statement_id: STMT_ID });
  assert.equal(resOver.verdict.accepted, false);
  assert.equal(resOver.verdict.code, "spec2-input-too-large");

  const resBadStmt = runSpecSecondChecker({ arch: "linux-x86_64", bytes: [0xc3], statement_id: "not-a-sha256" });
  assert.equal(resBadStmt.verdict.accepted, false);
  assert.equal(resBadStmt.verdict.code, "spec2-invalid-statement-id");
});

test("CLI: zero verify-leaf --second-checker runs independent spec second checker and fails closed on disagreement", () => {
  // 1. Positive (x86-64 scalar leaf): `xor eax, eax; ret` passes both primary and second checker.
  const x64Ok = runCli(["verify-leaf", "--hex", "31 c0 c3", "--second-checker"]);
  assert.equal(x64Ok.status, 0, x64Ok.stdout + x64Ok.stderr);
  const jX64 = JSON.parse(x64Ok.stdout) as {
    ok: boolean;
    second_checker?: { checker_id: string; accepted: boolean; code: string; insnCount: number };
  };
  assert.equal(jX64.ok, true);
  assert.equal(jX64.second_checker?.checker_id, SPEC_SECOND_CHECKER_ID);
  assert.equal(jX64.second_checker?.accepted, true);
  assert.equal(jX64.second_checker?.insnCount, 2);

  // 2. Positive (AArch64 scalar leaf): `add x0, x0, x1; ret` passes both primary and second checker.
  const armOk = runCli(["verify-leaf", "--target", "linux-aarch64", "--hex", "00 00 01 8b c0 03 5f d6", "--second-checker"]);
  assert.equal(armOk.status, 0, armOk.stdout + armOk.stderr);
  const jArm = JSON.parse(armOk.stdout) as typeof jX64;
  assert.equal(jArm.ok, true);
  assert.equal(jArm.second_checker?.accepted, true);

  // 3. Negative (disagreement fail-closed): memory-reading leaf (`catalog/core/memchr@0.0.0/x86_64/code.hex`)
  //    passes primary verifier but is outside scalar-only spec2 -> MUST fail closed with second-checker-rejected.
  const disagree = runCli(["verify-leaf", "--file", "catalog/core/memchr@0.0.0/x86_64/code.hex", "--second-checker"]);
  assert.equal(disagree.status, 1, disagree.stdout + disagree.stderr);
  const jDis = JSON.parse(disagree.stdout) as {
    ok: boolean;
    code?: string;
    second_checker?: { accepted: boolean; code: string };
  };
  assert.equal(jDis.ok, false);
  assert.equal(jDis.code, "second-checker-rejected");
  assert.equal(jDis.second_checker?.accepted, false);

  // 4. Positive + Negative (--scope + --second-checker security regression):
  //    Passing --scope MUST NOT bypass --second-checker!
  const scopedOk = runCli(["verify-leaf", "--hex", "31 c0 c3", "--scope", "0x0..0x3", "--second-checker"]);
  assert.equal(scopedOk.status, 0, scopedOk.stdout + scopedOk.stderr);
  const jScopedOk = JSON.parse(scopedOk.stdout) as typeof jX64;
  assert.equal(jScopedOk.ok, true);
  assert.equal(jScopedOk.second_checker?.accepted, true);

  //    memchr passes primary verify-leaf with --scope, so combining --scope + --second-checker
  //    MUST still fail closed with exit 1 and code "second-checker-rejected" (both full and --compact).
  const scopedPrimaryOnly = runCli(["verify-leaf", "--file", "catalog/core/memchr@0.0.0/x86_64/code.hex", "--scope", "0x0..0x4"]);
  assert.equal(scopedPrimaryOnly.status, 0, scopedPrimaryOnly.stdout + scopedPrimaryOnly.stderr);

  const scopedDisagree = runCli([
    "verify-leaf",
    "--file", "catalog/core/memchr@0.0.0/x86_64/code.hex",
    "--scope", "0x0..0x4",
    "--second-checker",
  ]);
  assert.equal(scopedDisagree.status, 1, "--scope + --second-checker must fail closed on second-checker rejection");
  const jScopedDis = JSON.parse(scopedDisagree.stdout) as typeof jDis;
  assert.equal(jScopedDis.ok, false);
  assert.equal(jScopedDis.code, "second-checker-rejected");
  assert.equal(jScopedDis.second_checker?.accepted, false);

  const scopedCompactDisagree = runCli([
    "verify-leaf",
    "--file", "catalog/core/memchr@0.0.0/x86_64/code.hex",
    "--scope", "0x0..0x4",
    "--second-checker",
    "--compact",
  ]);
  assert.equal(scopedCompactDisagree.status, 1, "--scope + --second-checker --compact must fail closed");
  const jScopedCompactDis = JSON.parse(scopedCompactDisagree.stdout) as typeof jDis;
  assert.equal(jScopedCompactDis.ok, false);
  assert.equal(jScopedCompactDis.code, "second-checker-rejected");
  assert.equal(jScopedCompactDis.second_checker?.accepted, false);
});

test("x86-64 second checker rejects invalid encodings (illegal prefixes/opcodes/ModRM) and agrees with primary decoder on fuzz sweep", () => {
  const invalidEncodings: ReadonlyArray<{ readonly label: string; readonly bytes: readonly number[] }> = [
    { label: "LOCK nop", bytes: [0xf0, 0x90, 0xc3] },
    { label: "LOCK ret", bytes: [0xf0, 0xc3] },
    { label: "LOCK xor reg, reg", bytes: [0xf0, 0x31, 0xc0, 0xc3] },
    { label: "LOCK lea [rax]", bytes: [0xf0, 0x8d, 0x00, 0xc3] },
    { label: "LOCK jmp", bytes: [0xf0, 0xeb, 0x00, 0xc3] },
    { label: "LOCK cmove", bytes: [0xf0, 0x0f, 0x44, 0xc0, 0xc3] },
    { label: "LOCK 0f 1f nop", bytes: [0xf0, 0x0f, 0x1f, 0xc0, 0xc3] },
    { label: "lea reg, reg (mod=3 #UD)", bytes: [0x8d, 0xc0, 0xc3] },
    { label: "REX.W lea reg, reg (mod=3 #UD)", bytes: [0x48, 0x8d, 0xc0, 0xc3] },
    { label: "0x63 without REX.W (arpl)", bytes: [0x63, 0xc0, 0xc3] },
    { label: "66 0x63 without REX.W", bytes: [0x66, 0x63, 0xc0, 0xc3] },
    { label: "16-bit ret (66 c3)", bytes: [0x66, 0xc3] },
    { label: "66 on 8-bit ALU op", bytes: [0x66, 0x00, 0xc0, 0xc3] },
    { label: "66 on short jmp", bytes: [0x66, 0xeb, 0x00, 0xc3] },
    { label: "66 on jcc", bytes: [0x66, 0x74, 0x00, 0xc3] },
    { label: "66 + REX.W on scalar ALU", bytes: [0x66, 0x48, 0x31, 0xc0, 0xc3] },
    { label: "66 + REX.W on lea", bytes: [0x66, 0x48, 0x8d, 0x00, 0xc3] },
    { label: "66 + REX.W on ret", bytes: [0x66, 0x48, 0xc3] },
    { label: "66 + REX.W on multi-byte nop", bytes: [0x66, 0x48, 0x0f, 0x1f, 0x00, 0xc3] },
    { label: "no-op REX on ret (40 c3)", bytes: [0x40, 0xc3] },
    { label: "unused REX.B on ret (41 c3)", bytes: [0x41, 0xc3] },
    { label: "unused REX.W on jmp (48 eb 00)", bytes: [0x48, 0xeb, 0x00, 0xc3] },
    { label: "no-op REX on add al, al (40 00 c0)", bytes: [0x40, 0x00, 0xc0, 0xc3] },
    { label: "unused REX.X without SIB (42 31 c0)", bytes: [0x42, 0x31, 0xc0, 0xc3] },
    { label: "unused REX.R on nop (44 90)", bytes: [0x44, 0x90, 0xc3] },
  ];

  for (const tc of invalidEncodings) {
    assert.equal(decodeLeaf(tc.bytes).ok, false, `primary decoder expected to reject ${tc.label}`);
    const r2 = runSpecSecondChecker({ arch: "linux-x86_64", bytes: tc.bytes, statement_id: STMT_ID });
    assert.equal(r2.verdict.accepted, false, `second checker must reject invalid encoding: ${tc.label}`);
  }

  // Positive controls: valid canonical encodings still accepted
  const validEncodings: ReadonlyArray<{ readonly label: string; readonly bytes: readonly number[]; readonly checkVerifyLeaf?: boolean }> = [
    { label: "canonical 66 90 nop + ret", bytes: [0x66, 0x90, 0xc3] },
    { label: "canonical 48 90 nop + ret", bytes: [0x48, 0x90, 0xc3] },
    { label: "REX.W multi-byte nop reg (48 0f 1f c0) + xor eax,eax + ret", bytes: [0x48, 0x0f, 0x1f, 0xc0, 0x31, 0xc0, 0xc3], checkVerifyLeaf: true },
    { label: "REX.W multi-byte nop mem (48 0f 1f 00) + xor eax,eax + ret", bytes: [0x48, 0x0f, 0x1f, 0x00, 0x31, 0xc0, 0xc3], checkVerifyLeaf: true },
    { label: "66 multi-byte nop (66 0f 1f 00) + xor eax,eax + ret", bytes: [0x66, 0x0f, 0x1f, 0x00, 0x31, 0xc0, 0xc3], checkVerifyLeaf: true },
    { label: "REX renaming spl (40 88 e0)", bytes: [0x40, 0x88, 0xe0, 0xc3] },
    { label: "REX.W movsxd rax, edi", bytes: [0x48, 0x63, 0xc7, 0xc3], checkVerifyLeaf: true },
    { label: "64-bit lea rax, [rdi + rsi*2]", bytes: [0x48, 0x8d, 0x04, 0x77, 0xc3], checkVerifyLeaf: true },
  ];
  for (const tc of validEncodings) {
    assert.equal(decodeLeaf(tc.bytes).ok, true, `primary decoder expected to accept ${tc.label}`);
    if (tc.checkVerifyLeaf === true) {
      const vl = verifyLeaf(tc.bytes, LEAF_PROFILE);
      assert.equal(vl.ok, true, `verifyLeaf expected to accept ${tc.label}: ${vl.code}: ${vl.message}`);
    }
    const r2 = runSpecSecondChecker({ arch: "linux-x86_64", bytes: tc.bytes, statement_id: STMT_ID });
    assert.equal(r2.verdict.accepted, true, `second checker should accept valid ${tc.label}: ${r2.reason ?? ""}`);
  }

  // Deterministic fuzz-style negative sweep: no encoding accepted by second checker may be rejected by primary decoder.
  let seed = 0x13579bdf;
  const rng = (): number => {
    seed = (Math.imul(seed, 1664525) + 1013904223) >>> 0;
    return seed;
  };
  const prefixPool: readonly (readonly number[])[] = [
    [], [0x66], [0x67], [0xf0], [0xf2], [0xf3],
    [0x40], [0x41], [0x42], [0x44], [0x48], [0x49], [0x4c], [0x4f],
    [0x66, 0x48], [0xf3, 0x48], [0xf2, 0x48], [0x2e], [0x3e], [0x64], [0x65],
  ];
  const checkNoAcceptOnPrimaryReject = (bytes: readonly number[], tag: string): void => {
    const r2 = runSpecSecondChecker({ arch: "linux-x86_64", bytes, statement_id: STMT_ID });
    if (!r2.verdict.accepted) return;
    const d1 = decodeLeaf(bytes);
    if (!d1.ok) {
      const hex = bytes.map((b) => b.toString(16).padStart(2, "0")).join(" ");
      assert.fail(`second checker accepted invalid encoding (${tag}: ${hex}) rejected by primary decoder (${d1.code}: ${d1.message})`);
    }
  };

  // Targeted prefix x opcode sweep
  for (let pi = 0; pi < prefixPool.length; pi++) {
    const pfx = prefixPool[pi]!;
    for (let op = 0; op < 256; op++) {
      checkNoAcceptOnPrimaryReject([...pfx, op, 0xc3], "1B");
      checkNoAcceptOnPrimaryReject([...pfx, op, 0xc0, 0xc3], "1B+modrm3");
      checkNoAcceptOnPrimaryReject([...pfx, op, 0x00, 0xc3], "1B+modrm0");
      checkNoAcceptOnPrimaryReject([...pfx, 0x0f, op, 0xc0, 0xc3], "2B+modrm3");
    }
  }
  // 20,000 pseudo-random byte streams ending in ret
  for (let t = 0; t < 20_000; t++) {
    const len = 1 + (rng() % 8);
    const bytes: number[] = [];
    for (let k = 0; k < len; k++) bytes.push(rng() & 0xff);
    bytes.push(0xc3);
    checkNoAcceptOnPrimaryReject(bytes, `rand#${String(t)}`);
  }
});
