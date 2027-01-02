import { test } from "node:test";
import assert from "node:assert/strict";

import { runCli } from "./harness.ts";
import { compareOperandRegisters, compareWithOracle, crossCheck } from "../src/verify/cross-check.ts";
import { decodeLeaf, type DecodedInsn } from "../src/verify/decode-x64.ts";
import { verifyLeaf, verifyLeafWithStates } from "../src/verify/index.ts";
import { AVX2_PROFILE, AVX512_PROFILE } from "../src/verify/isa-profile.ts";
import { decodeWithOracle } from "../src/verify/oracle-x64.ts";
import { parseHexInput } from "../src/verify/parse-hex.ts";

type VerifyReport = {
  ok: boolean;
  code: string;
  message: string;
  leaf: { bytes: number; sha256: string; hex: string; profile: string };
  facts: {
    bytes: number;
    instructions: number;
    loops: number;
    stackBytes: number;
    calleeSavedUsed: string[];
    branches: number;
  } | null;
  instructions: { offset: number; length: number; bytesHex: string; opClass: string }[];
  oracle: { used: boolean; name: string | null; checked: number };
  offset: number | null;
  bytesHex: string | null;
  violatedInvariant: string | null;
};

function verify(hex: string): { status: number; report: VerifyReport } {
  const result = runCli(["verify-leaf", "--hex", hex]);
  return { status: result.status, report: JSON.parse(result.stdout) as VerifyReport };
}

function hexBytesOf(hex: string): number[] {
  return hex.trim().split(/\s+/).map((piece) => Number.parseInt(piece, 16));
}

// Hand-authored leaf bytes. Nothing here is produced by an assembler.

const ARITHMETIC = "31 c0 c3";

// xor eax,eax; test rsi,rsi; jz ret; xor edx,edx; loop: cmp byte [rdi+rdx],0x0a;
// jne skip; inc rax; skip: inc rdx; cmp rdx,rsi; jb loop; ret
const LF_COUNTER =
  "31 c0 48 85 f6 74 13 31 d2 80 3c 17 0a 75 03 48 ff c0 48 ff c2 48 39 f2 72 ef c3";

// xor eax,eax; test rsi,rsi; jz ret; xor edx,edx; loop: movzx ecx,[rdi+rdx];
// add rax,rcx; inc rdx; cmp rdx,rsi; jb loop; ret
const BYTE_SUM =
  "31 c0 48 85 f6 74 11 31 d2 0f b6 0c 17 48 01 c8 48 ff c2 48 39 f2 72 f1 c3";

// push rbx; mov rax,rbx; pop rbx; ret
const CALLEE_SAVED = "53 48 89 d8 5b c3";

const MOVABS = "48 b8 2a 00 00 00 00 00 00 00 c3";

// cmp rdx, rsi (48 39 f2): the r/m operand is the destination, so it is also the first operand
// the instruction computes with, and anything reading readsRegs in architectural order must see
// rdx before rsi. The encoding lists the ModRM reg field first, which is the source here.
test("cmp r/m, r lists its operands in architectural order", () => {
  const decoded = decodeLeaf([0x48, 0x39, 0xf2]) as { ok: true; insns: DecodedInsn[] };
  const cmp = decoded.insns[0] as DecodedInsn;
  assert.equal(cmp.opName, "cmp");
  assert.equal(cmp.dstReg, "rdx", "the r/m side is the destination");
  assert.equal(cmp.srcReg, "rsi", "the ModRM reg field is the source");
  assert.deepEqual(cmp.readsRegs, ["rdx", "rsi"], "and the architectural order is that subtraction's");
});

test("a scalar leaf verifies and both decoders agree", () => {
  const { status, report } = verify(ARITHMETIC);

  assert.equal(status, 0);
  assert.equal(report.ok, true);
  assert.equal(report.code, "verified");
  assert.equal(report.leaf.bytes, 3);
  assert.match(report.leaf.sha256, /^sha256:[0-9a-f]{64}$/);
  assert.equal(report.facts?.instructions, 2);
  assert.equal(report.oracle.used, true);
  assert.equal(report.oracle.checked, 2);
  assert.deepEqual(
    report.instructions.map((insn) => [insn.offset, insn.length, insn.opClass]),
    [
      [0, 2, "alu"],
      [2, 1, "ret"],
    ],
  );
});

test("a bottom-tested scan loop verifies with its bound proven", () => {
  const { status, report } = verify(LF_COUNTER);

  assert.equal(status, 0);
  assert.equal(report.facts?.loops, 1);
  assert.equal(report.facts?.branches, 3);
  assert.equal(report.facts?.bytes, 27);
});

test("a leaf that reads the input through its loop counter verifies", () => {
  const { status, report } = verify(BYTE_SUM);

  assert.equal(status, 0);
  assert.equal(report.facts?.loops, 1);
});

test("a callee-saved register that is saved and restored verifies", () => {
  const { status, report } = verify(CALLEE_SAVED);

  assert.equal(status, 0);
  assert.deepEqual(report.facts?.calleeSavedUsed, ["rbx"]);
  assert.equal(report.facts?.stackBytes, 8);
});

test("a leaf spills into the red zone and reloads what it stored", () => {
  // push rbx; mov [rsp-8],rdi; mov rax,[rsp-8]; pop rbx; ret
  const { status, report } = verify("53 48 89 7c 24 f8 48 8b 44 24 f8 5b c3");

  assert.equal(status, 0, report.message);
  assert.equal(report.facts?.stackBytes, 8);
  assert.deepEqual(report.facts?.calleeSavedUsed, ["rbx"]);
});

test("a 64-bit immediate leaf verifies", () => {
  const { status, report } = verify(MOVABS);

  assert.equal(status, 0);
  assert.equal(report.facts?.instructions, 2);
});

test("a 64-bit move states immediate only when exact and always preserves (immediateLo, immediateHi)", () => {
  const cases: {
    hex: string;
    immediate: number | null;
    u32: number | null;
    lo: number | null;
    hi: number | null;
  }[] = [
    { hex: "48 b8 2a 00 00 00 00 00 00 00", immediate: 42, u32: 42, lo: 42, hi: 0 },
    { hex: "48 b8 ff ff ff ff ff ff ff ff", immediate: -1, u32: null, lo: 0xffffffff, hi: 0xffffffff },
    { hex: "48 b8 ff ff ff ff 00 00 00 00", immediate: 4294967295, u32: 4294967295, lo: 0xffffffff, hi: 0 },
    { hex: "48 b8 00 00 00 00 01 00 00 00", immediate: 4294967296, u32: null, lo: 0, hi: 1 },
    { hex: "48 b8 33 6d 43 95 ff ff ff ff", immediate: -1790743245, u32: null, lo: 0x95436d33, hi: 0xffffffff },
    // Exact boundary 2^53 - 1 fits in `immediate` and `(immediateLo, immediateHi)`.
    { hex: "48 b8 ff ff ff ff ff ff 1f 00", immediate: Number.MAX_SAFE_INTEGER, u32: null, lo: 0xffffffff, hi: 0x001fffff },
    // Values a double cannot hold: `immediate` stays null rather than rounded,
    // while `(immediateLo, immediateHi)` preserves the exact 64-bit bitvector.
    { hex: "48 b8 00 00 00 00 00 00 20 00", immediate: null, u32: null, lo: 0, hi: 0x00200000 },
    { hex: "48 b8 01 00 00 00 00 00 20 00", immediate: null, u32: null, lo: 1, hi: 0x00200000 },
    { hex: "48 b8 ef cd ab 89 67 45 23 01", immediate: null, u32: null, lo: 0x89abcdef, hi: 0x01234567 },
    { hex: "48 b8 00 00 00 00 00 00 00 80", immediate: null, u32: null, lo: 0, hi: 0x80000000 },
    // Non-64-bit move does not set wide `(immediateLo, immediateHi)`.
    { hex: "b8 2a 00 00 00", immediate: 42, u32: 42, lo: null, hi: null },
  ];
  for (const entry of cases) {
    const decoded = decodeLeaf(hexBytesOf(entry.hex));
    if (decoded.ok === false) {
      assert.fail(`expected the decoder to accept ${entry.hex}: ${decoded.message}`);
    }
    const insn = decoded.insns[0] as DecodedInsn;
    assert.equal(insn.immediate, entry.immediate, entry.hex);
    assert.equal(insn.immediateU32, entry.u32, entry.hex);
    assert.equal(insn.immediateLo, entry.lo, entry.hex);
    assert.equal(insn.immediateHi, entry.hi, entry.hex);
  }
});

test("a test of the accumulator keeps the width it reads", () => {
  const shapes: { hex: string; dstReg: string; opWidth: number; immediate: number }[] = [
    { hex: "a8 80", dstReg: "al", opWidth: 8, immediate: -128 },
    { hex: "a9 01 00 00 00", dstReg: "eax", opWidth: 32, immediate: 1 },
    { hex: "48 a9 01 00 00 00", dstReg: "rax", opWidth: 64, immediate: 1 },
    { hex: "66 a9 01 00", dstReg: "ax", opWidth: 16, immediate: 1 },
  ];
  for (const shape of shapes) {
    const decoded = decodeLeaf(hexBytesOf(shape.hex));
    if (decoded.ok === false) {
      assert.fail(`expected the decoder to accept ${shape.hex}: ${decoded.message}`);
    }
    const insn = decoded.insns[0] as DecodedInsn;
    assert.equal(insn.dstReg, shape.dstReg, shape.hex);
    assert.equal(insn.opWidth, shape.opWidth, shape.hex);
    assert.equal(insn.immediate, shape.immediate, shape.hex);
  }
});

test("REX prefixes whose bits change the instruction verify", () => {
  // xor rax,r8; ret (REX.W and REX.R), mov r8d,ecx; ret (REX.B), and dl,dil; ret
  // (a bare REX, which renames dh to sil).
  for (const hex of ["4c 31 c0 c3", "41 89 c8 c3", "40 20 fa c3"]) {
    const { status, report } = verify(hex);

    assert.equal(status, 0, hex + ": " + report.message);
    assert.equal(report.ok, true);
  }
});

test("the group-1 forms 64-bit mode encodes verify", () => {
  // add al,0x05; ret; add eax,0x11223344; ret; and eax,0x7f; ret; sub rax,0x7f; ret
  for (const hex of ["80 c0 05 c3", "81 c0 44 33 22 11 c3", "83 e0 7f c3", "48 83 e8 7f c3"]) {
    const { status, report } = verify(hex);

    assert.equal(status, 0, hex + ": " + report.message);
    assert.equal(report.ok, true);
  }
});

test("instruction-framed hex with comments verifies, and comments are ignored", () => {
  const framed = "0000: 31 c0          ; xor eax, eax\n0002: c3              ; ret";
  const { status, report } = verify(framed);

  assert.equal(status, 0);
  assert.equal(report.leaf.hex, "31 c0 c3");

  const commented = "31 c0 ; this comment would encode a different instruction if it counted\nc3";
  const other = verify(commented);
  assert.equal(other.report.leaf.hex, "31 c0 c3");
  assert.equal(other.report.leaf.sha256, report.leaf.sha256);
});

const NEGATIVE: { name: string; hex: string; code: string; offset?: number }[] = [
  { name: "raw syscall", hex: "0f 05 c3", code: "opcode-not-allowed", offset: 0 },
  { name: "indirect jump", hex: "ff e0 c3", code: "opcode-not-allowed", offset: 0 },
  { name: "ud2 trap", hex: "0f 0b c3", code: "opcode-not-allowed", offset: 0 },
  { name: "VEX encoding", hex: "c5 f8 58 c0 c3", code: "opcode-not-allowed", offset: 0 },
  { name: "redundant prefix", hex: "66 66 90 c3", code: "opcode-not-allowed", offset: 0 },
  { name: "jump into mid-instruction", hex: "31 c0 eb fd", code: "entry-into-interior", offset: 2 },
  { name: "branch out of the leaf", hex: "eb 7f", code: "edge-out-of-range", offset: 0 },
  { name: "push without pop", hex: "53 31 c0 c3", code: "stack-imbalance", offset: 3 },
  { name: "fallthrough into padding", hex: "31 c0", code: "edge-into-trap", offset: 0 },
  { name: "truncated instruction", hex: "48", code: "undecodable", offset: 0 },
  { name: "loop with no progress", hex: "eb fe", code: "non-monotone-back-edge", offset: 0 },
  { name: "write into the input buffer", hex: "48 89 07 c3", code: "illegal-memory-access", offset: 0 },
  { name: "int3 trap padding", hex: "cc", code: "opcode-not-allowed", offset: 0 },
  // Soundness regressions. Each of these leaves was accepted before the fix.
  { name: "an input read after rdi was overwritten", hex: "31 c0 48 89 c7 8a 07 c3", code: "illegal-memory-access", offset: 5 },
  { name: "an input read at a displacement past the length", hex: "8a 87 00 10 00 00 c3", code: "illegal-memory-access", offset: 0 },
  { name: "a scan bounded by a constant instead of the input length", hex: "31 c0 31 d2 8a 0c 17 48 ff c2 48 83 fa 10 72 f4 c3", code: "illegal-memory-access", offset: 4 },
  { name: "a read-modify-write at the return address", hex: "48 83 04 24 01 c3", code: "illegal-memory-access", offset: 0 },
  { name: "a pop skipped on one path to the return", hex: "53 31 c0 eb 01 5b c3", code: "unreachable-instruction", offset: 5 },
  { name: "a saturating or as loop progress", hex: "31 c0 83 c8 01 48 39 c6 72 f8 c3", code: "non-monotone-back-edge", offset: 2 },
  { name: "a 16-bit push", hex: "66 53 31 c0 66 5b c3", code: "opcode-not-allowed", offset: 0 },
  { name: "a guard whose flags were clobbered before the branch", hex: "48 83 fe 08 31 c0 73 03 31 c0 c3 0f b6 47 07 c3", code: "illegal-memory-access", offset: 11 },
  { name: "a guard the path jumps past", hex: "eb 06 48 83 fe 08 73 07 31 c0 c3 0f b6 47 07 c3", code: "unreachable-instruction", offset: 2 },
  { name: "a counter reset inside the loop", hex: "31 c0 48 85 f6 74 13 31 d2 48 39 f2 73 0b 0f b6 0c 17 48 ff c2 31 d2 eb f0 c3 c3", code: "non-monotone-back-edge", offset: 14 },
  { name: "a 16-bit ret", hex: "66 c3", code: "opcode-not-allowed", offset: 0 },
  { name: "the 82 group-1 alias", hex: "82 c0 01 c3", code: "opcode-not-allowed", offset: 0 },
  // The REX prefix: every set bit has to change the instruction it precedes, and a
  // prefix with no bit set has to rename a byte register the instruction names.
  { name: "a bare REX prefix on ret", hex: "40 c3", code: "opcode-not-allowed", offset: 0 },
  { name: "a REX.W bit on ret", hex: "48 c3", code: "opcode-not-allowed", offset: 0 },
  { name: "a REX.R bit on ret", hex: "44 c3", code: "opcode-not-allowed", offset: 0 },
  { name: "a REX.X bit with no SIB byte", hex: "42 31 c0 c3", code: "opcode-not-allowed", offset: 0 },
  { name: "a REX.R bit on a shift group", hex: "4c d1 fa c3", code: "opcode-not-allowed", offset: 0 },
  { name: "a REX.R bit on setcc", hex: "44 0f 95 c0 c3", code: "opcode-not-allowed", offset: 0 },
  { name: "a REX.B bit on a rip-relative operand", hex: "41 8b 05 00 00 00 00 c3", code: "opcode-not-allowed", offset: 0 },
  { name: "a bare REX prefix where no byte register is renamed", hex: "40 88 c0 c3", code: "opcode-not-allowed", offset: 0 },
  { name: "a 66 prefix on the byte accumulator test", hex: "66 a8 55 c3", code: "opcode-not-allowed", offset: 0 },
  // A byte that ends the previous instruction is not a prefix of the next one: the
  // 0x41 immediate of `mov al,0x41` must not make `66 90` an exchange.
  { name: "a 66 nop after an immediate ending in a REX byte", hex: "b0 41 66 90 c3", code: "opcode-not-allowed", offset: 2 },
  { name: "a loop branching on the input length instead of its counter", hex: "31 c0 48 ff c0 48 83 fe 08 72 f7 c3", code: "non-monotone-back-edge", offset: 2 },
  { name: "a decreasing counter that wraps past zero", hex: "31 c9 48 ff c9 48 83 f9 08 77 f7 c3", code: "non-monotone-back-edge", offset: 2 },
  { name: "a step that never meets its exit equality", hex: "31 c9 48 83 c1 03 48 83 f9 08 75 f6 c3", code: "non-monotone-back-edge", offset: 2 },
  { name: "a compared operand changed between the compare and the branch", hex: "48 39 f2 48 c7 c2 0f 27 00 00 72 04 0f b6 47 07 c3", code: "illegal-memory-access", offset: 12 },
  { name: "a comparison after the input length was overwritten", hex: "48 c7 c6 64 00 00 00 48 83 fe 08 72 04 0f b6 47 07 c3", code: "illegal-memory-access", offset: 13 },
  { name: "a stack write overlapping the return slot", hex: "48 89 44 24 fc c3", code: "illegal-memory-access", offset: 0 },
  { name: "a local stack frame in the leaf profile", hex: "48 83 ec 08 48 83 c4 08 c3", code: "stack-imbalance", offset: 0 },
  { name: "a stack pointer moved by a register", hex: "48 29 cc c3", code: "stack-imbalance", offset: 0 },
  { name: "a store over a saved register", hex: "53 48 89 1c 24 5b c3", code: "illegal-memory-access", offset: 1 },
  { name: "a push of the stack pointer", hex: "54 c3", code: "opcode-not-allowed", offset: 0 },
  { name: "an unsaved callee-saved register", hex: "48 c7 c3 01 00 00 00 53 5b c3", code: "stack-imbalance", offset: 9 },
  { name: "a step of two with a jne exit", hex: "31 d2 48 83 c2 02 48 39 f2 75 f7 c3", code: "non-monotone-back-edge", offset: 2 },
  { name: "a loop that branches while the length is above the counter", hex: "31 d2 48 ff c2 48 39 d6 72 f8 c3", code: "non-monotone-back-edge", offset: 2 },
  { name: "an 8-bit counter compared at 8 bits", hex: "30 d2 fe c2 40 80 fe 08 72 f8 c3", code: "non-monotone-back-edge", offset: 2 },
  { name: "a signed exit on an unbounded register", hex: "48 39 f0 7c 04 0f b6 07 c3 c3", code: "illegal-memory-access", offset: 5 },
  { name: "a loop that advances the input length", hex: "31 d2 48 ff c2 48 ff c6 48 39 f2 72 f5 c3", code: "non-monotone-back-edge", offset: 5 },
  // Red-team round two. Each of the first nine was accepted at 8756a0ab.
  { name: "an unconditional loop guarded only once", hex: "48 85 f6 74 07 31 d2 48 ff c2 eb fb c3", code: "non-monotone-back-edge", offset: 7 },
  { name: "a scan bounded by a constant past the input length", hex: "48 85 f6 74 0f 31 d2 0f b6 04 17 48 ff c2 48 83 fa 64 72 f3 c3", code: "illegal-memory-access", offset: 7 },
  { name: "a pop with nothing pushed", hex: "5b c3", code: "stack-imbalance", offset: 0 },
  { name: "a negated accumulator that would still guard a read", hex: "31 c0 48 83 fe 08 f7 d8 73 03 31 c0 c3 0f b6 47 07 c3", code: "illegal-memory-access", offset: 13 },
  { name: "a not on an unsaved callee-saved register", hex: "48 f7 d3 c3", code: "stack-imbalance", offset: 3 },
  { name: "a shift that changes the input length", hex: "48 c1 e6 0a 48 83 fe 08 72 04 0f b6 47 07 c3", code: "illegal-memory-access", offset: 10 },
  { name: "an 8-bit increment that wraps", hex: "31 d2 fe c2 48 81 fa 2c 01 00 00 72 f5 c3", code: "non-monotone-back-edge", offset: 2 },
  { name: "a write to the high byte of a register", hex: "b4 01 89 db c3", code: "stack-imbalance", offset: 4 },
  { name: "an 8-bit self-xor that leaves the upper bits", hex: "48 c7 c2 00 01 00 00 30 d2 48 85 f6 74 04 0f b6 04 17 c3", code: "illegal-memory-access", offset: 14 },
  { name: "a 16-bit test that would narrow the whole register", hex: "48 c7 c2 00 00 01 00 48 85 f6 74 09 66 85 d2 75 04 0f b6 04 17 c3", code: "illegal-memory-access", offset: 17 },
  { name: "a three-operand imul that ignores its immediate", hex: "b8 02 00 00 00 69 c0 e8 03 00 00 48 85 f6 74 04 0f b6 04 07 c3", code: "illegal-memory-access", offset: 16 },
  // Red-team round three. A1 to B1 were accepted at 82873f08; the rest guard the
  // structural width and high-byte rules and were already refused by other bounds.
  { name: "a decreasing loop that underflows", hex: "48 85 f6 74 08 48 89 f2 48 ff ca eb fb c3", code: "non-monotone-back-edge", offset: 8 },
  { name: "a decreasing loop that reads on its way down", hex: "48 85 f6 74 0c 48 89 f2 48 ff ca 0f b6 04 17 eb f7 c3", code: "non-monotone-back-edge", offset: 8 },
  { name: "a decreasing loop guarded by an always-true comparison", hex: "48 85 f6 74 10 48 89 f2 48 ff ca 0f b6 04 17 48 83 fa 00 73 f3 c3", code: "non-monotone-back-edge", offset: 8 },
  // A count-down loop repeats only while its counter is above zero, so its bound rests on
  // a known positive start, one write in the body with a constant step, and a guard that
  // reads the flags the write sets. The leaves below drop one of those, or start past the
  // widening cap the bound reaches.
  { name: "a count-down loop whose start is unknown", hex: "48 ff c9 75 fb c3", code: "non-monotone-back-edge", offset: 0 },
  { name: "a count-down loop that starts at zero", hex: "31 c9 48 ff c9 75 fb c3", code: "non-monotone-back-edge", offset: 2 },
  { name: "a count-down loop that writes its counter twice", hex: "b9 08 00 00 00 48 ff c9 48 ff c9 75 f8 c3", code: "non-monotone-back-edge", offset: 11 },
  { name: "a count-down loop whose guard sets its flags from another register", hex: "b9 08 00 00 00 48 ff c9 48 85 d2 75 f8 c3", code: "non-monotone-back-edge", offset: 5 },
  { name: "a count-down loop that repeats while its counter is zero", hex: "b9 08 00 00 00 48 ff c9 48 83 f9 00 74 f7 c3", code: "non-monotone-back-edge", offset: 5 },
  { name: "a count-down loop that starts past the widening cap", hex: "b9 02 20 00 00 48 ff c9 75 fb c3", code: "non-monotone-back-edge", offset: 8 },
  { name: "an imul by minus one", hex: "48 85 f6 74 0e 31 c0 b9 01 00 00 00 6b c1 ff 0f b6 04 07 c3", code: "illegal-memory-access", offset: 15 },
  { name: "an eight-bit comparison of a large register", hex: "48 85 f6 74 11 b9 00 01 00 00 48 89 ca 80 fa 01 72 00 0f b6 04 17 c3", code: "illegal-memory-access", offset: 18 },
  { name: "an eight-bit test of a large register", hex: "48 85 f6 74 10 b9 00 01 00 00 48 89 ca 84 d2 74 00 0f b6 04 17 c3", code: "illegal-memory-access", offset: 17 },
  { name: "a high-byte write followed by a read", hex: "48 85 f6 74 08 b4 01 89 c0 0f b6 04 07 c3", code: "illegal-memory-access", offset: 9 },
  { name: "a high-byte register read as a whole register", hex: "48 85 f6 74 09 b4 01 0f b6 c4 0f b6 04 07 c3", code: "illegal-memory-access", offset: 10 },
  // Red-team round four: a test of high bytes is not a test of the whole register,
  // and a move from a high byte does not copy the register.
  { name: "a test of two high bytes", hex: "48 85 f6 74 13 31 d2 b9 64 00 00 00 48 0f 45 d1 84 d6 75 04 0f b6 04 17 c3", code: "illegal-memory-access", offset: 20 },
  { name: "a test of two high bytes in the other order", hex: "48 85 f6 74 13 31 d2 b9 64 00 00 00 48 0f 45 d1 84 f2 75 04 0f b6 04 17 c3", code: "illegal-memory-access", offset: 20 },
  { name: "a test of a high byte against itself", hex: "48 85 f6 74 13 31 d2 b9 64 00 00 00 48 0f 45 d1 84 f6 75 04 0f b6 04 17 c3", code: "illegal-memory-access", offset: 20 },
  { name: "a test of the second high byte against itself", hex: "48 85 f6 74 13 31 c9 ba 64 00 00 00 48 0f 45 ca 84 ed 75 04 0f b6 04 0f c3", code: "illegal-memory-access", offset: 20 },
  { name: "a move from a high byte then a subtraction", hex: "48 85 f6 74 12 31 c0 ba 01 00 00 00 88 f0 2d 01 00 00 00 0f b6 04 07 c3", code: "illegal-memory-access", offset: 19 },
  { name: "a move from a high byte then a decrement", hex: "48 85 f6 74 10 31 c0 ba 01 00 00 00 88 f0 48 ff c8 0f b6 04 07 c3", code: "illegal-memory-access", offset: 17 },
  // Red-team round five: a three-operand imul whose source is memory must use the
  // loaded value, never the destination.
  { name: "an imul of memory by a small immediate", hex: "48 83 fe 04 72 09 31 c0 6b 07 01 0f b6 04 07 c3", code: "illegal-memory-access", offset: 11 },
  { name: "an imul of memory by a large immediate", hex: "48 83 fe 04 72 0c 31 c0 69 07 01 00 00 00 0f b6 04 07 c3", code: "illegal-memory-access", offset: 14 },
  { name: "an imul of the leaf's own stack scratch", hex: "48 85 f6 74 13 c7 44 24 f8 00 00 10 00 31 c0 6b 44 24 f8 01 0f b6 04 07 c3", code: "illegal-memory-access", offset: 20 },
  // Security review: every write is canonicalized before prohibition, so a narrow
  // write to esp or sp is a write to rsp. The two imul leaves were accepted at 13a59de8.
  { name: "an imul that writes esp through a small immediate", hex: "6b e4 01 c3", code: "stack-imbalance", offset: 0 },
  { name: "an imul that writes esp through a large immediate", hex: "69 e4 01 00 00 00 c3", code: "stack-imbalance", offset: 0 },
  { name: "an imul that writes sp through a small immediate", hex: "66 6b e4 01 c3", code: "stack-imbalance", offset: 0 },
  { name: "a lea that writes esp", hex: "8d 24 24 c3", code: "stack-imbalance", offset: 0 },
  { name: "a lea that writes sp", hex: "66 8d 24 24 c3", code: "stack-imbalance", offset: 0 },
  { name: "a lea that moves esp", hex: "31 c0 8d 64 24 08 c3", code: "stack-imbalance", offset: 2 },
  { name: "a mov that writes sp", hex: "31 c0 66 8b e4 c3", code: "stack-imbalance", offset: 2 },
  { name: "a mov that writes esp", hex: "89 e4 c3", code: "stack-imbalance", offset: 0 },
  { name: "a lea that writes rsp directly", hex: "48 8d 24 24 c3", code: "stack-imbalance", offset: 0 },
  // `lea` computes an address from a base register. A RIP-relative or absolute operand
  // names an address the leaf cannot own, so the addressing rule refuses it.
  { name: "a rip-relative lea", hex: "48 8d 05 00 00 00 00 c3", code: "illegal-memory-access", offset: 0 },
  { name: "an absolute lea", hex: "48 8d 04 25 00 00 00 00 c3", code: "illegal-memory-access", offset: 0 },
  { name: "a rip-relative 32-bit lea", hex: "8d 05 00 00 00 00 c3", code: "illegal-memory-access", offset: 0 },
  // Security review: a comparison of one byte half of a register cannot stand in for a
  // comparison of the other half. Both of these leaves were accepted before the fix:
  // the first because the join kept the low-byte fact for a high-byte compare, the
  // second because a high-byte compare bounded the whole register.
  {
    name: "a low-byte comparison standing in for a high-byte one at a join",
    hex: "48 85 f6 74 15 0f b6 07 85 c9 75 05 80 fc 00 eb 02 3c 00 75 05 0f b6 0c 07 c3 c3",
    code: "illegal-memory-access",
    offset: 21,
  },
  {
    name: "a high-byte comparison that would bound the whole register",
    hex: "48 85 f6 74 0c 0f b6 07 80 fc 00 75 05 0f b6 0c 07 c3 c3",
    code: "illegal-memory-access",
    offset: 13,
  },
  // A length guard bounds the counter only in the direction it is tested, and only for
  // the bytes it covers. Each leaf below is the loop that verifies, moved one step: the
  // opposite exit condition, one byte further into the input, or a guard against a
  // constant instead of the length. Every one of them can read at the input length.
  {
    name: "a scan that continues while its counter is at least the length",
    hex: "31 c0 31 c9 48 39 f1 72 09 0f b6 04 0f 48 ff c1 eb f2 c3",
    code: "non-monotone-back-edge",
    offset: 13,
  },
  {
    name: "a scan that continues while its counter is at most the length",
    hex: "31 c0 31 c9 48 39 f1 77 09 0f b6 04 0f 48 ff c1 eb f2 c3",
    code: "illegal-memory-access",
    offset: 9,
  },
  {
    name: "a scan that reads one byte past its counter",
    hex: "31 c0 31 c9 48 39 f1 73 0a 0f b6 44 0f 01 48 ff c1 eb f1 c3",
    code: "illegal-memory-access",
    offset: 9,
  },
  {
    name: "a scan guarded by a constant instead of the length",
    hex: "31 c0 31 c9 83 f9 10 73 09 0f b6 04 0f 48 ff c1 eb f2 c3",
    code: "illegal-memory-access",
    offset: 9,
  },
  {
    name: "a scan that reads the byte at its counter, which can be the length",
    hex: "31 c0 31 c9 48 ff c1 48 39 f1 77 0a 0f b6 44 0f 00 48 ff c1 eb f1 c3",
    code: "illegal-memory-access",
    offset: 12,
  },
  // A walking pointer is only as good as the counter it moves against. Each leaf below
  // is one of the verified walks moved one step: the counter never moves, the decrement
  // is skipped on one path to the back edge, the pointer moves twice per unit of the
  // counter, or the read starts one byte past the counter.
  {
    name: "a walking pointer with no counter bound",
    hex: "31 c0 48 85 f6 74 0b 0f b6 0f 48 01 c8 48 ff c7 eb f5 c3",
    code: "non-monotone-back-edge",
    offset: 7,
  },
  {
    name: "a walking pointer whose counter is skipped on one path",
    hex: "31 c0 48 85 f6 74 15 0f b6 0f 48 01 c8 48 ff c7 84 c9 74 03 48 ff ce 48 85 f6 75 eb c3",
    code: "non-monotone-back-edge",
    offset: 20,
  },
  {
    name: "a pointer that moves twice as far as its counter counts down",
    hex: "31 c0 48 85 f6 74 0f 0f b6 0f 48 01 c8 48 8d 7f 02 48 ff ce 75 f1 c3",
    code: "illegal-memory-access",
    offset: 7,
  },
  {
    name: "a walking read that starts one byte past its counter",
    hex: "31 c0 48 85 f6 74 0f 0f b6 4f 01 48 01 c8 48 ff c7 48 ff ce 75 f1 c3",
    code: "illegal-memory-access",
    offset: 7,
  },
];

/**
 * One-byte opcodes that 64-bit mode does not encode as instructions: push and pop of a
 * segment register, the decimal adjusts, pusha and popa, BOUND, the byte form of group
 * 1, far call, LES and LDS, AAM, AAD, SALC, and far jump. Each entry is the 32-bit-era
 * instruction with its operands followed by ret, so a leaf is refused for what the
 * opcode is rather than for a missing operand.
 */
const NOT_IN_LONG_MODE: { name: string; bytes: number[] }[] = [
  { name: "push es", bytes: [0x06, 0xc3] },
  { name: "pop es", bytes: [0x07, 0xc3] },
  { name: "push cs", bytes: [0x0e, 0xc3] },
  { name: "push ss", bytes: [0x16, 0xc3] },
  { name: "pop ss", bytes: [0x17, 0xc3] },
  { name: "push ds", bytes: [0x1e, 0xc3] },
  { name: "pop ds", bytes: [0x1f, 0xc3] },
  { name: "daa", bytes: [0x27, 0xc3] },
  { name: "das", bytes: [0x2f, 0xc3] },
  { name: "aaa", bytes: [0x37, 0xc3] },
  { name: "aas", bytes: [0x3f, 0xc3] },
  { name: "pusha", bytes: [0x60, 0xc3] },
  { name: "popa", bytes: [0x61, 0xc3] },
  { name: "the group-1 byte form", bytes: [0x82, 0xc0, 0x05, 0xc3] },
  { name: "far call", bytes: [0x9a, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xc3] },
  { name: "aam", bytes: [0xd4, 0x0a, 0xc3] },
  { name: "aad", bytes: [0xd5, 0x0a, 0xc3] },
  { name: "salc", bytes: [0xd6, 0xc3] },
  { name: "far jump", bytes: [0xea, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xc3] },
];

function hexOfBytes(bytes: readonly number[]): string {
  return bytes.map((byte) => byte.toString(16).padStart(2, "0")).join(" ");
}

for (const fixture of NOT_IN_LONG_MODE) {
  NEGATIVE.push({
    name: fixture.name + " in 64-bit mode",
    hex: hexOfBytes(fixture.bytes),
    code: "opcode-not-allowed",
    offset: 0,
  });
}

/**
 * Bytes that began a legacy instruction in older modes and now begin a VEX or EVEX
 * encoding. 62 is bound elsewhere and EVEX here, c4 is les and VEX3, c5 is lds and VEX2.
 */
const VEX_EVEX_LEADING: { name: string; bytes: number[]; code: string }[] = [
  { name: "62 bound / EVEX", bytes: [0x62, 0xc0, 0x00, 0xc3], code: "opcode-not-allowed" },
  { name: "c4 les / VEX3", bytes: [0xc4, 0xc0, 0x00, 0xc3], code: "opcode-not-allowed" },
  { name: "c5 lds / VEX2", bytes: [0xc5, 0xc0, 0x00, 0xc3], code: "undecodable" },
];

for (const fixture of VEX_EVEX_LEADING) {
  NEGATIVE.push({
    name: fixture.name,
    hex: hexOfBytes(fixture.bytes),
    code: fixture.code,
    offset: 0,
  });
}

for (const fixture of NEGATIVE) {
  test(`rejects ${fixture.name}`, () => {
    const { status, report } = verify(fixture.hex);

    assert.equal(status, 1);
    assert.equal(report.ok, false);
    assert.equal(report.code, fixture.code, report.message);
    if (fixture.offset !== undefined) {
      assert.equal(report.offset, fixture.offset);
    }
    assert.equal(typeof report.violatedInvariant, "string");
  });
}

test("a guarded single-byte input read verifies", () => {
  // test rsi,rsi; jz ret; mov al,[rdi]; ret
  const { status, report } = verify("48 85 f6 74 02 8a 07 c3");
  assert.equal(status, 0);
  assert.equal(report.facts?.instructions, 4);
});

test("an input read guarded by a length comparison verifies", () => {
  // cmp rsi,4; jb ret; mov eax,[rdi]; ret
  const { status, report } = verify("48 83 fe 04 72 02 8b 07 c3");
  assert.equal(status, 0);
  assert.equal(report.facts?.instructions, 4);
});

test("a length comparison whose flags reach the branch verifies", () => {
  // cmp rsi,8; jb ret; movzx eax,[rdi+7]; ret
  const { status, report } = verify("48 83 fe 08 72 04 0f b6 47 07 c3");
  assert.equal(status, 0);
  assert.equal(report.facts?.branches, 1);
});

test("a lea from a base register still verifies", () => {
  // lea rax,[rdi+7]; ret
  const { status, report } = verify("48 8d 47 07 c3");
  assert.equal(status, 0);
  assert.equal(report.facts?.instructions, 2);
});


test("a loop that counts up until the length is reached verifies", () => {
  // xor edx,edx; L: inc rdx; cmp rsi,rdx; ja L; ret
  const { status, report } = verify("31 d2 48 ff c2 48 39 d6 77 f8 c3");
  assert.equal(status, 0);
  assert.equal(report.facts?.loops, 1);
});

test("a loop that exits when its counter reaches the length verifies", () => {
  // xor edx,edx; test rsi,rsi; jz ret; L: movzx eax,[rdi+rdx]; inc rdx; cmp rdx,rsi; jne L; ret
  const { status, report } = verify("31 d2 48 85 f6 74 0c 0f b6 04 17 48 ff c2 48 39 f2 75 f4 c3");
  assert.equal(status, 0);
  assert.equal(report.facts?.loops, 1);
});

test("a length-guarded loop that reads one byte per counter verifies", () => {
  const { status, report } = verify(LF_COUNTER);
  assert.equal(status, 0);
  assert.equal(report.facts?.loops, 1);
});

test("a leaf that walks the input pointer while counting down verifies", () => {
  // A pointer that moves forward and a counter that moves back by the same step keep
  // `offset + counter == length`, so the offset cannot reach the input length while the
  // counter still covers the width being read. Each leaf below reads one element per
  // pass, and the five of them cover a stride of one, four, and eight bytes, a step
  // written as an immediate and as a lea, and a counter held in the length register, in
  // rcx, and in rdx.
  const walks: { name: string; hex: string }[] = [
    {
      // xor eax,eax; test rsi,rsi; jz done; L: movzx ecx,[rdi]; add rax,rcx;
      // inc rdi; dec rsi; jnz L; done: ret
      name: "stride one, counter in the length register",
      hex: "31 c0 48 85 f6 74 0e 0f b6 0f 48 01 c8 48 ff c7 48 ff ce 75 f2 c3",
    },
    {
      // xor eax,eax; L: cmp rsi,4; jb done; add eax,[rdi]; add rdi,4;
      // sub rsi,4; jmp L; done: ret
      name: "stride four, counter in the length register",
      hex: "31 c0 48 83 fe 04 72 0c 03 07 48 83 c7 04 48 83 ee 04 eb ee c3",
    },
    {
      // xor eax,eax; mov rdx,rsi; L: cmp rdx,8; jb done; add rax,[rdi];
      // add rdi,8; sub rdx,8; jmp L; done: ret
      name: "stride eight, counter in rdx",
      hex: "31 c0 48 89 f2 48 83 fa 08 72 0d 48 03 07 48 83 c7 08 48 83 ea 08 eb ed c3",
    },
    {
      // xor eax,eax; mov rdx,rsi; L: cmp rdx,4; jb done; movzx ecx,[rdi];
      // add rax,rcx; lea rdi,[rdi+4]; lea rdx,[rdx-4]; jmp L; done: ret
      name: "stride four through lea, counter in rdx",
      hex: "31 c0 48 89 f2 48 83 fa 04 72 10 0f b6 0f 48 01 c8 48 8d 7f 04 48 8d 52 fc eb ea c3",
    },
    {
      // xor eax,eax; mov rcx,rsi; test rcx,rcx; jz done; L: movzx r8d,[rdi];
      // add rax,r8; inc rdi; dec rcx; jnz L; done: ret
      name: "stride one, counter in rcx",
      hex: "31 c0 48 89 f1 48 85 c9 74 0f 44 0f b6 07 4c 01 c0 48 ff c7 48 ff c9 75 f1 c3",
    },
  ];
  for (const walk of walks) {
    const { status, report } = verify(walk.hex);
    assert.equal(status, 0, walk.name + ": " + report.message);
    assert.equal(report.ok, true, walk.name);
    assert.equal(report.facts?.loops, 1, walk.name);
  }
});

test("a top-tested scan loop proves its bound from the length guard", () => {
  // xor eax,eax; xor ecx,ecx; loop: cmp rcx,rsi; jae done; movzx eax,[rdi+rcx];
  // inc rcx; jmp loop; done: ret
  const { status, report } = verify("31 c0 31 c9 48 39 f1 73 09 0f b6 04 0f 48 ff c1 eb f2 c3");

  assert.equal(status, 0, report.message);
  assert.equal(report.ok, true);
  assert.equal(report.facts?.loops, 1);
});

test("a loop that counts down from a known start verifies", () => {
  // mov ecx,N; loop: dec rcx; jnz loop; ret
  const starts: number[] = [2, 8, 100, 2304, 8193];
  for (const start of starts) {
    const lo = (start & 0xff).toString(16).padStart(2, "0");
    const hi = ((start >> 8) & 0xff).toString(16).padStart(2, "0");
    const { status, report } = verify(`b9 ${lo} ${hi} 00 00 48 ff c9 75 fb c3`);

    assert.equal(status, 0, "start " + start + ": " + report.message);
    assert.equal(report.ok, true, "start " + start);
    assert.equal(report.facts?.loops, 1, "start " + start);
  }
});

test("a loop that counts down from a known start and adds the counter each pass verifies", () => {
  // xor eax,eax; mov ecx,8; loop: add rax,rcx; dec rcx; jnz loop; ret
  const { status, report } = verify("31 c0 b9 08 00 00 00 48 01 c8 48 ff c9 75 f8 c3");

  assert.equal(status, 0, report.message);
  assert.equal(report.ok, true);
  assert.equal(report.facts?.loops, 1);
});

test("a loop that counts down from a known start to an exit on its counter verifies", () => {
  // mov ecx,8; loop: dec rcx; cmp rcx,0; jne loop; ret
  const { status, report } = verify("b9 08 00 00 00 48 ff c9 48 83 f9 00 75 f7 c3");

  assert.equal(status, 0, report.message);
  assert.equal(report.ok, true);
  assert.equal(report.facts?.loops, 1);
});

test("a loop that reads the byte before its counter proves its bound from the length guard", () => {
  // xor eax,eax; xor ecx,ecx; inc rcx; loop: cmp rcx,rsi; ja done;
  // movzx eax,[rdi+rcx-1]; inc rcx; jmp loop; done: ret
  const { status, report } = verify("31 c0 31 c9 48 ff c1 48 39 f1 77 0a 0f b6 44 0f ff 48 ff c1 eb f1 c3");

  assert.equal(status, 0, report.message);
  assert.equal(report.ok, true);
  assert.equal(report.facts?.loops, 1);
});

test("a diamond that compares the same byte half on both paths verifies", () => {
  // test rsi,rsi; jz ret; movzx eax,[rdi]; test ecx,ecx; jnz A;
  // cmp al,0; jmp join; A: cmp al,0; join: jne ret; movzx ecx,[rdi+rax]; ret
  const { status, report } = verify("48 85 f6 74 14 0f b6 07 85 c9 75 04 3c 00 eb 02 3c 00 75 05 0f b6 0c 07 c3 c3");
  assert.equal(status, 0);
  assert.equal(report.facts?.branches, 4);
});

test("a leaf larger than the v1 maximum is refused", () => {
  const nops = new Array(129).fill("90").join(" ");
  const { status, report } = verify(nops);

  assert.equal(status, 1);
  assert.equal(report.code, "capacity-overflow");
});

test("an injected decoder disagreement is rejected deterministically", () => {
  const decoded = decodeLeaf([0x31, 0xc0, 0xc3]);
  if (decoded.ok === false) {
    assert.fail(`expected the decoder to accept a three-byte leaf: ${decoded.message}`);
  }

  const honest = [
    { offset: 0, length: 2, bytesHex: "31 c0", mnemonic: "xor", operands: "eax,eax" },
    { offset: 2, length: 1, bytesHex: "c3", mnemonic: "ret", operands: "" },
  ];
  assert.deepEqual(compareWithOracle(decoded.insns, honest), []);

  const shifted = [
    { offset: 0, length: 1, bytesHex: "31", mnemonic: "xor", operands: "eax,eax" },
    { offset: 1, length: 2, bytesHex: "c0 c3", mnemonic: "ret", operands: "" },
  ];
  const disagreements = compareWithOracle(decoded.insns, shifted);
  assert.equal(disagreements.length > 0, true);
  assert.equal(disagreements[0]?.field, "length");

  const wrongClass = [
    { offset: 0, length: 2, bytesHex: "31 c0", mnemonic: "cmp", operands: "eax,eax" },
    { offset: 2, length: 1, bytesHex: "c3", mnemonic: "ret", operands: "" },
  ];
  const classDisagreements = compareWithOracle(decoded.insns, wrongClass);
  assert.equal(classDisagreements[0]?.field, "class");
});

test("the oracle cross-check compares the byte halves an instruction names", () => {
  const decoded = decodeLeaf([0x80, 0xfc, 0x00]);
  if (decoded.ok === false) {
    assert.fail(`expected the decoder to accept cmp ah,0: ${decoded.message}`);
  }
  const claimed = (operands: string) => [
    { offset: 0, length: 3, bytesHex: "80 fc 00", mnemonic: "cmp", operands },
  ];

  assert.deepEqual(compareWithOracle(decoded.insns, claimed("ah,0x0")), []);
  assert.deepEqual(compareWithOracle(decoded.insns, claimed("al,0x0"))[0]?.field, "operands");

  const missing = compareWithOracle(decoded.insns, claimed("0x0"));
  assert.equal(missing[0]?.field, "operands");
});

test("the x86-64 operand register cross-check is bidirectional and covers ctrlReg, CL shifts, and byte halves", () => {
  const decodeOne = (hex: string): DecodedInsn => {
    const d = decodeLeaf(hexBytesOf(hex));
    if (d.ok === false) assert.fail(`decode failed for ${hex}: ${d.message}`);
    return d.insns[0] as DecodedInsn;
  };

  // Positive: CL-counted shifts/rotates/double-shifts, BMI/VEX ctrlReg, and implicit-operand forms.
  const positiveHexes = [
    "d3 e0", // shl eax, cl
    "d2 e5", // shl ch, cl
    "d3 c0", // rol eax, cl
    "48 0f a5 f8", // shld rax, rdi, cl
    "48 0f ad f8", // shrd rax, rdi, cl
    "c4 e2 f3 f6 c6", // mulx rax, rcx, rsi
    "c4 e3 71 4a c2 30", // vblendvps xmm0, xmm1, xmm2, xmm3
    "c4 e2 e0 f5 c6", // bzhi rax, rsi, rbx
    "c4 e2 e1 f7 c6", // shlx rax, rsi, rbx
    "53", // push rbx
    "5b", // pop rbx
    "ff 37", // push [rdi]
    "8f 07", // pop [rdi]
    "c9", // leave
    "99", // cdq
    "a4", // movsb
  ];
  for (const hex of positiveHexes) {
    const bytes = hexBytesOf(hex);
    const d = decodeLeaf(bytes);
    assert.equal(d.ok, true, hex);
    if (d.ok) {
      const cc = crossCheck(bytes, d.insns);
      assert.equal(cc.ok, true, `${hex}: ${cc.ok ? "" : cc.message}`);
    }
  }

  // Negative 1: extra oracle register not named by our primary decoder must fail closed.
  const xorEax = decodeOne("31 c0");
  assert.notEqual(compareOperandRegisters(xorEax, "eax,ebx"), null);
  const nopInsn = decodeOne("90");
  assert.notEqual(compareOperandRegisters(nopInsn, "eax"), null);
  const shlOne = decodeOne("d1 e0"); // shl eax, 1
  assert.notEqual(compareOperandRegisters(shlOne, "eax,cl"), null);

  // Negative 2: dropped or mutated `ctrlReg` on mulx / vblendvps must fail closed.
  const mulxInsn = decodeOne("c4 e2 f3 f6 c6"); // mulx rax, rcx, rsi
  assert.equal(compareOperandRegisters(mulxInsn, "rax,rcx,rsi"), null);
  assert.notEqual(compareOperandRegisters(mulxInsn, "rax,rdx,rsi"), null);
  assert.notEqual(compareOperandRegisters({ ...mulxInsn, ctrlReg: null }, "rax,rcx,rsi"), null);

  const blendInsn = decodeOne("c4 e3 71 4a c2 30"); // vblendvps xmm0, xmm1, xmm2, xmm3
  assert.equal(compareOperandRegisters(blendInsn, "xmm0,xmm1,xmm2,xmm3"), null);
  assert.notEqual(compareOperandRegisters(blendInsn, "xmm0,xmm1,xmm2,xmm4"), null);
  assert.notEqual(compareOperandRegisters({ ...blendInsn, ctrlReg: null }, "xmm0,xmm1,xmm2,xmm3"), null);

  // Negative 3: bidirectional byte-half mismatch (byte vs wide in either direction, or extra byte half).
  const cmpAh = decodeOne("80 fc 00"); // cmp ah, 0
  assert.notEqual(compareOperandRegisters(cmpAh, "rax,0x0"), null);
  assert.notEqual(compareOperandRegisters(xorEax, "ah,eax"), null);
  const shlChOne = decodeOne("d0 e5"); // shl ch, 1
  assert.notEqual(compareOperandRegisters(shlChOne, "ch,cl"), null);
});

test("the cross-check uses the in-process second decoder", () => {
  const { status, report } = verify(ARITHMETIC);

  assert.equal(status, 0);
  assert.equal(report.ok, true);
  assert.equal(report.oracle.used, true);
  assert.equal(report.oracle.name, "builtin-x64");
  assert.equal(report.oracle.checked, 2);
});

test("the second decoder reports boundaries, mnemonics, and operands", () => {
  // xor eax,eax; cmp byte [rdi+rdx],0x0a; ret
  const decoded = decodeWithOracle([0x31, 0xc0, 0x80, 0x3c, 0x17, 0x0a, 0xc3]);

  assert.equal(decoded.ok, true);
  if (decoded.ok) {
    assert.deepEqual(
      decoded.insns.map((insn) => [insn.offset, insn.length, insn.mnemonic]),
      [
        [0, 2, "xor"],
        [2, 4, "cmp"],
        [6, 1, "ret"],
      ],
    );
    assert.equal(decoded.insns[1]?.operands, "byte ptr [rdi+rdx*1],0xa");
  }
});

test("the second decoder refuses every opcode 64-bit mode does not encode", () => {
  for (const fixture of NOT_IN_LONG_MODE) {
    const decoded = decodeWithOracle(fixture.bytes);

    assert.equal(decoded.ok, false, fixture.name + " decoded");
    if (decoded.ok === false) {
      assert.equal(decoded.offset, 0, fixture.name);
      assert.match(decoded.message, /not an encoding in 64-bit mode/, fixture.name);
    }
  }
});

test("the second decoder refuses a byte it cannot account for", () => {
  // ud2: a legal encoding that is outside the second decoder's forms.
  const decoded = decodeWithOracle([0x0f, 0x0b]);

  assert.equal(decoded.ok, false);
  if (decoded.ok === false) {
    assert.equal(decoded.offset, 0);
    assert.match(decoded.message, /not a form/);
  }
});

/**
 * Batch one of the dual-decoder ISA coverage: forms the decoder reads and the frozen
 * v1 profile refuses. Each entry is checked twice, once for the decode and once for
 * the verdict, because the two steps are separate.
 */
const DECODED_AND_REFUSED: {
  name: string;
  hex: string;
  opClass: string;
  opName: string;
  message: string;
}[] = [
  {
    name: "syscall",
    hex: "0f 05",
    opClass: "syscall",
    opName: "syscall",
    message: "syscall: raw system calls are not part of the leaf ABI",
  },
  {
    name: "mul rcx",
    hex: "48 f7 e1",
    opClass: "mul",
    opName: "mul",
    message: "mul is not part of the v1 leaf allowlist",
  },
  {
    name: "mul cl",
    hex: "f6 e1",
    opClass: "mul",
    opName: "mul",
    message: "mul is not part of the v1 leaf allowlist",
  },
  {
    name: "mul dword [rax]",
    hex: "f7 20",
    opClass: "mul",
    opName: "mul",
    message: "mul is not part of the v1 leaf allowlist",
  },
  {
    name: "one-operand imul ecx",
    hex: "f7 e9",
    opClass: "imul",
    opName: "imul",
    message: "imul is not part of the v1 leaf allowlist",
  },
  {
    name: "div cl",
    hex: "f6 f1",
    opClass: "div",
    opName: "div",
    message: "div is not part of the v1 leaf allowlist",
  },
  {
    name: "idiv qword [rax]",
    hex: "48 f7 38",
    opClass: "idiv",
    opName: "idiv",
    message: "idiv is not part of the v1 leaf allowlist",
  },
  {
    name: "cdq",
    hex: "99",
    opClass: "cdq",
    opName: "cdq",
    message: "cdq is not part of the v1 leaf allowlist",
  },
  {
    name: "cqo",
    hex: "48 99",
    opClass: "cdq",
    opName: "cqo",
    message: "cqo is not part of the v1 leaf allowlist",
  },
  {
    name: "cwd",
    hex: "66 99",
    opClass: "cdq",
    opName: "cwd",
    message: "cwd is not part of the v1 leaf allowlist",
  },
  {
    name: "xchg cl,al",
    hex: "86 c1",
    opClass: "xchg",
    opName: "xchg",
    message: "xchg is not part of the v1 leaf allowlist",
  },
  {
    name: "xchg eax,[rsp+8]",
    hex: "87 44 24 08",
    opClass: "xchg",
    opName: "xchg",
    message: "xchg is not part of the v1 leaf allowlist",
  },
  {
    name: "xchg rax,r8",
    hex: "4c 87 c0",
    opClass: "xchg",
    opName: "xchg",
    message: "xchg is not part of the v1 leaf allowlist",
  },
  {
    name: "xchg with the accumulator",
    hex: "41 90",
    opClass: "xchg",
    opName: "xchg",
    message: "xchg is not part of the v1 leaf allowlist",
  },
  {
    name: "xchg r8,rax through opcode 90",
    hex: "49 90",
    opClass: "xchg",
    opName: "xchg",
    message: "xchg is not part of the v1 leaf allowlist",
  },
  {
    name: "xchg r8w,ax through opcode 90",
    hex: "66 41 90",
    opClass: "xchg",
    opName: "xchg",
    message: "xchg is not part of the v1 leaf allowlist",
  },
  {
    name: "push rax",
    hex: "50",
    opClass: "push",
    opName: "push",
    message: "push rax: only callee-saved registers may be pushed in v1 leaves",
  },
  {
    name: "pop r8",
    hex: "41 58",
    opClass: "pop",
    opName: "pop",
    message: "pop r8: only callee-saved registers may be popped in v1 leaves",
  },
];

test("the decoder reads each batch-one form the frozen profile refuses", () => {
  for (const fixture of DECODED_AND_REFUSED) {
    const decoded = decodeLeaf(hexBytesOf(fixture.hex));
    assert.equal(decoded.ok, true, `${fixture.name}: the decoder refused these bytes`);
    const insn = decoded.insns[0] as DecodedInsn;
    assert.equal(insn.opClass, fixture.opClass, fixture.name);
    assert.equal(insn.opName, fixture.opName, fixture.name);
    assert.equal(insn.length, hexBytesOf(fixture.hex).length, fixture.name);
  }
});

test("the frozen profile refuses each batch-one form at its own offset", () => {
  for (const fixture of DECODED_AND_REFUSED) {
    const { status, report } = verify(fixture.hex);
    assert.equal(status, 1, fixture.name + ": " + report.message);
    assert.equal(report.ok, false, fixture.name);
    assert.equal(report.code, "opcode-not-allowed", fixture.name + ": " + report.message);
    assert.equal(report.message, fixture.message, fixture.name);
    assert.equal(report.offset, 0, fixture.name);
    assert.equal(report.violatedInvariant, "decoding", fixture.name);
  }
});

test("an allowed instruction before a refused one reports the refused offset", () => {
  // xor eax,eax; mul ecx; ret
  const { status, report } = verify("31 c0 f7 e1 c3");

  assert.equal(status, 1);
  assert.equal(report.code, "opcode-not-allowed");
  assert.equal(report.offset, 2);
  assert.equal(report.message, "mul is not part of the v1 leaf allowlist");
});

test("the second decoder agrees with the decoder on every batch-one form", () => {
  for (const fixture of DECODED_AND_REFUSED) {
    const bytes = hexBytesOf(fixture.hex);
    const decoded = decodeLeaf(bytes);
    if (decoded.ok === false) {
      assert.fail(`${fixture.name}: the decoder refused the bytes: ${decoded.message}`);
    }
    const checked = crossCheck(bytes, decoded.insns);
    assert.equal(checked.ok, true, fixture.name + ": " + (checked.ok === false ? checked.message : ""));
  }
});

test("the byte multiply and divide forms leave rdx alone", () => {
  // F6 is the 8-bit form: the product of al and the source lands in ax, and a division
  // splits ax into al and ah. Neither one touches rdx.
  const cases: { hex: string; reads: string[] }[] = [
    { hex: "f6 e1", reads: ["rcx", "rax"] },
    { hex: "f6 e9", reads: ["rcx", "rax"] },
    { hex: "f6 f1", reads: ["rcx", "rax"] },
    { hex: "f6 f9", reads: ["rcx", "rax"] },
  ];
  for (const entry of cases) {
    const decoded = decodeLeaf(hexBytesOf(entry.hex));
    if (decoded.ok === false) {
      assert.fail(`expected the decoder to read ${entry.hex}: ${decoded.message}`);
    }
    const insn = decoded.insns[0] as DecodedInsn;
    assert.equal(insn.opWidth, 8, entry.hex);
    assert.deepEqual(insn.readsRegs, entry.reads, entry.hex);
    assert.deepEqual(insn.writesRegs, ["rax"], entry.hex);
  }
});

test("the multiply and divide forms name their source and the implicit pair", () => {
  const mul = decodeLeaf(hexBytesOf("48 f7 e1"));
  if (mul.ok === false) {
    assert.fail(`expected the decoder to read mul rcx: ${mul.message}`);
  }
  const insn = mul.insns[0] as DecodedInsn;
  assert.equal(insn.dstReg, null);
  assert.equal(insn.srcReg, "rcx");
  assert.equal(insn.opWidth, 64);
  assert.deepEqual(insn.readsRegs, ["rcx", "rax"]);
  assert.deepEqual(insn.writesRegs, ["rax", "rdx"]);
  assert.equal(insn.flagEffect, "clobber");

  // A division also reads the high half of the dividend.
  const idiv = decodeLeaf(hexBytesOf("f7 f9"));
  if (idiv.ok === false) {
    assert.fail(`expected the decoder to read idiv ecx: ${idiv.message}`);
  }
  const division = idiv.insns[0] as DecodedInsn;
  assert.deepEqual(division.readsRegs, ["rcx", "rax", "rdx"]);
  assert.equal(division.opWidth, 32);
});

test("cdq and cqo sign-extend rax into rdx without naming an operand", () => {
  const cases: { hex: string; name: string; width: number; read: string; write: string }[] = [
    { hex: "99", name: "cdq", width: 32, read: "rax", write: "rdx" },
    { hex: "48 99", name: "cqo", width: 64, read: "rax", write: "rdx" },
    { hex: "66 99", name: "cwd", width: 16, read: "rax", write: "rdx" },
  ];
  for (const entry of cases) {
    const decoded = decodeLeaf(hexBytesOf(entry.hex));
    if (decoded.ok === false) {
      assert.fail(`expected the decoder to read ${entry.name}: ${decoded.message}`);
    }
    const insn = decoded.insns[0] as DecodedInsn;
    assert.equal(insn.opName, entry.name);
    assert.equal(insn.opWidth, entry.width);
    assert.equal(insn.dstReg, null);
    assert.deepEqual(insn.readsRegs, [entry.read]);
    assert.deepEqual(insn.writesRegs, [entry.write]);
  }
});

test("push and pop decode every general-purpose register", () => {
  const GPRS = [
    "rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi",
    "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15",
  ];
  const CALLEE_SAVED_SET = ["rbx", "rbp", "r12", "r13", "r14", "r15"];
  for (let index = 0; index < GPRS.length; index++) {
    const reg = GPRS[index] as string;
    const prefix = index < 8 ? [] : [0x41];
    const pushBytes = [...prefix, 0x50 + (index & 7)];
    const popBytes = [...prefix, 0x58 + (index & 7)];

    const pushed = decodeLeaf(pushBytes);
    assert.equal(pushed.ok, true, `push ${reg} did not decode`);
    const pushInsn = pushed.insns[0] as DecodedInsn;
    assert.equal(pushInsn.opName, "push");
    assert.equal(pushInsn.stackDelta, -8);
    assert.deepEqual(pushInsn.readsRegs, [reg]);

    const popped = decodeLeaf(popBytes);
    assert.equal(popped.ok, true, `pop ${reg} did not decode`);
    const popInsn = popped.insns[0] as DecodedInsn;
    assert.equal(popInsn.opName, "pop");
    assert.equal(popInsn.stackDelta, 8);
    assert.deepEqual(popInsn.writesRegs, [reg]);

    const leaf = hexOfBytes([...pushBytes, ...popBytes, 0xc3]);
    const { status, report } = verify(leaf);
    if (CALLEE_SAVED_SET.indexOf(reg) >= 0) {
      assert.equal(status, 0, `${reg}: ${report.message}`);
      assert.equal(report.facts?.calleeSavedUsed.includes(reg) === true, true, reg);
    } else {
      assert.equal(status, 1, reg);
      assert.equal(report.code, "opcode-not-allowed", reg);
      assert.equal(report.offset, 0, reg);
    }
  }
});

test("a save and restore of a callee-saved register above r11 verifies", () => {
  // push r12; mov rax,rbx; pop r12; ret
  const { status, report } = verify("41 54 48 89 d8 41 5c c3");

  assert.equal(status, 0, report.message);
  assert.deepEqual(report.facts?.calleeSavedUsed, ["r12"]);
  assert.equal(report.facts?.stackBytes, 8);
});

test("a 64-bit immediate stays a mov of the whole register", () => {
  const decoded = decodeLeaf(hexBytesOf(MOVABS));
  if (decoded.ok === false) {
    assert.fail(`expected the decoder to read the 64-bit move: ${decoded.message}`);
  }
  const insn = decoded.insns[0] as DecodedInsn;
  assert.equal(insn.opClass, "mov");
  assert.equal(insn.opWidth, 64);
  assert.equal(insn.dstReg, "rax");
  assert.equal(insn.immediate, 42);
});


test("a cross-check that disagrees with the second decoder rejects the leaf", () => {
  const bytes = [0x31, 0xc0, 0xc3];
  const decoded = decodeLeaf(bytes);
  if (decoded.ok === false) {
    assert.fail(`expected the decoder to accept a three-byte leaf: ${decoded.message}`);
  }

  const honest = crossCheck(bytes, decoded.insns);
  assert.equal(honest.ok, true);

  // The second decoder reports a two-byte xor; tell the cross-check it was one byte.
  const wrong = decoded.insns.map((insn) => ({ ...insn }));
  (wrong[0] as { length: number }).length = 1;
  const result = crossCheck(bytes, wrong);
  assert.equal(result.ok, false);
  if (result.ok === false) {
    assert.equal(result.code, "decoder-disagreement");
    assert.equal(result.disagreements[0]?.field, "length");
  }
});

test("a leaf the second decoder cannot read fails closed", () => {
  const result = crossCheck([0x0f, 0x0b], []);

  assert.equal(result.ok, false);
  if (result.ok === false) {
    assert.equal(result.code, "oracle-failed");
    assert.match(result.message, /offset 0/);
  }
});

const SSE2_DECODED_AND_REFUSED: readonly {
  name: string;
  hex: string;
  opClass: string;
  opName: string;
  dstReg: string | null;
  srcReg: string | null;
  opWidth: number;
  srcWidth: number;
  memBytes: number | null;
  imm: number | null;
}[] = [
  { name: "movaps reg,reg", hex: "0f 28 c1 c3", opClass: "sse_mov", opName: "movaps", dstReg: "xmm0", srcReg: "xmm1", opWidth: 128, srcWidth: 128, memBytes: null, imm: null },
  { name: "movaps mem,reg", hex: "0f 29 07 c3", opClass: "sse_mov", opName: "movaps", dstReg: null, srcReg: "xmm0", opWidth: 128, srcWidth: 128, memBytes: 16, imm: null },
  { name: "movups reg,mem", hex: "0f 10 47 10 c3", opClass: "sse_mov", opName: "movups", dstReg: "xmm0", srcReg: null, opWidth: 128, srcWidth: 128, memBytes: 16, imm: null },
  { name: "movups mem,reg", hex: "0f 11 47 10 c3", opClass: "sse_mov", opName: "movups", dstReg: null, srcReg: "xmm0", opWidth: 128, srcWidth: 128, memBytes: 16, imm: null },
  { name: "movhlps reg,reg", hex: "0f 12 c1 c3", opClass: "sse_mov", opName: "movhlps", dstReg: "xmm0", srcReg: "xmm1", opWidth: 128, srcWidth: 128, memBytes: null, imm: null },
  { name: "movlps reg,m64", hex: "0f 12 07 c3", opClass: "sse_mov", opName: "movlps", dstReg: "xmm0", srcReg: null, opWidth: 128, srcWidth: 64, memBytes: 8, imm: null },
  { name: "movlps m64,reg", hex: "0f 13 07 c3", opClass: "sse_mov", opName: "movlps", dstReg: null, srcReg: "xmm0", opWidth: 64, srcWidth: 128, memBytes: 8, imm: null },
  { name: "movlhps reg,reg", hex: "0f 16 c1 c3", opClass: "sse_mov", opName: "movlhps", dstReg: "xmm0", srcReg: "xmm1", opWidth: 128, srcWidth: 128, memBytes: null, imm: null },
  { name: "movhps reg,m64", hex: "0f 16 07 c3", opClass: "sse_mov", opName: "movhps", dstReg: "xmm0", srcReg: null, opWidth: 128, srcWidth: 64, memBytes: 8, imm: null },
  { name: "movhps m64,reg", hex: "0f 17 07 c3", opClass: "sse_mov", opName: "movhps", dstReg: null, srcReg: "xmm0", opWidth: 64, srcWidth: 128, memBytes: 8, imm: null },
  { name: "unpcklps", hex: "0f 14 c1 c3", opClass: "sse_shuffle", opName: "unpcklps", dstReg: "xmm0", srcReg: "xmm1", opWidth: 128, srcWidth: 128, memBytes: null, imm: null },
  { name: "unpckhps", hex: "0f 15 c1 c3", opClass: "sse_shuffle", opName: "unpckhps", dstReg: "xmm0", srcReg: "xmm1", opWidth: 128, srcWidth: 128, memBytes: null, imm: null },
  { name: "ucomiss m32", hex: "0f 2e 07 c3", opClass: "sse_cmp", opName: "ucomiss", dstReg: "xmm0", srcReg: null, opWidth: 128, srcWidth: 32, memBytes: 4, imm: null },
  { name: "comiss reg", hex: "0f 2f c1 c3", opClass: "sse_cmp", opName: "comiss", dstReg: "xmm0", srcReg: "xmm1", opWidth: 128, srcWidth: 128, memBytes: null, imm: null },
  { name: "movmskps r8d,xmm9", hex: "45 0f 50 c1 c3", opClass: "sse_mov", opName: "movmskps", dstReg: "r8d", srcReg: "xmm9", opWidth: 32, srcWidth: 128, memBytes: null, imm: null },
  { name: "sqrtps", hex: "0f 51 c1 c3", opClass: "sse_arith", opName: "sqrtps", dstReg: "xmm0", srcReg: "xmm1", opWidth: 128, srcWidth: 128, memBytes: null, imm: null },
  { name: "rsqrtps", hex: "0f 52 c1 c3", opClass: "sse_arith", opName: "rsqrtps", dstReg: "xmm0", srcReg: "xmm1", opWidth: 128, srcWidth: 128, memBytes: null, imm: null },
  { name: "rcpps", hex: "0f 53 c1 c3", opClass: "sse_arith", opName: "rcpps", dstReg: "xmm0", srcReg: "xmm1", opWidth: 128, srcWidth: 128, memBytes: null, imm: null },
  { name: "andps", hex: "0f 54 c1 c3", opClass: "sse_bitwise", opName: "andps", dstReg: "xmm0", srcReg: "xmm1", opWidth: 128, srcWidth: 128, memBytes: null, imm: null },
  { name: "andnps", hex: "0f 55 c1 c3", opClass: "sse_bitwise", opName: "andnps", dstReg: "xmm0", srcReg: "xmm1", opWidth: 128, srcWidth: 128, memBytes: null, imm: null },
  { name: "orps", hex: "0f 56 c1 c3", opClass: "sse_bitwise", opName: "orps", dstReg: "xmm0", srcReg: "xmm1", opWidth: 128, srcWidth: 128, memBytes: null, imm: null },
  { name: "xorps", hex: "0f 57 c0 c3", opClass: "sse_bitwise", opName: "xorps", dstReg: "xmm0", srcReg: "xmm0", opWidth: 128, srcWidth: 128, memBytes: null, imm: null },
  { name: "addps xmm8,xmm9", hex: "45 0f 58 c1 c3", opClass: "sse_arith", opName: "addps", dstReg: "xmm8", srcReg: "xmm9", opWidth: 128, srcWidth: 128, memBytes: null, imm: null },
  { name: "mulps", hex: "0f 59 c1 c3", opClass: "sse_arith", opName: "mulps", dstReg: "xmm0", srcReg: "xmm1", opWidth: 128, srcWidth: 128, memBytes: null, imm: null },
  { name: "cvtdq2ps", hex: "0f 5b c1 c3", opClass: "sse_cvt", opName: "cvtdq2ps", dstReg: "xmm0", srcReg: "xmm1", opWidth: 128, srcWidth: 128, memBytes: null, imm: null },
  { name: "subps", hex: "0f 5c c1 c3", opClass: "sse_arith", opName: "subps", dstReg: "xmm0", srcReg: "xmm1", opWidth: 128, srcWidth: 128, memBytes: null, imm: null },
  { name: "minps", hex: "0f 5d c1 c3", opClass: "sse_arith", opName: "minps", dstReg: "xmm0", srcReg: "xmm1", opWidth: 128, srcWidth: 128, memBytes: null, imm: null },
  { name: "divps", hex: "0f 5e c1 c3", opClass: "sse_arith", opName: "divps", dstReg: "xmm0", srcReg: "xmm1", opWidth: 128, srcWidth: 128, memBytes: null, imm: null },
  { name: "maxps", hex: "0f 5f c1 c3", opClass: "sse_arith", opName: "maxps", dstReg: "xmm0", srcReg: "xmm1", opWidth: 128, srcWidth: 128, memBytes: null, imm: null },
  { name: "cmpps imm8", hex: "0f c2 c1 05 c3", opClass: "sse_cmp", opName: "cmpps", dstReg: "xmm0", srcReg: "xmm1", opWidth: 128, srcWidth: 128, memBytes: null, imm: 5 },
  { name: "shufps imm8=0xff", hex: "0f c6 c1 ff c3", opClass: "sse_shuffle", opName: "shufps", dstReg: "xmm0", srcReg: "xmm1", opWidth: 128, srcWidth: 128, memBytes: null, imm: 255 },
  { name: "movss reg,m32", hex: "f3 0f 10 07 c3", opClass: "sse_mov", opName: "movss", dstReg: "xmm0", srcReg: null, opWidth: 128, srcWidth: 32, memBytes: 4, imm: null },
  { name: "movss m32,reg", hex: "f3 0f 11 07 c3", opClass: "sse_mov", opName: "movss", dstReg: null, srcReg: "xmm0", opWidth: 32, srcWidth: 128, memBytes: 4, imm: null },
  { name: "cvtsi2ss 32", hex: "f3 0f 2a c0 c3", opClass: "sse_cvt", opName: "cvtsi2ss", dstReg: "xmm0", srcReg: "eax", opWidth: 128, srcWidth: 32, memBytes: null, imm: null },
  { name: "cvtsi2ss 64", hex: "f3 48 0f 2a c0 c3", opClass: "sse_cvt", opName: "cvtsi2ss", dstReg: "xmm0", srcReg: "rax", opWidth: 128, srcWidth: 64, memBytes: null, imm: null },
  { name: "cvttss2si 32", hex: "f3 0f 2c c1 c3", opClass: "sse_cvt", opName: "cvttss2si", dstReg: "eax", srcReg: "xmm1", opWidth: 32, srcWidth: 128, memBytes: null, imm: null },
  { name: "cvttss2si 64", hex: "f3 48 0f 2c c1 c3", opClass: "sse_cvt", opName: "cvttss2si", dstReg: "rax", srcReg: "xmm1", opWidth: 64, srcWidth: 128, memBytes: null, imm: null },
  { name: "cvtss2si m32", hex: "f3 0f 2d 07 c3", opClass: "sse_cvt", opName: "cvtss2si", dstReg: "eax", srcReg: null, opWidth: 32, srcWidth: 32, memBytes: 4, imm: null },
  { name: "addss", hex: "f3 0f 58 c1 c3", opClass: "sse_arith", opName: "addss", dstReg: "xmm0", srcReg: "xmm1", opWidth: 128, srcWidth: 128, memBytes: null, imm: null },
  { name: "mulss m32", hex: "f3 0f 59 07 c3", opClass: "sse_arith", opName: "mulss", dstReg: "xmm0", srcReg: null, opWidth: 128, srcWidth: 32, memBytes: 4, imm: null },
  { name: "sqrtss", hex: "f3 0f 51 c1 c3", opClass: "sse_arith", opName: "sqrtss", dstReg: "xmm0", srcReg: "xmm1", opWidth: 128, srcWidth: 128, memBytes: null, imm: null },
  { name: "rsqrtss", hex: "f3 0f 52 c1 c3", opClass: "sse_arith", opName: "rsqrtss", dstReg: "xmm0", srcReg: "xmm1", opWidth: 128, srcWidth: 128, memBytes: null, imm: null },
  { name: "rcpss", hex: "f3 0f 53 c1 c3", opClass: "sse_arith", opName: "rcpss", dstReg: "xmm0", srcReg: "xmm1", opWidth: 128, srcWidth: 128, memBytes: null, imm: null },
  { name: "cvttps2dq", hex: "f3 0f 5b c1 c3", opClass: "sse_cvt", opName: "cvttps2dq", dstReg: "xmm0", srcReg: "xmm1", opWidth: 128, srcWidth: 128, memBytes: null, imm: null },
  { name: "subss", hex: "f3 0f 5c c1 c3", opClass: "sse_arith", opName: "subss", dstReg: "xmm0", srcReg: "xmm1", opWidth: 128, srcWidth: 128, memBytes: null, imm: null },
  { name: "minss", hex: "f3 0f 5d c1 c3", opClass: "sse_arith", opName: "minss", dstReg: "xmm0", srcReg: "xmm1", opWidth: 128, srcWidth: 128, memBytes: null, imm: null },
  { name: "divss", hex: "f3 0f 5e c1 c3", opClass: "sse_arith", opName: "divss", dstReg: "xmm0", srcReg: "xmm1", opWidth: 128, srcWidth: 128, memBytes: null, imm: null },
  { name: "maxss", hex: "f3 0f 5f c1 c3", opClass: "sse_arith", opName: "maxss", dstReg: "xmm0", srcReg: "xmm1", opWidth: 128, srcWidth: 128, memBytes: null, imm: null },
  { name: "movdqu load", hex: "f3 0f 6f 07 c3", opClass: "sse_mov", opName: "movdqu", dstReg: "xmm0", srcReg: null, opWidth: 128, srcWidth: 128, memBytes: 16, imm: null },
  { name: "movq load", hex: "f3 0f 7e 07 c3", opClass: "sse_mov", opName: "movq", dstReg: "xmm0", srcReg: null, opWidth: 128, srcWidth: 64, memBytes: 8, imm: null },
  { name: "movdqu store", hex: "f3 0f 7f 07 c3", opClass: "sse_mov", opName: "movdqu", dstReg: null, srcReg: "xmm0", opWidth: 128, srcWidth: 128, memBytes: 16, imm: null },
  { name: "cmpss imm8", hex: "f3 0f c2 c1 02 c3", opClass: "sse_cmp", opName: "cmpss", dstReg: "xmm0", srcReg: "xmm1", opWidth: 128, srcWidth: 128, memBytes: null, imm: 2 },
  { name: "cvtps2dq", hex: "66 0f 5b c1 c3", opClass: "sse_cvt", opName: "cvtps2dq", dstReg: "xmm0", srcReg: "xmm1", opWidth: 128, srcWidth: 128, memBytes: null, imm: null },
  { name: "packuswb", hex: "66 0f 67 c1 c3", opClass: "sse_pack", opName: "packuswb", dstReg: "xmm0", srcReg: "xmm1", opWidth: 128, srcWidth: 128, memBytes: null, imm: null },
  { name: "packssdw", hex: "66 0f 6b c1 c3", opClass: "sse_pack", opName: "packssdw", dstReg: "xmm0", srcReg: "xmm1", opWidth: 128, srcWidth: 128, memBytes: null, imm: null },
  { name: "movd xmm,r32", hex: "66 0f 6e c0 c3", opClass: "sse_mov", opName: "movd", dstReg: "xmm0", srcReg: "eax", opWidth: 128, srcWidth: 32, memBytes: null, imm: null },
  { name: "movq xmm,r64", hex: "66 48 0f 6e c0 c3", opClass: "sse_mov", opName: "movq", dstReg: "xmm0", srcReg: "rax", opWidth: 128, srcWidth: 64, memBytes: null, imm: null },
  { name: "movdqa load", hex: "66 0f 6f 07 c3", opClass: "sse_mov", opName: "movdqa", dstReg: "xmm0", srcReg: null, opWidth: 128, srcWidth: 128, memBytes: 16, imm: null },
  { name: "pshufd imm8", hex: "66 0f 70 c1 e4 c3", opClass: "sse_shuffle", opName: "pshufd", dstReg: "xmm0", srcReg: "xmm1", opWidth: 128, srcWidth: 128, memBytes: null, imm: 0xe4 },
  { name: "movd r32,xmm", hex: "66 0f 7e c0 c3", opClass: "sse_mov", opName: "movd", dstReg: "eax", srcReg: "xmm0", opWidth: 32, srcWidth: 128, memBytes: null, imm: null },
  { name: "movq r64,xmm", hex: "66 48 0f 7e c0 c3", opClass: "sse_mov", opName: "movq", dstReg: "rax", srcReg: "xmm0", opWidth: 64, srcWidth: 128, memBytes: null, imm: null },
  { name: "movq m64,xmm (7e)", hex: "66 48 0f 7e 07 c3", opClass: "sse_mov", opName: "movq", dstReg: null, srcReg: "xmm0", opWidth: 64, srcWidth: 128, memBytes: 8, imm: null },
  { name: "movdqa store", hex: "66 0f 7f 07 c3", opClass: "sse_mov", opName: "movdqa", dstReg: null, srcReg: "xmm0", opWidth: 128, srcWidth: 128, memBytes: 16, imm: null },
  { name: "movq m64,xmm (d6)", hex: "66 0f d6 07 c3", opClass: "sse_mov", opName: "movq", dstReg: null, srcReg: "xmm0", opWidth: 64, srcWidth: 128, memBytes: 8, imm: null },
  { name: "pand", hex: "66 0f db c1 c3", opClass: "sse_bitwise", opName: "pand", dstReg: "xmm0", srcReg: "xmm1", opWidth: 128, srcWidth: 128, memBytes: null, imm: null },
  { name: "por", hex: "66 0f eb c1 c3", opClass: "sse_bitwise", opName: "por", dstReg: "xmm0", srcReg: "xmm1", opWidth: 128, srcWidth: 128, memBytes: null, imm: null },
  { name: "pxor", hex: "66 0f ef c0 c3", opClass: "sse_bitwise", opName: "pxor", dstReg: "xmm0", srcReg: "xmm0", opWidth: 128, srcWidth: 128, memBytes: null, imm: null },
  { name: "psubd", hex: "66 0f fa c1 c3", opClass: "sse_arith", opName: "psubd", dstReg: "xmm0", srcReg: "xmm1", opWidth: 128, srcWidth: 128, memBytes: null, imm: null },
  { name: "paddd", hex: "66 0f fe c1 c3", opClass: "sse_arith", opName: "paddd", dstReg: "xmm0", srcReg: "xmm1", opWidth: 128, srcWidth: 128, memBytes: null, imm: null },
];

test("baseline SSE and SSE2 forms decode, cross-check cleanly, and stay refused by zerolang-leaf-v1", () => {
  for (const fixture of SSE2_DECODED_AND_REFUSED) {
    const bytes = hexBytesOf(fixture.hex);
    const decoded = decodeLeaf(bytes);
    if (decoded.ok === false) {
      assert.fail(`${fixture.name}: decodeLeaf refused: ${decoded.message}`);
    }
    const insn = decoded.insns[0] as DecodedInsn;
    assert.equal(insn.opClass, fixture.opClass, fixture.name);
    assert.equal(insn.opName, fixture.opName, fixture.name);
    assert.equal(insn.dstReg, fixture.dstReg, fixture.name);
    assert.equal(insn.srcReg, fixture.srcReg, fixture.name);
    assert.equal(insn.opWidth, fixture.opWidth, fixture.name);
    if (fixture.srcWidth !== null) {
      assert.equal(insn.srcWidth, fixture.srcWidth, fixture.name);
    }
    assert.equal(insn.immediate, fixture.imm, fixture.name);
    if (fixture.memBytes === null) {
      assert.equal(insn.memAccess.length, 0, fixture.name);
    } else {
      assert.equal(insn.memAccess.length, 1, fixture.name);
      assert.equal(insn.memAccess[0]?.width, fixture.memBytes, fixture.name);
    }

    const checked = crossCheck(bytes, decoded.insns);
    assert.equal(checked.ok, true, `${fixture.name}: ${checked.ok === false ? checked.message : ""}`);

    const leafResult = verifyLeaf(bytes);
    assert.equal(leafResult.ok, false, fixture.name);
    assert.equal(leafResult.code, "opcode-not-allowed", fixture.name);
    assert.equal(leafResult.offset, 0, fixture.name);
    assert.equal(leafResult.violatedInvariant, "decoding", fixture.name);
    assert.equal(leafResult.message, `${fixture.opName} is not part of the v1 leaf allowlist`, fixture.name);
  }
});

/**
 * Batch two of the dual-decoder ISA coverage: the remaining scalar forms, the SSE2 byte
 * scan, and the VEX and EVEX forms. Each entry is checked for what the decoder reads,
 * for agreement with the second decoder, and for refusal by the frozen v1 profile.
 */
type Batch2Fixture = {
  name: string;
  hex: string;
  opClass: string;
  opName: string;
  dstReg: string | null;
  srcReg: string | null;
  srcReg2: string | null;
  opWidth: number;
  /** The source width, or null when the form names no source operand. */
  srcWidth: number | null;
  imm: number | null;
  memBytes: number | null;
  locked: boolean;
};

const BATCH2_DECODED_AND_REFUSED: Batch2Fixture[] = [
  { name: "ror by one", hex: "d1 c8 c3", opClass: "rotate", opName: "ror", dstReg: "eax", srcReg: null, srcReg2: null, opWidth: 32, srcWidth: null, imm: null, memBytes: null, locked: false },
  { name: "rol by imm8", hex: "c1 c0 03 c3", opClass: "rotate", opName: "rol", dstReg: "eax", srcReg: null, srcReg2: null, opWidth: 32, srcWidth: null, imm: 3, memBytes: null, locked: false },
  { name: "bsf", hex: "0f bc c1 c3", opClass: "bitscan", opName: "bsf", dstReg: "eax", srcReg: "ecx", srcReg2: null, opWidth: 32, srcWidth: 32, imm: null, memBytes: null, locked: false },
  { name: "bsr 64", hex: "48 0f bd c1 c3", opClass: "bitscan", opName: "bsr", dstReg: "rax", srcReg: "rcx", srcReg2: null, opWidth: 64, srcWidth: 64, imm: null, memBytes: null, locked: false },
  { name: "bts by imm8", hex: "0f ba e8 05 c3", opClass: "bittest", opName: "bts", dstReg: "eax", srcReg: null, srcReg2: null, opWidth: 32, srcWidth: null, imm: 5, memBytes: null, locked: false },
  { name: "bt in memory", hex: "0f a3 08 c3", opClass: "bittest", opName: "bt", dstReg: null, srcReg: "ecx", srcReg2: null, opWidth: 32, srcWidth: 32, imm: null, memBytes: 4, locked: false },
  { name: "bswap 64", hex: "48 0f c8 c3", opClass: "bswap", opName: "bswap", dstReg: "rax", srcReg: null, srcReg2: null, opWidth: 64, srcWidth: null, imm: null, memBytes: null, locked: false },
  { name: "clc", hex: "f8 c3", opClass: "flags", opName: "clc", dstReg: null, srcReg: null, srcReg2: null, opWidth: 64, srcWidth: null, imm: null, memBytes: null, locked: false },
  { name: "rep movsb", hex: "f3 a4 c3", opClass: "string", opName: "movsb", dstReg: null, srcReg: null, srcReg2: null, opWidth: 8, srcWidth: null, imm: null, memBytes: null, locked: false },
  { name: "repne cmpsb", hex: "f2 a6 c3", opClass: "string", opName: "cmpsb", dstReg: null, srcReg: null, srcReg2: null, opWidth: 8, srcWidth: null, imm: null, memBytes: null, locked: false },
  { name: "pause", hex: "f3 90 c3", opClass: "pause", opName: "pause", dstReg: null, srcReg: null, srcReg2: null, opWidth: 64, srcWidth: null, imm: null, memBytes: null, locked: false },
  { name: "cpuid", hex: "0f a2 c3", opClass: "cpuid", opName: "cpuid", dstReg: null, srcReg: null, srcReg2: null, opWidth: 64, srcWidth: null, imm: null, memBytes: null, locked: false },
  { name: "xgetbv", hex: "0f 01 d0 c3", opClass: "xgetbv", opName: "xgetbv", dstReg: null, srcReg: null, srcReg2: null, opWidth: 64, srcWidth: null, imm: null, memBytes: null, locked: false },
  { name: "xadd in memory", hex: "0f c1 08 c3", opClass: "xadd", opName: "xadd", dstReg: null, srcReg: "ecx", srcReg2: null, opWidth: 32, srcWidth: 32, imm: null, memBytes: 4, locked: false },
  { name: "cmpxchg in registers", hex: "0f b1 c8 c3", opClass: "cmpxchg", opName: "cmpxchg", dstReg: "eax", srcReg: "ecx", srcReg2: null, opWidth: 32, srcWidth: 32, imm: null, memBytes: null, locked: false },
  { name: "lock inc", hex: "f0 ff 00 c3", opClass: "incdec", opName: "inc", dstReg: null, srcReg: null, srcReg2: null, opWidth: 32, srcWidth: 32, imm: null, memBytes: 4, locked: true },
  { name: "lock cmpxchg", hex: "f0 0f b1 08 c3", opClass: "cmpxchg", opName: "cmpxchg", dstReg: null, srcReg: "ecx", srcReg2: null, opWidth: 32, srcWidth: 32, imm: null, memBytes: 4, locked: true },
  { name: "pcmpeqb", hex: "66 0f 74 c1 c3", opClass: "sse_cmp", opName: "pcmpeqb", dstReg: "xmm0", srcReg: "xmm1", srcReg2: null, opWidth: 128, srcWidth: 128, imm: null, memBytes: null, locked: false },
  { name: "pmovmskb", hex: "66 0f d7 c1 c3", opClass: "sse_bitmask", opName: "pmovmskb", dstReg: "eax", srcReg: "xmm1", srcReg2: null, opWidth: 32, srcWidth: 128, imm: null, memBytes: null, locked: false },
  { name: "pshufb", hex: "66 0f 38 00 c1 c3", opClass: "sse_shuffle", opName: "pshufb", dstReg: "xmm0", srcReg: "xmm1", srcReg2: null, opWidth: 128, srcWidth: 128, imm: null, memBytes: null, locked: false },
  { name: "psrlw by imm8", hex: "66 0f 71 d1 03 c3", opClass: "sse_shift", opName: "psrlw", dstReg: "xmm1", srcReg: null, srcReg2: null, opWidth: 128, srcWidth: null, imm: 3, memBytes: null, locked: false },
  { name: "vpand", hex: "c5 f1 db c2 c3", opClass: "avx_bitwise", opName: "vpand", dstReg: "xmm0", srcReg: "xmm1", srcReg2: "xmm2", opWidth: 128, srcWidth: 128, imm: null, memBytes: null, locked: false },
  { name: "vpshufb", hex: "c4 e2 71 00 c2 c3", opClass: "avx_shuffle", opName: "vpshufb", dstReg: "xmm0", srcReg: "xmm1", srcReg2: "xmm2", opWidth: 128, srcWidth: 128, imm: null, memBytes: null, locked: false },
  { name: "vpmovmskb", hex: "c5 f9 d7 c1 c3", opClass: "avx_bitmask", opName: "vpmovmskb", dstReg: "eax", srcReg: "xmm1", srcReg2: null, opWidth: 32, srcWidth: 128, imm: null, memBytes: null, locked: false },
  { name: "vpbroadcastb into ymm reads an xmm source", hex: "c4 e2 7d 78 c1 c3", opClass: "avx_broadcast", opName: "vpbroadcastb", dstReg: "ymm0", srcReg: "xmm1", srcReg2: null, opWidth: 256, srcWidth: 8, imm: null, memBytes: null, locked: false },
  { name: "bzhi", hex: "c4 e2 68 f5 c1 c3", opClass: "bmi", opName: "bzhi", dstReg: "eax", srcReg: "ecx", srcReg2: "edx", opWidth: 32, srcWidth: 32, imm: null, memBytes: null, locked: false },
  { name: "vpandd", hex: "62 f1 75 48 db c2 c3", opClass: "evex_bitwise", opName: "vpandd", dstReg: "zmm0", srcReg: "zmm1", srcReg2: "zmm2", opWidth: 512, srcWidth: 512, imm: null, memBytes: null, locked: false },
  { name: "vmovdqu8", hex: "62 f1 7f 48 6f c1 c3", opClass: "evex_mov", opName: "vmovdqu8", dstReg: "zmm0", srcReg: "zmm1", srcReg2: null, opWidth: 512, srcWidth: 512, imm: null, memBytes: null, locked: false },
  { name: "vpcmpb", hex: "62 f3 7d 48 3f c9 04 c3", opClass: "evex_cmp", opName: "vpcmpb", dstReg: "k1", srcReg: "zmm0", srcReg2: "zmm1", opWidth: 64, srcWidth: 512, imm: 4, memBytes: null, locked: false },
  { name: "vpmovb2m", hex: "62 f2 7e 48 29 c8 c3", opClass: "evex_movmask", opName: "vpmovb2m", dstReg: "k1", srcReg: "zmm0", srcReg2: null, opWidth: 64, srcWidth: 512, imm: null, memBytes: null, locked: false },
  { name: "kmovq k,k", hex: "c4 e1 f8 90 ca c3", opClass: "kmask", opName: "kmovq", dstReg: "k1", srcReg: "k2", srcReg2: null, opWidth: 64, srcWidth: 64, imm: null, memBytes: null, locked: false },
  { name: "korq k,k,k", hex: "c4 e1 f4 45 ea c3", opClass: "kmask", opName: "korq", dstReg: "k5", srcReg: "k1", srcReg2: "k2", opWidth: 64, srcWidth: 64, imm: null, memBytes: null, locked: false },
  { name: "kortestq", hex: "c4 e1 f8 98 ca c3", opClass: "kmask", opName: "kortestq", dstReg: "k1", srcReg: "k2", srcReg2: null, opWidth: 64, srcWidth: 64, imm: null, memBytes: null, locked: false },
  { name: "popcnt 64", hex: "f3 48 0f b8 f6 c3", opClass: "popcnt", opName: "popcnt", dstReg: "rsi", srcReg: "rsi", srcReg2: null, opWidth: 64, srcWidth: 64, imm: null, memBytes: null, locked: false },
  { name: "punpcklqdq", hex: "66 0f 6c c0 c3", opClass: "sse_shuffle", opName: "punpcklqdq", dstReg: "xmm0", srcReg: "xmm0", srcReg2: null, opWidth: 128, srcWidth: 128, imm: null, memBytes: null, locked: false },
  { name: "EVEX vpcmpeqb k,zmm,m512", hex: "62 f1 05 48 74 3f c3", opClass: "evex_cmp", opName: "vpcmpeqb", dstReg: "k7", srcReg: "zmm15", srcReg2: null, opWidth: 64, srcWidth: 512, imm: null, memBytes: 64, locked: false },
  { name: "EVEX vpcmpeqb k{k},zmm,m512", hex: "62 f1 75 49 74 0e c3", opClass: "evex_cmp", opName: "vpcmpeqb", dstReg: "k1", srcReg: "zmm1", srcReg2: null, opWidth: 64, srcWidth: 512, imm: null, memBytes: 64, locked: false },
  { name: "EVEX vpminub zmm,zmm,zmm", hex: "62 f1 75 48 da ca c3", opClass: "evex_arith", opName: "vpminub", dstReg: "zmm1", srcReg: "zmm1", srcReg2: "zmm2", opWidth: 512, srcWidth: 512, imm: null, memBytes: null, locked: false },
  { name: "EVEX vpsrlw zmm,zmm,imm8", hex: "62 f1 7d 48 71 d0 04 c3", opClass: "evex_shift", opName: "vpsrlw", dstReg: "zmm0", srcReg: "zmm0", srcReg2: null, opWidth: 512, srcWidth: 512, imm: 4, memBytes: null, locked: false },
  { name: "EVEX vpbroadcastb zmm16,xmm7", hex: "62 e2 7d 48 78 c7 c3", opClass: "evex_broadcast", opName: "vpbroadcastb", dstReg: "zmm16", srcReg: "xmm7", srcReg2: null, opWidth: 512, srcWidth: 128, imm: null, memBytes: null, locked: false },
  { name: "EVEX vpshufb zmm3,zmm16,zmm1", hex: "62 f2 7d 40 00 d9 c3", opClass: "evex_shuffle", opName: "vpshufb", dstReg: "zmm3", srcReg: "zmm16", srcReg2: "zmm1", opWidth: 512, srcWidth: 512, imm: null, memBytes: null, locked: false },
];

test("batch-two scalar, SSE2, VEX, and EVEX forms decode, cross-check, and stay refused by zerolang-leaf-v1", () => {
  for (const fixture of BATCH2_DECODED_AND_REFUSED) {
    const bytes = hexBytesOf(fixture.hex);
    const decoded = decodeLeaf(bytes);
    if (decoded.ok === false) {
      assert.fail(`${fixture.name}: decodeLeaf refused: ${decoded.message}`);
    }
    const insn = decoded.insns[0] as DecodedInsn;
    assert.equal(insn.opClass, fixture.opClass, fixture.name);
    assert.equal(insn.opName, fixture.opName, fixture.name);
    assert.equal(insn.dstReg, fixture.dstReg, fixture.name);
    assert.equal(insn.srcReg, fixture.srcReg, fixture.name);
    assert.equal(insn.srcReg2, fixture.srcReg2, fixture.name);
    assert.equal(insn.opWidth, fixture.opWidth, fixture.name);
    if (fixture.srcWidth !== null) {
      assert.equal(insn.srcWidth, fixture.srcWidth, fixture.name);
    }
    assert.equal(insn.immediate, fixture.imm, fixture.name);
    assert.equal(insn.lockPrefix, fixture.locked, fixture.name);
    if (fixture.memBytes === null) {
      assert.equal(insn.memAccess.length, 0, fixture.name);
    } else {
      assert.equal(insn.memAccess.length, 1, fixture.name);
      assert.equal(insn.memAccess[0]?.width, fixture.memBytes, fixture.name);
    }

    const checked = crossCheck(bytes, decoded.insns);
    assert.equal(checked.ok, true, `${fixture.name}: ${checked.ok === false ? checked.message : ""}`);

    const leafResult = verifyLeaf(bytes);
    assert.equal(leafResult.ok, false, fixture.name);
    assert.equal(leafResult.code, "opcode-not-allowed", fixture.name);
    assert.equal(leafResult.offset, 0, fixture.name);
    assert.equal(leafResult.violatedInvariant, "decoding", fixture.name);
    assert.equal(
      leafResult.message,
      fixture.locked
        ? `${fixture.opName} under a lock prefix is not part of the v1 leaf allowlist`
        : `${fixture.opName} is not part of the v1 leaf allowlist`,
      fixture.name,
    );
  }
});

test("the batch-two vector forms decode high EVEX registers and refuse invalid forms", () => {
  // EVEX spends the X bit as the fifth bit of a register-form r/m operand (zmm17).
  const aboveBytes = hexBytesOf("62 31 75 48 db c1 c3");
  const above = decodeLeaf(aboveBytes);
  assert.equal(above.ok, true);
  if (above.ok) {
    assert.equal(above.insns[0]?.opName, "vpandd");
    assert.equal(above.insns[0]?.dstReg, "zmm8");
    assert.equal(above.insns[0]?.srcReg, "zmm1");
    assert.equal(above.insns[0]?.srcReg2, "zmm17");
    const cc = crossCheck(aboveBytes, above.insns);
    assert.equal(cc.ok, true, cc.ok ? "" : cc.message);
  }

  // EVEX vpsrlw must be classified as evex_shift so zerolang-avx2-v1 refuses it while zerolang-avx512-v1 accepts it.
  const evexVpsrlw = hexBytesOf("62 f1 7d 48 71 d0 04 c3");
  const avx2Res = verifyLeaf(evexVpsrlw, AVX2_PROFILE);
  assert.equal(avx2Res.ok, false);
  assert.equal(avx2Res.code, "opcode-not-allowed");
  const avx512Res = verifyLeaf(evexVpsrlw, AVX512_PROFILE);
  assert.equal(avx512Res.ok, true);

  // EVEX zeroing mask (z=1) on compare-to-mask (`vpcmpeqb`) is #UD and refused.
  const zeroMask = decodeLeaf(hexBytesOf("62 f1 75 c9 74 0e"));
  assert.equal(zeroMask.ok, false);
  if (zeroMask.ok === false) {
    assert.equal(zeroMask.code, "opcode-not-allowed");
    assert.match(zeroMask.message, /zero-masked|zeroing mask/);
  }

  // korq requires register mask operands.
  const memKorq = decodeLeaf(hexBytesOf("c4 e1 f4 45 00"));
  assert.equal(memKorq.ok, false);
  if (memKorq.ok === false) {
    assert.equal(memKorq.code, "opcode-not-allowed");
    assert.match(memKorq.message, /register mask operands/);
  }

  // vpmovb2m has no memory form.
  const memory = decodeLeaf(hexBytesOf("62 f2 7e 48 29 00"));
  assert.equal(memory.ok, false);
  if (memory.ok === false) {
    assert.equal(memory.code, "opcode-not-allowed");
    assert.match(memory.message, /register source/);
  }

  // Masked `vpandd zmm1{k2}, zmm1, zmm2` carries evexMask=2, while masked `vpsrldq` and `vpmovb2m` are #UD and refused.
  const maskedValid = decodeLeaf(hexBytesOf("62 f1 75 4a db ca"));
  assert.equal(maskedValid.ok, true);
  if (maskedValid.ok) {
    assert.equal(maskedValid.insns[0]?.evexMask, 2);
  }
  const maskedUd = decodeLeaf(hexBytesOf("62 f1 7d 49 73 d9 04"));
  assert.equal(maskedUd.ok, false);
  if (maskedUd.ok === false) {
    assert.equal(maskedUd.code, "opcode-not-allowed");
    assert.match(maskedUd.message, /masked/);
  }
});

test("an extended register and an extended SIB index decode in the batch-two forms", () => {
  const mask = decodeLeaf(hexBytesOf("66 41 0f d7 c1 c3"));
  assert.equal(mask.ok, true);
  if (mask.ok) {
    assert.equal(mask.insns[0]?.dstReg, "eax");
    assert.equal(mask.insns[0]?.srcReg, "xmm9");
  }

  const compare = decodeLeaf(hexBytesOf("66 44 0f 74 c1 c3"));
  assert.equal(compare.ok, true);
  if (compare.ok) {
    assert.equal(compare.insns[0]?.dstReg, "xmm8");
    assert.equal(compare.insns[0]?.srcReg, "xmm1");
  }

  const shuffle = decodeLeaf(hexBytesOf("66 42 0f 38 00 4c 08 03"));
  assert.equal(shuffle.ok, true);
  if (shuffle.ok) {
    assert.equal(shuffle.insns[0]?.memAccess[0]?.base, "rax");
    assert.equal(shuffle.insns[0]?.memAccess[0]?.index, "r9");
    assert.equal(shuffle.insns[0]?.memAccess[0]?.disp, 3);
  }
});

test("invalid, redundant-prefix, and truncated SSE/SSE2 encodings fail closed", () => {
  const rejected: { name: string; hex: string; code: string }[] = [
    { name: "redundant REX.W on movaps", hex: "48 0f 28 c1 c3", code: "opcode-not-allowed" },
    { name: "redundant REX.W on addss", hex: "f3 48 0f 58 c1 c3", code: "opcode-not-allowed" },
    { name: "redundant REX.W on movdqa", hex: "66 48 0f 6f c1 c3", code: "opcode-not-allowed" },
    { name: "redundant REX.W on movmskps", hex: "48 0f 50 c1 c3", code: "opcode-not-allowed" },
    { name: "redundant bare REX 0x40 on addps", hex: "40 0f 58 c1 c3", code: "opcode-not-allowed" },
    { name: "movlps store with register dst", hex: "0f 13 c1 c3", code: "opcode-not-allowed" },
    { name: "movhps store with register dst", hex: "0f 17 c1 c3", code: "opcode-not-allowed" },
    { name: "movmskps with memory src", hex: "0f 50 07 c3", code: "opcode-not-allowed" },
    { name: "66 combined with f3", hex: "66 f3 0f 58 c1 c3", code: "opcode-not-allowed" },
    { name: "f3 combined with 66", hex: "f3 66 0f 58 c1 c3", code: "opcode-not-allowed" },
    { name: "repeated f3 prefix", hex: "f3 f3 0f 58 c1 c3", code: "opcode-not-allowed" },
    { name: "f3 after REX", hex: "41 f3 0f 58 c1 c3", code: "opcode-not-allowed" },
    { name: "f3 before non-SSE 0f 05", hex: "f3 0f 05 c3", code: "opcode-not-allowed" },
    { name: "f3 before non-SSE 0f b6", hex: "f3 0f b6 c1 c3", code: "opcode-not-allowed" },
    { name: "f3 before a non-string 1-byte opcode", hex: "f3 88 c1 c3", code: "opcode-not-allowed" },
    { name: "66 on rsqrtps (no architectural rsqrtpd)", hex: "66 0f 52 c1 c3", code: "opcode-not-allowed" },
    { name: "66 combined with REX.W on integer movzx", hex: "66 48 0f b6 c0 c3", code: "opcode-not-allowed" },
    { name: "truncated shufps imm8", hex: "0f c6 c1", code: "undecodable" },
    { name: "truncated cmpps imm8", hex: "0f c2 c1", code: "undecodable" },
    { name: "truncated cmpss imm8", hex: "f3 0f c2 c1", code: "undecodable" },
    { name: "truncated pshufd imm8", hex: "66 0f 70 c1", code: "undecodable" },
  ];
  for (const item of rejected) {
    const decoded = decodeLeaf(hexBytesOf(item.hex));
    assert.equal(decoded.ok, false, `${item.name}: expected refusal`);
    if (decoded.ok === false) {
      assert.equal(decoded.code, item.code, `${item.name}: ${decoded.message}`);
    }
  }
});

test("movss readsRegs tracks upper-96-bit preservation on register targets and zeroing on memory loads", () => {
  // f3 0f 10 c1 -> movss xmm0, xmm1 (preserves upper 96 bits of xmm0)
  const loadReg = decodeLeaf(hexBytesOf("f3 0f 10 c1"));
  assert.equal(loadReg.ok, true);
  if (loadReg.ok) {
    assert.deepEqual(loadReg.insns[0]?.readsRegs, ["xmm0", "xmm1"]);
    assert.deepEqual(loadReg.insns[0]?.writesRegs, ["xmm0"]);
  }

  // f3 0f 10 07 -> movss xmm0, dword ptr [rdi] (zeros upper 96 bits of xmm0)
  const loadMem = decodeLeaf(hexBytesOf("f3 0f 10 07"));
  assert.equal(loadMem.ok, true);
  if (loadMem.ok) {
    assert.deepEqual(loadMem.insns[0]?.readsRegs, ["rdi"]);
    assert.deepEqual(loadMem.insns[0]?.writesRegs, ["xmm0"]);
  }

  // f3 0f 11 c1 -> movss xmm1, xmm0 (preserves upper 96 bits of xmm1)
  const storeReg = decodeLeaf(hexBytesOf("f3 0f 11 c1"));
  assert.equal(storeReg.ok, true);
  if (storeReg.ok) {
    assert.deepEqual(storeReg.insns[0]?.readsRegs, ["xmm1", "xmm0"]);
    assert.deepEqual(storeReg.insns[0]?.writesRegs, ["xmm1"]);
  }

  // f3 0f 11 07 -> movss dword ptr [rdi], xmm0 (stores low 32 bits to memory)
  const storeMem = decodeLeaf(hexBytesOf("f3 0f 11 07"));
  assert.equal(storeMem.ok, true);
  if (storeMem.ok) {
    assert.deepEqual(storeMem.insns[0]?.readsRegs, ["xmm0", "rdi"]);
    assert.deepEqual(storeMem.insns[0]?.writesRegs, []);
  }
});

test("verify-leaf CLI refuses SSE2 forms with opcode-not-allowed", () => {
  const { status, report } = verify("0f 58 c1 c3");
  assert.equal(status, 1);
  assert.equal(report.ok, false);
  assert.equal(report.code, "opcode-not-allowed");
  assert.equal(report.offset, 0);
  assert.equal(report.message, "addps is not part of the v1 leaf allowlist");
});

test("the hex parser strips comments and rejects malformed input", () => {
  const ok = parseHexInput("0000: 31 c0  ; xor\n0002: c3");
  assert.equal(ok.ok, true);
  if (ok.ok) {
    assert.deepEqual(ok.bytes, [0x31, 0xc0, 0xc3]);
  }

  const badHex = parseHexInput("31 zz");
  assert.equal(badHex.ok, false);
  if (badHex.ok === false) {
    assert.equal(badHex.error.code, "bad-hex");
  }

  const odd = parseHexInput("3 1c0");
  assert.equal(odd.ok, false);

  const empty = parseHexInput("   \n ; only a comment\n");
  assert.equal(empty.ok, false);
  if (empty.ok === false) {
    assert.equal(empty.error.code, "empty-input");
  }
});

test("verify-leaf needs an input and rejects both flags together", () => {
  const missing = runCli(["verify-leaf"]);
  assert.equal(missing.status, 2);
  assert.equal(JSON.parse(missing.stderr).error, "usage");

  const both = runCli(["verify-leaf", "--hex", "c3", "--file", "x"]);
  assert.equal(both.status, 2);
});

test("rejects an oscillating multi-back-edge loop whose counter alternates +1 and -1", () => {
  // mov eax, 2; H: cmp rax, 2; ja dec_b; inc rax; cmp rax, 5; jb H; ret;
  // dec_b: cmp rax, 2; jb done; dec rax; cmp rax, 5; jb H; done: ret
  // Oscillates rax 2 -> 3 -> 2 -> 3 forever across the two back edges.
  const oscillating =
    "b8 02 00 00 00 48 83 f8 02 77 0a 48 ff c0 48 83 f8 05 72 f1 c3 48 83 f8 02 72 09 48 ff c8 48 83 f8 05 72 e1 c3";
  const parsed = parseHexInput(oscillating);
  assert.equal(parsed.ok, true);
  if (parsed.ok) {
    const res = verifyLeaf(parsed.bytes);
    assert.equal(res.ok, false, "oscillating multi-back-edge loop must be rejected");
    assert.equal(res.code, "non-monotone-back-edge");
  }
});

test("rejects byte-sized sign comparison (cmp al, 0; jns) from bounding a wider register", () => {
  // cmp rsi, 200; jb done; xor eax, eax; cmp rsi, 200; je skip; mov eax, 256;
  // skip: cmp al, 0; jns read; ret; read: mov al, [rdi+rax]; done: ret
  // At skip, rax is [0, 256]; when rsi=201, rax=256 (al=0), cmp al, 0 sets SF=0, reading OOB [rdi+256].
  const narrowSignOob =
    "48 81 fe c8 00 00 00 72 18 31 c0 48 81 fe c8 00 00 00 74 05 b8 00 01 00 00 3c 00 79 01 c3 8a 04 07 c3";
  const parsed = parseHexInput(narrowSignOob);
  assert.equal(parsed.ok, true);
  if (parsed.ok) {
    const res = verifyLeaf(parsed.bytes);
    assert.equal(res.ok, false, "byte-sized jns must not bound full register rax");
    assert.equal(res.code, "illegal-memory-access");
  }
});

test("clc and stc are allowed in zerolang-func-v2 and above, refused in leaf-v1; cld and std stay refused everywhere", () => {
  const profilesAboveLeaf = [
    "zerolang-func-v2",
    "zerolang-simd-v1",
    "zerolang-module-v1",
    "zerolang-avx2-v1",
    "zerolang-avx512-v1",
  ];

  // Frozen zerolang-leaf-v1 refuses clc, stc, cld, and std
  for (const hex of ["f8 c3", "f9 c3", "fc c3", "fd c3"]) {
    const res = runCli(["verify-leaf", "--profile", "zerolang-leaf-v1", "--hex", hex]);
    assert.equal(res.status, 1, `zerolang-leaf-v1 must refuse ${hex}`);
    const report = JSON.parse(res.stdout) as VerifyReport;
    assert.equal(report.ok, false);
    assert.equal(report.code, "opcode-not-allowed");
  }

  // zerolang-func-v2 and above accept clc and stc, while cld and std remain refused
  for (const profile of profilesAboveLeaf) {
    for (const hex of ["f8 c3", "f9 c3"]) {
      const res = runCli(["verify-leaf", "--profile", profile, "--hex", hex]);
      assert.equal(res.status, 0, `${profile} should accept ${hex}: ${res.stdout}${res.stderr}`);
      const report = JSON.parse(res.stdout) as VerifyReport;
      assert.equal(report.ok, true);
      assert.equal(report.code, "verified");
    }
    for (const hex of ["fc c3", "fd c3"]) {
      const res = runCli(["verify-leaf", "--profile", profile, "--hex", hex]);
      assert.equal(res.status, 1, `${profile} must refuse ${hex}`);
      const report = JSON.parse(res.stdout) as VerifyReport;
      assert.equal(report.ok, false);
      assert.equal(report.code, "opcode-not-allowed");
    }
  }
});
