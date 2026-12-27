/**
 * AVX2 (VEX) integer forms: exact-tier lifting, concrete evaluation, the SMT model
 * against that evaluation, and a live functional proof of an AVX2 kernel.
 *
 * The CPU ground truth for every one of these forms lives in `test/model-vs-cpu-x64.test.ts`,
 * which executes each `EXACT_X64_FORM_IDS` entry on the host CPU.
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { chmodSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";

import { cli, ROOT } from "../harness.ts";
import {
  CPU_SCRATCH_BASE_LO,
  CPU_SCRATCH_SIZE,
  runBatchOnRealCpu,
  type CpuInputCase,
} from "../x64-cpu-oracle.ts";
import { X86_64_ARCH } from "../../src/arch/descriptor.ts";
import { isMnemonicForArch } from "../../src/arch/dispatch.ts";
import { decodeLeaf, requiredAlignForX64Mem } from "../../src/verify/decode-x64.ts";
import { crossCheck } from "../../src/verify/cross-check.ts";
import { evalX64Ir, type X64ConcreteState } from "../../src/verify/eval-x64-ir.ts";
import { verifyLeafWithStates } from "../../src/verify/index.ts";
import { u64FromLoHi, type U64Word } from "../../src/verify/ir-x64.ts";
import { gprIndex, AVX2_PROFILE } from "../../src/verify/isa-profile.ts";
import { classifyExactFormId, EXACT_X64_FORM_IDS, liftAndCheckX64 } from "../../src/verify/lift-x64.ts";
import { checkVcReduction } from "../../src/experimental/prove/reduction-check.ts";
import { verifyLeafShadow } from "../../src/verify/shadow-ir.ts";
import { parseProofHints } from "../../src/experimental/prove/hints.ts";
import { parseAndValidateSpec, verifySideChannelX64, type RoutineSpec } from "../../src/experimental/prove/index.ts";
import { emitX64DiffCheckSmt2, emitX64ProofVcs, type X64DiffConcreteState } from "../../src/experimental/prove/smt-x64.ts";
import { runSmt2 } from "../../src/experimental/prove/solver.ts";
import { parseJson } from "../../src/catalog/json.ts";
import { validateContract, type RoutineContract } from "../../src/catalog/schema.ts";

const FIXTURES = resolve(ROOT, "test/experimental/fixtures/prove");
const HAS_Z3 = spawnSync("z3", ["--version"], { encoding: "utf8" }).status === 0;

function hexBytes(hex: string): number[] {
  return hex.trim().split(/\s+/).map((p) => Number.parseInt(p, 16));
}

function runZero(
  args: readonly string[],
  timeoutMs: number = 120_000,
): { status: number | null; stdout: string; stderr: string } {
  const { file, prefix } = cli();
  const res = spawnSync(file, [...prefix, ...args], {
    cwd: ROOT,
    encoding: "utf8",
    timeout: timeoutMs,
  });
  return { status: res.status ?? -1, stdout: res.stdout ?? "", stderr: res.stderr ?? "" };
}

function emptyState(): X64ConcreteState {
  return {
    regs: Array.from({ length: 16 }, () => u64FromLoHi(0, 0)),
    ymm: new Uint32Array(128),
    flags: { cf: false, zf: false, sf: false, of: false, pf: false, df: false },
    mem: new Uint8Array(64),
    memBase: u64FromLoHi(0x406000, 0),
    rip: 0,
    halted: false,
    indirectTarget: null,
  };
}

function toDiffState(s: X64ConcreteState): X64DiffConcreteState {
  const names = [
    "rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi",
    "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15",
  ];
  const regs = new Map<string, U64Word>();
  for (let i = 0; i < names.length; i++) {
    regs.set(names[i] as string, s.regs[gprIndex(names[i] as string)] as U64Word);
  }
  return {
    regs,
    ymm: new Uint32Array(s.ymm),
    cf: s.flags.cf,
    zf: s.flags.zf,
    sf: s.flags.sf,
    of: s.flags.of,
    mem: new Uint8Array(s.mem),
    memBase: s.memBase,
  };
}

/** One sample per modeled AVX2 form: register and memory variants at both widths. */
const FORMS: { name: string; hex: string }[] = [
  // Three-operand bitwise, compare, arithmetic (dst = vvvv op rm)
  { name: "vpand ymm", hex: "c5 f5 db c2" },
  { name: "vpand ymm mem", hex: "c5 f5 db 07" },
  { name: "vpand xmm", hex: "c5 f1 db c2" },
  { name: "vpand xmm mem", hex: "c5 f1 db 07" },
  { name: "vpandn ymm", hex: "c5 f5 df c2" },
  { name: "vpandn ymm mem", hex: "c5 f5 df 07" },
  { name: "vpandn xmm", hex: "c5 f1 df c2" },
  { name: "vpandn xmm mem", hex: "c5 f1 df 07" },
  { name: "vpor ymm", hex: "c5 f5 eb c2" },
  { name: "vpor ymm mem", hex: "c5 f5 eb 07" },
  { name: "vpor xmm", hex: "c5 f1 eb c2" },
  { name: "vpor xmm mem", hex: "c5 f1 eb 07" },
  { name: "vpxor ymm", hex: "c5 f5 ef c2" },
  { name: "vpxor ymm mem", hex: "c5 f5 ef 07" },
  { name: "vpxor xmm", hex: "c5 f1 ef c2" },
  { name: "vpxor xmm mem", hex: "c5 f1 ef 07" },
  { name: "vpcmpeqb ymm", hex: "c5 f5 74 c2" },
  { name: "vpcmpeqb ymm mem", hex: "c5 f5 74 07" },
  { name: "vpcmpeqb xmm", hex: "c5 f1 74 c2" },
  { name: "vpcmpeqb xmm mem", hex: "c5 f1 74 07" },
  { name: "vpcmpgtb ymm", hex: "c5 f5 64 c2" },
  { name: "vpcmpgtb ymm mem", hex: "c5 f5 64 07" },
  { name: "vpcmpgtb xmm", hex: "c5 f1 64 c2" },
  { name: "vpcmpgtb xmm mem", hex: "c5 f1 64 07" },
  { name: "vpaddb ymm", hex: "c5 f5 fc c2" },
  { name: "vpaddb ymm mem", hex: "c5 f5 fc 07" },
  { name: "vpaddb xmm", hex: "c5 f1 fc c2" },
  { name: "vpaddb xmm mem", hex: "c5 f1 fc 07" },
  { name: "vpaddq ymm", hex: "c5 f5 d4 c2" },
  { name: "vpaddq ymm mem", hex: "c5 f5 d4 07" },
  { name: "vpaddq xmm", hex: "c5 f1 d4 c2" },
  { name: "vpaddq xmm mem", hex: "c5 f1 d4 07" },
  { name: "vpsubb ymm", hex: "c5 f5 f8 c2" },
  { name: "vpsubb ymm mem", hex: "c5 f5 f8 07" },
  { name: "vpsubb xmm", hex: "c5 f1 f8 c2" },
  { name: "vpsubb xmm mem", hex: "c5 f1 f8 07" },
  { name: "vpminub ymm", hex: "c5 f5 da c2" },
  { name: "vpminub ymm mem", hex: "c5 f5 da 07" },
  { name: "vpminub xmm", hex: "c5 f1 da c2" },
  { name: "vpminub xmm mem", hex: "c5 f1 da 07" },
  { name: "vpmaxub ymm", hex: "c5 f5 de c2" },
  { name: "vpmaxub ymm mem", hex: "c5 f5 de 07" },
  { name: "vpmaxub xmm", hex: "c5 f1 de c2" },
  { name: "vpmaxub xmm mem", hex: "c5 f1 de 07" },
  { name: "vpsadbw ymm", hex: "c5 f5 f6 c2" },
  { name: "vpsadbw ymm mem", hex: "c5 f5 f6 07" },
  { name: "vpsadbw xmm", hex: "c5 f1 f6 c2" },
  { name: "vpsadbw xmm mem", hex: "c5 f1 f6 07" },
  // Immediate shifts (dst = vvvv, source = rm)
  { name: "vpsrlw ymm", hex: "c5 fd 71 d1 04" },
  { name: "vpsrlw xmm", hex: "c5 f9 71 d1 04" },
  { name: "vpsrldq ymm", hex: "c5 fd 73 d9 08" },
  { name: "vpsrldq xmm", hex: "c5 f9 73 d9 08" },
  // Bitmask extraction
  { name: "vpmovmskb ymm", hex: "c5 fd d7 c1" },
  { name: "vpmovmskb xmm", hex: "c5 f9 d7 c1" },
  // Vector moves
  { name: "vmovdqa ymm reg", hex: "c5 fd 6f c1" },
  { name: "vmovdqa ymm load", hex: "c5 fd 6f 07" },
  { name: "vmovdqa ymm store", hex: "c5 fd 7f 07" },
  { name: "vmovdqa xmm reg", hex: "c5 f9 6f c1" },
  { name: "vmovdqa xmm load", hex: "c5 f9 6f 07" },
  { name: "vmovdqa xmm store", hex: "c5 f9 7f 07" },
  { name: "vmovdqu ymm reg", hex: "c5 fe 6f c1" },
  { name: "vmovdqu ymm load", hex: "c5 fe 6f 07" },
  { name: "vmovdqu ymm store", hex: "c5 fe 7f 07" },
  { name: "vmovdqu xmm reg", hex: "c5 fa 6f c1" },
  { name: "vmovdqu xmm load", hex: "c5 fa 6f 07" },
  { name: "vmovdqu xmm store", hex: "c5 fa 7f 07" },
  { name: "vmovd xmm, r32", hex: "c5 f9 6e c0" },
  { name: "vmovd r32, xmm", hex: "c5 f9 7e c0" },
  { name: "vmovd xmm, m32", hex: "c5 f9 6e 07" },
  { name: "vmovd m32, xmm", hex: "c5 f9 7e 07" },
  { name: "vmovq xmm, r64", hex: "c4 e1 f9 6e c0" },
  { name: "vmovq r64, xmm", hex: "c4 e1 f9 7e c0" },
  { name: "vmovq xmm, m64", hex: "c4 e1 f9 6e 07" },
  { name: "vmovq m64, xmm", hex: "c4 e1 f9 7e 07" },
  // Broadcasts
  { name: "vpbroadcastb ymm, xmm", hex: "c4 e2 7d 78 c1" },
  { name: "vpbroadcastb ymm, m8", hex: "c4 e2 7d 78 07" },
  { name: "vpbroadcastb xmm, xmm", hex: "c4 e2 79 78 c1" },
  { name: "vpbroadcastb xmm, m8", hex: "c4 e2 79 78 07" },
  { name: "vpbroadcastd ymm, xmm", hex: "c4 e2 7d 58 c1" },
  { name: "vpbroadcastd ymm, m32", hex: "c4 e2 7d 58 07" },
  { name: "vpbroadcastd xmm, xmm", hex: "c4 e2 79 58 c1" },
  { name: "vpbroadcastd xmm, m32", hex: "c4 e2 79 58 07" },
  { name: "vpbroadcastq ymm, xmm", hex: "c4 e2 7d 59 c1" },
  { name: "vpbroadcastq ymm, m64", hex: "c4 e2 7d 59 07" },
  { name: "vpbroadcastq xmm, xmm", hex: "c4 e2 79 59 c1" },
  { name: "vpbroadcastq xmm, m64", hex: "c4 e2 79 59 07" },
  { name: "vbroadcasti128 ymm, m128", hex: "c4 e2 7d 5a 07" },
  // Lane extraction and upper-lane zeroing
  { name: "vextracti128 xmm, ymm, 1", hex: "c4 e3 7d 39 c8 01" },
  { name: "vextracti128 xmm, ymm, 0", hex: "c4 e3 7d 39 c8 00" },
  { name: "vextracti128 m128, ymm, 1", hex: "c4 e3 7d 39 0f 01" },
  { name: "vzeroupper", hex: "c5 f8 77" },
  // Extended AVX2 integer, shuffle, permute, shift, broadcast, vptest, and BMI1/LZCNT forms
  { name: "vpaddw ymm", hex: "c5 f5 fd c2" },
  { name: "vpaddd ymm", hex: "c5 f5 fe c2" },
  { name: "vpsubw ymm", hex: "c5 f5 f9 c2" },
  { name: "vpsubd ymm", hex: "c5 f5 fa c2" },
  { name: "vpsubq ymm", hex: "c5 f5 fb c2" },
  { name: "vpaddusb ymm", hex: "c5 f5 dc c2" },
  { name: "vpaddusw ymm", hex: "c5 f5 dd c2" },
  { name: "vpsubusb ymm", hex: "c5 f5 d8 c2" },
  { name: "vpsubusw ymm", hex: "c5 f5 d9 c2" },
  { name: "vpaddsb ymm", hex: "c5 f5 ec c2" },
  { name: "vpaddsw ymm", hex: "c5 f5 ed c2" },
  { name: "vpsubsb ymm", hex: "c5 f5 e8 c2" },
  { name: "vpsubsw ymm", hex: "c5 f5 e9 c2" },
  { name: "vpminuw ymm", hex: "c4 e2 75 3a c2" },
  { name: "vpminud ymm", hex: "c4 e2 75 3b c2" },
  { name: "vpminsb ymm", hex: "c4 e2 75 38 c2" },
  { name: "vpminsw ymm", hex: "c5 f5 ea c2" },
  { name: "vpminsd ymm", hex: "c4 e2 75 39 c2" },
  { name: "vpmaxuw ymm", hex: "c4 e2 75 3e c2" },
  { name: "vpmaxud ymm", hex: "c4 e2 75 3f c2" },
  { name: "vpmaxsb ymm", hex: "c4 e2 75 3c c2" },
  { name: "vpmaxsw ymm", hex: "c5 f5 ee c2" },
  { name: "vpmaxsd ymm", hex: "c4 e2 75 3d c2" },
  { name: "vpmullw ymm", hex: "c5 f5 d5 c2" },
  { name: "vpmulld ymm", hex: "c4 e2 75 40 c2" },
  { name: "vpmuludq ymm", hex: "c5 f5 f4 c2" },
  { name: "vpcmpeqw ymm", hex: "c5 f5 75 c2" },
  { name: "vpcmpeqd ymm", hex: "c5 f5 76 c2" },
  { name: "vpcmpeqq ymm", hex: "c4 e2 75 29 c2" },
  { name: "vpcmpgtw ymm", hex: "c5 f5 65 c2" },
  { name: "vpcmpgtd ymm", hex: "c5 f5 66 c2" },
  { name: "vpcmpgtq ymm", hex: "c4 e2 75 37 c2" },
  { name: "vptest xmm, xmm", hex: "c4 e2 79 17 c1" },
  { name: "vptest ymm, ymm", hex: "c4 e2 7d 17 c1" },
  { name: "vptest ymm, m256", hex: "c4 e2 7d 17 07" },
  { name: "vpshufb xmm", hex: "c4 e2 71 00 c2" },
  { name: "vpshufb ymm", hex: "c4 e2 75 00 c2" },
  { name: "vpshufb ymm, m256", hex: "c4 e2 75 00 07" },
  { name: "vpshufd ymm", hex: "c5 fd 70 c1 93" },
  { name: "vpshuflw ymm", hex: "c5 ff 70 c1 b1" },
  { name: "vpshufhw ymm", hex: "c5 fe 70 c1 4e" },
  { name: "vpalignr ymm", hex: "c4 e3 75 0f c2 05" },
  { name: "vpunpcklbw ymm", hex: "c5 f5 60 c2" },
  { name: "vpunpckhbw ymm", hex: "c5 f5 68 c2" },
  { name: "vpunpcklwd ymm", hex: "c5 f5 61 c2" },
  { name: "vpunpckhwd ymm", hex: "c5 f5 69 c2" },
  { name: "vpunpckldq ymm", hex: "c5 f5 62 c2" },
  { name: "vpunpckhdq ymm", hex: "c5 f5 6a c2" },
  { name: "vpunpcklqdq ymm", hex: "c5 f5 6c c2" },
  { name: "vpunpckhqdq ymm", hex: "c5 f5 6d c2" },
  { name: "vpacksswb ymm", hex: "c5 f5 63 c2" },
  { name: "vpackuswb ymm", hex: "c5 f5 67 c2" },
  { name: "vpackssdw ymm", hex: "c5 f5 6b c2" },
  { name: "vpackusdw ymm", hex: "c4 e2 75 2b c2" },
  { name: "vpermq ymm", hex: "c4 e3 fd 00 c1 93" },
  { name: "vpermd ymm", hex: "c4 e2 75 36 c2" },
  { name: "vperm2i128 ymm", hex: "c4 e3 75 46 c2 31" },
  { name: "vinserti128 ymm, xmm", hex: "c4 e3 75 38 c2 01" },
  { name: "vinserti128 ymm, m128", hex: "c4 e3 75 38 07 01" },
  { name: "vpbroadcastw ymm, xmm", hex: "c4 e2 7d 79 c1" },
  { name: "vpbroadcastw ymm, m16", hex: "c4 e2 7d 79 07" },
  { name: "vpsllw ymm, imm", hex: "c5 fd 71 f1 05" },
  { name: "vpslld ymm, imm", hex: "c5 fd 72 f1 07" },
  { name: "vpsllq ymm, imm", hex: "c5 fd 73 f1 11" },
  { name: "vpsrld ymm, imm", hex: "c5 fd 72 d1 07" },
  { name: "vpsrlq ymm, imm", hex: "c5 fd 73 d1 11" },
  { name: "vpsraw ymm, imm", hex: "c5 fd 71 e1 05" },
  { name: "vpsrad ymm, imm", hex: "c5 fd 72 e1 07" },
  { name: "vpslldq ymm, imm", hex: "c5 fd 73 f9 03" },
  { name: "vpsllw ymm, xmm", hex: "c5 f5 f1 c2" },
  { name: "vpslld ymm, xmm", hex: "c5 f5 f2 c2" },
  { name: "vpsllq ymm, xmm", hex: "c5 f5 f3 c2" },
  { name: "vpsrlw ymm, xmm", hex: "c5 f5 d1 c2" },
  { name: "vpsrld ymm, xmm", hex: "c5 f5 d2 c2" },
  { name: "vpsrlq ymm, xmm", hex: "c5 f5 d3 c2" },
  { name: "vpsraw ymm, xmm", hex: "c5 f5 e1 c2" },
  { name: "vpsrad ymm, xmm", hex: "c5 f5 e2 c2" },
  { name: "vpsllvd ymm", hex: "c4 e2 75 47 c2" },
  { name: "vpsllvq ymm", hex: "c4 e2 f5 47 c2" },
  { name: "vpsrlvd ymm", hex: "c4 e2 75 45 c2" },
  { name: "vpsrlvq ymm", hex: "c4 e2 f5 45 c2" },
  { name: "vpsravd ymm", hex: "c4 e2 75 46 c2" },
  { name: "tzcnt r16, r16", hex: "66 f3 0f bc c3" },
  { name: "tzcnt r32, r32", hex: "f3 0f bc c3" },
  { name: "tzcnt r64, r64", hex: "f3 48 0f bc c3" },
  { name: "lzcnt r16, r16", hex: "66 f3 0f bd c3" },
  { name: "lzcnt r32, r32", hex: "f3 0f bd c3" },
  { name: "lzcnt r64, r64", hex: "f3 48 0f bd c3" },
  { name: "blsr r32, r32", hex: "c4 e2 78 f3 cb" },
  { name: "blsr r64, r64", hex: "c4 e2 f8 f3 cb" },
  { name: "blsi r64, r64", hex: "c4 e2 f8 f3 db" },
  { name: "blsmsk r64, r64", hex: "c4 e2 f8 f3 d3" },
  { name: "andn r64, r64, r64", hex: "c4 e2 f0 f2 c3" },
];

test("every modeled AVX2 form passes the dual-decoder cross-check, lifts exact, and classifies to a tested form id", () => {
  for (const sample of FORMS) {
    const bytes = hexBytes(sample.hex);
    const dec = decodeLeaf(bytes);
    assert.equal(dec.ok, true, `${sample.name}: decodeLeaf failed`);
    if (!dec.ok) continue;
    const cc = crossCheck(bytes, dec.insns);
    assert.equal(cc.ok, true, cc.ok ? "" : `${sample.name}: crossCheck disagreed: ${JSON.stringify(cc.disagreements)}`);
    const lifted = liftAndCheckX64(dec.insns);
    assert.equal(lifted.ok, true, `${sample.name}: lifter mismatch: ${lifted.ok ? "" : lifted.mismatches.join("; ")}`);
    if (!lifted.ok) continue;
    const item = lifted.lifted[0]!;
    assert.equal(item.tier, "exact", `${sample.name}: must be exact-tier`);
    const id = classifyExactFormId(dec.insns[0]!, item);
    assert.notEqual(id, null, `${sample.name}: unclassified exact form`);
    assert.ok(
      EXACT_X64_FORM_IDS.indexOf(id as string) >= 0,
      `${sample.name}: form '${String(id)}' missing from EXACT_X64_FORM_IDS`,
    );
  }
});

test("the SMT model of every modeled AVX2 form agrees with the concrete IR evaluator (256-bit state, exact lanes)", () => {
  for (const sample of FORMS) {
    const bytes = hexBytes(sample.hex);
    const dec = decodeLeaf(bytes);
    assert.equal(dec.ok, true);
    if (!dec.ok) continue;
    const lifted = liftAndCheckX64(dec.insns);
    assert.equal(lifted.ok, true);
    if (!lifted.ok) continue;

    const pre = emptyState();
    // Distinct, lane-critical inputs: byte 0 of ymm0 is the broadcast element, ymm1/ymm2
    // carry signed-boundary bytes, and the 64 bytes at rdi hold a different pattern.
    for (let w = 0; w < 8; w++) {
      pre.ymm[0 * 8 + w] = (0x0000a19b ^ (w << 8)) >>> 0;
      pre.ymm[1 * 8 + w] = (0x7f80ff00 ^ (w << 3)) >>> 0;
      pre.ymm[2 * 8 + w] = (0x00807fff ^ (w << 11)) >>> 0;
      pre.ymm[3 * 8 + w] = (0xdeadbeef ^ (w << 5)) >>> 0;
    }
    for (let r = 4; r < 16; r++) {
      for (let w = 0; w < 8; w++) pre.ymm[r * 8 + w] = (0xfeed0000 ^ (r << 12) ^ (w << 2)) >>> 0;
    }
    for (let i = 0; i < 64; i++) pre.mem[i] = (i * 37 + 11) & 0xff;
    pre.mem[0] = 0x9b;
    pre.regs[gprIndex("rdi")] = u64FromLoHi(0x406000, 0);
    pre.regs[gprIndex("rax")] = u64FromLoHi(0x9b, 0);

    const stepped = evalX64Ir(lifted.lifted[0]!, pre);
    assert.equal(stepped.ok, true, `${sample.name}: evalX64Ir failed: ${stepped.ok ? "" : stepped.message}`);
    if (!stepped.ok) continue;

    const opName = lifted.lifted[0]!.opName;
    const isTzLz = opName === "tzcnt" || opName === "lzcnt";
    const diff = emitX64DiffCheckSmt2(
      bytes,
      toDiffState(pre),
      toDiffState(stepped.state),
      isTzLz ? { checkFlags: { cf: true, zf: true, sf: false, of: false } } : {},
    );
    assert.equal(diff.ok, true, `${sample.name}: emitX64DiffCheckSmt2 failed: ${diff.ok ? "" : diff.message}`);
    if (!diff.ok) continue;
    assert.ok(
      diff.feasibleSmt2.includes("(declare-const s0_ymm0 (_ BitVec 256))"),
      `${sample.name}: the model must declare full 256-bit vector registers`,
    );
    if (HAS_Z3) {
      const q1 = runSmt2("z3", diff.feasibleSmt2, 20_000);
      assert.equal(q1.status, "sat", `${sample.name}: feasibility must be SAT, got ${q1.status} (${q1.detail})`);
      const q2 = runSmt2("z3", diff.mismatchSmt2, 20_000);
      assert.equal(q2.status, "unsat", `${sample.name}: SMT model and concrete evaluator disagree, got ${q2.status} (${q2.detail})`);
    }
  }
});

test("VEX.128 destinations zero bits 255:128 while the legacy SSE forms preserve them", () => {
  const cases: { name: string; hex: string; upper: "zeroed" | "preserved" }[] = [
    { name: "vmovdqa xmm0, xmm1", hex: "c5 f9 6f c1", upper: "zeroed" },
    { name: "movdqa xmm0, xmm1", hex: "66 0f 6f c1", upper: "preserved" },
    { name: "vpaddb xmm0, xmm1, xmm2", hex: "c5 f1 fc c2", upper: "zeroed" },
    { name: "vpcmpeqb xmm0, xmm1, xmm2", hex: "c5 f1 74 c2", upper: "zeroed" },
    { name: "vextracti128 xmm0, ymm1, 1", hex: "c4 e3 7d 39 c8 01", upper: "zeroed" },
    { name: "vmovd xmm0, eax", hex: "c5 f9 6e c0", upper: "zeroed" },
  ];
  for (const c of cases) {
    const bytes = hexBytes(c.hex);
    const dec = decodeLeaf(bytes);
    assert.equal(dec.ok, true);
    if (!dec.ok) continue;
    const lifted = liftAndCheckX64(dec.insns);
    assert.equal(lifted.ok, true);
    if (!lifted.ok) continue;
    const pre = emptyState();
    for (let w = 0; w < 8; w++) {
      pre.ymm[0 * 8 + w] = 0x11111111;
      pre.ymm[1 * 8 + w] = 0x22222222;
      pre.ymm[2 * 8 + w] = 0x33333333;
    }
    const stepped = evalX64Ir(lifted.lifted[0]!, pre);
    assert.equal(stepped.ok, true, `${c.name}: ${stepped.ok ? "" : stepped.message}`);
    if (!stepped.ok) continue;
    for (let w = 4; w < 8; w++) {
      const got: number = stepped.state.ymm[0 * 8 + w] as number;
      if (c.upper === "zeroed") {
        assert.equal(got, 0, `${c.name}: upper half word ${String(w)} must be zero, got 0x${got.toString(16)}`);
      } else {
        assert.equal(got, 0x11111111, `${c.name}: upper half word ${String(w)} must be preserved`);
      }
    }
  }
});

test("vzeroupper zeroes bits 255:128 of all 16 vector registers and keeps the low halves", () => {
  const bytes = hexBytes("c5 f8 77");
  const dec = decodeLeaf(bytes);
  assert.equal(dec.ok, true);
  if (!dec.ok) return;
  const lifted = liftAndCheckX64(dec.insns);
  assert.equal(lifted.ok, true);
  if (!lifted.ok) return;
  const pre = emptyState();
  for (let r = 0; r < 16; r++) {
    for (let w = 0; w < 8; w++) pre.ymm[r * 8 + w] = ((r + 1) * 0x01020304) >>> 0;
  }
  const stepped = evalX64Ir(lifted.lifted[0]!, pre);
  assert.equal(stepped.ok, true);
  if (!stepped.ok) return;
  for (let r = 0; r < 16; r++) {
    for (let w = 0; w < 4; w++) {
      assert.equal(stepped.state.ymm[r * 8 + w], ((r + 1) * 0x01020304) >>> 0, `ymm${String(r)} low half must be preserved`);
    }
    for (let w = 4; w < 8; w++) {
      assert.equal(stepped.state.ymm[r * 8 + w], 0, `ymm${String(r)} upper half word ${String(w)} must be zero`);
    }
  }
});

test("the AVX2 32-byte compare kernel emits VCs, infers zerolang-avx2-v1, and proves live on Z3", () => {
  const baseArgs = [
    "--experimental=prove", "prove", "--target", "linux-x86_64",
    "--hex", join(FIXTURES, "avx2-memeq32.hex"),
    "--spec", join(FIXTURES, "avx2-memeq32.spec.json"),
    "--hints", join(FIXTURES, "avx2-memeq32.x86_64.proof.json"),
    "--contract", join(FIXTURES, "avx2-memeq32.contract.json"),
  ];
  const emitted = runZero([...baseArgs, "--solver", "none"]);
  assert.equal(emitted.status, 1, `emit failed: ${emitted.stdout}${emitted.stderr}`);
  const rec = JSON.parse(emitted.stdout) as Record<string, unknown>;
  assert.equal(rec["ok"], false);
  assert.equal(rec["verdict"], "UNPROVED");
  assert.equal(rec["code"], "prove-no-solver");
  assert.equal(rec["profile"], "zerolang-avx2-v1");
  const vcs = rec["vcs"] as { name: string; kind: string }[];
  assert.equal(vcs.filter((v) => v.kind === "proof").length, 1, "the straight-line kernel needs one proof VC");

  if (HAS_Z3) {
    const proved = runZero([...baseArgs, "--solver", "z3", "--timeout-ms", "30000"]);
    assert.equal(proved.status, 0, `live Z3 proof failed: ${proved.stdout}${proved.stderr}`);
    const pRec = JSON.parse(proved.stdout) as {
      ok: boolean;
      verdict: string;
      vcs: { name: string; kind: string; status: string }[];
    };
    assert.equal(pRec.ok, true);
    assert.equal(pRec.verdict, "PROVED");
    const nonVacuity = pRec.vcs.filter((v) => v.kind === "non_vacuity");
    assert.equal(nonVacuity.length, 1);
    assert.equal(nonVacuity[0]!.status, "sat", "the spec must be satisfiable, never a vacuous proof");
  }
});

test("a spec that claims the AVX2 compare kernel always returns false is refuted", () => {
  const hexText = readFileSync(join(FIXTURES, "avx2-memeq32.hex"), "utf8");
  const contractText = readFileSync(join(FIXTURES, "avx2-memeq32.contract.json"), "utf8");
  const hintsText = readFileSync(join(FIXTURES, "avx2-memeq32.x86_64.proof.json"), "utf8");
  // The kernel returns 1 when all 32 bytes are `needle`; claiming it always returns 0
  // must produce a satisfiable counterexample, not a proof.
  const specRaw = JSON.stringify({
    schema: "zerolang-spec-v1",
    requires: [],
    ensures: [
      { op: "mem_unchanged_all" },
      { op: "eq", a: { op: "result", name: "ok" }, b: { op: "lit", sort: "u64", v: 0 } },
    ],
  });
  const specRes = parseAndValidateSpec(specRaw, contractText);
  assert.equal(specRes.ok, true, specRes.ok ? "" : specRes.message);
  if (!specRes.ok) return;
  const hintsRes = parseProofHints(hintsText, specRes.spec);
  assert.equal(hintsRes.ok, true, hintsRes.ok ? "" : hintsRes.message);
  if (!hintsRes.ok) return;
  const bytes = hexBytes(
    hexText
      .split("\n")
      .filter((line) => line.trim() !== "")
      .map((line) => line.split(";")[0] as string)
      .map((line) => line.split(":")[1] as string)
      .join(" "),
  );
  const vcs = emitX64ProofVcs(bytes, specRes.spec, hintsRes.hints);
  assert.equal(vcs.ok, true, vcs.ok ? "" : vcs.message);
  if (!vcs.ok) return;
  if (!HAS_Z3) return;
  let refuted = false;
  for (const vc of vcs.vcs) {
    if (vc.kind !== "proof") continue;
    const ans = runSmt2("z3", vc.smt2, 30_000);
    if (ans.status === "sat") refuted = true;
  }
  assert.equal(refuted, true, "the wrong postcondition must produce a sat counterexample");
});

test("a routine whose only 256-bit operation is vextracti128 selects the 256-bit model and proves", () => {
  // vmovd xmm1, ecx            ; VEX.128 destination: bits 255:128 of ymm1 become zero
  // vextracti128 xmm0, ymm1, 1 ; xmm0 = ymm1[255:128] = 0
  // vmovq rax, xmm0            ; out = 0
  // ret
  // The only 256-bit operation is the extract: a prover that picks 128-bit vector state
  // refuses the routine as unmodeled instead of proving it.
  const bytes = hexBytes("c5 f9 6e c9 c4 e3 7d 39 c8 01 c5 f9 7e c0 c3");
  const specRaw = JSON.stringify({
    schema: "zerolang-spec-v1",
    params: [],
    returns: [{ name: "out", sort: "u64" }],
    requires: [],
    ensures: [{ op: "eq", a: { op: "result", name: "out" }, b: { op: "lit", sort: "u64", v: 0 } }],
  });
  const specRes = parseAndValidateSpec(specRaw, null);
  assert.equal(specRes.ok, true, specRes.ok ? "" : specRes.message);
  if (!specRes.ok) return;
  const vcs = emitX64ProofVcs(bytes, specRes.spec, null);
  assert.equal(vcs.ok, true, vcs.ok ? "" : `emit refused: ${vcs.code}: ${vcs.message}`);
  if (!vcs.ok) return;
  if (!HAS_Z3) return;
  for (const vc of vcs.vcs) {
    const ans = runSmt2("z3", vc.smt2, 20_000);
    assert.equal(ans.status, vc.kind === "non_vacuity" ? "sat" : "unsat", `${vc.name}: ${ans.status} (${ans.detail})`);
  }
});

test("--smt-only enforces the alignment of aligned VEX moves and not of unaligned or non-move accesses", () => {
  const hintsJson = JSON.stringify({
    schema: "zerolang-proof-hints-v1",
    target: "linux-x86_64",
    reg_bindings: { buf: "rdi", len: "rsi" },
    ret_bindings: { out: "rax" },
  });
  const loadSpec = JSON.stringify({
    schema: "zerolang-spec-v1",
    params: [
      { name: "buf", kind: "ptr", elem: "u8", access: "read", span_param: "len", nullable: false },
      { name: "len", kind: "int", sort: "u64" },
    ],
    returns: [{ name: "out", sort: "u64" }],
    requires: [{ op: "uge", a: { op: "param", name: "len" }, b: { op: "lit", sort: "u64", v: 33 } }],
    ensures: [{ op: "mem_unchanged_all" }],
  });
  const storeSpec = JSON.stringify({
    schema: "zerolang-spec-v1",
    params: [
      { name: "buf", kind: "ptr", elem: "u8", access: "readwrite", span_param: "len", nullable: false },
      { name: "len", kind: "int", sort: "u64" },
    ],
    returns: [{ name: "out", sort: "u64" }],
    requires: [{ op: "uge", a: { op: "param", name: "len" }, b: { op: "lit", sort: "u64", v: 33 } }],
    ensures: [{ op: "eq", a: { op: "result", name: "out" }, b: { op: "lit", sort: "u64", v: 0 } }],
  });

  const masksIn = (hex: string, specJson: string): string[] => {
    const specRes = parseAndValidateSpec(specJson, null);
    assert.equal(specRes.ok, true, specRes.ok ? "" : specRes.message);
    if (!specRes.ok) return [];
    const hints = parseProofHints(hintsJson, specRes.spec);
    assert.equal(hints.ok, true, hints.ok ? "" : hints.message);
    if (!hints.ok) return [];
    const emitted = emitX64ProofVcs(hexBytes(hex), specRes.spec, hints.hints, false, true);
    assert.equal(emitted.ok, true, emitted.ok ? "" : `${hex}: ${emitted.message}`);
    if (!emitted.ok) return [];
    const found: string[] = [];
    for (const vc of emitted.vcs) {
      if (!vc.name.includes("_mem_bounds_")) continue;
      for (const mask of ["#x000000000000000f", "#x000000000000001f"]) {
        if (vc.smt2.includes(mask + ") #x0000000000000000)") && found.indexOf(mask) < 0) found.push(mask);
      }
    }
    return found;
  };

  // VEX aligned moves carry the width-alignment obligation (16 B for xmm, 32 B for ymm).
  assert.deepEqual(masksIn("c5 f9 6f 07 31 c0 c3", loadSpec), ["#x000000000000000f"], "vmovdqa xmm load");
  assert.deepEqual(masksIn("c5 fd 6f 07 c5 f8 77 31 c0 c3", loadSpec), ["#x000000000000001f"], "vmovdqa ymm load");
  assert.deepEqual(masksIn("c5 f9 7f 07 31 c0 c3", storeSpec), ["#x000000000000000f"], "vmovdqa xmm store");
  assert.deepEqual(masksIn("c5 fd 7f 07 c5 f8 77 31 c0 c3", storeSpec), ["#x000000000000001f"], "vmovdqa ymm store");
  // Unaligned moves and every non-move VEX memory operand require byte alignment only.
  assert.deepEqual(masksIn("c5 fe 6f 07 c5 f8 77 31 c0 c3", loadSpec), [], "vmovdqu ymm load");
  assert.deepEqual(masksIn("c5 f5 fc 07 c5 f8 77 31 c0 c3", loadSpec), [], "vpaddb ymm memory source");
  assert.deepEqual(masksIn("c5 f5 74 07 c5 f8 77 31 c0 c3", loadSpec), [], "vpcmpeqb ymm memory source");
  assert.deepEqual(masksIn("c5 f5 f6 07 c5 f8 77 31 c0 c3", loadSpec), [], "vpsadbw ymm memory source");
  // The mapping itself: aligned VEX/SSE moves take the vector width, unaligned moves 1.
  assert.equal(requiredAlignForX64Mem("avx_mov", "vmovdqa", 32), 32);
  assert.equal(requiredAlignForX64Mem("avx_mov", "vmovdqa", 16), 16);
  assert.equal(requiredAlignForX64Mem("avx_mov", "vmovaps", 32), 32);
  assert.equal(requiredAlignForX64Mem("avx_mov", "vmovaps", 16), 16);
  assert.equal(requiredAlignForX64Mem("avx_mov", "vmovdqu", 32), 1);
  assert.equal(requiredAlignForX64Mem("avx_mov", "vmovups", 32), 1);
  assert.equal(requiredAlignForX64Mem("sse_mov", "movdqa", 16), 16);
  assert.equal(requiredAlignForX64Mem("sse_mov", "movdqu", 16), 1);
  assert.equal(requiredAlignForX64Mem("avx_arith", "vpaddb", 32), 1);
});

test("--smt-only refuses a misaligned vmovdqa ymm, proves it under an aligned precondition, and allows vmovdqu", () => {
  if (!HAS_Z3) return;
  const tmpDir = mkdtempSync(join(tmpdir(), "zl-avx2-align-"));
  try {
    const hintsPath = join(tmpDir, "align.x86_64.proof.json");
    writeFileSync(
      hintsPath,
      JSON.stringify({
        schema: "zerolang-proof-hints-v1",
        target: "linux-x86_64",
        reg_bindings: { buf: "rdi", len: "rsi" },
        ret_bindings: { out: "rax" },
      }),
      "utf8",
    );
    const loadSpec = (aligned: boolean): string =>
      JSON.stringify({
        schema: "zerolang-spec-v1",
        params: [
          { name: "buf", kind: "ptr", elem: "u8", access: "read", span_param: "len", nullable: false },
          { name: "len", kind: "int", sort: "u64" },
        ],
        returns: [{ name: "out", sort: "u64" }],
        requires: [
          { op: "uge", a: { op: "param", name: "len" }, b: { op: "lit", sort: "u64", v: 33 } },
          ...(aligned
            ? [
                {
                  op: "eq",
                  a: { op: "bitand", a: { op: "param", name: "buf" }, b: { op: "lit", sort: "u64", v: 31 } },
                  b: { op: "lit", sort: "u64", v: 0 },
                },
              ]
            : []),
        ],
        ensures: [{ op: "mem_unchanged_all" }],
      });
    const runCase = (name: string, hex: string, specJson: string, proved: boolean): void => {
      const hexFile = join(tmpDir, `${name}.hex`);
      const specFile = join(tmpDir, `${name}.spec.json`);
      writeFileSync(hexFile, hex + "\n", "utf8");
      writeFileSync(specFile, specJson, "utf8");
      const res = runZero([
        "--experimental=prove", "prove", "--hex", hexFile, "--spec", specFile, "--hints", hintsPath,
        "--smt-only", "--no-cache", "--solver", "z3", "--timeout-ms", "20000",
      ]);
      if (proved) {
        assert.equal(res.status, 0, `${name}: expected PROVED, got ${res.stdout}${res.stderr}`);
        const rec = JSON.parse(res.stdout) as { ok: boolean; verdict: string };
        assert.equal(rec.ok, true);
        assert.equal(rec.verdict, "PROVED");
      } else {
        assert.equal(res.status, 1, `${name}: expected REFUTED, got ${res.stdout}${res.stderr}`);
        const rec = JSON.parse(res.stdout) as { ok: boolean; verdict: string };
        assert.equal(rec.ok, false);
        assert.equal(rec.verdict, "REFUTED");
      }
    };
    // ymm0 = [rdi] (32 bytes, 32-byte alignment required); out = 0
    const alignedLoad = "c5 fd 6f 07 c5 f8 77 31 c0 c3";
    // Same shape with the unaligned load, which imposes no alignment obligation.
    const unalignedLoad = "c5 fe 6f 07 c5 f8 77 31 c0 c3";
    runCase("misaligned-vmovdqa-ymm", alignedLoad, loadSpec(false), false);
    runCase("aligned-vmovdqa-ymm", alignedLoad, loadSpec(true), true);
    runCase("unaligned-vmovdqu-ymm", unalignedLoad, loadSpec(false), true);
  } finally {
    rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("AVX2 forms outside the modeled set stay havoc and the prover refuses them fail-closed", () => {
  // vpmaddubsw is admitted under zerolang-avx2-v1 but stays in the havoc tier. The prover
  // refuses it instead of proving a property of a guessed model.
  const madd = decodeLeaf(hexBytes("c4 e2 75 04 c2 c3"));
  assert.equal(madd.ok, true);
  if (!madd.ok) return;
  const lifted = liftAndCheckX64(madd.insns);
  assert.equal(lifted.ok, true);
  if (!lifted.ok) return;
  assert.equal(lifted.lifted[0]!.tier, "havoc");

  const res = runZero([
    "--experimental=prove", "prove", "--target", "linux-x86_64",
    "--hex", join(FIXTURES, "avx2-havoc-vpmaddubsw.hex"),
    "--spec", join(FIXTURES, "avx2-havoc-vpshufb.spec.json"),
    "--hints", join(FIXTURES, "avx2-havoc-vpshufb.x86_64.proof.json"),
    "--profile", "zerolang-avx2-v1",
    "--solver", "none",
  ]);
  assert.equal(res.status, 1, `expected the refusal exit code, got ${String(res.status)}: ${res.stdout}${res.stderr}`);
  const rec = JSON.parse(res.stdout) as { ok: boolean; verdict: string; code: string };
  assert.equal(rec.ok, false);
  assert.equal(rec.verdict, "UNMODELED");
  assert.equal(rec.code, "prove-unmodeled-insn");
});

test("the read-only lens knows every AVX2 and BMI1/LZCNT mnemonic modeled in zerolang-avx2-v1", () => {
  const mnemonics = [
    "vpand", "vpandn", "vpor", "vpxor",
    "vpcmpeqb", "vpcmpeqw", "vpcmpeqd", "vpcmpeqq",
    "vpcmpgtb", "vpcmpgtw", "vpcmpgtd", "vpcmpgtq", "vptest",
    "vpaddb", "vpaddw", "vpaddd", "vpaddq",
    "vpsubb", "vpsubw", "vpsubd", "vpsubq",
    "vpaddusb", "vpaddusw", "vpsubusb", "vpsubusw",
    "vpaddsb", "vpaddsw", "vpsubsb", "vpsubsw",
    "vpminub", "vpminuw", "vpminud", "vpminsb", "vpminsw", "vpminsd",
    "vpmaxub", "vpmaxuw", "vpmaxud", "vpmaxsb", "vpmaxsw", "vpmaxsd",
    "vpmullw", "vpmulld", "vpmuludq", "vpsadbw", "vpmaddubsw",
    "vpshufb", "vpshufd", "vpshuflw", "vpshufhw", "vpalignr",
    "vpunpcklbw", "vpunpckhbw", "vpunpcklwd", "vpunpckhwd",
    "vpunpckldq", "vpunpckhdq", "vpunpcklqdq", "vpunpckhqdq",
    "vpacksswb", "vpackuswb", "vpackssdw", "vpackusdw",
    "vpermq", "vpermd", "vperm2i128", "vinserti128",
    "vpsllw", "vpslld", "vpsllq", "vpsrlw", "vpsrld", "vpsrlq",
    "vpsraw", "vpsrad", "vpslldq", "vpsrldq",
    "vpsllvd", "vpsllvq", "vpsrlvd", "vpsrlvq", "vpsravd",
    "vpmovmskb", "vmovd", "vmovq", "vmovdqa", "vmovdqu",
    "vpbroadcastb", "vpbroadcastw", "vpbroadcastd", "vpbroadcastq", "vbroadcasti128",
    "vextracti128", "vzeroupper",
    "tzcnt", "lzcnt", "blsr", "blsmsk", "blsi", "andn",
  ];
  for (const m of mnemonics) {
    assert.equal(isMnemonicForArch(X86_64_ARCH, m), true, `lint vocabulary is missing '${m}'`);
  }
  assert.equal(AVX2_PROFILE.id, "zerolang-avx2-v1");
});

test("AVX2 32-byte search (memchr32) and vpmovmskb + tzcnt + blsr drain kernels verify, emit VCs, and prove live on Z3", () => {
  const kernels = ["avx2-memchr32", "avx2-vpmovmskb_drain"];
  for (const name of kernels) {
    const baseArgs = [
      "--experimental=prove", "prove", "--target", "linux-x86_64",
      "--hex", join(FIXTURES, `${name}.hex`),
      "--spec", join(FIXTURES, `${name}.spec.json`),
      "--hints", join(FIXTURES, `${name}.x86_64.proof.json`),
      "--contract", join(FIXTURES, `${name}.contract.json`),
    ];
    const emitted = runZero([...baseArgs, "--solver", "none"]);
    assert.equal(emitted.status, 1, `${name} emit failed: ${emitted.stdout}${emitted.stderr}`);
    const eRec = JSON.parse(emitted.stdout) as { ok: boolean; verdict: string; code: string; profile: string };
    assert.equal(eRec.ok, false);
    assert.equal(eRec.verdict, "UNPROVED");
    assert.equal(eRec.code, "prove-no-solver");
    assert.equal(eRec.profile, "zerolang-avx2-v1");

    if (HAS_Z3) {
      const proved = runZero([...baseArgs, "--solver", "z3", "--timeout-ms", "30000"], 120_000);
      assert.equal(proved.status, 0, `${name} live Z3 proof failed: ${proved.stdout}${proved.stderr}`);
      const pRec = JSON.parse(proved.stdout) as { ok: boolean; verdict: string; vcs: Array<{ name: string; reduction_checked: boolean; kind: string }> };
      assert.equal(pRec.ok, true);
      assert.equal(pRec.verdict, "PROVED");
      assert.equal(
        pRec.vcs.some((v) => v.kind === "proof" && v.reduction_checked === true),
        true,
        `${name} must discharge via checked reductions`,
      );
    }
  }
});

test("reduction-check accepts sound (ite C T E) and (ite (exists ...) T E) with forall-conjuncts and fails closed on missing branches", () => {
  // 1. Quantifier-free condition (ite C (and T0 (forall ...)) E) split into (=> C T0), (forall (=> C ...)), (=> (not C) E).
  const iteOrig = [
    "(set-logic AUFBV)",
    "(declare-const a (_ BitVec 64))",
    "(declare-const b (_ BitVec 64))",
    "(declare-const m (Array (_ BitVec 64) (_ BitVec 8)))",
    "(assert (not (ite (= a #x0000000000000000) (and (= b #x0000000000000001) (forall ((q (_ BitVec 64))) (=> (bvult q #x0000000000000004) (= (select m q) #x00)))) (= b #x0000000000000002))))",
    "(check-sat)",
  ].join("\n");
  const pThen0 = [
    "(set-logic QF_ABV)",
    "(declare-const a (_ BitVec 64))",
    "(declare-const b (_ BitVec 64))",
    "(assert (not (=> (= a #x0000000000000000) (= b #x0000000000000001))))",
    "(check-sat)",
  ].join("\n");
  const pThen1 = [
    "(set-logic QF_ABV)",
    "(declare-const a (_ BitVec 64))",
    "(declare-const m (Array (_ BitVec 64) (_ BitVec 8)))",
    "(declare-const sk_0 (_ BitVec 64))",
    "(assert (not (=> (= a #x0000000000000000) (=> (bvult sk_0 #x0000000000000004) (= (select m sk_0) #x00)))))",
    "(check-sat)",
  ].join("\n");
  const pElse = [
    "(set-logic QF_ABV)",
    "(declare-const a (_ BitVec 64))",
    "(declare-const b (_ BitVec 64))",
    "(assert (not (=> (not (= a #x0000000000000000)) (= b #x0000000000000002))))",
    "(check-sat)",
  ].join("\n");
  assert.equal(checkVcReduction(iteOrig, [pThen0, pThen1, pElse]).ok, true);
  // Negative: dropping else branch or mutating condition must fail closed.
  assert.equal(checkVcReduction(iteOrig, [pThen0, pThen1]).ok, false);
  assert.equal(checkVcReduction(iteOrig, [pThen0, pThen1, pElse.replace("(= a #x0000000000000000)", "(= a #x0000000000000001)")]).ok, false);

  // 2. (ite (exists ...) (and T0 (forall ...)) E) with unconditional T0 + Skolemized forall + negEx else.
  const iteExOrig = [
    "(set-logic AUFBV)",
    "(declare-const r (_ BitVec 64))",
    "(declare-const m (Array (_ BitVec 64) (_ BitVec 8)))",
    "(assert (not (ite (exists ((q (_ BitVec 64))) (= (select m q) #x2a)) (and (bvult r #x0000000000000020) (forall ((k (_ BitVec 64))) (=> (bvult k r) (not (= (select m k) #x2a))))) (= r #x0000000000000020))))",
    "(check-sat)",
  ].join("\n");
  const exT0 = [
    "(set-logic QF_ABV)",
    "(declare-const r (_ BitVec 64))",
    "(assert (not (bvult r #x0000000000000020)))",
    "(check-sat)",
  ].join("\n");
  const exT1 = [
    "(set-logic QF_ABV)",
    "(declare-const r (_ BitVec 64))",
    "(declare-const m (Array (_ BitVec 64) (_ BitVec 8)))",
    "(declare-const ew_0 (_ BitVec 64))",
    "(declare-const sk_0 (_ BitVec 64))",
    "(assert (= (select m ew_0) #x2a))",
    "(assert (not (=> (bvult sk_0 r) (not (= (select m sk_0) #x2a)))))",
    "(check-sat)",
  ].join("\n");
  const exElse = [
    "(set-logic AUFBV)",
    "(declare-const r (_ BitVec 64))",
    "(declare-const m (Array (_ BitVec 64) (_ BitVec 8)))",
    "(assert (forall ((q (_ BitVec 64))) (not (= (select m q) #x2a))))",
    "(assert (not (= r #x0000000000000020)))",
    "(check-sat)",
  ].join("\n");
  assert.equal(checkVcReduction(iteExOrig, [exT0, exT1, exElse]).ok, true);
  // Negative: missing unconditional T0 conjunct or missing else branch must fail closed.
  assert.equal(checkVcReduction(iteExOrig, [exT1, exElse]).ok, false);
  assert.equal(checkVcReduction(iteExOrig, [exT0, exT1]).ok, false);
});

test("tzcnt/lzcnt transfer tightening and 1-instruction blsr bitmask-drain loop certification agree in shadow mode", () => {
  // Positive 1: tzcnt eax, edi produces [0, 32] deterministically even when edi may be 0.
  const tzBytes = hexBytes("f3 0f bc c7 c3");
  const tzShadow = verifyLeafShadow("tzcnt-32", tzBytes, AVX2_PROFILE);
  assert.equal(tzShadow.diff, null);
  assert.equal(tzShadow.oldResult.ok, true);

  // Positive 2: 1-instruction `blsr ecx, ecx; jne` bitmask-drain loop certifies cleanly.
  // 0000: b9 10 00 00 00    ; mov ecx, 16
  // 0005: c4 e2 70 f3 c9    ; blsr ecx, ecx
  // 000a: 75 f9             ; jne 0x05
  // 000c: 31 c0 c3          ; xor eax, eax; ret
  const blsrLoop = hexBytes("b9 10 00 00 00 c4 e2 70 f3 c9 75 f9 31 c0 c3");
  const blsrShadow = verifyLeafShadow("blsr-drain-32", blsrLoop, AVX2_PROFILE);
  assert.equal(blsrShadow.diff, null);
  assert.equal(blsrShadow.oldResult.ok, true, blsrShadow.oldResult.message);

  // Negative: blsr with mismatched source (`blsr ecx, edx`) cannot certify ecx drain loop.
  const badBlsrLoop = hexBytes("b9 10 00 00 00 ba 10 00 00 00 c4 e2 70 f3 ca 75 f9 31 c0 c3");
  const badShadow = verifyLeafShadow("blsr-drain-bad", badBlsrLoop, AVX2_PROFILE);
  assert.equal(badShadow.diff, null);
  assert.equal(badShadow.oldResult.ok, false);
});

test("side-channel avx_shift checks refuse secret shift counts on vpsllw reg/mem (both models) and vpsllvd/vpsrlvq/vpsravd under x86_64-no-mul-v1", () => {
  const makeContract = (bytesHex: string): RoutineContract => {
    const bytes = hexBytes(bytesHex);
    const obj = {
      schema: "zerolang-contract-v2",
      id: "test/avx2_shift_ct",
      version: "0.0.0",
      target: "linux-x86_64",
      isa_profile: "zerolang-avx2-v1",
      verification_mode: "self_verified",
      rodata: null,
      allowed_entry_offsets: [0],
      abi: {
        params: [
          { reg: "rdi", name: "data", kind: "int", width: 64, signed: false, min: 0, max: 65535 },
          { reg: "rsi", name: "cnt", kind: "int", width: 64, signed: false, min: 0, max: 63 },
        ],
        returns: [{ reg: "rax", name: "out", kind: "int", width: 64, signed: false, min: 0, max: 65535 }],
        clobbers: [
          "rax", "rdx", "flags",
          "xmm0", "xmm1", "xmm2", "xmm3", "xmm4", "xmm5", "xmm6", "xmm7",
          "xmm8", "xmm9", "xmm10", "xmm11", "xmm12", "xmm13", "xmm14", "xmm15",
        ],
        preserves: [
          "rbx", "rcx", "rsi", "rdi", "rbp", "rsp",
          "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15",
        ],
        stack_bytes: 0,
        stack_align: 8,
      },
      memory: { side_effect_class: "pure", disjoint_pairs: [], writes_only_declared_params: true },
      termination: { kind: "straight_line" },
      code_sha256: "sha256:" + "0".repeat(64),
      code_bytes: bytes.length,
    };
    const parsed = parseJson(JSON.stringify(obj));
    if (!parsed.ok) throw new Error(parsed.message);
    const validated = validateContract(parsed.value);
    if (!validated.ok) throw new Error(JSON.stringify(validated.errors));
    return validated.value;
  };

  const runCt = (bytesHex: string, secretCnt: boolean, model: "x86_64-doitm-v1" | "x86_64-no-mul-v1") => {
    const contract = makeContract(bytesHex);
    const specRes = parseAndValidateSpec(
      JSON.stringify({
        schema: "zerolang-spec-v1",
        requires: [],
        ensures: [{ op: "eq", a: { op: "result", name: "out" }, b: { op: "result", name: "out" } }],
        secrets: {
          params: secretCnt
            ? [{ name: "data", scope: "value" }, { name: "cnt", scope: "value" }]
            : [{ name: "data", scope: "value" }],
          returns: [{ name: "out", classification: "declassified", reason: "test" }],
          erase: {},
        },
      }),
      JSON.stringify(contract),
    );
    assert.equal(specRes.ok, true, specRes.ok ? "" : specRes.message);
    const spec: RoutineSpec = (specRes as { ok: true; spec: RoutineSpec }).spec;
    const leaf = verifyLeafWithStates(hexBytes(bytesHex), AVX2_PROFILE, null, contract);
    if (!leaf.ok) throw new Error(leaf.result.message);
    return verifySideChannelX64(leaf.insns, leaf.states, spec, contract, null, AVX2_PROFILE, model);
  };

  // Immediate vpsllw on secret data: allowed under both models.
  // vmovq xmm0, rdi; vpsllw ymm0, ymm0, 3; vmovq rax, xmm0; and eax, 0xffff; vpxor ymm0, ymm0, ymm0; vzeroupper; xor edx, edx; add edx, 0; ret
  const immHex = "c4 e1 f9 6e c7 c5 fd 71 f0 03 c4 e1 f9 7e c0 25 ff ff 00 00 c5 fd ef c0 c5 f8 77 31 d2 83 c2 00 c3";
  assert.equal(runCt(immHex, false, "x86_64-doitm-v1").ok, true);
  assert.equal(runCt(immHex, false, "x86_64-no-mul-v1").ok, true);

  // Register-count vpsllw ymm0, ymm0, xmm1: secret count REFUSED under both models; public count ALLOWED.
  const regCntHex = "c4 e1 f9 6e c7 c4 e1 f9 6e ce c5 fd f1 c1 c4 e1 f9 7e c0 25 ff ff 00 00 c5 fd ef c0 c5 f5 ef c9 c5 f8 77 31 d2 83 c2 00 c3";
  const rRegDoitm = runCt(regCntHex, true, "x86_64-doitm-v1");
  assert.equal(rRegDoitm.ok, false);
  if (!rRegDoitm.ok) assert.equal(rRegDoitm.code, "ct-secret-var-latency");
  const rRegNoMul = runCt(regCntHex, true, "x86_64-no-mul-v1");
  assert.equal(rRegNoMul.ok, false);
  if (!rRegNoMul.ok) assert.equal(rRegNoMul.code, "ct-secret-var-latency");
  assert.equal(runCt(regCntHex, false, "x86_64-doitm-v1").ok, true);

  // Variable shifts (vpsllvd / vpsrlvq / vpsravd): secret count ALLOWED under DOITM, REFUSED under x86_64-no-mul-v1!
  const varShifts = [
    { name: "vpsllvd", opHex: "c4 e2 7d 47 c1" },
    { name: "vpsrlvq", opHex: "c4 e2 fd 45 c1" },
    { name: "vpsravd", opHex: "c4 e2 7d 46 c1" },
  ];
  for (const vs of varShifts) {
    const seq = `c4 e1 f9 6e c7 c4 e1 f9 6e ce ${vs.opHex} c4 e1 f9 7e c0 25 ff ff 00 00 c5 fd ef c0 c5 f5 ef c9 c5 f8 77 31 d2 83 c2 00 c3`;
    assert.equal(runCt(seq, true, "x86_64-doitm-v1").ok, true, `${vs.name} must pass under DOITM`);
    const rNoMul = runCt(seq, true, "x86_64-no-mul-v1");
    assert.equal(rNoMul.ok, false, `${vs.name} secret count must be refused under x86_64-no-mul-v1`);
    if (!rNoMul.ok) assert.equal(rNoMul.code, "ct-secret-var-latency");
    assert.equal(runCt(seq, false, "x86_64-no-mul-v1").ok, true, `${vs.name} public count must pass under x86_64-no-mul-v1`);
  }
});

test("elf64-pie-avx2 and elf64-pie-avx2-cet templates create, verify-elf, and execute on real Linux x86-64 hardware", () => {
  const tmpDir = mkdtempSync(join(tmpdir(), "zl-avx2-tpl-"));
  try {
    for (const tpl of ["elf64-pie-avx2", "elf64-pie-avx2-cet"]) {
      const projDir = join(tmpDir, tpl);
      const created = runZero(["create", projDir, "--template", tpl, "--json"]);
      assert.equal(created.status, 0, `${tpl} create failed: ${created.stdout}${created.stderr}`);
      const verified = runZero(["verify-elf", "--elf", join(projDir, "app"), "--project", projDir, "--json"]);
      assert.equal(verified.status, 0, `${tpl} verify-elf failed: ${verified.stdout}${verified.stderr}`);
      const vRec = JSON.parse(verified.stdout) as { ok: boolean; code: string; elf: { hardening: { guard_gaps: boolean } } };
      assert.equal(vRec.ok, true);
      assert.equal(vRec.code, "verified");
      assert.equal(vRec.elf.hardening.guard_gaps, tpl === "elf64-pie-avx2-cet");

      if (process.platform === "linux" && process.arch === "x64") {
        const appPath = join(projDir, "app");
        chmodSync(appPath, 0o755);
        const exec = spawnSync(appPath, [], { input: "hello\nworld\n", encoding: "utf8", timeout: 5_000 });
        assert.equal(exec.status, 0, `${tpl} execution failed: ${exec.stderr}`);
        assert.equal(exec.stdout.trim(), "12");
      }
    }
  } finally {
    rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("vector fuzz gate: >= 500 seeded SSE2/AVX2/BMI1/LZCNT candidates agree across real x86-64 CPU, IR evaluator, dual decoders, and shadow verifier", () => {
  if (process.platform !== "linux" || process.arch !== "x64") return;
  const pool: readonly string[] = [
    // SSE2 integer ops
    "66 0f db c1", "66 0f eb c1", "66 0f ef c1", "66 0f fe c1", "66 0f 74 c1",
    "66 0f 63 c1", "66 0f 67 c1", "66 0f 6b c1", "66 0f 70 c1 93", "66 0f d7 c1",
    // AVX2 integer, shuffle, permute, shift, and broadcast ops
    "c5 f5 db c2", "c5 f5 df c2", "c5 f5 eb c2", "c5 f5 ef c2",
    "c5 f5 fc c2", "c5 f5 fd c2", "c5 f5 fe c2", "c5 f5 d4 c2",
    "c5 f5 f8 c2", "c5 f5 f9 c2", "c5 f5 fa c2", "c5 f5 fb c2",
    "c5 f5 dc c2", "c5 f5 d8 c2", "c5 f5 ec c2", "c5 f5 e8 c2",
    "c5 f5 da c2", "c5 f5 de c2", "c4 e2 75 3a c2", "c4 e2 75 3e c2",
    "c4 e2 75 38 c2", "c4 e2 75 3c c2", "c5 f5 d5 c2", "c4 e2 75 40 c2",
    "c5 f5 f4 c2", "c5 f5 f6 c2", "c5 f5 74 c2", "c4 e2 75 29 c2",
    "c5 f5 64 c2", "c4 e2 75 37 c2", "c4 e2 75 00 c2", "c5 fd 70 c1 93",
    "c4 e3 75 0f c2 05", "c5 f5 60 c2", "c5 f5 68 c2", "c5 f5 63 c2",
    "c5 f5 67 c2", "c5 f5 6b c2", "c4 e2 75 2b c2", "c4 e3 fd 00 c1 93",
    "c4 e2 75 36 c2", "c4 e3 75 46 c2 31", "c4 e3 75 38 c2 01",
    "c4 e2 7d 78 c1", "c4 e2 7d 79 c1", "c4 e2 7d 58 c1", "c4 e2 7d 59 c1",
    "c5 fd 71 f1 05", "c5 fd 72 d1 07", "c5 fd 73 f1 11", "c5 fd 73 d9 03",
    "c5 f5 f1 c2", "c5 f5 d2 c2", "c4 e2 75 47 c2", "c4 e2 f5 45 c2", "c4 e2 75 46 c2",
    "c5 fd d7 c1", "c5 f8 77",
    // BMI1 + LZCNT ops
    "f3 0f bc c3", "f3 48 0f bc c3", "f3 0f bd c3", "f3 48 0f bd c3",
    "c4 e2 78 f3 cb", "c4 e2 f8 f3 cb", "c4 e2 f8 f3 db", "c4 e2 f8 f3 d3",
    "c4 e2 70 f2 c3", "c4 e2 f0 f2 c3",
  ];

  // Deterministic xorshift32 PRNG for reproducible fuzzing (>= 500 candidates).
  let seed = 0x51a7f00d;
  const nextU32 = (): number => {
    seed ^= seed << 13;
    seed ^= seed >>> 17;
    seed ^= seed << 5;
    return seed >>> 0;
  };

  const NUM_CANDIDATES = 512;
  const CPU_CHECK_SEQUENCES = 64;
  const CASES_PER_SEQ = 8; // 64 * 8 = 512 real-CPU fuzz executions
  for (let c = 0; c < NUM_CANDIDATES; c++) {
    const insnCount = 1 + (nextU32() % 3);
    const insnHexParts: string[] = [];
    const insnBytes: number[] = [];
    for (let k = 0; k < insnCount; k++) {
      const pick = pool[nextU32() % pool.length] as string;
      insnHexParts.push(pick);
      for (const b of hexBytes(pick)) insnBytes.push(b);
    }
    const withRet = [...insnBytes, 0xc3];

    // 1. Dual-decoder agreement + shadow verifier parity + exact-tier lifting on all 512 sequences
    const dec = decodeLeaf(withRet);
    assert.equal(dec.ok, true, `fuzz #${String(c)} decode failed`);
    if (!dec.ok) return;
    const cc = crossCheck(withRet, dec.insns);
    assert.equal(cc.ok, true, cc.ok ? "" : `fuzz #${String(c)} crossCheck failed: ${JSON.stringify(cc.disagreements)}`);
    const sh = verifyLeafShadow(`fuzz-${String(c)}`, withRet, AVX2_PROFILE);
    assert.equal(sh.diff, null, `fuzz #${String(c)} shadow diff`);
    assert.equal(sh.oldResult.ok, true, `fuzz #${String(c)} verify failed: ${sh.oldResult.message}`);

    const decNoRet = decodeLeaf(insnBytes);
    assert.equal(decNoRet.ok, true);
    if (!decNoRet.ok) return;
    const lifted = liftAndCheckX64(decNoRet.insns);
    assert.equal(lifted.ok, true);
    if (!lifted.ok) return;

    // 2. Concrete IR evaluator vs real x86-64 CPU silicon (64 sequences * 8 cases = 512 real-CPU executions)
    if (c < CPU_CHECK_SEQUENCES) {
      const cases: CpuInputCase[] = [];
      for (let t = 0; t < CASES_PER_SEQ; t++) {
        const regs: U64Word[] = Array.from({ length: 16 }, () => u64FromLoHi(nextU32(), nextU32()));
        regs[gprIndex("rdi")] = u64FromLoHi(CPU_SCRATCH_BASE_LO, 0);
        const ymm = new Uint32Array(128);
        for (let i = 0; i < 128; i++) ymm[i] = nextU32();
        const mem = new Uint8Array(CPU_SCRATCH_SIZE);
        cases.push({
          regs,
          ymm,
          flags: { cf: false, pf: false, zf: false, sf: false, of: false, df: false },
          mem,
        });
      }

      const cpuOuts = runBatchOnRealCpu(insnHexParts.join(" "), "linear", cases);
      for (let t = 0; t < CASES_PER_SEQ; t++) {
        const tc = cases[t]!;
        const cpuOut = cpuOuts[t]!;
        let st: X64ConcreteState = {
          regs: tc.regs.map((r) => ({ lo: r.lo, hi: r.hi })),
          ymm: new Uint32Array(tc.ymm!),
          flags: { cf: false, pf: false, zf: false, sf: false, of: false, df: false },
          mem: new Uint8Array(tc.mem),
          memBase: u64FromLoHi(CPU_SCRATCH_BASE_LO, 0),
          rip: 0,
          halted: false,
          indirectTarget: null,
        };
        for (const li of lifted.lifted) {
          const r = evalX64Ir(li, st);
          assert.equal(r.ok, true, `fuzz #${String(c)}.${String(t)} evalX64Ir failed`);
          if (!r.ok) return;
          st = r.state;
        }
        for (let r = 0; r < 16; r++) {
          if (r === gprIndex("rsp")) continue;
          assert.equal(st.regs[r]!.lo, cpuOut.regs[r]!.lo, `fuzz #${String(c)}.${String(t)} GPR ${String(r)} lo mismatch`);
          assert.equal(st.regs[r]!.hi, cpuOut.regs[r]!.hi, `fuzz #${String(c)}.${String(t)} GPR ${String(r)} hi mismatch`);
        }
        for (let i = 0; i < 128; i++) {
          assert.equal(st.ymm[i], cpuOut.ymm[i], `fuzz #${String(c)}.${String(t)} YMM word ${String(i)} mismatch`);
        }
      }
    }
  }
});
