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
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";

import { ROOT, runCli } from "../harness.ts";
import { X86_64_ARCH } from "../../src/arch/descriptor.ts";
import { isMnemonicForArch } from "../../src/arch/dispatch.ts";
import { decodeLeaf, requiredAlignForX64Mem } from "../../src/verify/decode-x64.ts";
import { crossCheck } from "../../src/verify/cross-check.ts";
import { evalX64Ir, type X64ConcreteState } from "../../src/verify/eval-x64-ir.ts";
import { u64FromLoHi, type U64Word } from "../../src/verify/ir-x64.ts";
import { gprIndex, AVX2_PROFILE } from "../../src/verify/isa-profile.ts";
import { classifyExactFormId, EXACT_X64_FORM_IDS, liftAndCheckX64 } from "../../src/verify/lift-x64.ts";
import { parseProofHints } from "../../src/experimental/prove/hints.ts";
import { parseAndValidateSpec } from "../../src/experimental/prove/index.ts";
import { emitX64DiffCheckSmt2, emitX64ProofVcs, type X64DiffConcreteState } from "../../src/experimental/prove/smt-x64.ts";
import { runSmt2 } from "../../src/experimental/prove/solver.ts";

const FIXTURES = resolve(ROOT, "test/experimental/fixtures/prove");
const HAS_Z3 = spawnSync("z3", ["--version"], { encoding: "utf8" }).status === 0;

function hexBytes(hex: string): number[] {
  return hex.trim().split(/\s+/).map((p) => Number.parseInt(p, 16));
}

function runZero(args: readonly string[]): { status: number | null; stdout: string; stderr: string } {
  const res = runCli(args);
  return { status: res.status, stdout: res.stdout, stderr: res.stderr };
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

    const diff = emitX64DiffCheckSmt2(bytes, toDiffState(pre), toDiffState(stepped.state));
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
  assert.equal(emitted.status, 0, `emit failed: ${emitted.stdout}${emitted.stderr}`);
  const rec = JSON.parse(emitted.stdout) as Record<string, unknown>;
  assert.equal(rec["ok"], true);
  assert.equal(rec["verdict"], "EMITTED");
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
  // vpshufb is admitted under zerolang-avx2-v1 but stays in the havoc tier. The prover
  // refuses it instead of proving a property of a guessed model.
  const shuffle = decodeLeaf(hexBytes("c4 e2 75 00 c2 c3"));
  assert.equal(shuffle.ok, true);
  if (!shuffle.ok) return;
  const lifted = liftAndCheckX64(shuffle.insns);
  assert.equal(lifted.ok, true);
  if (!lifted.ok) return;
  assert.equal(lifted.lifted[0]!.tier, "havoc");

  const res = runZero([
    "--experimental=prove", "prove", "--target", "linux-x86_64",
    "--hex", join(FIXTURES, "avx2-havoc-vpshufb.hex"),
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

test("the read-only lens knows every AVX2 mnemonic this phase models", () => {
  const mnemonics = [
    "vpand", "vpandn", "vpor", "vpxor", "vpcmpeqb", "vpcmpgtb", "vpaddb", "vpaddq",
    "vpsubb", "vpminub", "vpmaxub", "vpsadbw", "vpsrlw", "vpsrldq", "vpmovmskb",
    "vmovd", "vmovq", "vmovdqa", "vmovdqu", "vpbroadcastb", "vpbroadcastd",
    "vpbroadcastq", "vbroadcasti128", "vextracti128", "vzeroupper",
  ];
  for (const m of mnemonics) {
    assert.equal(isMnemonicForArch(X86_64_ARCH, m), true, `lint vocabulary is missing '${m}'`);
  }
  assert.equal(AVX2_PROFILE.id, "zerolang-avx2-v1");
});
