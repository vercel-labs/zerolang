/**
 * Phase 6 ARM64 NEON vertical slice (`zerolang-neon-arm64-v1`):
 * - Dual-decoder cross-check, exact-tier lifting, and `EXACT_ARM64_FORM_IDS` classification across
 *   modeled ARMv8.0-A Advanced SIMD (NEON) integer forms (`ld1`/`st1`/`ld1r` base & post-index,
 *   `shrn`/`shrn2`, `addp` vector & scalar, `xtn`/`xtn2`, `sli`/`sri`, `usra`/`ssra`, `tbl`, `cnt`,
 *   `rev*`, `cmeq`/`cmgt`/`cmhi`/`cmge`/`cmhs`/`cmtst`, `uminv`/`umaxv`/`addv`, `dup`/`ins`/`umov`/
 *   `fmov`/`ext`/`uzp*`/`zip*`/`trn*`, bitwise, arith, shifts)
 * - 3-way differential verification: built-in `Arm64Cpu` emulator (and real ARM64 CPU on `arm64`) ==
 *   concrete `evalArm64Ir` == two-phase 128-bit SMT-LIB2 (`emitArm64DiffCheckSmt2` + `parseSmtScript`,
 *   live Z3 when installed)
 * - End-to-end NEON kernel VC emission & live Z3 proofs + negative refutation control:
 *   16-byte `memeq16`, `memchr16_shrn` nibble-mask, post-index `ld1` + `shrn` + `rbit`/`clz` scan,
 *   looping post-index `ld1` chunk scan with explicit hints, and `ld1r`/`addp`/`xtn`/`sli`/`usra`/`tbl`/`cnt`
 * - Fail-closed refusal of NEON float and unmodeled forms
 * - `elf64-pie-neon-arm64` template create, `verify-elf`, and execution on `Arm64Cpu` (and native `linux/arm64`)
 * - Seeded NEON fuzz gate (>= 500 candidates) + read-only lens mnemonic vocabulary check
 */
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { chmodSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";

import { AARCH64_ARCH } from "../../src/arch/descriptor.ts";
import { isMnemonicForArch } from "../../src/arch/dispatch.ts";
import { stepCpu } from "../../src/arm64/emu/cpu.ts";
import { EmuMemory, PERM_R, PERM_X } from "../../src/arm64/emu/memory.ts";
import { Arm64Cpu, SIGILL, STEP_ILL } from "../../src/arm64/emu/state.ts";
import {
  emitArm64DiffCheckSmt2,
  emitArm64ProofVcs,
  parseAndValidateSpec,
  parseProofHints,
  runSmt2,
  type Arm64ConcreteState as SmtArm64ConcreteState,
} from "../../src/experimental/prove/index.ts";
import { parseSmtScript } from "../../src/experimental/prove/reduction-check.ts";
import { crossCheckArm64 } from "../../src/verify/cross-check-arm64.ts";
import { decodeArm64Leaf } from "../../src/verify/decode-arm64.ts";
import { evalArm64Ir, type Arm64ConcreteState, type Arm64Flags } from "../../src/verify/eval-arm64-ir.ts";
import { verifyLeaf } from "../../src/verify/index.ts";
import { u64FromLoHi, type U64Word } from "../../src/verify/ir-x64.ts";
import { NEON_ARM64_PROFILE } from "../../src/verify/isa-arm64.ts";
import { classifyExactArm64FormId, EXACT_ARM64_FORM_IDS, liftAndCheckArm64 } from "../../src/verify/lift-arm64.ts";
import { decodeArm64WithOracle } from "../../src/verify/oracle-arm64.ts";
import { verifyLeafShadow } from "../../src/verify/shadow-ir.ts";
import {
  ARM64_SCRATCH_BASE_LO,
  ARM64_SCRATCH_SIZE,
  runArm64BatchOnOldEmu,
  runArm64BatchOnRealCpu,
  type Arm64InputCase,
} from "../arm64-cpu-oracle.ts";
import { cli, ROOT } from "../harness.ts";

const HAS_Z3 = spawnSync("z3", ["--version"], { encoding: "utf8" }).status === 0;

function wordsToBytes(words: readonly number[]): number[] {
  const out: number[] = [];
  for (let i = 0; i < words.length; i++) {
    const w = (words[i] as number) >>> 0;
    out.push(w & 0xff, (w >>> 8) & 0xff, (w >>> 16) & 0xff, (w >>> 24) & 0xff);
  }
  return out;
}

function wordsToHex(words: readonly number[]): string {
  return wordsToBytes(words)
    .map((b) => b.toString(16).padStart(2, "0"))
    .join(" ") + "\n";
}

function runZero(args: readonly string[]): { status: number; stdout: string; stderr: string } {
  const { file, prefix } = cli();
  const res = spawnSync(file, [...prefix, ...args], {
    cwd: ROOT,
    encoding: "utf8",
    timeout: 60_000,
  });
  return { status: res.status ?? -1, stdout: res.stdout ?? "", stderr: res.stderr ?? "" };
}

function makeSeededRng(seed: number): () => number {
  let s = seed >>> 0;
  return () => {
    s = (Math.imul(s, 1664525) + 1013904223) >>> 0;
    return s;
  };
}

function zeroFlags(): Arm64Flags {
  return { n: false, z: false, c: false, v: false };
}

function assertValidSmt2(smt2: string, label: string): void {
  const parsed = parseSmtScript(smt2);
  assert.equal(parsed.ok, true, `SMT-LIB2 parse error on ${label}: ${parsed.ok ? "" : parsed.message}`);
}

function z3Status(smt2: string): string {
  return runSmt2("z3", smt2, 15_000).status;
}

function makeEvalState(tc: Arm64InputCase): Arm64ConcreteState {
  const v = new Uint32Array(128);
  if (tc.vecs !== undefined) v.set(tc.vecs);
  const mem = new Uint8Array(ARM64_SCRATCH_SIZE);
  mem.set(tc.mem.subarray(0, ARM64_SCRATCH_SIZE));
  return {
    regs: tc.regs.map((w) => u64FromLoHi(w.lo >>> 0, w.hi >>> 0)),
    v,
    flags: { ...tc.flags },
    mem,
    memBase: u64FromLoHi(ARM64_SCRATCH_BASE_LO, 0),
    pc: 0,
    halted: false,
    retTarget: null,
  };
}

function toSmtDiffState(st: Arm64ConcreteState): SmtArm64ConcreteState {
  const regsLo: number[] = [];
  const regsHi: number[] = [];
  for (let r = 0; r < 32; r++) {
    regsLo.push(st.regs[r]!.lo >>> 0);
    regsHi.push(st.regs[r]!.hi >>> 0);
  }
  const vecs: number[] = [];
  for (let i = 0; i < 128; i++) vecs.push(st.v[i]! >>> 0);
  const nzcv =
    ((st.flags.n ? 1 : 0) << 31) |
    ((st.flags.z ? 1 : 0) << 30) |
    ((st.flags.c ? 1 : 0) << 29) |
    ((st.flags.v ? 1 : 0) << 28);
  const memBytes: { addr: number; byte: number }[] = [];
  for (let i = 0; i < 64; i++) {
    memBytes.push({ addr: (st.memBase.lo + i) >>> 0, byte: st.mem[i]! });
  }
  return { regsLo, regsHi, vecs, nzcv: nzcv >>> 0, memBytes };
}

type NeonSample = {
  label: string;
  word: number;
  formId: string;
};

const MODELED_NEON_SAMPLES: readonly NeonSample[] = [
  // Multi-structure and replicate load/store (base & post-index)
  { label: "ld1 {v0.16b}, [x0]", word: 0x4c407000, formId: "neon/ld1" },
  { label: "ld1 {v0.16b}, [x0], #16", word: 0x4cdf7000, formId: "neon/ld1" },
  { label: "ld1 {v0.16b, v1.16b}, [x0], #32", word: 0x4cdfa000, formId: "neon/ld1" },
  { label: "st1 {v0.16b}, [x0]", word: 0x4c007000, formId: "neon/st1" },
  { label: "st1 {v0.16b}, [x0], #16", word: 0x4c9f7000, formId: "neon/st1" },
  { label: "ld1r {v0.16b}, [x0]", word: 0x4d40c000, formId: "neon/ld1r" },
  { label: "ld1r {v0.16b}, [x0], #1", word: 0x4ddfc000, formId: "neon/ld1r" },
  // Narrowing shifts, pairwise adds, narrowing extract, shift-insert, shift-accumulate
  { label: "shrn v0.8b, v1.8h, #4", word: 0x0f0c8420, formId: "neon/shrn" },
  { label: "shrn2 v0.16b, v1.8h, #4", word: 0x4f0c8420, formId: "neon/shrn2" },
  { label: "addp v0.16b, v1.16b, v2.16b", word: 0x4e22bc20, formId: "neon/addp" },
  { label: "addp d0, v1.2d", word: 0x5ef1b820, formId: "neon/addp" },
  { label: "saddlp v0.4h, v1.8b", word: 0x0e202820, formId: "neon/saddlp" },
  { label: "saddlp v0.8h, v1.16b", word: 0x4e202820, formId: "neon/saddlp" },
  { label: "saddlp v0.2s, v1.4h", word: 0x0e602820, formId: "neon/saddlp" },
  { label: "saddlp v0.4s, v1.8h", word: 0x4e602820, formId: "neon/saddlp" },
  { label: "saddlp v0.1d, v1.2s", word: 0x0ea02820, formId: "neon/saddlp" },
  { label: "saddlp v0.2d, v1.4s", word: 0x4ea02820, formId: "neon/saddlp" },
  { label: "uaddlp v0.4h, v1.8b", word: 0x2e202820, formId: "neon/uaddlp" },
  { label: "uaddlp v0.8h, v1.16b", word: 0x6e202820, formId: "neon/uaddlp" },
  { label: "uaddlp v0.2s, v1.4h", word: 0x2e602820, formId: "neon/uaddlp" },
  { label: "uaddlp v0.4s, v1.8h", word: 0x6e602820, formId: "neon/uaddlp" },
  { label: "uaddlp v0.1d, v1.2s", word: 0x2ea02820, formId: "neon/uaddlp" },
  { label: "uaddlp v0.2d, v1.4s", word: 0x6ea02820, formId: "neon/uaddlp" },
  { label: "sadalp v0.4h, v1.8b", word: 0x0e206820, formId: "neon/sadalp" },
  { label: "sadalp v0.8h, v1.16b", word: 0x4e206820, formId: "neon/sadalp" },
  { label: "sadalp v0.2s, v1.4h", word: 0x0e606820, formId: "neon/sadalp" },
  { label: "sadalp v0.4s, v1.8h", word: 0x4e606820, formId: "neon/sadalp" },
  { label: "sadalp v0.1d, v1.2s", word: 0x0ea06820, formId: "neon/sadalp" },
  { label: "sadalp v0.2d, v1.4s", word: 0x4ea06820, formId: "neon/sadalp" },
  { label: "uadalp v0.4h, v1.8b", word: 0x2e206820, formId: "neon/uadalp" },
  { label: "uadalp v0.8h, v1.16b", word: 0x6e206820, formId: "neon/uadalp" },
  { label: "uadalp v0.2s, v1.4h", word: 0x2e606820, formId: "neon/uadalp" },
  { label: "uadalp v0.4s, v1.8h", word: 0x6e606820, formId: "neon/uadalp" },
  { label: "uadalp v0.1d, v1.2s", word: 0x2ea06820, formId: "neon/uadalp" },
  { label: "uadalp v0.2d, v1.4s", word: 0x6ea06820, formId: "neon/uadalp" },
  { label: "xtn v0.8b, v1.8h", word: 0x0e212820, formId: "neon/xtn" },
  { label: "xtn2 v0.16b, v1.8h", word: 0x4e212820, formId: "neon/xtn2" },
  { label: "sli v0.16b, v1.16b, #3", word: 0x6f0b5420, formId: "neon/sli" },
  { label: "sri v0.16b, v1.16b, #3", word: 0x6f0d4420, formId: "neon/sri" },
  { label: "usra v0.16b, v1.16b, #3", word: 0x6f0d1420, formId: "neon/usra" },
  { label: "ssra v0.16b, v1.16b, #3", word: 0x4f0d1420, formId: "neon/ssra" },
  // Core NEON integer operations
  { label: "ldr q0, [x0]", word: 0x3dc00000, formId: "neon/ldr_vec" },
  { label: "str q0, [x0]", word: 0x3d800000, formId: "neon/str_vec" },
  { label: "dup v0.16b, w1", word: 0x4e010c20, formId: "neon/dup" },
  { label: "umov w0, v1.b[0]", word: 0x0e013c20, formId: "neon/umov" },
  { label: "fmov x0, d1", word: 0x9e660020, formId: "neon/fmov" },
  { label: "cmeq v0.16b, v1.16b, v2.16b", word: 0x6e228c20, formId: "neon/cmeq" },
  { label: "cmhi v0.16b, v1.16b, v2.16b", word: 0x6e223420, formId: "neon/cmhi" },
  { label: "cmtst v0.16b, v1.16b, v2.16b", word: 0x4e228c20, formId: "neon/cmtst" },
  { label: "uminv b0, v1.16b", word: 0x6e31a820, formId: "neon/uminv" },
  { label: "umaxv b0, v1.16b", word: 0x6e30a820, formId: "neon/umaxv" },
  { label: "addv b0, v1.16b", word: 0x4e31b820, formId: "neon/addv" },
  { label: "tbl v0.16b, {v1.16b}, v2.16b", word: 0x4e020020, formId: "neon/tbl" },
  { label: "cnt v0.16b, v1.16b", word: 0x4e205820, formId: "neon/cnt" },
  { label: "and v0.16b, v1.16b, v2.16b", word: 0x4e221c20, formId: "neon/and" },
  { label: "orr v0.16b, v1.16b, v2.16b", word: 0x4ea21c20, formId: "neon/orr" },
  { label: "eor v0.16b, v1.16b, v2.16b", word: 0x6e221c20, formId: "neon/eor" },
  { label: "bsl v0.16b, v1.16b, v2.16b", word: 0x6e621c20, formId: "neon/bsl" },
  { label: "add v0.16b, v1.16b, v2.16b", word: 0x4e228420, formId: "neon/add" },
  { label: "sub v0.16b, v1.16b, v2.16b", word: 0x6e228420, formId: "neon/sub" },
  { label: "umin v0.16b, v1.16b, v2.16b", word: 0x6e226c20, formId: "neon/umin" },
  { label: "umax v0.16b, v1.16b, v2.16b", word: 0x6e226420, formId: "neon/umax" },
  { label: "ext v0.16b, v1.16b, v2.16b, #4", word: 0x6e022020, formId: "neon/ext" },
  { label: "uzp1 v0.16b, v1.16b, v2.16b", word: 0x4e021820, formId: "neon/uzp1" },
  { label: "zip1 v0.16b, v1.16b, v2.16b", word: 0x4e023820, formId: "neon/zip1" },
  { label: "rev16 v0.16b, v1.16b", word: 0x4e201820, formId: "neon/rev16" },
  { label: "shl v0.16b, v1.16b, #3", word: 0x4f0b5420, formId: "neon/shl" },
  { label: "ushr v0.16b, v1.16b, #3", word: 0x6f0d0420, formId: "neon/ushr" },
];

test("every modeled NEON form passes dual-decoder cross-check, exact lifting, form-ID classification, and verifyLeaf", () => {
  for (const sample of MODELED_NEON_SAMPLES) {
    const bytes = wordsToBytes([sample.word]);
    const dec = decodeArm64Leaf(bytes);
    assert.equal(dec.ok, true, `decode failed on ${sample.label}: ${dec.ok ? "" : dec.message}`);
    assert.equal(dec.insns.length, 1);
    const xc = crossCheckArm64(bytes, dec.insns);
    assert.equal(xc.ok, true, `cross-check failed on ${sample.label}: ${xc.ok ? "" : JSON.stringify(xc.disagreements)}`);
    const lf = liftAndCheckArm64(dec.insns);
    assert.equal(lf.ok, true, `lift failed on ${sample.label}: ${lf.ok ? "" : lf.mismatches.join("; ")}`);
    const li = lf.lifted[0]!;
    assert.equal(li.tier, "exact", `expected exact tier on ${sample.label}`);
    const fid = classifyExactArm64FormId(dec.insns[0]!, li);
    assert.equal(fid, sample.formId, `formId mismatch on ${sample.label}`);
    assert.equal(EXACT_ARM64_FORM_IDS.includes(sample.formId), true, `missing ${sample.formId} in EXACT_ARM64_FORM_IDS`);
  }
});

test("3-way differential check: Arm64Cpu emulator (and real arm64 CPU when on arm64) == evalArm64Ir == two-phase 128-bit SMT-LIB2 (Z3)", () => {
  const rng = makeSeededRng(0xa6400001);
  const onRealArm64 = process.arch === "arm64";

  for (const sample of MODELED_NEON_SAMPLES) {
    const bytes = wordsToBytes([sample.word]);
    const dec = decodeArm64Leaf(bytes);
    assert.equal(dec.ok, true, sample.label);
    const lf = liftAndCheckArm64(dec.insns);
    assert.equal(lf.ok, true, sample.label);
    const li = lf.lifted[0]!;

    const regs: U64Word[] = Array.from({ length: 32 }, () => u64FromLoHi(rng(), rng()));
    regs[0] = u64FromLoHi(ARM64_SCRATCH_BASE_LO, 0);
    regs[31] = u64FromLoHi(ARM64_SCRATCH_BASE_LO + 128, 0);
    const vecs = new Uint32Array(128);
    for (let i = 0; i < 128; i++) vecs[i] = rng();
    const mem = new Uint8Array(ARM64_SCRATCH_SIZE);
    for (let i = 0; i < ARM64_SCRATCH_SIZE; i++) mem[i] = rng() & 0xff;
    const tc: Arm64InputCase = { regs, vecs, flags: zeroFlags(), mem };

    const emuOut = runArm64BatchOnOldEmu(sample.word, "linear", [tc])[0]!;
    const evalIn = makeEvalState(tc);
    const irStep = evalArm64Ir(li, evalIn);
    assert.equal(irStep.ok, true, `evalArm64Ir failed on ${sample.label}: ${irStep.ok ? "" : irStep.message}`);
    const irOut = irStep.state;

    for (let r = 0; r < 32; r++) assert.deepEqual(irOut.regs[r], emuOut.regs[r], `x${r} mismatch on ${sample.label}`);
    for (let w = 0; w < 128; w++) assert.equal(irOut.v[w], emuOut.vecs[w], `v[${Math.floor(w / 4)}][${w % 4}] mismatch on ${sample.label}`);
    assert.deepEqual(irOut.mem, emuOut.mem, `mem mismatch on ${sample.label}`);
    assert.deepEqual(irOut.flags, emuOut.flags, `flags mismatch on ${sample.label}`);

    if (onRealArm64) {
      const cpuOut = runArm64BatchOnRealCpu(sample.word, "linear", [tc])[0]!;
      for (let r = 0; r < 16; r++) assert.deepEqual(irOut.regs[r], cpuOut.regs[r], `real-CPU x${r} mismatch on ${sample.label}`);
      for (let w = 0; w < 128; w++) assert.equal(irOut.v[w], cpuOut.vecs[w], `real-CPU v mismatch on ${sample.label}`);
      assert.deepEqual(irOut.mem, cpuOut.mem, `real-CPU mem mismatch on ${sample.label}`);
    }

    // Two-phase 128-bit SMT-LIB2 differential check: always syntax-checked, live Z3 when available
    const memAddrs: number[] = [];
    for (let i = 0; i < 32; i++) memAddrs.push((ARM64_SCRATCH_BASE_LO + i) >>> 0);
    const diff = emitArm64DiffCheckSmt2(
      wordsToBytes([sample.word, 0xd65f03c0]),
      toSmtDiffState(evalIn),
      toSmtDiffState(irOut),
      [0, 1, 2, 3, 31],
      [0, 1, 2, 3],
      memAddrs,
    );
    assert.equal(diff.ok, true, `emitArm64DiffCheckSmt2 failed on ${sample.label}: ${diff.ok ? "" : diff.message}`);
    assertValidSmt2(diff.feasibleSmt2, `${sample.label} feasible`);
    assertValidSmt2(diff.mismatchSmt2, `${sample.label} mismatch`);
    if (HAS_Z3) {
      assert.equal(z3Status(diff.feasibleSmt2), "sat", `feasibility not SAT on ${sample.label}`);
      assert.equal(z3Status(diff.mismatchSmt2), "unsat", `SMT mismatch on ${sample.label}`);
    }
  }
});

function arm64Preserves(clobbers: readonly string[]): string[] {
  const out: string[] = [];
  for (let i = 0; i <= 30; i++) {
    const r = "x" + String(i);
    if (!clobbers.includes(r)) out.push(r);
  }
  if (!clobbers.includes("sp")) out.push("sp");
  for (let i = 0; i < 32; i++) {
    const v = "v" + String(i);
    if (!clobbers.includes(v)) out.push(v);
  }
  return out;
}

function makeNeonContractObj(id: string, params: unknown[], returns: unknown[], termination: unknown): Record<string, unknown> {
  const clobbers = ["x0", "x1", "x2", "x3", "x4", "flags", "v0", "v1", "v2", "v3"];
  return {
    schema: "zerolang-contract-v2",
    id,
    version: "0.0.0",
    target: "linux-aarch64",
    isa_profile: "zerolang-neon-arm64-v1",
    verification_mode: "self_verified",
    rodata: null,
    allowed_entry_offsets: [0],
    code_sha256: "sha256:0000000000000000000000000000000000000000000000000000000000000000",
    code_bytes: 64,
    abi: {
      params,
      returns,
      clobbers,
      preserves: arm64Preserves(clobbers),
      stack_bytes: 0,
      stack_align: 16,
    },
    memory: { side_effect_class: "pure", disjoint_pairs: [], writes_only_declared_params: true },
    termination,
  };
}

test("ARM64 NEON kernels (memeq16, memchr16_shrn, ld1 post-index scan, ld1 post-index loop, neonOps) emit valid VCs and prove live on Z3", () => {
  const tmp = mkdtempSync(join(tmpdir(), "zl-prove-neon-"));
  try {
    const writeJson = (name: string, obj: unknown): string => {
      const p = join(tmp, name);
      writeFileSync(p, JSON.stringify(obj, null, 2) + "\n", "utf8");
      return p;
    };
    const makeNeonContract = makeNeonContractObj;
    const ptrP = (reg: string, name: string, spanBytes: unknown) => ({
      reg,
      name,
      kind: "ptr",
      access: "read",
      regions: ["buf", "rodata", "scratch", "arena", "framebuf", "stack"],
      span_bytes: spanBytes,
      align: 1,
      nullable: false,
    });

    // 1. 16-byte NEON memeq16 + negative refutation control
    const memeq16Words = [0x3dc00000, 0x3dc00021, 0x6e218c00, 0x6e31a800, 0x0e013c00, 0x92400000, 0xd65f03c0];
    const eqHex = join(tmp, "memeq16.hex");
    writeFileSync(eqHex, wordsToHex(memeq16Words));
    const eqContract = writeJson(
      "memeq16.contract.json",
      makeNeonContract(
        "test/neon_memeq16",
        [ptrP("x0", "a", { op: "const", value: 16 }), ptrP("x1", "b", { op: "const", value: 16 })],
        [{ reg: "x0", name: "eq", kind: "int", width: 64, signed: false, min: 0, max: 1 }],
        { kind: "straight_line", max_iterations: null },
      ),
    );
    const eqSpec = writeJson("memeq16.spec.json", {
      schema: "zerolang-spec-v1",
      requires: [],
      ensures: [
        { op: "mem_unchanged_all" },
        {
          op: "ite",
          cond: {
            op: "forall_u64",
            var: "j",
            lo: { op: "lit", sort: "u64", v: 0 },
            hi: { op: "lit", sort: "u64", v: 16 },
            body: {
              op: "eq",
              a: { op: "load_u8", mem: "pre", ptr: "a", off: { op: "var", name: "j" } },
              b: { op: "load_u8", mem: "pre", ptr: "b", off: { op: "var", name: "j" } },
            },
          },
          then: { op: "eq", a: { op: "result", name: "eq" }, b: { op: "lit", sort: "u64", v: 1 } },
          else: { op: "eq", a: { op: "result", name: "eq" }, b: { op: "lit", sort: "u64", v: 0 } },
        },
      ],
    });
    const eqEmit = runZero([
      "--experimental=prove", "prove", "--target", "linux-aarch64",
      "--hex", eqHex, "--contract", eqContract, "--spec", eqSpec, "--solver", "none",
    ]);
    assert.equal(eqEmit.status, 1, eqEmit.stdout + eqEmit.stderr);
    const eqJson = JSON.parse(eqEmit.stdout) as { ok: boolean; verdict: string; code: string; profile: string };
    assert.equal(eqJson.ok, false);
    assert.equal(eqJson.verdict, "UNPROVED");
    assert.equal(eqJson.code, "prove-no-solver");
    assert.equal(eqJson.profile, "zerolang-neon-arm64-v1");

    // 2. 16-byte NEON memchr16_shrn nibble-mask kernel (dup + ld1 + cmeq + shrn + fmov)
    const shrnWords = [0x4e010c20, 0x4c407001, 0x6e208c21, 0x0f0c8421, 0x9e660020, 0xd65f03c0];
    const shrnHex = join(tmp, "memchr16_shrn.hex");
    writeFileSync(shrnHex, wordsToHex(shrnWords));
    const shrnContract = writeJson(
      "memchr16_shrn.contract.json",
      makeNeonContract(
        "test/neon_memchr16_shrn",
        [
          ptrP("x0", "buf", { op: "const", value: 16 }),
          { reg: "x1", name: "needle", kind: "int", width: 8, signed: false, min: 0, max: 255 },
        ],
        [{ reg: "x0", name: "mask", kind: "int", width: 64, signed: false, min: 0, max: "profile.max_u64" }],
        { kind: "straight_line", max_iterations: null },
      ),
    );
    const shrnSpec = writeJson("memchr16_shrn.spec.json", {
      schema: "zerolang-spec-v1",
      requires: [],
      ensures: [
        { op: "mem_unchanged_all" },
        {
          op: "ite",
          cond: {
            op: "forall_u64",
            var: "j",
            lo: { op: "lit", sort: "u64", v: 0 },
            hi: { op: "lit", sort: "u64", v: 16 },
            body: {
              op: "not",
              x: {
                op: "eq",
                a: { op: "load_u8", mem: "pre", ptr: "buf", off: { op: "var", name: "j" } },
                b: { op: "param", name: "needle" },
              },
            },
          },
          then: { op: "eq", a: { op: "result", name: "mask" }, b: { op: "lit", sort: "u64", v: 0 } },
          else: { op: "not", x: { op: "eq", a: { op: "result", name: "mask" }, b: { op: "lit", sort: "u64", v: 0 } } },
        },
      ],
    });
    const shrnEmit = runZero([
      "--experimental=prove", "prove", "--target", "linux-aarch64",
      "--hex", shrnHex, "--contract", shrnContract, "--spec", shrnSpec, "--solver", "none",
    ]);
    assert.equal(shrnEmit.status, 1, shrnEmit.stdout + shrnEmit.stderr);
    assert.equal((JSON.parse(shrnEmit.stdout) as { verdict: string }).verdict, "UNPROVED");

    // 3. Post-index `ld1 {v1.16b}, [x0], #16` + `shrn` + `fmov` + `rbit` + `clz` + `lsr #2` byte-index scan
    const postScanWords = [
      0x4e010c20, // dup v0.16b, w1
      0x4cdf7001, // ld1 {v1.16b}, [x0], #16
      0x6e208c21, // cmeq v1.16b, v1.16b, v0.16b
      0x0f0c8421, // shrn v1.8b, v1.8h, #4
      0x9e660022, // fmov x2, d1
      0xdac00042, // rbit x2, x2
      0xdac01042, // clz x2, x2
      0xd342fc40, // lsr x0, x2, #2
      0xd65f03c0, // ret
    ];
    const postHex = join(tmp, "ld1_post_scan.hex");
    writeFileSync(postHex, wordsToHex(postScanWords));
    const postContract = writeJson(
      "ld1_post_scan.contract.json",
      makeNeonContract(
        "test/neon_ld1_post_scan",
        [
          ptrP("x0", "buf", { op: "const", value: 16 }),
          { reg: "x1", name: "needle", kind: "int", width: 8, signed: false, min: 0, max: 255 },
        ],
        [{ reg: "x0", name: "idx", kind: "int", width: 64, signed: false, min: 0, max: 16 }],
        { kind: "straight_line", max_iterations: null },
      ),
    );
    const postSpec = writeJson("ld1_post_scan.spec.json", {
      schema: "zerolang-spec-v1",
      requires: [],
      ensures: [
        { op: "mem_unchanged_all" },
        { op: "ule", a: { op: "result", name: "idx" }, b: { op: "lit", sort: "u64", v: 16 } },
        {
          op: "ite",
          cond: {
            op: "forall_u64",
            var: "j",
            lo: { op: "lit", sort: "u64", v: 0 },
            hi: { op: "lit", sort: "u64", v: 16 },
            body: {
              op: "not",
              x: {
                op: "eq",
                a: { op: "load_u8", mem: "pre", ptr: "buf", off: { op: "var", name: "j" } },
                b: { op: "param", name: "needle" },
              },
            },
          },
          then: { op: "eq", a: { op: "result", name: "idx" }, b: { op: "lit", sort: "u64", v: 16 } },
          else: { op: "ult", a: { op: "result", name: "idx" }, b: { op: "lit", sort: "u64", v: 16 } },
        },
      ],
    });
    const postEmit = runZero([
      "--experimental=prove", "prove", "--target", "linux-aarch64",
      "--hex", postHex, "--contract", postContract, "--spec", postSpec, "--solver", "none",
    ]);
    assert.equal(postEmit.status, 1, postEmit.stdout + postEmit.stderr);
    assert.equal((JSON.parse(postEmit.stdout) as { verdict: string }).verdict, "UNPROVED");

    // 4. Looping post-index `ld1 {v1.16b}, [x0], #16` 64-byte chunk scanner (4 x 16B chunks, returns 1 if needle found else 0)
    //   0x00: mov  x3, x0                ; aa0003e3  (keep base pointer)
    //   0x04: movz x1, #64               ; d2800801  (4 * 16 bytes remaining)
    //   0x08: dup  v0.16b, w2            ; 4e010c40  (broadcast needle)
    //   0x0c (loop):
    //         ld1  {v1.16b}, [x0], #16   ; 4cdf7001
    //   0x10: cmeq v1.16b, v1.16b, v0.16b; 6e208c21
    //   0x14: shrn v1.8b, v1.8h, #4      ; 0f0c8421
    //   0x18: fmov x4, d1                ; 9e660024
    //   0x1c: cbnz x4, #0x30 (+0x14 -> 0x30 found) ; b50000a4
    //   0x20: subs x1, x1, #16           ; f1004021
    //   0x24: b.ne #0x0c (-0x18)         ; 54ffff41
    //   0x28 (not_found):
    //         movz x0, #0                ; d2800000
    //   0x2c: ret                        ; d65f03c0
    //   0x30 (found):
    //         movz x0, #1                ; d2800020
    //   0x34: ret                        ; d65f03c0
    const loopWords = [
      0xaa0003e3,
      0xd2800801,
      0x4e010c40,
      0x4cdf7001,
      0x6e208c21,
      0x0f0c8421,
      0x9e660024,
      0xb50000a4,
      0xf1004021,
      0x54ffff41,
      0xd2800000,
      0xd65f03c0,
      0xd2800020,
      0xd65f03c0,
    ];
    const loopHex = join(tmp, "ld1_loop.hex");
    writeFileSync(loopHex, wordsToHex(loopWords));
    const loopContractObj = makeNeonContract(
      "test/neon_ld1_loop",
      [
        ptrP("x0", "buf", { op: "const", value: 64 }),
        { reg: "x2", name: "needle", kind: "int", width: 8, signed: false, min: 0, max: 255 },
      ],
      [{ reg: "x0", name: "found", kind: "int", width: 64, signed: false, min: 0, max: 1 }],
      { kind: "bounded_loop", max_iterations: { op: "const", value: 4 } },
    );
    const loopContract = writeJson("ld1_loop.contract.json", loopContractObj);
    const loopSpecObj = {
      schema: "zerolang-spec-v1",
      requires: [],
      ensures: [
        { op: "mem_unchanged_all" },
        { op: "ule", a: { op: "result", name: "found" }, b: { op: "lit", sort: "u64", v: 1 } },
      ],
    };
    const loopSpec = writeJson("ld1_loop.spec.json", loopSpecObj);
    const loopHintsObj = {
      schema: "zerolang-proof-hints-v1",
      target: "linux-aarch64",
      invariants: [
        {
          label: "ld1_loop",
          offset: "0x0c",
          expr: {
            op: "and",
            args: [
              { op: "mem_unchanged_all" },
              { op: "eq", a: { op: "reg", name: "x3", sort: "u64" }, b: { op: "param", name: "buf" } },
              { op: "ule", a: { op: "lit", sort: "u64", v: 16 }, b: { op: "reg", name: "x1", sort: "u64" } },
              { op: "ule", a: { op: "reg", name: "x1", sort: "u64" }, b: { op: "lit", sort: "u64", v: 64 } },
              {
                op: "eq",
                a: { op: "bitand", a: { op: "reg", name: "x1", sort: "u64" }, b: { op: "lit", sort: "u64", v: 15 } },
                b: { op: "lit", sort: "u64", v: 0 },
              },
              {
                op: "eq",
                a: { op: "add", a: { op: "reg", name: "x0", sort: "u64" }, b: { op: "reg", name: "x1", sort: "u64" } },
                b: { op: "add", a: { op: "param", name: "buf" }, b: { op: "lit", sort: "u64", v: 64 } },
              },
            ],
          },
          ranking: { op: "reg", name: "x1", sort: "u64" },
        },
      ],
    };
    const loopHints = writeJson("ld1_loop.hints.json", loopHintsObj);
    const loopSpecRes = parseAndValidateSpec(JSON.stringify(loopSpecObj), JSON.stringify(loopContractObj));
    assert.equal(loopSpecRes.ok, true, loopSpecRes.ok ? "" : loopSpecRes.message);
    if (loopSpecRes.ok) {
      const hintsRes = parseProofHints(JSON.stringify(loopHintsObj), loopSpecRes.spec);
      assert.equal(hintsRes.ok, true, hintsRes.ok ? "" : hintsRes.message);
      if (hintsRes.ok) {
        const vcs = emitArm64ProofVcs(wordsToBytes(loopWords), loopSpecRes.spec, hintsRes.hints);
        assert.equal(vcs.ok, true, vcs.ok ? "" : vcs.message);
        if (vcs.ok) {
          assert.ok(vcs.vcs.length >= 3);
          for (const vc of vcs.vcs) {
            assertValidSmt2(vc.smt2, `ld1_loop:${vc.name}`);
            if (HAS_Z3 && vc.kind === "proof") {
              assert.equal(z3Status(vc.smt2), "unsat", `ld1_loop VC ${vc.name} failed`);
            }
          }
        }
      }
    }
    void loopContract;
    void loopSpec;
    void loopHints;

    // 5. NEON ld1r + addp + xtn + sli + usra + tbl + cnt + scalar addp pipeline
    const opsWords = [
      0x4d40c000, // ld1r {v0.16b}, [x0]
      0x4e20bc01, // addp v1.16b, v0.16b, v0.16b
      0x0e212822, // xtn v2.8b, v1.8h
      0x2f0a5442, // sli v2.8b, v2.8b, #2
      0x2f0f1442, // usra v2.8b, v2.8b, #1
      0x4e010003, // tbl v3.16b, {v0.16b}, v1.16b
      0x4e205863, // cnt v3.16b, v3.16b
      0x5ef1b860, // addp d0, v3.2d
      0x9e660000, // fmov x0, d0
      0xd65f03c0, // ret
    ];
    const opsHex = join(tmp, "neon_ops.hex");
    writeFileSync(opsHex, wordsToHex(opsWords));
    const opsContract = writeJson(
      "neon_ops.contract.json",
      makeNeonContract(
        "test/neon_ops_pipeline",
        [ptrP("x0", "buf", { op: "const", value: 16 })],
        [{ reg: "x0", name: "out", kind: "int", width: 64, signed: false, min: 0, max: "profile.max_u64" }],
        { kind: "straight_line", max_iterations: null },
      ),
    );
    const opsSpec = writeJson("neon_ops.spec.json", {
      schema: "zerolang-spec-v1",
      requires: [],
      ensures: [
        { op: "mem_unchanged_all" },
        { op: "eq", a: { op: "result", name: "out" }, b: { op: "result", name: "out" } },
      ],
    });
    const opsEmit = runZero([
      "--experimental=prove", "prove", "--target", "linux-aarch64",
      "--hex", opsHex, "--contract", opsContract, "--spec", opsSpec, "--solver", "none",
    ]);
    assert.equal(opsEmit.status, 1, opsEmit.stdout + opsEmit.stderr);
    assert.equal((JSON.parse(opsEmit.stdout) as { verdict: string }).verdict, "UNPROVED");

    if (HAS_Z3) {
      for (const [label, h, c, s] of [
        ["memeq16", eqHex, eqContract, eqSpec],
        ["memchr16_shrn", shrnHex, shrnContract, shrnSpec],
        ["ld1_post_scan", postHex, postContract, postSpec],
        ["neon_ops", opsHex, opsContract, opsSpec],
      ] as const) {
        const res = runZero([
          "--experimental=prove", "prove", "--target", "linux-aarch64",
          "--hex", h, "--contract", c, "--spec", s, "--solver", "z3", "--timeout-ms", "30000",
        ]);
        assert.equal(res.status, 0, `${label} live Z3 failed: ${res.stdout}${res.stderr}`);
        assert.equal((JSON.parse(res.stdout) as { verdict: string }).verdict, "PROVED");
      }

      // Negative control: buggy spec claiming memeq16 always returns 0 MUST be REFUTED
      const badEqSpec = writeJson("memeq16.bad.spec.json", {
        schema: "zerolang-spec-v1",
        requires: [],
        ensures: [{ op: "eq", a: { op: "result", name: "eq" }, b: { op: "lit", sort: "u64", v: 0 } }],
      });
      const badRes = runZero([
        "--experimental=prove", "prove", "--target", "linux-aarch64",
        "--hex", eqHex, "--contract", eqContract, "--spec", badEqSpec, "--solver", "z3", "--timeout-ms", "30000",
      ]);
      assert.notEqual(badRes.status, 0);
      assert.equal((JSON.parse(badRes.stdout) as { verdict: string }).verdict, "REFUTED");
    }
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test("unmodeled NEON float forms fail closed in prover and verifier", () => {
  // fadd v0.4s, v1.4s, v2.4s (0x4e22d420); ret (0xd65f03c0): lifts to havoc and is refused by prover
  const floatBytes = wordsToBytes([0x4e22d420, 0xd65f03c0]);
  const dec = decodeArm64Leaf(floatBytes);
  assert.equal(dec.ok, true);
  if (dec.ok) {
    const lf = liftAndCheckArm64(dec.insns);
    assert.equal(lf.ok, true);
    if (lf.ok) assert.equal(lf.lifted[0]!.tier, "havoc");
  }
  const sp = parseAndValidateSpec(
    JSON.stringify({
      schema: "zerolang-spec-v1",
      requires: [],
      ensures: [{ op: "eq", a: { op: "result", name: "out" }, b: { op: "param", name: "a" } }],
    }),
    JSON.stringify(
      makeNeonContractObj(
        "test/neon_float_refused",
        [{ reg: "x0", name: "a", kind: "int", width: 64, signed: false, min: 0, max: "profile.max_u64" }],
        [{ reg: "x0", name: "out", kind: "int", width: 64, signed: false, min: 0, max: "profile.max_u64" }],
        { kind: "straight_line", max_iterations: null },
      ),
    ),
  );
  assert.equal(sp.ok, true);
  if (sp.ok) {
    const vc = emitArm64ProofVcs(floatBytes, sp.spec, null);
    assert.equal(vc.ok, false);
    if (!vc.ok) assert.equal(vc.code, "prove-unmodeled-insn");
  }
  // Scalar FP `fadd s0, s1, s2` (0x1e222820) also lifts to havoc and is refused fail-closed by emitArm64ProofVcs
  if (sp.ok) {
    const vcScalarFp = emitArm64ProofVcs(wordsToBytes([0x1e222820, 0xd65f03c0]), sp.spec, null);
    assert.equal(vcScalarFp.ok, false);
    if (!vcScalarFp.ok) assert.equal(vcScalarFp.code, "prove-unmodeled-insn");
  }
  // Raw syscall `svc #0` (0xd4000001) is refused by verifyLeaf under zerolang-neon-arm64-v1
  const v = verifyLeaf(wordsToBytes([0xd4000001, 0xd65f03c0]), NEON_ARM64_PROFILE);
  assert.equal(v.ok, false);
});

test("elf64-pie-neon-arm64 template creates, passes verify-elf, and executes on Arm64Cpu (and native arm64)", () => {
  const tmp = mkdtempSync(join(tmpdir(), "zl-neon-tpl-"));
  try {
    const dir = join(tmp, "neon-app");
    const created = runZero(["new", dir, "--template", "elf64-pie-neon-arm64", "--json"]);
    assert.equal(created.status, 0, `create failed: ${created.stdout}${created.stderr}`);
    const appPath = join(dir, "app");
    const verified = runZero(["verify-elf", "--elf", appPath, "--project", dir, "--json"]);
    assert.equal(verified.status, 0, `verify-elf failed: ${verified.stdout}${verified.stderr}`);
    const vRec = JSON.parse(verified.stdout) as { ok: boolean; code: string };
    assert.equal(vRec.ok, true);
    assert.equal(vRec.code, "verified");

    // Always run the project test suite through the built-in ARM64 ELF emulator
    const tested = runZero(["test", "--project", dir, "--json"]);
    assert.equal(tested.status, 0, `zero test failed: ${tested.stdout}${tested.stderr}`);
    const tRec = JSON.parse(tested.stdout) as { ok: boolean };
    assert.equal(tRec.ok, true);

    // On native linux/arm64 (e.g. ubuntu-24.04-arm CI), also execute directly on silicon
    if (process.platform === "linux" && process.arch === "arm64") {
      chmodSync(appPath, 0o755);
      const runRes = spawnSync(appPath, [], { input: "hello", encoding: "utf8", timeout: 5_000 });
      assert.equal(runRes.status, 0, runRes.stderr);
      assert.equal(runRes.stdout.trim(), "5");
    }
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test("ARM64 NEON fuzz gate: >= 500 seeded NEON candidates agree across Arm64Cpu emulator, evalArm64Ir, dual decoders, and shadow verifier", () => {
  const rng = makeSeededRng(0x64e0f001);
  const pool = MODELED_NEON_SAMPLES;
  const casesPerSample = Math.ceil(512 / pool.length); // 12 * 44 = 528 >= 500 candidates!

  for (const sample of pool) {
    const bytes = wordsToBytes([sample.word]);
    const dec = decodeArm64Leaf(bytes);
    assert.equal(dec.ok, true, `fuzz (${sample.label}) decode`);
    const xc = crossCheckArm64(bytes, dec.insns);
    assert.equal(xc.ok, true, `fuzz (${sample.label}) cross-check`);
    const shadow = verifyLeafShadow(sample.label, wordsToBytes([sample.word, 0xd65f03c0]), NEON_ARM64_PROFILE);
    assert.equal(shadow.diff, null, `fuzz (${sample.label}) shadow diff`);
    const lf = liftAndCheckArm64(dec.insns);
    assert.equal(lf.ok, true);
    const li = lf.lifted[0]!;

    const batch: Arm64InputCase[] = [];
    for (let c = 0; c < casesPerSample; c++) {
      const regs: U64Word[] = Array.from({ length: 32 }, () => u64FromLoHi(rng(), rng()));
      regs[0] = u64FromLoHi(ARM64_SCRATCH_BASE_LO, 0);
      regs[31] = u64FromLoHi(ARM64_SCRATCH_BASE_LO + 128, 0);
      const vecs = new Uint32Array(128);
      for (let i = 0; i < 128; i++) vecs[i] = rng();
      const mem = new Uint8Array(ARM64_SCRATCH_SIZE);
      for (let i = 0; i < ARM64_SCRATCH_SIZE; i++) mem[i] = rng() & 0xff;
      batch.push({ regs, vecs, flags: zeroFlags(), mem });
    }
    const emuOuts = runArm64BatchOnOldEmu(sample.word, "linear", batch);
    for (let c = 0; c < batch.length; c++) {
      const irStep = evalArm64Ir(li, makeEvalState(batch[c]!));
      assert.equal(irStep.ok, true, `fuzz (${sample.label}#${c}) eval`);
      const emuOut = emuOuts[c]!;
      for (let r = 0; r < 32; r++) assert.deepEqual(irStep.state.regs[r], emuOut.regs[r], `fuzz ${sample.label}#${c} x${r}`);
      for (let w = 0; w < 128; w++) assert.equal(irStep.state.v[w], emuOut.vecs[w], `fuzz ${sample.label}#${c} v`);
      assert.deepEqual(irStep.state.mem, emuOut.mem, `fuzz ${sample.label}#${c} mem`);
    }
  }
});

test("read-only lens knows every modeled ARM64 NEON mnemonic", () => {
  const mnemonics = [
    "ld1", "st1", "ld1r", "ldr", "str",
    "shrn", "shrn2", "addp", "saddlp", "uaddlp", "sadalp", "uadalp", "xtn", "xtn2", "sli", "sri", "usra", "ssra",
    "tbl", "cnt", "rev16", "rev32", "rev64",
    "dup", "ins", "umov", "smov", "fmov", "ext",
    "uzp1", "uzp2", "zip1", "zip2", "trn1", "trn2",
    "cmeq", "cmgt", "cmhi", "cmge", "cmhs", "cmtst",
    "uminv", "umaxv", "sminv", "smaxv", "addv", "saddlv", "uaddlv",
    "and", "orr", "eor", "bic", "orn", "mvn", "bsl", "bit", "bif",
    "add", "sub", "mul", "mla", "mls", "uqadd", "sqadd", "uqsub", "sqsub",
    "umin", "umax", "smin", "smax", "abs", "neg", "shl", "ushr", "sshr",
    "movi", "mvni",
  ];
  for (const m of mnemonics) {
    assert.equal(isMnemonicForArch(AARCH64_ARCH, m), true, `missing ARM64 lens mnemonic: ${m}`);
  }
});

test("regression: shrn/shrn2/xtn/xtn2 SMT sorts, SP-based SIMD disp alignment, and ld1/st1/ld1r oracle elemSize", () => {
  // 1. shrn, shrn2, xtn, xtn2 must emit exact 128-bit BV writes (no double 64-bit zero-pad).
  for (const [label, word] of [
    ["shrn v0.8b, v1.8h, #4", 0x0f0c8420],
    ["shrn2 v0.16b, v1.8h, #4", 0x4f0c8420],
    ["xtn v0.8b, v1.8h", 0x0e212820],
    ["xtn2 v0.16b, v1.8h", 0x4e212820],
  ] as const) {
    const bytes = wordsToBytes([word]);
    const regs: U64Word[] = [];
    for (let r = 0; r < 32; r++) regs.push(u64FromLoHi(r === 31 ? ARM64_SCRATCH_BASE_LO + 16 : ARM64_SCRATCH_BASE_LO, 0));
    const vecs = new Uint32Array(128);
    vecs[0] = 0x11223344;
    vecs[1] = 0x55667788;
    vecs[2] = 0x99aabbcc;
    vecs[3] = 0xddeeff00;
    vecs[4] = 0xf010a020;
    vecs[5] = 0x80304050;
    vecs[6] = 0x12345678;
    vecs[7] = 0x9abcdef0;
    const pre = makeEvalState({ regs, vecs, flags: zeroFlags(), mem: new Uint8Array(ARM64_SCRATCH_SIZE) });
    const dec = decodeArm64Leaf(bytes);
    assert.equal(dec.ok, true, `${label}: decode failed`);
    if (!dec.ok) return;
    const lifted = liftAndCheckArm64(dec.insns);
    assert.equal(lifted.ok, true, `${label}: lift failed`);
    if (!lifted.ok) return;
    const step = evalArm64Ir(lifted.lifted[0]!, pre);
    assert.equal(step.ok, true, `${label}: evalArm64Ir failed`);
    if (!step.ok) return;
    const smt = emitArm64DiffCheckSmt2(wordsToBytes([word, 0xd65f03c0]), toSmtDiffState(pre), toSmtDiffState(step.state), []);
    assert.equal(smt.ok, true, `${label}: emitArm64DiffCheckSmt2 failed: ${smt.ok ? "" : smt.message}`);
    if (!smt.ok) return;
    assert.equal(
      smt.smt2.includes("(concat #x0000000000000000 (concat #x0000000000000000"),
      false,
      `${label}: double 64-bit zero-padding in SMT`,
    );
    assertValidSmt2(smt.smt2, label);
    if (HAS_Z3) {
      assert.equal(z3Status(smt.smt2), "unsat", `${label}: live Z3 sort/semantic check failed`);
    }
  }

  // 2. SP-based SIMD load with non-16B displacement (`ldr d0, [sp, #8]` = 0xfd4007e0)
  // succeeds when SP itself is 16B aligned and faults only when SP is misaligned.
  const ldrSpBytes = wordsToBytes([0xfd4007e0]);
  const ldrDec = decodeArm64Leaf(ldrSpBytes);
  assert.equal(ldrDec.ok, true);
  if (!ldrDec.ok) return;
  const ldrLifted = liftAndCheckArm64(ldrDec.insns);
  assert.equal(ldrLifted.ok, true);
  if (!ldrLifted.ok) return;
  const mem = new Uint8Array(ARM64_SCRATCH_SIZE);
  for (let i = 0; i < 8; i++) mem[24 + i] = 0xa0 + i;
  const baseRegs: U64Word[] = [];
  for (let r = 0; r < 32; r++) baseRegs.push(u64FromLoHi(ARM64_SCRATCH_BASE_LO, 0));
  baseRegs[31] = u64FromLoHi(ARM64_SCRATCH_BASE_LO + 16, 0); // sp % 16 === 0, ea = base + 24
  const stAlignedSp = makeEvalState({ regs: baseRegs, flags: zeroFlags(), mem });
  const okStep = evalArm64Ir(ldrLifted.lifted[0]!, stAlignedSp);
  assert.equal(okStep.ok, true, "ldr d0, [sp, #8] with 16B-aligned SP must succeed");
  if (okStep.ok) {
    assert.equal(okStep.state.v[0], 0xa3a2a1a0);
    assert.equal(okStep.state.v[1], 0xa7a6a5a4);
  }
  const badRegs = baseRegs.map((w) => u64FromLoHi(w.lo, w.hi));
  badRegs[31] = u64FromLoHi(ARM64_SCRATCH_BASE_LO + 8, 0); // sp % 16 === 8 -> SP fault
  const stMisalignedSp = makeEvalState({ regs: badRegs, flags: zeroFlags(), mem });
  const badStep = evalArm64Ir(ldrLifted.lifted[0]!, stMisalignedSp);
  assert.equal(badStep.ok, false, "ldr d0, [sp, #8] with misaligned SP must fault");

  // 3. Oracle disassembly for ld1/st1/ld1r reads elemSize from bits 11:10, not 23:22.
  const ld1Or = decodeArm64WithOracle(wordsToBytes([0x4c407800])); // ld1 {v0.4s}, [x0]
  assert.equal(ld1Or.ok, true);
  if (ld1Or.ok) assert.equal(ld1Or.insns[0]!.operands, "{v0.4s}, [x0]");

  const st1Or = decodeArm64WithOracle(wordsToBytes([0x4c007c00])); // st1 {v0.2d}, [x0]
  assert.equal(st1Or.ok, true);
  if (st1Or.ok) assert.equal(st1Or.insns[0]!.operands, "{v0.2d}, [x0]");

  const ld1rOr = decodeArm64WithOracle(wordsToBytes([0x4ddfc800])); // ld1r {v0.4s}, [x0], #4
  assert.equal(ld1rOr.ok, true);
  if (ld1rOr.ok) assert.equal(ld1rOr.insns[0]!.operands, "{v0.4s}, [x0], #4");
});

test("pairwise add-long (saddlp/uaddlp/sadalp/uadalp): oracle operands, aliasing, upper-half zeroing, wrapping, and Z3 proofs", () => {
  // 1. Oracle disassembly spelling and readsRegs across all 24 valid forms.
  const allForms: readonly { word: number; mnem: string; operands: string; acc: boolean }[] = [
    { word: 0x0e202820, mnem: "saddlp", operands: "v0.4h, v1.8b", acc: false },
    { word: 0x4e202820, mnem: "saddlp", operands: "v0.8h, v1.16b", acc: false },
    { word: 0x0e602820, mnem: "saddlp", operands: "v0.2s, v1.4h", acc: false },
    { word: 0x4e602820, mnem: "saddlp", operands: "v0.4s, v1.8h", acc: false },
    { word: 0x0ea02820, mnem: "saddlp", operands: "v0.1d, v1.2s", acc: false },
    { word: 0x4ea02820, mnem: "saddlp", operands: "v0.2d, v1.4s", acc: false },
    { word: 0x2e202820, mnem: "uaddlp", operands: "v0.4h, v1.8b", acc: false },
    { word: 0x6e202820, mnem: "uaddlp", operands: "v0.8h, v1.16b", acc: false },
    { word: 0x2e602820, mnem: "uaddlp", operands: "v0.2s, v1.4h", acc: false },
    { word: 0x6e602820, mnem: "uaddlp", operands: "v0.4s, v1.8h", acc: false },
    { word: 0x2ea02820, mnem: "uaddlp", operands: "v0.1d, v1.2s", acc: false },
    { word: 0x6ea02820, mnem: "uaddlp", operands: "v0.2d, v1.4s", acc: false },
    { word: 0x0e206820, mnem: "sadalp", operands: "v0.4h, v1.8b", acc: true },
    { word: 0x4e206820, mnem: "sadalp", operands: "v0.8h, v1.16b", acc: true },
    { word: 0x0e606820, mnem: "sadalp", operands: "v0.2s, v1.4h", acc: true },
    { word: 0x4e606820, mnem: "sadalp", operands: "v0.4s, v1.8h", acc: true },
    { word: 0x0ea06820, mnem: "sadalp", operands: "v0.1d, v1.2s", acc: true },
    { word: 0x4ea06820, mnem: "sadalp", operands: "v0.2d, v1.4s", acc: true },
    { word: 0x2e206820, mnem: "uadalp", operands: "v0.4h, v1.8b", acc: true },
    { word: 0x6e206820, mnem: "uadalp", operands: "v0.8h, v1.16b", acc: true },
    { word: 0x2e606820, mnem: "uadalp", operands: "v0.2s, v1.4h", acc: true },
    { word: 0x6e606820, mnem: "uadalp", operands: "v0.4s, v1.8h", acc: true },
    { word: 0x2ea06820, mnem: "uadalp", operands: "v0.1d, v1.2s", acc: true },
    { word: 0x6ea06820, mnem: "uadalp", operands: "v0.2d, v1.4s", acc: true },
  ];
  for (const f of allForms) {
    const bytes = wordsToBytes([f.word]);
    const ora = decodeArm64WithOracle(bytes);
    assert.equal(ora.ok, true, `${f.mnem} ${f.operands}: oracle decode failed`);
    if (ora.ok) {
      assert.equal(ora.insns[0]!.mnemonic, f.mnem);
      assert.equal(ora.insns[0]!.operands, f.operands);
    }
    const dec = decodeArm64Leaf(bytes);
    assert.equal(dec.ok, true, `${f.mnem} ${f.operands}: primary decode failed`);
    if (dec.ok) {
      assert.deepEqual(dec.insns[0]!.readsRegs, f.acc ? ["v0", "v1"] : ["v1"]);
      assert.deepEqual(dec.insns[0]!.writesRegs, ["v0"]);
    }
  }

  // 2. Semantic edge cases: aliasing (Rd == Rn), Q=0 upper-half clearing, signed vs unsigned, per-lane wrapping.
  const makeBaseRegs = (): U64Word[] => {
    const regs: U64Word[] = [];
    for (let r = 0; r < 32; r++) regs.push(u64FromLoHi(r === 31 ? ARM64_SCRATCH_BASE_LO + 16 : ARM64_SCRATCH_BASE_LO, 0));
    return regs;
  };
  const checkEdge = (
    label: string,
    word: number,
    v0Init: [number, number, number, number],
    v1Init: [number, number, number, number],
    v0Expected: [number, number, number, number],
  ): void => {
    const bytes = wordsToBytes([word]);
    const vecs = new Uint32Array(128);
    vecs[0] = v0Init[0] >>> 0; vecs[1] = v0Init[1] >>> 0; vecs[2] = v0Init[2] >>> 0; vecs[3] = v0Init[3] >>> 0;
    vecs[4] = v1Init[0] >>> 0; vecs[5] = v1Init[1] >>> 0; vecs[6] = v1Init[2] >>> 0; vecs[7] = v1Init[3] >>> 0;
    const input: Arm64InputCase = { regs: makeBaseRegs(), vecs, flags: zeroFlags(), mem: new Uint8Array(ARM64_SCRATCH_SIZE) };
    const emuOut = runArm64BatchOnOldEmu(word, "linear", [input])[0]!;
    const dec = decodeArm64Leaf(bytes);
    assert.equal(dec.ok, true, `${label}: decode failed`);
    if (!dec.ok) return;
    const lifted = liftAndCheckArm64(dec.insns);
    assert.equal(lifted.ok, true, `${label}: lift failed`);
    if (!lifted.ok) return;
    const pre = makeEvalState(input);
    const irStep = evalArm64Ir(lifted.lifted[0]!, pre);
    assert.equal(irStep.ok, true, `${label}: eval failed`);
    if (!irStep.ok) return;
    for (let w = 0; w < 4; w++) {
      assert.equal(emuOut.vecs[w], v0Expected[w]! >>> 0, `${label}: emu v0[${w}]`);
      assert.equal(irStep.state.v[w], v0Expected[w]! >>> 0, `${label}: ir v0[${w}]`);
    }
    const smt = emitArm64DiffCheckSmt2(wordsToBytes([word, 0xd65f03c0]), toSmtDiffState(pre), toSmtDiffState(irStep.state), []);
    assert.equal(smt.ok, true, `${label}: smt failed`);
    if (smt.ok) {
      assertValidSmt2(smt.smt2, label);
      if (HAS_Z3) assert.equal(z3Status(smt.smt2), "unsat", `${label}: Z3 diff mismatch`);
    }
  };

  // uadalp v0.2s, v1.4h: lane0 wraps 0xffffffff + (0xffff + 0xffff) = 0x0001fffd without carrying into lane1; upper 64 bits cleared.
  checkEdge(
    "uadalp v0.2s, v1.4h independent wrap + upper zero",
    0x2e606820,
    [0xffffffff, 0x00000001, 0xdeadbeef, 0xcafebabe],
    [0xffffffff, 0x00020003, 0x99999999, 0x88888888],
    [0x0001fffd, 0x00000006, 0x00000000, 0x00000000],
  );
  // saddlp v0.4h, v1.8b: signed bytes (-128 + -128 = -256 = 0xff00, -1 + -1 = -2 = 0xfffe, 127 + 127 = 254 = 0x00fe, -128 + 127 = -1 = 0xffff); upper 64 bits cleared.
  checkEdge(
    "saddlp v0.4h, v1.8b signed boundaries + upper zero",
    0x0e202820,
    [0x11111111, 0x22222222, 0x33333333, 0x44444444],
    [0xffff8080, 0x7f807f7f, 0x55555555, 0x66666666],
    [0xfffeff00, 0xffff00fe, 0x00000000, 0x00000000],
  );
  // uadalp v0.4h, v0.8b (aliased Rd == Rn = v0): reads old v0 both as bytes and as halfword accumulators before writing.
  // old bytes: [0x01, 0x02, 0x80, 0xff, 0x00, 0x00, 0xff, 0xff]
  // old halfwords: [0x0201, 0xff80, 0x0000, 0xffff]
  // sums: [0x0201 + 0x03 = 0x0204, (0xff80 + 0x017f) & 0xffff = 0x00ff, 0x0000, (0xffff + 0x01fe) & 0xffff = 0x01fd]
  checkEdge(
    "uadalp v0.4h, v0.8b aliased Rd==Rn + wrap + upper zero",
    0x2e206800,
    [0xff800201, 0xffff0000, 0xabcdef01, 0x23456789],
    [0, 0, 0, 0],
    [0x00ff0204, 0x01fd0000, 0x00000000, 0x00000000],
  );
  // sadalp v0.2d, v0.4s (aliased Rd == Rn = v0, 128-bit):
  // lane0: old d0 = 0x00000001_ffffffff, src words = [0xffffffff (-1), 0x00000001 (+1)], pairSum = 0 -> 0x00000001_ffffffff
  // lane1: old d1 = 0x80000000_80000000, src words = [0x80000000 (-2^31), 0x80000000 (-2^31)], pairSum = -2^32 -> 0x7fffffff_80000000
  checkEdge(
    "sadalp v0.2d, v0.4s aliased Rd==Rn 64-bit lanes",
    0x4ea06800,
    [0xffffffff, 0x00000001, 0x80000000, 0x80000000],
    [0, 0, 0, 0],
    [0xffffffff, 0x00000001, 0x80000000, 0x7fffffff],
  );
  // uadalp v0.2d, v1.4s: 64-bit unsigned wrap on lane0 (0xffffffff_ffffffff + 0xffffffff + 0xffffffff = 0x00000001_fffffffd) without carrying into lane1.
  checkEdge(
    "uadalp v0.2d, v1.4s 64-bit lane wrap without cross-lane carry",
    0x6ea06820,
    [0xffffffff, 0xffffffff, 0x00000000, 0x00000000],
    [0xffffffff, 0xffffffff, 0x00000001, 0x00000002],
    [0xfffffffd, 0x00000001, 0x00000003, 0x00000000],
  );

  // 3. End-to-end VC emission and live Z3 proofs + negative controls.
  const tmp = mkdtempSync(join(tmpdir(), "zero-prove-neon-pairwise-"));
  try {
    const writeJson = (name: string, obj: unknown): string => {
      const p = join(tmp, name);
      writeFileSync(p, JSON.stringify(obj, null, 2));
      return p;
    };

    // Routine A: fmov d0, x0; dup v1.8b, w1; uaddlp v2.4h, v1.8b; uadalp v0.2s, v2.4h; fmov x0, d0; ret
    // Each 32-bit lane of x0 independently adds 4 * b mod 2^32 (no carry from lane 0 into lane 1).
    const uadalpWords = [
      0x9e670000, // fmov d0, x0
      0x0e010c21, // dup v1.8b, w1
      0x2e202822, // uaddlp v2.4h, v1.8b
      0x2e606840, // uadalp v0.2s, v2.4h
      0x9e660000, // fmov x0, d0
      0xd65f03c0, // ret
    ];
    const uadalpHex = join(tmp, "uadalp_lanes.hex");
    writeFileSync(uadalpHex, wordsToHex(uadalpWords));
    const uadalpContract = writeJson(
      "uadalp_lanes.contract.json",
      makeNeonContractObj(
        "test/neon_uadalp_lanes",
        [
          { reg: "x0", name: "acc", kind: "int", width: 64, signed: false, min: 0, max: "profile.max_u64" },
          { reg: "x1", name: "b", kind: "int", width: 8, signed: false, min: 0, max: 255 },
        ],
        [{ reg: "x0", name: "out", kind: "int", width: 64, signed: false, min: 0, max: "profile.max_u64" }],
        { kind: "straight_line", max_iterations: null },
      ),
    );
    const delta = { op: "mul", a: { op: "zext", target: "u64", x: { op: "param", name: "b" } }, b: { op: "lit", sort: "u64", v: 4 } };
    const mask32 = { op: "lit", sort: "u64", v: 0xffffffff };
    const loAcc = { op: "bitand", a: { op: "param", name: "acc" }, b: mask32 };
    const hiAcc = { op: "lshr", a: { op: "param", name: "acc" }, b: { op: "lit", sort: "u64", v: 32 } };
    const loOut = { op: "bitand", a: { op: "add", a: loAcc, b: delta }, b: mask32 };
    const hiOut = { op: "bitand", a: { op: "add", a: hiAcc, b: delta }, b: mask32 };
    const uadalpGoodSpec = writeJson("uadalp_lanes.good.spec.json", {
      schema: "zerolang-spec-v1",
      requires: [],
      ensures: [
        {
          op: "eq",
          a: { op: "result", name: "out" },
          b: { op: "bitor", a: loOut, b: { op: "shl", a: hiOut, b: { op: "lit", sort: "u64", v: 32 } } },
        },
      ],
    });
    // Tempting buggy spec: single 64-bit add leaks carry from bit 31 into bit 32.
    const uadalpBadSpec = writeJson("uadalp_lanes.bad.spec.json", {
      schema: "zerolang-spec-v1",
      requires: [],
      ensures: [
        {
          op: "eq",
          a: { op: "result", name: "out" },
          b: {
            op: "add",
            a: { op: "param", name: "acc" },
            b: { op: "bitor", a: delta, b: { op: "shl", a: delta, b: { op: "lit", sort: "u64", v: 32 } } },
          },
        },
      ],
    });

    // Routine B: fmov d0, x0; dup v1.8b, w1; saddlp v2.4h, v1.8b; saddlp v2.2s, v2.4h; sadalp v0.1d, v2.2s; fmov x0, d0; ret
    // Adds 8 * sign_extend(b) mod 2^64 to x0.
    const sadalpWords = [
      0x9e670000, // fmov d0, x0
      0x0e010c21, // dup v1.8b, w1
      0x0e202822, // saddlp v2.4h, v1.8b
      0x0e602842, // saddlp v2.2s, v2.4h
      0x0ea06840, // sadalp v0.1d, v2.2s
      0x9e660000, // fmov x0, d0
      0xd65f03c0, // ret
    ];
    const sadalpHex = join(tmp, "sadalp_signed.hex");
    writeFileSync(sadalpHex, wordsToHex(sadalpWords));
    const sadalpContract = writeJson(
      "sadalp_signed.contract.json",
      makeNeonContractObj(
        "test/neon_sadalp_signed",
        [
          { reg: "x0", name: "acc", kind: "int", width: 64, signed: false, min: 0, max: "profile.max_u64" },
          { reg: "x1", name: "b", kind: "int", width: 8, signed: false, min: 0, max: 255 },
        ],
        [{ reg: "x0", name: "out", kind: "int", width: 64, signed: false, min: 0, max: "profile.max_u64" }],
        { kind: "straight_line", max_iterations: null },
      ),
    );
    const b64 = { op: "zext", target: "u64", x: { op: "param", name: "b" } };
    const sadalpGoodSpec = writeJson("sadalp_signed.good.spec.json", {
      schema: "zerolang-spec-v1",
      requires: [],
      ensures: [
        {
          op: "eq",
          a: { op: "result", name: "out" },
          b: {
            op: "ite",
            cond: { op: "ult", a: b64, b: { op: "lit", sort: "u64", v: 128 } },
            then: { op: "add", a: { op: "param", name: "acc" }, b: { op: "mul", a: b64, b: { op: "lit", sort: "u64", v: 8 } } },
            else: {
              op: "sub",
              a: { op: "param", name: "acc" },
              b: { op: "mul", a: { op: "sub", a: { op: "lit", sort: "u64", v: 256 }, b: b64 }, b: { op: "lit", sort: "u64", v: 8 } },
            },
          },
        },
      ],
    });
    const sadalpBadSpec = writeJson("sadalp_signed.bad.spec.json", {
      schema: "zerolang-spec-v1",
      requires: [],
      ensures: [
        {
          op: "eq",
          a: { op: "result", name: "out" },
          b: { op: "add", a: { op: "param", name: "acc" }, b: { op: "mul", a: b64, b: { op: "lit", sort: "u64", v: 8 } } },
        },
      ],
    });

    // VC emission without a solver must succeed for both routines.
    for (const [label, h, c, s] of [
      ["uadalp_emit", uadalpHex, uadalpContract, uadalpGoodSpec],
      ["sadalp_emit", sadalpHex, sadalpContract, sadalpGoodSpec],
    ] as const) {
      const emitRes = runZero([
        "--experimental=prove", "prove", "--target", "linux-aarch64",
        "--hex", h, "--contract", c, "--spec", s, "--solver", "none",
      ]);
      assert.equal(emitRes.status, 1, `${label}: ${emitRes.stdout}${emitRes.stderr}`);
      assert.equal((JSON.parse(emitRes.stdout) as { verdict: string }).verdict, "UNPROVED");
    }

    if (HAS_Z3) {
      for (const [label, h, c, s] of [
        ["uadalp_good", uadalpHex, uadalpContract, uadalpGoodSpec],
        ["sadalp_good", sadalpHex, sadalpContract, sadalpGoodSpec],
      ] as const) {
        const res = runZero([
          "--experimental=prove", "prove", "--target", "linux-aarch64",
          "--hex", h, "--contract", c, "--spec", s, "--solver", "z3", "--timeout-ms", "30000",
        ]);
        assert.equal(res.status, 0, `${label} live Z3 failed: ${res.stdout}${res.stderr}`);
        assert.equal((JSON.parse(res.stdout) as { verdict: string }).verdict, "PROVED");
      }
      for (const [label, h, c, s] of [
        ["uadalp_bad_carry", uadalpHex, uadalpContract, uadalpBadSpec],
        ["sadalp_bad_unsigned", sadalpHex, sadalpContract, sadalpBadSpec],
      ] as const) {
        const res = runZero([
          "--experimental=prove", "prove", "--target", "linux-aarch64",
          "--hex", h, "--contract", c, "--spec", s, "--solver", "z3", "--timeout-ms", "30000",
        ]);
        assert.notEqual(res.status, 0, `${label} should fail`);
        assert.equal((JSON.parse(res.stdout) as { verdict: string }).verdict, "REFUTED");
      }
    }
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test("widening NEON ops (ushll/sshll/uxtl/sxtl/shll/uaddl/saddl/uaddw/saddw): oracle operands, 3-way differential, aliasing, and SMT emission", () => {
  const allForms: readonly { word: number; mnem: string; operands: string; reads: readonly string[] }[] = [
    { word: 0x2f08a420, mnem: "uxtl", operands: "v0.8h, v1.8b", reads: ["v1"] },
    { word: 0x6f08a420, mnem: "uxtl2", operands: "v0.8h, v1.16b", reads: ["v1"] },
    { word: 0x2f10a420, mnem: "uxtl", operands: "v0.4s, v1.4h", reads: ["v1"] },
    { word: 0x6f20a420, mnem: "uxtl2", operands: "v0.2d, v1.4s", reads: ["v1"] },
    { word: 0x0f08a420, mnem: "sxtl", operands: "v0.8h, v1.8b", reads: ["v1"] },
    { word: 0x4f10a420, mnem: "sxtl2", operands: "v0.4s, v1.8h", reads: ["v1"] },
    { word: 0x0f20a420, mnem: "sxtl", operands: "v0.2d, v1.2s", reads: ["v1"] },
    { word: 0x2f0ba420, mnem: "ushll", operands: "v0.8h, v1.8b, #3", reads: ["v1"] },
    { word: 0x6f15a420, mnem: "ushll2", operands: "v0.4s, v1.8h, #5", reads: ["v1"] },
    { word: 0x0f19a420, mnem: "sshll", operands: "v0.4s, v1.4h, #9", reads: ["v1"] },
    { word: 0x4f3fa420, mnem: "sshll2", operands: "v0.2d, v1.4s, #31", reads: ["v1"] },
    { word: 0x2e213820, mnem: "shll", operands: "v0.8h, v1.8b, #8", reads: ["v1"] },
    { word: 0x6e613820, mnem: "shll2", operands: "v0.4s, v1.8h, #16", reads: ["v1"] },
    { word: 0x2ea13820, mnem: "shll", operands: "v0.2d, v1.2s, #32", reads: ["v1"] },
    { word: 0x6ea13820, mnem: "shll2", operands: "v0.2d, v1.4s, #32", reads: ["v1"] },
    { word: 0x0e220020, mnem: "saddl", operands: "v0.8h, v1.8b, v2.8b", reads: ["v1", "v2"] },
    { word: 0x4e620020, mnem: "saddl2", operands: "v0.4s, v1.8h, v2.8h", reads: ["v1", "v2"] },
    { word: 0x2ea20020, mnem: "uaddl", operands: "v0.2d, v1.2s, v2.2s", reads: ["v1", "v2"] },
    { word: 0x6ea20020, mnem: "uaddl2", operands: "v0.2d, v1.4s, v2.4s", reads: ["v1", "v2"] },
    { word: 0x0e221020, mnem: "saddw", operands: "v0.8h, v1.8h, v2.8b", reads: ["v1", "v2"] },
    { word: 0x4e621020, mnem: "saddw2", operands: "v0.4s, v1.4s, v2.8h", reads: ["v1", "v2"] },
    { word: 0x2ea21020, mnem: "uaddw", operands: "v0.2d, v1.2d, v2.2s", reads: ["v1", "v2"] },
    { word: 0x6ea21020, mnem: "uaddw2", operands: "v0.2d, v1.2d, v2.4s", reads: ["v1", "v2"] },
  ];
  for (const f of allForms) {
    const bytes = wordsToBytes([f.word]);
    const ora = decodeArm64WithOracle(bytes);
    assert.equal(ora.ok, true, `${f.mnem} ${f.operands}: oracle decode failed`);
    if (ora.ok) {
      assert.equal(ora.insns[0]!.mnemonic, f.mnem);
      assert.equal(ora.insns[0]!.operands, f.operands);
    }
    const dec = decodeArm64Leaf(bytes);
    assert.equal(dec.ok, true, `${f.mnem} ${f.operands}: primary decode failed`);
    if (dec.ok) {
      assert.deepEqual(dec.insns[0]!.readsRegs, f.reads);
      assert.deepEqual(dec.insns[0]!.writesRegs, ["v0"]);
    }
    assert.equal(isMnemonicForArch(AARCH64_ARCH, f.mnem), true, `missing lint mnemonic ${f.mnem}`);
  }

  const makeBaseRegs = (): U64Word[] => {
    const regs: U64Word[] = [];
    for (let r = 0; r < 32; r++) regs.push(u64FromLoHi(r === 31 ? ARM64_SCRATCH_BASE_LO + 16 : ARM64_SCRATCH_BASE_LO, 0));
    return regs;
  };
  const check3Way = (
    label: string,
    word: number,
    v0Init: [number, number, number, number],
    v1Init: [number, number, number, number],
    v2Init: [number, number, number, number],
    v0Expected: [number, number, number, number],
  ): void => {
    const bytes = wordsToBytes([word]);
    const vecs = new Uint32Array(128);
    vecs[0] = v0Init[0] >>> 0; vecs[1] = v0Init[1] >>> 0; vecs[2] = v0Init[2] >>> 0; vecs[3] = v0Init[3] >>> 0;
    vecs[4] = v1Init[0] >>> 0; vecs[5] = v1Init[1] >>> 0; vecs[6] = v1Init[2] >>> 0; vecs[7] = v1Init[3] >>> 0;
    vecs[8] = v2Init[0] >>> 0; vecs[9] = v2Init[1] >>> 0; vecs[10] = v2Init[2] >>> 0; vecs[11] = v2Init[3] >>> 0;
    const input: Arm64InputCase = { regs: makeBaseRegs(), vecs, flags: zeroFlags(), mem: new Uint8Array(ARM64_SCRATCH_SIZE) };
    const emuOut = runArm64BatchOnOldEmu(word, "linear", [input])[0]!;
    const dec = decodeArm64Leaf(bytes);
    assert.equal(dec.ok, true, `${label}: decode failed`);
    if (!dec.ok) return;
    const lifted = liftAndCheckArm64(dec.insns);
    assert.equal(lifted.ok, true, `${label}: lift failed`);
    if (!lifted.ok) return;
    const pre = makeEvalState(input);
    const irOut = evalArm64Ir(lifted.lifted[0]!, pre);
    assert.equal(irOut.ok, true, `${label}: IR eval failed`);
    if (!irOut.ok) return;

    for (let w = 0; w < 4; w++) {
      assert.equal(emuOut.vecs[w], v0Expected[w]! >>> 0, `${label}: emu v0[${w}]`);
      assert.equal(irOut.state.v[w], v0Expected[w]! >>> 0, `${label}: ir v0[${w}]`);
    }

    const smt = emitArm64DiffCheckSmt2(
      wordsToBytes([word, 0xd65f03c0]),
      toSmtDiffState(pre),
      toSmtDiffState(irOut.state),
      [],
    );
    assert.equal(smt.ok, true, `${label}: SMT emit failed: ${smt.ok ? "" : smt.message}`);
    if (smt.ok) {
      assertValidSmt2(smt.smt2, label);
      if (HAS_Z3) assert.equal(z3Status(smt.smt2), "unsat", `${label}: Z3 diff mismatch`);
    }
  };

  // uxtl v0.8h, v1.8b: 0xff zero-extends to 0x00ff, 0x80 to 0x0080
  check3Way(
    "uxtl_8b",
    0x2f08a420,
    [0xdeadbeef, 0xdeadbeef, 0xdeadbeef, 0xdeadbeef],
    [0x0180feff, 0x7f000203, 0x11223344, 0x55667788],
    [0, 0, 0, 0],
    [0x00fe00ff, 0x00010080, 0x00020003, 0x007f0000],
  );
  // sxtl2 v0.8h, v0.16b (Rd == Rn aliasing: 0x4f08a400): reads high 64 bits of v0
  check3Way(
    "sxtl2_16b_alias",
    0x4f08a400,
    [0x11223344, 0x55667788, 0x0180feff, 0x7f000203],
    [0, 0, 0, 0],
    [0, 0, 0, 0],
    [0xfffeffff, 0x0001ff80, 0x00020003, 0x007f0000],
  );
  // sshll2 v0.2d, v1.4s, #31: -2^31 << 31 = -2^62 (0xc0000000_00000000), -1 << 31 = 0xffffffff_80000000
  check3Way(
    "sshll2_4s_31",
    0x4f3fa420,
    [0, 0, 0, 0],
    [0x12345678, 0x9abcdef0, 0x80000000, 0xffffffff],
    [0, 0, 0, 0],
    [0x00000000, 0xc0000000, 0x80000000, 0xffffffff],
  );
  // shll2 v0.2d, v1.4s, #32: places high 2 lanes of v1 into upper 32 bits of each 64-bit lane
  check3Way(
    "shll2_4s_32",
    0x6ea13820,
    [0xaaaaaaaa, 0xbbbbbbbb, 0xcccccccc, 0xdddddddd],
    [0x11111111, 0x22222222, 0xdeadbeef, 0xcafebabe],
    [0, 0, 0, 0],
    [0x00000000, 0xdeadbeef, 0x00000000, 0xcafebabe],
  );
  // uaddl v0.2d, v1.2s, v2.2s: 0xffffffff + 0xffffffff = 0x1_fffffffe, 0x80000000 + 0x80000000 = 0x1_00000000
  check3Way(
    "uaddl_2s_carry",
    0x2ea20020,
    [0, 0, 0, 0],
    [0xffffffff, 0x80000000, 0x11111111, 0x22222222],
    [0xffffffff, 0x80000000, 0x33333333, 0x44444444],
    [0xfffffffe, 0x00000001, 0x00000000, 0x00000001],
  );
  // saddl2 v0.2d, v1.4s, v2.4s: (-2^31) + (-2^31) = -2^32 (0xffffffff_00000000), (-1) + (-1) = -2
  check3Way(
    "saddl2_4s_signed",
    0x4ea20020,
    [0, 0, 0, 0],
    [0, 0, 0x80000000, 0xffffffff],
    [0, 0, 0x80000000, 0xffffffff],
    [0x00000000, 0xffffffff, 0xfffffffe, 0xffffffff],
  );
  // uaddw2 v0.2d, v1.2d, v2.4s: wide 64-bit v1 + high 32-bit unsigned lanes of v2 (with 64-bit wraparound)
  check3Way(
    "uaddw2_2d_wrap",
    0x6ea21020,
    [0, 0, 0, 0],
    [0xffffffff, 0xffffffff, 0x00000010, 0x00000001],
    [0xdeadbeef, 0xdeadbeef, 0x00000002, 0xffffffff],
    [0x00000001, 0x00000000, 0x0000000f, 0x00000002],
  );
  // saddw v0.8h, v1.8h, v2.8b: wide 16-bit v1 + signed 8-bit v2 (lane 0: 1 + (-1) = 0; lane 1: 0 + (-128) = 0xff80)
  check3Way(
    "saddw_8b_signed",
    0x0e221020,
    [0, 0, 0, 0],
    [0x00000001, 0x7fff0005, 0x00000000, 0x00000000],
    [0x000180ff, 0x00000000, 0xffffffff, 0xffffffff],
    [0xff800000, 0x7fff0006, 0x00000000, 0x00000000],
  );
});

test("widening NEON multiply/accumulate (smull/umull/smlal/umlal/smlsl + *2) and +dotprod (sdot/udot): 3-way differential, aliasing, and SMT", () => {
  const forms: readonly { word: number; mnem: string; operands: string; reads: readonly string[]; formId: string }[] = [
    { word: 0x0e22c020, mnem: "smull", operands: "v0.8h, v1.8b, v2.8b", reads: ["v1", "v2"], formId: "neon/smull" },
    { word: 0x4e22c020, mnem: "smull2", operands: "v0.8h, v1.16b, v2.16b", reads: ["v1", "v2"], formId: "neon/smull2" },
    { word: 0x2e62c020, mnem: "umull", operands: "v0.4s, v1.4h, v2.4h", reads: ["v1", "v2"], formId: "neon/umull" },
    { word: 0x6ea2c020, mnem: "umull2", operands: "v0.2d, v1.4s, v2.4s", reads: ["v1", "v2"], formId: "neon/umull2" },
    { word: 0x0e228020, mnem: "smlal", operands: "v0.8h, v1.8b, v2.8b", reads: ["v0", "v1", "v2"], formId: "neon/smlal" },
    { word: 0x4e628020, mnem: "smlal2", operands: "v0.4s, v1.8h, v2.8h", reads: ["v0", "v1", "v2"], formId: "neon/smlal2" },
    { word: 0x2ea28020, mnem: "umlal", operands: "v0.2d, v1.2s, v2.2s", reads: ["v0", "v1", "v2"], formId: "neon/umlal" },
    { word: 0x6e228020, mnem: "umlal2", operands: "v0.8h, v1.16b, v2.16b", reads: ["v0", "v1", "v2"], formId: "neon/umlal2" },
    { word: 0x0e22a020, mnem: "smlsl", operands: "v0.8h, v1.8b, v2.8b", reads: ["v0", "v1", "v2"], formId: "neon/smlsl" },
    { word: 0x4e62a020, mnem: "smlsl2", operands: "v0.4s, v1.8h, v2.8h", reads: ["v0", "v1", "v2"], formId: "neon/smlsl2" },
    { word: 0x2ea2a020, mnem: "umlsl", operands: "v0.2d, v1.2s, v2.2s", reads: ["v0", "v1", "v2"], formId: "neon/umlsl" },
    { word: 0x6e22a020, mnem: "umlsl2", operands: "v0.8h, v1.16b, v2.16b", reads: ["v0", "v1", "v2"], formId: "neon/umlsl2" },
    { word: 0x0e829420, mnem: "sdot", operands: "v0.2s, v1.8b, v2.8b", reads: ["v0", "v1", "v2"], formId: "neon/sdot" },
    { word: 0x4e829420, mnem: "sdot", operands: "v0.4s, v1.16b, v2.16b", reads: ["v0", "v1", "v2"], formId: "neon/sdot" },
    { word: 0x2e829420, mnem: "udot", operands: "v0.2s, v1.8b, v2.8b", reads: ["v0", "v1", "v2"], formId: "neon/udot" },
    { word: 0x6e829420, mnem: "udot", operands: "v0.4s, v1.16b, v2.16b", reads: ["v0", "v1", "v2"], formId: "neon/udot" },
  ];
  for (const f of forms) {
    const bytes = wordsToBytes([f.word]);
    const ora = decodeArm64WithOracle(bytes);
    assert.equal(ora.ok, true, `${f.mnem} ${f.operands}: oracle decode failed`);
    if (ora.ok) {
      assert.equal(ora.insns[0]!.mnemonic, f.mnem);
      assert.equal(ora.insns[0]!.operands, f.operands);
    }
    const dec = decodeArm64Leaf(bytes);
    assert.equal(dec.ok, true, `${f.mnem} ${f.operands}: primary decode failed`);
    if (dec.ok) {
      assert.deepEqual(dec.insns[0]!.readsRegs, f.reads);
      assert.deepEqual(dec.insns[0]!.writesRegs, ["v0"]);
      const xc = crossCheckArm64(bytes, dec.insns);
      assert.equal(xc.ok, true, `${f.mnem} ${f.operands}: cross-check failed`);
      const lf = liftAndCheckArm64(dec.insns);
      assert.equal(lf.ok, true, `${f.mnem} ${f.operands}: lift failed`);
      if (lf.ok) {
        assert.equal(classifyExactArm64FormId(dec.insns[0]!, lf.lifted[0]!), f.formId);
      }
    }
    assert.equal(isMnemonicForArch(AARCH64_ARCH, f.mnem), true, `missing lint mnemonic ${f.mnem}`);
  }

  const makeBaseRegs = (): U64Word[] => {
    const regs: U64Word[] = [];
    for (let r = 0; r < 32; r++) regs.push(u64FromLoHi(r === 31 ? ARM64_SCRATCH_BASE_LO + 16 : ARM64_SCRATCH_BASE_LO, 0));
    return regs;
  };
  const check3Way = (
    label: string,
    word: number,
    v0Init: [number, number, number, number],
    v1Init: [number, number, number, number],
    v2Init: [number, number, number, number],
    v0Expected: [number, number, number, number],
  ): void => {
    const bytes = wordsToBytes([word]);
    const vecs = new Uint32Array(128);
    vecs[0] = v0Init[0] >>> 0; vecs[1] = v0Init[1] >>> 0; vecs[2] = v0Init[2] >>> 0; vecs[3] = v0Init[3] >>> 0;
    vecs[4] = v1Init[0] >>> 0; vecs[5] = v1Init[1] >>> 0; vecs[6] = v1Init[2] >>> 0; vecs[7] = v1Init[3] >>> 0;
    vecs[8] = v2Init[0] >>> 0; vecs[9] = v2Init[1] >>> 0; vecs[10] = v2Init[2] >>> 0; vecs[11] = v2Init[3] >>> 0;
    const input: Arm64InputCase = { regs: makeBaseRegs(), vecs, flags: zeroFlags(), mem: new Uint8Array(ARM64_SCRATCH_SIZE) };
    const emuOut = runArm64BatchOnOldEmu(word, "linear", [input])[0]!;
    const dec = decodeArm64Leaf(bytes);
    assert.equal(dec.ok, true, `${label}: decode failed`);
    if (!dec.ok) return;
    const lifted = liftAndCheckArm64(dec.insns);
    assert.equal(lifted.ok, true, `${label}: lift failed`);
    if (!lifted.ok) return;
    const pre = makeEvalState(input);
    const irOut = evalArm64Ir(lifted.lifted[0]!, pre);
    assert.equal(irOut.ok, true, `${label}: IR eval failed`);
    if (!irOut.ok) return;

    for (let w = 0; w < 4; w++) {
      assert.equal(emuOut.vecs[w], v0Expected[w]! >>> 0, `${label}: emu v0[${w}]`);
      assert.equal(irOut.state.v[w], v0Expected[w]! >>> 0, `${label}: ir v0[${w}]`);
    }

    const smt = emitArm64DiffCheckSmt2(
      wordsToBytes([word, 0xd65f03c0]),
      toSmtDiffState(pre),
      toSmtDiffState(irOut.state),
      [],
    );
    assert.equal(smt.ok, true, `${label}: SMT emit failed: ${smt.ok ? "" : smt.message}`);
    if (smt.ok) {
      assertValidSmt2(smt.smt2, label);
      if (HAS_Z3) assert.equal(z3Status(smt.smt2), "unsat", `${label}: Z3 diff mismatch`);
    }
  };

  // smull v0.8h, v1.8b, v2.8b: (-128)*(-128)=0x4000, (-1)*127=0xff81, 127*(-128)=0xc080, 3*4=12
  check3Way(
    "smull_8b_signed",
    0x0e22c020,
    [0xdeadbeef, 0xdeadbeef, 0xdeadbeef, 0xdeadbeef],
    [0x037fff80, 0x00000000, 0xffffffff, 0xffffffff],
    [0x04807f80, 0x00000000, 0xffffffff, 0xffffffff],
    [0xff814000, 0x000cc080, 0x00000000, 0x00000000],
  );
  // umull2 v0.2d, v1.4s, v2.4s: 0xffffffff * 0xffffffff = 0xfffffffe_00000001; 0x80000000 * 2 = 0x1_00000000
  check3Way(
    "umull2_4s_wide",
    0x6ea2c020,
    [0, 0, 0, 0],
    [0x11111111, 0x22222222, 0xffffffff, 0x80000000],
    [0x33333333, 0x44444444, 0xffffffff, 0x00000002],
    [0x00000001, 0xfffffffe, 0x00000000, 0x00000001],
  );
  // smlal2 v0.2d, v1.4s, v2.4s: (-2^31)*(-2^31) + 5 = 0x40000000_00000005; (-1)*3 + 1 = -2 (0xffffffff_fffffffe)
  check3Way(
    "smlal2_4s_signed",
    0x4ea28020,
    [0x00000005, 0x00000000, 0x00000001, 0x00000000],
    [0xdeadbeef, 0xdeadbeef, 0x80000000, 0xffffffff],
    [0xdeadbeef, 0xdeadbeef, 0x80000000, 0x00000003],
    [0x00000005, 0x40000000, 0xfffffffe, 0xffffffff],
  );
  // smlsl v0.4s, v1.4h, v2.4h with Rd==Rn aliasing (`smlsl v0.4s, v0.4h, v2.4h` = 0x0e62a000):
  // lane 0: acc=0x0002000a (from v0[0]), v0.h[0]=10, v2.h[0]=3 -> 0x2000a - 30 = 0x0001ffec
  // lane 1: acc=0x00000005 (from v0[1]), v0.h[1]=2, v2.h[1]=-4 -> 5 - (-8) = 13
  // lane 2: acc=0x00000000 (from v0[2]), v0.h[2]=5, v2.h[2]=1 -> 0 - 5 = -5 (0xfffffffb)
  // lane 3: acc=0x00000010 (from v0[3]), v0.h[3]=0, v2.h[3]=7 -> 16 - 0 = 16
  check3Way(
    "smlsl_4h_alias",
    0x0e62a000,
    [0x0002000a, 0x00000005, 0x00000000, 0x00000010],
    [0, 0, 0, 0],
    [0xfffc0003, 0x00070001, 0, 0],
    [0x0001ffec, 0x0000000d, 0xfffffffb, 0x00000010],
  );
  // sdot v0.2s, v1.8b, v2.8b (Q=0 zeros upper 64 bits!):
  // lane 0: 100 + (1*2 + 3*4 + (-1)*(-2) + (-128)*1) = 100 + (2 + 12 + 2 - 128) = -12 (0xfffffff4)
  // lane 1: 0 + (2*3 + 4*5 + 6*7 + 8*9) = 6 + 20 + 42 + 72 = 140 (0x8c)
  check3Way(
    "sdot_2s_zero_hi64",
    0x0e829420,
    [100, 0, 0xdeadbeef, 0xcafebabe],
    [0x80ff0301, 0x08060402, 0xffffffff, 0xffffffff],
    [0x01fe0402, 0x09070503, 0xffffffff, 0xffffffff],
    [0xfffffff4, 0x0000008c, 0x00000000, 0x00000000],
  );
  // udot v0.4s, v1.16b, v2.16b:
  // lane 0: 1 + 4*(255*255) = 1 + 260100 = 260101 (0x0003f805)
  // lane 1: 0xffffffff + (1*2 + 0 + 0 + 0) = 1 (32-bit wraparound)
  // lane 2: 0 + (10*20 + 30*40 + 50*60 + 70*80) = 200+1200+3000+5600 = 10000 (0x2710)
  // lane 3: 7 + (0xff*1 + 0x80*2 + 0 + 0) = 7 + 255 + 256 = 518 (0x206)
  check3Way(
    "udot_4s_wrap",
    0x6e829420,
    [1, 0xffffffff, 0, 7],
    [0xffffffff, 0x00000001, 0x46321e0a, 0x000080ff],
    [0xffffffff, 0x00000002, 0x503c2814, 0x00000201],
    [0x0003f805, 0x00000001, 0x00002710, 0x00000206],
  );
});

test("across-lanes saddlv/uaddlv: 3-way differential across 8b/16b/4h/8h/4s and fail-closed SIGILL on unallocated 2s/size=3", () => {
  // Positive: saddlv d0, v1.4s (`0x4eb03820`) and uaddlv d0, v1.4s (`0x6eb03820`)
  const checkAcross = (label: string, word: number, v1: [number, number, number, number], v0Exp: [number, number, number, number]): void => {
    const bytes = wordsToBytes([word]);
    const regs: U64Word[] = [];
    for (let r = 0; r < 32; r++) regs.push(u64FromLoHi(ARM64_SCRATCH_BASE_LO + 16, 0));
    const vecs = new Uint32Array(128);
    vecs[0] = 0xdeadbeef; vecs[1] = 0xdeadbeef; vecs[2] = 0xdeadbeef; vecs[3] = 0xdeadbeef;
    vecs[4] = v1[0] >>> 0; vecs[5] = v1[1] >>> 0; vecs[6] = v1[2] >>> 0; vecs[7] = v1[3] >>> 0;
    const input: Arm64InputCase = { regs, vecs, flags: zeroFlags(), mem: new Uint8Array(ARM64_SCRATCH_SIZE) };
    const emuOut = runArm64BatchOnOldEmu(word, "linear", [input])[0]!;
    const dec = decodeArm64Leaf(bytes);
    assert.equal(dec.ok, true, `${label}: decode failed`);
    if (!dec.ok) return;
    const lf = liftAndCheckArm64(dec.insns);
    assert.equal(lf.ok, true, `${label}: lift failed`);
    if (!lf.ok) return;
    const pre = makeEvalState(input);
    const irOut = evalArm64Ir(lf.lifted[0]!, pre);
    assert.equal(irOut.ok, true, `${label}: IR eval failed`);
    if (!irOut.ok) return;
    for (let w = 0; w < 4; w++) {
      assert.equal(emuOut.vecs[w], v0Exp[w]! >>> 0, `${label}: emu v0[${w}]`);
      assert.equal(irOut.state.v[w], v0Exp[w]! >>> 0, `${label}: ir v0[${w}]`);
    }
    const smt = emitArm64DiffCheckSmt2(wordsToBytes([word, 0xd65f03c0]), toSmtDiffState(pre), toSmtDiffState(irOut.state), []);
    assert.equal(smt.ok, true, `${label}: SMT emit failed`);
    if (smt.ok) {
      assertValidSmt2(smt.smt2, label);
      if (HAS_Z3) assert.equal(z3Status(smt.smt2), "unsat", `${label}: Z3 diff mismatch`);
    }
  };
  // saddlv d0, v1.4s: (-2^31) + (-2^31) + (-1) + 5 = -4294967292 (0xffffffff_00000004)
  checkAcross("saddlv_4s", 0x4eb03820, [0x80000000, 0x80000000, 0xffffffff, 0x00000005], [0x00000004, 0xffffffff, 0, 0]);
  // uaddlv d0, v1.4s: 4 * 0xffffffff = 0x3_fffffffc
  checkAcross("uaddlv_4s", 0x6eb03820, [0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff], [0xfffffffc, 0x00000003, 0, 0]);
  // saddlv h0, v1.16b: 16 * (-128) = -2048 (0xf800 zero-extended in s0, upper bits 0)
  checkAcross("saddlv_16b", 0x4e303820, [0x80808080, 0x80808080, 0x80808080, 0x80808080], [0x0000f800, 0, 0, 0]);

  // Negative: unallocated across-lanes (size=2 Q=0 and size=3 Q=0/1) MUST raise SIGILL in Arm64Cpu!
  const unallocAcross = [
    0x0eb03820, // saddlv 2s (Q=0, size=2)
    0x2eb03820, // uaddlv 2s (Q=0, size=2)
    0x4ef03820, // saddlv size=3 (Q=1)
    0x6ef03820, // uaddlv size=3 (Q=1)
    0x0eb1b820, // addv 2s (Q=0, size=2)
    0x4ef1b820, // addv size=3 (Q=1)
  ];
  for (const w of unallocAcross) {
    const mem = new EmuMemory(65536);
    mem.mapPages(0x1000, 0x1000, PERM_R | PERM_X);
    mem.loadBytes(0x1000, new Uint8Array(wordsToBytes([w])));
    const cpu = new Arm64Cpu();
    cpu.setPc(0x1000);
    const st = stepCpu(cpu, mem);
    assert.equal(st, STEP_ILL, `expected STEP_ILL for unallocated across-lanes 0x${w.toString(16)}`);
    assert.equal(cpu.faultSignal, SIGILL, `expected SIGILL for unallocated across-lanes 0x${w.toString(16)}`);
  }
});

test("ARM64 zerolang-proof-hints-v1 NEON vector ops (vec_lane, vec_lane_sum, vec_eq, vec_broadcast_eq) on v0..v31: live Z3 proof and negative controls", () => {
  // Looping NEON accumulator kernel exercising all four vector hint ops + uaddlv:
  //   0x00: movi v4.4s, #0           (0x4f000404)
  //   0x04: movi v2.4s, #3           (0x4f000462)
  //   0x08: movi v3.16b, #0x5a       (0x4f02e743)
  //   0x0c: cbz  x1, +16 (0x1c)      (0xb4000081)
  //   0x10: add  v4.4s, v4.4s, v2.4s (0x4ea28484)   <-- loop cutpoint 0x10
  //   0x14: subs x1, x1, #1          (0xf1000421)
  //   0x18: b.ne -8 (0x10)           (0x54ffffc1)
  //   0x1c: uaddlv d4, v4.4s         (0x6eb03884)
  //   0x20: fmov x0, d4              (0x9e660080)
  //   0x24: ret                      (0xd65f03c0)
  const accumWords = [
    0x4f000404, 0x4f000462, 0x4f02e743, 0xb4000081,
    0x4ea28484, 0xf1000421, 0x54ffffc1, 0x6eb03884,
    0x9e660080, 0xd65f03c0,
  ];
  const accumBytes = wordsToBytes(accumWords);
  const specJson = JSON.stringify({
    schema: "zerolang-spec-v1",
    params: [
      { name: "n", kind: "int", sort: "u64" },
    ],
    returns: [{ name: "res", sort: "u64" }],
    requires: [
      { op: "ule", a: { op: "param", name: "n" }, b: { op: "lit", sort: "u64", v: 100000 } },
    ],
    ensures: [
      { op: "eq", a: { op: "result", name: "res" }, b: { op: "mul", a: { op: "param", name: "n" }, b: { op: "lit", sort: "u64", v: 12 } } },
    ],
  });
  const specRes = parseAndValidateSpec(specJson, null);
  assert.equal(specRes.ok, true, specRes.ok ? "" : specRes.message);
  if (!specRes.ok) return;

  const done = { op: "sub", a: { op: "param", name: "n" }, b: { op: "reg", name: "x1", sort: "u64" } };
  const laneEq = (idx: number) => ({
    op: "eq",
    a: { op: "zext", target: "u64", x: { op: "vec_lane", reg: "v4", lane_bits: 32, index: idx } },
    b: { op: "mul", a: done, b: { op: "lit", sort: "u64", v: 3 } },
  });

  const goodHintsJson = JSON.stringify({
    schema: "zerolang-proof-hints-v1",
    target: "linux-aarch64",
    reg_bindings: { n: "x1" },
    ret_bindings: { res: "x0" },
    invariants: [
      {
        label: "loop",
        offset: "0x10",
        ranking: { op: "reg", name: "x1", sort: "u64" },
        expr: {
          op: "and",
          args: [
            { op: "ule", a: { op: "reg", name: "x1", sort: "u64" }, b: { op: "param", name: "n" } },
            { op: "ugt", a: { op: "reg", name: "x1", sort: "u64" }, b: { op: "lit", sort: "u64", v: 0 } },
            { op: "eq", a: { op: "vec_lane_sum", reg: "v4", lane_bits: 32 }, b: { op: "mul", a: done, b: { op: "lit", sort: "u64", v: 12 } } },
            laneEq(0),
            laneEq(1),
            laneEq(2),
            laneEq(3),
            { op: "vec_eq", reg: "v2", hex: "00000003000000030000000300000003" },
            { op: "vec_broadcast_eq", reg: "v3", value: { op: "lit", sort: "u8", v: 90 } },
          ],
        },
      },
    ],
  });
  const goodHintsRes = parseProofHints(goodHintsJson, specRes.spec);
  assert.equal(goodHintsRes.ok, true, goodHintsRes.ok ? "" : goodHintsRes.message);
  if (!goodHintsRes.ok) return;

  const emitted = emitArm64ProofVcs(accumBytes, specRes.spec, goodHintsRes.hints);
  assert.equal(emitted.ok, true, emitted.ok ? "" : emitted.message);
  if (emitted.ok) {
    assert.ok(emitted.vcs.length >= 3);
    for (const vc of emitted.vcs) {
      assertValidSmt2(vc.smt2, `neon_vec_hints/${vc.name}`);
    }
  }

  if (HAS_Z3) {
    const tmp = mkdtempSync(join(tmpdir(), "zero-neon-vechints-"));
    try {
      const hexFile = join(tmp, "accum.hex");
      const specFile = join(tmp, "accum.spec.json");
      const goodHintsFile = join(tmp, "accum.good.proof.json");
      const badBroadcastFile = join(tmp, "accum.bad-bcast.proof.json");
      const badLaneSumFile = join(tmp, "accum.bad-sum.proof.json");
      writeFileSync(hexFile, wordsToHex(accumWords));
      writeFileSync(specFile, specJson);
      writeFileSync(goodHintsFile, goodHintsJson);
      writeFileSync(badBroadcastFile, goodHintsJson.replace('"v":90', '"v":91'));
      writeFileSync(badLaneSumFile, goodHintsJson.replace('"v":12', '"v":13'));

      const goodRes = runZero([
        "prove", "--target", "linux-aarch64", "--profile", "zerolang-neon-arm64-v1",
        "--hex", hexFile, "--spec", specFile, "--hints", goodHintsFile, "--solver", "z3", "--timeout-ms", "30000",
      ]);
      assert.equal(goodRes.status, 0, `neon_vec_hints live Z3 failed: ${goodRes.stdout}${goodRes.stderr}`);
      assert.equal((JSON.parse(goodRes.stdout) as { verdict: string }).verdict, "PROVED");

      for (const [label, badFile] of [["bad_broadcast", badBroadcastFile], ["bad_lane_sum", badLaneSumFile]] as const) {
        const badRes = runZero([
          "prove", "--target", "linux-aarch64", "--profile", "zerolang-neon-arm64-v1",
          "--hex", hexFile, "--spec", specFile, "--hints", badFile, "--solver", "z3", "--timeout-ms", "30000",
        ]);
        assert.notEqual(badRes.status, 0, `${label} must fail`);
        assert.equal((JSON.parse(badRes.stdout) as { verdict: string }).verdict, "REFUTED", `${label} verdict`);
      }
    } finally {
      rmSync(tmp, { recursive: true, force: true });
    }
  }

  // Negative parser checks (fail-closed): bad hex length on v0, out-of-range vec_lane index, invalid v32/v00
  const negHintCases: readonly { label: string; expr: unknown }[] = [
    { label: "vec_eq 64-hex on v0", expr: { op: "vec_eq", reg: "v0", hex: "0".repeat(64) } },
    { label: "vec_lane index 4 on v0 32-bit", expr: { op: "eq", a: { op: "vec_lane", reg: "v0", lane_bits: 32, index: 4 }, b: { op: "lit", sort: "u32", v: 0 } } },
    { label: "vec_eq v32 out of range", expr: { op: "vec_eq", reg: "v32", hex: "0".repeat(32) } },
    { label: "vec_eq v00 leading zero", expr: { op: "vec_eq", reg: "v00", hex: "0".repeat(32) } },
  ];
  for (const nc of negHintCases) {
    const raw = JSON.stringify({
      schema: "zerolang-proof-hints-v1",
      target: "linux-aarch64",
      reg_bindings: { n: "x0" },
      ret_bindings: { res: "x0" },
      invariants: [{ label: "loop", offset: "0x10", ranking: { op: "reg", name: "x0", sort: "u64" }, expr: nc.expr }],
    });
    const parsed = parseProofHints(raw, specRes.spec);
    assert.equal(parsed.ok, false, `expected parseProofHints to reject ${nc.label}`);
  }

  // Negative SMT boundary check: programmatic non-hex 32-char vec_eq MUST fail closed in emitArm64ProofVcs (no SMT injection).
  for (const badHex of ["g".repeat(32), ") (assert false) (".padEnd(32, "a")]) {
    const badDirect = emitArm64ProofVcs(accumBytes, specRes.spec, {
      schema: "zerolang-proof-hints-v1",
      target: "linux-aarch64",
      regBindings: [{ param: "n", reg: "x1" }],
      retBindings: [{ result: "res", loc: "x0" }],
      invariants: [
        {
          label: "loop",
          offset: 0x10,
          ranking: { op: "reg", name: "x1", sort: "u64" },
          expr: { op: "vec_eq", reg: "v2", hex: badHex },
        },
      ],
    });
    assert.equal(badDirect.ok, false, `expected emitArm64ProofVcs to reject non-hex vec_eq '${badHex}'`);
  }

  // Positive P3 check: scalar-only routine whose sole vector reference is nested under an FP node activates NEON state cleanly.
  const scalarRetBytes = wordsToBytes([0xd65f03c0]); // ret
  const scalarSpecRes = parseAndValidateSpec(
    JSON.stringify({
      schema: "zerolang-spec-v1",
      params: [{ name: "x", kind: "int", sort: "u64" }],
      returns: [{ name: "out", sort: "u64" }],
      requires: [],
      ensures: [{ op: "eq", a: { op: "result", name: "out" }, b: { op: "param", name: "x" } }],
    }),
    null,
  );
  assert.equal(scalarSpecRes.ok, true);
  if (scalarSpecRes.ok) {
    const fpVecEmitted = emitArm64ProofVcs(
      scalarRetBytes,
      scalarSpecRes.spec,
      {
        schema: "zerolang-proof-hints-v1",
        target: "linux-aarch64",
        regBindings: [{ param: "x", reg: "x0" }],
        retBindings: [],
        retExprs: [
          {
            result: "out",
            expr: {
              op: "ite",
              cond: {
                op: "fp_pred",
                pred: "is_nan",
                sort: "f32",
                x: {
                  op: "fp_cast",
                  kind: "from_bv",
                  fromSort: "u32",
                  toSort: "f32",
                  rm: "RNE",
                  x: { op: "vec_lane", reg: "v0", laneBits: 32, index: 0, sort: "u32" },
                },
              },
              thenExpr: { op: "reg", name: "x0", sort: "u64" },
              elseExpr: { op: "reg", name: "x0", sort: "u64" },
            },
          },
        ],
        invariants: [],
      },
    );
    assert.equal(fpVecEmitted.ok, true, fpVecEmitted.ok ? "" : fpVecEmitted.message);
    if (fpVecEmitted.ok) {
      for (const vc of fpVecEmitted.vcs) {
        assertValidSmt2(vc.smt2, `scalar_fp_nested_vec/${vc.name}`);
        if (HAS_Z3) {
          const want = vc.kind === "proof" ? "unsat" : "sat";
          assert.equal(z3Status(vc.smt2), want, `scalar_fp_nested_vec/${vc.name} expected ${want}`);
        }
      }
    }
  }
});

test("ZL-P1-5 ARM64 NEON vector-invariant ops (vec_broadcast_eq, vec_eq, vec_lane, vec_lane_sum) prove live under Z3 and reject invalid hints", () => {
  // Hand-authored A64 routine:
  //   0x00: movi v16.16b, #0x0a          (0x4f00e550)
  //   0x04: movz x3, #0                  (0xd2800003)
  //   0x08: cmp x3, x0                   (0xeb00007f)   <- loop cutpoint at 0x08
  //   0x0c: b.hs +12 -> 0x18             (0x54000062)
  //   0x10: add x3, x3, #1               (0x91000463)
  //   0x14: b -12 -> 0x08                (0x17fffffd)
  //   0x18: umov w0, v16.b[3]            (0x0e073e00)   -> returns 0x0a (10)
  //   0x1c: ret                          (0xd65f03c0)
  const words = [
    0x4f00e550,
    0xd2800003,
    0xeb00007f,
    0x54000062,
    0x91000463,
    0x17fffffd,
    0x0e073e00,
    0xd65f03c0,
  ];
  const bytes = wordsToBytes(words);

  const specParsed = parseAndValidateSpec(
    JSON.stringify({
      schema: "zerolang-spec-v1",
      params: [{ name: "n", kind: "int", sort: "u64" }],
      returns: [{ name: "out", sort: "u32" }],
      requires: [{ op: "ule", a: { op: "param", name: "n" }, b: { op: "lit", sort: "u64", v: 1024 } }],
      ensures: [
        { op: "mem_unchanged_all" },
        { op: "eq", a: { op: "result", name: "out" }, b: { op: "lit", sort: "u32", v: 10 } },
      ],
    }),
    null,
  );
  assert.equal(specParsed.ok, true);
  if (!specParsed.ok) return;

  // Positive: loop invariant uses all 4 NEON vector ops (`vec_broadcast_eq`, `vec_eq`, `vec_lane`, `vec_lane_sum`)
  const goodHints = parseProofHints(
    JSON.stringify({
      schema: "zerolang-proof-hints-v1",
      target: "linux-aarch64",
      reg_bindings: { n: "x0" },
      ret_bindings: { out: "w0" },
      invariants: [
        {
          label: "vec_loop",
          offset: "0x08",
          expr: {
            op: "and",
            args: [
              { op: "mem_unchanged_all" },
              { op: "eq", a: { op: "reg", name: "x0", sort: "u64" }, b: { op: "param", name: "n" } },
              { op: "ule", a: { op: "reg", name: "x3", sort: "u64" }, b: { op: "param", name: "n" } },
              { op: "vec_broadcast_eq", reg: "v16", value: { op: "lit", sort: "u8", v: 10 } },
              { op: "vec_eq", reg: "v16", hex: "0a".repeat(16) },
              { op: "eq", a: { op: "vec_lane", reg: "v16", lane_bits: 8, index: 3 }, b: { op: "lit", sort: "u8", v: 10 } },
              { op: "eq", a: { op: "vec_lane_sum", reg: "v16", lane_bits: 8 }, b: { op: "lit", sort: "u64", v: 160 } },
            ],
          },
          ranking: { op: "sub", a: { op: "param", name: "n" }, b: { op: "reg", name: "x3", sort: "u64" } },
        },
      ],
    }),
    specParsed.spec,
  );
  assert.equal(goodHints.ok, true, goodHints.ok ? "" : goodHints.message);
  if (!goodHints.ok) return;

  const emitted = emitArm64ProofVcs(bytes, specParsed.spec, goodHints.hints);
  assert.equal(emitted.ok, true, emitted.ok ? "" : emitted.message);
  if (emitted.ok) {
    assert.ok(emitted.vcs.length >= 3);
    for (const vc of emitted.vcs) {
      assertValidSmt2(vc.smt2, `vec-inv:${vc.name}`);
      if (HAS_Z3) {
        const want = vc.kind === "non_vacuity" ? "sat" : "unsat";
        assert.equal(z3Status(vc.smt2), want, `vec-inv:${vc.name} expected ${want}`);
      }
    }
  }

  // Negative 1: wrong broadcast byte (`v16 == splat(11)`) MUST refute under Z3!
  const wrongHints = parseProofHints(
    JSON.stringify({
      schema: "zerolang-proof-hints-v1",
      target: "linux-aarch64",
      reg_bindings: { n: "x0" },
      ret_bindings: { out: "w0" },
      invariants: [
        {
          label: "vec_loop",
          offset: "0x08",
          expr: {
            op: "and",
            args: [
              { op: "mem_unchanged_all" },
              { op: "eq", a: { op: "reg", name: "x0", sort: "u64" }, b: { op: "param", name: "n" } },
              { op: "ule", a: { op: "reg", name: "x3", sort: "u64" }, b: { op: "param", name: "n" } },
              { op: "vec_broadcast_eq", reg: "v16", value: { op: "lit", sort: "u8", v: 11 } },
            ],
          },
          ranking: { op: "sub", a: { op: "param", name: "n" }, b: { op: "reg", name: "x3", sort: "u64" } },
        },
      ],
    }),
    specParsed.spec,
  );
  assert.equal(wrongHints.ok, true);
  if (wrongHints.ok) {
    const badEmitted = emitArm64ProofVcs(bytes, specParsed.spec, wrongHints.hints);
    assert.equal(badEmitted.ok, true);
    if (badEmitted.ok && HAS_Z3) {
      const anySat = badEmitted.vcs.some((v) => v.kind === "proof" && z3Status(v.smt2) === "sat");
      assert.equal(anySat, true, "wrong vec_broadcast_eq byte must produce counterexample");
    }
  }

  // Negative 2: invalid aarch64 vec_eq hex length (16 chars != 32) and out-of-range vec_lane index (16 >= 16) refused by hints.ts
  const badHex = parseProofHints(
    JSON.stringify({
      schema: "zerolang-proof-hints-v1",
      target: "linux-aarch64",
      invariants: [{ label: "l", offset: "0x08", expr: { op: "vec_eq", reg: "v16", hex: "0a".repeat(8) } }],
    }),
    specParsed.spec,
  );
  assert.equal(badHex.ok, false);

  const badLane = parseProofHints(
    JSON.stringify({
      schema: "zerolang-proof-hints-v1",
      target: "linux-aarch64",
      invariants: [
        {
          label: "l",
          offset: "0x08",
          expr: { op: "eq", a: { op: "vec_lane", reg: "v16", lane_bits: 8, index: 16 }, b: { op: "lit", sort: "u8", v: 0 } },
        },
      ],
    }),
    specParsed.spec,
  );
  assert.equal(badLane.ok, false);
});
