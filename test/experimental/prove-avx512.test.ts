/**
 * Phase 5 AVX-512 vertical slice (`zerolang-avx512-v1`):
 * - Dual-decoder cross-check, exact-tier lifting, and Intel SDM #UD zeroing / refused-form checks
 * - 3-way differential verification on real Linux AVX-512 Xeon silicon (`zmm0..zmm31` + `k0..k7`)
 *   against the zero-BigInt concrete IR evaluator (`evalX64Ir`) and two-phase 512-bit SMT-LIB2 (`Z3`)
 * - Hardware `PROT_NONE` guard-page fault-suppression and `#GP` alignment checks (real CPU + `--smt-only` Z3)
 * - End-to-end live Z3 proofs of 0grep-style AVX-512 kernels (64-byte `memeq64`, `memchr64_mask`,
 *   masked `{k1}{z}` tail `popcnt`, and nibble-LUT / case-fold primitives) + negative refutation control
 * - Side-channel CT enforcement (secret opmask on masked load/store refused; reg-reg masked ops allowed;
 *   secret `vpsllvd` shift count refused; immediate `vpsrlw` allowed)
 * - `elf64-pie-avx512` and `elf64-pie-avx512-cet` template creation, `verify-elf`, and real Xeon execution
 * - Seeded AVX-512 fuzz gate (>= 500 candidates) + read-only lens check
 */
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { chmodSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";

import { cli, ROOT } from "../harness.ts";
import {
  CPU_SCRATCH_BASE_LO,
  CPU_SCRATCH_GUARD_BASE_LO,
  hostSupportsAvx512,
  runAvx512BatchOnRealCpu,
  runAvx512FaultCheckOnRealCpu,
  type Avx512CpuInputCase,
} from "../x64-cpu-oracle.ts";
import { X86_64_ARCH } from "../../src/arch/descriptor.ts";
import { isMnemonicForArch } from "../../src/arch/dispatch.ts";
import { parseJson } from "../../src/catalog/json.ts";
import { validateContract, type RoutineContract } from "../../src/catalog/schema.ts";
import {
  parseAndValidateSpec,
  parseProofHints,
  verifySideChannelX64,
  type ProofHints,
  type RoutineSpec,
} from "../../src/experimental/prove/index.ts";
import { parseSmtScript } from "../../src/experimental/prove/reduction-check.ts";
import { emitX64DiffCheckSmt2, emitX64ProofVcs, type X64DiffConcreteState } from "../../src/experimental/prove/smt-x64.ts";
import { runSmt2 } from "../../src/experimental/prove/solver.ts";
import { crossCheck } from "../../src/verify/cross-check.ts";
import { decodeLeaf } from "../../src/verify/decode-x64.ts";
import { evalX64Ir, type X64ConcreteState, type X64Flags } from "../../src/verify/eval-x64-ir.ts";
import { verifyLeaf, verifyLeafWithStates } from "../../src/verify/index.ts";
import { u64FromLoHi, type U64Word } from "../../src/verify/ir-x64.ts";
import { AVX512_PROFILE } from "../../src/verify/isa-profile.ts";
import { classifyExactFormId, EXACT_X64_FORM_IDS, liftAndCheckX64 } from "../../src/verify/lift-x64.ts";
import { verifyLeafShadow } from "../../src/verify/shadow-ir.ts";

const HAS_Z3 = spawnSync("z3", ["--version"], { encoding: "utf8" }).status === 0;

const CANONICAL_REGS = [
  "rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi",
  "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15",
] as const;

function hexBytes(hex: string): number[] {
  const clean = hex.replace(/\s+/g, "");
  const out: number[] = [];
  for (let i = 0; i < clean.length; i += 2) out.push(parseInt(clean.slice(i, i + 2), 16));
  return out;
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

function makeSeededRng(seed: number): () => number {
  let s = seed >>> 0;
  return () => {
    s = (Math.imul(s, 1664525) + 1013904223) >>> 0;
    return s;
  };
}

function defaultFlags(): X64Flags {
  return { cf: false, pf: false, zf: false, sf: false, df: false, of: false };
}

function makeConcreteFromCase(tc: Avx512CpuInputCase, memBaseLo: number): X64ConcreteState {
  const regs: U64Word[] = [];
  for (let r = 0; r < 16; r++) {
    const w = tc.regs[r] as U64Word;
    regs.push(u64FromLoHi(w.lo >>> 0, w.hi >>> 0));
  }
  const zmm = new Uint32Array(512);
  const ymm = new Uint32Array(128);
  if (tc.zmm !== undefined) {
    zmm.set(tc.zmm);
    for (let r = 0; r < 16; r++) {
      for (let w = 0; w < 8; w++) {
        ymm[r * 8 + w] = tc.zmm[r * 16 + w]! >>> 0;
      }
    }
  }
  const k: U64Word[] = [];
  for (let i = 0; i < 8; i++) {
    const kw = tc.k !== undefined ? (tc.k[i] ?? { lo: 0, hi: 0 }) : { lo: 0, hi: 0 };
    k.push(u64FromLoHi(kw.lo >>> 0, kw.hi >>> 0));
  }
  const mem = new Uint8Array(128);
  mem.set(tc.mem.subarray(0, 128));
  return {
    regs,
    ymm,
    zmm,
    k,
    flags: { ...tc.flags },
    mem,
    memBase: u64FromLoHi(memBaseLo >>> 0, 0),
    rip: 0,
    halted: false,
    indirectTarget: null,
  };
}

function concreteToDiffState(st: X64ConcreteState): X64DiffConcreteState {
  const regs = new Map<string, U64Word>();
  for (let r = 0; r < CANONICAL_REGS.length; r++) {
    regs.set(CANONICAL_REGS[r]!, st.regs[r]!);
  }
  const zmmOut = new Uint32Array(512);
  if (st.zmm !== undefined) zmmOut.set(st.zmm);
  const kOut: U64Word[] = [];
  for (let i = 0; i < 8; i++) {
    const kw = st.k !== undefined && i < st.k.length ? st.k[i]! : { lo: 0, hi: 0 };
    kOut.push({ lo: kw.lo >>> 0, hi: kw.hi >>> 0 });
  }
  return {
    regs,
    ymm: new Uint32Array(st.ymm),
    zmm: zmmOut,
    k: kOut,
    cf: st.flags.cf,
    zf: st.flags.zf,
    sf: st.flags.sf,
    of: st.flags.of,
    mem: new Uint8Array(st.mem),
    memBase: { lo: st.memBase.lo >>> 0, hi: st.memBase.hi >>> 0 },
  };
}

function z3Status(smt2: string): string {
  const res = runSmt2("z3", smt2, 10_000);
  return res.status;
}

function assertValidSmt2(smt2: string, label: string): void {
  const parsed = parseSmtScript(smt2);
  assert.equal(parsed.ok, true, `SMT-LIB2 syntax error on ${label}: ${parsed.ok ? "" : parsed.message}`);
}

const DEFAULT_CLOBBERS = [
  "rax", "rcx", "rdx", "rsi", "rdi", "r8", "r9", "r10", "r11", "flags",
  "k0", "k1", "k2", "k3", "k4", "k5", "k6", "k7",
  "xmm0", "xmm1", "xmm2", "xmm3", "xmm4", "xmm5", "xmm6", "xmm7",
  "xmm8", "xmm9", "xmm10", "xmm11", "xmm12", "xmm13", "xmm14", "xmm15",
  "xmm16", "xmm17", "xmm18", "xmm19", "xmm20", "xmm21", "xmm22", "xmm23",
  "xmm24", "xmm25", "xmm26", "xmm27", "xmm28", "xmm29", "xmm30", "xmm31",
];

function makeContractJson(
  id: string,
  params: unknown[],
  returns: unknown[],
  sideEffectClass: "pure" | "mem_write" = "pure",
): { contractText: string; contract: RoutineContract } {
  const raw = {
    schema: "zerolang-contract-v2",
    id,
    version: "0.0.0",
    target: "linux-x86_64",
    isa_profile: "zerolang-avx512-v1",
    verification_mode: "self_verified",
    rodata: null,
    allowed_entry_offsets: [0],
    abi: {
      params,
      returns,
      clobbers: DEFAULT_CLOBBERS,
      preserves: ["rbx", "rbp", "rsp", "r12", "r13", "r14", "r15"],
      stack_bytes: 0,
      stack_align: 8,
    },
    memory: {
      side_effect_class: sideEffectClass,
      disjoint_pairs: [],
      writes_only_declared_params: true,
    },
    termination: { kind: "straight_line" },
    code_sha256: "sha256:" + "0".repeat(64),
    code_bytes: 64,
  };
  const contractText = JSON.stringify(raw);
  const jp = parseJson(contractText);
  if (!jp.ok) throw new Error(jp.message);
  const parsed = validateContract(jp.value);
  if (!parsed.ok) throw new Error(parsed.errors.map((e) => e.message).join("; "));
  return { contractText, contract: parsed.value };
}

function makeContractAndSpec(
  id: string,
  params: unknown[],
  returns: unknown[],
  requires: unknown[],
  ensures: unknown[],
  sideEffectClass: "pure" | "mem_write" = "pure",
): { contractText: string; contract: RoutineContract; spec: RoutineSpec; specText: string } {
  const { contractText, contract } = makeContractJson(id, params, returns, sideEffectClass);
  const specText = JSON.stringify({
    schema: "zerolang-spec-v1",
    requires,
    ensures,
  });
  const parsed = parseAndValidateSpec(specText, contractText);
  assert.equal(parsed.ok, true, parsed.ok ? "" : parsed.message);
  return { contractText, contract, spec: (parsed as { ok: true; spec: RoutineSpec }).spec, specText };
}

function ptrParam(reg: string, name: string, access: "read" | "write" | "readwrite", len: number, align: number = 1): unknown {
  return {
    reg,
    name,
    kind: "ptr",
    access,
    regions: ["buf", "rodata", "scratch", "arena", "framebuf", "stack"],
    span_bytes: { op: "const", value: len },
    align,
    nullable: false,
  };
}

function u64Param(reg: string, name: string, width: 8 | 32 | 64 = 64): unknown {
  const max: number | string = width === 8 ? 255 : width === 32 ? 0xffffffff : "profile.max_u64";
  return { reg, name, kind: "int", width, signed: false, min: 0, max };
}

type Avx512FormSample = {
  label: string;
  hex: string;
  formId: string;
};

const MODELED_AVX512_SAMPLES: readonly Avx512FormSample[] = [
  // VEX kmask
  { label: "kmovb k1, eax", hex: "c5 f9 92 c8", formId: "avx512/kmovb" },
  { label: "kmovw k1, eax", hex: "c5 f8 92 c8", formId: "avx512/kmovw" },
  { label: "kmovd k1, eax", hex: "c5 fb 92 c8", formId: "avx512/kmovd" },
  { label: "kmovq k1, rax", hex: "c4 e1 fb 92 c8", formId: "avx512/kmovq" },
  { label: "kmovb eax, k1", hex: "c5 f9 93 c1", formId: "avx512/kmovb" },
  { label: "kmovw eax, k1", hex: "c5 f8 93 c1", formId: "avx512/kmovw" },
  { label: "kmovd eax, k1", hex: "c5 fb 93 c1", formId: "avx512/kmovd" },
  { label: "kmovq rax, k1", hex: "c4 e1 fb 93 c1", formId: "avx512/kmovq" },
  { label: "kmovq k1, [rdi]", hex: "c4 e1 f8 90 0f", formId: "avx512/kmovq" },
  { label: "kmovq [rdi], k1", hex: "c4 e1 f8 91 0f", formId: "avx512/kmovq" },
  { label: "kmovq k2, k1", hex: "c4 e1 f8 90 d1", formId: "avx512/kmovq" },
  { label: "kortestb k1, k2", hex: "c5 f9 98 ca", formId: "avx512/kortestb" },
  { label: "kortestw k1, k2", hex: "c5 f8 98 ca", formId: "avx512/kortestw" },
  { label: "kortestd k1, k2", hex: "c4 e1 f9 98 ca", formId: "avx512/kortestd" },
  { label: "kortestq k1, k2", hex: "c4 e1 f8 98 ca", formId: "avx512/kortestq" },
  { label: "korq k1, k2, k3", hex: "c4 e1 ed 45 cb", formId: "avx512/korq" },
  { label: "kandq k1, k2, k3", hex: "c4 e1 ed 41 cb", formId: "avx512/kandq" },
  { label: "kandnq k1, k2, k3", hex: "c4 e1 ed 42 cb", formId: "avx512/kandnq" },
  { label: "kxorq k1, k2, k3", hex: "c4 e1 ed 47 cb", formId: "avx512/kxorq" },
  { label: "kxnorq k1, k2, k3", hex: "c4 e1 ed 46 cb", formId: "avx512/kxnorq" },
  { label: "knotq k1, k2", hex: "c4 e1 f8 44 ca", formId: "avx512/knotq" },
  { label: "kshiftlb k1, k2, 3", hex: "c4 e3 79 32 ca 03", formId: "avx512/kshiftlq" },
  { label: "kshiftlw k1, k2, 3", hex: "c4 e3 f9 32 ca 03", formId: "avx512/kshiftlq" },
  { label: "kshiftld k1, k2, 3", hex: "c4 e3 79 33 ca 03", formId: "avx512/kshiftlq" },
  { label: "kshiftlq k1, k2, 3", hex: "c4 e3 f9 33 ca 03", formId: "avx512/kshiftlq" },
  { label: "kshiftrb k1, k2, 3", hex: "c4 e3 79 30 ca 03", formId: "avx512/kshiftrq" },
  { label: "kshiftrw k1, k2, 3", hex: "c4 e3 f9 30 ca 03", formId: "avx512/kshiftrq" },
  { label: "kshiftrd k1, k2, 3", hex: "c4 e3 79 31 ca 03", formId: "avx512/kshiftrq" },
  { label: "kshiftrq k1, k2, 3", hex: "c4 e3 f9 31 ca 03", formId: "avx512/kshiftrq" },
  // BMI2 bzhi and popcnt
  { label: "bzhi eax, edx, ecx", hex: "c4 e2 70 f5 c2", formId: "bmi/bzhi_r32" },
  { label: "bzhi rax, rdx, rcx", hex: "c4 e2 f0 f5 c2", formId: "bmi/bzhi_r64" },
  { label: "popcnt ax, cx", hex: "66 f3 0f b8 c1", formId: "popcnt/r16" },
  { label: "popcnt eax, ecx", hex: "f3 0f b8 c1", formId: "popcnt/r32" },
  { label: "popcnt rax, rcx", hex: "f3 48 0f b8 c1", formId: "popcnt/r64" },
  { label: "popcnt rax, [rdi]", hex: "f3 48 0f b8 07", formId: "popcnt/r64" },
  // EVEX moves (unmasked, merging {k1}, zeroing {k1}{z}, aligned)
  { label: "vmovdqu8 zmm0, [rdi]", hex: "62 f1 7f 48 6f 07", formId: "avx512/vmovdqu8_load" },
  { label: "vmovdqu8 zmm0{k1}, [rdi]", hex: "62 f1 7f 49 6f 07", formId: "avx512/vmovdqu8_load" },
  { label: "vmovdqu8 zmm0{k1}{z}, [rdi]", hex: "62 f1 7f c9 6f 07", formId: "avx512/vmovdqu8_load" },
  { label: "vmovdqu8 [rdi]{k1}, zmm0", hex: "62 f1 7f 49 7f 07", formId: "avx512/vmovdqu8_store" },
  { label: "vmovdqu32 zmm0{k1}{z}, [rdi]", hex: "62 f1 7e c9 6f 07", formId: "avx512/vmovdqu32_load" },
  { label: "vmovdqu32 [rdi]{k1}, zmm0", hex: "62 f1 7e 49 7f 07", formId: "avx512/vmovdqu32_store" },
  { label: "vmovdqu64 zmm0, [rdi]", hex: "62 f1 fe 48 6f 07", formId: "avx512/vmovdqu64_load" },
  { label: "vmovdqu64 [rdi], zmm0", hex: "62 f1 fe 48 7f 07", formId: "avx512/vmovdqu64_store" },
  { label: "vmovdqa64 zmm0, [rdi]", hex: "62 f1 fd 48 6f 07", formId: "avx512/vmovdqa64_load" },
  { label: "vmovdqa64 [rdi], zmm0", hex: "62 f1 fd 48 7f 07", formId: "avx512/vmovdqa64_store" },
  { label: "vpmovzxwd zmm0, ymm1", hex: "62 f2 7d 48 33 c1", formId: "avx512/vpmovzxwd" },
  // EVEX bitwise, arith, shuffle, shift
  { label: "vpandd zmm0, zmm1, zmm2", hex: "62 f1 75 48 db c2", formId: "avx512/vpandd" },
  { label: "vpandq zmm0, zmm1, zmm2", hex: "62 f1 f5 48 db c2", formId: "avx512/vpandq" },
  { label: "vpandnd zmm0, zmm1, zmm2", hex: "62 f1 75 48 df c2", formId: "avx512/vpandnd" },
  { label: "vpandnq zmm0, zmm1, zmm2", hex: "62 f1 f5 48 df c2", formId: "avx512/vpandnq" },
  { label: "vpord zmm0, zmm1, zmm2", hex: "62 f1 75 48 eb c2", formId: "avx512/vpord" },
  { label: "vporq zmm0, zmm1, zmm2", hex: "62 f1 f5 48 eb c2", formId: "avx512/vporq" },
  { label: "vpxord zmm0, zmm1, zmm2", hex: "62 f1 75 48 ef c2", formId: "avx512/vpxord" },
  { label: "vpxord zmm0{k1}, zmm1, zmm2", hex: "62 f1 75 49 ef c2", formId: "avx512/vpxord" },
  { label: "vpxorq zmm0{k1}{z}, zmm1, zmm2", hex: "62 f1 f5 c9 ef c2", formId: "avx512/vpxorq" },
  { label: "vpxord zmm16, zmm17, zmm2", hex: "62 e1 75 40 ef c2", formId: "avx512/vpxord" },
  { label: "vpaddb zmm0, zmm1, zmm2", hex: "62 f1 75 48 fc c2", formId: "avx512/vpaddb" },
  { label: "vpaddq zmm0, zmm1, zmm2", hex: "62 f1 f5 48 d4 c2", formId: "avx512/vpaddq" },
  { label: "vpsubb zmm0, zmm1, zmm2", hex: "62 f1 75 48 f8 c2", formId: "avx512/vpsubb" },
  { label: "vpminub zmm0, zmm1, zmm2", hex: "62 f1 75 48 da c2", formId: "avx512/vpminub" },
  { label: "vpmaxub zmm0, zmm1, zmm2", hex: "62 f1 75 48 de c2", formId: "avx512/vpmaxub" },
  { label: "vpmulld zmm0, zmm1, zmm2", hex: "62 f2 75 48 40 c2", formId: "avx512/vpmulld" },
  { label: "vpshufb zmm0, zmm1, zmm2", hex: "62 f2 75 48 00 c2", formId: "avx512/vpshufb" },
  { label: "vpsrlw zmm0, zmm1, 4", hex: "62 f1 7d 48 71 d1 04", formId: "avx512/vpsrlw" },
  { label: "vpsrld zmm0, zmm1, 4", hex: "62 f1 7d 48 72 d1 04", formId: "avx512/vpsrld" },
  { label: "vpslld zmm0, zmm1, 4", hex: "62 f1 7d 48 72 f1 04", formId: "avx512/vpslld" },
  { label: "vpsrldq zmm0, zmm1, 4", hex: "62 f1 7d 48 73 d9 04", formId: "avx512/vpsrldq" },
  { label: "vpsllvd zmm0, zmm1, zmm2", hex: "62 f2 75 48 47 c2", formId: "avx512/vpsllvd" },
  // EVEX broadcasts
  { label: "vpbroadcastb zmm0, xmm1", hex: "62 f2 7d 48 78 c1", formId: "avx512/vpbroadcastb" },
  { label: "vpbroadcastb zmm0, esi", hex: "62 f2 7d 48 7a c6", formId: "avx512/vpbroadcastb" },
  { label: "vpbroadcastb zmm0, [rdi]", hex: "62 f2 7d 48 78 07", formId: "avx512/vpbroadcastb" },
  { label: "vpbroadcastd zmm0, xmm1", hex: "62 f2 7d 48 58 c1", formId: "avx512/vpbroadcastd" },
  { label: "vpbroadcastd zmm0, esi", hex: "62 f2 7d 48 7c c6", formId: "avx512/vpbroadcastd" },
  { label: "vpbroadcastq zmm0, xmm1", hex: "62 f2 fd 48 59 c1", formId: "avx512/vpbroadcastq" },
  { label: "vpbroadcastq zmm0, rsi", hex: "62 f2 fd 48 7c c6", formId: "avx512/vpbroadcastq" },
  { label: "vbroadcasti32x4 zmm0, [rdi]", hex: "62 f2 7d 48 5a 07", formId: "avx512/vbroadcasti32x4" },
  // EVEX compare-to-mask and movmask
  { label: "vpcmpeqb k1, zmm0, zmm1", hex: "62 f1 7d 48 74 c9", formId: "avx512/vpcmpeqb" },
  { label: "vpcmpeqb k1{k2}, zmm0, zmm1", hex: "62 f1 7d 4a 74 c9", formId: "avx512/vpcmpeqb" },
  { label: "vpcmpgtb k1, zmm0, zmm1", hex: "62 f1 7d 48 64 c9", formId: "avx512/vpcmpgtb" },
  { label: "vpcmpb k1, zmm0, zmm1, 4", hex: "62 f3 7d 48 3f c9 04", formId: "avx512/vpcmpb" },
  { label: "vpcmpub k1, zmm0, zmm1, 2", hex: "62 f3 7d 48 3e c9 02", formId: "avx512/vpcmpub" },
  { label: "vptestmb k1, zmm0, zmm1", hex: "62 f2 7d 48 26 c9", formId: "avx512/vptestmb" },
  { label: "vptestnmb k1, zmm0, zmm1", hex: "62 f2 7e 48 26 c9", formId: "avx512/vptestnmb" },
  { label: "vptestmd k1, zmm0, zmm1", hex: "62 f2 7d 48 27 c9", formId: "avx512/vptestmd" },
  { label: "vptestmq k1, zmm0, zmm1", hex: "62 f2 fd 48 27 c9", formId: "avx512/vptestmq" },
  { label: "vpmovb2m k1, zmm0", hex: "62 f2 7e 48 29 c8", formId: "avx512/vpmovb2m" },
];

test("every modeled AVX-512 and BMI2 bzhi form passes dual-decoder cross-check, exact lifting, and form-ID classification", () => {
  const { contract } = makeContractJson(
    "test/avx512_form_verify",
    [ptrParam("rdi", "buf", "readwrite", 64)],
    [u64Param("rax", "out")],
    "mem_write",
  );
  // 64B-aligned ptr for vmovdqa64 too
  const alignedContract = {
    ...contract,
    abi: {
      ...contract.abi,
      params: [{ ...(contract.abi.params[0] as Record<string, unknown>), align: 64 }],
    },
  } as unknown as RoutineContract;

  for (const sample of MODELED_AVX512_SAMPLES) {
    const bytes = hexBytes(sample.hex);
    const dec = decodeLeaf(bytes);
    assert.equal(dec.ok, true, `decode failed on ${sample.label}: ${dec.ok ? "" : dec.message}`);
    assert.equal(dec.insns.length, 1, `expected 1 insn for ${sample.label}`);
    const xc = crossCheck(bytes, dec.insns);
    assert.equal(xc.ok, true, `cross-check failed on ${sample.label}: ${xc.ok ? "" : JSON.stringify(xc.disagreements)}`);
    const lifted = liftAndCheckX64(dec.insns);
    assert.equal(lifted.ok, true, `lift failed on ${sample.label}: ${lifted.ok ? "" : lifted.mismatches.join("; ")}`);
    const insn = dec.insns[0]!;
    const li = lifted.lifted[0]!;
    assert.equal(li.tier, "exact", `expected exact tier for ${sample.label}`);
    const fid = classifyExactFormId(insn, li);
    assert.equal(fid, sample.formId, `formId mismatch on ${sample.label}`);
    assert.equal(EXACT_X64_FORM_IDS.includes(sample.formId), true, `missing ${sample.formId} in EXACT_X64_FORM_IDS`);
    const v = verifyLeaf([...bytes, 0x31, 0xc0, 0xc3], AVX512_PROFILE, null, alignedContract);
    assert.equal(v.ok, true, `verifyLeaf(avx512) failed on ${sample.label}: ${v.code}: ${v.message}`);
  }
});

test("Intel SDM #UD zeroing rules, EVEX embedded broadcast, and refused AVX-512 forms fail closed", () => {
  // 1. #UD: {z} with aaa=0 (k0) -> vpxord zmm0{k0}{z}, zmm1, zmm2
  assert.equal(decodeLeaf(hexBytes("62 f1 75 c8 ef c2")).ok, false, "{z} with k0 must be refused");
  // 2. #UD: {z} on memory store -> vmovdqu8 [rdi]{k1}{z}, zmm0
  assert.equal(decodeLeaf(hexBytes("62 f1 7f c9 7f 07")).ok, false, "{z} on memory store must be refused");
  // 3. #UD: {z} on compare-to-mask -> vpcmpeqb k1{k2}{z}, zmm0, zmm1
  assert.equal(decodeLeaf(hexBytes("62 f1 7d ca 74 c9")).ok, false, "{z} on compare-to-mask must be refused");
  // 4. #UD: masked vpsrldq (aaa=1), masked vpmovb2m (aaa=2), and 128-bit vbroadcasti32x4 must be refused by both decoders
  //    AND confirmed to raise SIGILL (#UD) on real AVX-512 silicon!
  const udCases = [
    { name: "masked vpsrldq (aaa=1)", hex: "62 f1 7d 49 73 d9 04" },
    { name: "masked vpmovb2m (aaa=2)", hex: "62 f2 7e 4a 29 c8" },
    { name: "128-bit vbroadcasti32x4", hex: "62 f2 7d 08 5a 07" },
  ];
  for (const uc of udCases) {
    assert.equal(decodeLeaf(hexBytes(uc.hex)).ok, false, `${uc.name} must be refused by primary decoder`);
    if (hostSupportsAvx512()) {
      const r = Array.from({ length: 16 }, () => ({ lo: 0, hi: 0 }));
      r[4] = { lo: CPU_SCRATCH_BASE_LO + 128, hi: 0 };
      r[7] = { lo: CPU_SCRATCH_BASE_LO, hi: 0 };
      const fault = runAvx512FaultCheckOnRealCpu(uc.hex, {
        regs: r,
        zmm: new Uint32Array(512),
        k: Array.from({ length: 8 }, () => ({ lo: 1, hi: 0 })),
        flags: defaultFlags(),
        mem: new Uint8Array(128),
      });
      assert.equal(fault.signal, "SIGILL", `${uc.name} must raise SIGILL (#UD) on real AVX-512 silicon`);
    }
  }
  // 5. EVEX embedded broadcast (b=1) -> 62 f1 75 58 ef 07
  assert.equal(decodeLeaf(hexBytes("62 f1 75 58 ef 07")).ok, false, "EVEX embedded broadcast must be refused");
  // 5. EVEX gather (vpgatherdd zmm0{k1}, [rdi + zmm1*4]) -> havoc, refused by prover fail-closed
  const gatherHex = "62 f2 7d 49 90 04 8f c3";
  const gatherDec = decodeLeaf(hexBytes(gatherHex));
  assert.equal(gatherDec.ok, true);
  if (gatherDec.ok) {
    const lf = liftAndCheckX64(gatherDec.insns);
    assert.equal(lf.ok, true);
    if (lf.ok) assert.equal(lf.lifted[0]!.tier, "havoc");
  }
  const { spec } = makeContractAndSpec(
    "test/gather_refused",
    [ptrParam("rdi", "p", "read", 64)],
    [u64Param("rax", "out")],
    [],
    [{ op: "eq", a: { op: "result", name: "out" }, b: { op: "result", name: "out" } }],
  );
  const gatherVc = emitX64ProofVcs(hexBytes(gatherHex), spec, null);
  assert.equal(gatherVc.ok, false);
  if (!gatherVc.ok) assert.equal(gatherVc.code, "prove-unmodeled-insn");
});

test("3-way differential check: real AVX-512 Xeon CPU == concrete IR evaluator == two-phase 512-bit SMT-LIB2 (Z3) across every modeled AVX-512 form", () => {
  const canRunAvx512 = hostSupportsAvx512();
  const rng = makeSeededRng(0xa5120001);

  for (const sample of MODELED_AVX512_SAMPLES) {
    const bytes = hexBytes(sample.hex);
    const dec = decodeLeaf(bytes);
    assert.equal(dec.ok, true, sample.label);
    const lifted = liftAndCheckX64(dec.insns);
    assert.equal(lifted.ok, true, sample.label);
    const insn = dec.insns[0]!;
    const li = lifted.lifted[0]!;

    const regs: U64Word[] = [];
    for (let r = 0; r < 16; r++) regs.push({ lo: rng(), hi: rng() });
    regs[4] = { lo: CPU_SCRATCH_BASE_LO + 128, hi: 0 };
    regs[7] = { lo: CPU_SCRATCH_BASE_LO, hi: 0 };
    if (insn.opName === "bzhi") regs[1] = { lo: (rng() % 72) >>> 0, hi: 0 };

    const zmm = new Uint32Array(512);
    for (let w = 0; w < 512; w++) zmm[w] = rng();
    const k: U64Word[] = [];
    for (let i = 0; i < 8; i++) k.push({ lo: rng(), hi: rng() });
    k[1] = { lo: 0x0f0f3355, hi: 0xaa5500ff };
    k[2] = { lo: 0x55aa0f0f, hi: 0xf0f055aa };
    const mem = new Uint8Array(128);
    for (let i = 0; i < 128; i++) mem[i] = rng() & 0xff;

    const tc: Avx512CpuInputCase = { regs, zmm, k, flags: defaultFlags(), mem };
    const irIn = makeConcreteFromCase(tc, CPU_SCRATCH_BASE_LO);
    const irStep = evalX64Ir(li, irIn);
    assert.equal(irStep.ok, true, `evalX64Ir failed on ${sample.label}: ${irStep.ok ? "" : irStep.message}`);
    const irOut = irStep.state;

    // 1. When host exposes AVX-512, compare real AVX-512 silicon against concrete IR across all GPRs/ZMMs/ks/mem/flags
    if (canRunAvx512) {
      const cpuOut = runAvx512BatchOnRealCpu(sample.hex, [tc])[0]!;
      for (let r = 0; r < 16; r++) {
        assert.deepEqual(irOut.regs[r], cpuOut.regs[r], `GPR ${CANONICAL_REGS[r]} mismatch on ${sample.label}`);
      }
      for (let w = 0; w < 512; w++) {
        assert.equal(irOut.zmm![w], cpuOut.zmm[w], `zmm[${Math.floor(w / 16)}][${w % 16}] mismatch on ${sample.label}`);
      }
      for (let i = 0; i < 8; i++) {
        assert.deepEqual(irOut.k![i], cpuOut.k[i], `k${i} mismatch on ${sample.label}`);
      }
      assert.deepEqual(irOut.mem, cpuOut.mem, `mem mismatch on ${sample.label}`);
      assert.equal(irOut.flags.cf, cpuOut.flags.cf, `CF mismatch on ${sample.label}`);
      assert.equal(irOut.flags.zf, cpuOut.flags.zf, `ZF mismatch on ${sample.label}`);
      assert.equal(irOut.flags.sf, cpuOut.flags.sf, `SF mismatch on ${sample.label}`);
      assert.equal(irOut.flags.of, cpuOut.flags.of, `OF mismatch on ${sample.label}`);
    }

    // 2. Always emit and syntax-check two-phase 512-bit SMT-LIB2; solve live when Z3 is installed
    const diff = emitX64DiffCheckSmt2(bytes, concreteToDiffState(irIn), concreteToDiffState(irOut));
    assert.equal(diff.ok, true, `emitX64DiffCheckSmt2 failed on ${sample.label}: ${diff.ok ? "" : diff.message}`);
    assertValidSmt2(diff.feasibleSmt2, `${sample.label} feasible`);
    assertValidSmt2(diff.mismatchSmt2, `${sample.label} mismatch`);
    if (HAS_Z3) {
      assert.equal(z3Status(diff.feasibleSmt2), "sat", `feasibility check not SAT on ${sample.label}`);
      assert.equal(z3Status(diff.mismatchSmt2), "unsat", `SMT mismatch on ${sample.label}`);
    }
  }
});

test("vzeroupper zeroes upper 384 bits of zmm0..zmm15 while preserving zmm16..zmm31 on real Xeon, IR evaluator, and Z3", () => {
  const bytes = hexBytes("c5 f8 77");
  const dec = decodeLeaf(bytes);
  assert.equal(dec.ok, true);
  const lifted = liftAndCheckX64(dec.insns);
  assert.equal(lifted.ok, true);
  const regs: U64Word[] = Array.from({ length: 16 }, () => ({ lo: 0, hi: 0 }));
  regs[4] = { lo: CPU_SCRATCH_BASE_LO + 128, hi: 0 };
  const zmm = new Uint32Array(512);
  for (let i = 0; i < 512; i++) zmm[i] = (0xa5000000 + i) >>> 0;
  const k: U64Word[] = Array.from({ length: 8 }, (_, i) => ({ lo: i + 1, hi: 0 }));
  const tc: Avx512CpuInputCase = { regs, zmm, k, flags: defaultFlags(), mem: new Uint8Array(128) };

  const irIn = makeConcreteFromCase(tc, CPU_SCRATCH_BASE_LO);
  const irStep = evalX64Ir(lifted.lifted[0]!, irIn);
  assert.equal(irStep.ok, true);
  const irOut = irStep.state;

  for (let r = 0; r < 16; r++) {
    for (let w = 0; w < 4; w++) assert.equal(irOut.zmm![r * 16 + w], zmm[r * 16 + w]);
    for (let w = 4; w < 16; w++) assert.equal(irOut.zmm![r * 16 + w], 0);
  }
  for (let r = 16; r < 32; r++) {
    for (let w = 0; w < 16; w++) assert.equal(irOut.zmm![r * 16 + w], zmm[r * 16 + w]);
  }
  if (hostSupportsAvx512()) {
    const cpuOut = runAvx512BatchOnRealCpu("c5 f8 77", [tc])[0]!;
    assert.deepEqual(irOut.zmm, cpuOut.zmm);
  }
  const diff = emitX64DiffCheckSmt2(bytes, concreteToDiffState(irIn), concreteToDiffState(irOut));
  assert.equal(diff.ok, true);
  assertValidSmt2(diff.feasibleSmt2, "vzeroupper feasible");
  assertValidSmt2(diff.mismatchSmt2, "vzeroupper mismatch");
  if (HAS_Z3) {
    assert.equal(z3Status(diff.feasibleSmt2), "sat");
    assert.equal(z3Status(diff.mismatchSmt2), "unsat");
  }
});

test("masked memory fault suppression and vmovdqa64 alignment verified on both real AVX-512 Xeon PROT_NONE guard page and --smt-only Z3", () => {
  if (hostSupportsAvx512()) {
    const gRegs: U64Word[] = Array.from({ length: 16 }, () => ({ lo: 0, hi: 0 }));
    gRegs[4] = { lo: CPU_SCRATCH_GUARD_BASE_LO + 64, hi: 0 };
    gRegs[7] = { lo: CPU_SCRATCH_GUARD_BASE_LO + 112, hi: 0 }; // 0x406ff0 -> 16 bytes mapped before 0x407000 PROT_NONE
    const zmm = new Uint32Array(512);
    const mem = new Uint8Array(128);

    const k16: U64Word[] = Array.from({ length: 8 }, () => ({ lo: 0, hi: 0 }));
    k16[1] = { lo: 0x0000ffff, hi: 0 };
    const okMasked = runAvx512FaultCheckOnRealCpu(
      "62 f1 7f c9 6f 07",
      { regs: gRegs, zmm, k: k16, flags: defaultFlags(), mem },
      { guardAlignedScratch: true },
    );
    assert.equal(okMasked.status, 0);
    assert.equal(okMasked.signal, null);

    const k17: U64Word[] = Array.from({ length: 8 }, () => ({ lo: 0, hi: 0 }));
    k17[1] = { lo: 0x0001ffff, hi: 0 };
    const segvMasked = runAvx512FaultCheckOnRealCpu(
      "62 f1 7f c9 6f 07",
      { regs: gRegs, zmm, k: k17, flags: defaultFlags(), mem },
      { guardAlignedScratch: true },
    );
    assert.equal(segvMasked.signal, "SIGSEGV");

    const segvUnmasked = runAvx512FaultCheckOnRealCpu(
      "62 f1 7f 48 6f 07",
      { regs: gRegs, zmm, k: k16, flags: defaultFlags(), mem },
      { guardAlignedScratch: true },
    );
    assert.equal(segvUnmasked.signal, "SIGSEGV");

    const aRegs: U64Word[] = Array.from({ length: 16 }, () => ({ lo: 0, hi: 0 }));
    aRegs[4] = { lo: CPU_SCRATCH_BASE_LO + 128, hi: 0 };
    aRegs[7] = { lo: CPU_SCRATCH_BASE_LO + 8, hi: 0 };
    const kZero: U64Word[] = Array.from({ length: 8 }, () => ({ lo: 0, hi: 0 }));
    const kOne: U64Word[] = Array.from({ length: 8 }, () => ({ lo: 0, hi: 0 }));
    kOne[1] = { lo: 1, hi: 0 };
    assert.equal(
      runAvx512FaultCheckOnRealCpu("62 f1 fd 49 6f 07", { regs: aRegs, zmm, k: kZero, flags: defaultFlags(), mem }).status,
      0,
    );
    assert.equal(
      runAvx512FaultCheckOnRealCpu("62 f1 fd 49 6f 07", { regs: aRegs, zmm, k: kOne, flags: defaultFlags(), mem }).signal,
      "SIGSEGV",
    );

    // 1e. Real Xeon: masked memory broadcasts (`vpbroadcastb` & `vbroadcasti32x4`) pointing directly
    // at PROT_NONE `0x407000` suppress faults when `k1 == 0` (exit 0) and SIGSEGV when `k1 == 1`!
    const bRegs: U64Word[] = Array.from({ length: 16 }, () => ({ lo: 0, hi: 0 }));
    bRegs[4] = { lo: CPU_SCRATCH_BASE_LO + 128, hi: 0 };
    bRegs[7] = { lo: 0x407000, hi: 0 };
    for (const bcastHex of ["62 f2 7d c9 78 07", "62 f2 7d c9 5a 07"]) {
      assert.equal(
        runAvx512FaultCheckOnRealCpu(bcastHex, { regs: bRegs, zmm, k: kZero, flags: defaultFlags(), mem }).status,
        0,
        `${bcastHex} with k1=0 must suppress fault on PROT_NONE`,
      );
      assert.equal(
        runAvx512FaultCheckOnRealCpu(bcastHex, { regs: bRegs, zmm, k: kOne, flags: defaultFlags(), mem }).signal,
        "SIGSEGV",
        `${bcastHex} with k1=1 must SIGSEGV on PROT_NONE`,
      );
    }

    // 1f. Real Xeon: partially masked `vbroadcasti32x4 zmm0{k1}{z}, [rdi]` suppresses faults per source dword!
    // At `0x407000 - 4`, only dword 0 is mapped (dwords 1..3 lie in PROT_NONE):
    //   k1=0x1111 (lanes 0,4,8,12 -> dword 0 only) succeeds; k1=0x0002 (lane 1 -> dword 1) faults with SIGSEGV.
    // At `0x407000 - 8`, dwords 0..1 are mapped (dwords 2..3 lie in PROT_NONE):
    //   k1=0x3333 (dwords 0,1 only) succeeds; k1=0x0004 (lane 2 -> dword 2) faults with SIGSEGV.
    const kD0Only = Array.from({ length: 8 }, (_, i) => ({ lo: i === 1 ? 0x1111 : 0, hi: 0 }));
    const kD1 = Array.from({ length: 8 }, (_, i) => ({ lo: i === 1 ? 0x0002 : 0, hi: 0 }));
    const kD01Only = Array.from({ length: 8 }, (_, i) => ({ lo: i === 1 ? 0x3333 : 0, hi: 0 }));
    const kD2 = Array.from({ length: 8 }, (_, i) => ({ lo: i === 1 ? 0x0004 : 0, hi: 0 }));
    const pRegs4 = bRegs.map((w) => ({ lo: w.lo, hi: w.hi }));
    pRegs4[7] = { lo: 0x407000 - 4, hi: 0 };
    assert.equal(
      runAvx512FaultCheckOnRealCpu("62 f2 7d c9 5a 07", { regs: pRegs4, zmm, k: kD0Only, flags: defaultFlags(), mem }).status,
      0,
      "vbroadcasti32x4 with k1=0x1111 at GUARD3_VA-4 must suppress faults on unused dwords 1..3",
    );
    assert.equal(
      runAvx512FaultCheckOnRealCpu("62 f2 7d c9 5a 07", { regs: pRegs4, zmm, k: kD1, flags: defaultFlags(), mem }).signal,
      "SIGSEGV",
      "vbroadcasti32x4 with k1=0x0002 at GUARD3_VA-4 must SIGSEGV on unmapped dword 1",
    );
    const pRegs8 = bRegs.map((w) => ({ lo: w.lo, hi: w.hi }));
    pRegs8[7] = { lo: 0x407000 - 8, hi: 0 };
    assert.equal(
      runAvx512FaultCheckOnRealCpu("62 f2 7d c9 5a 07", { regs: pRegs8, zmm, k: kD01Only, flags: defaultFlags(), mem }).status,
      0,
      "vbroadcasti32x4 with k1=0x3333 at GUARD3_VA-8 must suppress faults on unused dwords 2..3",
    );
    assert.equal(
      runAvx512FaultCheckOnRealCpu("62 f2 7d c9 5a 07", { regs: pRegs8, zmm, k: kD2, flags: defaultFlags(), mem }).signal,
      "SIGSEGV",
      "vbroadcasti32x4 with k1=0x0004 at GUARD3_VA-8 must SIGSEGV on unmapped dword 2",
    );
  }

  // 1g. Concrete `evalX64Ir` matches real Xeon per-dword fault suppression on `vbroadcasti32x4`:
  // 4-byte mapped window `[memBase..memBase+4)`: k1=0x1111 succeeds and replicates dword 0 into lanes 0,4,8,12;
  // k1=0x0002 faults cleanly.
  {
    const decBcast = decodeLeaf(hexBytes("62 f2 7d c9 5a 07"));
    assert.equal(decBcast.ok, true);
    if (!decBcast.ok) return;
    const liftedBcast = liftAndCheckX64(decBcast.insns);
    assert.equal(liftedBcast.ok, true);
    if (!liftedBcast.ok) return;
    const tinyMem = new Uint8Array([0x78, 0x56, 0x34, 0x12]);
    const evalRegs = Array.from({ length: 16 }, () => ({ lo: 0, hi: 0 }));
    evalRegs[7] = { lo: CPU_SCRATCH_BASE_LO, hi: 0 };
    const stOk = makeConcreteFromCase(
      { regs: evalRegs, zmm: new Uint32Array(512), k: Array.from({ length: 8 }, (_, i) => ({ lo: i === 1 ? 0x1111 : 0, hi: 0 })), flags: defaultFlags(), mem: tinyMem },
      CPU_SCRATCH_BASE_LO,
    );
    stOk.mem = tinyMem;
    const stepOk = evalX64Ir(liftedBcast.lifted[0]!, stOk);
    assert.equal(stepOk.ok, true, "evalX64Ir: vbroadcasti32x4 k1=0x1111 on 4B window must succeed");
    if (stepOk.ok) {
      assert.equal(stepOk.state.zmm![0], 0x12345678);
      assert.equal(stepOk.state.zmm![4], 0x12345678);
      assert.equal(stepOk.state.zmm![8], 0x12345678);
      assert.equal(stepOk.state.zmm![12], 0x12345678);
      assert.equal(stepOk.state.zmm![1], 0);
    }
    const stBad = makeConcreteFromCase(
      { regs: evalRegs, zmm: new Uint32Array(512), k: Array.from({ length: 8 }, (_, i) => ({ lo: i === 1 ? 0x0002 : 0, hi: 0 })), flags: defaultFlags(), mem: tinyMem },
      CPU_SCRATCH_BASE_LO,
    );
    stBad.mem = tinyMem;
    const stepBad = evalX64Ir(liftedBcast.lifted[0]!, stBad);
    assert.equal(stepBad.ok, false, "evalX64Ir: vbroadcasti32x4 k1=0x0002 on 4B window must fault");
  }

  // 2a. --smt-only VC check for masked memory broadcast fault suppression:
  // `xor eax, eax; kmovq k1, rax; vpbroadcastb zmm0{k1}{z}, [rdi]; vzeroupper; ret` on 0-byte buffer -> PROVES!
  const bcastZeroMaskHex = "31 c0 c4 e1 fb 92 c8 62 f2 7d c9 78 07 c5 f8 77 c3";
  const bcastOneMaskHex = "b8 01 00 00 00 c4 e1 fb 92 c8 62 f2 7d c9 78 07 c5 f8 77 31 c0 c3";
  const { spec: specZeroBuf } = makeContractAndSpec(
    "test/bcast_zero_mask",
    [ptrParam("rdi", "buf", "read", 0)],
    [u64Param("rax", "out")],
    [],
    [{ op: "eq", a: { op: "result", name: "out" }, b: { op: "lit", sort: "u64", v: 0 } }],
  );
  const vcBcastZero = emitX64ProofVcs(hexBytes(bcastZeroMaskHex), specZeroBuf, null, false, true);
  assert.equal(vcBcastZero.ok, true, vcBcastZero.ok ? "" : vcBcastZero.message);
  for (const vc of vcBcastZero.vcs) assertValidSmt2(vc.smt2, vc.name);
  const vcBcastOne = emitX64ProofVcs(hexBytes(bcastOneMaskHex), specZeroBuf, null, false, true);
  assert.equal(vcBcastOne.ok, true);
  for (const vc of vcBcastOne.vcs) assertValidSmt2(vc.smt2, vc.name);

  // 2b. --smt-only per-dword fault suppression for partially masked `vbroadcasti32x4` on a 4-byte buffer:
  // `mov eax, 0x1111; kmovq k1, rax; vbroadcasti32x4 zmm0{k1}{z}, [rdi]; vzeroupper; xor eax, eax; ret` -> PROVES!
  // `mov eax, 0x0002; kmovq k1, rax; vbroadcasti32x4 zmm0{k1}{z}, [rdi]; vzeroupper; xor eax, eax; ret` -> REFUTED!
  const bcastPartialOkHex = "b8 11 11 00 00 c4 e1 fb 92 c8 62 f2 7d c9 5a 07 c5 f8 77 31 c0 c3";
  const bcastPartialOobHex = "b8 02 00 00 00 c4 e1 fb 92 c8 62 f2 7d c9 5a 07 c5 f8 77 31 c0 c3";
  const { spec: spec4 } = makeContractAndSpec(
    "test/bcast_partial4",
    [ptrParam("rdi", "buf", "read", 4)],
    [u64Param("rax", "out")],
    [],
    [{ op: "eq", a: { op: "result", name: "out" }, b: { op: "lit", sort: "u64", v: 0 } }],
  );
  const vcBcastPartialOk = emitX64ProofVcs(hexBytes(bcastPartialOkHex), spec4, null, false, true);
  assert.equal(vcBcastPartialOk.ok, true, vcBcastPartialOk.ok ? "" : vcBcastPartialOk.message);
  for (const vc of vcBcastPartialOk.vcs) assertValidSmt2(vc.smt2, vc.name);
  const vcBcastPartialOob = emitX64ProofVcs(hexBytes(bcastPartialOobHex), spec4, null, false, true);
  assert.equal(vcBcastPartialOob.ok, true);
  for (const vc of vcBcastPartialOob.vcs) assertValidSmt2(vc.smt2, vc.name);

  // 2. --smt-only VC emission + syntax check + live Z3 proof of masked tail load on a 16-byte buffer
  const tailOkHex = "b8 ff ff 00 00 c4 e1 fb 92 c8 62 f1 7f c9 6f 07 c5 f8 77 31 c0 c3";
  const tailOobHex = "b8 ff ff 01 00 c4 e1 fb 92 c8 62 f1 7f c9 6f 07 c5 f8 77 31 c0 c3";
  const { spec: spec16 } = makeContractAndSpec(
    "test/tail16",
    [ptrParam("rdi", "buf", "read", 16)],
    [u64Param("rax", "out")],
    [],
    [{ op: "eq", a: { op: "result", name: "out" }, b: { op: "lit", sort: "u64", v: 0 } }],
  );
  const vcOk = emitX64ProofVcs(hexBytes(tailOkHex), spec16, null, false, true);
  assert.equal(vcOk.ok, true, vcOk.ok ? "" : vcOk.message);
  for (const vc of vcOk.vcs) assertValidSmt2(vc.smt2, vc.name);
  const vcOob = emitX64ProofVcs(hexBytes(tailOobHex), spec16, null, false, true);
  assert.equal(vcOob.ok, true);
  for (const vc of vcOob.vcs) assertValidSmt2(vc.smt2, vc.name);

  // 3. --smt-only alignment check on vmovdqa64
  const alignCode = hexBytes("62 f1 fd 48 6f 07 c5 f8 77 31 c0 c3");
  const { spec: specUnal } = makeContractAndSpec(
    "test/vmovdqa64_unal",
    [ptrParam("rdi", "buf", "read", 64)],
    [u64Param("rax", "out")],
    [],
    [{ op: "eq", a: { op: "result", name: "out" }, b: { op: "lit", sort: "u64", v: 0 } }],
  );
  const vcUnal = emitX64ProofVcs(alignCode, specUnal, null, false, true);
  assert.equal(vcUnal.ok, true);
  for (const vc of vcUnal.vcs) assertValidSmt2(vc.smt2, vc.name);
  const specAlParsed = parseAndValidateSpec(
    JSON.stringify({
      schema: "zerolang-spec-v1",
      params: [
        { name: "buf", kind: "ptr", elem: "u8", access: "read", span_param: "len", nullable: false },
        { name: "len", kind: "int", sort: "u64" },
      ],
      returns: [{ name: "out", sort: "u64" }],
      requires: [
        { op: "uge", a: { op: "param", name: "len" }, b: { op: "lit", sort: "u64", v: 64 } },
        {
          op: "eq",
          a: { op: "bitand", a: { op: "param", name: "buf" }, b: { op: "lit", sort: "u64", v: 63 } },
          b: { op: "lit", sort: "u64", v: 0 },
        },
      ],
      ensures: [{ op: "eq", a: { op: "result", name: "out" }, b: { op: "lit", sort: "u64", v: 0 } }],
    }),
    null,
  );
  assert.equal(specAlParsed.ok, true, specAlParsed.ok ? "" : specAlParsed.message);
  const hintsAlParsed = parseProofHints(
    JSON.stringify({
      schema: "zerolang-proof-hints-v1",
      target: "linux-x86_64",
      reg_bindings: { buf: "rdi", len: "rsi" },
      ret_bindings: { out: "rax" },
    }),
    (specAlParsed as { ok: true; spec: RoutineSpec }).spec,
  );
  assert.equal(hintsAlParsed.ok, true, hintsAlParsed.ok ? "" : hintsAlParsed.message);
  const vcAl = emitX64ProofVcs(
    alignCode,
    (specAlParsed as { ok: true; spec: RoutineSpec }).spec,
    (hintsAlParsed as { ok: true; hints: ProofHints }).hints,
    false,
    true,
  );
  assert.equal(vcAl.ok, true);
  for (const vc of vcAl.vcs) assertValidSmt2(vc.smt2, vc.name);

  if (HAS_Z3) {
    for (const vc of vcBcastZero.vcs) {
      if (vc.kind === "proof") assert.equal(z3Status(vc.smt2), "unsat", `bcast zero-mask VC ${vc.name} failed`);
    }
    assert.equal(
      vcBcastOne.vcs.some((vc) => vc.kind === "proof" && z3Status(vc.smt2) === "sat"),
      true,
      "masked memory broadcast with k1=1 on 0-byte buffer must be refuted by Z3",
    );
    for (const vc of vcBcastPartialOk.vcs) {
      if (vc.kind === "proof") assert.equal(z3Status(vc.smt2), "unsat", `bcast partial k1=0x1111 VC ${vc.name} failed`);
    }
    assert.equal(
      vcBcastPartialOob.vcs.some((vc) => vc.kind === "proof" && z3Status(vc.smt2) === "sat"),
      true,
      "vbroadcasti32x4 with k1=0x0002 on 4-byte buffer must be refuted by Z3",
    );
    for (const vc of vcOk.vcs) {
      if (vc.kind === "proof") assert.equal(z3Status(vc.smt2), "unsat", `VC ${vc.name} failed`);
    }
    assert.equal(
      vcOob.vcs.some((vc) => vc.kind === "proof" && z3Status(vc.smt2) === "sat"),
      true,
      "17-byte masked load on 16-byte buffer must be refuted by Z3",
    );
    assert.equal(
      vcUnal.vcs.some((vc) => vc.kind === "proof" && z3Status(vc.smt2) === "sat"),
      true,
      "misaligned vmovdqa64 must be refuted under --smt-only",
    );
    for (const vc of vcAl.vcs) {
      if (vc.kind === "proof") assert.equal(z3Status(vc.smt2), "unsat", `aligned VC ${vc.name} failed`);
    }
  }
});

test("AVX-512 64-byte memeq64, memchr64_mask, masked-tail popcnt, and nibble-LUT kernels emit valid VCs, infer zerolang-avx512-v1, and prove live on Z3", () => {
  const tmp = mkdtempSync(join(tmpdir(), "zl-prove-avx512-"));
  try {
    // 1. 64-byte AVX-512 memeq64 (auto-infers zerolang-avx512-v1!)
    const memeq64Hex = "62 f1 fe 48 6f 07 62 f1 fe 48 6f 0e 62 f1 7d 48 74 c9 c4 e1 f8 98 c9 0f 92 c0 0f b6 c0 c5 f8 77 c3";
    const { contractText: eqContract, specText: eqSpec } = makeContractAndSpec(
      "test/avx512_memeq64",
      [ptrParam("rdi", "a", "read", 64), ptrParam("rsi", "b", "read", 64)],
      [u64Param("rax", "out")],
      [],
      [
        { op: "mem_unchanged_all" },
        {
          op: "ite",
          cond: {
            op: "forall_u64",
            var: "j",
            lo: { op: "lit", sort: "u64", v: 0 },
            hi: { op: "lit", sort: "u64", v: 64 },
            body: {
              op: "eq",
              a: { op: "load_u8", mem: "pre", ptr: "a", off: { op: "var", name: "j" } },
              b: { op: "load_u8", mem: "pre", ptr: "b", off: { op: "var", name: "j" } },
            },
          },
          then: { op: "eq", a: { op: "result", name: "out" }, b: { op: "lit", sort: "u64", v: 1 } },
          else: { op: "eq", a: { op: "result", name: "out" }, b: { op: "lit", sort: "u64", v: 0 } },
        },
      ],
    );
    const hexPath = join(tmp, "memeq64.hex");
    const contractPath = join(tmp, "memeq64.contract.json");
    const specPath = join(tmp, "memeq64.spec.json");
    writeFileSync(hexPath, memeq64Hex + "\n");
    writeFileSync(contractPath, eqContract);
    writeFileSync(specPath, eqSpec);

    const emitted = runZero([
      "--experimental=prove", "prove", "--target", "linux-x86_64",
      "--hex", hexPath, "--contract", contractPath, "--spec", specPath,
      "--solver", "none",
    ]);
    assert.equal(emitted.status, 1, emitted.stdout + emitted.stderr);
    const emJson = JSON.parse(emitted.stdout) as { ok: boolean; verdict: string; code: string; profile: string };
    assert.equal(emJson.ok, false);
    assert.equal(emJson.verdict, "UNPROVED");
    assert.equal(emJson.code, "prove-no-solver");
    assert.equal(emJson.profile, "zerolang-avx512-v1");

    // 2. 64-byte AVX-512 memchr64_mask (vpbroadcastb zmm0, esi; vmovdqu8 zmm1, [rdi]; vpcmpeqb k1, zmm1, zmm0; kmovq rax, k1; vzeroupper; ret)
    const memchr64Hex = "62 f2 7d 48 7a c6 62 f1 7f 48 6f 0f 62 f1 75 48 74 c8 c4 e1 fb 93 c1 c5 f8 77 c3";
    const { contractText: mcContract, specText: mcSpec } = makeContractAndSpec(
      "test/avx512_memchr64",
      [ptrParam("rdi", "buf", "read", 64), u64Param("rsi", "needle", 8)],
      [u64Param("rax", "out")],
      [],
      [
        { op: "mem_unchanged_all" },
        {
          op: "ite",
          cond: {
            op: "forall_u64",
            var: "j",
            lo: { op: "lit", sort: "u64", v: 0 },
            hi: { op: "lit", sort: "u64", v: 64 },
            body: {
              op: "not",
              x: {
                op: "eq",
                a: { op: "load_u8", mem: "pre", ptr: "buf", off: { op: "var", name: "j" } },
                b: { op: "param", name: "needle" },
              },
            },
          },
          then: { op: "eq", a: { op: "result", name: "out" }, b: { op: "lit", sort: "u64", v: 0 } },
          else: { op: "not", x: { op: "eq", a: { op: "result", name: "out" }, b: { op: "lit", sort: "u64", v: 0 } } },
        },
      ],
    );
    const mcHexPath = join(tmp, "memchr64.hex");
    const mcContractPath = join(tmp, "memchr64.contract.json");
    const mcSpecPath = join(tmp, "memchr64.spec.json");
    writeFileSync(mcHexPath, memchr64Hex + "\n");
    writeFileSync(mcContractPath, mcContract);
    writeFileSync(mcSpecPath, mcSpec);

    const mcEmit = runZero([
      "--experimental=prove", "prove", "--target", "linux-x86_64",
      "--hex", mcHexPath, "--contract", mcContractPath, "--spec", mcSpecPath,
      "--solver", "none",
    ]);
    assert.equal(mcEmit.status, 1, mcEmit.stdout + mcEmit.stderr);
    assert.equal((JSON.parse(mcEmit.stdout) as { verdict: string }).verdict, "UNPROVED");

    // 3. Masked-tail AVX-512 count_needle_16 ({k1}{z} masked load, vpcmpeqb k2{k1}, kmovq, popcnt)
    const tailCountHex =
      "b8 ff ff 00 00 c4 e1 fb 92 c8 62 f2 7d 48 7a c6 62 f1 7f c9 6f 0f 62 f1 75 49 74 d0 c4 e1 fb 93 ca f3 48 0f b8 c1 c5 f8 77 c3";
    const { contractText: tcContract, specText: tcSpec } = makeContractAndSpec(
      "test/avx512_tail_count",
      [ptrParam("rdi", "buf", "read", 64), u64Param("rsi", "needle", 8)],
      [u64Param("rax", "out")],
      [],
      [{ op: "ule", a: { op: "result", name: "out" }, b: { op: "lit", sort: "u64", v: 16 } }],
    );
    const tcHexPath = join(tmp, "tail_count.hex");
    const tcContractPath = join(tmp, "tail_count.contract.json");
    const tcSpecPath = join(tmp, "tail_count.spec.json");
    writeFileSync(tcHexPath, tailCountHex + "\n");
    writeFileSync(tcContractPath, tcContract);
    writeFileSync(tcSpecPath, tcSpec);
    const tcEmit = runZero([
      "--experimental=prove", "prove", "--target", "linux-x86_64",
      "--hex", tcHexPath, "--contract", tcContractPath, "--spec", tcSpecPath,
      "--solver", "none",
    ]);
    assert.equal(tcEmit.status, 1, tcEmit.stdout + tcEmit.stderr);
    assert.equal((JSON.parse(tcEmit.stdout) as { verdict: string }).verdict, "UNPROVED");

    // 4. 0grep-style AVX-512 nibble-LUT / case-fold primitive pipeline:
    // vmovdqu8, vpxord, vpsrlw, vpminub, vpandd, vpord, vpshufb, vpcmpeqb, korq, kortestq, kmovq
    const lutHex = [
      "62 f1 7f 48 6f 07", // vmovdqu8 zmm0, [rdi]
      "62 f1 7d 48 ef c8", // vpxord zmm1, zmm0, zmm0
      "62 f1 7d 48 71 d0 04", // vpsrlw zmm0, zmm0, 4
      "62 f1 7d 48 da c0", // vpminub zmm0, zmm0, zmm0
      "62 f1 7d 48 db c0", // vpandd zmm0, zmm0, zmm0
      "62 f1 7d 48 eb c0", // vpord zmm0, zmm0, zmm0
      "62 f2 7d 48 00 c0", // vpshufb zmm0, zmm0, zmm0
      "62 f1 7d 48 74 c8", // vpcmpeqb k1, zmm0, zmm0
      "c4 e1 f4 45 c9", // korq k1, k1, k1
      "c4 e1 f8 98 c9", // kortestq k1, k1
      "c4 e1 fb 93 c1", // kmovq rax, k1
      "c5 f8 77", // vzeroupper
      "c3",
    ].join(" ");
    const { contractText: lutContract, specText: lutSpec } = makeContractAndSpec(
      "test/avx512_lut_pipeline",
      [ptrParam("rdi", "buf", "read", 64)],
      [u64Param("rax", "out")],
      [],
      [{ op: "eq", a: { op: "result", name: "out" }, b: { op: "bitnot", x: { op: "lit", sort: "u64", v: 0 } } }],
    );
    const lutHexPath = join(tmp, "lut.hex");
    const lutContractPath = join(tmp, "lut.contract.json");
    const lutSpecPath = join(tmp, "lut.spec.json");
    writeFileSync(lutHexPath, lutHex + "\n");
    writeFileSync(lutContractPath, lutContract);
    writeFileSync(lutSpecPath, lutSpec);
    const lutEmit = runZero([
      "--experimental=prove", "prove", "--target", "linux-x86_64",
      "--hex", lutHexPath, "--contract", lutContractPath, "--spec", lutSpecPath,
      "--solver", "none",
    ]);
    assert.equal(lutEmit.status, 1, lutEmit.stdout + lutEmit.stderr);
    assert.equal((JSON.parse(lutEmit.stdout) as { verdict: string }).verdict, "UNPROVED");

    if (HAS_Z3) {
      const proveOk = runZero([
        "--experimental=prove", "prove", "--target", "linux-x86_64",
        "--hex", hexPath, "--contract", contractPath, "--spec", specPath,
        "--solver", "z3", "--timeout-ms", "30000",
      ]);
      assert.equal(proveOk.status, 0, proveOk.stdout + proveOk.stderr);
      assert.equal((JSON.parse(proveOk.stdout) as { verdict: string }).verdict, "PROVED");

      const badSpecPath = join(tmp, "memeq64.bad.spec.json");
      writeFileSync(
        badSpecPath,
        JSON.stringify({
          schema: "zerolang-spec-v1",
          requires: [],
          ensures: [{ op: "eq", a: { op: "result", name: "out" }, b: { op: "lit", sort: "u64", v: 0 } }],
        }),
      );
      const proveBad = runZero([
        "--experimental=prove", "prove", "--target", "linux-x86_64",
        "--hex", hexPath, "--contract", contractPath, "--spec", badSpecPath,
        "--solver", "z3", "--timeout-ms", "30000",
      ]);
      assert.notEqual(proveBad.status, 0);
      assert.equal((JSON.parse(proveBad.stdout) as { verdict: string }).verdict, "REFUTED");

      const mcRes = runZero([
        "--experimental=prove", "prove", "--target", "linux-x86_64",
        "--hex", mcHexPath, "--contract", mcContractPath, "--spec", mcSpecPath,
        "--solver", "z3", "--timeout-ms", "30000",
      ]);
      assert.equal(mcRes.status, 0, mcRes.stdout + mcRes.stderr);
      assert.equal((JSON.parse(mcRes.stdout) as { verdict: string }).verdict, "PROVED");

      const tcRes = runZero([
        "--experimental=prove", "prove", "--target", "linux-x86_64",
        "--hex", tcHexPath, "--contract", tcContractPath, "--spec", tcSpecPath,
        "--solver", "z3", "--timeout-ms", "30000",
      ]);
      assert.equal(tcRes.status, 0, tcRes.stdout + tcRes.stderr);
      assert.equal((JSON.parse(tcRes.stdout) as { verdict: string }).verdict, "PROVED");

      const lutRes = runZero([
        "--experimental=prove", "prove", "--target", "linux-x86_64",
        "--hex", lutHexPath, "--contract", lutContractPath, "--spec", lutSpecPath,
        "--solver", "z3", "--timeout-ms", "30000",
      ]);
      assert.equal(lutRes.status, 0, lutRes.stdout + lutRes.stderr);
      assert.equal((JSON.parse(lutRes.stdout) as { verdict: string }).verdict, "PROVED");
    }
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test("side-channel CT rules refuse secret opmasks on masked memory ops and secret vpsllvd counts while allowing public masks and reg-reg masked ops", () => {
  function runCt(
    bytesHex: string,
    secretVal: boolean,
    model: "x86_64-doitm-v1" | "x86_64-no-mul-v1" = "x86_64-doitm-v1",
  ) {
    const { contractText, contract } = makeContractJson(
      "test/avx512_ct",
      [ptrParam("rdi", "ptr", "readwrite", 64), u64Param("rsi", "val"), u64Param("rdx", "other")],
      [u64Param("rax", "out")],
      "mem_write",
    );
    const specRes = parseAndValidateSpec(
      JSON.stringify({
        schema: "zerolang-spec-v1",
        requires: [],
        ensures: [{ op: "eq", a: { op: "result", name: "out" }, b: { op: "result", name: "out" } }],
        secrets: {
          params: secretVal ? [{ name: "val", scope: "value" }] : [{ name: "other", scope: "value" }],
          returns: [{ name: "out", classification: "declassified", reason: "test" }],
          erase: {},
        },
      }),
      contractText,
    );
    assert.equal(specRes.ok, true, specRes.ok ? "" : specRes.message);
    const spec: RoutineSpec = (specRes as { ok: true; spec: RoutineSpec }).spec;
    const leaf = verifyLeafWithStates(hexBytes(bytesHex), AVX512_PROFILE, null, contract);
    if (!leaf.ok) throw new Error(leaf.result.message);
    return verifySideChannelX64(leaf.insns, leaf.states, spec, contract, null, AVX512_PROFILE, model);
  }

  // 1. Secret k1 on masked load `vmovdqu8 zmm0{k1}{z}, [rdi]` MUST be refused (`ct-secret-mem-addr`)
  const secLoad = runCt("c4 e1 fb 92 ce 62 f1 7f c9 6f 07 c5 f8 77 31 c0 c3", true);
  assert.equal(secLoad.ok, false);
  if (!secLoad.ok) assert.equal(secLoad.code, "ct-secret-mem-addr");

  // 2. Secret k1 on masked store `vmovdqu8 [rdi]{k1}, zmm0` MUST be refused (`ct-secret-mem-addr`)
  const secStore = runCt("c4 e1 fb 92 ce 62 f1 7d 48 ef c0 62 f1 7f 49 7f 07 c5 f8 77 31 c0 c3", true);
  assert.equal(secStore.ok, false);
  if (!secStore.ok) assert.equal(secStore.code, "ct-secret-mem-addr");

  // 3. Public k1 on masked load `vmovdqu8 zmm0{k1}{z}, [rdi]` MUST be allowed (scrub secret rdx before ret)
  const pubLoadRes = runCt("c4 e1 fb 92 ce 62 f1 7f c9 6f 07 c5 f8 77 31 d2 83 c2 00 31 c0 c3", false);
  assert.equal(pubLoadRes.ok, true, pubLoadRes.ok ? "" : pubLoadRes.message);

  // 4. Secret k1 on register-to-register `vpxord zmm0{k1}{z}, zmm0, zmm0` MUST be allowed (scrub secret rsi/zmm0/k1/flags before ret)
  const regRegHex =
    "c4 e1 fb 92 ce 62 f1 7d 48 ef c0 62 f1 7d c9 ef c0 c5 f4 47 c9 62 f1 7d 48 ef c0 c5 f8 77 31 f6 83 c6 00 31 c0 c3";
  const regRegRes = runCt(regRegHex, true);
  assert.equal(regRegRes.ok, true, regRegRes.ok ? "" : regRegRes.message);

  // 5. Secret `vpsllvd` shift count MUST be refused under x86_64-no-mul-v1, while immediate `vpsrlw` MUST be allowed
  const varShiftHex =
    "62 f2 7d 48 7c c6 62 f1 7d 48 ef c9 62 f2 75 48 47 c0 62 f1 7d 48 ef c0 c5 f8 77 31 f6 83 c6 00 31 c0 c3";
  const secVarShift = runCt(varShiftHex, true, "x86_64-no-mul-v1");
  assert.equal(secVarShift.ok, false);
  if (!secVarShift.ok) assert.equal(secVarShift.code, "ct-secret-var-latency");

  const immShiftHex =
    "62 f2 7d 48 7c c6 62 f1 7d 48 71 d0 04 62 f1 7d 48 ef c0 c5 f8 77 31 f6 83 c6 00 31 c0 c3";
  const immRes = runCt(immShiftHex, true);
  assert.equal(immRes.ok, true, immRes.ok ? "" : immRes.message);
});

test("elf64-pie-avx512 and elf64-pie-avx512-cet templates create, verify-elf, and execute on real Linux AVX-512 Xeon hardware", () => {
  const canRunAvx512 = hostSupportsAvx512();
  const tmp = mkdtempSync(join(tmpdir(), "zl-avx512-tpl-"));
  try {
    for (const tpl of ["elf64-pie-avx512", "elf64-pie-avx512-cet"]) {
      const dir = join(tmp, tpl);
      const created = runZero(["new", dir, "--template", tpl, "--json"]);
      assert.equal(created.status, 0, `${tpl} create failed: ${created.stdout}${created.stderr}`);
      const verified = runZero(["verify-elf", "--elf", join(dir, "app"), "--project", dir, "--json"]);
      assert.equal(verified.status, 0, `${tpl} verify-elf failed: ${verified.stdout}${verified.stderr}`);
      const vRec = JSON.parse(verified.stdout) as { ok: boolean; elf: { hardening: { guard_gaps: boolean } } };
      assert.equal(vRec.ok, true);
      assert.equal(vRec.elf.hardening.guard_gaps, tpl === "elf64-pie-avx512-cet");
      if (process.platform === "linux" && process.arch === "x64") {
        const binPath = join(dir, "app");
        chmodSync(binPath, 0o755);
        const runRes = spawnSync(binPath, [], { input: "hello", encoding: "utf8" });
        if (canRunAvx512) {
          assert.equal(runRes.status, 0, `${tpl} exec failed: status=${String(runRes.status)} signal=${String(runRes.signal)}`);
          assert.equal(runRes.stdout.trim(), "5");
        } else {
          // On a non-AVX-512 host, the pinned CPUID/XGETBV(0xe6) startup gate must exit 126 cleanly (never SIGILL).
          assert.equal(runRes.status, 126, `${tpl} gate must exit 126 on non-AVX-512 host`);
          assert.equal(runRes.signal, null);
        }
      }
    }
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test("AVX-512 fuzz gate: >= 500 seeded AVX-512 / kmask / bzhi candidates agree across real Xeon CPU, IR evaluator, dual decoders, and shadow verifier", () => {
  const canRunAvx512 = hostSupportsAvx512();
  const rng = makeSeededRng(0x512f0021);
  const pool = MODELED_AVX512_SAMPLES;
  const casesPerSample = Math.ceil(512 / pool.length); // 6 * 86 = 516 >= 500 candidates!

  for (const sample of pool) {
    const bytes = hexBytes(sample.hex);
    const dec = decodeLeaf(bytes);
    assert.equal(dec.ok, true, `fuzz (${sample.label}) decode`);
    const xc = crossCheck(bytes, dec.insns);
    assert.equal(xc.ok, true, `fuzz (${sample.label}) cross-check`);
    const shadow = verifyLeafShadow(sample.label, [...bytes, 0xc3], AVX512_PROFILE);
    assert.equal(shadow.diff, null, `fuzz (${sample.label}) shadow diff`);
    const lifted = liftAndCheckX64(dec.insns);
    assert.equal(lifted.ok, true);
    const li = lifted.lifted[0]!;

    const batch: Avx512CpuInputCase[] = [];
    for (let c = 0; c < casesPerSample; c++) {
      const regs: U64Word[] = Array.from({ length: 16 }, () => ({ lo: rng(), hi: rng() }));
      regs[4] = { lo: CPU_SCRATCH_BASE_LO + 128, hi: 0 };
      regs[7] = { lo: CPU_SCRATCH_BASE_LO, hi: 0 };
      const zmm = new Uint32Array(512);
      for (let w = 0; w < 512; w++) zmm[w] = rng();
      const k: U64Word[] = Array.from({ length: 8 }, () => ({ lo: rng(), hi: rng() }));
      const mem = new Uint8Array(128);
      for (let i = 0; i < 128; i++) mem[i] = rng() & 0xff;
      batch.push({ regs, zmm, k, flags: defaultFlags(), mem });
    }
    const cpuOuts = canRunAvx512 ? runAvx512BatchOnRealCpu(sample.hex, batch) : null;
    for (let c = 0; c < batch.length; c++) {
      const irOut = evalX64Ir(li, makeConcreteFromCase(batch[c]!, CPU_SCRATCH_BASE_LO));
      assert.equal(irOut.ok, true, `fuzz (${sample.label}#${c}) eval`);
      if (cpuOuts !== null) {
        const cpuOut = cpuOuts[c]!;
        for (let r = 0; r < 16; r++) assert.deepEqual(irOut.state.regs[r], cpuOut.regs[r], `fuzz ${sample.label}#${c} GPR`);
        for (let i = 0; i < 8; i++) assert.deepEqual(irOut.state.k![i], cpuOut.k[i], `fuzz ${sample.label}#${c} k${i}`);
        for (let w = 0; w < 512; w++) assert.equal(irOut.state.zmm![w], cpuOut.zmm[w], `fuzz ${sample.label}#${c} zmm`);
        assert.deepEqual(irOut.state.mem, cpuOut.mem, `fuzz ${sample.label}#${c} mem`);
      }
    }
  }
});

test("read-only lens knows every modeled AVX-512 and kmask mnemonic", () => {
  const mnemonics = [
    "kmovb", "kmovw", "kmovd", "kmovq", "kortestb", "kortestw", "kortestd", "kortestq",
    "korq", "kandq", "kandnq", "kxorq", "kxnorq", "knotq",
    "kshiftlb", "kshiftlw", "kshiftld", "kshiftlq", "kshiftrb", "kshiftrw", "kshiftrd", "kshiftrq",
    "vmovdqu8", "vmovdqu32", "vmovdqu64", "vmovdqa64", "vpmovzxwd",
    "vpandd", "vpandq", "vpandnd", "vpandnq", "vpord", "vporq", "vpxord", "vpxorq",
    "vpaddb", "vpaddq", "vpsubb", "vpminub", "vpmaxub", "vpmulld", "vpshufb",
    "vpsrlw", "vpsrld", "vpslld", "vpsrldq", "vpsllvd",
    "vpbroadcastb", "vpbroadcastd", "vpbroadcastq", "vbroadcasti32x4",
    "vpcmpeqb", "vpcmpgtb", "vpcmpb", "vpcmpub", "vptestmb", "vptestnmb", "vptestmd", "vptestmq", "vpmovb2m",
    "bzhi",
  ];
  for (const m of mnemonics) {
    assert.equal(isMnemonicForArch(X86_64_ARCH, m), true, `missing lens mnemonic: ${m}`);
  }
});
