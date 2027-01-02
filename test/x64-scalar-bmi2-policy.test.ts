/**
 * Positive and negative tests for mapped x86-64 scalar and BMI2 forms:
 * - BMI2 (`vex:shrx:*`, `vex:sarx:*`, `vex:mulx:*`, `vex:rorx:*`) under `zerolang-avx2-v1`+ (`x86-64-v3`)
 * - Double shifts (`base:shld:*`, `base:shrd:*`), accumulator sign-extension (`base:cbw:none`,
 *   `base:cwde:none`, `base:cdqe:none`), `base:cmc:none`, and non-locked `base:xadd:*` /
 *   `base:cmpxchg:*` under `zerolang-func-v3`+ (`x86-64-v1`)
 * - Flag-preservation (`shrx`/`sarx`/`mulx`/`rorx`), 32-bit `cmpxchg` upper-half soundness,
 *   `mulx` dual-destination side-channel taint propagation, dead `decodePopcnt` removal, and
 *   `vpermq` class deduplication.
 *
 * Every byte sequence is hand-authored.
 */
import assert from "node:assert/strict";
import { test } from "node:test";

import { parseJson } from "../src/catalog/json.ts";
import { validateContract, type RoutineContract } from "../src/catalog/schema.ts";
import { parseAndValidateSpec, verifySideChannelX64 } from "../src/experimental/prove/index.ts";
import { classifyOracleX64Mnemonic, crossCheck } from "../src/verify/cross-check.ts";
import { decodeLeaf } from "../src/verify/decode-x64.ts";
import { verifyLeaf, verifyLeafWithStates } from "../src/verify/index.ts";
import {
  isX64FormCtEligible,
  lookupX64FormPolicy,
  maxRequiredCpuLevel,
} from "../src/verify/isa-policy.ts";
import {
  AVX2_PROFILE,
  AVX2_V2_PROFILE,
  FUNC_V2_PROFILE,
  FUNC_V3_PROFILE,
  LEAF_PROFILE,
  SIMD_PROFILE,
  SIMD_V2_PROFILE,
  SSE4_PROFILE,
  STREAM_PROFILE,
  profileById,
} from "../src/verify/isa-profile.ts";
import { decodeWithOracle } from "../src/verify/oracle-x64.ts";
import { verifyLeafIr } from "../src/verify/shadow-ir.ts";

function hexBytes(hex: string): number[] {
  return hex
    .trim()
    .split(/\s+/)
    .map((h) => Number.parseInt(h, 16));
}

function makeBufContract(opts: {
  readonly access: "read" | "write" | "readwrite";
  readonly align: 1 | 2 | 4 | 8 | 16;
  readonly spanBytes: number;
  readonly isaProfile: string;
}): RoutineContract {
  return {
    schema: "zerolang-contract-v1",
    id: "test/x64_scalar_bmi2",
    version: "0.0.0",
    target: "linux-x86_64",
    isa_profile: opts.isaProfile,
    verification_mode: "self_verified",
    code_sha256: "sha256:" + "0".repeat(64),
    code_bytes: 32,
    rodata: null,
    allowed_entry_offsets: [0],
    abi: {
      params: [
        {
          reg: "rdi",
          name: "buf",
          kind: "ptr",
          access: opts.access,
          regions: opts.access === "read" ? ["buf"] : ["arena"],
          span_bytes: { op: "const", value: opts.spanBytes },
          align: opts.align,
          nullable: false,
        },
      ],
      returns: [],
      clobbers: ["rax", "rcx", "rdx", "rsi", "r8", "r9", "flags"],
      preserves: ["rbx", "rbp", "r12", "r13", "r14", "r15"],
      stack_bytes: 64,
      stack_align: 16,
    },
    memory: {
      side_effect_class: opts.access === "read" ? "pure" : "mem_write",
      disjoint_pairs: [],
      writes_only_declared_params: true,
    },
    termination: {
      kind: "straight_line",
      max_iterations: null,
    },
  };
}

test("BMI2 scalar forms (shrx, sarx, mulx, rorx): policy, dual-decoder agreement, flag-free transfer, and IR parity", () => {
  const ro8 = makeBufContract({ access: "read", align: 1, spanBytes: 8, isaProfile: "zerolang-avx2-v1" });
  const cases: readonly { label: string; hex: string; formKey: string; contract: RoutineContract | null }[] = [
    { label: "shrx r64, r64, r64", hex: "c4 e2 f3 f7 c7 c3", formKey: "vex:shrx:reg", contract: null },
    { label: "shrx r32, r32, r32", hex: "c4 e2 73 f7 c7 c3", formKey: "vex:shrx:reg", contract: null },
    { label: "shrx r64, [rdi], r64", hex: "c4 e2 f3 f7 07 c3", formKey: "vex:shrx:mem", contract: ro8 },
    { label: "sarx r64, r64, r64", hex: "c4 e2 f2 f7 c7 c3", formKey: "vex:sarx:reg", contract: null },
    { label: "sarx r32, r32, r32", hex: "c4 e2 72 f7 c7 c3", formKey: "vex:sarx:reg", contract: null },
    { label: "sarx r64, [rdi], r64", hex: "c4 e2 f2 f7 07 c3", formKey: "vex:sarx:mem", contract: ro8 },
    { label: "mulx r64, r64, r64", hex: "c4 e2 f3 f6 c6 c3", formKey: "vex:mulx:reg", contract: null },
    { label: "mulx r32, r32, r32", hex: "c4 e2 73 f6 c6 c3", formKey: "vex:mulx:reg", contract: null },
    { label: "mulx r64, r64, [rdi]", hex: "c4 e2 f3 f6 07 c3", formKey: "vex:mulx:mem", contract: ro8 },
    { label: "rorx r64, r64, imm8", hex: "c4 e3 fb f0 c7 07 c3", formKey: "vex:rorx:reg", contract: null },
    { label: "rorx r32, r32, imm8", hex: "c4 e3 7b f0 c7 07 c3", formKey: "vex:rorx:reg", contract: null },
    { label: "rorx r64, [rdi], imm8", hex: "c4 e3 fb f0 07 0d c3", formKey: "vex:rorx:mem", contract: ro8 },
  ];

  for (const tc of cases) {
    const bytes = hexBytes(tc.hex);
    const dec = decodeLeaf(bytes);
    assert.equal(dec.ok, true, `${tc.label}: decodeLeaf failed`);
    if (!dec.ok) continue;

    const insn = dec.insns[0]!;
    assert.equal(insn.formKey, tc.formKey, `${tc.label}: formKey`);
    assert.equal(insn.flagEffect, "none", `${tc.label}: BMI2 form must be flag-free`);

    const cc = crossCheck(bytes, dec.insns);
    assert.equal(cc.ok, true, `${tc.label}: crossCheck failed: ${cc.ok ? "" : JSON.stringify(cc.disagreements)}`);

    const policy = lookupX64FormPolicy(insn);
    assert.notEqual(policy, null, `${tc.label}: policy present`);
    assert.equal(policy?.verifyProfileMin, "zerolang-avx2-v1", `${tc.label}: verifyProfileMin`);
    assert.equal(policy?.requiredCpuLevel, "x86-64-v3", `${tc.label}: requiredCpuLevel`);
    assert.equal(policy?.proveExact, false, `${tc.label}: proveExact`);
    assert.equal(policy?.ctEligible, true, `${tc.label}: ctEligible`);
    assert.equal(maxRequiredCpuLevel(dec.insns, "linux-x86_64"), "x86-64-v3");

    // Accepted in avx2-v1 and avx2-v2 (both main and IR verifiers).
    const rV1 = verifyLeaf(bytes, AVX2_PROFILE, null, tc.contract);
    assert.equal(rV1.ok, true, `${tc.label} (avx2-v1): ${rV1.ok ? "" : rV1.message}`);
    const rIr = verifyLeafIr(bytes, AVX2_PROFILE, null, tc.contract);
    assert.equal(rIr.ok, true, `${tc.label} (avx2-v1 IR): ${rIr.ok ? "" : rIr.message}`);
    const rV2 = verifyLeaf(bytes, AVX2_V2_PROFILE, null, tc.contract);
    assert.equal(rV2.ok, true, `${tc.label} (avx2-v2): ${rV2.ok ? "" : rV2.message}`);

    // Refused in all lower profiles.
    for (const lower of [LEAF_PROFILE, FUNC_V2_PROFILE, FUNC_V3_PROFILE, SIMD_PROFILE, SSE4_PROFILE]) {
      const rLow = verifyLeaf(bytes, lower, null, tc.contract);
      assert.equal(rLow.ok, false, `${tc.label} must be refused in ${lower.id}`);
      if (!rLow.ok) assert.equal(rLow.code, "opcode-not-allowed");
    }
  }

  // Flag preservation across BMI2 shifts:
  //   cmp rsi, 8; jb +11 (done); shrx rax, rdx, rcx; mov al, [rdi]; ret; done: xor eax, eax; ret
  // `jb` consumes `cmp rsi, 8` after `shrx` proves flags were NOT clobbered!
  //   00: 48 83 fe 08       cmp rsi, 8
  //   04: c4 e2 f3 f7 c2    shrx rax, rdx, rcx
  //   09: 72 04             jb +4 (-> 0f)
  //   0b: 0f b6 07          movzx eax, byte ptr [rdi]
  //   0e: c3                ret
  //   0f: 31 c0             xor eax, eax
  //   11: c3                ret
  const flagPreserved = hexBytes("48 83 fe 08 c4 e2 f3 f7 c2 72 04 0f b6 07 c3 31 c0 c3");
  const fpRes = verifyLeaf(flagPreserved, AVX2_PROFILE);
  assert.equal(fpRes.ok, true, fpRes.ok ? "" : `${fpRes.code}: ${fpRes.message}`);
  const fpIr = verifyLeafIr(flagPreserved, AVX2_PROFILE);
  assert.equal(fpIr.ok, true, fpIr.ok ? "" : `${fpIr.code}: ${fpIr.message}`);
});

test("func-v3 scalar forms (shld/shrd, cbw/cwde/cdqe, cmc, non-locked xadd/cmpxchg): policy, dual-decoder, and IR parity", () => {
  const rw8 = makeBufContract({ access: "readwrite", align: 1, spanBytes: 8, isaProfile: "zerolang-func-v3" });
  const cases: readonly { label: string; hex: string; formKey: string; contract: RoutineContract | null }[] = [
    { label: "shld r64, r64, imm8", hex: "48 0f a4 f8 07 c3", formKey: "base:shld:reg", contract: null },
    { label: "shld r64, r64, cl", hex: "48 0f a5 f8 c3", formKey: "base:shld:reg", contract: null },
    { label: "shld r32, r32, imm8", hex: "0f a4 f8 07 c3", formKey: "base:shld:reg", contract: null },
    { label: "shld r16, r16, imm8", hex: "66 0f a4 f8 04 c3", formKey: "base:shld:reg", contract: null },
    { label: "shld [rdi], rax, imm8", hex: "48 0f a4 07 03 c3", formKey: "base:shld:mem", contract: rw8 },
    { label: "shld [rdi], rax, cl", hex: "48 0f a5 07 c3", formKey: "base:shld:mem", contract: rw8 },
    { label: "shrd r64, r64, imm8", hex: "48 0f ac f8 0d c3", formKey: "base:shrd:reg", contract: null },
    { label: "shrd r64, r64, cl", hex: "48 0f ad f8 c3", formKey: "base:shrd:reg", contract: null },
    { label: "shrd r16, r16, imm8", hex: "66 0f ac f8 04 c3", formKey: "base:shrd:reg", contract: null },
    { label: "shrd [rdi], rax, imm8", hex: "48 0f ac 07 03 c3", formKey: "base:shrd:mem", contract: rw8 },
    { label: "shrd [rdi], rax, cl", hex: "48 0f ad 07 c3", formKey: "base:shrd:mem", contract: rw8 },
    { label: "cbw", hex: "66 98 c3", formKey: "base:cbw:none", contract: null },
    { label: "cwde", hex: "98 c3", formKey: "base:cwde:none", contract: null },
    { label: "cdqe", hex: "48 98 c3", formKey: "base:cdqe:none", contract: null },
    { label: "cmc", hex: "f5 c3", formKey: "base:cmc:none", contract: null },
    { label: "xadd r64, r64", hex: "48 0f c1 c8 c3", formKey: "base:xadd:reg", contract: null },
    { label: "xadd r32, r32", hex: "0f c1 c8 c3", formKey: "base:xadd:reg", contract: null },
    { label: "xadd r8, r8", hex: "0f c0 c8 c3", formKey: "base:xadd:reg", contract: null },
    { label: "xadd [rdi], r64 (unaligned non-atomic)", hex: "48 0f c1 07 c3", formKey: "base:xadd:mem", contract: rw8 },
    { label: "xadd [rdi], r32", hex: "0f c1 07 c3", formKey: "base:xadd:mem", contract: rw8 },
    { label: "cmpxchg r64, r64", hex: "48 0f b1 c8 c3", formKey: "base:cmpxchg:reg", contract: null },
    { label: "cmpxchg r32, r32", hex: "0f b1 ca c3", formKey: "base:cmpxchg:reg", contract: null },
    { label: "cmpxchg r8, r8", hex: "0f b0 ca c3", formKey: "base:cmpxchg:reg", contract: null },
    { label: "cmpxchg [rdi], r64 (unaligned non-atomic)", hex: "48 0f b1 0f c3", formKey: "base:cmpxchg:mem", contract: rw8 },
    { label: "cmpxchg [rdi], r32", hex: "0f b1 0f c3", formKey: "base:cmpxchg:mem", contract: rw8 },
  ];

  for (const tc of cases) {
    const bytes = hexBytes(tc.hex);
    const dec = decodeLeaf(bytes);
    assert.equal(dec.ok, true, `${tc.label}: decodeLeaf failed`);
    if (!dec.ok) continue;

    const insn = dec.insns[0]!;
    assert.equal(insn.formKey, tc.formKey, `${tc.label}: formKey`);

    const cc = crossCheck(bytes, dec.insns);
    assert.equal(cc.ok, true, `${tc.label}: crossCheck failed: ${cc.ok ? "" : JSON.stringify(cc.disagreements)}`);

    const policy = lookupX64FormPolicy(insn);
    assert.notEqual(policy, null, `${tc.label}: policy present`);
    assert.equal(policy?.verifyProfileMin, "zerolang-func-v3", `${tc.label}: verifyProfileMin`);
    assert.equal(policy?.requiredCpuLevel, "x86-64-v1", `${tc.label}: requiredCpuLevel`);
    assert.equal(policy?.proveExact, false, `${tc.label}: proveExact`);
    assert.equal(policy?.ctEligible, false, `${tc.label}: ctEligible`);
    assert.equal(isX64FormCtEligible(insn), false, `${tc.label}: isX64FormCtEligible`);

    // Accepted in func-v3, stream-v1, simd-v2, avx2-v2 (main + IR).
    for (const allowed of [FUNC_V3_PROFILE, STREAM_PROFILE, SIMD_V2_PROFILE, AVX2_V2_PROFILE]) {
      const r = verifyLeaf(bytes, allowed, null, tc.contract);
      assert.equal(r.ok, true, `${tc.label} (${allowed.id}): ${r.ok ? "" : r.message}`);
    }
    const rIr = verifyLeafIr(bytes, FUNC_V3_PROFILE, null, tc.contract);
    assert.equal(rIr.ok, true, `${tc.label} (func-v3 IR): ${rIr.ok ? "" : rIr.message}`);

    // Refused in frozen v1/v2 profiles (`leaf-v1`, `func-v2`, `simd-v1`, `avx2-v1`).
    for (const frozen of [LEAF_PROFILE, FUNC_V2_PROFILE, SIMD_PROFILE, AVX2_PROFILE]) {
      const rFr = verifyLeaf(bytes, frozen, null, tc.contract);
      assert.equal(rFr.ok, false, `${tc.label} must stay refused in frozen ${frozen.id}`);
      if (!rFr.ok) assert.equal(rFr.code, "opcode-not-allowed");
    }
  }
});

test("negative fixtures: malformed encodings, read-only/OOB memory, callee-saved/rsp clobber, and havoc/cmpxchg soundness", () => {
  // 1. Malformed encodings fail closed in BOTH primary and oracle decoders.
  const badEncodings: readonly [string, string][] = [
    ["shrx with VEX.L=1", "c4 e2 f7 f7 c7 c3"],
    ["sarx with VEX.L=1", "c4 e2 f6 f7 c7 c3"],
    ["mulx with VEX.L=1", "c4 e2 f7 f6 c6 c3"],
    ["rorx with VEX.L=1", "c4 e3 ff f0 c7 07 c3"],
    ["rorx with non-zero vvvv", "c4 e3 f3 f0 c7 07 c3"],
    ["lock shld [rdi], rax, 3", "f0 48 0f a4 07 03 c3"],
    ["lock xadd rax, rcx (reg dst)", "f0 48 0f c1 c8 c3"],
    ["lock cmpxchg rax, rcx (reg dst)", "f0 48 0f b1 c8 c3"],
    ["66 cmc", "66 f5 c3"],
    ["REX.W cmc", "48 f5 c3"],
    ["66 + REX.W cdqe", "66 48 98 c3"],
    ["66 + REX.W shld", "66 48 0f a4 f8 07 c3"],
  ];
  for (const [label, hex] of badEncodings) {
    const b = hexBytes(hex);
    assert.equal(decodeLeaf(b).ok, false, `${label}: primary must refuse`);
    assert.equal(decodeWithOracle(b).ok, false, `${label}: oracle must refuse`);
  }

  // 2. Read-only buffer refuses RMW memory forms (`shld`, `shrd`, `xadd`, `cmpxchg`).
  const ro8 = makeBufContract({ access: "read", align: 8, spanBytes: 8, isaProfile: "zerolang-func-v3" });
  for (const [label, hex] of [
    ["shld [rdi], rax, 3 on RO", "48 0f a4 07 03 c3"],
    ["shrd [rdi], rax, 3 on RO", "48 0f ac 07 03 c3"],
    ["xadd [rdi], rax on RO", "48 0f c1 07 c3"],
    ["cmpxchg [rdi], rcx on RO", "48 0f b1 0f c3"],
  ] as const) {
    const r = verifyLeaf(hexBytes(hex), FUNC_V3_PROFILE, null, ro8);
    assert.equal(r.ok, false, `${label}: must fail closed`);
    if (!r.ok) assert.equal(r.code, "illegal-memory-access");
  }

  // 3. Out-of-bounds memory access fails closed for both BMI2 loads and func-v3 RMW.
  const ro4Avx2 = makeBufContract({ access: "read", align: 8, spanBytes: 4, isaProfile: "zerolang-avx2-v1" });
  for (const [label, hex] of [
    ["shrx 8B from 4B buf", "c4 e2 f3 f7 07 c3"],
    ["sarx 8B from 4B buf", "c4 e2 f2 f7 07 c3"],
    ["mulx 8B from 4B buf", "c4 e2 f3 f6 07 c3"],
    ["rorx 8B from 4B buf", "c4 e3 fb f0 07 0d c3"],
  ] as const) {
    const r = verifyLeaf(hexBytes(hex), AVX2_PROFILE, null, ro4Avx2);
    assert.equal(r.ok, false, `${label}: must fail bounds`);
    if (!r.ok) assert.equal(r.code, "illegal-memory-access");
  }
  const rw4V3 = makeBufContract({ access: "readwrite", align: 8, spanBytes: 4, isaProfile: "zerolang-func-v3" });
  for (const [label, hex] of [
    ["shld 8B into 4B buf", "48 0f a4 07 03 c3"],
    ["xadd 8B into 4B buf", "48 0f c1 07 c3"],
    ["cmpxchg 8B into 4B buf", "48 0f b1 0f c3"],
  ] as const) {
    const r = verifyLeaf(hexBytes(hex), FUNC_V3_PROFILE, null, rw4V3);
    assert.equal(r.ok, false, `${label}: must fail bounds`);
    if (!r.ok) assert.equal(r.code, "illegal-memory-access");
  }

  // 4. Callee-saved register clobber and `rsp` write fail closed (including `mulx` secondary dstLo!).
  for (const [label, hex, profile] of [
    ["mulx rax, rbx, rcx clobbers callee-saved rbx (dstLo)", "c4 e2 e3 f6 c1 c3", AVX2_PROFILE],
    ["mulx rax, rsp, rcx writes rsp (dstLo)", "c4 e2 db f6 c1 c3", AVX2_PROFILE],
    ["rorx rsp, rax, 1 writes rsp", "c4 e3 fb f0 e0 01 c3", AVX2_PROFILE],
    ["xadd rbx, rax clobbers callee-saved rbx", "48 0f c1 c3 c3", FUNC_V3_PROFILE],
    ["cmpxchg rbx, rcx clobbers callee-saved rbx", "48 0f b1 cb c3", FUNC_V3_PROFILE],
  ] as const) {
    const r = verifyLeaf(hexBytes(hex), profile);
    assert.equal(r.ok, false, `${label}: must fail closed`);
    const rIr = verifyLeafIr(hexBytes(hex), profile);
    assert.equal(rIr.ok, false, `${label} (IR): must fail closed`);
  }

  // 5. Havoc soundness: result of `shrx`/`mulx`/`rorx`/`shld`/`cdqe`/`xadd`/`cmpxchg` cannot index without a fresh check.
  const rw16Avx2 = makeBufContract({ access: "readwrite", align: 8, spanBytes: 16, isaProfile: "zerolang-avx2-v2" });
  const havocCases: readonly [string, string][] = [
    // mov eax, 0; shrx rax, rdx, rcx; mov al, [rdi+rax]; ret
    ["shrx result unguarded index", "31 c0 c4 e2 f3 f7 c2 0f b6 04 07 c3"],
    // mov eax, 0; mulx rcx, rax, rsi; mov al, [rdi+rax]; ret (dstLo = rax!)
    ["mulx dstLo result unguarded index", "31 c0 c4 e2 fb f6 ce 0f b6 04 07 c3"],
    // mov eax, 0; rorx rax, rdx, 1; mov al, [rdi+rax]; ret
    ["rorx result unguarded index", "31 c0 c4 e3 fb f0 c2 01 0f b6 04 07 c3"],
    // mov eax, 0; shld rax, rdx, 1; mov al, [rdi+rax]; ret
    ["shld result unguarded index", "31 c0 48 0f a4 d0 01 0f b6 04 07 c3"],
    // mov eax, 0; cdqe; mov al, [rdi+rax]; ret
    ["cdqe result unguarded index", "31 c0 48 98 0f b6 04 07 c3"],
    // mov eax, 0; xadd [rdi], rax; mov al, [rdi+rax]; ret
    ["xadd result unguarded index", "31 c0 48 0f c1 07 0f b6 04 07 c3"],
    // 32-bit cmpxchg upper-32-bit soundness:
    // mov rax, 0x1_0000_0000; mov ecx, 1; cmpxchg dword [rdi], ecx;
    // cmp eax, 8; jae done; movzx eax, byte [rdi + rax]; ret; done: xor eax, eax; ret
    // Even if `cmp eax, 8; jae done` checks low 32 bits, rax's upper 32 bits can remain 1 when cmpxchg succeeds!
    [
      "32-bit cmpxchg upper-32-bit preserved on match",
      "48 b8 00 00 00 00 01 00 00 00 b9 01 00 00 00 0f b1 0f 83 f8 08 73 05 0f b6 04 07 c3 31 c0 c3",
    ],
  ];
  for (const [label, hex] of havocCases) {
    const r = verifyLeaf(hexBytes(hex), AVX2_V2_PROFILE, null, rw16Avx2);
    assert.equal(r.ok, false, `${label}: must fail bounds`);
    const rIr = verifyLeafIr(hexBytes(hex), AVX2_V2_PROFILE, null, rw16Avx2);
    assert.equal(rIr.ok, false, `${label} (IR): must fail bounds`);
  }
});

test("side-channel soundness: mulx taints both dstHi and dstLo under x86_64-doitm-v2, and sarx/secret-ctrl shrx fail closed", () => {
  function makeCtContract(bytesHex: string): { contract: RoutineContract; contractText: string } {
    const raw = {
      schema: "zerolang-contract-v2",
      id: "test/bmi2_ct",
      version: "0.0.0",
      target: "linux-x86_64",
      isa_profile: "zerolang-avx2-v1",
      verification_mode: "self_verified",
      code_sha256: "sha256:" + "0".repeat(64),
      code_bytes: hexBytes(bytesHex).length,
      rodata: null,
      allowed_entry_offsets: [0],
      abi: {
        params: [
          { name: "a", reg: "rdi", kind: "int", width: 64, signed: false, min: 0, max: 4294967295 },
          { name: "b", reg: "rsi", kind: "int", width: 64, signed: false, min: 0, max: 4294967295 },
          { name: "c", reg: "rdx", kind: "int", width: 64, signed: false, min: 0, max: 4294967295 },
          { name: "d", reg: "rcx", kind: "int", width: 64, signed: false, min: 0, max: 4294967295 },
        ],
        returns: [{ name: "out", reg: "rax", kind: "int", width: 64, signed: false, min: 0, max: "profile.max_u64" }],
        clobbers: ["rax", "rcx", "flags"],
        preserves: [
          "rsp", "rbx", "rdx", "rsi", "rdi", "rbp", "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15",
          "xmm0", "xmm1", "xmm2", "xmm3", "xmm4", "xmm5", "xmm6", "xmm7",
          "xmm8", "xmm9", "xmm10", "xmm11", "xmm12", "xmm13", "xmm14", "xmm15",
        ],
        stack_bytes: 0,
        stack_align: 8,
      },
      memory: {
        side_effect_class: "pure",
        disjoint_pairs: [],
        writes_only_declared_params: true,
      },
      termination: {
        kind: "straight_line",
        max_iterations: { op: "const", value: 0 },
      },
    };
    const contractText = JSON.stringify(raw);
    const parsed = parseJson(contractText);
    assert.equal(parsed.ok, true);
    if (!parsed.ok) throw new Error("parseJson failed");
    const v = validateContract(parsed.value);
    assert.equal(v.ok, true, v.ok ? "" : JSON.stringify(v.errors));
    if (!v.ok) throw new Error("invalid contract");
    return { contract: v.value, contractText };
  }

  function makeSpec(secretParam: "a" | "b" | "c" | "d", returnClass: "public" | "secret", contractText: string) {
    const raw = {
      schema: "zerolang-spec-v1",
      requires: [],
      ensures: [{ op: "eq", a: { op: "result", name: "out" }, b: { op: "result", name: "out" } }],
      secrets: {
        params: [{ name: secretParam, scope: "value" }],
        returns: [{ name: "out", classification: returnClass }],
        outputs: [],
        erase: { memory: [] },
      },
    };
    const parsed = parseAndValidateSpec(JSON.stringify(raw), contractText);
    assert.equal(parsed.ok, true, parsed.ok ? "" : JSON.stringify(parsed));
    if (!parsed.ok) throw new Error("invalid spec");
    return parsed.spec;
  }

  // 1. `mulx rcx, rax, rsi; xor ecx, ecx; ret`: dstHi = rcx (erased), dstLo = rax (returned), implicit rdx is secret!
  //    Returning dstLo (`rax`) under `public` return MUST fail with `ct-secret-return-leak`;
  //    returning under `secret` return succeeds under `x86_64-doitm-v2`.
  //    c4 e2 fb f6 ce  mulx rcx, rax, rsi  (reg=1 rcx, vvvv=~0 rax, rm=6 rsi)
  //    31 c9           xor ecx, ecx
  //    c3              ret
  const mulxHex = "c4 e2 fb f6 ce 31 c9 c3";
  {
    const { contract, contractText } = makeCtContract(mulxHex);
    const leaf = verifyLeafWithStates(hexBytes(mulxHex), AVX2_PROFILE, null, contract);
    assert.equal(leaf.ok, true, leaf.ok ? "" : `${leaf.result.code}: ${leaf.result.message}`);
    if (leaf.ok) {
      const leak = verifySideChannelX64(
        leaf.insns,
        leaf.states,
        makeSpec("c", "public", contractText),
        contract,
        null,
        AVX2_PROFILE,
        "x86_64-doitm-v2",
      );
      assert.equal(leak.ok, false, "mulx dstLo must carry secret taint from implicit rdx");
      if (!leak.ok) assert.equal(leak.code, "ct-secret-return-leak");

      const okSecretRet = verifySideChannelX64(
        leaf.insns,
        leaf.states,
        makeSpec("c", "secret", contractText),
        contract,
        null,
        AVX2_PROFILE,
        "x86_64-doitm-v2",
      );
      assert.equal(okSecretRet.ok, true, okSecretRet.ok ? "" : `${okSecretRet.code}: ${okSecretRet.message}`);
    }
  }

  // 2. `sarx rax, rdi, rcx; ret` on secret input (`a` = rdi) under `x86_64-doitm-v2` fails variable-latency check.
  const sarxHex = "c4 e2 f2 f7 c7 c3";
  {
    const { contract, contractText } = makeCtContract(sarxHex);
    const leaf = verifyLeafWithStates(hexBytes(sarxHex), AVX2_PROFILE, null, contract);
    assert.equal(leaf.ok, true, leaf.ok ? "" : `${leaf.result.code}: ${leaf.result.message}`);
    if (leaf.ok) {
      const r = verifySideChannelX64(
        leaf.insns,
        leaf.states,
        makeSpec("a", "secret", contractText),
        contract,
        null,
        AVX2_PROFILE,
        "x86_64-doitm-v2",
      );
      assert.equal(r.ok, false, "sarx on secret operand must fail variable-latency check under doitm-v2");
      if (!r.ok) assert.equal(r.code, "ct-secret-var-latency");
    }
  }

  // 3. `shrx rax, rdi, rcx; ret` with secret shift count (`d` = rcx) fails `fixed_public_ctrl`,
  //    while secret data (`a` = rdi) with public shift count (`rcx`) succeeds under `x86_64-doitm-v2`.
  const shrxHex = "c4 e2 f3 f7 c7 c3";
  {
    const { contract, contractText } = makeCtContract(shrxHex);
    const leaf = verifyLeafWithStates(hexBytes(shrxHex), AVX2_PROFILE, null, contract);
    assert.equal(leaf.ok, true, leaf.ok ? "" : `${leaf.result.code}: ${leaf.result.message}`);
    if (leaf.ok) {
      const rBad = verifySideChannelX64(
        leaf.insns,
        leaf.states,
        makeSpec("d", "secret", contractText),
        contract,
        null,
        AVX2_PROFILE,
        "x86_64-doitm-v2",
      );
      assert.equal(rBad.ok, false, "shrx with secret ctrl must fail closed");
      if (!rBad.ok) assert.equal(rBad.code, "ct-secret-var-latency");

      const rGood = verifySideChannelX64(
        leaf.insns,
        leaf.states,
        makeSpec("a", "secret", contractText),
        contract,
        null,
        AVX2_PROFILE,
        "x86_64-doitm-v2",
      );
      assert.equal(rGood.ok, true, rGood.ok ? "" : `${rGood.code}: ${rGood.message}`);
    }
  }
});

test("cleanup regressions: vpermq classifies cleanly as avx_shuffle and popcnt decodes as popcnt", () => {
  assert.equal(classifyOracleX64Mnemonic("vpermq", "ymm0, ymm1, 0x1b", "c4 e3 fd 00 c1 1b"), "avx_shuffle");
  const pop = decodeLeaf(hexBytes("f3 48 0f b8 c7 c3"));
  assert.equal(pop.ok, true);
  if (pop.ok) {
    assert.equal(pop.insns[0]!.opClass, "popcnt");
    assert.equal(pop.insns[0]!.opName, "popcnt");
    assert.equal(profileById("zerolang-sse4-v1") !== null, true);
  }
});
