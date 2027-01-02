import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import test from "node:test";

import { AARCH64_ARCH, X86_64_ARCH } from "../src/arch/descriptor.ts";
import { profileForAbiForArch } from "../src/arch/dispatch.ts";
import type { RoutineContract } from "../src/catalog/schema.ts";
import { collectHostFeatures } from "../src/host/cpu-features.ts";
import { OS_STACK_GUARD_PAGE_BYTES } from "../src/verify/bounds.ts";
import {
  callStackAlignmentSlack,
  cumulativeCalleeStackBytes,
  targetFreeOfDeniedForms,
  type CallContext,
  type CallTarget,
} from "../src/verify/calls.ts";
import { crossCheckArm64 } from "../src/verify/cross-check-arm64.ts";
import { decodeArm64Leaf } from "../src/verify/decode-arm64.ts";
import { decodeLeaf } from "../src/verify/decode-x64.ts";
import { verifyLeaf } from "../src/verify/index.ts";
import {
  FUNC_ARM64_V2_PROFILE,
  LEAF_ARM64_PROFILE,
  MODULE_ARM64_PROFILE,
  NEON_ARM64_PROFILE,
  NEON_ARM64_V2_PROFILE,
  STREAM_ARM64_PROFILE,
  arm64ProfileById,
} from "../src/verify/isa-arm64.ts";
import {
  deriveArm64FormKeyFromDecoded,
  deriveX64FormKeyFromDecoded,
  formAdmittedByProfile,
  kernelSupersetProfileId,
  lookupArm64FormPolicy,
  minCpuLevelForProfile,
  parseProfileSpec,
  profileAdmits,
  profileAdmitsCallee,
  profileAllowsKmask,
  profileAllowsVector,
  profileTracksVectorPartition,
} from "../src/verify/isa-policy.ts";
import {
  AVX2_PROFILE,
  AVX2_V2_PROFILE,
  AVX512_PROFILE,
  AVX512_V2_PROFILE,
  FUNC_V2_PROFILE,
  FUNC_V3_PROFILE,
  KERNEL_AVX512_PROFILE,
  KERNEL_AVX512_V2_PROFILE,
  LEAF_PROFILE,
  MODULE_PROFILE,
  SIMD_PROFILE,
  SIMD_V2_PROFILE,
  SSE4_PROFILE,
  SSE4_V2_PROFILE,
  STREAM_PROFILE,
  profileById,
  type LeafProfile,
} from "../src/verify/isa-profile.ts";
import type { JumpTableContext } from "../src/verify/jump-tables.ts";
import { computeLeafProfileDigest } from "../src/verify/leaf-cache.ts";
import { evaluateProfilePromotion } from "../src/verify/profile-promotion.ts";
import { verifyLeafIr } from "../src/verify/shadow-ir.ts";

function hexBytes(hex: string): number[] {
  return hex
    .trim()
    .split(/\s+/)
    .map((b) => Number.parseInt(b, 16));
}

function wordsToBytes(words: readonly number[]): number[] {
  const out: number[] = [];
  for (let i = 0; i < words.length; i++) {
    const w = words[i]! >>> 0;
    out.push(w & 0xff, (w >>> 8) & 0xff, (w >>> 16) & 0xff, (w >>> 24) & 0xff);
  }
  return out;
}

function sha256Hex(bytes: readonly number[]): string {
  return "sha256:" + createHash("sha256").update(Uint8Array.from(bytes)).digest("hex");
}

function formKeysOfX64(bytes: readonly number[]): string[] {
  const dec = decodeLeaf(bytes);
  assert.equal(dec.ok, true);
  if (!dec.ok) return [];
  const set = new Set<string>();
  for (const insn of dec.insns) {
    set.add(insn.formKey ?? deriveX64FormKeyFromDecoded(insn));
  }
  return Array.from(set).sort();
}

function makeSimpleX64Contract(opts: {
  id: string;
  isaProfile: string;
  bytes: readonly number[];
  stackBytes?: number;
  stackAlign?: 8 | 16;
}): RoutineContract {
  return {
    schema: "zerolang-contract-v1",
    id: opts.id,
    version: "0.0.0",
    target: "linux-x86_64",
    isa_profile: opts.isaProfile,
    verification_mode: "self_verified",
    code_sha256: sha256Hex(opts.bytes),
    code_bytes: opts.bytes.length,
    rodata: null,
    allowed_entry_offsets: [0],
    abi: {
      params: [],
      returns: [{ reg: "rax", name: "res", kind: "int", width: 64, signed: false, min: 0, max: 100 }],
      clobbers: ["rax", "flags"],
      preserves: ["rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp", "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15"],
      stack_bytes: opts.stackBytes ?? 0,
      stack_align: opts.stackAlign ?? 8,
    },
    memory: { side_effect_class: "pure", disjoint_pairs: [], writes_only_declared_params: true },
    termination: { kind: "straight_line", max_iterations: null },
  };
}

function makeArm64RodataContract(opts: {
  isaProfile: string;
  bytes: readonly number[];
  rodataBytes: number | null;
}): RoutineContract {
  const isNeon = profileAllowsVector(opts.isaProfile);
  return {
    schema: "zerolang-contract-v1",
    id: "test/arm64_ldr_lit",
    version: "0.0.0",
    target: "linux-aarch64",
    isa_profile: opts.isaProfile,
    verification_mode: "self_verified",
    code_sha256: sha256Hex(opts.bytes),
    code_bytes: opts.bytes.length,
    rodata:
      opts.rodataBytes !== null
        ? { sha256: "sha256:" + "1".repeat(64), bytes: opts.rodataBytes, align: 8 }
        : null,
    allowed_entry_offsets: [0],
    abi: {
      params: [],
      returns: [],
      clobbers: isNeon ? ["x0", "v0", "flags"] : ["x0", "flags"],
      preserves: [
        "x1", "x2", "x3", "x4", "x5", "x6", "x7", "x8", "x9", "x10", "x11", "x12", "x13", "x14",
        "x15", "x16", "x17", "x19", "x20", "x21", "x22", "x23", "x24", "x25", "x26", "x27", "x28", "x29", "x30", "sp",
      ],
      stack_bytes: 0,
      stack_align: 16,
    },
    memory: { side_effect_class: "pure", disjoint_pairs: [], writes_only_declared_params: true },
    termination: { kind: "straight_line", max_iterations: null },
  };
}

test("ISA capability lattice preserves frozen v1 digests and satisfies reflexivity, transitivity, and v2 dominance across x86-64 and AArch64", () => {
  // 1. Frozen v1 profile parameters stay exact (digest stability).
  assert.equal(LEAF_PROFILE.maxLeafBytes, 128);
  assert.equal(LEAF_PROFILE.maxFrameBytes, 64);
  assert.equal(SIMD_PROFILE.maxLeafBytes, 4096);
  assert.equal(SIMD_PROFILE.maxFrameBytes, 512);
  assert.equal(AVX512_PROFILE.maxLeafBytes, 4096);
  assert.equal(AVX512_PROFILE.maxFrameBytes, 512);
  assert.equal(NEON_ARM64_PROFILE.maxLeafBytes, 4096);
  assert.equal(NEON_ARM64_PROFILE.maxFrameBytes, 512);
  assert.match(computeLeafProfileDigest(LEAF_PROFILE), /^[0-9a-f]{64}$/);
  assert.notEqual(computeLeafProfileDigest(AVX512_PROFILE), computeLeafProfileDigest(AVX512_V2_PROFILE));
  assert.notEqual(computeLeafProfileDigest(NEON_ARM64_PROFILE), computeLeafProfileDigest(NEON_ARM64_V2_PROFILE));

  // 2. New v2 large-code profiles + zerolang-module-arm64-v1 have 64 KiB code & 4 KiB stack/frame caps.
  for (const p of [
    SIMD_V2_PROFILE,
    SSE4_V2_PROFILE,
    AVX2_V2_PROFILE,
    AVX512_V2_PROFILE,
    KERNEL_AVX512_V2_PROFILE,
    NEON_ARM64_V2_PROFILE,
    MODULE_ARM64_PROFILE,
  ]) {
    assert.equal(p.maxLeafBytes, 65536, `${p.id} maxLeafBytes`);
    assert.equal(p.maxStackBytes, 4096, `${p.id} maxStackBytes`);
    assert.equal(p.maxFrameBytes, 4096, `${p.id} maxFrameBytes`);
    assert.equal(p.maxLocalBytes, 4096, `${p.id} maxLocalBytes`);
    assert.ok(parseProfileSpec(p.id) !== null, `${p.id} must parse`);
  }

  // 3. Partial-order axioms (reflexivity and transitivity) over ALL base profiles on both arches.
  const x64Bases = [
    LEAF_PROFILE.id,
    FUNC_V2_PROFILE.id,
    FUNC_V3_PROFILE.id,
    STREAM_PROFILE.id,
    SIMD_PROFILE.id,
    MODULE_PROFILE.id,
    SSE4_PROFILE.id,
    AVX2_PROFILE.id,
    AVX512_PROFILE.id,
    KERNEL_AVX512_PROFILE.id,
    SIMD_V2_PROFILE.id,
    SSE4_V2_PROFILE.id,
    AVX2_V2_PROFILE.id,
    AVX512_V2_PROFILE.id,
    KERNEL_AVX512_V2_PROFILE.id,
  ];
  const arm64Bases = [
    LEAF_ARM64_PROFILE.id,
    FUNC_ARM64_V2_PROFILE.id,
    STREAM_ARM64_PROFILE.id,
    NEON_ARM64_PROFILE.id,
    NEON_ARM64_V2_PROFILE.id,
    MODULE_ARM64_PROFILE.id,
  ];
  for (const a of x64Bases) {
    assert.equal(profileAdmits(a, a), true, `reflexivity failed for ${a}`);
    assert.equal(profileById(a)?.id, a);
    assert.equal(profileForAbiForArch(X86_64_ARCH, a)?.id, a);
    for (const b of x64Bases) {
      for (const c of x64Bases) {
        if (profileAdmits(a, b) && profileAdmits(b, c)) {
          assert.equal(profileAdmits(a, c), true, `transitivity failed: ${a} >= ${b} >= ${c}`);
        }
      }
    }
    for (const arm of arm64Bases) {
      assert.equal(profileAdmits(a, arm), false, `cross-arch must fail: ${a} vs ${arm}`);
      assert.equal(profileAdmits(arm, a), false, `cross-arch must fail: ${arm} vs ${a}`);
    }
  }
  for (const a of arm64Bases) {
    assert.equal(profileAdmits(a, a), true, `reflexivity failed for ${a}`);
    assert.equal(arm64ProfileById(a)?.id, a);
    assert.equal(profileForAbiForArch(AARCH64_ARCH, a)?.id, a);
    for (const b of arm64Bases) {
      for (const c of arm64Bases) {
        if (profileAdmits(a, b) && profileAdmits(b, c)) {
          assert.equal(profileAdmits(a, c), true, `transitivity failed: ${a} >= ${b} >= ${c}`);
        }
      }
    }
  }

  // 4. Key dominance relations: v2 profiles dominate func-v3 / func-arm64-v2 while frozen v1 profiles do not.
  for (const v2 of [SIMD_V2_PROFILE.id, SSE4_V2_PROFILE.id, AVX2_V2_PROFILE.id, AVX512_V2_PROFILE.id]) {
    assert.equal(profileAdmits(v2, FUNC_V3_PROFILE.id), true, `${v2} must dominate func-v3`);
    assert.equal(profileAllowsVector(v2), true);
  }
  assert.equal(profileAdmits(SIMD_V2_PROFILE.id, SIMD_PROFILE.id), true);
  assert.equal(profileAdmits(SIMD_V2_PROFILE.id, MODULE_PROFILE.id), true);
  assert.equal(profileAdmits(SIMD_PROFILE.id, SIMD_V2_PROFILE.id), false);
  assert.equal(profileAdmits(SSE4_V2_PROFILE.id, SSE4_PROFILE.id), true);
  assert.equal(profileAdmits(AVX2_V2_PROFILE.id, AVX2_PROFILE.id), true);
  assert.equal(profileAdmits(AVX512_V2_PROFILE.id, AVX512_PROFILE.id), true);
  assert.equal(profileAdmits(AVX512_V2_PROFILE.id, KERNEL_AVX512_V2_PROFILE.id), true);
  assert.equal(profileAdmits(KERNEL_AVX512_V2_PROFILE.id, KERNEL_AVX512_PROFILE.id), true);
  assert.equal(profileAdmits(KERNEL_AVX512_PROFILE.id, KERNEL_AVX512_V2_PROFILE.id), false);
  assert.equal(profileTracksVectorPartition(SIMD_V2_PROFILE.id), true);
  assert.equal(profileTracksVectorPartition(AVX2_V2_PROFILE.id), true);
  assert.equal(profileTracksVectorPartition(AVX512_V2_PROFILE.id), false);
  assert.equal(profileAllowsKmask(AVX512_V2_PROFILE.id), true);
  assert.equal(profileAllowsKmask(KERNEL_AVX512_V2_PROFILE.id), true);
  assert.equal(minCpuLevelForProfile(SSE4_V2_PROFILE.id), "x86-64-v2");
  assert.equal(minCpuLevelForProfile(AVX2_V2_PROFILE.id), "x86-64-v3");
  assert.equal(minCpuLevelForProfile(AVX512_V2_PROFILE.id), "x86-64-v4");
  assert.equal(minCpuLevelForProfile(KERNEL_AVX512_V2_PROFILE.id), "x86-64-v4");

  // AArch64 v2 join: neon-arm64-v2 and module-arm64-v1 dominate BOTH func-arm64-v2 AND neon-arm64-v1.
  for (const a2 of [NEON_ARM64_V2_PROFILE.id, MODULE_ARM64_PROFILE.id]) {
    assert.equal(profileAdmits(a2, FUNC_ARM64_V2_PROFILE.id), true, `${a2} must dominate func-arm64-v2`);
    assert.equal(profileAdmits(a2, NEON_ARM64_PROFILE.id), true, `${a2} must dominate neon-arm64-v1`);
    assert.equal(profileAllowsVector(a2), true);
    assert.equal(minCpuLevelForProfile(a2), "armv8-a");
  }
  assert.equal(profileTracksVectorPartition(NEON_ARM64_V2_PROFILE.id), true);
  assert.equal(profileTracksVectorPartition(MODULE_ARM64_PROFILE.id), false);
  assert.equal(profileAdmits(NEON_ARM64_PROFILE.id, FUNC_ARM64_V2_PROFILE.id), false);
  assert.equal(profileAdmits(NEON_ARM64_PROFILE.id, MODULE_ARM64_PROFILE.id), false);
});

test("v2 profiles combine SIMD/AVX/NEON with func-v3/func-arm64-v2 scalar ops, >4 KiB code, and >512 B ZMM spills while keeping v1 frozen", () => {
  // x86-64: pxor xmm0, xmm0 + bswap eax + adc rax, rsi + ret
  const simdBswapAdc = hexBytes("66 0f ef c0 0f c8 48 11 f0 c3");
  assert.equal(verifyLeaf(simdBswapAdc, SIMD_PROFILE).ok, false, "frozen simd-v1 must still refuse bswap/adc");
  assert.equal(verifyLeaf(simdBswapAdc, SIMD_V2_PROFILE).ok, true);
  assert.equal(verifyLeafIr(simdBswapAdc, SIMD_V2_PROFILE).ok, true);
  assert.equal(verifyLeaf(simdBswapAdc, AVX2_V2_PROFILE).ok, true);
  assert.equal(verifyLeaf(simdBswapAdc, AVX512_V2_PROFILE).ok, true);
  assert.equal(verifyLeaf(simdBswapAdc, KERNEL_AVX512_V2_PROFILE).ok, true);

  // x86-64 > 4 KiB code (4200 B): refused on avx2-v1, accepted on avx2-v2; > 65536 B refused on avx2-v2.
  const largeAvx2 = [...new Array<number>(4195).fill(0x90), 0xc5, 0xfd, 0xef, 0xc0, 0xc5, 0xf8, 0x77, 0xc3];
  assert.ok(largeAvx2.length > 4096);
  const v1Large = verifyLeaf(largeAvx2, AVX2_PROFILE);
  assert.equal(v1Large.ok, false);
  if (!v1Large.ok) assert.equal(v1Large.code, "capacity-overflow");
  assert.equal(verifyLeaf(largeAvx2, AVX2_V2_PROFILE).ok, true);

  const over64kX64 = [...new Array<number>(65536).fill(0x90), 0xc3];
  const over64kRes = verifyLeaf(over64kX64, AVX2_V2_PROFILE);
  assert.equal(over64kRes.ok, false);
  if (!over64kRes.ok) assert.equal(over64kRes.code, "capacity-overflow");

  // x86-64 > 512 B ZMM spills (1024 B local frame, spilling 16 * 64B = 1024 B):
  // vpxord zmm0, zmm0, zmm0; sub rsp, 1024; 16x vmovdqu64 [rsp + k*64], zmm0; add rsp, 1024; vzeroupper; ret
  const zmmSpillBytes: number[] = [
    ...hexBytes("62 f1 7d 48 ef c0"), // vpxord zmm0, zmm0, zmm0
    ...hexBytes("48 81 ec 00 04 00 00"), // sub rsp, 1024
  ];
  for (let k = 0; k < 16; k++) {
    zmmSpillBytes.push(0x62, 0xf1, 0xfe, 0x48, 0x7f, 0x44, 0x24, k); // vmovdqu64 [rsp + k*64], zmm0
  }
  zmmSpillBytes.push(...hexBytes("48 81 c4 00 04 00 00 c5 f8 77 c3")); // add rsp, 1024; vzeroupper; ret

  const zmmV1 = verifyLeaf(zmmSpillBytes, AVX512_PROFILE);
  assert.equal(zmmV1.ok, false, "frozen avx512-v1 (512 B frame cap) must refuse 1024 B ZMM spill");
  if (!zmmV1.ok) assert.equal(zmmV1.code, "stack-imbalance");
  const zmmV2 = verifyLeaf(zmmSpillBytes, AVX512_V2_PROFILE);
  assert.equal(zmmV2.ok, true, zmmV2.ok ? "" : `${zmmV2.code}: ${zmmV2.message}`);
  assert.equal(verifyLeafIr(zmmSpillBytes, AVX512_V2_PROFILE).ok, true);
  assert.equal(verifyLeaf(zmmSpillBytes, KERNEL_AVX512_V2_PROFILE).ok, true);

  // Negative: > 4096 B frame still fails closed on avx512-v2.
  const overFrameX64 = hexBytes("48 81 ec 08 10 00 00 48 81 c4 08 10 00 00 c3"); // sub rsp, 4104; add rsp, 4104; ret
  const overFrameRes = verifyLeaf(overFrameX64, AVX512_V2_PROFILE);
  assert.equal(overFrameRes.ok, false);
  if (!overFrameRes.ok) assert.equal(overFrameRes.code, "stack-imbalance");

  // AArch64: > 4 KiB code combining NEON + carry ops verifies on module-arm64-v1 & neon-arm64-v2, fails on neon-arm64-v1.
  const largeArmWords: number[] = [];
  for (let i = 0; i < 1030; i++) largeArmWords.push(0xd503201f); // nop (4120 B)
  largeArmWords.push(
    0xeb02003f, // cmp x1, x2
    0x9a020020, // adc x0, x1, x2
    0x4ea18400, // add v0.4s, v0.4s, v1.4s
    0xd65f03c0, // ret
  );
  const largeArmBytes = wordsToBytes(largeArmWords);
  assert.ok(largeArmBytes.length > 4096);
  assert.equal(verifyLeaf(largeArmBytes, NEON_ARM64_PROFILE).ok, false);
  assert.equal(verifyLeaf(largeArmBytes, MODULE_ARM64_PROFILE).ok, true);
  assert.equal(verifyLeafIr(largeArmBytes, MODULE_ARM64_PROFILE).ok, true);
  assert.equal(verifyLeaf(largeArmBytes, NEON_ARM64_V2_PROFILE).ok, true);

  // Negative: > 65536 B fails closed on module-arm64-v1.
  const over64kArm = wordsToBytes([...new Array<number>(16385).fill(0xd503201f), 0xd65f03c0]);
  const overArmRes = verifyLeaf(over64kArm, MODULE_ARM64_PROFILE);
  assert.equal(overArmRes.ok, false);
  if (!overArmRes.ok) assert.equal(overArmRes.code, "capacity-overflow");

  // Negative: > 4096 B frame fails closed on module-arm64-v1 (`sub sp, sp, #4080; sub sp, sp, #32`).
  const overFrameArm = wordsToBytes([0xd13fc3ff, 0xd10083ff, 0x910083ff, 0x913fc3ff, 0xd65f03c0]);
  const overFrameArmRes = verifyLeaf(overFrameArm, MODULE_ARM64_PROFILE);
  assert.equal(overFrameArmRes.ok, false);
  if (!overFrameArmRes.ok) assert.equal(overFrameArmRes.code, "stack-imbalance");
});

test("AArch64 neon-arm64-v1+atomic and +atomic+lse admit atomics directly while leaf-arm64-v1+atomic and unaligned atomics still fail closed", () => {
  const neonAtomic = arm64ProfileById("zerolang-neon-arm64-v1+atomic")!;
  const neonLse = arm64ProfileById("zerolang-neon-arm64-v1+atomic+lse")!;
  const modLse = arm64ProfileById("zerolang-module-arm64-v1+atomic+lse")!;
  const leafAtomic = arm64ProfileById("zerolang-leaf-arm64-v1+atomic")!;

  const makeAtomicContract = (isaProfile: string, align: 1 | 4 | 8): RoutineContract => ({
    schema: "zerolang-contract-v1",
    id: "test/neon_atomic",
    version: "0.0.0",
    target: "linux-aarch64",
    isa_profile: isaProfile,
    verification_mode: "self_verified",
    code_sha256: "sha256:" + "0".repeat(64),
    code_bytes: 16,
    rodata: null,
    allowed_entry_offsets: [0],
    abi: {
      params: [
        { reg: "x0", name: "buf", kind: "ptr", access: "readwrite", regions: ["arena"], span_bytes: { op: "const", value: 16 }, align, nullable: false },
      ],
      returns: [],
      clobbers: ["x1", "x2", "v0", "flags"],
      preserves: ["x0", "x19", "x20", "x21", "x22", "x23", "x24", "x25", "x26", "x27", "x28", "x29", "x30", "sp"],
      stack_bytes: 64,
      stack_align: 16,
    },
    memory: { side_effect_class: "mem_write", disjoint_pairs: [], writes_only_declared_params: true },
    termination: { kind: "straight_line", max_iterations: null },
  });

  // Positive: NEON `add v0.4s, v0.4s, v1.4s` + `ldaxr x1, [x0]` + `ret` under neon-arm64-v1+atomic
  const neonLdaxr = wordsToBytes([0x4ea18400, 0xc85ffc01, 0xd65f03c0]);
  const rOk = verifyLeaf(neonLdaxr, neonAtomic, null, makeAtomicContract(neonAtomic.id, 8));
  assert.equal(rOk.ok, true, rOk.ok ? "" : `${rOk.code}: ${rOk.message}`);
  assert.equal(verifyLeafIr(neonLdaxr, neonAtomic, null, makeAtomicContract(neonAtomic.id, 8)).ok, true);

  // Positive: NEON + LSE `ldaddal x1, x2, [x0]` under neon-arm64-v1+atomic+lse and module-arm64-v1+atomic+lse
  const neonLdadd = wordsToBytes([0x4ea18400, 0xd2800021, 0xf8e10002, 0xd65f03c0]);
  assert.equal(verifyLeaf(neonLdadd, neonLse, null, makeAtomicContract(neonLse.id, 8)).ok, true);
  assert.equal(verifyLeafIr(neonLdadd, neonLse, null, makeAtomicContract(neonLse.id, 8)).ok, true);
  assert.equal(verifyLeaf(neonLdadd, modLse, null, makeAtomicContract(modLse.id, 8)).ok, true);

  // Negative 1: neon-arm64-v1 without +atomic refuses ldaxr
  const noFeat = verifyLeaf(neonLdaxr, NEON_ARM64_PROFILE, null, makeAtomicContract(NEON_ARM64_PROFILE.id, 8));
  assert.equal(noFeat.ok, false);
  if (!noFeat.ok) assert.equal(noFeat.code, "opcode-not-allowed");

  // Negative 2: neon-arm64-v1+atomic without +lse refuses ldaddal
  const noLse = verifyLeaf(neonLdadd, neonAtomic, null, makeAtomicContract(neonAtomic.id, 8));
  assert.equal(noLse.ok, false);
  if (!noLse.ok) assert.equal(noLse.code, "opcode-not-allowed");

  // Negative 3: leaf-arm64-v1+atomic STILL refuses ldaxr
  const pureLeafAtomic = verifyLeaf(wordsToBytes([0xc85ffc01, 0xd65f03c0]), leafAtomic, null, makeAtomicContract(leafAtomic.id, 8));
  assert.equal(pureLeafAtomic.ok, false);
  if (!pureLeafAtomic.ok) assert.equal(pureLeafAtomic.code, "opcode-not-allowed");

  // Negative 4: unaligned 8-byte atomic on 4-byte aligned ptr STILL fails closed
  const unalign = verifyLeaf(neonLdaxr, neonAtomic, null, makeAtomicContract(neonAtomic.id, 4));
  assert.equal(unalign.ok, false);
  if (!unalign.ok) assert.equal(unalign.code, "unaligned-memory-access");
});

test("AArch64 scalar base:ldr:lit and base:ldrsw:lit are admitted in func-arm64-v2/stream-arm64-v1 while neon:ldr:lit and OOB literal loads stay refused", () => {
  // 8-byte code: `ldr x0, +8; ret` -> target offset 8 = start of pinned 8-byte rodata `[8, 16)`.
  const ldrLit0 = wordsToBytes([0x58000040, 0xd65f03c0]);
  // 12-byte code: `nop; ldr x0, +12; ret` -> with rodata align=8, rodata starts at ceil8(12) = 16,
  // so at offset 4, target = 4 + 12 = 16 = start of pinned 8-byte rodata `[16, 24)`.
  const ldrLit4 = wordsToBytes([0xd503201f, 0x58000060, 0xd65f03c0]);
  // 8-byte code: `ldrsw x0, +8; ret` -> target offset 8 = start of rodata `[8, 16)`.
  const ldrswLit = wordsToBytes([0x98000040, 0xd65f03c0]);
  // 8-byte code: `ldr q0, +8; ret` -> SIMD literal load (`neon:ldr:lit`).
  const neonLit = wordsToBytes([0x9c000040, 0xd65f03c0]);

  // Verify independent formKey derivation + dual-decoder cross-check on scalar vs SIMD literal loads!
  for (const [label, bytes, expectedKey] of [
    ["ldr x0", ldrLit0, "base:ldr:lit"],
    ["ldrsw x0", ldrswLit, "base:ldrsw:lit"],
    ["ldr q0", neonLit, "neon:ldr:lit"],
  ] as const) {
    const dec = decodeArm64Leaf(bytes);
    assert.equal(dec.ok, true, `${label} decode`);
    if (!dec.ok) continue;
    assert.equal(deriveArm64FormKeyFromDecoded(dec.insns[0]!), expectedKey, `${label} formKey`);
    assert.equal(crossCheckArm64(bytes, dec.insns).ok, true, `${label} dual-decoder crossCheck`);
    const entry = lookupArm64FormPolicy(dec.insns[0]!);
    assert.ok(entry !== null, `${label} policy entry`);
  }

  // Positive: scalar ldr:lit and ldrsw:lit verify under func-arm64-v2, stream-arm64-v1, neon-arm64-v1, module-arm64-v1!
  for (const prof of [FUNC_ARM64_V2_PROFILE, STREAM_ARM64_PROFILE, NEON_ARM64_PROFILE, MODULE_ARM64_PROFILE]) {
    for (const [label, bytes] of [
      ["ldr@0", ldrLit0],
      ["ldr@4", ldrLit4],
      ["ldrsw@0", ldrswLit],
    ] as const) {
      const c = makeArm64RodataContract({ isaProfile: prof.id, bytes, rodataBytes: 8 });
      const r = verifyLeaf(bytes, prof, null, c);
      assert.equal(r.ok, true, `${prof.id} ${label}: ${r.ok ? "" : `${r.code}: ${r.message}`}`);
      assert.equal(verifyLeafIr(bytes, prof, null, c).ok, true, `${prof.id} ${label} (IR)`);
    }
  }

  // Positive: jumpTableCtx RO region at VA 0x1008 (codeVa = 0x1000, ldr x0, +8 at offset 0 -> VA 0x1008)
  const jtCtx: JumpTableContext = {
    codeVa: 0x1000,
    roRegions: [{ va: 0x1008, bytes: new Uint8Array(8) }],
    isPie: true,
  };
  const rJt = verifyLeaf(ldrLit0, FUNC_ARM64_V2_PROFILE, null, null, null, "bytes", null, jtCtx);
  assert.equal(rJt.ok, true, rJt.ok ? "" : `${rJt.code}: ${rJt.message}`);

  // Negative 1: frozen leaf-arm64-v1 STILL refuses base:ldr:lit
  const rLeaf = verifyLeaf(ldrLit0, LEAF_ARM64_PROFILE, null, makeArm64RodataContract({ isaProfile: LEAF_ARM64_PROFILE.id, bytes: ldrLit0, rodataBytes: 8 }));
  assert.equal(rLeaf.ok, false);
  if (!rLeaf.ok) {
    assert.equal(rLeaf.code, "opcode-not-allowed");
    assert.equal(rLeaf.requiredProfile, "zerolang-func-arm64-v2");
  }

  // Negative 2: scalar func-arm64-v2 and stream-arm64-v1 STILL refuse SIMD `ldr q0` (`neon:ldr:lit`)!
  for (const scalarProf of [FUNC_ARM64_V2_PROFILE, STREAM_ARM64_PROFILE]) {
    const rNeonRef = verifyLeaf(neonLit, scalarProf, null, makeArm64RodataContract({ isaProfile: scalarProf.id, bytes: neonLit, rodataBytes: 16 }));
    assert.equal(rNeonRef.ok, false, `${scalarProf.id} must refuse SIMD neon:ldr:lit`);
    if (!rNeonRef.ok) {
      assert.equal(rNeonRef.code, "opcode-not-allowed");
      assert.equal(rNeonRef.requiredProfile, "zerolang-neon-arm64-v1");
    }
  }
  // Positive control: neon-arm64-v1 accepts `ldr q0` (`neon:ldr:lit`) against 16-byte rodata
  const rNeonOk = verifyLeaf(neonLit, NEON_ARM64_PROFILE, null, makeArm64RodataContract({ isaProfile: NEON_ARM64_PROFILE.id, bytes: neonLit, rodataBytes: 16 }));
  assert.equal(rNeonOk.ok, true, rNeonOk.ok ? "" : `${rNeonOk.code}: ${rNeonOk.message}`);

  // Negative 3: OOB literal load into code (`ldr x0, +4` -> offset 4 < rodata.base 8) FAILS CLOSED!
  const beforeRo = wordsToBytes([0x58000020, 0xd65f03c0]);
  const rBefore = verifyLeaf(beforeRo, FUNC_ARM64_V2_PROFILE, null, makeArm64RodataContract({ isaProfile: FUNC_ARM64_V2_PROFILE.id, bytes: beforeRo, rodataBytes: 8 }));
  assert.equal(rBefore.ok, false, "ldr_lit reading code bytes before rodata must fail closed");
  if (!rBefore.ok) assert.equal(rBefore.code, "illegal-memory-access");

  // Negative 4: OOB literal load past rodata end (`ldr x0, +12` -> [12, 20) past [8, 16)) FAILS CLOSED!
  const pastRo = wordsToBytes([0x58000060, 0xd65f03c0]);
  const rPast = verifyLeaf(pastRo, FUNC_ARM64_V2_PROFILE, null, makeArm64RodataContract({ isaProfile: FUNC_ARM64_V2_PROFILE.id, bytes: pastRo, rodataBytes: 8 }));
  assert.equal(rPast.ok, false, "ldr_lit reading past rodata end must fail closed");
  if (!rPast.ok) assert.equal(rPast.code, "illegal-memory-access");

  // Negative 5: ldr_lit without any rodata segment FAILS CLOSED!
  const rNoRo = verifyLeaf(ldrLit0, FUNC_ARM64_V2_PROFILE, null, makeArm64RodataContract({ isaProfile: FUNC_ARM64_V2_PROFILE.id, bytes: ldrLit0, rodataBytes: null }));
  assert.equal(rNoRo.ok, false);
  if (!rNoRo.ok) assert.equal(rNoRo.code, "illegal-memory-access");
});

test("kernel-avx512-v1 and kernel-avx512-v2 admit verified denied-form-free callees while refusing unverified or denied-form callees", () => {
  assert.equal(kernelSupersetProfileId("zerolang-kernel-avx512-v1+vnni"), "zerolang-avx512-v1+vnni");
  assert.equal(kernelSupersetProfileId("zerolang-kernel-avx512-v2+vnni"), "zerolang-avx512-v2+vnni");
  assert.equal(kernelSupersetProfileId("zerolang-avx512-v2"), null);
  assert.equal(profileAdmitsCallee("zerolang-kernel-avx512-v1", "zerolang-avx2-v1", false), false);
  assert.equal(profileAdmitsCallee("zerolang-kernel-avx512-v1", "zerolang-avx2-v1", true), true);
  assert.equal(profileAdmitsCallee("zerolang-kernel-avx512-v1", "zerolang-func-v3", true), false);
  assert.equal(profileAdmitsCallee("zerolang-kernel-avx512-v2", "zerolang-func-v3", true), true);
  assert.equal(profileAdmitsCallee("zerolang-kernel-avx512-v1", "zerolang-func-v2+atomic", true), false);

  // Caller at 0x1000: `sub rsp, 8; call +0xf7 (-> 0x1100); add rsp, 8; ret`
  const callerBytes = hexBytes("48 83 ec 08 e8 f7 00 00 00 48 83 c4 08 c3");
  // Clean AVX2 callee: `vpxor xmm0, xmm0, xmm0; xor eax, eax; vzeroupper; ret`
  const cleanAvx2Bytes = hexBytes("c5 f9 ef c0 31 c0 c5 f8 77 c3");
  // Callee with trapping `div`: `xor edx, edx; mov eax, 10; mov ecx, 2; div ecx; ret`
  const divCalleeBytes = hexBytes("31 d2 b8 0a 00 00 00 b9 02 00 00 00 f7 f1 c3");
  // Callee with legacy SSE FP `divss`: `pxor xmm0, xmm0; divss xmm0, xmm0; xor eax, eax; ret`
  const sseFpCalleeBytes = hexBytes("66 0f ef c0 f3 0f 5e c0 31 c0 c3");
  // Clean func-v3 callee: `mov eax, 1; bswap eax; ret`
  const cleanFuncV3Bytes = hexBytes("b8 01 00 00 00 0f c8 c3");

  const makeCtx = (targets: readonly CallTarget[]): CallContext => ({
    callerRangeId: "kernel_caller",
    callerVa: 0x1000,
    targets,
  });

  // Positive 1: kernel-avx512-v1 calls denied-form-free avx2-v1 callee -> PASSES (main + IR)
  const cleanAvx2Target: CallTarget = {
    rangeId: "cat_avx2",
    entryVa: 0x1100,
    allowedOffsets: [0],
    contract: makeSimpleX64Contract({ id: "test/clean_avx2", isaProfile: "zerolang-avx2-v1", bytes: cleanAvx2Bytes, stackAlign: 16 }),
    callees: [],
    verifiedFormKeys: formKeysOfX64(cleanAvx2Bytes),
  };
  const rOk1 = verifyLeaf(callerBytes, KERNEL_AVX512_PROFILE, makeCtx([cleanAvx2Target]));
  assert.equal(rOk1.ok, true, rOk1.ok ? "" : `${rOk1.code}: ${rOk1.message}`);
  assert.equal(verifyLeafIr(callerBytes, KERNEL_AVX512_PROFILE, makeCtx([cleanAvx2Target])).ok, true);

  // Positive 2: kernel-avx512-v2 calls denied-form-free func-v3 callee -> PASSES
  const cleanFuncV3Target: CallTarget = {
    rangeId: "cat_func3",
    entryVa: 0x1100,
    allowedOffsets: [0],
    contract: makeSimpleX64Contract({ id: "test/clean_func3", isaProfile: "zerolang-func-v3", bytes: cleanFuncV3Bytes, stackAlign: 16 }),
    callees: [],
    verifiedFormKeys: formKeysOfX64(cleanFuncV3Bytes),
  };
  assert.equal(verifyLeaf(callerBytes, KERNEL_AVX512_V2_PROFILE, makeCtx([cleanFuncV3Target])).ok, true);

  // Negative 1: unverified callee (no verifiedFormKeys) FAILS CLOSED
  const unverifiedTarget: CallTarget = { ...cleanAvx2Target, verifiedFormKeys: undefined };
  const rUnver = verifyLeaf(callerBytes, KERNEL_AVX512_PROFILE, makeCtx([unverifiedTarget]));
  assert.equal(rUnver.ok, false);
  if (!rUnver.ok) assert.equal(rUnver.code, "capability-denied");

  // Negative 2: callee containing `div` or legacy SSE FP `divss` FAILS CLOSED
  for (const [label, badBytes] of [
    ["div", divCalleeBytes],
    ["sse divss", sseFpCalleeBytes],
  ] as const) {
    const badTarget: CallTarget = {
      rangeId: "cat_bad",
      entryVa: 0x1100,
      allowedOffsets: [0],
      contract: makeSimpleX64Contract({ id: "test/bad_" + label, isaProfile: "zerolang-simd-v1", bytes: badBytes, stackAlign: 16 }),
      callees: [],
      verifiedFormKeys: formKeysOfX64(badBytes),
    };
    const rBad = verifyLeaf(callerBytes, KERNEL_AVX512_PROFILE, makeCtx([badTarget]));
    assert.equal(rBad.ok, false, `${label} callee must be denied by kernel-avx512-v1`);
    if (!rBad.ok) assert.equal(rBad.code, "capability-denied");
  }

  // Negative 3: clean direct callee that transitively calls a `div` helper FAILS CLOSED!
  const helperDiv: CallTarget = {
    rangeId: "helper_div",
    entryVa: 0x1200,
    allowedOffsets: [0],
    contract: makeSimpleX64Contract({ id: "test/helper_div", isaProfile: "zerolang-func-v2", bytes: divCalleeBytes }),
    callees: [],
    verifiedFormKeys: formKeysOfX64(divCalleeBytes),
  };
  const wrapperTarget: CallTarget = { ...cleanAvx2Target, callees: ["helper_div"] };
  const transCtx = makeCtx([wrapperTarget, helperDiv]);
  assert.equal(targetFreeOfDeniedForms(KERNEL_AVX512_PROFILE.id, wrapperTarget, transCtx), false);
  const rTrans = verifyLeaf(callerBytes, KERNEL_AVX512_PROFILE, transCtx);
  assert.equal(rTrans.ok, false);
  if (!rTrans.ok) assert.equal(rTrans.code, "capability-denied");

  // Negative 4: frozen kernel-avx512-v1 refuses func-v3 callee even when verified denied-form-free
  const rV1Func3 = verifyLeaf(callerBytes, KERNEL_AVX512_PROFILE, makeCtx([cleanFuncV3Target]));
  assert.equal(rV1Func3.ok, false);
  if (!rV1Func3.ok) assert.equal(rV1Func3.code, "capability-denied");
});

test("cumulative call-chain stack summing, alignment slack, and OS 4 KiB guard-page stack probing enforce soundness on x86-64 and AArch64", () => {
  assert.equal(OS_STACK_GUARD_PAGE_BYTES, 4096);
  assert.equal(callStackAlignmentSlack(24, 8, 16), 0);
  assert.equal(callStackAlignmentSlack(32, 8, 16), 8);
  assert.equal(callStackAlignmentSlack(32, 8, 8), 0);

  const leafRetBytes = hexBytes("31 c0 c3");
  const makeCallee = (id: string, stackBytes: number, callees: readonly string[] = [], entryVa = 0x1100): CallTarget => ({
    rangeId: id,
    entryVa,
    allowedOffsets: [0],
    contract: makeSimpleX64Contract({ id: "test/" + id, isaProfile: "zerolang-leaf-v1", bytes: leafRetBytes, stackBytes, stackAlign: 16 }),
    callees,
  });

  // 1. Cumulative call-chain budget on avx512-v2 (`maxStackBytes: 4096`):
  //    `sub rsp, 2040` (7 B) + `call +0xf4` (5 B, next=0x0c -> 0x1100) + `add rsp, 2040` (7 B) + `ret` (1 B)
  //    2040 + 8 (ret) + 0 (slack) + 2048 (callee) = 4096 <= 4096 -> PASSES!
  const caller2040 = hexBytes("48 81 ec f8 07 00 00 e8 f4 00 00 00 48 81 c4 f8 07 00 00 c3");
  const okChainCtx: CallContext = {
    callerRangeId: "caller",
    callerVa: 0x1000,
    targets: [makeCallee("c2048", 2048)],
  };
  const r2040 = verifyLeaf(caller2040, AVX512_V2_PROFILE, okChainCtx);
  assert.equal(r2040.ok, true, r2040.ok ? "" : `${r2040.code}: ${r2040.message}`);
  assert.equal(r2040.facts?.stackBytes, 4096);

  //    `sub rsp, 2056` + `call` + `callee(2048)` -> 2056 + 8 + 2048 = 4112 > 4096 -> FAILS CLOSED!
  const caller2056 = hexBytes("48 81 ec 08 08 00 00 e8 f4 00 00 00 48 81 c4 08 08 00 00 c3");
  const r2056 = verifyLeaf(caller2056, AVX512_V2_PROFILE, okChainCtx);
  assert.equal(r2056.ok, false);
  if (!r2056.ok) assert.equal(r2056.code, "stack-imbalance");

  // 2. Transitive call-chain stack summing (`mid` declares 64 B, but calls `deep` requiring 4080 B):
  const deepCtx: CallContext = {
    callerRangeId: "caller",
    callerVa: 0x1000,
    targets: [makeCallee("mid", 64, ["deep"], 0x1100), makeCallee("deep", 4080, [], 0x1200)],
  };
  assert.equal(cumulativeCalleeStackBytes(deepCtx.targets[0]!, deepCtx), 4080);
  const rDeep = verifyLeaf(caller2040, AVX512_V2_PROFILE, deepCtx);
  assert.equal(rDeep.ok, false, "transitive callee exceeding cumulative stack cap must fail closed");
  if (!rDeep.ok) assert.equal(rDeep.code, "stack-imbalance");

  // 3. Guard-page stack probe on x86-64:
  //    (a) Red-zone write at [rsp - 8] after `sub rsp, 4096` WITHOUT probing [rsp] skips 4096 B -> FAILS CLOSED!
  const rzSkip = hexBytes("48 81 ec 00 10 00 00 48 c7 44 24 f8 00 00 00 00 48 81 c4 00 10 00 00 c3");
  const rRzSkip = verifyLeaf(rzSkip, AVX512_V2_PROFILE);
  assert.equal(rRzSkip.ok, false, "red-zone access past 4096 B without probing [rsp] must fail closed");
  if (!rRzSkip.ok) assert.equal(rRzSkip.code, "stack-imbalance");
  assert.equal(verifyLeafIr(rzSkip, AVX512_V2_PROFILE).ok, false);

  //    (b) Probing `[rsp]` at depth 4096 first, then touching `[rsp - 8]` (depth 4104, delta = 8 <= 4096) -> PASSES!
  const rzProbed = hexBytes("48 81 ec 00 10 00 00 48 c7 04 24 00 00 00 00 48 c7 44 24 f8 00 00 00 00 48 81 c4 00 10 00 00 c3");
  const rRzProbed = verifyLeaf(rzProbed, AVX512_V2_PROFILE);
  assert.equal(rRzProbed.ok, true, rRzProbed.ok ? "" : `${rRzProbed.code}: ${rRzProbed.message}`);
  assert.equal(verifyLeafIr(rzProbed, AVX512_V2_PROFILE).ok, true);

  //    (b2) Stack-relative `lea rax, [rsp]` does NOT touch memory and must NOT advance probe depth!
  const leaFakeProbe = hexBytes(
    "48 81 ec 00 10 00 00 " + // sub rsp, 4096
    "48 8d 04 24 " + // lea rax, [rsp] (computes address only, does not touch memory)
    "48 c7 44 24 f8 00 00 00 00 " + // mov qword [rsp - 8], 0 (depth 4104, unprobed!)
    "48 81 c4 00 10 00 00 c3",
  );
  const rLeaFake = verifyLeaf(leaFakeProbe, AVX512_V2_PROFILE);
  assert.equal(rLeaFake.ok, false, "lea rax, [rsp] must NOT advance stack probe depth");
  if (!rLeaFake.ok) assert.equal(rLeaFake.code, "stack-imbalance");
  assert.equal(verifyLeafIr(leaFakeProbe, AVX512_V2_PROFILE).ok, false);

  //    (b3) Masked EVEX store `vmovdqu64 [rsp]{k1}, zmm0` may fault-suppress on k1=0 and must NOT advance probe depth!
  const maskedFakeProbe = hexBytes(
    "48 81 ec 00 10 00 00 " + // sub rsp, 4096
    "62 f1 7d 48 ef c0 " + // vpxord zmm0, zmm0, zmm0
    "c5 f4 47 c9 " + // kxorw k1, k1, k1 (k1 = 0 -> fault-suppressed!)
    "62 f1 fe 49 7f 04 24 " + // vmovdqu64 [rsp]{k1}, zmm0
    "48 c7 44 24 f8 00 00 00 00 " + // mov qword [rsp - 8], 0 (depth 4104, unprobed!)
    "48 81 c4 00 10 00 00 c5 f8 77 c3",
  );
  const rMaskedFake = verifyLeaf(maskedFakeProbe, AVX512_V2_PROFILE);
  assert.equal(rMaskedFake.ok, false, "masked EVEX store must NOT advance stack probe depth");
  if (!rMaskedFake.ok) assert.equal(rMaskedFake.code, "stack-imbalance");

  //    (b4) `push rbx` at 4088 B touches depth 4096 (NOT 4104) — valid one-page allocation and genuine probe!
  const pushAt4088 = hexBytes("48 81 ec f8 0f 00 00 53 5b 48 81 c4 f8 0f 00 00 c3");
  const rPush4088 = verifyLeaf(pushAt4088, AVX512_V2_PROFILE);
  assert.equal(rPush4088.ok, true, rPush4088.ok ? "" : `${rPush4088.code}: ${rPush4088.message}`);
  assert.equal(rPush4088.facts?.stackBytes, 4096);
  assert.equal(verifyLeafIr(pushAt4088, AVX512_V2_PROFILE).ok, true);

  const pushAt4088ThenRz = hexBytes("48 81 ec f8 0f 00 00 53 48 c7 44 24 f8 00 00 00 00 5b 48 81 c4 f8 0f 00 00 c3");
  const rPushRz = verifyLeaf(pushAt4088ThenRz, AVX512_V2_PROFILE);
  assert.equal(rPushRz.ok, true, rPushRz.ok ? "" : `${rPushRz.code}: ${rPushRz.message}`);

  //    (b5) AArch64 pre-index `stp x29, x30, [sp, #-16]!` at 4080 B touches depth 4096 (NOT 4112)!
  const armStpAt4080 = wordsToBytes([0xd13fc3ff, 0xa9bf7bfd, 0xa8c17bfd, 0x913fc3ff, 0xd65f03c0]);
  const rArmStp4080 = verifyLeaf(armStpAt4080, MODULE_ARM64_PROFILE);
  assert.equal(rArmStp4080.ok, true, rArmStp4080.ok ? "" : `${rArmStp4080.code}: ${rArmStp4080.message}`);
  assert.equal(rArmStp4080.facts?.stackBytes, 4096);
  assert.equal(verifyLeafIr(armStpAt4080, MODULE_ARM64_PROFILE).ok, true);

  //    (c) Multi-page frame (8192 B under custom 8 KiB profile): sequential 4 KiB probing PASSES, skipping 8192 B FAILS CLOSED!
  const bigX64Profile: LeafProfile = { ...AVX512_V2_PROFILE, maxStackBytes: 8192, maxFrameBytes: 8192, maxLocalBytes: 8192 };
  const x64Skip8k = hexBytes("48 81 ec 00 20 00 00 48 c7 04 24 00 00 00 00 48 81 c4 00 20 00 00 c3");
  const rSkip8k = verifyLeaf(x64Skip8k, bigX64Profile);
  assert.equal(rSkip8k.ok, false, "unprobed 8 KiB allocation must fail closed");
  if (!rSkip8k.ok) assert.equal(rSkip8k.code, "stack-imbalance");

  const x64LeaFake8k = hexBytes(
    "48 81 ec 00 10 00 00 48 8d 04 24 " +
    "48 81 ec 00 10 00 00 48 c7 04 24 00 00 00 00 " +
    "48 81 c4 00 20 00 00 c3",
  );
  const rLeaFake8k = verifyLeaf(x64LeaFake8k, bigX64Profile);
  assert.equal(rLeaFake8k.ok, false, "lea rax, [rsp] must NOT satisfy 4 KiB page probe before second 4 KiB sub");
  if (!rLeaFake8k.ok) assert.equal(rLeaFake8k.code, "stack-imbalance");

  const x64Probe8k = hexBytes(
    "48 81 ec 00 10 00 00 48 c7 04 24 00 00 00 00 " +
    "48 81 ec 00 10 00 00 48 c7 04 24 00 00 00 00 " +
    "48 81 c4 00 20 00 00 c3",
  );
  const rProbe8k = verifyLeaf(x64Probe8k, bigX64Profile);
  assert.equal(rProbe8k.ok, true, rProbe8k.ok ? "" : `${rProbe8k.code}: ${rProbe8k.message}`);

  //    (d) Branch-bypassed probe: `sub rsp, 8192; test rdi, rdi; jz +12; mov qword [rsp+4096], 0; mov qword [rsp], 0; add rsp, 8192; ret`
  //        Path where jz is taken reaches `mov [rsp], 0` with probedDepth=0 -> MUST FAIL CLOSED!
  const x64BypassProbe = hexBytes(
    "48 81 ec 00 20 00 00 " + // sub rsp, 8192
    "48 85 ff " + // test rdi, rdi
    "74 0c " + // jz +12 (skips 12-byte mov [rsp+4096], 0)
    "48 c7 84 24 00 10 00 00 00 00 00 00 " + // mov qword [rsp+4096], 0 (12 B)
    "48 c7 04 24 00 00 00 00 " + // mov qword [rsp], 0
    "48 81 c4 00 20 00 00 c3",
  );
  const rBypass = verifyLeaf(x64BypassProbe, bigX64Profile);
  assert.equal(rBypass.ok, false, "branch-bypassed stack probe must fail closed");
  if (!rBypass.ok) assert.equal(rBypass.code, "stack-imbalance");

  // 4. Guard-page stack probe on AArch64 (`maxFrameBytes: 8192` test profile):
  const bigArmProfile = { ...MODULE_ARM64_PROFILE, maxStackBytes: 8192, maxFrameBytes: 8192, maxLocalBytes: 8192 };
  //    Unprobed 8160 B drop (`sub sp, #4080; sub sp, #4080; str xzr, [sp]; ...`) -> FAILS CLOSED!
  const armSkip8k = wordsToBytes([0xd13fc3ff, 0xd13fc3ff, 0xf90003ff, 0x913fc3ff, 0x913fc3ff, 0xd65f03c0]);
  const rArmSkip = verifyLeaf(armSkip8k, bigArmProfile);
  assert.equal(rArmSkip.ok, false, "AArch64 unprobed >4 KiB allocation must fail closed");
  if (!rArmSkip.ok) assert.equal(rArmSkip.code, "stack-imbalance");

  //    Sequentially probed (`sub sp, #4080; str xzr, [sp]; sub sp, #4080; str xzr, [sp]; ...`) -> PASSES!
  const armProbe8k = wordsToBytes([0xd13fc3ff, 0xf90003ff, 0xd13fc3ff, 0xf90003ff, 0x913fc3ff, 0x913fc3ff, 0xd65f03c0]);
  const rArmProbe = verifyLeaf(armProbe8k, bigArmProfile);
  assert.equal(rArmProbe.ok, true, rArmProbe.ok ? "" : `${rArmProbe.code}: ${rArmProbe.message}`);
  assert.equal(verifyLeafIr(armProbe8k, bigArmProfile).ok, true);

  //    AArch64 unprobed `bl` into callee (`sub sp, #3072; bl callee(stack_bytes: 2048)`) -> 3072 + 2048 = 5120 > 4096 -> FAILS CLOSED!
  //    Note: save/restore x30 inside frame or probe `[sp]` before `bl`!
  //    Unprobed: `stp x29, x30, [sp, #-16]!; sub sp, sp, #3072; bl +0xf8 (-> 0x1100); add sp, sp, #3072; ldp x29, x30, [sp], #16; ret`
  //    At offset 0: stp probes depth 16 (probedDepth=16); sub sp, #3072 -> rspOffset=3088; bl into callee(2048) -> 3088 + 2048 - 16 = 5120 > 4096 -> FAILS!
  const armCalleeBytes = wordsToBytes([0xd2800000, 0xd65f03c0]);
  const armCalleeContract: RoutineContract = {
    schema: "zerolang-contract-v1",
    id: "test/arm_callee_2048",
    version: "0.0.0",
    target: "linux-aarch64",
    isa_profile: "zerolang-leaf-arm64-v1",
    verification_mode: "self_verified",
    code_sha256: sha256Hex(armCalleeBytes),
    code_bytes: armCalleeBytes.length,
    rodata: null,
    allowed_entry_offsets: [0],
    abi: {
      params: [],
      returns: [{ reg: "x0", name: "res", kind: "int", width: 64, signed: false, min: 0, max: 100 }],
      clobbers: ["x0", "flags"],
      preserves: [
        "x1", "x2", "x3", "x4", "x5", "x6", "x7", "x8", "x9", "x10", "x11", "x12", "x13", "x14",
        "x15", "x16", "x17", "x19", "x20", "x21", "x22", "x23", "x24", "x25", "x26", "x27", "x28", "x29", "x30", "sp",
      ],
      stack_bytes: 2048,
      stack_align: 16,
    },
    memory: { side_effect_class: "pure", disjoint_pairs: [], writes_only_declared_params: true },
    termination: { kind: "straight_line", max_iterations: null },
  };
  const armCallCtx: CallContext = {
    callerRangeId: "arm_caller",
    callerVa: 0x1000,
    targets: [{ rangeId: "arm_callee", entryVa: 0x1100, allowedOffsets: [0], contract: armCalleeContract, callees: [] }],
  };
  // Unprobed bl at offset 8 -> delta = 0x100 - 8 = 0xf8 -> imm26 = 0x3e -> 0x9400003e
  const armUnprobedCall = wordsToBytes([0xa9bf7bfd, 0xd13003ff, 0x9400003e, 0x913003ff, 0xa8c17bfd, 0xd65f03c0]);
  const rArmUnprobedCall = verifyLeaf(armUnprobedCall, bigArmProfile, armCallCtx);
  assert.equal(rArmUnprobedCall.ok, false, "AArch64 unprobed frame + callee crossing 4 KiB guard page must fail closed");
  if (!rArmUnprobedCall.ok) assert.equal(rArmUnprobedCall.code, "stack-imbalance");

  // Probed before bl (`str xzr, [sp]` at offset 8; bl at offset 12 -> delta = 0xf4 -> imm26 = 0x3d -> 0x9400003d) -> PASSES!
  const armProbedCall = wordsToBytes([0xa9bf7bfd, 0xd13003ff, 0xf90003ff, 0x9400003d, 0x913003ff, 0xa8c17bfd, 0xd65f03c0]);
  const rArmProbedCall = verifyLeaf(armProbedCall, bigArmProfile, armCallCtx);
  assert.equal(rArmProbedCall.ok, true, rArmProbedCall.ok ? "" : `${rArmProbedCall.code}: ${rArmProbedCall.message}`);
});

test("host-features lists new profiles and profile-promotion gate checks pass", () => {
  const host = collectHostFeatures();
  const profileNames = new Set(host.profiles.map((p) => p.profile));
  for (const id of [
    "zerolang-simd-v2",
    "zerolang-sse4-v2",
    "zerolang-avx2-v2",
    "zerolang-avx512-v2",
    "zerolang-kernel-avx512-v2",
    "zerolang-neon-arm64-v2",
    "zerolang-module-arm64-v1",
  ]) {
    assert.equal(profileNames.has(id), true, `host-features must list ${id}`);
  }

  // Profile promotion gate check (`>= 0.95` kill rate, 0 false accepts, blind recall >= 0.5).
  for (const profileId of ["zerolang-simd-v2", "zerolang-avx512-v2", "zerolang-module-arm64-v1"]) {
    const promo = evaluateProfilePromotion({
      profile_id: profileId,
      positive_fixture_pass: 10,
      positive_fixture_fail: 0,
      negative_fixture_pass: 12,
      negative_fixture_fail: 0,
      mutation_kill_rate: 0.97,
      surviving_false_accepts: 0,
      blind_recall: {
        frozen_generator_commit: "bc25bd1d3ef1b217c35ec5aee10f92488a2604c8",
        separate_from_regressions: true,
        held_out_total: 4,
        first_attempt_detected: 4,
      },
      arch_coverage: [
        { arch: "x86_64", total_exec_bytes: 48_199, mechanized_certified_bytes: 2_755 },
        { arch: "aarch64", total_exec_bytes: 44_000, mechanized_certified_bytes: 2_400 },
        { arch: "wasm32", total_exec_bytes: 12_000, mechanized_certified_bytes: 1_200 },
        { arch: "wasm64", total_exec_bytes: 8_000, mechanized_certified_bytes: 800 },
      ],
    });
    assert.equal(promo.ok, true, `${profileId} promotion failed: ${JSON.stringify(promo.violations)}`);
  }
});

test("diamond-chain call graph (40 levels, 2^40 paths) finishes in linear time for cumulative stack DP and denied-form checks while still rejecting cycles", () => {
  // Build a 40-level diamond-chain DAG (`d0 -> {d1_a, d1_b}`, `d{k}_a, d{k}_b -> {d{k+1}_a, d{k+1}_b}`, ..., `sink`):
  // 82 nodes, 160 edges, 2^40 (~1.1e12) distinct paths — any unmemoized DFS would stall indefinitely.
  const LEVELS = 40;
  const leafBytes = hexBytes("31 c0 c3");
  const cleanFormKeys = formKeysOfX64(leafBytes);
  const buildDiamondCtx = (opts: {
    sinkStack: number;
    sinkFormKeys: readonly string[];
    sinkCallees?: readonly string[];
    isaProfile?: string;
  }): CallContext => {
    const targets: CallTarget[] = [];
    let nextVa = 0x1100;
    const prof = opts.isaProfile ?? "zerolang-func-v2";
    const mkNode = (id: string, stackBytes: number, callees: readonly string[], fks: readonly string[]): CallTarget => {
      const entryVa = nextVa;
      nextVa += 0x40;
      return {
        rangeId: id,
        entryVa,
        allowedOffsets: [0],
        contract: makeSimpleX64Contract({ id: "test/" + id, isaProfile: prof, bytes: leafBytes, stackBytes, stackAlign: 16 }),
        callees,
        verifiedFormKeys: fks,
      };
    };
    targets.push(mkNode("d0", 16, ["d1_a", "d1_b"], cleanFormKeys));
    for (let lvl = 1; lvl < LEVELS; lvl++) {
      const children = lvl + 1 < LEVELS ? [`d${String(lvl + 1)}_a`, `d${String(lvl + 1)}_b`] : ["sink"];
      targets.push(mkNode(`d${String(lvl)}_a`, 16, children, cleanFormKeys));
      targets.push(mkNode(`d${String(lvl)}_b`, 16, children, cleanFormKeys));
    }
    targets.push(mkNode("sink", opts.sinkStack, opts.sinkCallees ?? [], opts.sinkFormKeys));
    return { callerRangeId: "caller", callerVa: 0x1000, targets };
  };

  // Caller at 0x1000: `sub rsp, 8; call +0xf7 (-> 0x1100); add rsp, 8; ret`
  const callerBytes = hexBytes("48 83 ec 08 e8 f7 00 00 00 48 83 c4 08 c3");

  // 1. Clean 40-level diamond with sink stack 128 B -> exact DP = 128, denied-free = true, kernel-avx512-v1 accepts fast.
  const t0 = Date.now();
  const okCtx = buildDiamondCtx({ sinkStack: 128, sinkFormKeys: cleanFormKeys });
  assert.equal(cumulativeCalleeStackBytes(okCtx.targets[0]!, okCtx), 128);
  assert.equal(targetFreeOfDeniedForms(KERNEL_AVX512_PROFILE.id, okCtx.targets[0]!, okCtx), true);
  const rOk = verifyLeaf(callerBytes, KERNEL_AVX512_PROFILE, okCtx);
  assert.equal(rOk.ok, true, rOk.ok ? "" : `${rOk.code}: ${rOk.message}`);

  // 2. Oversized sink stack (4088 B) at bottom of 40-level diamond -> exact DP = 4088, caller(8)+ret(8)+4088=4104 > 4096 -> stack-imbalance!
  const overCtx = buildDiamondCtx({ sinkStack: 4088, sinkFormKeys: cleanFormKeys });
  assert.equal(cumulativeCalleeStackBytes(overCtx.targets[0]!, overCtx), 4088);
  const rOver = verifyLeaf(callerBytes, AVX512_V2_PROFILE, overCtx);
  assert.equal(rOver.ok, false);
  if (!rOver.ok) assert.equal(rOver.code, "stack-imbalance");

  // 3. Denied form (`base:div:reg`) hidden at sink of 40-level diamond -> denied-free = false, kernel-avx512-v1 refuses fast!
  const badFormCtx = buildDiamondCtx({ sinkStack: 64, sinkFormKeys: ["base:div:reg", "base:ret:none"] });
  assert.equal(targetFreeOfDeniedForms(KERNEL_AVX512_PROFILE.id, badFormCtx.targets[0]!, badFormCtx), false);
  const rBadForm = verifyLeaf(callerBytes, KERNEL_AVX512_PROFILE, badFormCtx);
  assert.equal(rBadForm.ok, false);
  if (!rBadForm.ok) assert.equal(rBadForm.code, "capability-denied");

  // 4. Cyclic diamond (`sink -> d10_a`) -> verifyLeaf still fails closed with `call-cycle`, and direct DP finishes in linear time!
  const cycCtx = buildDiamondCtx({ sinkStack: 256, sinkFormKeys: cleanFormKeys, sinkCallees: ["d10_a"] });
  assert.equal(cumulativeCalleeStackBytes(cycCtx.targets[0]!, cycCtx), 256);
  const rCyc = verifyLeaf(callerBytes, AVX512_V2_PROFILE, cycCtx);
  assert.equal(rCyc.ok, false);
  if (!rCyc.ok) assert.equal(rCyc.code, "call-cycle");

  const elapsedMs = Date.now() - t0;
  assert.ok(elapsedMs < 5000, `40-level diamond-chain checks must finish in linear time (took ${String(elapsedMs)}ms)`);
});
