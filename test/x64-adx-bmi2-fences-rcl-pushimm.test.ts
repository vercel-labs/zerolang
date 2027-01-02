import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import test from "node:test";

import type { DecodedInsn } from "../src/arch/insn.ts";
import { parseJson } from "../src/catalog/json.ts";
import { validateContract } from "../src/catalog/schema.ts";
import { parseAndValidateSpec } from "../src/experimental/prove/schema.ts";
import { lookupX64FlagSpec, lookupX64Latency } from "../src/experimental/prove/side-channel/tables-x64.ts";
import { MAX_TAINT_MEMORY_BYTES, verifySideChannelX64 } from "../src/experimental/prove/side-channel/taint-x64.ts";
import { crossCheck } from "../src/verify/cross-check.ts";
import { decodeLeaf } from "../src/verify/decode-x64.ts";
import { createConcreteState, evalX64Ir } from "../src/verify/eval-x64-ir.ts";
import { verifyLeaf, verifyLeafWithStates } from "../src/verify/index.ts";
import { u64FromLoHi, type LiftedInsn } from "../src/verify/ir-x64.ts";
import {
  X64_FEAT_ADX,
  deriveX64FormKeyFromDecoded,
  deriveX64FormKeyFromOracle,
  lookupX64FormPolicy,
  maxRequiredCpuLevel,
  requiredCpuFeaturesForInsns,
  scanX64RequiredIsaBytes,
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
  profileById,
  type LeafProfile,
} from "../src/verify/isa-profile.ts";
import { classifyExactFormId, liftAndCheckX64 } from "../src/verify/lift-x64.ts";
import { decodeWithOracle } from "../src/verify/oracle-x64.ts";
import { verifyLeafIr } from "../src/verify/shadow-ir.ts";

function hexBytes(hex: string): number[] {
  return hex
    .trim()
    .split(/\s+/)
    .map((b) => Number.parseInt(b, 16));
}

function sha256Hex(bytes: readonly number[]): string {
  return "sha256:" + createHash("sha256").update(Uint8Array.from(bytes)).digest("hex");
}

function assertBothDecodersAcceptAndAgree(hex: string, expectedFormKey: string): void {
  const bytes = hexBytes(hex);
  const dec = decodeLeaf(bytes);
  assert.equal(dec.ok, true, `primary decoder failed on "${hex}": ${dec.ok ? "" : dec.message}`);
  if (!dec.ok) return;
  const orc = decodeWithOracle(bytes);
  assert.equal(orc.ok, true, `oracle decoder failed on "${hex}": ${orc.ok ? "" : orc.message}`);
  if (!orc.ok) return;
  const cc = crossCheck(bytes, dec.insns);
  assert.equal(cc.ok, true, `crossCheck failed on "${hex}": ${cc.ok ? "" : cc.message}`);
  assert.equal(deriveX64FormKeyFromDecoded(dec.insns[0]!), expectedFormKey, `decoded formKey for "${hex}"`);
  assert.equal(deriveX64FormKeyFromOracle(orc.insns[0]!), expectedFormKey, `oracle formKey for "${hex}"`);
}

function assertBothDecodersReject(hex: string, label: string): void {
  const bytes = hexBytes(hex);
  const dec = decodeLeaf(bytes);
  assert.equal(dec.ok, false, `primary decoder must reject ${label} ("${hex}")`);
  const orc = decodeWithOracle(bytes);
  assert.equal(orc.ok, false, `oracle decoder must reject ${label} ("${hex}")`);
}

function assertVerifiedWithIrParity(hex: string, profile: LeafProfile, label: string): void {
  const bytes = hexBytes(hex);
  const vr = verifyLeaf(bytes, profile);
  assert.equal(vr.ok, true, `${label} failed verifyLeaf under ${profile.id}: ${vr.ok ? "" : `${vr.code}: ${vr.message}`}`);
  const ir = verifyLeafIr(bytes, profile);
  assert.equal(ir.ok, true, `${label} failed verifyLeafIr under ${profile.id}: ${ir.ok ? "" : `${ir.code}: ${ir.message}`}`);
}

function makeCtContract(
  bytes: readonly number[],
  profileId: string,
  clobbers: readonly string[],
  stackBytes: number = 0,
): string {
  const allRegs = ["rax", "rcx", "rdx", "rsi", "rdi", "r8", "r9", "r10", "r11", "rbx", "rbp", "r12", "r13", "r14", "r15", "rsp", "flags"];
  const clobSet = new Set(clobbers);
  const preserves = allRegs.filter((r) => !clobSet.has(r));
  return JSON.stringify({
    schema: "zerolang-contract-v1",
    id: "test/x64_ext_ct",
    version: "0.0.0",
    target: "linux-x86_64",
    isa_profile: profileId,
    verification_mode: "self_verified",
    code_sha256: sha256Hex(bytes),
    code_bytes: bytes.length,
    rodata: null,
    allowed_entry_offsets: [0],
    abi: {
      params: [
        { reg: "rdi", name: "a", kind: "int", width: 64, signed: false, min: 0, max: "profile.max_input_bytes" },
        { reg: "rsi", name: "b", kind: "int", width: 64, signed: false, min: 0, max: "profile.max_input_bytes" },
      ],
      returns: [
        { reg: "rax", name: "out", kind: "int", width: 64, signed: false, min: 0, max: "profile.max_input_bytes" },
      ],
      clobbers,
      preserves,
      stack_bytes: stackBytes,
      stack_align: 8,
    },
    memory: { side_effect_class: "pure", disjoint_pairs: [], writes_only_declared_params: true },
    termination: { kind: "straight_line" },
  });
}

test("ADX (adcx/adox): dual-decode, +adx gating, CPUID feature bit, bounds, and DOITM v2 CT", () => {
  // Positive decoding + oracle + formKey across 32/64-bit, extended regs, and memory operands
  assertBothDecodersAcceptAndAgree("66 0f 38 f6 c1", "base:adcx:reg"); // adcx eax, ecx
  assertBothDecodersAcceptAndAgree("66 48 0f 38 f6 c1", "base:adcx:reg"); // adcx rax, rcx
  assertBothDecodersAcceptAndAgree("66 45 0f 38 f6 c1", "base:adcx:reg"); // adcx r8d, r9d
  assertBothDecodersAcceptAndAgree("66 4d 0f 38 f6 c1", "base:adcx:reg"); // adcx r8, r9
  assertBothDecodersAcceptAndAgree("66 48 0f 38 f6 07", "base:adcx:mem"); // adcx rax, [rdi]
  assertBothDecodersAcceptAndAgree("66 42 0f 38 f6 04 0f", "base:adcx:mem"); // adcx eax, [rdi+r9*1]
  assertBothDecodersAcceptAndAgree("f3 0f 38 f6 c1", "base:adox:reg"); // adox eax, ecx
  assertBothDecodersAcceptAndAgree("f3 48 0f 38 f6 c1", "base:adox:reg"); // adox rax, rcx
  assertBothDecodersAcceptAndAgree("f3 45 0f 38 f6 c1", "base:adox:reg"); // adox r8d, r9d
  assertBothDecodersAcceptAndAgree("f3 4d 0f 38 f6 c1", "base:adox:reg"); // adox r8, r9
  assertBothDecodersAcceptAndAgree("f3 48 0f 38 f6 07", "base:adox:mem"); // adox rax, [rdi]

  // Verify decoded metadata & CPU feature requirements
  const adxSample = hexBytes("66 48 0f 38 f6 c1 f3 48 0f 38 f6 c2 c3");
  const dec = decodeLeaf(adxSample);
  assert.equal(dec.ok, true);
  if (!dec.ok) return;
  assert.equal(dec.insns[0]!.opClass, "adx");
  assert.equal(dec.insns[0]!.opName, "adcx");
  assert.equal(dec.insns[0]!.opWidth, 64);
  assert.equal(dec.insns[0]!.flagEffect, "clobber");
  assert.equal(dec.insns[1]!.opClass, "adx");
  assert.equal(dec.insns[1]!.opName, "adox");
  assert.deepEqual(requiredCpuFeaturesForInsns(dec.insns, "linux-x86_64"), ["adx"]);
  assert.equal(maxRequiredCpuLevel(dec.insns, "linux-x86_64"), "x86-64-v1");
  const scanned = scanX64RequiredIsaBytes(adxSample, true);
  assert.equal(scanned.ok, true);
  if (scanned.ok) {
    assert.equal((scanned.featuresMask & X64_FEAT_ADX) !== 0, true);
  }

  // Positive verification under +adx profiles (dual-carry-chain with guarded memory read):
  // cmp rsi, 8 (48 83 fe 08); jb +15 (72 0f); xor eax, eax (31 c0);
  // adcx rax, [rdi] (66 48 0f 38 f6 07); adox rax, rsi (f3 48 0f 38 f6 c6); ret (c3);
  // xor eax, eax (31 c0); ret (c3)
  const bignumHex = "48 83 fe 08 72 0f 31 c0 66 48 0f 38 f6 07 f3 48 0f 38 f6 c6 c3 31 c0 c3";
  const funcV2Adx = profileById("zerolang-func-v2+adx");
  const funcV3Adx = profileById("zerolang-func-v3+adx");
  const avx2V2Adx = profileById("zerolang-avx2-v2+adx");
  assert.ok(funcV2Adx !== null && funcV3Adx !== null && avx2V2Adx !== null);
  assertVerifiedWithIrParity(bignumHex, funcV2Adx, "bignum adcx/adox");
  assertVerifiedWithIrParity(bignumHex, funcV3Adx, "bignum adcx/adox func-v3+adx");
  assertVerifiedWithIrParity(bignumHex, avx2V2Adx, "bignum adcx/adox avx2-v2+adx");

  // Negative: profiles without +adx and pure v1 leaves refuse adcx/adox with requiredProfile
  const leafAdx = profileById("zerolang-leaf-v1+adx");
  assert.ok(leafAdx !== null);
  for (const prof of [LEAF_PROFILE, leafAdx, FUNC_V2_PROFILE, FUNC_V3_PROFILE, AVX2_PROFILE]) {
    const r = verifyLeaf(adxSample, prof);
    assert.equal(r.ok, false, `adcx must be refused under ${prof.id}`);
    if (!r.ok) {
      assert.equal(r.code, "opcode-not-allowed");
      assert.equal(r.requiredProfile, "zerolang-func-v2+adx");
    }
  }

  // Negative: unguarded memory source fails memory bounds
  const unguardedMem = hexBytes("31 c0 66 48 0f 38 f6 07 c3");
  const rOob = verifyLeaf(unguardedMem, funcV2Adx);
  assert.equal(rOob.ok, false);
  if (!rOob.ok) assert.equal(rOob.code, "illegal-memory-access");

  // Negative: malformed / invalid prefix encodings rejected by BOTH decoders
  assertBothDecodersReject("0f 38 f6 c1", "adx without 66/f3");
  assertBothDecodersReject("f2 0f 38 f6 c1", "adx with f2");
  assertBothDecodersReject("66 f3 0f 38 f6 c1", "adx with both 66 and f3");
  assertBothDecodersReject("f3 66 0f 38 f6 c1", "adx with f3 then 66");
  assertBothDecodersReject("f0 66 0f 38 f6 07", "lock adcx");
  assertBothDecodersReject("f0 f3 0f 38 f6 07", "lock adox");
  assertBothDecodersReject("66 40 0f 38 f6 c1", "adcx redundant empty REX 0x40");
  assertBothDecodersReject("f3 40 0f 38 f6 c1", "adox redundant empty REX 0x40");
  assertBothDecodersReject("66 42 0f 38 f6 c1", "adcx redundant REX.X without SIB");
  assertBothDecodersReject("66 0f 38 f6", "truncated adcx");

  // Side-channel DOITM v2: secret inputs through adcx/adox taint CF (adcx) and OF (adox);
  // failing to wipe flags is caught, and wiping flags via `xor ecx, ecx; add ecx, 0` proves
  // under `x86_64-doitm-v2` while frozen `x86_64-doitm-v1` stays fail-closed.
  // xor eax, eax (31 c0); adcx rax, rdi (66 48 0f 38 f6 c7); adox rax, rsi (f3 48 0f 38 f6 c6);
  // xor ecx, ecx (31 c9); add ecx, 0 (83 c1 00); ret (c3)
  const ctBytes = hexBytes("31 c0 66 48 0f 38 f6 c7 f3 48 0f 38 f6 c6 31 c9 83 c1 00 c3");
  const ver = verifyLeafWithStates(ctBytes, funcV2Adx);
  assert.equal(ver.ok, true);
  if (ver.ok) {
    const cText = makeCtContract(ctBytes, "zerolang-func-v2+adx", ["rax", "rcx", "flags"]);
    const cParsed = parseJson(cText);
    assert.equal(cParsed.ok, true);
    if (!cParsed.ok) return;
    const cVal = validateContract(cParsed.value);
    assert.equal(cVal.ok, true, cVal.ok ? "" : JSON.stringify(cVal.errors));
    if (cVal.ok) {
      const secSpec = parseAndValidateSpec(
        JSON.stringify({
          schema: "zerolang-spec-v1",
          secrets: {
            params: [{ name: "a", scope: "value" }],
            returns: [{ name: "out", classification: "secret" }],
            erase: {},
          },
          requires: [],
          ensures: [{ op: "lit", sort: "bool", v: true }],
        }),
        cText,
      );
      assert.equal(secSpec.ok, true);
      if (secSpec.ok) {
        const scV2 = verifySideChannelX64(ver.insns, ver.states, secSpec.spec, cVal.value, null, funcV2Adx, "x86_64-doitm-v2", MAX_TAINT_MEMORY_BYTES);
        assert.equal(scV2.ok, true, scV2.ok ? "" : scV2.message);
        const scV1 = verifySideChannelX64(ver.insns, ver.states, secSpec.spec, cVal.value, null, funcV2Adx, "x86_64-doitm-v1", MAX_TAINT_MEMORY_BYTES);
        assert.equal(scV1.ok, false, "frozen x86_64-doitm-v1 must fail closed on adcx/adox");
      }
    }
  }
});

test("BMI2 (pdep/pext): dual-decode, operand order, avx2 gating, VEX.L=1 #UD, and variable-latency CT", () => {
  // Positive decoding + oracle + formKey (Intel order: dst=reg, src=vvvv, mask=rm)
  assertBothDecodersAcceptAndAgree("c4 e2 73 f5 c2", "vex:pdep:reg"); // pdep eax, ecx, edx
  assertBothDecodersAcceptAndAgree("c4 e2 f3 f5 c2", "vex:pdep:reg"); // pdep rax, rcx, rdx
  assertBothDecodersAcceptAndAgree("c4 e2 72 f5 c2", "vex:pext:reg"); // pext eax, ecx, edx
  assertBothDecodersAcceptAndAgree("c4 e2 f2 f5 c2", "vex:pext:reg"); // pext rax, rcx, rdx
  assertBothDecodersAcceptAndAgree("c4 e2 f3 f5 07", "vex:pdep:mem"); // pdep rax, rcx, [rdi]
  assertBothDecodersAcceptAndAgree("c4 e2 f2 f5 07", "vex:pext:mem"); // pext rax, rcx, [rdi]
  assertBothDecodersAcceptAndAgree("c4 42 b3 f5 c2", "vex:pdep:reg"); // pdep r8, r9, r10

  // Verify exact operand order (dst=ModRM.reg, srcReg=VEX.vvvv, srcReg2=ModRM.rm) & flagEffect="none"
  const dec = decodeLeaf(hexBytes("c4 e2 f3 f5 c2 c4 e2 f2 f5 c2"));
  assert.equal(dec.ok, true);
  if (!dec.ok) return;
  const pdepInsn = dec.insns[0]!;
  const pextInsn = dec.insns[1]!;
  assert.equal(pdepInsn.opClass, "bmi");
  assert.equal(pdepInsn.opName, "pdep");
  assert.equal(pdepInsn.dstReg, "rax");
  assert.equal(pdepInsn.srcReg, "rcx");
  assert.equal(pdepInsn.srcReg2, "rdx");
  assert.equal(pdepInsn.opWidth, 64);
  assert.equal(pdepInsn.flagEffect, "none");
  assert.equal(pextInsn.opName, "pext");
  assert.equal(pextInsn.dstReg, "rax");
  assert.equal(pextInsn.srcReg, "rcx");
  assert.equal(pextInsn.srcReg2, "rdx");
  assert.equal(pextInsn.flagEffect, "none");
  assert.equal(maxRequiredCpuLevel(dec.insns, "linux-x86_64"), "x86-64-v3");

  // Positive verification under avx2-v1 and avx2-v2 (with guarded memory read):
  // cmp rsi, 8 (48 83 fe 08); jb +11 (72 0b);
  // pdep rax, rsi, [rdi] (c4 e2 cb f5 07); pext rax, rax, rsi (c4 e2 fa f5 c6); ret (c3);
  // xor eax, eax (31 c0); ret (c3)
  const pdepPextHex = "48 83 fe 08 72 0b c4 e2 cb f5 07 c4 e2 fa f5 c6 c3 31 c0 c3";
  assertVerifiedWithIrParity(pdepPextHex, AVX2_PROFILE, "pdep/pext avx2-v1");
  assertVerifiedWithIrParity(pdepPextHex, AVX2_V2_PROFILE, "pdep/pext avx2-v2");

  // Negative: refused below zerolang-avx2-v1
  const regSeq = hexBytes("c4 e2 c3 f5 c6 c4 e2 fa f5 c6 c3"); // pdep rax, rdi, rsi; pext rax, rax, rsi; ret
  for (const prof of [LEAF_PROFILE, FUNC_V2_PROFILE, FUNC_V3_PROFILE, SIMD_PROFILE, SSE4_PROFILE]) {
    const r = verifyLeaf(regSeq, prof);
    assert.equal(r.ok, false, `pdep must be refused under ${prof.id}`);
    if (!r.ok) {
      assert.equal(r.code, "opcode-not-allowed");
      assert.equal(r.requiredProfile, "zerolang-avx2-v1");
    }
  }

  // Negative: VEX.L=1 (#UD per Intel SDM) and legacy prefix before VEX rejected by BOTH decoders
  assertBothDecodersReject("c4 e2 f7 f5 c2", "pdep with VEX.L=1");
  assertBothDecodersReject("c4 e2 f6 f5 c2", "pext with VEX.L=1");
  assertBothDecodersReject("66 c4 e2 f3 f5 c2", "legacy 66 before VEX pdep");

  // Negative: unguarded memory read fails memory bounds
  const rOob = verifyLeaf(hexBytes("c4 e2 cb f5 07 c3"), AVX2_PROFILE);
  assert.equal(rOob.ok, false);
  if (!rOob.ok) assert.equal(rOob.code, "illegal-memory-access");

  // Side-channel DOITM v2: pdep/pext are variable-latency (refuse secret operand, allow public operands)
  // For public test: pdep/pext operate on public rdi (`a`), while secret rsi (`b`) is unused.
  const pubPdepSeq = hexBytes("c4 e2 c3 f5 c7 c4 e2 fa f5 c7 c3"); // pdep rax, rdi, rdi; pext rax, rax, rdi; ret
  const verSec = verifyLeafWithStates(regSeq, AVX2_PROFILE);
  const verPub = verifyLeafWithStates(pubPdepSeq, AVX2_PROFILE);
  assert.equal(verSec.ok, true);
  assert.equal(verPub.ok, true);
  if (verSec.ok && verPub.ok) {
    const cSecText = makeCtContract(regSeq, "zerolang-avx2-v1", ["rax"]);
    const cSecParsed = parseJson(cSecText);
    assert.equal(cSecParsed.ok, true);
    const cPubText = makeCtContract(pubPdepSeq, "zerolang-avx2-v1", ["rax"]);
    const cPubParsed = parseJson(cPubText);
    assert.equal(cPubParsed.ok, true);
    if (!cSecParsed.ok || !cPubParsed.ok) return;
    const cSecVal = validateContract(cSecParsed.value);
    const cPubVal = validateContract(cPubParsed.value);
    assert.equal(cSecVal.ok, true, cSecVal.ok ? "" : JSON.stringify(cSecVal.errors));
    assert.equal(cPubVal.ok, true, cPubVal.ok ? "" : JSON.stringify(cPubVal.errors));
    if (cSecVal.ok && cPubVal.ok) {
      const secSpec = parseAndValidateSpec(
        JSON.stringify({
          schema: "zerolang-spec-v1",
          secrets: { params: [{ name: "a", scope: "value" }], returns: [{ name: "out", classification: "secret" }], erase: {} },
          requires: [],
          ensures: [{ op: "lit", sort: "bool", v: true }],
        }),
        cSecText,
      );
      const pubSpec = parseAndValidateSpec(
        JSON.stringify({
          schema: "zerolang-spec-v1",
          secrets: { params: [{ name: "b", scope: "value" }], returns: [{ name: "out", classification: "public" }], erase: {} },
          requires: [],
          ensures: [{ op: "lit", sort: "bool", v: true }],
        }),
        cPubText,
      );
      assert.equal(secSpec.ok, true);
      assert.equal(pubSpec.ok, true);
      if (secSpec.ok && pubSpec.ok) {
        const scSec = verifySideChannelX64(verSec.insns, verSec.states, secSpec.spec, cSecVal.value, null, AVX2_PROFILE, "x86_64-doitm-v2", MAX_TAINT_MEMORY_BYTES);
        assert.equal(scSec.ok, false, "secret operand to pdep must fail closed under doitm-v2");
        if (!scSec.ok) assert.equal(scSec.code, "ct-secret-var-latency");
        const scPub = verifySideChannelX64(verPub.insns, verPub.states, pubSpec.spec, cPubVal.value, null, AVX2_PROFILE, "x86_64-doitm-v2", MAX_TAINT_MEMORY_BYTES);
        assert.equal(scPub.ok, true, scPub.ok ? "" : scPub.message);
      }
    }
  }
});

test("Memory fences (lfence/sfence/mfence): dual-decode, policy gating, exact lift, and invalid encodings", () => {
  assertBothDecodersAcceptAndAgree("0f ae e8", "base:lfence:none");
  assertBothDecodersAcceptAndAgree("0f ae f0", "base:mfence:none");
  assertBothDecodersAcceptAndAgree("0f ae f8", "base:sfence:none");

  const dec = decodeLeaf(hexBytes("0f ae e8 0f ae f0 0f ae f8"));
  assert.equal(dec.ok, true);
  if (!dec.ok) return;
  const liftedFences = liftAndCheckX64(dec.insns);
  assert.equal(liftedFences.ok, true);
  if (liftedFences.ok) {
    for (let i = 0; i < dec.insns.length; i++) {
      const fInsn: DecodedInsn = dec.insns[i]!;
      const fLifted: LiftedInsn = liftedFences.lifted[i]!;
      assert.equal(fInsn.opClass, "barrier");
      assert.equal(fInsn.flagEffect, "none");
      assert.deepEqual(fInsn.readsRegs, []);
      assert.deepEqual(fInsn.writesRegs, []);
      assert.deepEqual(fInsn.memAccess, []);
      assert.equal(fLifted.tier, "exact");
      assert.equal(classifyExactFormId(fInsn, fLifted), `barrier/${fInsn.opName}`);
    }
  }

  // Positive: lfence admitted generally (including zerolang-leaf-v1)
  const lfenceHex = "0f ae e8 31 c0 c3";
  assertVerifiedWithIrParity(lfenceHex, LEAF_PROFILE, "lfence in leaf-v1");
  assertVerifiedWithIrParity(lfenceHex, FUNC_V2_PROFILE, "lfence in func-v2");

  // Positive: sfence and mfence admitted under +atomic (func-v2+atomic and above)
  const funcV2Atomic = profileById("zerolang-func-v2+atomic");
  const avx2Atomic = profileById("zerolang-avx2-v1+atomic");
  const leafAtomic = profileById("zerolang-leaf-v1+atomic");
  assert.ok(funcV2Atomic !== null && avx2Atomic !== null && leafAtomic !== null);
  assertVerifiedWithIrParity("0f ae f8 0f ae f0 31 c0 c3", funcV2Atomic, "sfence/mfence in func-v2+atomic");
  assertVerifiedWithIrParity("0f ae f8 0f ae f0 31 c0 c3", avx2Atomic, "sfence/mfence in avx2-v1+atomic");

  // Negative: sfence and mfence refused without +atomic and on pure v1 leaves
  for (const hex of ["0f ae f8 31 c0 c3", "0f ae f0 31 c0 c3"]) {
    for (const prof of [LEAF_PROFILE, leafAtomic, FUNC_V2_PROFILE, FUNC_V3_PROFILE, AVX2_PROFILE]) {
      const r = verifyLeaf(hexBytes(hex), prof);
      assert.equal(r.ok, false, `"${hex}" must be refused under ${prof.id}`);
      if (!r.ok) {
        assert.equal(r.code, "opcode-not-allowed");
        assert.equal(r.requiredProfile, "zerolang-func-v2+atomic");
      }
    }
  }

  // Negative: non-canonical ModRM bytes, prefixes, and truncated forms rejected by BOTH decoders
  assertBothDecodersReject("66 0f ae e8", "66 lfence");
  assertBothDecodersReject("f3 0f ae e8", "f3 lfence");
  assertBothDecodersReject("f2 0f ae e8", "f2 lfence");
  assertBothDecodersReject("48 0f ae e8", "REX.W lfence");
  assertBothDecodersReject("40 0f ae f0", "empty REX mfence");
  assertBothDecodersReject("f0 0f ae f8", "lock sfence");
  assertBothDecodersReject("0f ae e9", "non-canonical lfence rm=1");
  assertBothDecodersReject("0f ae f1", "non-canonical mfence rm=1");
  assertBothDecodersReject("0f ae f9", "non-canonical sfence rm=1");
  assertBothDecodersReject("0f ae 07", "0f ae /0 memory form");
  assertBothDecodersReject("0f ae", "truncated 0f ae");
});

test("rcl / rcr: dual-decode, func-v3 gating, all count forms, and flag/CT specs", () => {
  // Positive decoding + oracle + formKey across 8/16/32/64-bit, count 1/imm8/CL, reg & mem
  assertBothDecodersAcceptAndAgree("d0 d0", "base:rcl:reg"); // rcl al, 1
  assertBothDecodersAcceptAndAgree("d0 d8", "base:rcr:reg"); // rcr al, 1
  assertBothDecodersAcceptAndAgree("66 d1 d0", "base:rcl:reg"); // rcl ax, 1
  assertBothDecodersAcceptAndAgree("d1 d0", "base:rcl:reg"); // rcl eax, 1
  assertBothDecodersAcceptAndAgree("48 d1 d0", "base:rcl:reg"); // rcl rax, 1
  assertBothDecodersAcceptAndAgree("48 d1 d8", "base:rcr:reg"); // rcr rax, 1
  assertBothDecodersAcceptAndAgree("c0 d0 03", "base:rcl:reg"); // rcl al, 3
  assertBothDecodersAcceptAndAgree("48 c1 d0 05", "base:rcl:reg"); // rcl rax, 5
  assertBothDecodersAcceptAndAgree("48 c1 d8 07", "base:rcr:reg"); // rcr rax, 7
  assertBothDecodersAcceptAndAgree("d2 d0", "base:rcl:reg"); // rcl al, cl
  assertBothDecodersAcceptAndAgree("48 d3 d0", "base:rcl:reg"); // rcl rax, cl
  assertBothDecodersAcceptAndAgree("48 d3 d8", "base:rcr:reg"); // rcr rax, cl
  assertBothDecodersAcceptAndAgree("48 d1 17", "base:rcl:mem"); // rcl qword [rdi], 1
  assertBothDecodersAcceptAndAgree("48 c1 1f 02", "base:rcr:mem"); // rcr qword [rdi], 2

  // Check shiftCountKind, flagEffect, and side-channel flag/latency specs
  const dec = decodeLeaf(hexBytes("48 d1 d0 48 c1 d8 03 48 d3 d0"));
  assert.equal(dec.ok, true);
  if (!dec.ok) return;
  assert.equal(dec.insns[0]!.opClass, "rotate");
  assert.equal(dec.insns[0]!.opName, "rcl");
  assert.equal(dec.insns[0]!.shiftCountKind, "one");
  assert.equal(dec.insns[0]!.flagEffect, "clobber");
  assert.equal(dec.insns[1]!.opName, "rcr");
  assert.equal(dec.insns[1]!.shiftCountKind, "imm");
  assert.equal(dec.insns[2]!.shiftCountKind, "reg");
  for (const insn of dec.insns) {
    assert.equal(lookupX64Latency(insn, "x86_64-doitm-v2"), "variable");
    const fs = lookupX64FlagSpec(insn);
    assert.ok(fs !== null && (fs.readMask & 1) !== 0, `${insn.opName} must read CF`);
  }

  // Positive: admitted in zerolang-func-v3 and v2 SIMD/AVX profiles
  const rclRcrHex = "f8 48 89 f8 48 d1 d0 48 c1 d8 01 c3"; // clc; mov rax, rdi; rcl rax, 1; rcr rax, 1; ret
  assertVerifiedWithIrParity(rclRcrHex, FUNC_V3_PROFILE, "rcl/rcr in func-v3");
  assertVerifiedWithIrParity(rclRcrHex, SIMD_V2_PROFILE, "rcl/rcr in simd-v2");
  assertVerifiedWithIrParity(rclRcrHex, AVX2_V2_PROFILE, "rcl/rcr in avx2-v2");

  // Negative: refused in leaf-v1, func-v2, and frozen v1 SIMD/AVX2 profiles (all lack X64_CAP_FUNC3)
  const rclOnlyHex = "48 89 f8 48 d1 d0 c3"; // mov rax, rdi; rcl rax, 1; ret
  for (const prof of [LEAF_PROFILE, FUNC_V2_PROFILE, SIMD_PROFILE, AVX2_PROFILE]) {
    const r = verifyLeaf(hexBytes(rclOnlyHex), prof);
    assert.equal(r.ok, false, `rcl/rcr must be refused under ${prof.id}`);
    if (!r.ok) {
      assert.equal(r.code, "opcode-not-allowed");
      assert.equal(r.requiredProfile, "zerolang-func-v3");
    }
  }

  // Negative: lock prefix and undefined group /6 rejected by BOTH decoders
  assertBothDecodersReject("f0 48 d1 17", "lock rcl [rdi], 1");
  assertBothDecodersReject("f0 48 d1 1f", "lock rcr [rdi], 1");
  assertBothDecodersReject("48 c1 f0 01", "shift group /6");

  // Side-channel DOITM v2 for rcl/rcr: destination is read-before-write alongside CF and count.
  // 1) Secret destination under public count (1) and public CF (`clc`) MUST fail CT (never relabeled public!).
  // clc (f8); mov rax, rdi (48 89 f8); rcl rax, 1 (48 d1 d0); ret (c3)
  const rclSecDstBytes = hexBytes("f8 48 89 f8 48 d1 d0 c3");
  const verRclSecDst = verifyLeafWithStates(rclSecDstBytes, FUNC_V3_PROFILE);
  assert.equal(verRclSecDst.ok, true);
  if (verRclSecDst.ok) {
    const cText = makeCtContract(rclSecDstBytes, "zerolang-func-v3", ["rax", "flags"]);
    const cParsed = parseJson(cText);
    assert.equal(cParsed.ok, true);
    if (cParsed.ok) {
      const cVal = validateContract(cParsed.value);
      assert.equal(cVal.ok, true, cVal.ok ? "" : JSON.stringify(cVal.errors));
      if (cVal.ok) {
        const secDstSpec = parseAndValidateSpec(
          JSON.stringify({
            schema: "zerolang-spec-v1",
            secrets: { params: [{ name: "a", scope: "value" }], returns: [{ name: "out", classification: "public" }], erase: {} },
            requires: [],
            ensures: [{ op: "lit", sort: "bool", v: true }],
          }),
          cText,
        );
        assert.equal(secDstSpec.ok, true);
        if (secDstSpec.ok) {
          const sc = verifySideChannelX64(verRclSecDst.insns, verRclSecDst.states, secDstSpec.spec, cVal.value, null, FUNC_V3_PROFILE, "x86_64-doitm-v2", MAX_TAINT_MEMORY_BYTES);
          assert.equal(sc.ok, false, "rcl on secret destination with public count and CF must fail CT");
          if (!sc.ok) assert.equal(sc.code, "ct-secret-var-latency");
        }
      }
    }
  }
  // 2) Secret destination under public CL count and public CF (`rcr rax, cl`) MUST fail CT.
  // clc (f8); mov ecx, 1 (b9 01 00 00 00); mov rax, rdi (48 89 f8); rcr rax, cl (48 d3 d8); ret (c3)
  const rcrSecDstClBytes = hexBytes("f8 b9 01 00 00 00 48 89 f8 48 d3 d8 c3");
  const verRcrSecDstCl = verifyLeafWithStates(rcrSecDstClBytes, FUNC_V3_PROFILE);
  assert.equal(verRcrSecDstCl.ok, true);
  if (verRcrSecDstCl.ok) {
    const cText = makeCtContract(rcrSecDstClBytes, "zerolang-func-v3", ["rax", "rcx", "flags"]);
    const cParsed = parseJson(cText);
    assert.equal(cParsed.ok, true);
    if (cParsed.ok) {
      const cVal = validateContract(cParsed.value);
      assert.equal(cVal.ok, true, cVal.ok ? "" : JSON.stringify(cVal.errors));
      if (cVal.ok) {
        const secDstSpec = parseAndValidateSpec(
          JSON.stringify({
            schema: "zerolang-spec-v1",
            secrets: { params: [{ name: "a", scope: "value" }], returns: [{ name: "out", classification: "public" }], erase: {} },
            requires: [],
            ensures: [{ op: "lit", sort: "bool", v: true }],
          }),
          cText,
        );
        assert.equal(secDstSpec.ok, true);
        if (secDstSpec.ok) {
          const sc = verifySideChannelX64(verRcrSecDstCl.insns, verRcrSecDstCl.states, secDstSpec.spec, cVal.value, null, FUNC_V3_PROFILE, "x86_64-doitm-v2", MAX_TAINT_MEMORY_BYTES);
          assert.equal(sc.ok, false, "rcr on secret destination with public CL count and CF must fail CT");
          if (!sc.ok) assert.equal(sc.code, "ct-secret-var-latency");
        }
      }
    }
  }
  // 3) Public destination under secret CF (`bt rdi, 0; rcl rax, 1`) MUST fail CT.
  // xor eax, eax (31 c0); bt rdi, 0 (48 0f ba e7 00); rcl rax, 1 (48 d1 d0); ret (c3)
  const rclSecCfBytes = hexBytes("31 c0 48 0f ba e7 00 48 d1 d0 c3");
  const verRclSecCf = verifyLeafWithStates(rclSecCfBytes, FUNC_V3_PROFILE);
  assert.equal(verRclSecCf.ok, true);
  if (verRclSecCf.ok) {
    const cText = makeCtContract(rclSecCfBytes, "zerolang-func-v3", ["rax", "flags"]);
    const cParsed = parseJson(cText);
    assert.equal(cParsed.ok, true);
    if (cParsed.ok) {
      const cVal = validateContract(cParsed.value);
      assert.equal(cVal.ok, true, cVal.ok ? "" : JSON.stringify(cVal.errors));
      if (cVal.ok) {
        const secCfSpec = parseAndValidateSpec(
          JSON.stringify({
            schema: "zerolang-spec-v1",
            secrets: { params: [{ name: "a", scope: "value" }], returns: [{ name: "out", classification: "secret" }], erase: {} },
            requires: [],
            ensures: [{ op: "lit", sort: "bool", v: true }],
          }),
          cText,
        );
        assert.equal(secCfSpec.ok, true);
        if (secCfSpec.ok) {
          const sc = verifySideChannelX64(verRclSecCf.insns, verRclSecCf.states, secCfSpec.spec, cVal.value, null, FUNC_V3_PROFILE, "x86_64-doitm-v2", MAX_TAINT_MEMORY_BYTES);
          assert.equal(sc.ok, false, "rcl with secret CF must fail CT");
          if (!sc.ok) assert.equal(sc.code, "ct-secret-var-latency");
        }
      }
    }
  }
  // 4) Public destination, public count, and public CF (secret param `b` unused) passes DOITM v2 CT.
  const verRclPub = verifyLeafWithStates(rclSecDstBytes, FUNC_V3_PROFILE);
  assert.equal(verRclPub.ok, true);
  if (verRclPub.ok) {
    const cText = makeCtContract(rclSecDstBytes, "zerolang-func-v3", ["rax", "flags"]);
    const cParsed = parseJson(cText);
    assert.equal(cParsed.ok, true);
    if (cParsed.ok) {
      const cVal = validateContract(cParsed.value);
      assert.equal(cVal.ok, true, cVal.ok ? "" : JSON.stringify(cVal.errors));
      if (cVal.ok) {
        const pubSpec = parseAndValidateSpec(
          JSON.stringify({
            schema: "zerolang-spec-v1",
            secrets: { params: [{ name: "b", scope: "value" }], returns: [{ name: "out", classification: "public" }], erase: {} },
            requires: [],
            ensures: [{ op: "lit", sort: "bool", v: true }],
          }),
          cText,
        );
        assert.equal(pubSpec.ok, true);
        if (pubSpec.ok) {
          const sc = verifySideChannelX64(verRclPub.insns, verRclPub.states, pubSpec.spec, cVal.value, null, FUNC_V3_PROFILE, "x86_64-doitm-v2", MAX_TAINT_MEMORY_BYTES);
          assert.equal(sc.ok, true, sc.ok ? "" : sc.message);
        }
      }
    }
  }
});

test("push imm: dual-decode, func-v2+ gating, exact 64-bit sign-extension IR, stack balance, and CT", () => {
  assertBothDecodersAcceptAndAgree("6a 2a", "base:push:imm"); // push 42
  assertBothDecodersAcceptAndAgree("6a 80", "base:push:imm"); // push -128
  assertBothDecodersAcceptAndAgree("68 78 56 34 12", "base:push:imm"); // push 0x12345678
  assertBothDecodersAcceptAndAgree("68 00 00 00 80", "base:push:imm"); // push -2147483648

  // Exact IR lifting and 64-bit sign extension evaluation
  const decNeg = decodeLeaf(hexBytes("6a 80 58 c3")); // push -128; pop rax; ret
  assert.equal(decNeg.ok, true);
  if (!decNeg.ok) return;
  const pushInsn = decNeg.insns[0]!;
  assert.equal(lookupX64FormPolicy(pushInsn)?.verifyProfileMin, "zerolang-func-v2");
  assert.equal(lookupX64FormPolicy(pushInsn)?.proveExact, true);
  const liftedNeg = liftAndCheckX64(decNeg.insns);
  assert.equal(liftedNeg.ok, true);
  if (!liftedNeg.ok) return;
  const liftedPush = liftedNeg.lifted[0]!;
  const liftedPop = liftedNeg.lifted[1]!;
  assert.equal(liftedPush.tier, "exact");
  assert.equal(classifyExactFormId(pushInsn, liftedPush), "push/imm");
  const st0 = createConcreteState(4096, u64FromLoHi(0x10000, 0));
  st0.regs[4] = u64FromLoHi(0x10100, 0); // rsp inside concrete scratch memory
  const st1 = evalX64Ir(liftedPush, st0);
  assert.equal(st1.ok, true);
  if (st1.ok) {
    const st2 = evalX64Ir(liftedPop, st1.state);
    assert.equal(st2.ok, true);
    if (st2.ok) {
      // -128 sign-extended to 64 bits = 0xffffffff_ffffff80
      assert.equal(st2.state.regs[0]!.lo, 0xffffff80);
      assert.equal(st2.state.regs[0]!.hi, 0xffffffff);
    }
  }

  // Positive: verified with shadow-IR parity in func-v2+ (both imm8 and imm32, positive & negative)
  assertVerifiedWithIrParity("6a 2a 58 c3", FUNC_V2_PROFILE, "push imm8 positive");
  assertVerifiedWithIrParity("6a 80 58 c3", FUNC_V2_PROFILE, "push imm8 negative");
  assertVerifiedWithIrParity("68 78 56 34 12 58 c3", FUNC_V2_PROFILE, "push imm32 positive");
  assertVerifiedWithIrParity("68 00 00 00 80 58 c3", FUNC_V3_PROFILE, "push imm32 negative");
  assertVerifiedWithIrParity("6a 07 58 c3", AVX2_PROFILE, "push imm8 in avx2-v1");

  // Negative: refused in zerolang-leaf-v1 with requiredProfile = zerolang-func-v2
  const rLeaf = verifyLeaf(hexBytes("6a 2a 58 c3"), LEAF_PROFILE);
  assert.equal(rLeaf.ok, false);
  if (!rLeaf.ok) {
    assert.equal(rLeaf.code, "opcode-not-allowed");
    assert.equal(rLeaf.requiredProfile, "zerolang-func-v2");
  }

  // Negative: unbalanced push imm fails stack balance
  const rUnbal = verifyLeaf(hexBytes("6a 2a 31 c0 c3"), FUNC_V2_PROFILE);
  assert.equal(rUnbal.ok, false);
  if (!rUnbal.ok) assert.equal(rUnbal.code, "stack-imbalance");

  // Negative: 16-bit push imm, REX-prefixed push imm, push rsp, push [mem], pop [mem] stay refused!
  assertBothDecodersReject("66 6a 01", "16-bit push imm8");
  assertBothDecodersReject("66 68 01 00", "16-bit push imm16");
  assertBothDecodersReject("48 6a 01", "REX.W push imm8");
  assertBothDecodersReject("48 68 01 00 00 00", "REX.W push imm32");
  const rPushRsp = verifyLeaf(hexBytes("54 58 c3"), FUNC_V2_PROFILE);
  assert.equal(rPushRsp.ok, false);
  if (!rPushRsp.ok) assert.equal(rPushRsp.code, "opcode-not-allowed");
  const rPushMem = verifyLeaf(hexBytes("ff 37 58 c3"), FUNC_V2_PROFILE);
  assert.equal(rPushMem.ok, false);
  if (!rPushMem.ok) assert.equal(rPushMem.code, "opcode-not-allowed");
  const rPopMem = verifyLeaf(hexBytes("6a 00 8f 07 c3"), FUNC_V2_PROFILE);
  assert.equal(rPopMem.ok, false);
  if (!rPopMem.ok) assert.equal(rPopMem.code, "opcode-not-allowed");

  // Side-channel CT: push imm pushes public taint (0) and overwrites a prior secret spill
  // push rdi (57); pop rax (58); push 0 (6a 00); pop rax (58); ret (c3)
  const ctPushBytes = hexBytes("57 58 6a 00 58 c3");
  const ver = verifyLeafWithStates(ctPushBytes, FUNC_V2_PROFILE);
  assert.equal(ver.ok, true);
  if (ver.ok) {
    const cText = makeCtContract(ctPushBytes, "zerolang-func-v2", ["rax"], 16);
    const cParsed = parseJson(cText);
    assert.equal(cParsed.ok, true);
    if (!cParsed.ok) return;
    const cVal = validateContract(cParsed.value);
    assert.equal(cVal.ok, true, cVal.ok ? "" : JSON.stringify(cVal.errors));
    if (cVal.ok) {
      const spec = parseAndValidateSpec(
        JSON.stringify({
          schema: "zerolang-spec-v1",
          secrets: {
            params: [{ name: "a", scope: "value" }],
            returns: [{ name: "out", classification: "public" }],
            erase: {},
          },
          requires: [],
          ensures: [{ op: "lit", sort: "bool", v: true }],
        }),
        cText,
      );
      assert.equal(spec.ok, true);
      if (spec.ok) {
        const sc = verifySideChannelX64(ver.insns, ver.states, spec.spec, cVal.value, null, FUNC_V2_PROFILE, "x86_64-doitm-v1", MAX_TAINT_MEMORY_BYTES);
        assert.equal(sc.ok, true, sc.ok ? "" : sc.message);
      }
    }
  }
});
