import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, rmSync, writeFileSync, mkdirSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { runCli } from "./harness.ts";
import { NON_OVERRIDABLE_CODES } from "../src/audit/exceptions.ts";
import { decodeLeaf } from "../src/verify/decode-x64.ts";
import { decodeArm64Leaf } from "../src/verify/decode-arm64.ts";
import { decodeWithOracle } from "../src/verify/oracle-x64.ts";
import { decodeArm64WithOracle } from "../src/verify/oracle-arm64.ts";
import { compareWithOracle, crossCheck } from "../src/verify/cross-check.ts";
import { compareWithArm64Oracle, crossCheckArm64 } from "../src/verify/cross-check-arm64.ts";
import { verifyLeaf, verifyLeafWithStates } from "../src/verify/index.ts";
import { verifyLeafIr } from "../src/verify/shadow-ir.ts";
import { liftX64Insns } from "../src/verify/lift-x64.ts";
import { createConcreteState, evalX64Program } from "../src/verify/eval-x64-ir.ts";
import {
  AVX2_PROFILE,
  AVX512_PROFILE,
  FUNC_V2_PROFILE,
  FUNC_V3_PROFILE,
  LEAF_PROFILE,
  SIMD_PROFILE,
  SSE4_PROFILE,
  profileById,
  profileVerdictFor,
} from "../src/verify/isa-profile.ts";
import {
  FUNC_ARM64_V2_PROFILE,
  LEAF_ARM64_PROFILE,
  NEON_ARM64_PROFILE,
  arm64ProfileById,
  arm64ProfileVerdictFor,
} from "../src/verify/isa-arm64.ts";
import { DEFAULT_LIMITS, runGuest } from "../src/host/guest-exec.ts";
import { AARCH64_ARCH, X86_64_ARCH } from "../src/arch/descriptor.ts";
import { profileForAbiForArch } from "../src/arch/dispatch.ts";
import {
  deriveX64FormKeyFromDecoded,
  deriveX64FormKeyFromOracle,
  formAdmittedByProfile,
  isProjectSupportedProfile,
  isProveFunctionalSupportedProfile,
  isX64FormCtEligible,
  lookupArm64FormPolicy,
  lookupX64FormPolicy,
  minCpuLevelForProfile,
  parseProfileSpec,
  profileAdmits,
  profileAllowsKmask,
  profileAllowsVector,
  profileScope,
  profileTracksVectorPartition,
  requiredCpuFeaturesForInsns,
  requiredProfileSpecForForm,
  type FormPolicyEntry,
} from "../src/verify/isa-policy.ts";
import { loadProject, rangeBoundsFor } from "../src/project/project.ts";
import {
  parseAndValidateSpec,
  verifySideChannelX64,
  type RoutineSpec,
} from "../src/experimental/prove/index.ts";
import { validateContract, type RoutineContract } from "../src/catalog/schema.ts";
import { parseJson } from "../src/catalog/json.ts";

function hexBytes(hex: string): number[] {
  return hex.trim().split(/\s+/).map((p) => Number.parseInt(p, 16));
}

test("per-form policy table and capability partial order behave deterministically", () => {
  assert.equal(profileAdmits("zerolang-avx2-v1", "zerolang-simd-v1"), true);
  assert.equal(profileAdmits("zerolang-avx2-v1", "zerolang-leaf-v1"), true);
  assert.equal(profileAdmits("zerolang-simd-v1", "zerolang-avx2-v1"), false);
  assert.equal(profileAdmits("zerolang-leaf-v1", "zerolang-func-v2"), false);
  assert.equal(profileAdmits("zerolang-neon-arm64-v1", "zerolang-leaf-arm64-v1"), true);
  assert.equal(profileAdmits("zerolang-leaf-arm64-v1", "zerolang-neon-arm64-v1"), false);
  assert.equal(profileAdmits("zerolang-avx2-v1", "zerolang-neon-arm64-v1"), false);

  assert.equal(profileScope("zerolang-avx512-v1"), "full");
  assert.equal(isProjectSupportedProfile("zerolang-avx512-v1"), true);
  assert.equal(isProveFunctionalSupportedProfile("zerolang-avx512-v1"), true);
  assert.equal(profileScope("zerolang-avx2-v1"), "full");
  assert.equal(isProjectSupportedProfile("zerolang-avx2-v1"), true);
  assert.equal(isProveFunctionalSupportedProfile("zerolang-avx2-v1"), true);
  assert.equal(NON_OVERRIDABLE_CODES.indexOf("profile-verify-only") >= 0, true);
});

test("vmovd (VEX.W=0) and vmovq (VEX.W=1) split cleanly in both decoders, formKey, and verifier", () => {
  // vmovd xmm0, eax (c5 f9 6e c0) | vmovq xmm0, rax (c4 e1 f9 6e c0)
  // vmovd eax, xmm0 (c5 f9 7e c0) | vmovq rax, xmm0 (c4 e1 f9 7e c0)
  // ret (c3)
  const cases: { name: string; hex: string; op: string; formKey: string }[] = [
    { name: "vmovd xmm0, eax", hex: "c5 f9 6e c0 c3", op: "vmovd", formKey: "vex:vmovd:reg" },
    { name: "vmovq xmm0, rax", hex: "c4 e1 f9 6e c0 c3", op: "vmovq", formKey: "vex:vmovq:reg" },
    { name: "vmovd eax, xmm0", hex: "c5 f9 7e c0 c3", op: "vmovd", formKey: "vex:vmovd:reg" },
    { name: "vmovq rax, xmm0", hex: "c4 e1 f9 7e c0 c3", op: "vmovq", formKey: "vex:vmovq:reg" },
  ];
  for (const c of cases) {
    const bytes = hexBytes(c.hex);
    const dec = decodeLeaf(bytes);
    assert.equal(dec.ok, true, c.name);
    if (!dec.ok) continue;
    const first = dec.insns[0]!;
    assert.equal(first.opName, c.op, `${c.name}: primary opName`);
    assert.equal(first.formKey, c.formKey, `${c.name}: primary formKey`);

    const ora = decodeWithOracle(bytes);
    assert.equal(ora.ok, true, `${c.name}: oracle ok`);
    if (!ora.ok) continue;
    assert.equal(ora.insns[0]!.mnemonic, c.op, `${c.name}: oracle mnemonic`);
    assert.equal(deriveX64FormKeyFromOracle(ora.insns[0]!), c.formKey, `${c.name}: oracle formKey`);

    const cc = crossCheck(bytes, dec.insns);
    assert.equal(cc.ok, true, `${c.name}: crossCheck`);

    const ver = verifyLeaf(bytes, AVX2_PROFILE);
    assert.equal(ver.ok, true, `${c.name}: verifyLeaf (${ver.code}: ${ver.message})`);
  }
});

test("formKey mismatch between primary and oracle decoders fails closed on both architectures", () => {
  // x86-64: xor eax, eax; ret
  const x64Bytes = hexBytes("31 c0 c3");
  const x64Dec = decodeLeaf(x64Bytes);
  const x64Ora = decodeWithOracle(x64Bytes);
  assert.equal(x64Dec.ok, true);
  assert.equal(x64Ora.ok, true);
  if (x64Dec.ok && x64Ora.ok) {
    assert.equal(compareWithOracle(x64Dec.insns, x64Ora.insns).length, 0);
    const mutated = x64Dec.insns.map((insn, idx) =>
      idx === 0 ? { ...insn, formKey: "base:xor:mem" } : insn,
    );
    const diffs = compareWithOracle(mutated, x64Ora.insns);
    assert.equal(diffs.length, 1);
    assert.equal(diffs[0]!.field, "formKey");
  }

  // AArch64: mov x0, #0; ret (00 00 80 d2 c0 03 5f d6)
  const armBytes = hexBytes("00 00 80 d2 c0 03 5f d6");
  const armDec = decodeArm64Leaf(armBytes);
  const armOra = decodeArm64WithOracle(armBytes);
  assert.equal(armDec.ok, true);
  assert.equal(armOra.ok, true);
  if (armDec.ok && armOra.ok) {
    assert.equal(crossCheckArm64(armBytes, armDec.insns).ok, true);
    assert.notEqual(lookupArm64FormPolicy(armDec.insns[0]!), null);
    const mutated = armDec.insns.map((insn, idx) =>
      idx === 0 ? { ...insn, formKey: "neon:mov:mem" } : insn,
    );
    const diffs = compareWithArm64Oracle(mutated, armOra.insns);
    assert.equal(diffs.length, 1);
    assert.equal(diffs[0]!.field, "formKey");
  }
});

test("unimplemented opcodes fail with non-overridable undecodable while decoded out-of-profile ops report requiredProfile", () => {
  // Unimplemented VEX instruction vtestps xmm0, xmm0; ret
  const unimpl = verifyLeaf(hexBytes("c4 e2 79 0e c0 c3"), AVX2_PROFILE);
  assert.equal(unimpl.ok, false);
  assert.equal(unimpl.code, "undecodable");
  assert.equal(unimpl.reason, "unimplemented-opcode");
  assert.equal(NON_OVERRIDABLE_CODES.indexOf(unimpl.code) >= 0, true);

  // Decoded VEX FP vaddps xmm0, xmm0, xmm0; ret is admitted under zerolang-avx2-v1 and reports requiredProfile under zerolang-simd-v1
  const vaddpsUnderAvx2 = verifyLeaf(hexBytes("c5 f8 58 c0 c3"), AVX2_PROFILE);
  assert.equal(vaddpsUnderAvx2.ok, true, `${vaddpsUnderAvx2.code}: ${vaddpsUnderAvx2.message}`);
  const vaddpsUnderSimd = verifyLeaf(hexBytes("c5 f8 58 c0 c3"), SIMD_PROFILE);
  assert.equal(vaddpsUnderSimd.ok, false);
  assert.equal(vaddpsUnderSimd.code, "opcode-not-allowed");
  assert.equal(vaddpsUnderSimd.requiredProfile, "zerolang-avx2-v1");

  // Decoded-but-unmapped VEX vphminposuw xmm0, xmm0; ret under zerolang-avx2-v1 -> opcode-not-allowed
  const vphminUnderAvx2 = verifyLeaf(hexBytes("c4 e2 79 41 c0 c3"), AVX2_PROFILE);
  assert.equal(vphminUnderAvx2.ok, false);
  assert.equal(vphminUnderAvx2.code, "opcode-not-allowed");

  // Decoded SSE2 movaps xmm0, xmm1; ret under zerolang-leaf-v1 -> opcode-not-allowed + requiredProfile
  const outOfProfile = verifyLeaf(hexBytes("0f 28 c1 c3"), LEAF_PROFILE);
  assert.equal(outOfProfile.ok, false);
  assert.equal(outOfProfile.code, "opcode-not-allowed");
  assert.equal(outOfProfile.requiredProfile, "zerolang-simd-v1");

  // Decoded AVX2 vpxor xmm0, xmm0, xmm0; ret under zerolang-simd-v1 -> opcode-not-allowed + requiredProfile
  const avxUnderSimd = verifyLeaf(hexBytes("c5 f9 ef c0 c3"), SIMD_PROFILE);
  assert.equal(avxUnderSimd.ok, false);
  assert.equal(avxUnderSimd.code, "opcode-not-allowed");
  assert.equal(avxUnderSimd.requiredProfile, "zerolang-avx2-v1");
});

test("zerolang-avx512-v1 full scope works for verify-leaf, projects, create, and functional prove", () => {
  // kxorw k1, k1, k1; ret
  const avx512Leaf = verifyLeaf(hexBytes("c5 f4 47 c9 c3"), AVX512_PROFILE);
  assert.equal(avx512Leaf.ok, true, `${avx512Leaf.code}: ${avx512Leaf.message}`);
  assert.equal(avx512Leaf.scope, undefined);
  assert.equal(avx512Leaf.project_and_prove_supported, undefined);

  // rangeBoundsFor supports zerolang-avx512-v1 with full profile bounds
  const bounds = rangeBoundsFor("linux-x86_64", "zerolang-avx512-v1");
  assert.equal(bounds.ok, true);
  if (bounds.ok) {
    assert.equal(bounds.profileId, "zerolang-avx512-v1");
  }

  const tmp = mkdtempSync(join(tmpdir(), "zl-isa-policy-"));
  try {
    // zero create --abi zerolang-avx512-v1 creates a valid project
    const createDir = join(tmp, "proj-create");
    const createRes = runCli([
      "create",
      createDir,
      "--target", "linux-x86_64",
      "--abi", "zerolang-avx512-v1",
      "--range", "r0:0:64",
      "--leaf", "c5 f4 47 c9 31 c0 c3",
      "--json",
    ]);
    assert.equal(createRes.status, 0, createRes.stdout + createRes.stderr);
    const createJson = JSON.parse(createRes.stdout) as { ok: boolean };
    assert.equal(createJson.ok, true);

    // loadProject on the created zerolang-avx512-v1 project loads cleanly
    const loaded = loadProject(createDir);
    assert.equal(loaded.ok, true);

    // zero --experimental=prove prove --profile zerolang-avx512-v1 --mode functional emits VCs cleanly
    const hexPath = join(tmp, "leaf.hex");
    const specPath = join(tmp, "spec.json");
    writeFileSync(hexPath, "c5 f4 47 c9 31 c0 c3\n");
    writeFileSync(
      specPath,
      JSON.stringify({
        schema: "zerolang-spec-v1",
        params: [],
        returns: [{ name: "out", sort: "u64" }],
        requires: [],
        ensures: [{ op: "eq", a: { op: "result", name: "out" }, b: { op: "result", name: "out" } }],
      }),
    );
    const proveRes = runCli([
      "--experimental=prove",
      "prove",
      "--hex", hexPath,
      "--spec", specPath,
      "--profile", "zerolang-avx512-v1",
      "--mode", "functional",
      "--solver", "none",
    ]);
    assert.equal(proveRes.status, 1, proveRes.stdout + proveRes.stderr);
    const proveJson = JSON.parse(proveRes.stdout) as { ok: boolean; verdict: string; code: string };
    assert.equal(proveJson.ok, false);
    assert.equal(proveJson.verdict, "UNPROVED");
    assert.equal(proveJson.code, "prove-no-solver");
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test("side-channel DOITM fix refuses secret popcnt/bextr/bzhi and allows public ones, and ctEligible gates unmodeled forms", () => {
  function makeCtContract(bytesHex: string): { contract: RoutineContract; contractText: string } {
    const raw = {
      schema: "zerolang-contract-v2",
      id: "test/ct_bitop",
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
        ],
        returns: [{ name: "out", reg: "rax", kind: "int", width: 64, signed: false, min: 0, max: 4294967295 }],
        clobbers: ["rax", "flags"],
        preserves: [
          "rsp", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15",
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

  function makeSpec(secretA: boolean, contractText: string): RoutineSpec {
    const raw = {
      schema: "zerolang-spec-v1",
      requires: [],
      ensures: [{ op: "eq", a: { op: "result", name: "out" }, b: { op: "result", name: "out" } }],
      secrets: {
        params: [{ name: secretA ? "a" : "c", scope: "value" }],
        returns: [{ name: "out", classification: "public" }],
        outputs: [],
        erase: { memory: [] },
      },
    };
    const parsed = parseAndValidateSpec(JSON.stringify(raw), contractText);
    assert.equal(parsed.ok, true, parsed.ok ? "" : JSON.stringify(parsed));
    if (!parsed.ok) throw new Error("invalid spec");
    return parsed.spec;
  }

  // popcnt rax, rdi; xor eax, eax; ret (f3 48 0f b8 c7 31 c0 c3)
  // bzhi rax, rdi, rsi; xor eax, eax; ret (c4 e2 c8 f5 c7 31 c0 c3)
  // bextr rax, rdi, rsi; xor eax, eax; ret (c4 e2 c8 f7 c7 31 c0 c3)
  const bitops = [
    { name: "popcnt", hex: "f3 48 0f b8 c7 31 c0 c3" },
    { name: "bzhi", hex: "c4 e2 c8 f5 c7 31 c0 c3" },
    { name: "bextr", hex: "c4 e2 c8 f7 c7 31 c0 c3" },
  ];

  for (const op of bitops) {
    const bytes = hexBytes(op.hex);
    const { contract, contractText } = makeCtContract(op.hex);
    const leaf = verifyLeafWithStates(bytes, AVX2_PROFILE, null, contract);
    assert.equal(leaf.ok, true, `${op.name}: verifyLeafWithStates failed (${leaf.result.code}: ${leaf.result.message})`);
    if (!leaf.ok) continue;

    // Secret operand MUST fail under x86_64-doitm-v1 AND x86_64-no-mul-v1
    const secretDoitm = verifySideChannelX64(leaf.insns, leaf.states, makeSpec(true, contractText), contract, null, AVX2_PROFILE, "x86_64-doitm-v1");
    assert.equal(secretDoitm.ok, false, `${op.name} on secret under doitm must fail`);
    if (!secretDoitm.ok) {
      assert.equal(secretDoitm.code, "ct-secret-var-latency", `${op.name} doitm code`);
    }
    const secretNoMul = verifySideChannelX64(leaf.insns, leaf.states, makeSpec(true, contractText), contract, null, AVX2_PROFILE, "x86_64-no-mul-v1");
    assert.equal(secretNoMul.ok, false, `${op.name} on secret under no-mul must fail`);

    // Public operand passes
    const publicDoitm = verifySideChannelX64(leaf.insns, leaf.states, makeSpec(false, contractText), contract, null, AVX2_PROFILE, "x86_64-doitm-v1");
    assert.equal(publicDoitm.ok, true, `${op.name} on public under doitm must pass: ${publicDoitm.ok ? "" : publicDoitm.message}`);
  }

  // Pre-lookup ctEligible gate rejects non-eligible forms (e.g. xadd), while bswap is now
  // admitted in zerolang-func-v3 and CT-eligible under x86_64-doitm-v2.
  const xaddDec = decodeLeaf(hexBytes("48 0f c1 c0 c3"));
  assert.equal(xaddDec.ok, true);
  if (xaddDec.ok) {
    const xaddForm = xaddDec.insns[0]!;
    assert.equal(deriveX64FormKeyFromDecoded(xaddForm), "base:xadd:reg");
    assert.equal(lookupX64FormPolicy(xaddForm)?.ctEligible, false);
    assert.equal(isX64FormCtEligible(xaddForm), false);
  }
  const bswapDec = decodeLeaf(hexBytes("48 0f c8 c3"));
  assert.equal(bswapDec.ok, true);
  if (bswapDec.ok) {
    const bswapForm = bswapDec.insns[0]!;
    assert.equal(deriveX64FormKeyFromDecoded(bswapForm), "base:bswap:reg");
    assert.equal(lookupX64FormPolicy(bswapForm)?.verifyProfileMin, "zerolang-func-v3");
    assert.equal(lookupX64FormPolicy(bswapForm)?.ctEligible, true);
    assert.equal(isX64FormCtEligible(bswapForm), true);
  }
});

test("formKey normalizes AArch64 bti variants, NEON lane operands, and x86-64 pushfq/popfq cleanly", () => {
  // AArch64 `bti c`, `bti j`, `bti jc` + `ret` must decode, cross-check, and verify in both profiles.
  const btiCases: { name: string; hex: string }[] = [
    { name: "bti c", hex: "5f 24 03 d5 c0 03 5f d6" },
    { name: "bti j", hex: "9f 24 03 d5 c0 03 5f d6" },
    { name: "bti jc", hex: "df 24 03 d5 c0 03 5f d6" },
  ];
  for (const c of btiCases) {
    const bytes = hexBytes(c.hex);
    const dec = decodeArm64Leaf(bytes);
    assert.equal(dec.ok, true, c.name);
    if (!dec.ok) continue;
    assert.equal(dec.insns[0]!.formKey, "base:bti:none", c.name);
    assert.equal(crossCheckArm64(bytes, dec.insns).ok, true, `${c.name}: crossCheckArm64`);
    assert.equal(verifyLeaf(bytes, LEAF_ARM64_PROFILE).ok, true, `${c.name}: leaf-arm64`);
    assert.equal(verifyLeaf(bytes, NEON_ARM64_PROFILE).ok, true, `${c.name}: neon-arm64`);
  }

  // AArch64 NEON lane extract `umov w0, v0.b[0]; ret` (00 3c 01 0e c0 03 5f d6) must classify as reg, not mem.
  const umovBytes = hexBytes("00 3c 01 0e c0 03 5f d6");
  const umovDec = decodeArm64Leaf(umovBytes);
  assert.equal(umovDec.ok, true);
  if (umovDec.ok) {
    assert.equal(umovDec.insns[0]!.formKey, "neon:umov:reg");
    const cc = crossCheckArm64(umovBytes, umovDec.insns);
    assert.equal(cc.ok, true, cc.ok ? "" : cc.message);
    const ver = verifyLeaf(umovBytes, NEON_ARM64_PROFILE);
    assert.equal(ver.ok, true, `${ver.code}: ${ver.message}`);
  }

  // x86-64 `pushfq` (9c) and `popfq` (9d) must agree across primary and oracle formKeys (no decoder-disagreement).
  for (const [name, hex, expectedKey] of [
    ["pushfq", "9c c3", "base:pushf:none"],
    ["popfq", "9d c3", "base:popf:none"],
  ] as const) {
    const bytes = hexBytes(hex);
    const dec = decodeLeaf(bytes);
    assert.equal(dec.ok, true, name);
    if (!dec.ok) continue;
    assert.equal(dec.insns[0]!.formKey, expectedKey, name);
    const cc = crossCheck(bytes, dec.insns);
    assert.equal(cc.ok, true, cc.ok ? "" : `${name}: ${cc.message}`);
  }
});

test("capability lattice parses, canonicalizes, and refuses unknown, duplicate, or cross-arch features", () => {
  const plain = parseProfileSpec("zerolang-avx2-v1");
  assert.deepEqual(plain, {
    arch: "linux-x86_64",
    base: "zerolang-avx2-v1",
    features: [],
    canonicalId: "zerolang-avx2-v1",
  });

  const multi = parseProfileSpec("zerolang-avx2-v1+aes+atomic+adx");
  assert.deepEqual(multi, {
    arch: "linux-x86_64",
    base: "zerolang-avx2-v1",
    features: ["adx", "aes", "atomic"],
    canonicalId: "zerolang-avx2-v1+adx+aes+atomic",
  });

  const armMulti = parseProfileSpec("zerolang-neon-arm64-v1+lse+aes");
  assert.deepEqual(armMulti, {
    arch: "linux-aarch64",
    base: "zerolang-neon-arm64-v1",
    features: ["aes", "lse"],
    canonicalId: "zerolang-neon-arm64-v1+aes+lse",
  });

  // Fail closed on unknown bases, unknown features, duplicates, empty segments, and cross-arch features.
  for (const bad of [
    "",
    "zerolang-unknown-v1",
    "zerolang-leaf-v1+",
    "+atomic",
    "zerolang-avx2-v1++atomic",
    "zerolang-avx2-v1+bogus",
    "zerolang-avx2-v1+atomic+atomic",
    "zerolang-avx2-v1+lse",
    "zerolang-avx2-v1+sve",
    "zerolang-neon-arm64-v1+adx",
    "zerolang-neon-arm64-v1+vnni",
    "zerolang-neon-arm64-v1+atomic+atomic",
  ]) {
    assert.equal(parseProfileSpec(bad), null, `expected parseProfileSpec(${bad}) to be null`);
    assert.equal(profileById(bad), null, `expected profileById(${bad}) to be null`);
    assert.equal(arm64ProfileById(bad), null, `expected arm64ProfileById(${bad}) to be null`);
    assert.equal(profileAdmits(bad, "zerolang-leaf-v1"), false, `unknown caller ${bad} must not admit`);
    assert.equal(profileAdmits("zerolang-avx512-v1", bad), false, `unknown callee ${bad} must not be admitted`);
  }

  // Orthogonal features are non-comparable; higher base rank never implies an orthogonal feature.
  assert.equal(profileAdmits("zerolang-avx2-v1+atomic+aes", "zerolang-simd-v1+atomic"), true);
  assert.equal(profileAdmits("zerolang-avx2-v1+aes+atomic", "zerolang-avx2-v1+atomic+aes"), true);
  assert.equal(profileAdmits("zerolang-avx2-v1+atomic", "zerolang-avx2-v1+aes"), false);
  assert.equal(profileAdmits("zerolang-avx512-v1", "zerolang-func-v2+atomic"), false);
  assert.equal(profileAdmits("zerolang-avx2-v1+atomic+aes", "zerolang-avx2-v1+atomic+sha"), false);
  assert.equal(profileAdmits("zerolang-neon-arm64-v1+lse+aes", "zerolang-leaf-arm64-v1+lse"), true);
  assert.equal(profileAdmits("zerolang-neon-arm64-v1", "zerolang-leaf-arm64-v1+lse"), false);
  assert.equal(profileAdmits("zerolang-avx2-v1+atomic", "zerolang-neon-arm64-v1+atomic"), false);

  // Derived profile objects preserve exact base singletons when no features are attached.
  assert.equal(profileById("zerolang-avx2-v1"), AVX2_PROFILE);
  assert.equal(profileById("zerolang-sse4-v1"), SSE4_PROFILE);
  assert.equal(arm64ProfileById("zerolang-neon-arm64-v1"), NEON_ARM64_PROFILE);
  const derivedX64 = profileById("zerolang-avx2-v1+aes+atomic");
  assert.notEqual(derivedX64, null);
  assert.equal(derivedX64?.id, "zerolang-avx2-v1+aes+atomic");
  assert.equal(derivedX64?.maxLeafBytes, AVX2_PROFILE.maxLeafBytes);
  assert.equal(profileForAbiForArch(X86_64_ARCH, "zerolang-avx2-v1+aes+atomic")?.id, "zerolang-avx2-v1+aes+atomic");
  assert.equal(profileForAbiForArch(X86_64_ARCH, "zerolang-catalog-v1"), null);
  assert.equal(profileForAbiForArch(AARCH64_ARCH, "zerolang-neon-arm64-v1+lse")?.id, "zerolang-neon-arm64-v1+lse");
  assert.equal(profileForAbiForArch(AARCH64_ARCH, "zerolang-avx2-v1+atomic"), null);

  // Vector, kmask, and CPU-level helpers respect the base profile on feature-bearing specs.
  assert.equal(profileAllowsVector("zerolang-avx2-v1+atomic+aes"), true);
  assert.equal(profileAllowsVector("zerolang-func-v2+atomic"), false);
  assert.equal(profileAllowsVector("zerolang-avx2-v1+bogus"), false);
  assert.equal(profileTracksVectorPartition("zerolang-simd-v1+atomic"), true);
  assert.equal(profileTracksVectorPartition("zerolang-avx512-v1+vnni"), false);
  assert.equal(profileAllowsKmask("zerolang-avx512-v1+vnni"), true);
  assert.equal(profileAllowsKmask("zerolang-avx2-v1+vnni"), false);
  assert.equal(minCpuLevelForProfile("zerolang-avx2-v1+aes"), "x86-64-v3");
  assert.equal(minCpuLevelForProfile("zerolang-avx512-v1+bitalg"), "x86-64-v4");
  assert.equal(minCpuLevelForProfile("zerolang-neon-arm64-v1+lse"), "armv8-a");

  // Per-form requiredProfileFeatures containment helper (independent of base rank).
  const vnniEntry: FormPolicyEntry = {
    verifyProfileMin: "zerolang-avx512-v1",
    requiredCpuLevel: "x86-64-v4",
    requiredProfileFeatures: ["vnni"],
    requiredCpuFeatures: ["avx512_vnni"],
    proveExact: true,
    ctEligible: false,
  };
  assert.equal(requiredProfileSpecForForm(vnniEntry), "zerolang-avx512-v1+vnni");
  assert.equal(formAdmittedByProfile("zerolang-avx512-v1", vnniEntry), false);
  assert.equal(formAdmittedByProfile("zerolang-avx512-v1+bitalg", vnniEntry), false);
  assert.equal(formAdmittedByProfile("zerolang-avx512-v1+vnni", vnniEntry), true);
  assert.equal(formAdmittedByProfile("zerolang-avx2-v1+vnni", vnniEntry), false);
});

test("LOCK-prefixed x86-64 forms resolve through isa-policy, require func-v2+atomic, and keep lock bts/adc permanently refused", () => {
  // lock add dword ptr [rdi], eax; ret (f0 01 07 c3)
  // lock xadd qword ptr [rdi], rax; ret (f0 48 0f c1 07 c3)
  // lock cmpxchg qword ptr [rdi], rsi; ret (f0 48 0f b1 37 c3)
  for (const [name, hex, expectedKey] of [
    ["lock add", "f0 01 07 c3", "base:add:mem:lock"],
    ["lock xadd", "f0 48 0f c1 07 c3", "base:xadd:mem:lock"],
    ["lock cmpxchg", "f0 48 0f b1 37 c3", "base:cmpxchg:mem:lock"],
  ] as const) {
    const dec = decodeLeaf(hexBytes(hex));
    assert.equal(dec.ok, true, name);
    if (!dec.ok) continue;
    const insn = dec.insns[0]!;
    assert.equal(insn.formKey, expectedKey, `${name}: formKey`);
    const entry = lookupX64FormPolicy(insn);
    assert.notEqual(entry, null, `${name}: policy entry present`);
    assert.equal(entry?.verifyProfileMin, "zerolang-func-v2", `${name}: admitted from func-v2+atomic`);
    assert.deepEqual(entry?.requiredProfileFeatures, ["atomic"], `${name}: tagged with atomic feature`);
    assert.equal(entry?.proveExact, false, `${name}: proveExact false`);
    assert.equal(entry?.ctEligible, false, `${name}: ctEligible false`);

    const vLeaf = profileVerdictFor("zerolang-leaf-v1", insn);
    assert.equal(vLeaf.ok, false);
    if (!vLeaf.ok) {
      assert.equal(vLeaf.code, "opcode-not-allowed");
      assert.match(vLeaf.message, /lock prefix/);
    }
    const vLeafAtomic = profileVerdictFor("zerolang-leaf-v1+atomic", insn);
    assert.equal(vLeafAtomic.ok, false, `${name}: leaf-v1+atomic must stay refused`);
    const vFuncNoAtomic = profileVerdictFor("zerolang-func-v2", insn);
    assert.equal(vFuncNoAtomic.ok, false, `${name}: func-v2 without +atomic must stay refused`);
    if (!vFuncNoAtomic.ok) {
      assert.equal(vFuncNoAtomic.requiredProfile, "zerolang-func-v2+atomic");
    }
    const vAtomic = profileVerdictFor("zerolang-func-v2+atomic", insn);
    assert.equal(vAtomic.ok, true, `${name}: func-v2+atomic admits bounded lock RMW`);
    assert.deepEqual(requiredCpuFeaturesForInsns(dec.insns, "linux-x86_64"), []);
  }

  // Unknown profile feature fails closed in profileVerdictFor on both architectures.
  const xorDec = decodeLeaf(hexBytes("31 c0 c3"));
  assert.equal(xorDec.ok, true);
  if (xorDec.ok) {
    const badX64 = profileVerdictFor("zerolang-leaf-v1+unknown", xorDec.insns[0]!);
    assert.equal(badX64.ok, false);
    if (!badX64.ok) assert.match(badX64.message, /unknown ISA profile/);
  }
  const armDec = decodeArm64Leaf(hexBytes("00 00 80 d2 c0 03 5f d6"));
  assert.equal(armDec.ok, true);
  if (armDec.ok) {
    const badArm = arm64ProfileVerdictFor("zerolang-leaf-arm64-v1+unknown", armDec.insns[0]!);
    assert.equal(badArm.ok, false);
    if (!badArm.ok) assert.match(badArm.message, /unknown AArch64 ISA profile/);
  }
});

test("inter-routine calls enforce feature-set containment and CLI/contract validation refuse unknown features", () => {
  // Caller: call rel32 (+0x10 from 0 -> target 0x15); ret -> e8 10 00 00 00 c3
  const callerBytes = hexBytes("e8 10 00 00 00 c3");
  const rawCallee = {
    schema: "zerolang-contract-v1",
    id: "test/atomic_callee",
    version: "0.0.0",
    target: "linux-x86_64",
    isa_profile: "zerolang-func-v2+atomic",
    verification_mode: "self_verified",
    code_sha256: "sha256:" + "0".repeat(64),
    code_bytes: 3,
    rodata: null,
    allowed_entry_offsets: [0],
    abi: {
      params: [],
      returns: [{ name: "out", reg: "rax", kind: "int", width: 64, signed: false, min: 0, max: 1 }],
      clobbers: ["rax", "flags"],
      preserves: ["rsp", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15"],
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
  const parsedCallee = parseJson(JSON.stringify(rawCallee));
  assert.equal(parsedCallee.ok, true);
  if (!parsedCallee.ok) return;
  const validCallee = validateContract(parsedCallee.value);
  assert.equal(validCallee.ok, true);
  if (!validCallee.ok) return;

  const callCtx = {
    callerRangeId: "caller",
    callerVa: 0,
    targets: [
      {
        rangeId: "callee",
        entryVa: 0x15,
        allowedOffsets: [0],
        contract: validCallee.value,
        callees: [],
      },
    ],
  };

  // Higher base rank without +atomic MUST be refused with capability-denied.
  const denied = verifyLeaf(callerBytes, AVX512_PROFILE, callCtx);
  assert.equal(denied.ok, false);
  assert.equal(denied.code, "capability-denied");

  // Caller with superset features (+atomic+aes) MUST succeed.
  const supersetProfile = profileById("zerolang-avx2-v1+atomic+aes");
  assert.notEqual(supersetProfile, null);
  const allowed = verifyLeaf(callerBytes, supersetProfile!, callCtx);
  assert.equal(allowed.ok, true, `${allowed.code}: ${allowed.message}`);

  // Contract schema rejects unknown and cross-arch +features.
  const badContract = { ...rawCallee, isa_profile: "zerolang-avx2-v1+lse" };
  const badParsed = parseJson(JSON.stringify(badContract));
  assert.equal(badParsed.ok, true);
  if (badParsed.ok) {
    const res = validateContract(badParsed.value);
    assert.equal(res.ok, false);
  }

  // Proof spec import preserves the 128-byte red zone for feature-bearing zerolang-leaf-v1 contracts.
  const minimalSpecJson = JSON.stringify({
    schema: "zerolang-spec-v1",
    requires: [],
    ensures: [{ op: "eq", a: { op: "result", name: "out" }, b: { op: "result", name: "out" } }],
  });
  const leafFeatureContract = JSON.stringify({ ...rawCallee, isa_profile: "zerolang-leaf-v1+atomic" });
  const leafFeatureSpec = parseAndValidateSpec(minimalSpecJson, leafFeatureContract);
  assert.equal(leafFeatureSpec.ok, true);
  if (leafFeatureSpec.ok) {
    assert.equal(leafFeatureSpec.spec.redZoneBytes, 128);
  }
  const funcFeatureSpec = parseAndValidateSpec(minimalSpecJson, JSON.stringify(rawCallee));
  assert.equal(funcFeatureSpec.ok, true);
  if (funcFeatureSpec.ok) {
    assert.equal(funcFeatureSpec.spec.redZoneBytes, 0);
  }
  const leafWithStackContract = JSON.stringify({
    ...rawCallee,
    isa_profile: "zerolang-leaf-v1+atomic",
    abi: { ...rawCallee.abi, stack_bytes: 16 },
  });
  const leafWithStackSpec = parseAndValidateSpec(minimalSpecJson, leafWithStackContract);
  assert.equal(leafWithStackSpec.ok, true);
  if (leafWithStackSpec.ok) {
    assert.equal(leafWithStackSpec.spec.redZoneBytes, 0);
  }

  // CLI verify-leaf refuses unknown +feature profile fail-closed (Node and strict binary).
  const dir = mkdtempSync(join(tmpdir(), "zl-lattice-cli-"));
  try {
    const hexPath = join(dir, "leaf.hex");
    writeFileSync(hexPath, "31 c0 c3\n", "utf8");
    const badCli = runCli(["verify-leaf", "--profile", "zerolang-leaf-v1+bogus", "--file", hexPath]);
    assert.notEqual(badCli.status, 0);
    const okCli = runCli(["verify-leaf", "--profile", "zerolang-func-v2+atomic", "--file", hexPath]);
    assert.equal(okCli.status, 0, okCli.stdout + okCli.stderr);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("zerolang-func-v3 branches cleanly above func-v2 and admits 32/64-bit bswap without altering frozen v1/v2 profiles", () => {
  // Non-linear lattice order: func-v3 dominates leaf-v1 and func-v2, is incomparable with simd-v1..avx512-v1.
  assert.equal(profileAdmits("zerolang-func-v3", "zerolang-func-v3"), true);
  assert.equal(profileAdmits("zerolang-func-v3", "zerolang-func-v2"), true);
  assert.equal(profileAdmits("zerolang-func-v3", "zerolang-leaf-v1"), true);
  assert.equal(profileAdmits("zerolang-func-v2", "zerolang-func-v3"), false);
  assert.equal(profileAdmits("zerolang-simd-v1", "zerolang-func-v3"), false);
  assert.equal(profileAdmits("zerolang-avx2-v1", "zerolang-func-v3"), false);
  assert.equal(profileAdmits("zerolang-avx512-v1", "zerolang-func-v3"), false);
  assert.equal(profileAdmits("zerolang-func-v3", "zerolang-simd-v1"), false);
  assert.equal(profileById("zerolang-func-v3")?.id, "zerolang-func-v3");
  assert.equal(profileForAbiForArch(X86_64_ARCH, "zerolang-func-v3")?.id, "zerolang-func-v3");

  // 32-bit `bswap eax; ret` (`0f c8 c3`) and 64-bit `bswap rax; ret` (`48 0f c8 c3`):
  // refused by every frozen v1/v2 profile, accepted by FUNC_V3_PROFILE in both verifyLeaf and verifyLeafIr.
  for (const hex of ["0f c8 c3", "48 0f c8 c3"]) {
    const bytes = hexBytes(hex);
    for (const frozen of [LEAF_PROFILE, FUNC_V2_PROFILE, SIMD_PROFILE, AVX2_PROFILE, AVX512_PROFILE]) {
      const ref = verifyLeaf(bytes, frozen);
      assert.equal(ref.ok, false, `${hex} must stay refused on frozen ${frozen.id}`);
      assert.equal(ref.code, "opcode-not-allowed");
    }
    const okLeaf = verifyLeaf(bytes, FUNC_V3_PROFILE);
    assert.equal(okLeaf.ok, true, `${hex} must verify on zerolang-func-v3: ${okLeaf.code}: ${okLeaf.message}`);
    const okIr = verifyLeafIr(bytes, FUNC_V3_PROFILE);
    assert.equal(okIr.ok, true, `${hex} must verify in shadow IR: ${okIr.code}: ${okIr.message}`);
  }

  // Constant 32-bit `mov eax, 0x12345678; bswap eax; ret` folds to exact 0x78563412 in both verifiers.
  const constBswap = hexBytes("b8 78 56 34 12 0f c8 c3");
  const cState = verifyLeafWithStates(constBswap, FUNC_V3_PROFILE);
  assert.equal(cState.ok, true, cState.result.message);
  if (!cState.ok) return;
  const retState = cState.states[cState.states.length - 1]!;
  assert.deepEqual(retState.regs[0]?.tag, "int");
  if (retState.regs[0]?.tag === "int") {
    assert.equal(retState.regs[0].lo, 0x78563412);
    assert.equal(retState.regs[0].hi, 0x78563412);
  }
  const cIr = verifyLeafIr(constBswap, FUNC_V3_PROFILE);
  assert.equal(cIr.ok, true, cIr.message);

  // 16-bit `66 0f c8 c3` (`bswap ax`) stays refused even under zerolang-func-v3.
  const bad16 = verifyLeaf(hexBytes("66 0f c8 c3"), FUNC_V3_PROFILE);
  assert.equal(bad16.ok, false);
  assert.equal(bad16.code, "opcode-not-allowed");
});

test("zerolang-func-arm64-v2 branches cleanly above leaf-arm64-v1 and admits 32/64-bit adc/adcs/sbc/sbcs/ngc/ngcs with exact execution", () => {
  const words = (ws: readonly number[]): number[] => {
    const out: number[] = [];
    for (const w of ws) out.push(w & 0xff, (w >>> 8) & 0xff, (w >>> 16) & 0xff, (w >>> 24) & 0xff);
    return out;
  };

  // Non-linear AArch64 lattice: func-arm64-v2 dominates leaf-arm64-v1 without altering frozen v1 profiles.
  assert.equal(profileAdmits("zerolang-func-arm64-v2", "zerolang-leaf-arm64-v1"), true);
  assert.equal(profileAdmits("zerolang-func-arm64-v2", "zerolang-func-arm64-v2"), true);
  assert.equal(profileAdmits("zerolang-func-arm64-v2", "zerolang-neon-arm64-v1"), false);
  assert.equal(profileAdmits("zerolang-leaf-arm64-v1", "zerolang-func-arm64-v2"), false);
  assert.equal(profileAdmits("zerolang-neon-arm64-v1", "zerolang-func-arm64-v2"), false);
  assert.equal(arm64ProfileById("zerolang-func-arm64-v2")?.id, "zerolang-func-arm64-v2");
  assert.equal(profileForAbiForArch(AARCH64_ARCH, "zerolang-func-arm64-v2")?.id, "zerolang-func-arm64-v2");
  assert.equal(profileAllowsVector("zerolang-func-arm64-v2"), false);
  assert.equal(minCpuLevelForProfile("zerolang-func-arm64-v2"), "armv8-a");

  // All 6 carry ops (both 64-bit and 32-bit encodings):
  //   adc x0, x1, x2  (0x9a020020) | adc w0, w1, w2  (0x1a020020)
  //   adcs x0, x1, x2 (0xba020020) | adcs w0, w1, w2 (0x3a020020)
  //   sbc x0, x1, x2  (0xda020020) | sbc w0, w1, w2  (0x5a020020)
  //   sbcs x0, x1, x2 (0xfa020020) | sbcs w0, w1, w2 (0x7a020020)
  //   ngc x0, x2      (0xda0203e0) | ngc w0, w2      (0x5a0203e0)
  //   ngcs x0, x2     (0xfa0203e0) | ngcs w0, w2     (0x7a0203e0)
  const carrySamples: readonly { name: string; word: number; is32: boolean }[] = [
    { name: "adc64", word: 0x9a020020, is32: false },
    { name: "adc32", word: 0x1a020020, is32: true },
    { name: "adcs64", word: 0xba020020, is32: false },
    { name: "adcs32", word: 0x3a020020, is32: true },
    { name: "sbc64", word: 0xda020020, is32: false },
    { name: "sbc32", word: 0x5a020020, is32: true },
    { name: "sbcs64", word: 0xfa020020, is32: false },
    { name: "sbcs32", word: 0x7a020020, is32: true },
    { name: "ngc64", word: 0xda0203e0, is32: false },
    { name: "ngc32", word: 0x5a0203e0, is32: true },
    { name: "ngcs64", word: 0xfa0203e0, is32: false },
    { name: "ngcs32", word: 0x7a0203e0, is32: true },
  ];

  for (const sample of carrySamples) {
    // Establish flags (`cmp x1, x2`), run carry op, `ret`.
    const bytes = words([0xeb02003f, sample.word, 0xd65f03c0]);
    const dec = decodeArm64Leaf(bytes);
    assert.equal(dec.ok, true, `${sample.name} must decode`);
    if (dec.ok) {
      assert.equal(crossCheckArm64(bytes, dec.insns).ok, true, `${sample.name} oracle cross-check failed`);
      const pol = lookupArm64FormPolicy(dec.insns[1]!);
      assert.ok(pol !== null && pol.verifyProfileMin === "zerolang-func-arm64-v2" && pol.proveExact && pol.ctEligible);
      const vLeaf = arm64ProfileVerdictFor("zerolang-leaf-arm64-v1", dec.insns[1]!);
      assert.equal(vLeaf.ok, false);
      if (!vLeaf.ok) assert.equal(vLeaf.requiredProfile, "zerolang-func-arm64-v2");
      const vNeon = arm64ProfileVerdictFor("zerolang-neon-arm64-v1", dec.insns[1]!);
      assert.equal(vNeon.ok, false);
      if (!vNeon.ok) assert.equal(vNeon.requiredProfile, "zerolang-func-arm64-v2");
    }
    // Frozen v1 profiles MUST still refuse all 6 carry ops.
    for (const frozen of [LEAF_ARM64_PROFILE, NEON_ARM64_PROFILE]) {
      const ref = verifyLeaf(bytes, frozen);
      assert.equal(ref.ok, false, `${sample.name} must stay refused on ${frozen.id}`);
      assert.equal(ref.code, "opcode-not-allowed");
    }
    // `zerolang-func-arm64-v2` admits all 6 in both primary and shadow-IR verifiers.
    const okLeaf = verifyLeafWithStates(bytes, FUNC_ARM64_V2_PROFILE);
    assert.equal(okLeaf.ok, true, `${sample.name} must verify on zerolang-func-arm64-v2: ${okLeaf.result.code}: ${okLeaf.result.message}`);
    if (okLeaf.ok) {
      const retX0 = okLeaf.states[okLeaf.states.length - 1]!.regs[0]!;
      assert.equal(retX0.tag, sample.is32 ? "int" : "top");
    }
    const okIr = verifyLeafIr(bytes, FUNC_ARM64_V2_PROFILE);
    assert.equal(okIr.ok, true, `${sample.name} must verify in shadow IR: ${okIr.code}: ${okIr.message}`);
  }

  // Negative: forbidden platform register `x18` in `adc x18, x0, x1` (0x9a010012) still fails closed.
  const x18Adc = words([0xeb01001f, 0x9a010012, 0xd65f03c0]);
  const x18Res = verifyLeaf(x18Adc, FUNC_ARM64_V2_PROFILE);
  assert.equal(x18Res.ok, false);
  assert.equal(x18Res.code, "opcode-not-allowed");

  // Negative: NEON instruction (`fadd d0, d0, d1`) stays refused under `zerolang-func-arm64-v2`.
  const neonInFunc = words([0x1e612800, 0xd65f03c0]);
  const neonRes = verifyLeaf(neonInFunc, FUNC_ARM64_V2_PROFILE);
  assert.equal(neonRes.ok, false);
  assert.equal(neonRes.code, "opcode-not-allowed");

  // End-to-end 128-bit add-with-carry (`adds` + `adc`) execution via AArch64 emulator:
  // computes `(hi0 + hi1 + carry(lo0 + lo1)) mod 2^64` from 32-byte input `[x0, x0 + 32)`.
  const u128AddHi = words([
    0xf100803f, // cmp x1, #32
    0x54000103, // b.lo zero (-> +32 = 0x24)
    0xf9400002, // ldr x2, [x0, #0]   (lo0)
    0xf9400403, // ldr x3, [x0, #8]   (hi0)
    0xf9400804, // ldr x4, [x0, #16]  (lo1)
    0xf9400c05, // ldr x5, [x0, #24]  (hi1)
    0xab040046, // adds x6, x2, x4    (sets PSTATE.C on carry!)
    0x9a050060, // adc x0, x3, x5     (hi0 + hi1 + C)
    0xd65f03c0, // ret
    0xd2800000, // zero: mov x0, #0
    0xd65f03c0, // ret
  ]);
  const vU128 = verifyLeaf(u128AddHi, FUNC_ARM64_V2_PROFILE);
  assert.equal(vU128.ok, true, `u128 adds+adc must verify: ${vU128.code}: ${vU128.message}`);
  const carryInput = Uint8Array.from([
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, // lo0 = 2^64 - 1
    0x05, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // hi0 = 5
    0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // lo1 = 1 (carries!)
    0x07, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // hi1 = 7 -> expected 5 + 7 + 1 = 13
  ]);
  const noCarryInput = Uint8Array.from([
    0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // lo0 = 16
    0x05, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // hi0 = 5
    0x20, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // lo1 = 32 (no carry)
    0x07, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // hi1 = 7 -> expected 12
  ]);
  for (const [inp, want] of [[carryInput, "13"], [noCarryInput, "12"]] as const) {
    const run = runGuest({
      code: Uint8Array.from(u128AddHi),
      stdin: inp,
      targetArch: "linux-aarch64",
      profileId: "zerolang-func-arm64-v2",
      limits: DEFAULT_LIMITS,
      trace: false,
      maxSteps: 0,
      requireNamespaces: false,
      unverified: false,
      breakOffsets: [],
      watchpoints: [],
    });
    assert.equal(run.error, "");
    assert.equal(run.run.ok, true);
    assert.equal(run.run.resultDec, want);
  }
});

test("zerolang-func-v3 admits x86-64 adc/sbb and register-only bt/bts/btr/btc while permanently refusing memory bt* and LOCK forms", () => {
  const positiveSamples: readonly { label: string; hex: string }[] = [
    { label: "adc r64, r64", hex: "48 11 f0 c3" },
    { label: "adc r32, r32", hex: "11 f0 c3" },
    { label: "adc r64, imm8", hex: "48 83 d0 01 c3" },
    { label: "adc eax, imm32", hex: "15 78 56 34 12 c3" },
    { label: "adc r64, m64", hex: "48 83 fe 08 72 03 48 13 07 c3" },
    { label: "sbb r64, r64", hex: "48 19 f0 c3" },
    { label: "sbb r32, r32", hex: "19 f0 c3" },
    { label: "sbb r64, imm8", hex: "48 83 d8 01 c3" },
    { label: "sbb eax, imm32", hex: "1d 78 56 34 12 c3" },
    { label: "sbb r64, m64", hex: "48 83 fe 08 72 03 48 1b 07 c3" },
    { label: "bt r64, r64", hex: "48 0f a3 f0 c3" },
    { label: "bt r32, r32", hex: "0f a3 f0 c3" },
    { label: "bt r64, imm8", hex: "48 0f ba e0 07 c3" },
    { label: "bts r64, r64", hex: "48 0f ab f0 c3" },
    { label: "bts r32, imm8", hex: "0f ba e8 05 c3" },
    { label: "btr r64, r64", hex: "48 0f b3 f0 c3" },
    { label: "btr r64, imm8", hex: "48 0f ba f0 03 c3" },
    { label: "btc r64, r64", hex: "48 0f bb f0 c3" },
    { label: "btc r16, imm8", hex: "66 0f ba f8 02 c3" },
  ];

  for (const s of positiveSamples) {
    const bytes = hexBytes(s.hex);
    const dec = decodeLeaf(bytes);
    assert.equal(dec.ok, true, `${s.label} must decode`);
    if (dec.ok) {
      assert.equal(crossCheck(bytes, dec.insns).ok, true, `${s.label} oracle cross-check failed`);
    }
    // Frozen v1/v2 profiles MUST continue to refuse all adc/sbb/bt* forms.
    for (const frozen of [LEAF_PROFILE, FUNC_V2_PROFILE, SIMD_PROFILE, AVX2_PROFILE, AVX512_PROFILE]) {
      const ref = verifyLeaf(bytes, frozen);
      assert.equal(ref.ok, false, `${s.label} must stay refused on ${frozen.id}`);
      assert.equal(ref.code, "opcode-not-allowed");
    }
    // `zerolang-func-v3` admits all of them in BOTH primary and shadow-IR verifiers!
    const okLeaf = verifyLeaf(bytes, FUNC_V3_PROFILE);
    assert.equal(okLeaf.ok, true, `${s.label} must verify on zerolang-func-v3: ${okLeaf.code}: ${okLeaf.message}`);
    const okIr = verifyLeafIr(bytes, FUNC_V3_PROFILE);
    assert.equal(okIr.ok, true, `${s.label} must verify in shadow IR: ${okIr.code}: ${okIr.message}`);
    // Confirm EVERY admitted adc/sbb/bt/bts/btr/btc instruction lifts to exact tier (never havoc!).
    if (dec.ok) {
      const lifted = liftX64Insns(dec.insns);
      for (const li of lifted) {
        assert.equal(li.tier, "exact", `${s.label} (${li.opName}) must lift to exact tier, got ${li.tier} (${li.havocReasons.join(",")})`);
      }
    }
  }

  // Permanent OOB bit-string negatives (`bt/bts/btr/btc m, r` and `m, imm8`) + LOCK forms:
  // MUST fail closed with `requiredProfile === null` even under `zerolang-func-v3`!
  const permanentRefusals: readonly { label: string; hex: string }[] = [
    { label: "bt [rdi], rsi (OOB bit-string)", hex: "48 83 fe 08 72 04 48 0f a3 37 c3" },
    { label: "bts [rdi], rsi (OOB bit-string)", hex: "48 83 fe 08 72 04 48 0f ab 37 c3" },
    { label: "btr [rdi], rsi (OOB bit-string)", hex: "48 83 fe 08 72 04 48 0f b3 37 c3" },
    { label: "btc [rdi], rsi (OOB bit-string)", hex: "48 83 fe 08 72 04 48 0f bb 37 c3" },
    { label: "bt [rdi], 5 (mem imm8)", hex: "48 83 fe 08 72 05 48 0f ba 27 05 c3" },
    { label: "bts [rdi], 5 (mem imm8)", hex: "48 83 fe 08 72 05 48 0f ba 2f 05 c3" },
    { label: "lock adc [rdi], eax", hex: "48 83 fe 08 72 03 f0 11 07 c3" },
    { label: "lock sbb [rdi], eax", hex: "48 83 fe 08 72 03 f0 19 07 c3" },
    { label: "lock bts [rdi], rsi", hex: "48 83 fe 08 72 05 f0 48 0f ab 37 c3" },
  ];
  for (const neg of permanentRefusals) {
    const bytes = hexBytes(neg.hex);
    const dec = decodeLeaf(bytes);
    assert.equal(dec.ok, true, `${neg.label} must decode cleanly so policy refuses it`);
    if (dec.ok) {
      const targetInsn = dec.insns[dec.insns.length - 2]!;
      const v = profileVerdictFor("zerolang-func-v3", targetInsn);
      assert.equal(v.ok, false, `${neg.label} must be refused under zerolang-func-v3`);
      if (!v.ok) assert.equal(v.requiredProfile ?? null, null, `${neg.label} must not advertise a profile upgrade`);
    }
    const res = verifyLeaf(bytes, FUNC_V3_PROFILE);
    assert.equal(res.ok, false, `${neg.label} must fail closed`);
    assert.equal(res.code, "opcode-not-allowed");
  }

  // Real x86-64 hardware execution via `runGuest`:
  // 1. 128-bit add with `add` + `adc` returning `(hi0 + hi1 + carry(lo0 + lo1))`:
  //    cmp rsi, 32; jb zero; mov rdx, [rdi]; mov rax, [rdi+8]; add rdx, [rdi+16]; adc rax, [rdi+24]; ret; zero: xor eax,eax; ret
  const u128AddX64 = hexBytes(
    "48 83 fe 20 72 10 48 8b 17 48 8b 47 08 48 03 57 10 48 13 47 18 c3 31 c0 c3",
  );
  assert.equal(verifyLeaf(u128AddX64, FUNC_V3_PROFILE).ok, true);
  assert.equal(verifyLeafIr(u128AddX64, FUNC_V3_PROFILE).ok, true);
  const x64Carry = Uint8Array.from([
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0x05, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x07, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
  ]);
  const rCarry = runGuest({
    code: Uint8Array.from(u128AddX64),
    stdin: x64Carry,
    targetArch: "linux-x86_64",
    profileId: "zerolang-func-v3",
    limits: DEFAULT_LIMITS,
    trace: false,
    maxSteps: 0,
    requireNamespaces: false,
    unverified: false,
    breakOffsets: [],
    watchpoints: [],
  });
  if (rCarry.error !== "guest-exec-missing") {
    assert.equal(rCarry.error, "");
    assert.equal(rCarry.run.ok, true);
    assert.equal(rCarry.run.resultDec, "13");
  }

  // 2. Register-only `bts` + `bt` + `adc` (with modulo-64 index wraparound: idx = 65 -> bit 1!):
  //    mov eax, 0; mov ecx, 65; bts rax, rcx (rax=2); bt rax, rcx (CF=1); adc rax, 10 (rax=13); ret
  const btExec = hexBytes("31 c0 b9 41 00 00 00 48 0f ab c8 48 0f a3 c8 48 83 d0 0a c3");
  assert.equal(verifyLeaf(btExec, FUNC_V3_PROFILE).ok, true);
  assert.equal(verifyLeafIr(btExec, FUNC_V3_PROFILE).ok, true);
  // Concrete IR evaluation proves `bts`/`bt`/`adc` execute at exact tier (no havoc!) and match x86-64 hardware:
  const btDec = decodeLeaf(btExec);
  assert.equal(btDec.ok, true);
  if (btDec.ok) {
    const btLifted = liftX64Insns(btDec.insns);
    const ev = evalX64Program(btLifted, createConcreteState());
    assert.equal(ev.ok, true, ev.ok ? "" : `${ev.code}: ${ev.message}`);
    if (ev.ok) {
      assert.equal(ev.state.regs[0]?.lo, 13);
      assert.equal(ev.state.regs[0]?.hi, 0);
    }
  }
  // Concrete IR evaluation of `btr` + `btc` + `sbb` (`mov eax, 5; btr rax, 0 (->4, CF=1); btc rax, 1 (->6, CF=0); sbb rax, 2 (->4); ret`):
  const btrBtcSbb = hexBytes("b8 05 00 00 00 48 0f ba f0 00 48 0f ba f8 01 48 83 d8 02 c3");
  const btrDec = decodeLeaf(btrBtcSbb);
  assert.equal(btrDec.ok, true);
  if (btrDec.ok) {
    const ev2 = evalX64Program(liftX64Insns(btrDec.insns), createConcreteState());
    assert.equal(ev2.ok, true, ev2.ok ? "" : `${ev2.code}: ${ev2.message}`);
    if (ev2.ok) {
      assert.equal(ev2.state.regs[0]?.lo, 4);
      assert.equal(ev2.state.regs[0]?.hi, 0);
    }
  }
  // Memory bit-test form (`bt [rdi], rsi`) must remain havoc tier in the lifter.
  const memBtDec = decodeLeaf(hexBytes("48 0f a3 37 c3"));
  assert.equal(memBtDec.ok, true);
  if (memBtDec.ok) {
    assert.equal(liftX64Insns(memBtDec.insns)[0]!.tier, "havoc");
  }
  // ZF preservation across `bt`/`bts`/`btr`/`btc` (Intel SDM: ZF is unaffected):
  // `xor eax, eax; cmp eax, eax (ZF=1); bt rcx, 3; sete al; ret` -> returns 1!
  const btPreservesZf = hexBytes("31 c0 39 c0 48 0f ba e1 03 0f 94 c0 c3");
  const zfDec = decodeLeaf(btPreservesZf);
  assert.equal(zfDec.ok, true);
  if (zfDec.ok) {
    const evZf = evalX64Program(liftX64Insns(zfDec.insns), createConcreteState());
    assert.equal(evZf.ok, true);
    if (evZf.ok) assert.equal(evZf.state.regs[0]?.lo, 1);
  }
  const rBt = runGuest({
    code: Uint8Array.from(btExec),
    stdin: new Uint8Array([]),
    targetArch: "linux-x86_64",
    profileId: "zerolang-func-v3",
    limits: DEFAULT_LIMITS,
    trace: false,
    maxSteps: 0,
    requireNamespaces: false,
    unverified: false,
    breakOffsets: [],
    watchpoints: [],
  });
  if (rBt.error !== "guest-exec-missing") {
    assert.equal(rBt.error, "");
    assert.equal(rBt.run.ok, true);
    assert.equal(rBt.run.resultDec, "13");
  }
});
