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
import {
  AVX2_PROFILE,
  AVX512_PROFILE,
  LEAF_PROFILE,
  SIMD_PROFILE,
} from "../src/verify/isa-profile.ts";
import { LEAF_ARM64_PROFILE, NEON_ARM64_PROFILE } from "../src/verify/isa-arm64.ts";
import {
  deriveX64FormKeyFromDecoded,
  deriveX64FormKeyFromOracle,
  isProjectSupportedProfile,
  isProveFunctionalSupportedProfile,
  isX64FormCtEligible,
  lookupArm64FormPolicy,
  lookupX64FormPolicy,
  profileAdmits,
  profileScope,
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

  assert.equal(profileScope("zerolang-avx512-v1"), "verify-only");
  assert.equal(isProjectSupportedProfile("zerolang-avx512-v1"), false);
  assert.equal(isProveFunctionalSupportedProfile("zerolang-avx512-v1"), false);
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
  // Unimplemented VEX instruction vaddps xmm0, xmm0, xmm0; ret
  const unimpl = verifyLeaf(hexBytes("c5 f8 58 c0 c3"), AVX2_PROFILE);
  assert.equal(unimpl.ok, false);
  assert.equal(unimpl.code, "undecodable");
  assert.equal(unimpl.reason, "unimplemented-opcode");
  assert.equal(NON_OVERRIDABLE_CODES.indexOf(unimpl.code) >= 0, true);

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

test("zerolang-avx512-v1 verify-only policy works for verify-leaf and refuses projects, create, and functional prove", () => {
  // kxorw k1, k1, k1; ret
  const avx512Leaf = verifyLeaf(hexBytes("c5 f4 47 c9 c3"), AVX512_PROFILE);
  assert.equal(avx512Leaf.ok, true, `${avx512Leaf.code}: ${avx512Leaf.message}`);
  assert.equal(avx512Leaf.scope, "verify-only");
  assert.equal(avx512Leaf.project_and_prove_supported, false);

  // rangeBoundsFor refuses zerolang-avx512-v1 with profile-verify-only
  const bounds = rangeBoundsFor("linux-x86_64", "zerolang-avx512-v1");
  assert.equal(bounds.ok, false);
  if (!bounds.ok) {
    assert.equal(bounds.code, "profile-verify-only");
  }

  const tmp = mkdtempSync(join(tmpdir(), "zl-isa-policy-"));
  try {
    // zero create --abi zerolang-avx512-v1 refuses with profile-verify-only
    const createDir = join(tmp, "proj-create");
    const createRes = runCli([
      "create",
      createDir,
      "--target", "linux-x86_64",
      "--abi", "zerolang-avx512-v1",
      "--range", "r0:0:64",
      "--json",
    ]);
    assert.equal(createRes.status, 1, createRes.stdout + createRes.stderr);
    const createJson = JSON.parse(createRes.stdout) as { ok: boolean; code: string };
    assert.equal(createJson.ok, false);
    assert.equal(createJson.code, "profile-verify-only");

    // loadProject on a hand-crafted project.json with abi: zerolang-avx512-v1 refuses with profile-verify-only
    const handDir = join(tmp, "proj-hand");
    mkdirSync(join(handDir, "tests"), { recursive: true });
    writeFileSync(join(handDir, "intent.md"), "test\n");
    writeFileSync(join(handDir, "tests", "public.json"), "[]\n");
    writeFileSync(
      join(handDir, "project.json"),
      JSON.stringify({
        schema: "zerolang-project-v1",
        target: "linux-x86_64",
        abi: "zerolang-avx512-v1",
        ranges: [{ range_id: "r0", file_offset: 0, capacity: 64 }],
      }),
    );
    const loaded = loadProject(handDir);
    assert.equal(loaded.ok, false);
    if (!loaded.ok) {
      assert.equal(loaded.code, "profile-verify-only");
    }

    // zero --experimental=prove prove --profile zerolang-avx512-v1 --mode functional refuses with profile-verify-only
    const hexPath = join(tmp, "leaf.hex");
    const specPath = join(tmp, "spec.json");
    writeFileSync(hexPath, "c5 f4 47 c9 c3\n");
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
    const proveJson = JSON.parse(proveRes.stdout) as {
      ok: boolean;
      code: string;
      scope: string;
      project_and_prove_supported: boolean;
    };
    assert.equal(proveJson.ok, false);
    assert.equal(proveJson.code, "profile-verify-only");
    assert.equal(proveJson.scope, "verify-only");
    assert.equal(proveJson.project_and_prove_supported, false);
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

  // Pre-lookup ctEligible gate rejects non-eligible forms (e.g. bswap)
  const bswapDec = decodeLeaf(hexBytes("48 0f c8 c3"));
  assert.equal(bswapDec.ok, true);
  if (bswapDec.ok) {
    const bswapForm = bswapDec.insns[0]!;
    assert.equal(deriveX64FormKeyFromDecoded(bswapForm), "base:bswap:reg");
    assert.equal(lookupX64FormPolicy(bswapForm)?.ctEligible, false);
    assert.equal(isX64FormCtEligible(bswapForm), false);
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
