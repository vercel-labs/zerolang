/**
 * Positive and negative verification tests for VEX `avx_fp`, FMA3 (`avx_fma`),
 * vector extract/insert (`vpextrd`/`vpextrq`, `vpinsrd`/`vpinsrq`), and
 * FP sign-mask extraction (`vmovmskps`/`vmovmskpd`) admitted under `zerolang-avx2-v1`.
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";

import type { DecodedInsn } from "../src/arch/insn.ts";
import { verifyLeaf, verifyLeafWithStates } from "../src/verify/index.ts";
import {
  AVX2_PROFILE,
  AVX2_V2_PROFILE,
  AVX512_PROFILE,
  KERNEL_AVX512_PROFILE,
  LEAF_PROFILE,
  SIMD_PROFILE,
  SSE4_PROFILE,
} from "../src/verify/isa-profile.ts";
import { crossCheck } from "../src/verify/cross-check.ts";
import { decodeLeaf, x64DecodedForms } from "../src/verify/decode-x64.ts";
import { lookupX64FormPolicy } from "../src/verify/isa-policy.ts";
import {
  lookupX64FlagSpec,
  lookupX64Latency,
} from "../src/experimental/prove/side-channel/tables-x64.ts";
import { FLAG_BIT_ALL } from "../src/experimental/prove/side-channel/types.ts";
import {
  parseAndValidateSpec,
  verifySideChannelX64,
} from "../src/experimental/prove/index.ts";
import { parseJson } from "../src/catalog/json.ts";
import { validateContract } from "../src/catalog/schema.ts";

function hexBytes(hex: string): number[] {
  const cleaned = hex
    .split("\n")
    .map((line) => line.replace(/;.*$/, "").trim())
    .filter((line) => line.length > 0)
    .join(" ");
  return cleaned
    .split(/\s+/)
    .filter((tok) => tok.length > 0)
    .map((tok) => parseInt(tok, 16));
}

function assertPositiveAvx2(name: string, hex: string): void {
  const bytes = hexBytes(hex);
  const dec = decodeLeaf(bytes);
  assert.equal(dec.ok, true, `${name}: decodeLeaf failed: ${dec.ok ? "" : `${dec.code}: ${dec.message}`}`);
  if (dec.ok) {
    const cc = crossCheck(bytes, dec.insns);
    assert.equal(cc.ok, true, `${name}: crossCheck failed: ${cc.ok ? "" : `${cc.code}: ${cc.message}`}`);
  }
  for (const profile of [AVX2_PROFILE, AVX2_V2_PROFILE, AVX512_PROFILE, KERNEL_AVX512_PROFILE]) {
    const res = verifyLeaf(bytes, profile);
    assert.equal(res.ok, true, `${name} under ${profile.id}: ${res.code}: ${res.message}`);
  }
}

function assertRefusedBelowAvx2(name: string, hex: string): void {
  const bytes = hexBytes(hex);
  for (const profile of [LEAF_PROFILE, SIMD_PROFILE, SSE4_PROFILE]) {
    const res = verifyLeaf(bytes, profile);
    assert.equal(res.ok, false, `${name} must be refused under ${profile.id}`);
    assert.equal(res.code, "opcode-not-allowed", `${name} under ${profile.id} expected opcode-not-allowed, got ${res.code}`);
    assert.equal(
      res.requiredProfile,
      "zerolang-avx2-v1",
      `${name} under ${profile.id} expected requiredProfile=zerolang-avx2-v1, got ${String(res.requiredProfile)}`,
    );
  }
}

test("policy table maps every decoded VEX avx_fp, avx_fma, vpextrd/q, vpinsrd/q, vmovmskps/pd under zerolang-avx2-v1 havoc tier", () => {
  const targetExtras = new Set(["vpextrd", "vpextrq", "vpinsrd", "vpinsrq", "vmovmskps", "vmovmskpd"]);
  const decoded = x64DecodedForms();
  let fpCount = 0;
  let fmaCount = 0;
  let extraCount = 0;

  for (const f of decoded) {
    const isTarget =
      f.opClass === "avx_fp" ||
      f.opClass === "avx_fma" ||
      targetExtras.has(f.opName);
    if (!isTarget) continue;

    if (f.opClass === "avx_fp") fpCount++;
    else if (f.opClass === "avx_fma") fmaCount++;
    else extraCount++;

    for (const hasMem of [false, true]) {
      const sample: DecodedInsn = {
        offset: 0,
        length: 4,
        bytesHex: "c5 f8 58 c0",
        opClass: f.opClass,
        opName: f.opName,
        dstReg: "xmm0",
        srcReg: "xmm1",
        srcReg2: null,
        dstSubReg: null,
        srcSubReg: null,
        opWidth: 128,
        srcWidth: 128,
        readsRegs: ["xmm1"],
        writesRegs: ["xmm0"],
        memAccess: hasMem
          ? [{ kind: "read", base: "rdi", index: null, scale: 1, disp: 0, width: 16, ripRelative: false }]
          : [],
        immediate: null,
        immediateU32: null,
        immediateLo: null,
        immediateHi: null,
        branchTarget: null,
        branchKind: null,
        flagEffect: "none",
        condition: null,
        stackDelta: 0,
        terminates: false,
        conditional: false,
        lockPrefix: false,
        operandModifier: false,
        writeback: "none",
      };
      const pol = lookupX64FormPolicy(sample);
      assert.notEqual(pol, null, `missing policy for ${f.opClass}:${f.opName}:${hasMem ? "mem" : "reg"}`);
      if (pol !== null) {
        assert.equal(pol.verifyProfileMin, "zerolang-avx2-v1", `${f.opName} verifyProfileMin`);
        assert.equal(pol.requiredCpuLevel, "x86-64-v3", `${f.opName} requiredCpuLevel`);
        assert.equal(pol.proveExact, false, `${f.opName} must stay havoc (proveExact=false)`);
        assert.equal(pol.ctEligible, true, `${f.opName} ctEligible`);
      }
    }
  }

  assert.equal(fpCount, 93, "expected all 93 decoded avx_fp mnemonics");
  assert.equal(fmaCount, 48, "expected all 48 decoded avx_fma mnemonics");
  assert.equal(extraCount, 6, "expected vpextrd/q, vpinsrd/q, vmovmskps/pd");
});

test("positive: VEX avx_fp data movement, bitwise, arithmetic, compares, conversions, shuffles, broadcasts, permutes, blends, and rounding", () => {
  // Data movement, broadcasts, aligned stack move, bitwise, arithmetic, compare, convert
  assertPositiveAvx2(
    "avx_fp core arithmetic/move/cvt/cmp",
    `
      48 83 fe 20          ; cmp rsi, 32
      72 74                ; jb done
      c5 fc 10 07          ; vmovups ymm0, [rdi]
      c5 fd 10 0f          ; vmovupd ymm1, [rdi]
      c5 fa 10 17          ; vmovss xmm2, [rdi]
      c5 fb 10 1f          ; vmovsd xmm3, [rdi]
      c5 f8 28 e0          ; vmovaps xmm4, xmm0
      c5 f9 28 e9          ; vmovapd xmm5, xmm1
      c5 fa 12 c0          ; vmovsldup xmm0, xmm0
      c5 fb 12 c9          ; vmovddup xmm1, xmm1
      c5 fa 16 d2          ; vmovshdup xmm2, xmm2
      c5 fc 57 c0          ; vxorps ymm0, ymm0, ymm0
      c5 f5 54 c9          ; vandpd ymm1, ymm1, ymm1
      c5 f4 56 c9          ; vorps ymm1, ymm1, ymm1
      c5 fc 58 c1          ; vaddps ymm0, ymm0, ymm1
      c5 fd 58 c9          ; vaddpd ymm1, ymm1, ymm1
      c5 ea 5c d3          ; vsubss xmm2, xmm2, xmm3
      c5 fc 59 c1          ; vmulps ymm0, ymm0, ymm1
      c5 e3 5e db          ; vdivsd xmm3, xmm3, xmm3
      c5 fc 51 c0          ; vsqrtps ymm0, ymm0, ymm0
      c5 fc 5d c1          ; vminps ymm0, ymm0, ymm1
      c5 f5 5f c9          ; vmaxpd ymm1, ymm1, ymm1
      c5 f8 2e c2          ; vucomiss xmm0, xmm2
      c5 f9 2f cb          ; vcomisd xmm1, xmm3
      c5 fc c2 c1 01       ; vcmpps ymm0, ymm0, ymm1, 1
      c5 eb 2a d8          ; vcvtsi2sd xmm3, xmm2, eax
      c5 fb 2c c3          ; vcvttsd2si eax, xmm3
      c5 f8 5a c0          ; vcvtps2pd xmm0, xmm0
      c5 f9 5a c9          ; vcvtpd2ps xmm1, xmm1
      c5 fc 5b c0          ; vcvtdq2ps ymm0, ymm0
      c5 f8 77             ; vzeroupper
      31 c0                ; xor eax, eax
      c3                   ; ret
    `,
  );

  // Shuffles, broadcasts, permutes, lane insert/extract, blends, rounding
  assertPositiveAvx2(
    "avx_fp shuffle/broadcast/permute/blend/round",
    `
      48 83 fe 10                ; cmp rsi, 16
      72 57                      ; jb done
      c4 e2 7d 18 c0             ; vbroadcastss ymm0, xmm0
      c4 e2 7d 19 c9             ; vbroadcastsd ymm1, xmm1
      c4 e2 7d 1a 17             ; vbroadcastf128 ymm2, [rdi]
      c5 fc 14 c1                ; vunpcklps ymm0, ymm0, ymm1
      c5 fc c6 c1 1b             ; vshufps ymm0, ymm0, ymm1, 0x1b
      c4 e3 7d 04 c0 1b          ; vpermilps ymm0, ymm0, 0x1b
      c4 e3 fd 01 c9 1b          ; vpermpd ymm1, ymm1, 0x1b
      c4 e3 7d 06 c1 20          ; vperm2f128 ymm0, ymm0, ymm1, 0x20
      c4 e3 7d 18 c1 01          ; vinsertf128 ymm0, ymm0, xmm1, 1
      c4 e3 7d 19 c0 01          ; vextractf128 xmm0, ymm0, 1
      c4 e3 7d 02 c1 55          ; vpblendd ymm0, ymm0, ymm1, 0x55
      c4 e3 7d 0c c1 55          ; vblendps ymm0, ymm0, ymm1, 0x55
      c4 e3 7d 4a c1 20          ; vblendvps ymm0, ymm0, ymm1, ymm2
      c4 e3 7d 4b c9 20          ; vblendvpd ymm1, ymm0, ymm1, ymm2
      c4 e3 7d 08 c0 00          ; vroundps ymm0, ymm0, 0
      c5 f8 77                   ; vzeroupper
      31 c0                      ; xor eax, eax
      c3                         ; ret
    `,
  );
});

test("positive: VEX FMA3 (avx_fma) register and bounded memory forms", () => {
  assertPositiveAvx2(
    "avx_fma reg and mem",
    `
      48 83 fe 20          ; cmp rsi, 32
      72 28                ; jb done
      c4 e2 75 98 c2       ; vfmadd132ps ymm0, ymm1, ymm2
      c4 e2 f5 a8 c2       ; vfmadd213pd ymm0, ymm1, ymm2
      c4 e2 75 b8 07       ; vfmadd231ps ymm0, ymm1, [rdi]
      c4 e2 f1 b9 c2       ; vfmadd231sd xmm0, xmm1, xmm2
      c4 e2 71 bb c2       ; vfmsub231ss xmm0, xmm1, xmm2
      c4 e2 75 bc c2       ; vfnmadd231ps ymm0, ymm1, ymm2
      c4 e2 f5 be c2       ; vfnmsub231pd ymm0, ymm1, ymm2
      c5 f8 77             ; vzeroupper
      31 c0                ; xor eax, eax
      c3                   ; ret
    `,
  );
});

test("positive: VEX vpextrd/vpextrq, vpinsrd/vpinsrq, and vmovmskps/vmovmskpd (with tight bitmask bounds)", () => {
  // vpextrd, vpextrq, vpinsrd, vpinsrq (register + bounded memory forms)
  assertPositiveAvx2(
    "vpextrd/q + vpinsrd/q reg and bounded mem",
    `
      48 83 fe 08                ; cmp rsi, 8
      72 2c                      ; jb done
      c4 e3 79 22 07 00          ; vpinsrd xmm0, xmm0, [rdi], 0
      c4 e3 f9 22 07 01          ; vpinsrq xmm0, xmm0, [rdi], 1
      c4 e3 79 22 c0 02          ; vpinsrd xmm0, xmm0, eax, 2
      c4 e3 f9 22 c0 00          ; vpinsrq xmm0, xmm0, rax, 0
      c4 e3 79 16 c0 01          ; vpextrd eax, xmm0, 1
      c4 e3 f9 16 c0 01          ; vpextrq rax, xmm0, 1
      c4 e3 79 16 44 24 f8 00    ; vpextrd [rsp-8], xmm0, 0
      c3                         ; ret
    `,
  );

  // vmovmskps (128-bit -> [0, 15]) and vmovmskpd (128-bit -> [0, 3], 256-bit -> [0, 15])
  // Used directly as a verified byte index into a guarded 16-byte buffer!
  assertPositiveAvx2(
    "vmovmskps/pd 128/256-bit and tight mask bounds",
    `
      48 83 fe 10       ; cmp rsi, 16
      72 1b             ; jb done
      c5 f8 50 c0       ; vmovmskps eax, xmm0    -> [0, 15]
      0f b6 0c 07       ; movzx ecx, byte [rdi+rax]
      c5 f9 50 c0       ; vmovmskpd eax, xmm0    -> [0, 3]
      0f b6 14 07       ; movzx edx, byte [rdi+rax]
      c5 fd 50 c0       ; vmovmskpd eax, ymm0    -> [0, 15]
      0f b6 04 07       ; movzx eax, byte [rdi+rax]
      c5 f8 77          ; vzeroupper
      c3                ; ret
    `,
  );

  // 256-bit vmovmskps -> [0, 255] indexing a guarded 256-byte buffer
  assertPositiveAvx2(
    "vmovmskps 256-bit [0, 255] bound",
    `
      48 81 fe 00 01 00 00  ; cmp rsi, 256
      72 0b                 ; jb done
      c5 fc 50 c0           ; vmovmskps eax, ymm0 -> [0, 255]
      0f b6 04 07           ; movzx eax, byte [rdi+rax]
      c5 f8 77              ; vzeroupper
      c3                    ; ret
    `,
  );
});

test("negative: every newly mapped group is refused under LEAF, SIMD, and SSE4 profiles with requiredProfile=zerolang-avx2-v1", () => {
  assertRefusedBelowAvx2("avx_fp vaddps", "c5 f8 58 c0 c3");
  assertRefusedBelowAvx2("avx_fp vblendvps", "c4 e3 79 4a c1 20 c3");
  assertRefusedBelowAvx2("avx_fma vfmadd231ps", "c4 e2 75 b8 c2 c5 f8 77 c3");
  assertRefusedBelowAvx2("avx_fma vfmadd231sd", "c4 e2 f1 b9 c2 c3");
  assertRefusedBelowAvx2("avx_extract vpextrd", "c4 e3 79 16 c0 01 c3");
  assertRefusedBelowAvx2("avx_extract vpextrq", "c4 e3 f9 16 c0 01 c3");
  assertRefusedBelowAvx2("avx_shuffle vpinsrd", "c4 e3 79 22 c0 01 c3");
  assertRefusedBelowAvx2("avx_shuffle vpinsrq", "c4 e3 f9 22 c0 01 c3");
  assertRefusedBelowAvx2("avx_bitmask vmovmskps", "c5 f8 50 c0 c3");
  assertRefusedBelowAvx2("avx_bitmask vmovmskpd", "c5 f9 50 c0 c3");
});

test("negative: memory bounds, alignment, invalid operand forms, and unmapped VEX forms remain fail-closed under zerolang-avx2-v1", () => {
  // Out-of-bounds memory loads/stores across each group
  const oobCases: readonly [string, string][] = [
    ["unguarded vmovups [rdi]", "c5 fc 10 07 c5 f8 77 c3"],
    ["unguarded vfmadd231ps [rdi]", "c4 e2 75 b8 07 c5 f8 77 c3"],
    ["unguarded vpinsrd [rdi]", "c4 e3 79 22 07 00 c3"],
    ["unguarded vbroadcastf128 [rdi]", "c4 e2 7d 1a 17 c5 f8 77 c3"],
    // 256-bit vmovmskps has [0, 255], which exceeds a 16-byte guarded buffer!
    ["vmovmskps ymm0 indexing 16-byte buffer", "48 83 fe 10 72 0b c5 fc 50 c0 0f b6 04 07 c5 f8 77 c3"],
  ];
  for (const [name, hex] of oobCases) {
    const res = verifyLeaf(hexBytes(hex), AVX2_PROFILE);
    assert.equal(res.ok, false, `${name} must fail`);
    assert.equal(res.code, "illegal-memory-access", `${name} expected illegal-memory-access, got ${res.code}: ${res.message}`);
  }

  // Unaligned vmovaps [rdi+1] even with sufficient length fails with unaligned-memory-access
  const unaligned = verifyLeaf(
    hexBytes("48 83 fe 20 72 05 c5 f8 28 47 01 c3"),
    AVX2_PROFILE,
  );
  assert.equal(unaligned.ok, false);
  assert.equal(unaligned.code, "unaligned-memory-access");

  // Invalid ModRM / VEX.L forms fail closed at decode time
  const invalidForms: readonly [string, string, string][] = [
    ["vmovmskps memory operand (mod!=3)", "c5 f8 50 07 c3", "opcode-not-allowed"],
    ["vbroadcastf128 register operand (mod==3)", "c4 e2 7d 1a c1 c3", "opcode-not-allowed"],
    ["vpermpd 128-bit VEX.L=0 (#UD)", "c4 e3 f9 01 c1 1b c3", "undecodable"],
  ];
  for (const [name, hex, expectedCode] of invalidForms) {
    const res = verifyLeaf(hexBytes(hex), AVX2_PROFILE);
    assert.equal(res.ok, false, `${name} must fail`);
    assert.equal(res.code, expectedCode, `${name} expected ${expectedCode}, got ${res.code}`);
  }

  // Unmapped VEX form vphminposuw stays refused under AVX2
  const vphmin = verifyLeaf(hexBytes("c4 e2 79 41 c0 c3"), AVX2_PROFILE);
  assert.equal(vphmin.ok, false);
  assert.equal(vphmin.code, "opcode-not-allowed");
});

test("side-channel tables and taint: DOIT vs non-DOIT latency verdicts and vucomiss flag/taint handling", () => {
  // Check latency verdicts and flag specs on decoded instructions
  const sampleHex = `
    c4 e3 79 22 c0 00    ; vpinsrd xmm0, xmm0, eax, 0   (DOIT fixed_all)
    c4 e3 79 16 c0 00    ; vpextrd eax, xmm0, 0         (DOIT fixed_all)
    c5 f8 58 c0          ; vaddps xmm0, xmm0, xmm0      (non-DOIT variable)
    c4 e2 71 b9 c2       ; vfmadd231ss xmm0, xmm1, xmm2 (non-DOIT variable)
    c5 f8 50 c0          ; vmovmskps eax, xmm0          (non-DOIT variable)
    c5 f8 2e c1          ; vucomiss xmm0, xmm1          (non-DOIT variable, sets FLAGS_ARITH_ALL)
    c3                   ; ret
  `;
  const dec = decodeLeaf(hexBytes(sampleHex));
  assert.equal(dec.ok, true);
  if (dec.ok) {
    const [vpinsrd, vpextrd, vaddps, vfmadd, vmovmskps, vucomiss] = dec.insns;
    for (const model of ["x86_64-doitm-v1", "x86_64-no-mul-v1", "x86_64-doitm-v2"] as const) {
      assert.equal(lookupX64Latency(vpinsrd!, model), "fixed_all");
      assert.equal(lookupX64Latency(vpextrd!, model), "fixed_all");
      assert.equal(lookupX64Latency(vaddps!, model), "variable");
      assert.equal(lookupX64Latency(vfmadd!, model), "variable");
      assert.equal(lookupX64Latency(vmovmskps!, model), "variable");
      assert.equal(lookupX64Latency(vucomiss!, model), "variable");
    }
    assert.equal(lookupX64FlagSpec(vpinsrd!)?.definedMask, 0);
    assert.equal(lookupX64FlagSpec(vpextrd!)?.definedMask, 0);
    assert.equal(lookupX64FlagSpec(vaddps!)?.definedMask, 0);
    assert.equal(lookupX64FlagSpec(vfmadd!)?.definedMask, 0);
    assert.equal(lookupX64FlagSpec(vmovmskps!)?.definedMask, 0);
    assert.equal(lookupX64FlagSpec(vucomiss!)?.definedMask, FLAG_BIT_ALL);
  }

  // End-to-end CT check: DOIT vpinsrd+vpextrd on secret edi passes; non-DOIT vaddps/vfmadd231ps fail closed
  const makeCtContract = (bytes: number[]) => {
    const codeSha = "sha256:" + createHash("sha256").update(Buffer.from(bytes)).digest("hex");
    const text = JSON.stringify({
      schema: "zerolang-contract-v1",
      id: "test/vex_ct",
      version: "1.0.0",
      target: "linux-x86_64",
      isa_profile: "zerolang-avx2-v1",
      verification_mode: "self_verified",
      code_sha256: codeSha,
      code_bytes: bytes.length,
      rodata: null,
      allowed_entry_offsets: [0],
      abi: {
        params: [{ reg: "rdi", name: "x", kind: "int", width: 64, signed: false, min: 0, max: "profile.max_input_bytes" }],
        returns: [{ reg: "rax", name: "out", kind: "int", width: 64, signed: false, min: 0, max: "profile.max_input_bytes" }],
        clobbers: ["rax", "rdi", "flags"],
        preserves: ["rbx", "rcx", "rdx", "rsi", "rbp", "rsp", "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15"],
        stack_bytes: 0,
        stack_align: 8,
      },
      memory: { side_effect_class: "pure", disjoint_pairs: [], writes_only_declared_params: true },
      termination: { kind: "straight_line" },
    });
    const jp = parseJson(text);
    assert.equal(jp.ok, true);
    if (!jp.ok) throw new Error("json");
    const cv = validateContract(jp.value);
    assert.equal(cv.ok, true, cv.ok ? "" : JSON.stringify(cv.errors));
    if (!cv.ok) throw new Error("contract");
    return { contract: cv.value, text };
  };

  const specJson = JSON.stringify({
    schema: "zerolang-spec-v1",
    secrets: {
      params: [{ name: "x", scope: "value" }],
      returns: [{ name: "out", classification: "secret" }],
      erase: {},
    },
    requires: [],
    ensures: [{ op: "lit", sort: "bool", v: true }],
  });

  // Positive CT + secret erasure:
  // vpxor xmm0, xmm0, xmm0; vpinsrd xmm0, xmm0, edi, 0; vpextrd eax, xmm0, 0;
  // vpxor xmm0, xmm0, xmm0; sub edi, edi; ret
  const doitBytes = hexBytes("c5 f9 ef c0 c4 e3 79 22 c7 00 c4 e3 79 16 c0 00 c5 f9 ef c0 29 ff c3");
  const doitC = makeCtContract(doitBytes);
  const doitSpec = parseAndValidateSpec(specJson, doitC.text);
  assert.equal(doitSpec.ok, true, doitSpec.ok ? "" : doitSpec.message);
  const doitVer = verifyLeafWithStates(doitBytes, AVX2_PROFILE);
  assert.equal(doitVer.ok, true);
  if (doitVer.ok && doitSpec.ok) {
    const ctOk = verifySideChannelX64(
      doitVer.insns,
      doitVer.states,
      doitSpec.spec,
      doitC.contract,
      null,
      AVX2_PROFILE,
      "x86_64-doitm-v2",
    );
    assert.equal(ctOk.ok, true, ctOk.ok ? "" : `${ctOk.code}: ${ctOk.message}`);
  }

  // Negative CT: vpxor xmm0, xmm0, xmm0; vpinsrd xmm0, xmm0, edi, 0; vaddps xmm0, xmm0, xmm0; vpextrd eax, xmm0, 0; ret
  const varBytes = hexBytes("c5 f9 ef c0 c4 e3 79 22 c7 00 c5 f8 58 c0 c4 e3 79 16 c0 00 c3");
  const varC = makeCtContract(varBytes);
  const varSpec = parseAndValidateSpec(specJson, varC.text);
  assert.equal(varSpec.ok, true);
  const varVer = verifyLeafWithStates(varBytes, AVX2_PROFILE);
  assert.equal(varVer.ok, true);
  if (varVer.ok && varSpec.ok) {
    const ctFail = verifySideChannelX64(
      varVer.insns,
      varVer.states,
      varSpec.spec,
      varC.contract,
      null,
      AVX2_PROFILE,
      "x86_64-doitm-v2",
    );
    assert.equal(ctFail.ok, false, "vaddps on secret operand must fail closed in CT mode");
    if (!ctFail.ok) assert.equal(ctFail.code, "ct-secret-var-latency");
  }

  // Negative CT: FMA3 vfmadd231ss on secret operand must fail closed in CT mode
  const fmaBytes = hexBytes("c5 f9 ef c0 c4 e3 79 22 c7 00 c4 e2 71 b9 c0 c4 e3 79 16 c0 00 c3");
  const fmaC = makeCtContract(fmaBytes);
  const fmaSpec = parseAndValidateSpec(specJson, fmaC.text);
  assert.equal(fmaSpec.ok, true);
  const fmaVer = verifyLeafWithStates(fmaBytes, AVX2_PROFILE);
  assert.equal(fmaVer.ok, true);
  if (fmaVer.ok && fmaSpec.ok) {
    const ctFail = verifySideChannelX64(
      fmaVer.insns,
      fmaVer.states,
      fmaSpec.spec,
      fmaC.contract,
      null,
      AVX2_PROFILE,
      "x86_64-doitm-v2",
    );
    assert.equal(ctFail.ok, false, "vfmadd231ss on secret operand must fail closed in CT mode");
    if (!ctFail.ok) assert.equal(ctFail.code, "ct-secret-var-latency");
  }

  // Negative CT: vmovmskps on secret operand must fail closed in CT mode (not in Intel DOIT ID 768547)
  const mskBytes = hexBytes("c5 f9 ef c0 c4 e3 79 22 c7 00 c5 f8 50 c0 c3");
  const mskC = makeCtContract(mskBytes);
  const mskSpec = parseAndValidateSpec(specJson, mskC.text);
  assert.equal(mskSpec.ok, true);
  const mskVer = verifyLeafWithStates(mskBytes, AVX2_PROFILE);
  assert.equal(mskVer.ok, true);
  if (mskVer.ok && mskSpec.ok) {
    const ctFail = verifySideChannelX64(
      mskVer.insns,
      mskVer.states,
      mskSpec.spec,
      mskC.contract,
      null,
      AVX2_PROFILE,
      "x86_64-doitm-v2",
    );
    assert.equal(ctFail.ok, false, "vmovmskps on secret operand must fail closed in CT mode");
    if (!ctFail.ok) assert.equal(ctFail.code, "ct-secret-var-latency");
  }
});
