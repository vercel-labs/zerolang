import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import test from "node:test";

import { X86_64_ARCH } from "../src/arch/descriptor.ts";
import { analyzeClobbers } from "../src/verify/clobbers.ts";
import { crossCheck } from "../src/verify/cross-check.ts";
import { decodeLeaf } from "../src/verify/decode-x64.ts";
import { verifyLeaf } from "../src/verify/index.ts";
import {
  deriveX64FormKeyFromDecoded,
  deriveX64FormKeyFromOracle,
  isX64FormCtEligible,
  lookupX64FormPolicy,
  maxRequiredCpuLevel,
  requiredCpuFeaturesForInsns,
  requiredProfileSpecForForm,
  scanX64RequiredIsaBytes,
  X64_FEAT_AES,
  X64_FEAT_PCLMUL,
  X64_FEAT_SHA,
  X64_FEAT_V2,
  X64_FEAT_V3,
} from "../src/verify/isa-policy.ts";
import { profileById, profileVerdictFor } from "../src/verify/isa-profile.ts";
import { decodeWithOracle } from "../src/verify/oracle-x64.ts";

function parseHex(text: string): number[] {
  const clean = text.replace(/;[^\n]*/g, "").trim();
  if (clean.length === 0) return [];
  return clean.split(/\s+/).map((tok) => Number.parseInt(tok, 16));
}

function runZeroCli(args: readonly string[]): { status: number; stdout: string; stderr: string } {
  const zeroBin = process.env.ZERO_BIN;
  const res = zeroBin
    ? spawnSync(zeroBin, args, { encoding: "utf8" })
    : spawnSync(process.execPath, ["src/cli.ts", ...args], { encoding: "utf8" });
  return {
    status: res.status ?? -1,
    stdout: res.stdout ?? "",
    stderr: res.stderr ?? "",
  };
}

type CryptoCase = {
  readonly opName: string;
  readonly encoding: "sse" | "vex";
  readonly feature: "aes" | "pclmul" | "sha";
  readonly cpuBit: "aes" | "pclmulqdq" | "sha";
  readonly minProfile: string;
  readonly cpuLevel: "x86-64-v1" | "x86-64-v3";
  readonly regHex: string;
  readonly memHex: string;
  readonly readsDst: boolean;
  readonly hasImm: boolean;
  readonly immVal?: number;
  readonly implicitRead?: string;
};

const ALL_CRYPTO_CASES: readonly CryptoCase[] = [
  // Legacy SSE AES-NI (6 forms)
  {
    opName: "aesimc",
    encoding: "sse",
    feature: "aes",
    cpuBit: "aes",
    minProfile: "zerolang-simd-v1+aes",
    cpuLevel: "x86-64-v1",
    regHex: "66 0f 38 db c1",
    memHex: "66 0f 38 db 0f",
    readsDst: false,
    hasImm: false,
  },
  {
    opName: "aesenc",
    encoding: "sse",
    feature: "aes",
    cpuBit: "aes",
    minProfile: "zerolang-simd-v1+aes",
    cpuLevel: "x86-64-v1",
    regHex: "66 0f 38 dc c1",
    memHex: "66 0f 38 dc 0f",
    readsDst: true,
    hasImm: false,
  },
  {
    opName: "aesenclast",
    encoding: "sse",
    feature: "aes",
    cpuBit: "aes",
    minProfile: "zerolang-simd-v1+aes",
    cpuLevel: "x86-64-v1",
    regHex: "66 0f 38 dd c1",
    memHex: "66 0f 38 dd 0f",
    readsDst: true,
    hasImm: false,
  },
  {
    opName: "aesdec",
    encoding: "sse",
    feature: "aes",
    cpuBit: "aes",
    minProfile: "zerolang-simd-v1+aes",
    cpuLevel: "x86-64-v1",
    regHex: "66 0f 38 de c1",
    memHex: "66 0f 38 de 0f",
    readsDst: true,
    hasImm: false,
  },
  {
    opName: "aesdeclast",
    encoding: "sse",
    feature: "aes",
    cpuBit: "aes",
    minProfile: "zerolang-simd-v1+aes",
    cpuLevel: "x86-64-v1",
    regHex: "66 0f 38 df c1",
    memHex: "66 0f 38 df 0f",
    readsDst: true,
    hasImm: false,
  },
  {
    opName: "aeskeygenassist",
    encoding: "sse",
    feature: "aes",
    cpuBit: "aes",
    minProfile: "zerolang-simd-v1+aes",
    cpuLevel: "x86-64-v1",
    regHex: "66 0f 3a df c1 01",
    memHex: "66 0f 3a df 0f 01",
    readsDst: false,
    hasImm: true,
    immVal: 0x01,
  },
  // Legacy SSE PCLMULQDQ (1 form)
  {
    opName: "pclmulqdq",
    encoding: "sse",
    feature: "pclmul",
    cpuBit: "pclmulqdq",
    minProfile: "zerolang-simd-v1+pclmul",
    cpuLevel: "x86-64-v1",
    regHex: "66 0f 3a 44 c1 10",
    memHex: "66 0f 3a 44 0f 10",
    readsDst: true,
    hasImm: true,
    immVal: 0x10,
  },
  // SHA-NI (7 forms)
  {
    opName: "sha1nexte",
    encoding: "sse",
    feature: "sha",
    cpuBit: "sha",
    minProfile: "zerolang-simd-v1+sha",
    cpuLevel: "x86-64-v1",
    regHex: "0f 38 c8 c1",
    memHex: "0f 38 c8 0f",
    readsDst: true,
    hasImm: false,
  },
  {
    opName: "sha1msg1",
    encoding: "sse",
    feature: "sha",
    cpuBit: "sha",
    minProfile: "zerolang-simd-v1+sha",
    cpuLevel: "x86-64-v1",
    regHex: "0f 38 c9 c1",
    memHex: "0f 38 c9 0f",
    readsDst: true,
    hasImm: false,
  },
  {
    opName: "sha1msg2",
    encoding: "sse",
    feature: "sha",
    cpuBit: "sha",
    minProfile: "zerolang-simd-v1+sha",
    cpuLevel: "x86-64-v1",
    regHex: "0f 38 ca c1",
    memHex: "0f 38 ca 0f",
    readsDst: true,
    hasImm: false,
  },
  {
    opName: "sha256rnds2",
    encoding: "sse",
    feature: "sha",
    cpuBit: "sha",
    minProfile: "zerolang-simd-v1+sha",
    cpuLevel: "x86-64-v1",
    regHex: "0f 38 cb ca",
    memHex: "0f 38 cb 0f",
    readsDst: true,
    hasImm: false,
    implicitRead: "xmm0",
  },
  {
    opName: "sha256msg1",
    encoding: "sse",
    feature: "sha",
    cpuBit: "sha",
    minProfile: "zerolang-simd-v1+sha",
    cpuLevel: "x86-64-v1",
    regHex: "0f 38 cc c1",
    memHex: "0f 38 cc 0f",
    readsDst: true,
    hasImm: false,
  },
  {
    opName: "sha256msg2",
    encoding: "sse",
    feature: "sha",
    cpuBit: "sha",
    minProfile: "zerolang-simd-v1+sha",
    cpuLevel: "x86-64-v1",
    regHex: "0f 38 cd c1",
    memHex: "0f 38 cd 0f",
    readsDst: true,
    hasImm: false,
  },
  {
    opName: "sha1rnds4",
    encoding: "sse",
    feature: "sha",
    cpuBit: "sha",
    minProfile: "zerolang-simd-v1+sha",
    cpuLevel: "x86-64-v1",
    regHex: "0f 3a cc c1 02",
    memHex: "0f 3a cc 0f 02",
    readsDst: true,
    hasImm: true,
    immVal: 0x02,
  },
  // VEX-128 AES (6 forms)
  {
    opName: "vaesimc",
    encoding: "vex",
    feature: "aes",
    cpuBit: "aes",
    minProfile: "zerolang-avx2-v1+aes",
    cpuLevel: "x86-64-v3",
    regHex: "c4 e2 79 db c1",
    memHex: "c4 e2 79 db 0f",
    readsDst: false,
    hasImm: false,
  },
  {
    opName: "vaesenc",
    encoding: "vex",
    feature: "aes",
    cpuBit: "aes",
    minProfile: "zerolang-avx2-v1+aes",
    cpuLevel: "x86-64-v3",
    regHex: "c4 e2 71 dc c2",
    memHex: "c4 e2 71 dc 0f",
    readsDst: false,
    hasImm: false,
  },
  {
    opName: "vaesenclast",
    encoding: "vex",
    feature: "aes",
    cpuBit: "aes",
    minProfile: "zerolang-avx2-v1+aes",
    cpuLevel: "x86-64-v3",
    regHex: "c4 e2 71 dd c2",
    memHex: "c4 e2 71 dd 0f",
    readsDst: false,
    hasImm: false,
  },
  {
    opName: "vaesdec",
    encoding: "vex",
    feature: "aes",
    cpuBit: "aes",
    minProfile: "zerolang-avx2-v1+aes",
    cpuLevel: "x86-64-v3",
    regHex: "c4 e2 71 de c2",
    memHex: "c4 e2 71 de 0f",
    readsDst: false,
    hasImm: false,
  },
  {
    opName: "vaesdeclast",
    encoding: "vex",
    feature: "aes",
    cpuBit: "aes",
    minProfile: "zerolang-avx2-v1+aes",
    cpuLevel: "x86-64-v3",
    regHex: "c4 e2 71 df c2",
    memHex: "c4 e2 71 df 0f",
    readsDst: false,
    hasImm: false,
  },
  {
    opName: "vaeskeygenassist",
    encoding: "vex",
    feature: "aes",
    cpuBit: "aes",
    minProfile: "zerolang-avx2-v1+aes",
    cpuLevel: "x86-64-v3",
    regHex: "c4 e3 79 df c1 04",
    memHex: "c4 e3 79 df 0f 04",
    readsDst: false,
    hasImm: true,
    immVal: 0x04,
  },
  // VEX-128 PCLMULQDQ (1 form)
  {
    opName: "vpclmulqdq",
    encoding: "vex",
    feature: "pclmul",
    cpuBit: "pclmulqdq",
    minProfile: "zerolang-avx2-v1+pclmul",
    cpuLevel: "x86-64-v3",
    regHex: "c4 e3 71 44 c2 11",
    memHex: "c4 e3 71 44 0f 11",
    readsDst: false,
    hasImm: true,
    immVal: 0x11,
  },
];

test("all 21 x86-64 hardware crypto forms dual-decode, cross-check, and derive matching formKeys", () => {
  assert.equal(ALL_CRYPTO_CASES.length, 21);

  for (const c of ALL_CRYPTO_CASES) {
    for (const kind of ["reg", "mem"] as const) {
      const bytes = parseHex((kind === "reg" ? c.regHex : c.memHex) + " c3");
      const dec = decodeLeaf(bytes);
      assert.equal(dec.ok, true, `${c.opName} (${kind}) decodeLeaf failed: ${dec.ok ? "" : dec.message}`);
      if (!dec.ok) continue;
      assert.equal(dec.insns.length, 2);
      const insn = dec.insns[0]!;
      assert.equal(insn.opClass, "crypto", `${c.opName} (${kind}) opClass`);
      assert.equal(insn.opName, c.opName, `${c.opName} (${kind}) opName`);
      assert.equal(insn.opWidth, 128);
      assert.equal(insn.srcWidth, 128);
      assert.equal(insn.flagEffect, "none");

      if (c.hasImm) {
        assert.equal(insn.immediate, c.immVal, `${c.opName} (${kind}) imm8`);
      } else {
        assert.equal(insn.immediate, null, `${c.opName} (${kind}) no imm`);
      }

      const dst = insn.dstReg;
      assert.ok(dst !== null, `${c.opName} (${kind}) has dstReg`);
      assert.deepEqual(insn.writesRegs, [dst]);

      if (c.encoding === "sse") {
        assert.equal(
          insn.readsRegs.includes(dst),
          c.readsDst,
          `${c.opName} (${kind}) readsDst expectation mismatch: readsRegs=${insn.readsRegs.join(",")}`,
        );
      }
      if (c.implicitRead !== undefined) {
        assert.ok(
          insn.readsRegs.includes(c.implicitRead),
          `${c.opName} (${kind}) must record implicit read of ${c.implicitRead}`,
        );
      }

      if (kind === "mem") {
        assert.equal(insn.memAccess.length, 1);
        assert.equal(insn.memAccess[0]!.width, 16);
        assert.equal(insn.memAccess[0]!.kind, "read");
        assert.equal(
          insn.memAccess[0]!.requiredAlign,
          c.encoding === "sse" ? 16 : 1,
          `${c.opName} memory requiredAlign`,
        );
      } else {
        assert.equal(insn.memAccess.length, 0);
      }

      // Independent oracle + cross-check
      const ora = decodeWithOracle(bytes);
      assert.equal(ora.ok, true, `${c.opName} (${kind}) oracle failed`);
      if (!ora.ok) continue;
      const xchk = crossCheck(bytes, dec.insns);
      assert.equal(xchk.ok, true, `${c.opName} (${kind}) crossCheck failed: ${xchk.ok ? "" : xchk.message}`);

      const expectedKey = `${c.encoding}:${c.opName}:${kind}`;
      assert.equal(deriveX64FormKeyFromDecoded(insn), expectedKey);
      assert.equal(deriveX64FormKeyFromOracle(ora.insns[0]!), expectedKey);

      // Closed policy table, CPU level, CPU feature bit, and CT eligibility
      const entry = lookupX64FormPolicy(insn);
      assert.ok(entry !== null, `${c.opName} (${kind}) missing policy entry`);
      if (entry === null) continue;
      assert.equal(requiredProfileSpecForForm(entry), c.minProfile);
      assert.equal(entry.requiredCpuLevel, c.cpuLevel);
      assert.deepEqual(entry.requiredCpuFeatures, [c.cpuBit]);
      assert.equal(entry.proveExact, false);
      assert.equal(entry.ctEligible, true);
      assert.equal(isX64FormCtEligible(insn), true);
      assert.deepEqual(requiredCpuFeaturesForInsns([insn], X86_64_ARCH.id), [c.cpuBit]);
      assert.equal(maxRequiredCpuLevel([insn], X86_64_ARCH.id), c.cpuLevel);

      // Raw-byte scanner lockstep
      const scanned = scanX64RequiredIsaBytes(bytes, true);
      assert.equal(scanned.ok, true);
      if (scanned.ok) {
        assert.equal(scanned.level, c.cpuLevel);
        const expectedMask =
          (c.cpuLevel === "x86-64-v3" ? X64_FEAT_V2 | X64_FEAT_V3 : 0) |
          (c.feature === "aes" ? X64_FEAT_AES : c.feature === "pclmul" ? X64_FEAT_PCLMUL : X64_FEAT_SHA);
        assert.equal(scanned.featuresMask, expectedMask, `${c.opName} (${kind}) scanner feature mask`);
      }
    }
  }
});

test("REX.R/REX.B extended XMM8-XMM15, VEX W=1 (WIG), and sha256rnds2 implicit xmm0 deduplication", () => {
  const extendedCases: readonly { label: string; hex: string; dst: string; src: string | null; reads: readonly string[] }[] = [
    {
      label: "aesenc xmm8, xmm9",
      hex: "66 45 0f 38 dc c1 c3",
      dst: "xmm8",
      src: "xmm9",
      reads: ["xmm8", "xmm9"],
    },
    {
      label: "sha256rnds2 xmm9, xmm10 (implicit xmm0)",
      hex: "45 0f 38 cb ca c3",
      dst: "xmm9",
      src: "xmm10",
      reads: ["xmm9", "xmm10", "xmm0"],
    },
    {
      label: "sha256rnds2 xmm0, xmm1 (xmm0 already explicit, no duplicate)",
      hex: "0f 38 cb c1 c3",
      dst: "xmm0",
      src: "xmm1",
      reads: ["xmm0", "xmm1"],
    },
    {
      label: "vaesenc xmm0, xmm1, xmm2 with VEX.W=1 (WIG)",
      hex: "c4 e2 f1 dc c2 c3",
      dst: "xmm0",
      src: "xmm1",
      reads: ["xmm1", "xmm2"],
    },
    {
      label: "vpclmulqdq xmm0, xmm1, xmm2, 0x10 with VEX.W=1 (WIG)",
      hex: "c4 e3 f1 44 c2 10 c3",
      dst: "xmm0",
      src: "xmm1",
      reads: ["xmm1", "xmm2"],
    },
  ];

  for (const tc of extendedCases) {
    const bytes = parseHex(tc.hex);
    const dec = decodeLeaf(bytes);
    assert.equal(dec.ok, true, `${tc.label}: decode failed`);
    if (!dec.ok) continue;
    const xchk = crossCheck(bytes, dec.insns);
    assert.equal(xchk.ok, true, `${tc.label}: crossCheck failed`);
    const insn = dec.insns[0]!;
    assert.equal(insn.dstReg, tc.dst, `${tc.label}: dstReg`);
    assert.equal(insn.srcReg, tc.src, `${tc.label}: srcReg`);
    assert.deepEqual(insn.readsRegs, tc.reads, `${tc.label}: readsRegs`);
  }
});

test("malformed and unsupported hardware crypto encodings fail closed in both decoders", () => {
  const invalidCases: readonly { label: string; hex: string }[] = [
    { label: "aesimc missing 66", hex: "0f 38 db c1 c3" },
    { label: "aesenc missing 66", hex: "0f 38 dc c1 c3" },
    { label: "pclmulqdq missing 66", hex: "0f 3a 44 c1 00 c3" },
    { label: "aeskeygenassist missing 66", hex: "0f 3a df c1 01 c3" },
    { label: "sha1nexte with forbidden 66", hex: "66 0f 38 c8 c1 c3" },
    { label: "sha256rnds2 with forbidden f2", hex: "f2 0f 38 cb ca c3" },
    { label: "sha256msg1 with forbidden f3", hex: "f3 0f 38 cc c1 c3" },
    { label: "sha1rnds4 with forbidden 66", hex: "66 0f 3a cc c1 00 c3" },
    { label: "aesenc with redundant REX.W", hex: "66 48 0f 38 dc c1 c3" },
    { label: "sha256rnds2 with redundant REX.W", hex: "48 0f 38 cb ca c3" },
    { label: "aesenc with lock prefix", hex: "f0 66 0f 38 dc 07 c3" },
    { label: "sha256rnds2 with lock prefix", hex: "f0 0f 38 cb 07 c3" },
    { label: "VEX.256 vaesimc (invalid L=1)", hex: "c4 e2 7d db c1 c3" },
    { label: "VEX.256 vaesenc (requires VAES, must fail closed)", hex: "c4 e2 75 dc c2 c3" },
    { label: "VEX.256 vaesenclast (requires VAES, must fail closed)", hex: "c4 e2 75 dd c2 c3" },
    { label: "VEX.256 vaesdec (requires VAES, must fail closed)", hex: "c4 e2 75 de c2 c3" },
    { label: "VEX.256 vaesdeclast (requires VAES, must fail closed)", hex: "c4 e2 75 df c2 c3" },
    { label: "VEX.256 vaeskeygenassist (invalid L=1)", hex: "c4 e3 7d df c1 01 c3" },
    { label: "VEX.256 vpclmulqdq (requires VPCLMULQDQ, must fail closed)", hex: "c4 e3 75 44 c2 10 c3" },
    { label: "VEX.128 vaesimc with non-zero vvvv", hex: "c4 e2 71 db c1 c3" },
    { label: "VEX.128 vaeskeygenassist with non-zero vvvv", hex: "c4 e3 71 df c1 01 c3" },
    { label: "pclmulqdq truncated imm8", hex: "66 0f 3a 44 c1" },
    { label: "aeskeygenassist truncated imm8", hex: "66 0f 3a df c1" },
    { label: "sha1rnds4 truncated imm8", hex: "0f 3a cc c1" },
    { label: "vaeskeygenassist truncated imm8", hex: "c4 e3 79 df c1" },
    { label: "vpclmulqdq truncated imm8", hex: "c4 e3 71 44 c2" },
  ];

  for (const tc of invalidCases) {
    const bytes = parseHex(tc.hex);
    const dec = decodeLeaf(bytes);
    assert.equal(dec.ok, false, `${tc.label}: decodeLeaf must fail closed`);
    const ora = decodeWithOracle(bytes);
    assert.equal(ora.ok, false, `${tc.label}: decodeWithOracle must fail closed`);
  }
});

test("profile lattice gating isolates +aes, +pclmul, +sha and separates SSE vs VEX crypto", () => {
  const decodeFirst = (hex: string) => {
    const dec = decodeLeaf(parseHex(hex + " c3"));
    if (!dec.ok) throw new Error(dec.message);
    return dec.insns[0]!;
  };

  const aesenc = decodeFirst("66 0f 38 dc c1");
  const vaesenc = decodeFirst("c4 e2 71 dc c2");
  const pclmul = decodeFirst("66 0f 3a 44 c1 10");
  const vpclmul = decodeFirst("c4 e3 71 44 c2 10");
  const sha256 = decodeFirst("0f 38 cb ca");

  // Pure scalar profiles refuse crypto even with feature flags
  assert.equal(profileVerdictFor("zerolang-leaf-v1+aes", aesenc).ok, false);
  assert.equal(profileVerdictFor("zerolang-func-v2+aes", aesenc).ok, false);
  assert.equal(profileVerdictFor("zerolang-func-v3+sha", sha256).ok, false);

  // Base SIMD / AVX2 profiles without feature flags refuse with exact requiredProfile
  const rAes = profileVerdictFor("zerolang-simd-v1", aesenc);
  assert.equal(rAes.ok, false);
  if (!rAes.ok) assert.equal(rAes.requiredProfile, "zerolang-simd-v1+aes");

  const rVaes = profileVerdictFor("zerolang-avx2-v1", vaesenc);
  assert.equal(rVaes.ok, false);
  if (!rVaes.ok) assert.equal(rVaes.requiredProfile, "zerolang-avx2-v1+aes");

  const rPcl = profileVerdictFor("zerolang-simd-v1", pclmul);
  assert.equal(rPcl.ok, false);
  if (!rPcl.ok) assert.equal(rPcl.requiredProfile, "zerolang-simd-v1+pclmul");

  const rVpcl = profileVerdictFor("zerolang-avx2-v1", vpclmul);
  assert.equal(rVpcl.ok, false);
  if (!rVpcl.ok) assert.equal(rVpcl.requiredProfile, "zerolang-avx2-v1+pclmul");

  const rSha = profileVerdictFor("zerolang-simd-v1", sha256);
  assert.equal(rSha.ok, false);
  if (!rSha.ok) assert.equal(rSha.requiredProfile, "zerolang-simd-v1+sha");

  // Cross-feature isolation
  assert.equal(profileVerdictFor("zerolang-simd-v1+aes", aesenc).ok, true);
  assert.equal(profileVerdictFor("zerolang-simd-v1+aes", vaesenc).ok, false);
  assert.equal(profileVerdictFor("zerolang-simd-v1+aes", pclmul).ok, false);
  assert.equal(profileVerdictFor("zerolang-simd-v1+aes", sha256).ok, false);

  assert.equal(profileVerdictFor("zerolang-simd-v1+pclmul", pclmul).ok, true);
  assert.equal(profileVerdictFor("zerolang-simd-v1+pclmul", vpclmul).ok, false);
  assert.equal(profileVerdictFor("zerolang-simd-v1+pclmul", aesenc).ok, false);

  assert.equal(profileVerdictFor("zerolang-simd-v1+sha", sha256).ok, true);
  assert.equal(profileVerdictFor("zerolang-simd-v1+sha", aesenc).ok, false);

  // AVX2+ and kernel-avx512 profiles admit matching SSE and VEX crypto
  assert.equal(profileVerdictFor("zerolang-avx2-v1+aes", aesenc).ok, true);
  assert.equal(profileVerdictFor("zerolang-avx2-v1+aes", vaesenc).ok, true);
  assert.equal(profileVerdictFor("zerolang-avx2-v1+pclmul", pclmul).ok, true);
  assert.equal(profileVerdictFor("zerolang-avx2-v1+pclmul", vpclmul).ok, true);
  assert.equal(profileVerdictFor("zerolang-avx2-v2+aes+pclmul+sha", vaesenc).ok, true);
  assert.equal(profileVerdictFor("zerolang-avx2-v2+aes+pclmul+sha", vpclmul).ok, true);
  assert.equal(profileVerdictFor("zerolang-avx2-v2+aes+pclmul+sha", sha256).ok, true);
  assert.equal(profileVerdictFor("zerolang-kernel-avx512-v1+aes", aesenc).ok, true);
  assert.equal(profileVerdictFor("zerolang-kernel-avx512-v1+aes", vaesenc).ok, true);
});

test("verifyLeaf accepts valid +aes, +pclmul, +sha leaves and enforces 16B SSE alignment and bounds", () => {
  // Valid AES-NI leaf using 16B-aligned stack spill (`rsp % 16 === 8` at SysV entry, so `sub rsp, 24` aligns `[rsp+0]` to 16B) + all 6 SSE AES-NI ops:
  //   sub rsp, 24
  //   pxor xmm0, xmm0
  //   movdqa [rsp], xmm0
  //   aeskeygenassist xmm1, xmm0, 0x01
  //   aesimc xmm2, [rsp]
  //   aesenc xmm0, xmm1
  //   aesenclast xmm0, [rsp]
  //   aesdec xmm0, xmm2
  //   aesdeclast xmm0, xmm1
  //   movd eax, xmm0
  //   add rsp, 24
  //   ret
  const aesLeaf = parseHex(
    "48 83 ec 18 " +
    "66 0f ef c0 " +
    "66 0f 7f 04 24 " +
    "66 0f 3a df c8 01 " +
    "66 0f 38 db 14 24 " +
    "66 0f 38 dc c1 " +
    "66 0f 38 dd 04 24 " +
    "66 0f 38 de c2 " +
    "66 0f 38 df c1 " +
    "66 0f 7e c0 " +
    "48 83 c4 18 " +
    "c3",
  );
  const simdAes = profileById("zerolang-simd-v1+aes")!;
  const simdBase = profileById("zerolang-simd-v1")!;
  const vAesOk = verifyLeaf(aesLeaf, simdAes);
  assert.equal(vAesOk.ok, true, `valid AES-NI leaf refused: ${vAesOk.ok ? "" : vAesOk.message}`);
  const vAesNoFeat = verifyLeaf(aesLeaf, simdBase);
  assert.equal(vAesNoFeat.ok, false);
  if (!vAesNoFeat.ok) assert.equal(vAesNoFeat.code, "opcode-not-allowed");

  // Negative: SSE aesenc from unaligned buffer [rdi + 1] (even when len >= 32) must fail alignment check
  const unalignedSseAes = parseHex(
    "48 83 fe 20 " + // cmp rsi, 32
    "72 0a " +       // jb done (4 + 6 = 10 bytes)
    "66 0f ef c0 " + // pxor xmm0, xmm0
    "66 0f 38 dc 47 01 " + // aesenc xmm0, [rdi + 1]
    "31 c0 c3",      // done: xor eax, eax; ret
  );
  const vUnalignedSse = verifyLeaf(unalignedSseAes, simdAes);
  assert.equal(vUnalignedSse.ok, false);
  if (!vUnalignedSse.ok) assert.equal(vUnalignedSse.code, "unaligned-memory-access");

  // Positive: VEX-128 vaesenc from unaligned buffer [rdi + 1] passes under zerolang-avx2-v1+aes
  const unalignedVexAes = parseHex(
    "48 83 fe 20 " +       // cmp rsi, 32
    "72 0d " +             // jb done
    "c5 f9 ef c0 " +       // vpxor xmm0, xmm0, xmm0
    "c4 e2 79 dc 47 01 " + // vaesenc xmm0, xmm0, [rdi + 1]
    "c5 f8 77 " +          // vzeroupper
    "31 c0 c3",            // done: xor eax, eax; ret
  );
  const avx2Aes = profileById("zerolang-avx2-v1+aes")!;
  const vUnalignedVex = verifyLeaf(unalignedVexAes, avx2Aes);
  assert.equal(vUnalignedVex.ok, true, `VEX-128 unaligned vaesenc refused: ${vUnalignedVex.ok ? "" : vUnalignedVex.message}`);

  // Negative: out-of-bounds memory read in VEX vaesenc (len < 16 not guarded)
  const oobVexAes = parseHex(
    "c5 f9 ef c0 " +    // vpxor xmm0, xmm0, xmm0
    "c4 e2 79 dc 07 " + // vaesenc xmm0, xmm0, [rdi] (unguarded!)
    "c5 f8 77 " +       // vzeroupper
    "31 c0 c3",         // xor eax, eax; ret
  );
  const vOobVex = verifyLeaf(oobVexAes, avx2Aes);
  assert.equal(vOobVex.ok, false);

  // Positive: PCLMULQDQ and VPCLMULQDQ leaves
  const pclmulLeaf = parseHex(
    "66 0f ef c0 " +      // pxor xmm0, xmm0
    "66 0f ef c9 " +      // pxor xmm1, xmm1
    "66 0f 3a 44 c1 00 " + // pclmulqdq xmm0, xmm1, 0x00
    "66 0f 7e c0 " +      // movd eax, xmm0
    "c3",
  );
  assert.equal(verifyLeaf(pclmulLeaf, profileById("zerolang-simd-v1+pclmul")!).ok, true);
  assert.equal(verifyLeaf(pclmulLeaf, simdBase).ok, false);

  const vpclmulLeaf = parseHex(
    "48 83 fe 10 " +          // cmp rsi, 16
    "72 0d " +                // jb done
    "c5 f9 ef c0 " +          // vpxor xmm0, xmm0, xmm0
    "c4 e3 79 44 07 11 " +    // vpclmulqdq xmm0, xmm0, [rdi], 0x11
    "c5 f8 77 " +             // vzeroupper
    "31 c0 c3",               // done: xor eax, eax; ret
  );
  assert.equal(verifyLeaf(vpclmulLeaf, profileById("zerolang-avx2-v1+pclmul")!).ok, true);
  assert.equal(verifyLeaf(vpclmulLeaf, profileById("zerolang-simd-v1+pclmul")!).ok, false);

  // Positive: SHA-NI leaf exercising all 7 SHA-1/SHA-256 instructions with 16B-aligned stack operand
  const shaLeaf = parseHex(
    "48 83 ec 18 " +     // sub rsp, 24 (aligns rsp to 16B under SysV entry mod16_8)
    "66 0f ef c0 " +     // pxor xmm0, xmm0
    "66 0f ef c9 " +     // pxor xmm1, xmm1
    "66 0f ef d2 " +     // pxor xmm2, xmm2
    "66 0f 7f 04 24 " +  // movdqa [rsp], xmm0
    "0f 38 c8 c9 " +     // sha1nexte xmm1, xmm1
    "0f 38 c9 ca " +     // sha1msg1 xmm1, xmm2
    "0f 38 ca ca " +     // sha1msg2 xmm1, xmm2
    "0f 3a cc ca 01 " +  // sha1rnds4 xmm1, xmm2, 1
    "0f 38 cb ca " +     // sha256rnds2 xmm1, xmm2 (<xmm0>)
    "0f 38 cc ca " +     // sha256msg1 xmm1, xmm2
    "0f 38 cd 0c 24 " +  // sha256msg2 xmm1, [rsp]
    "66 0f 7e c8 " +     // movd eax, xmm1
    "48 83 c4 18 " +     // add rsp, 24
    "c3",
  );
  const simdSha = profileById("zerolang-simd-v1+sha")!;
  const vShaOk = verifyLeaf(shaLeaf, simdSha);
  assert.equal(vShaOk.ok, true, `valid SHA-NI leaf refused: ${vShaOk.ok ? "" : vShaOk.message}`);
  assert.equal(verifyLeaf(shaLeaf, simdBase).ok, false);

  // Negative: unaligned SHA-NI memory access [rdi + 1] must fail alignment check
  const unalignedSha = parseHex(
    "48 83 fe 20 " +     // cmp rsi, 32
    "72 09 " +           // jb done (4 + 5 = 9 bytes)
    "66 0f ef c9 " +     // pxor xmm1, xmm1
    "0f 38 cb 4f 01 " +  // sha256rnds2 xmm1, [rdi + 1]
    "31 c0 c3",          // done: xor eax, eax; ret
  );
  const vUnalignedSha = verifyLeaf(unalignedSha, simdSha);
  assert.equal(vUnalignedSha.ok, false);
  if (!vUnalignedSha.ok) assert.equal(vUnalignedSha.code, "unaligned-memory-access");
});

test("clobber/liveness analysis tracks sha256rnds2 implicit xmm0 read and aesimc/aeskeygenassist pure overwrite", () => {
  const shaBytes = parseHex("0f 38 cb ca 66 0f 7e c8 c3"); // sha256rnds2 xmm1, xmm2; movd eax, xmm1; ret
  const shaDec = decodeLeaf(shaBytes);
  assert.equal(shaDec.ok, true);
  if (!shaDec.ok) return;
  const shaClob = analyzeClobbers(shaDec.insns, X86_64_ARCH, "sysv");
  assert.equal(shaClob.complete, true);
  assert.ok(shaClob.live_in.includes("xmm0"), "sha256rnds2 must keep implicit xmm0 live-in");
  assert.ok(shaClob.live_in.includes("xmm1"));
  assert.ok(shaClob.live_in.includes("xmm2"));

  const aesImcBytes = parseHex("66 0f 38 db c1 66 0f 7e c0 c3"); // aesimc xmm0, xmm1; movd eax, xmm0; ret
  const aesImcDec = decodeLeaf(aesImcBytes);
  assert.equal(aesImcDec.ok, true);
  if (!aesImcDec.ok) return;
  const aesImcClob = analyzeClobbers(aesImcDec.insns, X86_64_ARCH, "sysv");
  assert.equal(aesImcClob.complete, true);
  assert.ok(aesImcClob.live_in.includes("xmm1"));
  assert.equal(aesImcClob.live_in.includes("xmm0"), false, "aesimc overwrites xmm0 without reading it");
});

test("CLI verify-leaf accepts +aes/+pclmul/+sha profiles and refuses missing feature flags", () => {
  const codeHex = "660fefc0660fefc9660f38dcc1660f7ec0c3"; // pxor xmm0,xmm0; pxor xmm1,xmm1; aesenc xmm0,xmm1; movd eax,xmm0; ret
  const okRes = runZeroCli(["verify-leaf", "--hex", codeHex, "--profile", "zerolang-simd-v1+aes", "--json"]);
  assert.equal(okRes.status, 0, `CLI verify-leaf +aes failed: ${okRes.stdout} ${okRes.stderr}`);
  const okJson = JSON.parse(okRes.stdout) as { ok: boolean };
  assert.equal(okJson.ok, true);

  const badRes = runZeroCli(["verify-leaf", "--hex", codeHex, "--profile", "zerolang-simd-v1", "--json"]);
  assert.equal(badRes.status, 1, `CLI verify-leaf without +aes must fail: ${badRes.stdout}`);
  const badJson = JSON.parse(badRes.stdout) as { ok: boolean; code: string };
  assert.equal(badJson.ok, false);
  assert.equal(badJson.code, "opcode-not-allowed");
});
