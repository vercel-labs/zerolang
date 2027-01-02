import { test } from "node:test";
import assert from "node:assert/strict";

import { decodeArm64Leaf } from "../src/verify/decode-arm64.ts";
import { decodeArm64WithOracle } from "../src/verify/oracle-arm64.ts";
import { crossCheckArm64 } from "../src/verify/cross-check-arm64.ts";
import { verifyLeaf } from "../src/verify/index.ts";
import { verifyLeafIr } from "../src/verify/shadow-ir.ts";
import { arm64ProfileById, arm64ProfileVerdictFor } from "../src/verify/isa-arm64.ts";
import {
  ARM64_FEAT_AES,
  ARM64_FEAT_CRC32,
  ARM64_FEAT_PMULL,
  ARM64_FEAT_SHA1,
  ARM64_FEAT_SHA256,
  lookupArm64FormPolicy,
  requiredCpuFeaturesForInsns,
  scanArm64RequiredFeatures,
  type CpuFeatureBit,
} from "../src/verify/isa-policy.ts";
import {
  evaluateIsaReferenceCoverage,
  lookupIsaExtensionReference,
} from "../src/verify/isa-reference.ts";
import { verifyCore } from "../src/xplat/verify-core.ts";

function wordsToBytes(words: readonly number[]): number[] {
  const out: number[] = [];
  for (let i = 0; i < words.length; i++) {
    const w = words[i]! >>> 0;
    out.push(w & 0xff, (w >>> 8) & 0xff, (w >>> 16) & 0xff, (w >>> 24) & 0xff);
  }
  return out;
}

const RET_WORD = 0xd65f03c0;

type CryptoCase = {
  readonly label: string;
  readonly word: number;
  readonly opClass: "crc32" | "neon_crypto";
  readonly opName: string;
  readonly formKey: string;
  readonly profile: string;
  readonly hwcap: CpuFeatureBit;
  readonly featMask: number;
  readonly readsDst: boolean;
};

const ALL_24_CASES: readonly CryptoCase[] = [
  // +crc32 (8 scalar GPR instructions)
  { label: "crc32b w0, w1, w2", word: 0x1ac24020, opClass: "crc32", opName: "crc32b", formKey: "base:crc32b:reg", profile: "zerolang-leaf-arm64-v1+crc32", hwcap: "hwcap_crc32", featMask: ARM64_FEAT_CRC32, readsDst: false },
  { label: "crc32h w0, w1, w2", word: 0x1ac24420, opClass: "crc32", opName: "crc32h", formKey: "base:crc32h:reg", profile: "zerolang-leaf-arm64-v1+crc32", hwcap: "hwcap_crc32", featMask: ARM64_FEAT_CRC32, readsDst: false },
  { label: "crc32w w0, w1, w2", word: 0x1ac24820, opClass: "crc32", opName: "crc32w", formKey: "base:crc32w:reg", profile: "zerolang-leaf-arm64-v1+crc32", hwcap: "hwcap_crc32", featMask: ARM64_FEAT_CRC32, readsDst: false },
  { label: "crc32x w0, w1, x2", word: 0x9ac24c20, opClass: "crc32", opName: "crc32x", formKey: "base:crc32x:reg", profile: "zerolang-leaf-arm64-v1+crc32", hwcap: "hwcap_crc32", featMask: ARM64_FEAT_CRC32, readsDst: false },
  { label: "crc32cb w0, w1, w2", word: 0x1ac25020, opClass: "crc32", opName: "crc32cb", formKey: "base:crc32cb:reg", profile: "zerolang-leaf-arm64-v1+crc32", hwcap: "hwcap_crc32", featMask: ARM64_FEAT_CRC32, readsDst: false },
  { label: "crc32ch w0, w1, w2", word: 0x1ac25420, opClass: "crc32", opName: "crc32ch", formKey: "base:crc32ch:reg", profile: "zerolang-leaf-arm64-v1+crc32", hwcap: "hwcap_crc32", featMask: ARM64_FEAT_CRC32, readsDst: false },
  { label: "crc32cw w0, w1, w2", word: 0x1ac25820, opClass: "crc32", opName: "crc32cw", formKey: "base:crc32cw:reg", profile: "zerolang-leaf-arm64-v1+crc32", hwcap: "hwcap_crc32", featMask: ARM64_FEAT_CRC32, readsDst: false },
  { label: "crc32cx w0, w1, x2", word: 0x9ac25c20, opClass: "crc32", opName: "crc32cx", formKey: "base:crc32cx:reg", profile: "zerolang-leaf-arm64-v1+crc32", hwcap: "hwcap_crc32", featMask: ARM64_FEAT_CRC32, readsDst: false },

  // +aes (4 instructions)
  { label: "aese v0.16b, v1.16b", word: 0x4e284820, opClass: "neon_crypto", opName: "aese", formKey: "neon:aese:reg", profile: "zerolang-neon-arm64-v1+aes", hwcap: "hwcap_aes", featMask: ARM64_FEAT_AES, readsDst: true },
  { label: "aesd v0.16b, v1.16b", word: 0x4e285820, opClass: "neon_crypto", opName: "aesd", formKey: "neon:aesd:reg", profile: "zerolang-neon-arm64-v1+aes", hwcap: "hwcap_aes", featMask: ARM64_FEAT_AES, readsDst: true },
  { label: "aesmc v0.16b, v1.16b", word: 0x4e286820, opClass: "neon_crypto", opName: "aesmc", formKey: "neon:aesmc:reg", profile: "zerolang-neon-arm64-v1+aes", hwcap: "hwcap_aes", featMask: ARM64_FEAT_AES, readsDst: false },
  { label: "aesimc v0.16b, v1.16b", word: 0x4e287820, opClass: "neon_crypto", opName: "aesimc", formKey: "neon:aesimc:reg", profile: "zerolang-neon-arm64-v1+aes", hwcap: "hwcap_aes", featMask: ARM64_FEAT_AES, readsDst: false },

  // +pmull (2 64x64->128 instructions)
  { label: "pmull v0.1q, v1.1d, v2.1d", word: 0x0ee2e020, opClass: "neon_crypto", opName: "pmull", formKey: "neon:pmull:reg", profile: "zerolang-neon-arm64-v1+pmull", hwcap: "hwcap_pmull", featMask: ARM64_FEAT_PMULL, readsDst: false },
  { label: "pmull2 v0.1q, v1.2d, v2.2d", word: 0x4ee2e020, opClass: "neon_crypto", opName: "pmull2", formKey: "neon:pmull2:reg", profile: "zerolang-neon-arm64-v1+pmull", hwcap: "hwcap_pmull", featMask: ARM64_FEAT_PMULL, readsDst: false },

  // +sha1 (6 instructions)
  { label: "sha1c q0, s1, v2.4s", word: 0x5e020020, opClass: "neon_crypto", opName: "sha1c", formKey: "neon:sha1c:reg", profile: "zerolang-neon-arm64-v1+sha1", hwcap: "hwcap_sha1", featMask: ARM64_FEAT_SHA1, readsDst: true },
  { label: "sha1p q0, s1, v2.4s", word: 0x5e021020, opClass: "neon_crypto", opName: "sha1p", formKey: "neon:sha1p:reg", profile: "zerolang-neon-arm64-v1+sha1", hwcap: "hwcap_sha1", featMask: ARM64_FEAT_SHA1, readsDst: true },
  { label: "sha1m q0, s1, v2.4s", word: 0x5e022020, opClass: "neon_crypto", opName: "sha1m", formKey: "neon:sha1m:reg", profile: "zerolang-neon-arm64-v1+sha1", hwcap: "hwcap_sha1", featMask: ARM64_FEAT_SHA1, readsDst: true },
  { label: "sha1su0 v0.4s, v1.4s, v2.4s", word: 0x5e023020, opClass: "neon_crypto", opName: "sha1su0", formKey: "neon:sha1su0:reg", profile: "zerolang-neon-arm64-v1+sha1", hwcap: "hwcap_sha1", featMask: ARM64_FEAT_SHA1, readsDst: true },
  { label: "sha1h s0, s1", word: 0x5e280820, opClass: "neon_crypto", opName: "sha1h", formKey: "neon:sha1h:reg", profile: "zerolang-neon-arm64-v1+sha1", hwcap: "hwcap_sha1", featMask: ARM64_FEAT_SHA1, readsDst: false },
  { label: "sha1su1 v0.4s, v1.4s", word: 0x5e281820, opClass: "neon_crypto", opName: "sha1su1", formKey: "neon:sha1su1:reg", profile: "zerolang-neon-arm64-v1+sha1", hwcap: "hwcap_sha1", featMask: ARM64_FEAT_SHA1, readsDst: true },

  // +sha256 (4 instructions)
  { label: "sha256h q0, q1, v2.4s", word: 0x5e024020, opClass: "neon_crypto", opName: "sha256h", formKey: "neon:sha256h:reg", profile: "zerolang-neon-arm64-v1+sha256", hwcap: "hwcap_sha2", featMask: ARM64_FEAT_SHA256, readsDst: true },
  { label: "sha256h2 q0, q1, v2.4s", word: 0x5e025020, opClass: "neon_crypto", opName: "sha256h2", formKey: "neon:sha256h2:reg", profile: "zerolang-neon-arm64-v1+sha256", hwcap: "hwcap_sha2", featMask: ARM64_FEAT_SHA256, readsDst: true },
  { label: "sha256su1 v0.4s, v1.4s, v2.4s", word: 0x5e026020, opClass: "neon_crypto", opName: "sha256su1", formKey: "neon:sha256su1:reg", profile: "zerolang-neon-arm64-v1+sha256", hwcap: "hwcap_sha2", featMask: ARM64_FEAT_SHA256, readsDst: true },
  { label: "sha256su0 v0.4s, v1.4s", word: 0x5e282820, opClass: "neon_crypto", opName: "sha256su0", formKey: "neon:sha256su0:reg", profile: "zerolang-neon-arm64-v1+sha256", hwcap: "hwcap_sha2", featMask: ARM64_FEAT_SHA256, readsDst: false },
];

test("AArch64 CRC32 and Crypto (AES/PMULL/SHA1/SHA256) dual-decode, cross-check, HWCAP gate, and verify with IR parity", () => {
  for (const c of ALL_24_CASES) {
    const oneWord = wordsToBytes([c.word]);
    const dec = decodeArm64Leaf(oneWord);
    assert.equal(dec.ok, true, `${c.label}: decodeArm64Leaf failed (${dec.ok ? "" : dec.message})`);
    if (!dec.ok) continue;
    assert.equal(dec.insns.length, 1);
    const insn = dec.insns[0]!;
    assert.equal(insn.opClass, c.opClass, `${c.label}: opClass`);
    assert.equal(insn.opName, c.opName, `${c.label}: opName`);
    assert.equal(insn.formKey, c.formKey, `${c.label}: formKey`);

    // Exact dst read-modify-write tracking
    const dstCanon = insn.writesRegs[0]!;
    if (c.readsDst) {
      assert.ok(insn.readsRegs.includes(dstCanon), `${c.label}: must read ${dstCanon}`);
    } else if (c.opName !== "sha256su0") {
      assert.ok(!insn.readsRegs.includes(dstCanon), `${c.label}: must not spuriously read ${dstCanon}`);
    }

    // In-process dual-decoder cross-check (decode-arm64 vs oracle-arm64)
    const cc = crossCheckArm64(oneWord, dec.insns);
    assert.equal(cc.ok, true, `${c.label}: crossCheckArm64 failed (${cc.ok ? "" : cc.message})`);

    // Policy entry & HWCAP feature bit
    const entry = lookupArm64FormPolicy(insn);
    assert.ok(entry !== null, `${c.label}: missing policy entry`);
    assert.equal(entry.proveExact, false, `${c.label}: must stay havoc until exact IR promotion`);
    assert.equal(entry.ctEligible, true, `${c.label}: DIT fixed_all eligible`);
    assert.deepEqual(requiredCpuFeaturesForInsns(dec.insns, "linux-aarch64"), [c.hwcap], `${c.label}: requiredCpuFeatures`);

    // Raw-word feature scanner lockstep (including distinct SHA1 vs SHA256 masks)
    const scan = scanArm64RequiredFeatures(oneWord, true);
    assert.equal(scan.ok, true, `${c.label}: scanArm64RequiredFeatures failed`);
    if (scan.ok) {
      assert.equal(scan.featuresMask, c.featMask, `${c.label}: raw feature mask mismatch`);
    }

    // Full verifier + shadow IR verifier parity under the minimal opt-in profile
    const prof = arm64ProfileById(c.profile);
    assert.ok(prof !== null, `${c.label}: missing profile ${c.profile}`);
    const leafBytes = wordsToBytes([c.word, RET_WORD]);
    const vr = verifyLeaf(leafBytes, prof);
    assert.equal(vr.ok, true, `${c.label}: verifyLeaf under ${c.profile} failed (${vr.ok ? "" : `${vr.code}: ${vr.message}`})`);
    const vrIr = verifyLeafIr(leafBytes, prof);
    assert.equal(vrIr.ok, true, `${c.label}: verifyLeafIr under ${c.profile} failed (${vrIr.ok ? "" : `${vrIr.code}: ${vrIr.message}`})`);
  }

  // Verify `sha256su0` reads + writes dst (Vd.4s is read and updated by SHA256SU0)
  const su0 = decodeArm64Leaf(wordsToBytes([0x5e282820]));
  assert.equal(su0.ok, true);
  if (su0.ok) {
    assert.deepEqual(su0.insns[0]!.readsRegs, ["v0", "v1"]);
    assert.deepEqual(su0.insns[0]!.writesRegs, ["v0"]);
  }

  // Verify `crc32x` operand widths and register spellings (`w0, w1, x2`)
  const crcx = decodeArm64Leaf(wordsToBytes([0x9ac24c20]));
  assert.equal(crcx.ok, true);
  if (crcx.ok) {
    assert.equal(crcx.insns[0]!.dstReg, "w0");
    assert.equal(crcx.insns[0]!.srcReg, "w1");
    assert.equal(crcx.insns[0]!.srcReg2, "x2");
    assert.equal(crcx.insns[0]!.opWidth, 32);
    assert.equal(crcx.insns[0]!.srcWidth, 64);
  }

  // Combined multi-feature kernel under `zerolang-neon-arm64-v2+crc32+aes+pmull+sha1+sha256`
  const comboProfile = arm64ProfileById("zerolang-neon-arm64-v2+crc32+aes+pmull+sha1+sha256")!;
  const comboBytes = wordsToBytes([
    0x9ac24c20, // crc32x w0, w1, x2
    0x4e284820, // aese v0.16b, v1.16b
    0x4e286800, // aesmc v0.16b, v0.16b
    0x0ee2e020, // pmull v0.1q, v1.1d, v2.1d
    0x4ee2e023, // pmull2 v3.1q, v1.2d, v2.2d
    0x5e020020, // sha1c q0, s1, v2.4s
    0x5e280820, // sha1h s0, s1
    0x5e024020, // sha256h q0, q1, v2.4s
    0x5e282820, // sha256su0 v0.4s, v1.4s
    RET_WORD,
  ]);
  const vCombo = verifyLeaf(comboBytes, comboProfile);
  assert.equal(vCombo.ok, true, vCombo.ok ? "" : `${vCombo.code}: ${vCombo.message}`);
  const vComboIr = verifyLeafIr(comboBytes, comboProfile);
  assert.equal(vComboIr.ok, true, vComboIr.ok ? "" : `${vComboIr.code}: ${vComboIr.message}`);
  const decCombo = decodeArm64Leaf(comboBytes);
  assert.equal(decCombo.ok, true);
  if (decCombo.ok) {
    assert.deepEqual(requiredCpuFeaturesForInsns(decCombo.insns, "linux-aarch64"), [
      "hwcap_aes",
      "hwcap_crc32",
      "hwcap_pmull",
      "hwcap_sha1",
      "hwcap_sha2",
    ]);
  }
});

test("AArch64 CRC32 and Crypto negative fixtures: invalid encodings rejected by both decoders", () => {
  const invalidWords: readonly { label: string; word: number }[] = [
    { label: "crc32b with sf=1", word: 0x9ac24020 },
    { label: "crc32h with sf=1", word: 0x9ac24420 },
    { label: "crc32w with sf=1", word: 0x9ac24820 },
    { label: "crc32x with sf=0", word: 0x1ac24c20 },
    { label: "crc32cb with sf=1", word: 0x9ac25020 },
    { label: "crc32cw with sf=1", word: 0x9ac25820 },
    { label: "crc32cx with sf=0", word: 0x1ac25c20 },
    { label: "crc32b with S=1", word: 0x3ac24020 },
    { label: "aes with size=01", word: 0x4e684820 },
    { label: "aes with op=3", word: 0x4e283820 },
    { label: "aes with op=8", word: 0x4e288820 },
    { label: "pmull baseline 8b (size=00)", word: 0x0e22e020 },
    { label: "pmull2 baseline 8b (size=00)", word: 0x4e22e020 },
    { label: "pmull invalid size=01", word: 0x0e62e020 },
    { label: "pmull invalid size=10", word: 0x0ea2e020 },
    { label: "pmull invalid U=1 size=11", word: 0x2ee2e020 },
    { label: "sha2reg invalid op=3", word: 0x5e283820 },
    { label: "sha2reg invalid size=01", word: 0x5e680820 },
    { label: "sha3reg invalid op=7", word: 0x5e027020 },
    { label: "sha3reg invalid size=01", word: 0x5e420020 },
    { label: "sha3reg invalid size=10", word: 0x5e820020 },
    { label: "sha3reg invalid size=11", word: 0x5ec20020 },
  ];
  for (const c of invalidWords) {
    const bytes = wordsToBytes([c.word]);
    const d1 = decodeArm64Leaf(bytes);
    const d2 = decodeArm64WithOracle(bytes);
    assert.equal(d1.ok, false, `${c.label}: decodeArm64Leaf must reject`);
    assert.equal(d2.ok, false, `${c.label}: decodeArm64WithOracle must reject`);
  }
});

test("AArch64 CRC32 and Crypto negative fixtures: missing flags, wrong base profile, x18, callee-saved SIMD, and xplat gating", () => {
  // 1. Frozen base profiles without opt-in flags refuse all 5 extensions
  const frozenBases = [
    "zerolang-leaf-arm64-v1",
    "zerolang-func-arm64-v2",
    "zerolang-neon-arm64-v1",
    "zerolang-neon-arm64-v2",
  ];
  for (const base of frozenBases) {
    const prof = arm64ProfileById(base)!;
    for (const c of [
      ALL_24_CASES[0]!,  // crc32b
      ALL_24_CASES[8]!,  // aese
      ALL_24_CASES[12]!, // pmull
      ALL_24_CASES[14]!, // sha1c
      ALL_24_CASES[20]!, // sha256h
    ]) {
      const vr = verifyLeaf(wordsToBytes([c.word, RET_WORD]), prof);
      assert.equal(vr.ok, false, `${base} must refuse ${c.label}`);
      if (!vr.ok) assert.equal(vr.code, "opcode-not-allowed");
    }
  }

  // 2. Wrong feature flags refuse mismatched crypto extensions
  const mismatchPairs: readonly { profile: string; word: number; label: string }[] = [
    { profile: "zerolang-neon-arm64-v1+aes", word: 0x0ee2e020, label: "pmull under +aes" },
    { profile: "zerolang-neon-arm64-v1+sha1", word: 0x5e024020, label: "sha256h under +sha1" },
    { profile: "zerolang-neon-arm64-v1+sha256", word: 0x5e020020, label: "sha1c under +sha256" },
    { profile: "zerolang-neon-arm64-v1+pmull", word: 0x4e284820, label: "aese under +pmull" },
    { profile: "zerolang-neon-arm64-v1+aes", word: 0x1ac24020, label: "crc32b under +aes" },
  ];
  for (const m of mismatchPairs) {
    const vr = verifyLeaf(wordsToBytes([m.word, RET_WORD]), arm64ProfileById(m.profile)!);
    assert.equal(vr.ok, false, `${m.label}: must be refused`);
    if (!vr.ok) assert.equal(vr.code, "opcode-not-allowed");
  }

  // 3. Scalar base profiles with SIMD crypto flags refuse SIMD crypto instructions
  const scalarWithSimdCrypto: readonly { profile: string; word: number; label: string }[] = [
    { profile: "zerolang-leaf-arm64-v1+aes", word: 0x4e284820, label: "aese on leaf+aes" },
    { profile: "zerolang-func-arm64-v2+pmull", word: 0x0ee2e020, label: "pmull on func-v2+pmull" },
    { profile: "zerolang-func-arm64-v2+sha1", word: 0x5e280820, label: "sha1h on func-v2+sha1" },
    { profile: "zerolang-func-arm64-v2+sha256", word: 0x5e024020, label: "sha256h on func-v2+sha256" },
  ];
  for (const s of scalarWithSimdCrypto) {
    const dec = decodeArm64Leaf(wordsToBytes([s.word]));
    assert.equal(dec.ok, true);
    if (dec.ok) {
      const verdict = arm64ProfileVerdictFor(s.profile, dec.insns[0]!);
      assert.equal(verdict.ok, false, `${s.label}: must be refused without NEON base`);
    }
  }

  // 4. Forbidden platform register x18/w18 refused in CRC32
  const crcX18 = verifyLeaf(
    wordsToBytes([0x9ad24c20, RET_WORD]), // crc32x w0, w1, x18
    arm64ProfileById("zerolang-leaf-arm64-v1+crc32")!,
  );
  assert.equal(crcX18.ok, false, "crc32x referencing x18 must be refused");
  if (!crcX18.ok) assert.equal(crcX18.code, "opcode-not-allowed");

  // 5. Callee-saved SIMD registers v8..v15 (q8/s8/v8) refused in both verifyLeaf and verifyLeafIr
  const calleeSavedCases: readonly { label: string; word: number; profile: string }[] = [
    { label: "aese v8.16b, v1.16b", word: 0x4e284828, profile: "zerolang-neon-arm64-v1+aes" },
    { label: "pmull v8.1q, v1.1d, v2.1d", word: 0x0ee2e028, profile: "zerolang-neon-arm64-v1+pmull" },
    { label: "sha1h s8, s1", word: 0x5e280828, profile: "zerolang-neon-arm64-v1+sha1" },
    { label: "sha1c q8, s1, v2.4s", word: 0x5e020028, profile: "zerolang-neon-arm64-v1+sha1" },
    { label: "sha256h q8, q1, v2.4s", word: 0x5e024028, profile: "zerolang-neon-arm64-v1+sha256" },
  ];
  for (const cs of calleeSavedCases) {
    const prof = arm64ProfileById(cs.profile)!;
    const bytes = wordsToBytes([cs.word, RET_WORD]);
    const r = verifyLeaf(bytes, prof);
    assert.equal(r.ok, false, `${cs.label}: verifyLeaf must refuse clobbering v8`);
    if (!r.ok) assert.equal(r.code, "stack-imbalance");
    const rIr = verifyLeafIr(bytes, prof);
    assert.equal(rIr.ok, false, `${cs.label}: verifyLeafIr must refuse clobbering v8`);
    if (!rIr.ok) assert.equal(rIr.code, "stack-imbalance");
  }

  // 6. xplat verifyCore gates: CRC32 refused at armv8.0-a, allowed at armv8.2-a; AES/PMULL/SHA refused at armv8.2-a
  // movz w1, #1 (0x52800021); movz w2, #2 (0x52800042); crc32b w0, w1, w2 (0x1ac24020); mov x0, #0; ret
  const crcCore = wordsToBytes([0x52800021, 0x52800042, 0x1ac24020, 0xd2800000, RET_WORD]);
  const crcAt80 = verifyCore({ isa: "aarch64", bytes: crcCore, allowedHostSlots: [], cpuLevel: "armv8.0-a" });
  assert.equal(crcAt80.ok, false);
  if (!crcAt80.ok) assert.equal(crcAt80.code, "core-cpu-feature-disallowed");
  const crcAt82 = verifyCore({ isa: "aarch64", bytes: crcCore, allowedHostSlots: [], cpuLevel: "armv8.2-a" });
  assert.equal(crcAt82.ok, true, crcAt82.ok ? "" : `${crcAt82.code}: ${crcAt82.message}`);

  for (const word of [0x4e284820, 0x0ee2e020, 0x5e020020, 0x5e024020]) {
    const coreBytes = wordsToBytes([0x4f00e400, word, 0xd2800000, RET_WORD]);
    const refused = verifyCore({ isa: "aarch64", bytes: coreBytes, allowedHostSlots: [], cpuLevel: "armv8.2-a" });
    assert.equal(refused.ok, false);
    if (!refused.ok) assert.equal(refused.code, "core-cpu-feature-disallowed");
  }
});

test("Arm ASL formal ISA reference provenance covers aarch64 crc32, aes, pmull, sha1, and sha256", () => {
  const exts = ["crc32", "aes", "pmull", "sha1", "sha256"] as const;
  for (const ext of exts) {
    const row = lookupIsaExtensionReference("aarch64", ext);
    assert.equal(row.grade, "specification_grade", `${ext}: grade`);
    assert.equal(row.reference_id, "arm-asl-a64-2025-12", `${ext}: reference_id`);
  }
  const ev = evaluateIsaReferenceCoverage("aarch64", ["base", "neon", ...exts]);
  assert.equal(ev.mechanized_certified_allowed, true);
  assert.equal(ev.kernel_checked_allowed, true);
  assert.deepEqual(ev.premises, []);
  assert.deepEqual(ev.blocking_reasons, []);
});
