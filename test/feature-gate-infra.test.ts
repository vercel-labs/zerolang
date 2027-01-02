import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";

import { AARCH64_ARCH, X86_64_ARCH } from "../src/arch/descriptor.ts";
import { collectHostFeatures } from "../src/host/cpu-features.ts";
import { DEFAULT_LIMITS, guestBinaryPath, runGuest } from "../src/host/guest-exec.ts";
import { TEMPLATES, templateHeader } from "../src/templates/templates.ts";
import { profileById } from "../src/verify/index.ts";
import { LEAF_ARM64_PROFILE } from "../src/verify/isa-arm64.ts";
import { runCli } from "./harness.ts";

const AVX2_PROFILE = profileById("zerolang-avx2-v1")!;
import {
  ARM64_PIE_BTI_GATED_ENVELOPE_BYTES,
  ARM64_PIE_BTI_GATED_ENVELOPE_SHA256,
  ARM64_PIE_GATED_ENVELOPE_BYTES,
  ARM64_PIE_GATED_ENVELOPE_SHA256,
  GATED_ENVELOPE_DESCRIPTOR_VA,
  isPinnedEnvelopeDigest,
  PIE_GATED_CET_ENVELOPE_SHA256,
  PIE_GATED_ENVELOPE_SHA256,
  verifyElf,
} from "../src/verify/elf.ts";
import {
  ARM64_FEAT_AES,
  ARM64_FEAT_BF16,
  ARM64_FEAT_CRC32,
  ARM64_FEAT_DOTPROD,
  ARM64_FEAT_FP16,
  ARM64_FEAT_I8MM,
  ARM64_FEAT_LSE,
  ARM64_FEAT_PMULL,
  ARM64_FEAT_SHA1,
  ARM64_FEAT_SHA256,
  ARM64_FEAT_SVE,
  X64_FEAT_ADX,
  X64_FEAT_AES,
  X64_FEAT_BITALG,
  X64_FEAT_CX16,
  X64_FEAT_FSGSBASE,
  X64_FEAT_PCLMUL,
  X64_FEAT_SHA,
  X64_FEAT_V2,
  X64_FEAT_V3,
  X64_FEAT_V4,
  X64_FEAT_VBMI,
  X64_FEAT_VNNI,
  X64_FEAT_VPOPCNTDQ,
  formatFeatureMask,
  parseFeatureMask,
  scanArm64RequiredFeatures,
  scanX64RequiredIsaBytes,
} from "../src/verify/isa-policy.ts";
import { parseHexInput } from "../src/verify/parse-hex.ts";

function hexBytes(s: string): number[] {
  const r = parseHexInput(s);
  assert.equal(r.ok, true, r.ok ? "" : r.error.message);
  return r.ok ? r.bytes : [];
}

function writeU64LE(buf: number[], off: number, lo: number, hi: number = 0): void {
  buf[off] = lo & 0xff;
  buf[off + 1] = (lo >>> 8) & 0xff;
  buf[off + 2] = (lo >>> 16) & 0xff;
  buf[off + 3] = (lo >>> 24) & 0xff;
  buf[off + 4] = hi & 0xff;
  buf[off + 5] = (hi >>> 8) & 0xff;
  buf[off + 6] = (hi >>> 16) & 0xff;
  buf[off + 7] = (hi >>> 24) & 0xff;
}

function buildTemplateImage(
  templateName: string,
  leafHex: string,
  reqMaskLo: number,
  reqMaskHi: number = 0,
  sveVlLo: number = 0,
  sveVlHi: number = 0,
): number[] {
  const tpl = TEMPLATES.find((t) => t.name === templateName) ?? null;
  assert.ok(tpl !== null && tpl.envelope_hex !== null && tpl.envelope_offset !== null, `missing template ${templateName}`);
  const img = new Array<number>(tpl.image_size).fill(0);
  const hdr = hexBytes(tpl.header_hex);
  const env = hexBytes(tpl.envelope_hex);
  const leaf = hexBytes(leafHex);
  for (let i = 0; i < hdr.length; i++) img[i] = hdr[i]!;
  // Fill RX code page with arch trap padding (0xCC for x86-64, 0xD4200000 brk #0 for AArch64)
  if (tpl.target === X86_64_ARCH.id) {
    for (let i = 0x1000; i < 0x2000; i++) img[i] = 0xcc;
  } else {
    for (let i = 0x1000; i < 0x2000; i += 4) {
      img[i] = 0x00;
      img[i + 1] = 0x00;
      img[i + 2] = 0x20;
      img[i + 3] = 0xd4;
    }
  }
  for (let i = 0; i < env.length; i++) img[tpl.envelope_offset + i] = env[i]!;
  for (let i = 0; i < leaf.length; i++) img[tpl.file_offset + i] = leaf[i]!;
  writeU64LE(img, GATED_ENVELOPE_DESCRIPTOR_VA, reqMaskLo, reqMaskHi);
  writeU64LE(img, GATED_ENVELOPE_DESCRIPTOR_VA + 8, sveVlLo, sveVlHi);
  return img;
}

test("x86-64 TS and C raw-byte feature scanners stay in exact lockstep across all optional CPUID features", () => {
  const cases: readonly { label: string; hex: string; wantIsa: string; wantMask: number }[] = [
    { label: "baseline v1 (mov rax, rsi; ret)", hex: "48 89 f0 c3", wantIsa: "x86-64-v1", wantMask: 0 },
    { label: "v2 popcnt", hex: "f3 0f b8 c7 c3", wantIsa: "x86-64-v2", wantMask: X64_FEAT_V2 },
    { label: "v3 vpxor ymm", hex: "c5 fd ef c0 c5 f8 77 c3", wantIsa: "x86-64-v3", wantMask: X64_FEAT_V2 | X64_FEAT_V3 },
    { label: "v4 evex vpaddd zmm", hex: "62 f1 7d 48 fe c0 c3", wantIsa: "x86-64-v4", wantMask: X64_FEAT_V2 | X64_FEAT_V3 | X64_FEAT_V4 },
    { label: "adx (adcx rax, rsi)", hex: "66 48 0f 38 f6 c6 c3", wantIsa: "x86-64-v1", wantMask: X64_FEAT_ADX },
    { label: "adx (adox rax, rsi)", hex: "f3 48 0f 38 f6 c6 c3", wantIsa: "x86-64-v1", wantMask: X64_FEAT_ADX },
    { label: "aes (aesenc xmm0, xmm1)", hex: "66 0f 38 dc c1 c3", wantIsa: "x86-64-v1", wantMask: X64_FEAT_AES },
    { label: "pclmulqdq xmm0, xmm1, 0", hex: "66 0f 3a 44 c1 00 c3", wantIsa: "x86-64-v1", wantMask: X64_FEAT_PCLMUL },
    { label: "sha256msg1 xmm0, xmm1", hex: "0f 38 cc c1 c3", wantIsa: "x86-64-v1", wantMask: X64_FEAT_SHA },
    { label: "cmpxchg16b [rdi]", hex: "48 0f c7 0f c3", wantIsa: "x86-64-v1", wantMask: X64_FEAT_CX16 },
    { label: "rdfsbase rax", hex: "f3 48 0f ae c0 c3", wantIsa: "x86-64-v1", wantMask: X64_FEAT_FSGSBASE },
    { label: "avx512 vnni (vpdpbusd)", hex: "62 f2 75 48 50 c1 c3", wantIsa: "x86-64-v4", wantMask: X64_FEAT_V2 | X64_FEAT_V3 | X64_FEAT_V4 | X64_FEAT_VNNI },
    { label: "avx512 vbmi (vpermb)", hex: "62 f2 75 48 8d c1 c3", wantIsa: "x86-64-v4", wantMask: X64_FEAT_V2 | X64_FEAT_V3 | X64_FEAT_V4 | X64_FEAT_VBMI },
    { label: "avx512 vpopcntdq (vpopcntd)", hex: "62 f2 7d 48 55 c1 c3", wantIsa: "x86-64-v4", wantMask: X64_FEAT_V2 | X64_FEAT_V3 | X64_FEAT_V4 | X64_FEAT_VPOPCNTDQ },
    { label: "avx512 bitalg (vpopcntb)", hex: "62 f2 7d 48 54 c1 c3", wantIsa: "x86-64-v4", wantMask: X64_FEAT_V2 | X64_FEAT_V3 | X64_FEAT_V4 | X64_FEAT_BITALG },
  ];

  const bin = guestBinaryPath();
  const dir = mkdtempSync(join(tmpdir(), "zl-feat-lockstep-"));
  try {
    for (const c of cases) {
      const bytes = hexBytes(c.hex);
      const tsRes = scanX64RequiredIsaBytes(bytes, true);
      assert.equal(tsRes.ok, true, `${c.label}: TS scanner failed`);
      if (!tsRes.ok) continue;
      assert.equal(tsRes.level, c.wantIsa, `${c.label}: TS ISA mismatch`);
      assert.equal(tsRes.featuresMask, c.wantMask, `${c.label}: TS feature mask mismatch`);

      if (bin !== "" && process.platform === "linux" && process.arch === "x64") {
        const p = join(dir, "leaf.bin");
        writeFileSync(p, Uint8Array.from(bytes));
        const out = spawnSync(bin, ["--code", p, "--scan-isa-only"], { encoding: "utf8" });
        assert.equal(out.status, 0, `${c.label}: C scanner exited ${String(out.status)}: ${out.stdout} ${out.stderr}`);
        const parsed = JSON.parse(out.stdout.trim()) as { ok: boolean; isa: string; features_mask: number };
        assert.equal(parsed.ok, true);
        assert.equal(parsed.isa, tsRes.level, `${c.label}: C vs TS ISA disagreement`);
        assert.equal(parsed.features_mask, tsRes.featuresMask, `${c.label}: C vs TS features_mask disagreement`);
      }
    }
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("AArch64 raw-word feature scanner detects all optional AT_HWCAP/AT_HWCAP2 extensions cleanly", () => {
  const cases: readonly { label: string; word: number; wantMask: number }[] = [
    { label: "baseline add x0, x0, x1", word: 0x8b010000, wantMask: 0 },
    { label: "crc32b w0, w0, w1", word: 0x1ac14000, wantMask: ARM64_FEAT_CRC32 },
    { label: "aese v0.16b, v1.16b", word: 0x4e284820, wantMask: ARM64_FEAT_AES },
    { label: "pmull v0.1q, v1.1d, v2.1d", word: 0x0ee2e020, wantMask: ARM64_FEAT_PMULL },
    { label: "sha1h s0, s1", word: 0x5e280820, wantMask: ARM64_FEAT_SHA1 },
    { label: "sha1c q0, s1, v2.4s", word: 0x5e020020, wantMask: ARM64_FEAT_SHA1 },
    { label: "sha256su0 v0.4s, v1.4s", word: 0x5e282820, wantMask: ARM64_FEAT_SHA256 },
    { label: "sha256h q0, q1, v2.4s", word: 0x5e024020, wantMask: ARM64_FEAT_SHA256 },
    { label: "sha256su1 v0.4s, v1.4s, v2.4s", word: 0x5e026020, wantMask: ARM64_FEAT_SHA256 },
    { label: "ldadd x0, x1, [x2]", word: 0xf8200041, wantMask: ARM64_FEAT_LSE },
    { label: "cas x0, x1, [x2]", word: 0xc8a07c41, wantMask: ARM64_FEAT_LSE },
    { label: "sdot v0.4s, v1.16b, v2.16b", word: 0x4e829420, wantMask: ARM64_FEAT_DOTPROD },
    { label: "smmla v0.4s, v1.16b, v2.16b", word: 0x4e82a420, wantMask: ARM64_FEAT_I8MM },
    { label: "bfdot v0.4s, v1.8h, v2.8h", word: 0x6e42fc20, wantMask: ARM64_FEAT_BF16 },
    { label: "fadd h0, h1, h2 (fp16)", word: 0x1ee22820, wantMask: ARM64_FEAT_FP16 },
    { label: "rdvl x17, #1 (sve)", word: 0x04bf5031, wantMask: ARM64_FEAT_SVE },
  ];
  for (const c of cases) {
    const bytes = [c.word & 0xff, (c.word >>> 8) & 0xff, (c.word >>> 16) & 0xff, (c.word >>> 24) & 0xff];
    const r = scanArm64RequiredFeatures(bytes, true);
    assert.equal(r.ok, true, `${c.label} failed`);
    if (r.ok) assert.equal(r.featuresMask, c.wantMask, `${c.label}: mask mismatch`);
  }
  // Round-trip parseFeatureMask / formatFeatureMask
  const parsed = parseFeatureMask("linux-aarch64", ["crc32", "aes", "lse", "sve"]);
  assert.equal(parsed.ok, true);
  if (parsed.ok) {
    assert.deepEqual(formatFeatureMask("linux-aarch64", parsed.mask), ["aes", "crc32", "lse", "sve"]);
  }
  const bad = parseFeatureMask("linux-x86_64", ["bogus_feat"]);
  assert.equal(bad.ok, false);
});

test("host feature probe + --require-features enforce live CPUID/XGETBV gates", () => {
  const report = collectHostFeatures();
  assert.equal(report.ok, true);
  if (report.probe_source === "guest-exec" && process.arch === "x64") {
    assert.ok(report.feature_mask > 0, "guest-exec must report non-zero feature_mask on x86-64");
    const leaf = Uint8Array.from(hexBytes("48 89 f0 c3"));
    // Unsupported high feature bit via --require-features must refuse cleanly before running guest
    const bin = guestBinaryPath();
    const dir = mkdtempSync(join(tmpdir(), "zl-req-feat-"));
    try {
      const leafPath = join(dir, "leaf.bin");
      writeFileSync(leafPath, leaf);
      const refused = spawnSync(bin, ["--code", leafPath, "--require-features", "0x8000000000000000"], { encoding: "utf8" });
      assert.equal(refused.status, 2);
      assert.ok(refused.stdout.includes("cpu-feature-missing"), `expected cpu-feature-missing, got: ${refused.stdout}`);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
    // Supported feature via runGuest requireFeatures must pass
    if (report.features.includes("aes")) {
      const okRun = runGuest({
        code: leaf,
        stdin: new Uint8Array([1, 2, 3, 4, 5]),
        targetArch: "linux-x86_64",
        limits: DEFAULT_LIMITS,
        trace: false,
        maxSteps: 0,
        unverified: false,
        requireNamespaces: false,
        requireFeatures: ["aes"],
      });
      assert.equal(okRun.error, "");
      assert.equal(okRun.run.ok, true);
      assert.equal(okRun.run.resultDec, "5");
    }
  }
});

test("four pinned table-driven gated envelopes verify .rodata masks, reject missing features / invalid SVE VL mask, and run live (exit 0 + exit 126)", () => {
  assert.equal(isPinnedEnvelopeDigest(PIE_GATED_ENVELOPE_SHA256), true);
  assert.equal(isPinnedEnvelopeDigest(PIE_GATED_CET_ENVELOPE_SHA256), true);
  assert.equal(isPinnedEnvelopeDigest(ARM64_PIE_GATED_ENVELOPE_SHA256), true);
  assert.equal(isPinnedEnvelopeDigest(ARM64_PIE_BTI_GATED_ENVELOPE_SHA256), true);

  // 1. x86-64 `elf64-pie-gated` with AVX2 leaf (`vzeroupper; mov rax, rsi; ret`)
  const avx2Leaf = "c5 f8 77 48 89 f0 c3";
  const x64Range = (used: number) => [{ range_id: "leaf_main", file_offset: 0x1300, capacity: 3328, used_length: used, allowed_edges: [] }];
  const armRange = (used: number) => [{ range_id: "leaf_main", file_offset: 0x1200, capacity: 3584, used_length: used, allowed_edges: [] }];
  const x64GoodImg = buildTemplateImage("elf64-pie-gated", avx2Leaf, X64_FEAT_V2 | X64_FEAT_V3);
  const x64GoodVer = verifyElf(x64GoodImg, {
    arch: X86_64_ARCH,
    profile: AVX2_PROFILE,
    ranges: x64Range(hexBytes(avx2Leaf).length),
  });
  assert.equal(x64GoodVer.ok, true, `${x64GoodVer.code}: ${x64GoodVer.message}`);

  // Negative 1a: under-declared .rodata mask (0) on AVX2 leaf MUST fail closed (`elf-missing-cpu-gate`)!
  const x64UnderImg = buildTemplateImage("elf64-pie-gated", avx2Leaf, 0);
  const x64UnderVer = verifyElf(x64UnderImg, {
    arch: X86_64_ARCH,
    profile: AVX2_PROFILE,
    ranges: x64Range(hexBytes(avx2Leaf).length),
  });
  assert.equal(x64UnderVer.ok, false);
  assert.equal(x64UnderVer.code, "elf-missing-cpu-gate");

  // Negative 1b: non-zero reserved word at 0x0f08 on x86-64 MUST fail closed!
  const x64BadResImg = buildTemplateImage("elf64-pie-gated", avx2Leaf, X64_FEAT_V2 | X64_FEAT_V3, 0, 1);
  const x64BadResVer = verifyElf(x64BadResImg, {
    arch: X86_64_ARCH,
    profile: AVX2_PROFILE,
    ranges: x64Range(hexBytes(avx2Leaf).length),
  });
  assert.equal(x64BadResVer.ok, false);
  assert.equal(x64BadResVer.code, "elf-missing-cpu-gate");

  // 2. x86-64 CET `elf64-pie-gated-cet` (`endbr64; vzeroupper; mov rax, rsi; ret`) under `cet: "required"`
  const cetLeaf = "f3 0f 1e fa c5 f8 77 48 89 f0 c3";
  const x64CetImg = buildTemplateImage("elf64-pie-gated-cet", cetLeaf, X64_FEAT_V2 | X64_FEAT_V3);
  const x64CetVer = verifyElf(x64CetImg, {
    arch: X86_64_ARCH,
    profile: AVX2_PROFILE,
    cet: "required",
    ranges: x64Range(hexBytes(cetLeaf).length),
  });
  assert.equal(x64CetVer.ok, true, `${x64CetVer.code}: ${x64CetVer.message}`);

  // LIVE EXECUTION on this Linux x86-64 host CPU:
  //   (a) satisfied mask -> prints "7\n" and exits 0
  //   (b) unsatisfied bit 63 in .rodata -> startup envelope exits 126 without running leaf_main!
  const bin = guestBinaryPath();
  if (bin !== "" && process.platform === "linux" && process.arch === "x64") {
    const dir = mkdtempSync(join(tmpdir(), "zl-gated-elf-live-"));
    try {
      const inPath = join(dir, "in.bin");
      writeFileSync(inPath, Uint8Array.from([1, 2, 3, 4, 5, 6, 7]));

      const okElf = join(dir, "ok.elf");
      writeFileSync(okElf, Uint8Array.from(x64GoodImg));
      const rOk = spawnSync(bin, ["--elf", okElf, "--stdin", inPath, "--allow-no-namespaces"], { encoding: "utf8" });
      assert.equal(rOk.status, 0, `gated ELF failed: ${rOk.stdout} ${rOk.stderr}`);
      const jOk = JSON.parse(rOk.stdout.trim()) as { ok: boolean; exit: number; stdout: string };
      assert.equal(jOk.ok, true);
      assert.equal(jOk.exit, 0);
      assert.equal(jOk.stdout, "370a");

      const fail126Img = buildTemplateImage("elf64-pie-gated", avx2Leaf, X64_FEAT_V2 | X64_FEAT_V3, 0x80000000);
      const failElf = join(dir, "fail126.elf");
      writeFileSync(failElf, Uint8Array.from(fail126Img));
      const r126 = spawnSync(bin, ["--elf", failElf, "--stdin", inPath, "--allow-no-namespaces"], { encoding: "utf8" });
      assert.equal(r126.status, 0, `gated fail126 ELF harness error: ${r126.stdout} ${r126.stderr}`);
      const j126 = JSON.parse(r126.stdout.trim()) as { exit: number; stdout: string };
      assert.equal(j126.exit, 126, "missing CPU feature bit in .rodata MUST cause gated envelope to exit 126");
      assert.equal(j126.stdout, "");
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  }

  // 3. AArch64 `elf64-pie-gated-arm64` & `elf64-pie-bti-gated-arm64` (including SF1 SVE VL mask!)
  const armLeaf = "e0 03 01 aa c0 03 5f d6"; // mov x0, x1; ret
  const armGoodImg = buildTemplateImage("elf64-pie-gated-arm64", armLeaf, ARM64_FEAT_SVE, 0, 0x0003); // VL 128|256
  const armGoodVer = verifyElf(armGoodImg, {
    arch: AARCH64_ARCH,
    profile: LEAF_ARM64_PROFILE,
    ranges: armRange(8),
  });
  assert.equal(armGoodVer.ok, true, `${armGoodVer.code}: ${armGoodVer.message}`);

  // Negative SF1: SVE required with `proved_sve_vl_mask = 0` MUST fail closed (`elf-missing-cpu-gate`)!
  const armNoVlImg = buildTemplateImage("elf64-pie-gated-arm64", armLeaf, ARM64_FEAT_SVE, 0, 0);
  const armNoVlVer = verifyElf(armNoVlImg, {
    arch: AARCH64_ARCH,
    profile: LEAF_ARM64_PROFILE,
    ranges: armRange(8),
  });
  assert.equal(armNoVlVer.ok, false);
  assert.equal(armNoVlVer.code, "elf-missing-cpu-gate");

  // BTI/PAC-hardened AArch64 gated envelope (`paciasp; mov x0, x1; autiasp; ret`)
  const armBtiLeaf = "3f 23 03 d5 e0 03 01 aa bf 23 03 d5 c0 03 5f d6";
  const armBtiImg = buildTemplateImage("elf64-pie-bti-gated-arm64", armBtiLeaf, ARM64_FEAT_CRC32, 0, 0);
  const armBtiVer = verifyElf(armBtiImg, {
    arch: AARCH64_ARCH,
    profile: LEAF_ARM64_PROFILE,
    btiPac: "required",
    ranges: armRange(hexBytes(armBtiLeaf).length),
  });
  assert.equal(armBtiVer.ok, true, `${armBtiVer.code}: ${armBtiVer.message}`);

  // Security regression (Finding 10): AArch64 gated envelopes (`elf64-pie-gated-arm64` and
  // `elf64-pie-bti-gated-arm64`) must NOT bypass return-target syscall checks when `leaf_main`
  // overwrites `x30` and executes `ret` (which could jump directly to the envelope's `svc #0`).
  const armForgeRetLeaf = "fe 03 00 aa c0 03 5f d6"; // mov x30, x0; ret
  const armForgeImg = buildTemplateImage("elf64-pie-gated-arm64", armForgeRetLeaf, ARM64_FEAT_SVE, 0, 0x0003);
  const armForgeVer = verifyElf(armForgeImg, {
    arch: AARCH64_ARCH,
    profile: LEAF_ARM64_PROFILE,
    ranges: armRange(hexBytes(armForgeRetLeaf).length),
  });
  assert.equal(armForgeVer.ok, false, "AArch64 gated envelope must reject leaf_main that overwrites x30 before ret");
  assert.equal(armForgeVer.code, "elf-syscall");

  const armBtiForgeLeaf = "3f 23 03 d5 fe 03 00 aa bf 23 03 d5 c0 03 5f d6"; // paciasp; mov x30, x0; autiasp; ret
  const armBtiForgeImg = buildTemplateImage("elf64-pie-bti-gated-arm64", armBtiForgeLeaf, ARM64_FEAT_CRC32, 0, 0);
  const armBtiForgeVer = verifyElf(armBtiForgeImg, {
    arch: AARCH64_ARCH,
    profile: LEAF_ARM64_PROFILE,
    btiPac: "required",
    ranges: armRange(hexBytes(armBtiForgeLeaf).length),
  });
  assert.equal(armBtiForgeVer.ok, false, "AArch64 BTI gated envelope must reject leaf_main that overwrites x30 before ret");
  assert.equal(armBtiForgeVer.code, "elf-syscall");
});

test("native/guest-exec.c pins exact AArch64 gated envelope bytes to skip conditional RDVL on non-SVE hosts", () => {
  const cSrc = readFileSync(join(process.cwd(), "native", "guest-exec.c"), "utf8");
  const extractPin = (name: string): number[] => {
    const m = cSrc.match(new RegExp(`static const uint8_t ${name}\\[\\d+\\] = \\{([\\s\\S]*?)\\};`));
    assert.ok(m !== null, `missing ${name} in native/guest-exec.c`);
    const hexTokens = m[1]!.match(/0x[0-9a-fA-F]{2}/g) ?? [];
    return hexTokens.map((t) => Number.parseInt(t, 16));
  };
  assert.deepEqual(extractPin("ARM64_PIE_GATED_ENVELOPE_PIN"), Array.from(ARM64_PIE_GATED_ENVELOPE_BYTES));
  assert.deepEqual(extractPin("ARM64_PIE_BTI_GATED_ENVELOPE_PIN"), Array.from(ARM64_PIE_BTI_GATED_ENVELOPE_BYTES));
  assert.ok(cSrc.includes("start_off += arm64_pinned_gated_envelope_len("), "ELF scanner must skip pinned AArch64 gated envelope");
});

test("AArch64 gated envelopes branch to fail_126 on missing feature and shift RDVL x17 (not x9) for SVE VL check", () => {
  const readWord = (bs: readonly number[], wordIdx: number): number =>
    ((bs[wordIdx * 4]! | (bs[wordIdx * 4 + 1]! << 8) | (bs[wordIdx * 4 + 2]! << 16) | (bs[wordIdx * 4 + 3]! << 24)) >>> 0);

  for (const [label, bytes, btiOffset] of [
    ["elf64-pie-gated-arm64", ARM64_PIE_GATED_ENVELOPE_BYTES, 0],
    ["elf64-pie-bti-gated-arm64", ARM64_PIE_BTI_GATED_ENVELOPE_BYTES, 1],
  ] as const) {
    const bneFailIdx = 46 + btiOffset;
    const beqOkIdx = 49 + btiOffset;
    const rdvlIdx = 50 + btiOffset;
    const lsrIdx = 51 + btiOffset;
    const bneOkIdx = 56 + btiOffset;
    const failIdx = 57 + btiOffset;
    const okIdx = 60 + btiOffset;

    // 1. `b.ne fail_126` MUST land directly on `mov x0, #126` (`0xd2800fc0`), NOT `b.ne ok_body`!
    const bneFailWord = readWord(bytes, bneFailIdx);
    assert.equal(bneFailWord & 0xff00001f, 0x54000001, `${label}: expected b.ne at w[${String(bneFailIdx)}]`);
    const bneFailDelta = (bneFailWord >>> 5) & 0x7ffff;
    assert.equal(bneFailIdx + bneFailDelta, failIdx, `${label}: missing-feature b.ne must target fail_126`);
    assert.equal(readWord(bytes, failIdx), 0xd2800fc0, `${label}: fail_126 must start with mov x0, #126`);

    // 2. `b.eq ok_body` (no SVE required) and `b.ne ok_body` (SVE VL matched) MUST land on `mov x0, #0` (`ok_body`)!
    const beqOkWord = readWord(bytes, beqOkIdx);
    assert.equal(beqOkIdx + ((beqOkWord >>> 5) & 0x7ffff), okIdx, `${label}: non-SVE b.eq must target ok_body`);
    const bneOkWord = readWord(bytes, bneOkIdx);
    assert.equal(bneOkIdx + ((bneOkWord >>> 5) & 0x7ffff), okIdx, `${label}: SVE-matched b.ne must target ok_body`);
    assert.equal(readWord(bytes, okIdx), 0xd2800000, `${label}: ok_body must start with mov x0, #0`);

    // 3. SVE `rdvl x17, #1` (`0x04bf5031`) followed by `lsr x17, x17, #4` (`0xd344fe31`: Rn=17, Rd=17, NOT Rn=9)!
    assert.equal(readWord(bytes, rdvlIdx), 0x04bf5031, `${label}: expected rdvl x17, #1`);
    const lsrWord = readWord(bytes, lsrIdx);
    assert.equal(lsrWord, 0xd344fe31, `${label}: expected lsr x17, x17, #4`);
    assert.equal((lsrWord >>> 5) & 31, 17, `${label}: lsr source register must be x17`);
    assert.equal(lsrWord & 31, 17, `${label}: lsr destination register must be x17`);
  }
});

test("zero create --template initializes 0x0f00 descriptor to zeros and produces immediately verifiable gated images", () => {
  const dir = mkdtempSync(join(tmpdir(), "zl-create-gated-"));
  try {
    const bin = guestBinaryPath();
    const inPath = join(dir, "in.bin");
    writeFileSync(inPath, Uint8Array.from([1, 2, 3, 4, 5, 6, 7]));

    for (const [name, target, isX64] of [
      ["elf64-pie-gated", X86_64_ARCH.id, true],
      ["elf64-pie-gated-cet", X86_64_ARCH.id, true],
      ["elf64-pie-gated-arm64", AARCH64_ARCH.id, false],
      ["elf64-pie-bti-gated-arm64", AARCH64_ARCH.id, false],
    ] as const) {
      const tpl = TEMPLATES.find((t) => t.name === name);
      assert.ok(tpl !== undefined);
      const hdr = templateHeader(tpl);
      assert.ok(hdr !== null && hdr.length === 0x1000, `${name}: templateHeader must zero-pad through 0x1000`);
      for (let i = 0; i < 16; i++) {
        assert.equal(hdr[GATED_ENVELOPE_DESCRIPTOR_VA + i], 0, `${name}: descriptor byte ${String(i)} must be 0`);
      }

      const projDir = join(dir, name);
      const cr = runCli(["create", projDir, "--template", name, "--target", target]);
      assert.equal(cr.status, 0, `zero create ${name} failed: ${cr.stdout} ${cr.stderr}`);
      const vr = runCli(["verify", "--project", projDir]);
      assert.equal(vr.status, 0, `zero verify ${name} failed: ${vr.stdout} ${vr.stderr}`);

      if (isX64 && bin !== "" && process.platform === "linux" && process.arch === "x64") {
        const runOut = spawnSync(bin, ["--elf", join(projDir, "app"), "--stdin", inPath, "--allow-no-namespaces"], {
          encoding: "utf8",
        });
        assert.equal(runOut.status, 0, `${name} live run failed: ${runOut.stdout} ${runOut.stderr}`);
        const parsed = JSON.parse(runOut.stdout.trim()) as { ok: boolean; exit: number; stdout: string };
        assert.equal(parsed.ok, true);
        assert.equal(parsed.exit, 0, `${name} freshly created image must exit 0 (not 126)`);
        assert.equal(parsed.stdout, "370a");
      }
    }
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
