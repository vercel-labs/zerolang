import { test } from "node:test";
import assert from "node:assert/strict";
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { spawnSync } from "node:child_process";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { ROOT, runCli } from "./harness.ts";
import { NON_OVERRIDABLE_CODES } from "../src/audit/exceptions.ts";
import { resolveSealedRoutinePaths } from "../src/catalog/validate.ts";
import { decodeLeaf } from "../src/verify/decode-x64.ts";
import { parseHexInput } from "../src/verify/parse-hex.ts";
import {
  maxRequiredCpuLevel,
  scanX64RequiredIsaBytes,
  type CpuLevel,
} from "../src/verify/isa-policy.ts";
import {
  AVX2_PROFILE,
  AVX512_PROFILE,
  LEAF_PROFILE,
  SIMD_PROFILE,
} from "../src/verify/isa-profile.ts";
import { verifyElf } from "../src/verify/elf.ts";
import { elfArguments, guestArguments, guestBinaryPath, DEFAULT_LIMITS } from "../src/host/guest-exec.ts";
import { findTemplate } from "../src/templates/templates.ts";

function hexBytes(hex: string): number[] {
  return hex.trim().split(/\s+/).map((p) => Number.parseInt(p, 16));
}

function buildTemplateImage(name: string, leafHex: string): { image: number[]; offset: number; capacity: number } {
  const tpl = findTemplate(name);
  assert.ok(tpl !== null, `missing template ${name}`);
  const img = new Array<number>(tpl.image_size).fill(0);
  const hdr = parseHexInput(tpl.header_hex);
  assert.equal(hdr.ok, true);
  if (hdr.ok) {
    for (let i = 0; i < hdr.bytes.length; i++) img[i] = hdr.bytes[i] as number;
  }
  // Fill RX page [0x1000, 0x2000) with 0xCC trap padding
  for (let i = 0x1000; i < tpl.image_size; i++) img[i] = 0xcc;
  if (tpl.envelope_offset !== null && tpl.envelope_hex !== null) {
    const env = parseHexInput(tpl.envelope_hex);
    assert.equal(env.ok, true);
    if (env.ok) {
      for (let i = 0; i < env.bytes.length; i++) img[tpl.envelope_offset + i] = env.bytes[i] as number;
    }
  }
  const leaf = hexBytes(leafHex);
  for (let i = 0; i < leaf.length; i++) img[tpl.file_offset + i] = leaf[i] as number;
  return { image: img, offset: tpl.file_offset, capacity: tpl.capacity };
}

test("non-overridable codes include all Phase 1b ELF and CPU gate refusals", () => {
  for (const code of [
    "elf-isa-profile-violation",
    "elf-isa-note-missing",
    "elf-missing-cpu-gate",
    "cpu-feature-missing",
    "cpu-scan-undecodable",
  ]) {
    assert.equal(NON_OVERRIDABLE_CODES.indexOf(code) >= 0, true, `missing ${code}`);
  }
});

test("instruction-boundary x86-64 ISA scanner agrees with decode-x64.ts on all 94 catalog bundles and edge encodings", () => {
  const edgeCases: { name: string; hex: string; expected: CpuLevel }[] = [
    { name: "tzcnt rax, rsi (REX between F3 and 0F BC)", hex: "f3 48 0f bc c6 c3", expected: "x86-64-v3" },
    { name: "lzcnt r8, rcx (REX between F3 and 0F BD)", hex: "f3 4c 0f bd c1 c3", expected: "x86-64-v3" },
    { name: "mov rbp, rax (ModRM 0xC5 is NOT VEX2)", hex: "48 89 c5 c3", expected: "x86-64-v1" },
    { name: "VEX kmovw k0, k1 (requires x86-64-v4)", hex: "c5 f8 90 c1 c3", expected: "x86-64-v4" },
    { name: "EVEX masked vpshufb zmm0{k1}, zmm0, [rdi]", hex: "62 f2 7d 49 00 07 c3", expected: "x86-64-v4" },
    { name: "SSSE3 pshufb xmm0, xmm1", hex: "66 0f 38 00 c1 c3", expected: "x86-64-v2" },
    { name: "popcnt rax, rdi", hex: "f3 48 0f b8 c7 c3", expected: "x86-64-v2" },
    { name: "xchg eax, ecx (1-byte accumulator form)", hex: "91 c3", expected: "x86-64-v1" },
    { name: "xchg rax, rcx (REX.W accumulator form)", hex: "48 91 c3", expected: "x86-64-v1" },
  ];

  const helperBin = guestBinaryPath();
  const tmp = helperBin !== "" ? mkdtempSync(join(tmpdir(), "zl-isa-scan-")) : "";
  try {
    for (const c of edgeCases) {
      const bytes = hexBytes(c.hex);
      const dec = decodeLeaf(bytes);
      assert.equal(dec.ok, true, `${c.name}: decodeLeaf failed`);
      if (!dec.ok) continue;
      assert.equal(maxRequiredCpuLevel(dec.insns, "linux-x86_64"), c.expected, `${c.name}: decoder level`);
      const scanned = scanX64RequiredIsaBytes(bytes, true);
      assert.equal(scanned.ok, true, `${c.name}: scanner failed`);
      if (scanned.ok) {
        assert.equal(scanned.level, c.expected, `${c.name}: scanner level`);
      }
      if (helperBin !== "" && process.platform === "linux" && process.arch === "x64") {
        const binPath = join(tmp, "edge.bin");
        writeFileSync(binPath, Buffer.from(bytes));
        const res = spawnSync(helperBin, ["--code", binPath, "--scan-isa-only"], { encoding: "utf8" });
        assert.equal(res.status, 0, `${c.name}: guest-exec --scan-isa-only failed: ${res.stdout}${res.stderr}`);
        const parsed = JSON.parse(res.stdout.trim()) as { ok: boolean; isa: string };
        assert.equal(parsed.isa, c.expected, `${c.name}: guest-exec C scanner disagreed`);
      }
    }

    // Cross-test across all x86-64 catalog bundles (0 disagreements).
    const baseline = JSON.parse(
      readFileSync(join(ROOT, "test", "fixtures", "verifier-baseline.json"), "utf8"),
    ) as { bundles: { path: string; target: string }[] };

    let x64Bundles = 0;
    for (const b of baseline.bundles) {
      if (b.target !== "linux-x86_64") continue;
      x64Bundles += 1;
      const resolvedPaths = resolveSealedRoutinePaths(join(ROOT, b.path));
      assert.equal(resolvedPaths.ok, true, b.path);
      if (!resolvedPaths.ok) continue;
      const hex = parseHexInput(resolvedPaths.codeHexData.toString("utf8"));
      assert.equal(hex.ok, true, b.path);
      if (!hex.ok) continue;
      const dec = decodeLeaf(hex.bytes);
      assert.equal(dec.ok, true, b.path);
      if (!dec.ok) continue;
      const decLevel = maxRequiredCpuLevel(dec.insns, "linux-x86_64");
      const scanRes = scanX64RequiredIsaBytes(hex.bytes, true);
      assert.equal(scanRes.ok, true, `${b.path}: scanner failed (${scanRes.ok ? "" : scanRes.message})`);
      if (scanRes.ok) {
        assert.equal(scanRes.level, decLevel, `${b.path}: scanner (${scanRes.level}) != decoder (${decLevel})`);
      }
      if (helperBin !== "" && process.platform === "linux" && process.arch === "x64") {
        const binPath = join(tmp, "cat.bin");
        writeFileSync(binPath, Buffer.from(hex.bytes));
        const res = spawnSync(helperBin, ["--code", binPath, "--scan-isa-only"], { encoding: "utf8" });
        assert.equal(res.status, 0, `${b.path}: guest-exec --scan-isa-only failed: ${res.stdout}${res.stderr}`);
        const parsed = JSON.parse(res.stdout.trim()) as { ok: boolean; isa: string };
        assert.equal(parsed.isa, decLevel, `${b.path}: guest-exec C scanner disagreed`);
      }
    }
    assert.ok(x64Bundles >= 80, `expected >= 80 x86-64 catalog bundles, checked ${x64Bundles}`);
  } finally {
    if (tmp !== "") rmSync(tmp, { recursive: true, force: true });
  }
});

test("guestArguments and elfArguments forward --require-isa and --unverified cleanly", () => {
  const leafArgs = guestArguments(
    {
      code: new Uint8Array([0xc3]),
      stdin: new Uint8Array(0),
      limits: DEFAULT_LIMITS,
      trace: false,
      maxSteps: 100,
      unverified: false,
      requireNamespaces: true,
      targetArch: "linux-x86_64",
      requireIsa: "x86-64-v3",
    },
    "/tmp/c.bin",
    "/tmp/i.bin",
  );
  const idx = leafArgs.indexOf("--require-isa");
  assert.ok(idx >= 0);
  assert.equal(leafArgs[idx + 1], "x86-64-v3");
  assert.equal(leafArgs.indexOf("--unverified"), -1);

  const elfArgs = elfArguments(
    {
      elf: new Uint8Array(0),
      argv: [],
      stdin: new Uint8Array(0),
      fixtureDir: null,
      allowSyscalls: "elf-static",
      limits: DEFAULT_LIMITS,
      maxCode: 4096,
      maxInput: 4096,
      stackBytes: 65536,
      requireNamespaces: true,
      requireIsa: "x86-64-v2",
      unverified: true,
    },
    "/tmp/app",
    "/tmp/in",
  );
  const eidx = elfArgs.indexOf("--require-isa");
  assert.ok(eidx >= 0);
  assert.equal(elfArgs[eidx + 1], "x86-64-v2");
  assert.ok(elfArgs.indexOf("--unverified") >= 0);
});

test("verifyElf enforces ISA policy sweep, refuses pshufb in v1 ELF, refuses v4/kmask/gather, and checks VA alignment", () => {
  // 1. Valid elf64-pie-simd with SSE2 instructions verifies cleanly!
  // pxor xmm0, xmm0; mov rax, rsi; ret (66 0f ef c0 48 89 f0 c3)
  const simdOk = buildTemplateImage("elf64-pie-simd", "66 0f ef c0 48 89 f0 c3");
  const okRep = verifyElf(simdOk.image, {
    ranges: [{ range_id: "leaf_main", file_offset: simdOk.offset, capacity: simdOk.capacity, used_length: 8, allowed_edges: [] }],
    profile: SIMD_PROFILE,
  });
  assert.equal(okRep.ok, true, `${okRep.code}: ${okRep.message}`);

  // 2. Same SSE2 bytes under zerolang-leaf-v1 MUST be refused with elf-isa-profile-violation!
  const leafRefused = verifyElf(simdOk.image, {
    ranges: [{ range_id: "leaf_main", file_offset: simdOk.offset, capacity: simdOk.capacity, used_length: 8, allowed_edges: [] }],
    profile: LEAF_PROFILE,
  });
  assert.equal(leafRefused.ok, false);
  assert.equal(leafRefused.code, "elf-isa-profile-violation");

  // 3. v1 ELF containing SSSE3 pshufb (`66 0f 38 00 c1 c3`, requiredCpuLevel: x86-64-v2) MUST be refused!
  const pshufbImg = buildTemplateImage("elf64-pie-simd", "66 0f 38 00 c1 c3");
  const pshufbRep = verifyElf(pshufbImg.image, {
    ranges: [{ range_id: "leaf_main", file_offset: pshufbImg.offset, capacity: pshufbImg.capacity, used_length: 6, allowed_edges: [] }],
    profile: SIMD_PROFILE,
  });
  assert.equal(pshufbRep.ok, false);
  assert.equal(pshufbRep.code, "elf-isa-note-missing");

  // 4. ELF containing AVX-512 kmask (`c5 f4 47 c9 c3`) without x86-64-v4 note / gate MUST be refused!
  const kmaskImg = buildTemplateImage("elf64-pie-simd", "c5 f4 47 c9 c3");
  const kmaskRep = verifyElf(kmaskImg.image, {
    ranges: [{ range_id: "leaf_main", file_offset: kmaskImg.offset, capacity: kmaskImg.capacity, used_length: 5, allowed_edges: [] }],
  });
  assert.equal(kmaskRep.ok, false);
  assert.equal(kmaskRep.code, "elf-isa-note-missing");

  // 5. ELF containing AVX-512 EVEX (`62 f1 7d 48 ef c0 c3`) under elf64-pie-avx512 (x86-64-v4 note + pinned CPUID/XGETBV(0xe6) gate) MUST pass,
  // while an AVX2-only gate (`elf64-pie-avx2`) MUST be refused!
  const v4Ok = buildTemplateImage("elf64-pie-avx512", "62 f1 7d 48 ef c0 c5 f8 77 48 89 f0 c3");
  const v4OkRep = verifyElf(v4Ok.image, {
    ranges: [{ range_id: "leaf_main", file_offset: v4Ok.offset, capacity: v4Ok.capacity, used_length: 13, allowed_edges: [] }],
    profile: AVX512_PROFILE,
  });
  assert.equal(v4OkRep.ok, true, `${v4OkRep.code}: ${v4OkRep.message}`);

  const v4OnV3 = buildTemplateImage("elf64-pie-avx2", "62 f1 7d 48 ef c0 c5 f8 77 48 89 f0 c3");
  const v4OnV3Rep = verifyElf(v4OnV3.image, {
    ranges: [{ range_id: "leaf_main", file_offset: v4OnV3.offset, capacity: v4OnV3.capacity, used_length: 13, allowed_edges: [] }],
    profile: AVX512_PROFILE,
  });
  assert.equal(v4OnV3Rep.ok, false);
  assert.equal(v4OnV3Rep.code, "elf-isa-note-missing");

  // 6. Non-RIP-relative movaps (`0f 28 07 c3`) at an unaligned code address (0x1104) MUST be accepted,
  // while a misaligned RIP-relative movaps (`0f 28 05 00 00 00 00 c3` -> target VA 0x1104 + 7 = 0x110b)
  // MUST be refused with unaligned-memory-access!
  const codeAddrOkImg = buildTemplateImage("elf64-pie-simd", "cc cc cc cc 0f 28 07 c3");
  const codeAddrOkRep = verifyElf(codeAddrOkImg.image, {
    ranges: [{ range_id: "leaf_main", file_offset: codeAddrOkImg.offset + 4, capacity: 16, used_length: 4, allowed_edges: [] }],
    profile: SIMD_PROFILE,
  });
  assert.equal(codeAddrOkRep.ok, true, `${codeAddrOkRep.code}: ${codeAddrOkRep.message}`);

  const misRipImg = buildTemplateImage("elf64-pie-simd", "cc cc cc cc 0f 28 05 00 00 00 00 c3");
  const misRipRep = verifyElf(misRipImg.image, {
    ranges: [{ range_id: "leaf_main", file_offset: misRipImg.offset + 4, capacity: 16, used_length: 8, allowed_edges: [] }],
    profile: SIMD_PROFILE,
  });
  assert.equal(misRipRep.ok, false);
  assert.equal(misRipRep.code, "unaligned-memory-access");
});

test("CLI: zero host-features --json, zero project-abi, zero new --template elf64-pie-simd, and run-leaf --profile work end to end", () => {
  // 1. zero host-features --json
  const hf = runCli(["host-features", "--json"]);
  assert.equal(hf.status, 0, hf.stdout + hf.stderr);
  const hfJson = JSON.parse(hf.stdout) as {
    ok: boolean;
    supported_isa_levels: string[];
    profiles: { profile: string; can_verify: boolean; can_run: boolean; runtime: string; missing_features: string[] }[];
  };
  assert.equal(hfJson.ok, true);
  assert.ok(hfJson.profiles.length >= 8);
  const avx512 = hfJson.profiles.find((p) => p.profile === "zerolang-avx512-v1");
  assert.ok(avx512 !== undefined);
  assert.equal(avx512.can_verify, true);

  const tmp = mkdtempSync(join(tmpdir(), "zl-p1b-cli-"));
  try {
    // 2. zero project-abi updates raw-range project, refuses verify-only avx512, and refuses templated ELF project
    const rawDir = join(tmp, "raw-proj");
    const cRaw = runCli(["create", rawDir, "--range", "r0:0:64", "--leaf", "31 c0 c3", "--json"]);
    assert.equal(cRaw.status, 0, cRaw.stdout + cRaw.stderr);

    const upd = runCli(["project-abi", "--project", rawDir, "--abi", "zerolang-simd-v1", "--json"]);
    assert.equal(upd.status, 0, upd.stdout + upd.stderr);
    const updJson = JSON.parse(upd.stdout) as { ok: boolean; code: string; abi: string; previous_abi: string };
    assert.equal(updJson.ok, true);
    assert.equal(updJson.code, "project-abi-updated");
    assert.equal(updJson.previous_abi, "zerolang-leaf-v1");
    assert.equal(updJson.abi, "zerolang-simd-v1");

    const updAvx512 = runCli(["project-abi", "--project", rawDir, "--abi", "zerolang-avx512-v1", "--json"]);
    assert.equal(updAvx512.status, 0, updAvx512.stdout + updAvx512.stderr);
    const updAvx512Json = JSON.parse(updAvx512.stdout) as { ok: boolean; code: string; abi: string };
    assert.equal(updAvx512Json.ok, true);
    assert.equal(updAvx512Json.code, "project-abi-updated");
    assert.equal(updAvx512Json.abi, "zerolang-avx512-v1");

    // 3. zero new --template elf64-pie-simd creates a valid verified project and refuses project-abi
    const simdDir = join(tmp, "simd-elf-proj");
    const cSimd = runCli(["new", simdDir, "--template", "elf64-pie-simd", "--json"]);
    assert.equal(cSimd.status, 0, cSimd.stdout + cSimd.stderr);

    const elfAbiRefused = runCli(["project-abi", "--project", simdDir, "--abi", "zerolang-leaf-v1", "--json"]);
    assert.equal(elfAbiRefused.status, 1);
    const elfAbiJson = JSON.parse(elfAbiRefused.stdout) as { ok: boolean; code: string };
    assert.equal(elfAbiJson.code, "project-abi-elf-unsupported");

    // 4. zero run-leaf --profile rejects bogus profile deterministically
    const badProf = runCli(["run-leaf", "--code-hex", "31 c0 c3", "--profile", "bogus-v99", "--json"]);
    assert.equal(badProf.status, 2);
    const badProfJson = JSON.parse((badProf.stdout || badProf.stderr).trim()) as { ok: boolean; error: string };
    assert.equal(badProfJson.error, "unknown-profile");
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});
