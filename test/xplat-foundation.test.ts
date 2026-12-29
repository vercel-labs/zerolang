import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { AARCH64_ARCH, X86_64_ARCH } from "../src/arch/descriptor.ts";
import {
  AARCH64_ISA,
  DARWIN_AARCH64_TARGET,
  DARWIN_X86_64_TARGET,
  LINUX_AARCH64_TARGET,
  LINUX_X86_64_TARGET,
  MAX_PORTABLE_STACK_BYTES,
  NATIVE_XPLAT_TARGETS,
  PORTABLE_CORE_TARGETS,
  PORTABLE_LAYOUT_112K_V1,
  PORTABLE_RECEIPT_SCHEMA,
  TARGET_DESCRIPTORS,
  WIN32_AARCH64_TARGET,
  WIN32_X86_64_TARGET,
  X86_64_ISA,
  canonicalizeHostSlots,
  computeVerifiedSubjectDigest,
  hostExecutionCapability,
  isNativeXplatTarget,
  isPortableCoreTarget,
  isaById,
  isaForPortableCoreTarget,
  targetById,
  validatePortableReceipt,
  validatePortableStackBound,
  type PortableReceipt,
  type VerifiedSubjectInput,
} from "../src/xplat/index.ts";
import { checkXplatIsolation } from "../scripts/check-xplat-isolation.ts";
import { ROOT } from "./harness.ts";

const SHA_A = "sha256:" + "a".repeat(64);
const SHA_B = "sha256:" + "b".repeat(64);
const SHA_C = "sha256:" + "c".repeat(64);
const SHA_D = "sha256:" + "d".repeat(64);
const SHA_E = "sha256:" + "e".repeat(64);
const SHA_F = "sha256:" + "f".repeat(64);

test("IsaDescriptor stays strictly aligned with legacy Linux ArchDescriptor tables", () => {
  assert.equal(X86_64_ISA.id, "x86_64");
  assert.equal(X86_64_ISA.legacyArchId, X86_64_ARCH.id);
  assert.deepEqual(X86_64_ISA.gpr64, X86_64_ARCH.gpr64);
  assert.deepEqual(X86_64_ISA.calleeSaved, X86_64_ARCH.calleeSaved);
  assert.deepEqual(X86_64_ISA.trapPattern, X86_64_ARCH.trapPattern);
  assert.equal(isaById("x86_64"), X86_64_ISA);

  assert.equal(AARCH64_ISA.id, "aarch64");
  assert.equal(AARCH64_ISA.legacyArchId, AARCH64_ARCH.id);
  assert.deepEqual(AARCH64_ISA.gpr64, AARCH64_ARCH.gpr64);
  assert.deepEqual(AARCH64_ISA.calleeSaved, AARCH64_ARCH.calleeSaved);
  assert.deepEqual(AARCH64_ISA.trapPattern, AARCH64_ARCH.trapPattern);
  assert.equal(isaById("aarch64"), AARCH64_ISA);
  assert.equal(isaById("riscv64"), null);

  assert.deepEqual(PORTABLE_CORE_TARGETS, ["arch-x86_64", "arch-aarch64"]);
  assert.equal(isPortableCoreTarget("arch-x86_64"), true);
  assert.equal(isPortableCoreTarget("arch-aarch64"), true);
  assert.equal(isPortableCoreTarget("linux-x86_64"), false);
  assert.equal(isaForPortableCoreTarget("arch-x86_64"), X86_64_ISA);
  assert.equal(isaForPortableCoreTarget("arch-aarch64"), AARCH64_ISA);
});

test("Native target descriptors enforce alignment, v1 tier, and unverified-execution boundaries", () => {
  assert.equal(TARGET_DESCRIPTORS.length, 6);
  assert.equal(NATIVE_XPLAT_TARGETS.length, 6);
  assert.equal(MAX_PORTABLE_STACK_BYTES, 196_608);

  // Page alignment: 16 KiB on Apple silicon, 4 KiB elsewhere.
  assert.equal(DARWIN_AARCH64_TARGET.pageBytes, 0x4000);
  assert.equal(DARWIN_X86_64_TARGET.pageBytes, 0x1000);
  assert.equal(WIN32_X86_64_TARGET.pageBytes, 0x1000);
  assert.equal(WIN32_AARCH64_TARGET.pageBytes, 0x1000);

  // darwin-x86_64 is sequenced after darwin-aarch64; the other 5 are v1-native.
  assert.equal(DARWIN_X86_64_TARGET.supportTier, "post-v1-followup");
  assert.equal(DARWIN_AARCH64_TARGET.supportTier, "v1-native");
  assert.equal(WIN32_X86_64_TARGET.supportTier, "v1-native");
  assert.equal(WIN32_AARCH64_TARGET.supportTier, "v1-native");

  // Mandatory sandbox & native unverified execution exist ONLY on Linux.
  assert.equal(LINUX_X86_64_TARGET.mandatorySandbox, true);
  assert.equal(LINUX_X86_64_TARGET.allowNativeUnverified, true);
  assert.equal(LINUX_AARCH64_TARGET.mandatorySandbox, true);
  assert.equal(LINUX_AARCH64_TARGET.allowNativeUnverified, true);

  for (const t of [DARWIN_AARCH64_TARGET, DARWIN_X86_64_TARGET, WIN32_X86_64_TARGET, WIN32_AARCH64_TARGET]) {
    assert.equal(t.mandatorySandbox, false);
    assert.equal(t.allowNativeUnverified, false);
    assert.equal(t.defaultOsBoundary, "host-table-only");
    assert.equal(t.portableRedZoneBytes, 0);
    assert.equal(targetById(t.id), t);
    assert.equal(isNativeXplatTarget(t.id), true);
  }
  assert.equal(targetById("freebsd-x86_64"), null);
  assert.equal(isNativeXplatTarget("freebsd-x86_64"), false);
});

test("Host x Arch execution matrix blocks native unverified runs on macOS and Windows", () => {
  // Linux x64
  const linX64 = hostExecutionCapability("linux", "x64", "x86_64");
  assert.equal(linX64.mode, "native");
  assert.equal(linX64.unverifiedMode, "native-sandbox");
  const linX64Arm = hostExecutionCapability("linux", "x64", "aarch64");
  assert.equal(linX64Arm.mode, "emulated");
  assert.equal(linX64Arm.unverifiedMode, "emulated-only");

  // Apple silicon macOS
  const macArm = hostExecutionCapability("darwin", "arm64", "aarch64");
  assert.equal(macArm.mode, "native");
  assert.equal(macArm.unverifiedMode, "emulated-only");
  assert.equal(macArm.nativeTarget, "darwin-aarch64");
  const macX64 = hostExecutionCapability("darwin", "arm64", "x86_64");
  assert.equal(macX64.mode, "unavailable");
  assert.equal(macX64.unverifiedMode, "unavailable");

  // Intel macOS x64
  const macIntelX64 = hostExecutionCapability("darwin", "x64", "x86_64");
  assert.equal(macIntelX64.mode, "native");
  assert.equal(macIntelX64.unverifiedMode, "unavailable");
  assert.equal(macIntelX64.nativeTarget, "darwin-x86_64");
  const macIntelArm = hostExecutionCapability("darwin", "x64", "aarch64");
  assert.equal(macIntelArm.mode, "emulated");
  assert.equal(macIntelArm.unverifiedMode, "emulated-only");

  // Windows x64 & ARM64
  const winX64 = hostExecutionCapability("win32", "x64", "x86_64");
  assert.equal(winX64.mode, "native");
  assert.equal(winX64.unverifiedMode, "unavailable");
  assert.equal(winX64.nativeTarget, "win32-x86_64");
  const winX64Arm = hostExecutionCapability("win32", "x64", "aarch64");
  assert.equal(winX64Arm.mode, "emulated");
  assert.equal(winX64Arm.unverifiedMode, "emulated-only");
  const winArm = hostExecutionCapability("win32", "arm64", "aarch64");
  assert.equal(winArm.mode, "native");
  assert.equal(winArm.unverifiedMode, "emulated-only");
  assert.equal(winArm.nativeTarget, "win32-aarch64");
});

test("computeVerifiedSubjectDigest normalizes slots and changes on every bound input field", () => {
  const base: VerifiedSubjectInput = {
    isa: "x86_64",
    cpu_level: "x86-64-v1",
    entry_mode: "core-program",
    core_sha256: SHA_A,
    rodata_sha256: SHA_B,
    relative_layout_id: PORTABLE_LAYOUT_112K_V1,
    allowed_host_slots: ["host_write", "host_exit", "host_read"],
    max_stack_bytes: 8192,
    host_abi_summary_digest: SHA_C,
    verifier_version: "0.17.0",
  };
  const dBase = computeVerifiedSubjectDigest(base);
  const dReordered = computeVerifiedSubjectDigest({
    ...base,
    allowed_host_slots: ["host_exit", "host_read", "host_write", "host_read"],
  });
  assert.equal(dBase, dReordered);
  assert.deepEqual(canonicalizeHostSlots(["host_write", "host_exit", "host_write"]), ["host_exit", "host_write"]);

  // Every single bound field must alter the digest.
  const mutations: VerifiedSubjectInput[] = [
    { ...base, isa: "aarch64" },
    { ...base, cpu_level: "x86-64-v3" },
    { ...base, entry_mode: "leaf" },
    { ...base, core_sha256: SHA_D },
    { ...base, rodata_sha256: SHA_D },
    { ...base, relative_layout_id: "xplat-small-v1" },
    { ...base, allowed_host_slots: ["host_exit", "host_write"] },
    { ...base, max_stack_bytes: 16384 },
    { ...base, host_abi_summary_digest: SHA_D },
    { ...base, verifier_version: "0.18.0" },
  ];
  for (const m of mutations) {
    assert.notEqual(computeVerifiedSubjectDigest(m), dBase);
  }
});

test("validatePortableReceipt accepts valid receipts and fails closed on safety/boundary/signing violations", () => {
  const validMac: PortableReceipt = {
    schema: PORTABLE_RECEIPT_SCHEMA,
    target: "darwin-aarch64",
    isa: "aarch64",
    verified_subject_digest: SHA_A,
    core_sha256: SHA_B,
    rodata_sha256: SHA_C,
    write_safety: "proved-in-bounds",
    os_boundary: "host-table-only",
    launcher_policy: "not-run",
    template_digest: SHA_D,
    shim_bundle_digest: SHA_E,
    signing_profile: "macos-adhoc-hardened",
    image_sha256: SHA_F,
    allowed_host_slots: ["host_exit", "host_write"],
  };
  assert.equal(validatePortableReceipt(validMac, { normalRunMode: true }).ok, true);

  const validWin: PortableReceipt = {
    ...validMac,
    target: "win32-x86_64",
    isa: "x86_64",
    signing_profile: "none",
    launcher_policy: "win32-job-acg",
  };
  assert.equal(validatePortableReceipt(validWin, { normalRunMode: true }).ok, true);

  // Refusals:
  const noWriteSafety = validatePortableReceipt({ ...validMac, write_safety: "not-checked" });
  assert.equal(noWriteSafety.ok, false);
  if (!noWriteSafety.ok) assert.equal(noWriteSafety.code, "receipt-write-safety-required");

  const falseLinuxBoundary = validatePortableReceipt({ ...validWin, os_boundary: "static-syscall-allowlist" });
  assert.equal(falseLinuxBoundary.ok, false);
  if (!falseLinuxBoundary.ok) assert.equal(falseLinuxBoundary.code, "receipt-invalid-boundary");

  const unsignedMac = validatePortableReceipt({ ...validMac, signing_profile: "none" });
  assert.equal(unsignedMac.ok, false);
  if (!unsignedMac.ok) assert.equal(unsignedMac.code, "receipt-macos-signature-required");

  const labTraceNormal = validatePortableReceipt(
    { ...validMac, signing_profile: "macos-lab-trace" },
    { normalRunMode: true },
  );
  assert.equal(labTraceNormal.ok, false);
  if (!labTraceNormal.ok) assert.equal(labTraceNormal.code, "receipt-lab-trace-refused");

  const unattestedSandbox = validatePortableReceipt({
    ...validMac,
    os_boundary: "host-table+sandbox",
    launcher_policy: "not-run",
  });
  assert.equal(unattestedSandbox.ok, false);
  if (!unattestedSandbox.ok) assert.equal(unattestedSandbox.code, "receipt-unattested-sandbox");

  // macOS host-table+sandbox requires macos-seatbelt-opt, not macos-non-admin.
  const macNonAdminSandbox = validatePortableReceipt({
    ...validMac,
    os_boundary: "host-table+sandbox",
    launcher_policy: "macos-non-admin",
  });
  assert.equal(macNonAdminSandbox.ok, false);
  if (!macNonAdminSandbox.ok) assert.equal(macNonAdminSandbox.code, "receipt-unattested-sandbox");

  const macSeatbeltSandbox = validatePortableReceipt({
    ...validMac,
    os_boundary: "host-table+sandbox",
    launcher_policy: "macos-seatbelt-opt",
  });
  assert.equal(macSeatbeltSandbox.ok, true);

  // Windows has no OS sandbox in v1: win32-job-acg cannot attest host-table+sandbox.
  const winClaimedSandbox = validatePortableReceipt({
    ...validWin,
    os_boundary: "host-table+sandbox",
    launcher_policy: "win32-job-acg",
  });
  assert.equal(winClaimedSandbox.ok, false);
  if (!winClaimedSandbox.ok) assert.equal(winClaimedSandbox.code, "receipt-unattested-sandbox");

  // Cross-OS launcher mismatch is refused.
  const crossOsLauncher = validatePortableReceipt({
    ...validMac,
    launcher_policy: "linux-sandbox",
  });
  assert.equal(crossOsLauncher.ok, false);
  if (!crossOsLauncher.ok) assert.equal(crossOsLauncher.code, "receipt-invalid-launcher-policy");

  // Untrusted parsed JSON with omitted, null, or unknown signing_profile / enum fields fails closed.
  const parsedUnknownSig = JSON.parse(JSON.stringify(validMac)) as Record<string, unknown>;
  delete parsedUnknownSig["signing_profile"];
  const omittedSigRes = validatePortableReceipt(parsedUnknownSig as unknown as PortableReceipt, { normalRunMode: true });
  assert.equal(omittedSigRes.ok, false);
  if (!omittedSigRes.ok) assert.equal(omittedSigRes.code, "receipt-invalid-signing-profile");

  parsedUnknownSig["signing_profile"] = null;
  const nullSigRes = validatePortableReceipt(parsedUnknownSig as unknown as PortableReceipt, { normalRunMode: true });
  assert.equal(nullSigRes.ok, false);
  if (!nullSigRes.ok) assert.equal(nullSigRes.code, "receipt-invalid-signing-profile");

  parsedUnknownSig["signing_profile"] = "macos-custom-unsigned";
  const bogusSigRes = validatePortableReceipt(parsedUnknownSig as unknown as PortableReceipt, { normalRunMode: true });
  assert.equal(bogusSigRes.ok, false);
  if (!bogusSigRes.ok) assert.equal(bogusSigRes.code, "receipt-invalid-signing-profile");

  const parsedUnknownBoundary = { ...validMac, os_boundary: "unknown-boundary" } as unknown as PortableReceipt;
  const bogusBoundRes = validatePortableReceipt(parsedUnknownBoundary);
  assert.equal(bogusBoundRes.ok, false);
  if (!bogusBoundRes.ok) assert.equal(bogusBoundRes.code, "receipt-invalid-boundary");

  const unsortedSlots = validatePortableReceipt({ ...validMac, allowed_host_slots: ["host_write", "host_exit"] });
  assert.equal(unsortedSlots.ok, false);
  if (!unsortedSlots.ok) assert.equal(unsortedSlots.code, "receipt-invalid-slots");

  const badIsa = validatePortableReceipt({ ...validMac, isa: "x86_64" });
  assert.equal(badIsa.ok, false);
  if (!badIsa.ok) assert.equal(badIsa.code, "receipt-isa-mismatch");

  assert.equal(validatePortableStackBound(0).ok, true);
  assert.equal(validatePortableStackBound(MAX_PORTABLE_STACK_BYTES).ok, true);
  assert.equal(validatePortableStackBound(MAX_PORTABLE_STACK_BYTES + 1).ok, false);
  assert.equal(validatePortableStackBound(-1).ok, false);
});

test("check-xplat-isolation passes on repository and refuses disallowed imports into src/xplat/ or from src/experimental/", () => {
  const realReport = checkXplatIsolation(ROOT);
  assert.equal(realReport.ok, true);
  assert.ok(realReport.xplatFiles >= 3);
  assert.deepEqual(realReport.xplatImporters, ["src/cli.ts"]);
  assert.equal(realReport.violations.length, 0);

  const cliOk = spawnSync(process.execPath, [join(ROOT, "scripts", "check-xplat-isolation.ts")], {
    cwd: ROOT,
    encoding: "utf8",
  });
  assert.equal(cliOk.status, 0, cliOk.stderr);

  const tmp = mkdtempSync(join(tmpdir(), "zerolang-xplat-iso-"));
  try {
    mkdirSync(join(tmp, "src", "xplat"), { recursive: true });
    mkdirSync(join(tmp, "src", "verify"), { recursive: true });
    mkdirSync(join(tmp, "src", "arm64", "emu"), { recursive: true });
    mkdirSync(join(tmp, "src", "experimental", "prove"), { recursive: true });

    writeFileSync(join(tmp, "src", "experimental", "prove", "index.ts"), "export const P = 1;\n", "utf8");
    writeFileSync(
      join(tmp, "src", "xplat", "bad.ts"),
      'import { P } from "../experimental/prove/index.ts";\nexport const X = P;\n',
      "utf8",
    );
    writeFileSync(
      join(tmp, "src", "verify", "elf.ts"),
      'import { X } from "../xplat/bad.ts";\nexport const Y = X;\n',
      "utf8",
    );
    writeFileSync(
      join(tmp, "src", "arm64", "emu", "runner.ts"),
      'import { X } from "../../xplat/bad.ts";\nexport const Z = X;\n',
      "utf8",
    );

    const badReport = checkXplatIsolation(tmp);
    assert.equal(badReport.ok, false);
    assert.equal(badReport.violations.length, 3);
    assert.ok(badReport.violations.some((v) => v.where === "src/xplat/bad.ts"));
    assert.ok(badReport.violations.some((v) => v.where === "src/verify/elf.ts"));
    assert.ok(badReport.violations.some((v) => v.where === "src/arm64/emu/runner.ts"));

    const cliFail = spawnSync(
      process.execPath,
      [join(ROOT, "scripts", "check-xplat-isolation.ts"), "--root", tmp],
      { cwd: ROOT, encoding: "utf8" },
    );
    assert.equal(cliFail.status, 1);
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});
