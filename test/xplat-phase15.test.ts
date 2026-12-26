import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { ROOT, runCli } from "./harness.ts";
import {
  HOST_ABI_SEALED,
  HOST_ABI_SLOTS,
  HOST_ABI_VERSION,
  PORTABLE_CAT_ARM64,
  PORTABLE_ECHO_ARM64,
  PORTABLE_ECHO_X64,
  auditDarwinShimBudget,
  evaluateHostAbiSealReadiness,
  measureLinuxX64ShimStats,
  packDarwinArm64PortableMachO,
  packLinuxPortableElf,
  packWin32Arm64PortablePe,
  packWin32X64PortablePe,
  parseArm64PilotBytes,
  parsePilotBytes,
  verifyDarwinAbiSeam,
  verifyLinuxAbiSeam,
  verifyWin32Arm64AbiSeam,
  verifyWin32X64AbiSeam,
} from "../src/xplat/index.ts";

test("Phase 15 unified cross-OS 33-slot conformance: all 4 native shims pass ABI-seam under hard audited ceilings and preserve identical core_sha256", () => {
  const all33 = HOST_ABI_SLOTS.map((s) => s.name);
  assert.equal(all33.length, 33);

  const linSeam = verifyLinuxAbiSeam();
  const darSeam = verifyDarwinAbiSeam();
  const win64Seam = verifyWin32X64AbiSeam();
  const winArmSeam = verifyWin32Arm64AbiSeam({ allowedHostSlots: all33 });

  assert.equal(linSeam.ok, true, linSeam.ok ? "" : linSeam.message);
  assert.equal(darSeam.ok, true, darSeam.ok ? "" : darSeam.message);
  assert.equal(win64Seam.ok, true, win64Seam.ok ? "" : win64Seam.message);
  assert.equal(winArmSeam.ok, true, winArmSeam.ok ? "" : winArmSeam.message);

  const linBudget = measureLinuxX64ShimStats();
  const darBudget = auditDarwinShimBudget();
  assert.equal(linBudget.withinBudget, true);
  assert.equal(darBudget.withinBudget, true);
  if (win64Seam.ok) assert.ok(win64Seam.totalAuditedBytes <= 3072 && win64Seam.maxThunkBytes <= 128);
  if (winArmSeam.ok) assert.ok(winArmSeam.totalAuditedBytes <= 3072 && winArmSeam.maxThunkBytes <= 128);

  // Byte-for-byte core_sha256 parity across OSes for both ISAs
  const x64Core = parsePilotBytes(PORTABLE_ECHO_X64);
  const linPack = packLinuxPortableElf({ coreBytes: x64Core, allowedHostSlots: PORTABLE_ECHO_X64.allowedHostSlots });
  const win64Pack = packWin32X64PortablePe({ coreBytes: x64Core, allowedHostSlots: PORTABLE_ECHO_X64.allowedHostSlots });
  assert.equal(linPack.ok, true);
  assert.equal(win64Pack.ok, true);
  if (linPack.ok && win64Pack.ok) {
    assert.equal(linPack.receipt.core_sha256, win64Pack.receipt.core_sha256);
  }

  const armCore = parseArm64PilotBytes(PORTABLE_ECHO_ARM64);
  const macPack = packDarwinArm64PortableMachO({ coreBytes: armCore, allowedHostSlots: PORTABLE_ECHO_ARM64.allowedHostSlots });
  const winArmPack = packWin32Arm64PortablePe({ coreBytes: armCore, allowedHostSlots: PORTABLE_ECHO_ARM64.allowedHostSlots });
  assert.equal(macPack.ok, true);
  assert.equal(winArmPack.ok, true);
  if (macPack.ok && winArmPack.ok) {
    assert.equal(macPack.receipt.core_sha256, winArmPack.receipt.core_sha256);
  }
});

test("Phase 15 promoted xplat CLI works directly without --experimental=xplat and rejects removed --experimental=xplat", () => {
  const abi = runCli(["xplat-abi", "--compact"]);
  assert.equal(abi.status, 0, abi.stderr);
  const parsed = JSON.parse(abi.stdout) as { ok: boolean; active_slots: number; sealed: boolean; abi_version: string };
  assert.equal(parsed.ok, true);
  assert.equal(parsed.active_slots, 33);
  assert.equal(parsed.sealed, false);
  assert.equal(parsed.abi_version, "host-abi-v1-draft");

  // --experimental=xplat has been removed upon promotion
  const oldExp = runCli(["--experimental=xplat", "xplat-abi"]);
  assert.equal(oldExp.status, 2);
});

test("Phase 15 seal gate keeps host-abi-v1-draft unsealed until live Fresh-Agent Gate trials pass", () => {
  assert.equal(HOST_ABI_VERSION, "host-abi-v1-draft");
  assert.equal(HOST_ABI_SEALED, false);

  const unmeasured = evaluateHostAbiSealReadiness({
    manifestStatus: "not_measured",
    scoreOk: true,
    failureCount: 0,
    allNativeCellsGreen: true,
  });
  assert.equal(unmeasured.ok, false);
  if (!unmeasured.ok) assert.equal(unmeasured.code, "fresh-agent-gate-unmeasured");

  const failed = evaluateHostAbiSealReadiness({
    manifestStatus: "measured",
    scoreOk: false,
    failureCount: 1,
    allNativeCellsGreen: true,
  });
  assert.equal(failed.ok, false);
  if (!failed.ok) assert.equal(failed.code, "fresh-agent-gate-failed");

  const ciRed = evaluateHostAbiSealReadiness({
    manifestStatus: "measured",
    scoreOk: true,
    failureCount: 0,
    allNativeCellsGreen: false,
  });
  assert.equal(ciRed.ok, false);
  if (!ciRed.ok) assert.equal(ciRed.code, "native-ci-cells-not-green");

  const ready = evaluateHostAbiSealReadiness({
    manifestStatus: "measured",
    scoreOk: true,
    failureCount: 0,
    allNativeCellsGreen: true,
  });
  assert.equal(ready.ok, true);
});

test("Phase 15 release-build.yml builds all 4 native guest-exec helpers (Linux x64, macOS arm64, Windows x64, Windows arm64)", () => {
  const wf = readFileSync(join(ROOT, ".github", "workflows", "release-build.yml"), "utf8");
  for (const asset of [
    "guest-exec-linux-x64",
    "guest-exec-darwin-arm64",
    "guest-exec-win32-x64.exe",
    "guest-exec-win32-arm64.exe",
  ]) {
    assert.ok(wf.includes(asset), `release-build.yml missing ${asset}`);
  }
});

test("All 7 promoted xplat-* commands answer --help and -h with exit 0 while keeping default --help untouched", () => {
  const cmds = [
    "xplat-abi",
    "xplat-verify",
    "xplat-pack",
    "xplat-verify-image",
    "xplat-run",
    "xplat-test",
    "xplat-qualify",
  ];
  for (const cmd of cmds) {
    const h1 = runCli([cmd, "--help"]);
    assert.equal(h1.status, 0, `${cmd} --help failed: ${h1.stderr}`);
    assert.ok(h1.stdout.includes(`Usage: zero ${cmd}`), `${cmd} --help missing usage line`);
    assert.equal(h1.stderr, "");
    const h2 = runCli([cmd, "-h"]);
    assert.equal(h2.status, 0, `${cmd} -h failed: ${h2.stderr}`);
    assert.equal(h2.stdout, h1.stdout);
  }
  const packHelp = runCli(["xplat-pack", "--help"]);
  assert.ok(packHelp.stdout.includes("--rodata <file>"));
  assert.ok(packHelp.stdout.includes("--rodata-hex <hex>"));
  assert.ok(packHelp.stdout.includes("--slots <csv>"));

  // Regression (PR #1028 r5058780446): `--help` / `-h` passed as values to `--stdin` or `--arg`
  // MUST execute the portable core rather than printing CLI help.
  const tmp = mkdtempSync(join(tmpdir(), "zl-p15-help-val-"));
  try {
    const catHex = join(tmp, "cat-arm64.hex");
    writeFileSync(catHex, PORTABLE_CAT_ARM64.hex, "utf8");
    const runStdinHelp = runCli([
      "xplat-run",
      "--target",
      "darwin-aarch64",
      "--mode",
      "emu",
      "--file",
      catHex,
      "--slots",
      PORTABLE_CAT_ARM64.allowedHostSlots.join(","),
      "--stdin",
      "--help",
      "--arg",
      "-h",
    ]);
    assert.equal(runStdinHelp.status, 0, runStdinHelp.stdout + runStdinHelp.stderr);
    const parsed = JSON.parse(runStdinHelp.stdout) as { ok: boolean; stdout: string };
    assert.equal(parsed.ok, true);
    assert.equal(parsed.stdout, "--help");
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});
