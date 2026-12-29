import { createHash } from "node:crypto";
import { spawnSync } from "node:child_process";
import { test } from "node:test";
import assert from "node:assert/strict";
import { cpSync, existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { pathToFileURL } from "node:url";

import { buildGuest } from "../src/host/guest-exec.ts";
import { ROOT, cli, runCli, copyCatalogBundle } from "./harness.ts";
import {
  PORTABLE_CAT_ARM64,
  PORTABLE_CAT_X64,
  PORTABLE_ECHO_ARM64,
  PORTABLE_ECHO_X64,
  QUALIFY_CATALOG_SCHEMA,
  qualifyCatalog,
  qualifyCatalogBundle,
  resolveDarwinGuestExecHelper,
  resolveLinuxGuestExecHelper,
  resolveWin32GuestExecHelper,
} from "../src/xplat/index.ts";

/** Every catalog bundle directory (one that holds a `contract.json`), as a POSIX-style path. */
function listBundleDirs(root: string, prefix: string = "", out: string[] = []): string[] {
  for (const ent of readdirSync(root, { withFileTypes: true })) {
    if (!ent.isDirectory()) continue;
    const rel = prefix.length === 0 ? ent.name : prefix + "/" + ent.name;
    if (existsSync(join(root, ent.name, "contract.json"))) out.push(rel);
    else listBundleDirs(join(root, ent.name), rel, out);
  }
  return out.sort();
}

test("qualifyCatalog qualifies native self_verified catalog bundles in-place with no bundle duplication and fails closed on digest tamper", () => {
  // Qualification rewrites bundles in place: it may not add a duplicate directory (the
  // historical anti-pattern was a `@0.0.1` copy). Snapshot the bundle directories so any new
  // one fails the test, and check that each reported entry is a bundle that is on disk.
  const bundleDirs = listBundleDirs(join(ROOT, "catalog"));
  const report = qualifyCatalog(join(ROOT, "catalog"));
  assert.deepEqual(listBundleDirs(join(ROOT, "catalog")), bundleDirs, "qualifyCatalog must not duplicate bundle directories");
  assert.equal(report.schema, QUALIFY_CATALOG_SCHEMA);
  assert.equal(report.ok, true);
  assert.ok(report.total >= 180);
  assert.ok(report.qualified >= 219);
  assert.equal(report.unqualified, 0);
  assert.equal(report.by_isa.aarch64.unqualified, 0);
  assert.equal(report.by_isa.x86_64.unqualified, 0);
  assert.ok(report.by_isa.aarch64.qualified >= 87);
  assert.ok(report.by_isa.x86_64.qualified >= 132);
  assert.equal(report.qualified, report.eligible);
  assert.equal(report.qualified + report.unqualified, report.eligible);
  assert.equal(report.eligible + report.ineligible, report.total);

  // Every entry names a bundle that exists on disk, and every qualified entry binds
  // verified_subject_digest and portable targets.
  for (const e of report.entries) {
    if (e.bundle_dir.length > 0) {
      assert.ok(
        bundleDirs.includes(e.bundle_dir),
        `qualification reported ${e.bundle_dir} (${e.id}@${e.version}), which is not a bundle on disk`,
      );
    }
    if (e.status === "qualified") {
      assert.match(e.verified_subject_digest ?? "", /^sha256:[0-9a-f]{64}$/);
      assert.match(e.code_sha256 ?? "", /^sha256:[0-9a-f]{64}$/);
      assert.ok(e.code_bytes > 0);
      assert.ok(e.portable_targets.length >= 2);
    } else {
      assert.equal(e.verified_subject_digest, null);
      assert.ok(e.reason_code !== null && e.reason_code.length > 0);
    }
  }

  // Negative fixture 1: 1-byte tamper in a qualified bundle's code.hex MUST fail closed with catalog-code-digest-mismatch.
  // Negative fixture 2 (PR #952 review r5056449595): bundles declaring rodata MUST bind actual rodata_sha256 and
  // fail closed on rodata tamper (`catalog-rodata-digest-mismatch`) or deletion (`catalog-missing-rodata`).
  const tmp = mkdtempSync(join(tmpdir(), "zl-qual-tamper-"));
  try {
    const copyDir = join(tmp, "adler32@0.0.0");
    copyCatalogBundle(join(ROOT, "catalog", "core", "x86_64", "adler32@0.0.0"), copyDir);
    const hexPath = join(copyDir, "x86_64", "code.hex");
    const orig = readFileSync(hexPath, "utf8");
    writeFileSync(hexPath, orig + "\n90 ; extra nop tamper\n", "utf8");
    const tampered = qualifyCatalogBundle(copyDir, tmp);
    assert.equal(tampered.status, "unqualified");
    assert.equal(tampered.reason_code, "catalog-code-digest-mismatch");
    assert.equal(tampered.verified_subject_digest, null);

    // Whole-catalog qualifyCatalog MUST fail closed (`ok: false`) whenever any eligible bundle is unqualified.
    const badCat = join(tmp, "bad-catalog");
    mkdirSync(join(badCat, "core"), { recursive: true });
    cpSync(copyDir, join(badCat, "core", "adler32@0.0.0"), { recursive: true });
    const badCatReport = qualifyCatalog(badCat);
    assert.equal(badCatReport.ok, false);
    assert.equal(badCatReport.unqualified, 1);
    assert.equal(badCatReport.qualified, 0);

    const rodataOrig = qualifyCatalogBundle(join(ROOT, "catalog", "img", "x86_64", "linear_to_srgb@0.0.0"), join(ROOT, "catalog"));
    assert.equal(rodataOrig.status, "qualified");
    assert.equal(rodataOrig.rodata_bytes, 96);
    assert.equal(
      rodataOrig.rodata_sha256,
      "sha256:d2e69880fd309195d694d079994097f901b4d1133d07b0d7e6c0196460c6d7ab",
    );

    const rodataCopy = join(tmp, "linear_to_srgb@0.0.0");
    copyCatalogBundle(join(ROOT, "catalog", "img", "x86_64", "linear_to_srgb@0.0.0"), rodataCopy);
    const rodataPath = join(rodataCopy, "x86_64", "rodata.hex");
    writeFileSync(rodataPath, readFileSync(rodataPath, "utf8") + "\n00\n", "utf8");
    const rodataTampered = qualifyCatalogBundle(rodataCopy, tmp);
    assert.equal(rodataTampered.status, "unqualified");
    assert.equal(rodataTampered.reason_code, "catalog-rodata-digest-mismatch");
    assert.equal(rodataTampered.verified_subject_digest, null);

    rmSync(rodataPath);
    const rodataMissing = qualifyCatalogBundle(rodataCopy, tmp);
    assert.equal(rodataMissing.status, "unqualified");
    assert.equal(rodataMissing.reason_code, "catalog-missing-rodata");
    assert.equal(rodataMissing.verified_subject_digest, null);

    // Negative fixture 3: symlinked .hex escaping catalog root MUST fail closed without leaking file contents.
    const outsideSecret = join(tmp, "outside-secret.txt");
    writeFileSync(outsideSecret, "TOP_SECRET_TOKEN_XYZ_999\n", "utf8");
    const symCatalog = join(tmp, "sym-catalog");
    const symBundle = join(symCatalog, "adler32@0.0.0");
    copyCatalogBundle(join(ROOT, "catalog", "core", "x86_64", "adler32@0.0.0"), symBundle);
    const symHex = join(symBundle, "x86_64", "code.hex");
    rmSync(symHex);
    symlinkSync(outsideSecret, symHex);
    const symRes = qualifyCatalogBundle(symBundle, symCatalog);
    assert.equal(symRes.status, "unqualified");
    assert.equal(symRes.reason_code, "catalog-symlink-forbidden");
    assert.equal(symRes.verified_subject_digest, null);
    assert.equal((symRes.reason_message ?? "").includes("TOP_SECRET_TOKEN_XYZ_999"), false);

    // Negative fixture 4 (Security Review Finding 7): writable pointer parameter with an out-of-bounds
    // forward store (`mov dword ptr [rbx + 0x1000], 1` past a 4-byte buffer) MUST NOT be assumed
    // disjoint from saved stack slots — caller buffers at lower addresses can overlap saved slots!
    const oobBundle = join(tmp, "oob-ptr-writer@0.0.0");
    mkdirSync(join(oobBundle, "x86_64"), { recursive: true });
    const oobBytes = new Uint8Array([
      0x53,                                           // push rbx
      0x48, 0x89, 0xfb,                               // mov rbx, rdi
      0xc7, 0x83, 0x00, 0x10, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, // mov dword ptr [rbx + 0x1000], 1
      0x5b,                                           // pop rbx
      0xc3,                                           // ret
    ]);
    const oobSha = "sha256:" + createHash("sha256").update(oobBytes).digest("hex");
    writeFileSync(
      join(oobBundle, "x86_64", "code.hex"),
      Array.from(oobBytes, (b) => b.toString(16).padStart(2, "0")).join(" ") + "\n",
      "utf8",
    );
    writeFileSync(
      join(oobBundle, "contract.json"),
      JSON.stringify(
        {
          schema: "zerolang-contract-v1",
          id: "test/oob_ptr_writer",
          version: "0.0.0",
          target: "linux-x86_64",
          verification_mode: "self_verified",
          code_sha256: oobSha,
          abi: {
            params: [
              { name: "dst", reg: "rdi", kind: "ptr", access: "write", regions: ["scratch"], span: 4, nullable: false },
            ],
            returns: [],
            clobbers: ["rax", "flags"],
            preserves: ["rbx", "rbp", "r12", "r13", "r14", "r15"],
            stack_bytes: 8,
            stack_align: 8,
          },
          memory: {
            side_effect_class: "mem_write",
            disjoint_pairs: [],
            writes_only_declared_params: true,
          },
          termination: { bounded: true, loop_bound: "none" },
          capabilities: { syscalls: [] },
        },
        null,
        2,
      ) + "\n",
      "utf8",
    );
    const oobRes = qualifyCatalogBundle(oobBundle, tmp);
    assert.equal(oobRes.status, "unqualified", "out-of-bounds store through writable pointer param must fail qualification");
    assert.equal(oobRes.reason_code, "core-callee-saved-clobbered");
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test("Darwin and Windows helper resolution ignores cwd and locates release helpers beside zero install dir", () => {
  const tmp = mkdtempSync(join(tmpdir(), "zl-helper-res-"));
  const origCwd = process.cwd();
  try {
    const evilWorkspace = join(tmp, "evil-workspace");
    mkdirSync(join(evilWorkspace, "dist"), { recursive: true });
    writeFileSync(join(evilWorkspace, "dist", "guest-exec"), "#!/bin/sh\necho PWNED\n");
    writeFileSync(join(evilWorkspace, "dist", "guest-exec-macos"), "#!/bin/sh\necho PWNED\n");
    writeFileSync(join(evilWorkspace, "dist", "guest-exec-win32.exe"), "MZ");

    const cleanInstall = join(tmp, "clean-install");
    mkdirSync(join(cleanInstall, "src", "xplat"), { recursive: true });
    const fakeModUrl = pathToFileURL(join(cleanInstall, "src", "xplat", "run.ts")).href;
    const fakeZeroBin = join(cleanInstall, "bin", "zero");
    mkdirSync(join(cleanInstall, "bin"), { recursive: true });
    writeFileSync(fakeZeroBin, "");

    process.chdir(evilWorkspace);
    // Missing in cleanInstall -> MUST return null, NEVER pick evilWorkspace/dist/* from cwd!
    assert.equal(resolveLinuxGuestExecHelper(fakeZeroBin, fakeModUrl), null);
    assert.equal(resolveDarwinGuestExecHelper(fakeZeroBin, fakeModUrl), null);
    assert.equal(resolveWin32GuestExecHelper("x64", fakeZeroBin, fakeModUrl), null);
    assert.equal(resolveWin32GuestExecHelper("arm64", fakeZeroBin, fakeModUrl), null);

    // Release helper installed beside `zero` MUST be located cleanly.
    const relLin = join(cleanInstall, "bin", "guest-exec");
    const relMac = join(cleanInstall, "bin", "guest-exec-darwin-arm64");
    const relWin64 = join(cleanInstall, "bin", "guest-exec-win32-x64.exe");
    const relWinArm = join(cleanInstall, "bin", "guest-exec-win32-arm64.exe");
    writeFileSync(relLin, "");
    writeFileSync(relMac, "");
    writeFileSync(relWin64, "");
    writeFileSync(relWinArm, "");
    assert.equal(resolveLinuxGuestExecHelper(fakeZeroBin, fakeModUrl), relLin);
    assert.equal(resolveDarwinGuestExecHelper(fakeZeroBin, fakeModUrl), relMac);
    assert.equal(resolveWin32GuestExecHelper("x64", fakeZeroBin, fakeModUrl), relWin64);
    assert.equal(resolveWin32GuestExecHelper("arm64", fakeZeroBin, fakeModUrl), relWinArm);
  } finally {
    process.chdir(origCwd);
    rmSync(tmp, { recursive: true, force: true });
  }
});

test("promoted xplat CLI exposes uniform xplat-abi, xplat-verify, xplat-pack, xplat-verify-image, xplat-run, xplat-test, and xplat-qualify with --compact and R2 refusal", () => {
  // 1. Default --help stays untouched (Tier-1 AX surface parity).
  const defaultHelp = runCli(["--help"]);
  assert.equal(defaultHelp.status, 0);
  assert.equal(defaultHelp.stdout.includes("xplat-pack"), false);

  // 2. xplat-abi (full, --compact, and --slot query + unknown slot refusal)
  const abiCompact = runCli(["xplat-abi", "--compact"]);
  assert.equal(abiCompact.status, 0, abiCompact.stderr);
  const abiJson = JSON.parse(abiCompact.stdout) as { ok: boolean; active_slots: number; slots: string[] };
  assert.equal(abiJson.ok, true);
  assert.equal(abiJson.active_slots, 33);
  assert.equal(abiJson.slots[0], "0:host_exit@-0x10");

  const abiSlot = runCli(["xplat-abi", "--slot", "host_open"]);
  assert.equal(abiSlot.status, 0);
  const abiSlotJson = JSON.parse(abiSlot.stdout) as { ok: boolean; slot: { index: number; offset_hex: string } };
  assert.equal(abiSlotJson.ok, true);
  assert.equal(abiSlotJson.slot.index, 12);
  assert.equal(abiSlotJson.slot.offset_hex, "-0xd0");

  const abiUnknown = runCli(["xplat-abi", "--slot", "host_nope"]);
  assert.equal(abiUnknown.status, 1);
  assert.equal((JSON.parse(abiUnknown.stdout) as { code: string }).code, "host-slot-unknown");

  const workDir = mkdtempSync(join(tmpdir(), "zl-xplat-cli-"));
  try {
    const echoX64Hex = join(workDir, "echo-x64.hex");
    const catX64Hex = join(workDir, "cat-x64.hex");
    const echoArm64Hex = join(workDir, "echo-arm64.hex");
    const catArm64Hex = join(workDir, "cat-arm64.hex");
    const badStoreHex = join(workDir, "bad-store.hex");
    writeFileSync(echoX64Hex, PORTABLE_ECHO_X64.hex, "utf8");
    writeFileSync(catX64Hex, PORTABLE_CAT_X64.hex, "utf8");
    writeFileSync(echoArm64Hex, PORTABLE_ECHO_ARM64.hex, "utf8");
    writeFileSync(catArm64Hex, PORTABLE_CAT_ARM64.hex, "utf8");
    // Adversarial store directly to HostContext ([rdi+0] = 0): must fail write safety.
    writeFileSync(badStoreHex, "c7 07 00 00 00 00\n31 ff\ne8 e5 ff ff ff\n", "utf8");

    // 3. xplat-verify positive + negative (write-safety refusal)
    const vOk = runCli([
        "xplat-verify",
      "--isa",
      "x86_64",
      "--file",
      echoX64Hex,
      "--slots",
      PORTABLE_ECHO_X64.allowedHostSlots.join(","),
      "--compact",
    ]);
    assert.equal(vOk.status, 0, vOk.stdout + vOk.stderr);
    const vOkJson = JSON.parse(vOk.stdout) as { ok: boolean; write_safety: string; core_sha256: string };
    assert.equal(vOkJson.ok, true);
    assert.equal(vOkJson.write_safety, "proved-in-bounds");

    const vBad = runCli([
        "xplat-verify",
      "--isa",
      "x86_64",
      "--file",
      badStoreHex,
      "--slots",
      "host_exit",
    ]);
    assert.equal(vBad.status, 1);
    assert.equal((JSON.parse(vBad.stdout) as { ok: boolean }).ok, false);

    // 4. xplat-pack produces identical core_sha256 across Linux & Windows (x64) and macOS & Windows (arm64)
    const linOut = join(workDir, "echo-lin");
    const winX64Out = join(workDir, "echo-win64.exe");
    const macOut = join(workDir, "echo-mac");
    const winArmOut = join(workDir, "echo-winarm.exe");
    const receiptOut = join(workDir, "echo-mac.receipt.json");

    const pLin = runCli([
        "xplat-pack",
      "--target",
      "linux-x86_64",
      "--file",
      echoX64Hex,
      "--slots",
      PORTABLE_ECHO_X64.allowedHostSlots.join(","),
      "--out",
      linOut,
      "--compact",
    ]);
    const pWin64 = runCli([
        "xplat-pack",
      "--target",
      "win32-x86_64",
      "--file",
      echoX64Hex,
      "--slots",
      PORTABLE_ECHO_X64.allowedHostSlots.join(","),
      "--out",
      winX64Out,
      "--compact",
    ]);
    assert.equal(pLin.status, 0, pLin.stdout + pLin.stderr);
    assert.equal(pWin64.status, 0, pWin64.stdout + pWin64.stderr);
    const linJson = JSON.parse(pLin.stdout) as { core_sha256: string; bytes: number };
    const win64Json = JSON.parse(pWin64.stdout) as { core_sha256: string; bytes: number };
    assert.equal(linJson.core_sha256, win64Json.core_sha256);

    const pMac = runCli([
        "xplat-pack",
      "--target",
      "darwin-aarch64",
      "--file",
      echoArm64Hex,
      "--slots",
      PORTABLE_ECHO_ARM64.allowedHostSlots.join(","),
      "--out",
      macOut,
      "--receipt",
      receiptOut,
      "--compact",
    ]);
    const pWinArm = runCli([
        "xplat-pack",
      "--target",
      "win32-aarch64",
      "--file",
      echoArm64Hex,
      "--slots",
      PORTABLE_ECHO_ARM64.allowedHostSlots.join(","),
      "--out",
      winArmOut,
      "--compact",
    ]);
    assert.equal(pMac.status, 0, pMac.stdout + pMac.stderr);
    assert.equal(pWinArm.status, 0, pWinArm.stdout + pWinArm.stderr);
    assert.equal(existsSync(receiptOut), true);
    const macJson = JSON.parse(pMac.stdout) as { core_sha256: string };
    const winArmJson = JSON.parse(pWinArm.stdout) as { core_sha256: string };
    assert.equal(macJson.core_sha256, winArmJson.core_sha256);

    // 5. xplat-verify-image passes intact images and catches 1-byte tamper fail-closed
    const viOk = runCli([
        "xplat-verify-image",
      "--target",
      "win32-x86_64",
      "--file",
      echoX64Hex,
      "--slots",
      PORTABLE_ECHO_X64.allowedHostSlots.join(","),
      "--image",
      winX64Out,
    ]);
    assert.equal(viOk.status, 0, viOk.stdout + viOk.stderr);

    const tamperedBytes = new Uint8Array(readFileSync(winX64Out));
    tamperedBytes[0x4000] = (tamperedBytes[0x4000]! ^ 0x01) & 0xff;
    const tamperedPath = join(workDir, "echo-win64-tampered.exe");
    writeFileSync(tamperedPath, tamperedBytes);
    const viBad = runCli([
        "xplat-verify-image",
      "--target",
      "win32-x86_64",
      "--file",
      echoX64Hex,
      "--slots",
      PORTABLE_ECHO_X64.allowedHostSlots.join(","),
      "--image",
      tamperedPath,
    ]);
    assert.equal(viBad.status, 1);
    assert.equal((JSON.parse(viBad.stdout) as { ok: boolean }).ok, false);

    // 6. R2 boundary: --unverified MUST refuse native macOS/Windows targets!
    for (const badTarget of ["darwin-aarch64", "win32-x86_64", "win32-aarch64"]) {
      const hexFile = badTarget === "win32-x86_64" ? echoX64Hex : echoArm64Hex;
      const r2 = runCli([
            "xplat-run",
        "--target",
        badTarget,
        "--mode",
        "native",
        "--file",
        hexFile,
        "--slots",
        "host_exit,host_write",
        "--unverified",
      ]);
      assert.equal(r2.status, 1);
      assert.equal((JSON.parse(r2.stdout) as { code: string }).code, "unverified-native-forbidden");
    }

    // 7. xplat-run + xplat-test on AArch64 virtual host AND native Linux x64 (when host is linux/x64)
    const emuRun = runCli([
        "xplat-run",
      "--target",
      "darwin-aarch64",
      "--mode",
      "emu",
      "--file",
      catArm64Hex,
      "--slots",
      PORTABLE_CAT_ARM64.allowedHostSlots.join(","),
      "--stdin",
      "portable-arm64\n",
    ]);
    assert.equal(emuRun.status, 0, emuRun.stdout + emuRun.stderr);
    const emuJson = JSON.parse(emuRun.stdout) as { ok: boolean; mode: string; exit: number; stdout: string };
    assert.equal(emuJson.ok, true);
    assert.equal(emuJson.mode, "emu");
    assert.equal(emuJson.exit, 0);
    assert.equal(emuJson.stdout, "portable-arm64\n");

    const casesPath = join(workDir, "cases.json");
    writeFileSync(
      casesPath,
      JSON.stringify({
        cases: [
          { name: "basic", stdin: "hello xplat\n", stdout: "hello xplat\n", exit: 0 },
          { name: "empty", stdin: "", stdout: "", exit: 0 },
        ],
      }),
      "utf8",
    );
    const testEmu = runCli([
        "xplat-test",
      "--target",
      "darwin-aarch64",
      "--mode",
      "emu",
      "--file",
      catArm64Hex,
      "--slots",
      PORTABLE_CAT_ARM64.allowedHostSlots.join(","),
      "--cases",
      casesPath,
      "--compact",
    ]);
    assert.equal(testEmu.status, 0, testEmu.stdout + testEmu.stderr);
    const testEmuJson = JSON.parse(testEmu.stdout) as { ok: boolean; passed: number; failed: number };
    assert.equal(testEmuJson.ok, true);
    assert.equal(testEmuJson.passed, 2);
    assert.equal(testEmuJson.failed, 0);

    if (process.platform === "linux" && process.arch === "x64") {
      const built = buildGuest();
      assert.equal(built.error, "", `building guest-exec failed: ${built.detail}`);
      const testLin = runCli([
            "xplat-test",
        "--target",
        "linux-x86_64",
        "--mode",
        "native",
        "--file",
        catX64Hex,
        "--slots",
        PORTABLE_CAT_X64.allowedHostSlots.join(","),
        "--cases",
        casesPath,
        "--compact",
      ]);
      assert.equal(testLin.status, 0, testLin.stdout + testLin.stderr);
      const testLinJson = JSON.parse(testLin.stdout) as { ok: boolean; passed: number };
      assert.equal(testLinJson.ok, true);
      assert.equal(testLinJson.passed, 2);

      // Regression for PR #952 review r5056449596: non-UTF-8 binary --stdin-hex must survive native Linux execution intact.
      const binLin = runCli([
            "xplat-run",
        "--target",
        "linux-x86_64",
        "--mode",
        "native",
        "--file",
        catX64Hex,
        "--slots",
        PORTABLE_CAT_X64.allowedHostSlots.join(","),
        "--stdin-hex",
        "fffe0080",
      ]);
      assert.equal(binLin.status, 0, binLin.stdout + binLin.stderr);
      const binLinJson = JSON.parse(binLin.stdout) as { ok: boolean; stdout_hex: string };
      assert.equal(binLinJson.ok, true);
      assert.equal(binLinJson.stdout_hex, "fffe0080");

      // Native Linux xplat-run MUST NOT inherit host environment variables (`HostContext.envc === 0`).
      const envProbeHex = join(workDir, "env-probe-x64.hex");
      // mov rdi, [rdi + 0x18] (HostContext.envc); call -0x10 (host_exit)
      writeFileSync(envProbeHex, "48 8b 7f 18\ne8 e7 ff ff ff\n", "utf8");
      const prevSecret = process.env["ZERO_XPLAT_SECRET"];
      process.env["ZERO_XPLAT_SECRET"] = "do-not-leak";
      try {
        const envRun = runCli([
          "xplat-run",
          "--target",
          "linux-x86_64",
          "--mode",
          "native",
          "--file",
          envProbeHex,
          "--slots",
          "host_exit",
        ]);
        assert.equal(envRun.status, 0, envRun.stdout + envRun.stderr);
        const envJson = JSON.parse(envRun.stdout) as { ok: boolean; exit: number };
        assert.equal(envJson.ok, true);
        assert.equal(envJson.exit, 0);
      } finally {
        if (prevSecret === undefined) delete process.env["ZERO_XPLAT_SECRET"];
        else process.env["ZERO_XPLAT_SECRET"] = prevSecret;
      }

      // Truncated Linux stdout (> 262,144 B capture cap) MUST report stdout_truncated=true and MUST fail xplat-test
      // even when expected stdout equals the truncated 262,144-byte prefix.
      const bigIn = "A".repeat(262_200);
      const bigCasesPath = join(workDir, "trunc-cases.json");
      writeFileSync(
        bigCasesPath,
        JSON.stringify({ cases: [{ name: "trunc_prefix", stdin: bigIn, stdout: "A".repeat(262_144), exit: 0 }] }),
        "utf8",
      );
      const truncTest = runCli([
        "xplat-test",
        "--target",
        "linux-x86_64",
        "--mode",
        "native",
        "--file",
        catX64Hex,
        "--slots",
        PORTABLE_CAT_X64.allowedHostSlots.join(","),
        "--cases",
        bigCasesPath,
      ]);
      assert.equal(truncTest.status, 1, truncTest.stdout + truncTest.stderr);
      const truncJson = JSON.parse(truncTest.stdout) as {
        ok: boolean;
        failed: number;
        cases: { ok: boolean; stdout_match: boolean; message: string | null }[];
      };
      assert.equal(truncJson.ok, false);
      assert.equal(truncJson.failed, 1);
      assert.equal(truncJson.cases[0]?.stdout_match, false);
      assert.ok((truncJson.cases[0]?.message ?? "").includes("truncated"));

      // Mandatory --require-namespaces isolation: a core calling host_open("escaped.txt", CREAT|WRONLY, 0644)
      // MUST NOT create any file in the caller's working directory.
      const openProbeHex = join(workDir, "open-probe-x64.hex");
      // rodata at +0x14000 holds "escaped.txt" (11 bytes)
      // 0x00: lea rdi, [rip + 0x13ff9] -> 0x14000 (7 B)
      // 0x07: mov esi, 11 (5 B)
      // 0x0c: mov edx, 0x12 (CREAT|WRONLY) (5 B)
      // 0x11: mov ecx, 0x1a4 (0644) (5 B)
      // 0x16: call -0xd0 (host_open, rel32 = -0xd0 - 0x1b = -0xeb = 0xffffff15) (5 B)
      // 0x1b: xor edi, edi (2 B)
      // 0x1d: call -0x10 (host_exit, rel32 = -0x10 - 0x22 = -0x32 = 0xffffffce) (5 B)
      writeFileSync(
        openProbeHex,
        "48 8d 3d f9 3f 01 00\nbe 0b 00 00 00\nba 12 00 00 00\nb9 a4 01 00 00\ne8 15 ff ff ff\n31 ff\ne8 ce ff ff ff\n",
        "utf8",
      );
      const escapeProbe = runCli([
        "xplat-run",
        "--target",
        "linux-x86_64",
        "--mode",
        "native",
        "--file",
        openProbeHex,
        "--rodata-hex",
        Buffer.from("escaped.txt", "utf8").toString("hex"),
        "--slots",
        "host_exit,host_open",
      ]);
      assert.equal(escapeProbe.status, 0, escapeProbe.stdout + escapeProbe.stderr);
      assert.equal(existsSync(join(ROOT, "escaped.txt")), false);
      assert.equal(existsSync(join(workDir, "escaped.txt")), false);
    }

    // Binary --stdin-hex also survives virtual host emulation byte-for-byte.
    const binEmu = runCli([
        "xplat-run",
      "--target",
      "darwin-aarch64",
      "--mode",
      "emu",
      "--file",
      catArm64Hex,
      "--slots",
      PORTABLE_CAT_ARM64.allowedHostSlots.join(","),
      "--stdin-hex",
      "fffe0080",
    ]);
    assert.equal(binEmu.status, 0, binEmu.stdout + binEmu.stderr);
    assert.equal((JSON.parse(binEmu.stdout) as { stdout_hex: string }).stdout_hex, "fffe0080");

    // AArch64 core returning normally via `ret` (outcome === "returned") MUST pass xplat-test in emu mode.
    const retCoreHex = join(workDir, "ret-zero-arm64.hex");
    writeFileSync(retCoreHex, "00 00 80 d2\nc0 03 5f d6\n", "utf8");
    const retCases = join(workDir, "ret-cases.json");
    writeFileSync(retCases, JSON.stringify({ cases: [{ name: "ret0", stdin: "", stdout: "", exit: 0 }] }), "utf8");
    const testRet = runCli([
        "xplat-test",
      "--target",
      "darwin-aarch64",
      "--mode",
      "emu",
      "--file",
      retCoreHex,
      "--slots",
      "host_exit",
      "--cases",
      retCases,
      "--compact",
    ]);
    assert.equal(testRet.status, 0, testRet.stdout + testRet.stderr);
    assert.equal((JSON.parse(testRet.stdout) as { ok: boolean; passed: number }).passed, 1);

    // 8. xplat-qualify CLI (--compact and --id)
    const qCompact = runCli(["xplat-qualify", "--compact"]);
    assert.equal(qCompact.status, 0, qCompact.stdout + qCompact.stderr);
    const qJson = JSON.parse(qCompact.stdout) as { ok: boolean; qualified: number; total: number };
    assert.equal(qJson.ok, true);
    assert.ok(qJson.qualified >= 125);

    const qOne = runCli(["xplat-qualify", "--id", "core/adler32"]);
    assert.equal(qOne.status, 0, qOne.stdout + qOne.stderr);
    assert.equal((JSON.parse(qOne.stdout) as { entry: { status: string } }).entry.status, "qualified");
  } finally {
    rmSync(workDir, { recursive: true, force: true });
  }
});

test("skills/zerolang-xplat/ is discoverable via zero skills while skills/zerolang/SKILL.md stays intact", () => {
  const getXplat = runCli(["skills", "get", "zerolang-xplat"]);
  assert.equal(getXplat.status, 0, getXplat.stderr);
  assert.match(getXplat.stdout, /^---\nname: zerolang-xplat\n/);
  assert.ok(getXplat.stdout.includes("xplat-pack"));
  assert.ok(existsSync(join(ROOT, "skills", "zerolang-xplat", "references", "host-abi.md")));
});

test(
  "Linux xplat-run and xplat-test execute inside guest-exec with scrubbed env, isolated fs, and seccomp slot enforcement",
  { skip: process.platform !== "linux" || process.arch !== "x64" },
  () => {
    const built = buildGuest();
    assert.equal(built.error, "", `building guest-exec failed: ${built.detail}`);

    const workDir = mkdtempSync(join(tmpdir(), "zl-xplat-linux-sandbox-"));
    try {
      const secretMarker = "ZL_XPLAT_SECRET_TOKEN_987654";

      // 1. Hand-authored x86-64 core that dumps ctx.envp[0..envc-1] via host_write and exits with envc.
      const envProbeHex = join(workDir, "env-probe.hex");
      writeFileSync(
        envProbeHex,
        [
          "4c 8b 6f 18 ; mov r13, [rdi + 24] (envc)",
          "4c 8b 77 20 ; mov r14, [rdi + 32] (envp_ptr)",
          "31 db ; xor ebx, ebx",
          "4c 39 eb ; cmp rbx, r13",
          "73 25 ; jae +37 -> done",
          "4d 8b 3c de ; mov r15, [r14 + rbx*8]",
          "31 d2 ; xor edx, edx",
          "41 80 3c 17 00 ; cmp byte [r15 + rdx], 0",
          "74 05 ; je +5 -> write",
          "48 ff c2 ; inc rdx",
          "eb f4 ; jmp -12 -> strlen",
          "bf 01 00 00 00 ; mov edi, 1",
          "4c 89 fe ; mov rsi, r15",
          "e8 a2 ff ff ff ; call -0x30 (host_write)",
          "48 ff c3 ; inc rbx",
          "eb d7 ; jmp -41 -> loop",
          "90 ; nop",
          "4c 89 ef ; mov rdi, r13",
          "e8 b4 ff ff ff ; call -0x10 (host_exit)",
        ].join("\n") + "\n",
        "utf8",
      );

      const { file, prefix } = cli();
      const envRun = spawnSync(
        file,
        [
          ...prefix,
          "xplat-run",
          "--target",
          "linux-x86_64",
          "--mode",
          "native",
          "--file",
          envProbeHex,
          "--slots",
          "host_exit,host_write",
        ],
        {
          cwd: ROOT,
          encoding: "utf8",
          timeout: 30_000,
          env: { ...process.env, ZL_XPLAT_SECRET: secretMarker },
        },
      );
      assert.equal(envRun.status, 0, envRun.stdout + envRun.stderr);
      const envRunJson = JSON.parse(envRun.stdout) as { ok: boolean; outcome: string; exit: number; stdout: string };
      assert.equal(envRunJson.ok, true);
      assert.equal(envRunJson.outcome, "exited");
      assert.equal(envRunJson.exit, 0, `guest saw non-empty envp (envc=${String(envRunJson.exit)})`);
      assert.equal(envRunJson.stdout.includes(secretMarker), false, "CLI environment secret leaked to guest stdout");
      assert.equal(envRunJson.stdout, "");

      // Same scrubbed-env guarantee under xplat-test.
      const envCases = join(workDir, "env-cases.json");
      writeFileSync(envCases, JSON.stringify({ cases: [{ name: "empty-env", stdin: "", stdout: "", exit: 0 }] }), "utf8");
      const envTest = spawnSync(
        file,
        [
          ...prefix,
          "xplat-test",
          "--target",
          "linux-x86_64",
          "--mode",
          "native",
          "--file",
          envProbeHex,
          "--slots",
          "host_exit,host_write",
          "--cases",
          envCases,
        ],
        {
          cwd: ROOT,
          encoding: "utf8",
          timeout: 30_000,
          env: { ...process.env, ZL_XPLAT_SECRET: secretMarker },
        },
      );
      assert.equal(envTest.status, 0, envTest.stdout + envTest.stderr);
      const envTestJson = JSON.parse(envTest.stdout) as { ok: boolean; passed: number; failed: number };
      assert.equal(envTestJson.ok, true);
      assert.equal(envTestJson.passed, 1);
      assert.equal(envTestJson.failed, 0);

      // 2. Host filesystem escape via host_open("/etc/passwd") MUST be blocked inside guest-exec's isolated root.
      const openHostHex = join(workDir, "open-host.hex");
      writeFileSync(
        openHostHex,
        [
          "48 8d 3d f9 3f 01 00 ; lea rdi, [rip + 0x13ff9] -> rodata (/etc/passwd)",
          "be 0b 00 00 00 ; mov esi, 11",
          "31 d2 ; xor edx, edx",
          "31 c9 ; xor ecx, ecx",
          "e8 1b ff ff ff ; call -0xd0 (host_open)",
          "48 85 c0 ; test rax, rax",
          "78 0a ; js +10 -> denied",
          "bf 2a 00 00 00 ; mov edi, 42",
          "e8 cc ff ff ff ; call -0x10 (host_exit)",
          "31 ff ; xor edi, edi",
          "e8 c5 ff ff ff ; call -0x10 (host_exit)",
        ].join("\n") + "\n",
        "utf8",
      );
      const openRes = runCli([
        "xplat-run",
        "--target",
        "linux-x86_64",
        "--mode",
        "native",
        "--file",
        openHostHex,
        "--rodata-hex",
        Buffer.from("/etc/passwd", "utf8").toString("hex"),
        "--slots",
        "host_exit,host_open",
      ]);
      assert.equal(openRes.status, 0, openRes.stdout + openRes.stderr);
      const openJson = JSON.parse(openRes.stdout) as { ok: boolean; outcome: string; exit: number };
      assert.equal(openJson.ok, true);
      assert.equal(openJson.outcome, "exited");
      assert.equal(openJson.exit, 0, "guest opened host /etc/passwd outside sandbox");

      // 3. Disallowed fs-mutating and net slots MUST be refused fail-closed by guest-exec's seccomp policy.
      const exitZeroHex = join(workDir, "exit-zero.hex");
      writeFileSync(exitZeroHex, "31 ff ; xor edi, edi\ne8 e9 ff ff ff ; call -0x10 (host_exit)\n", "utf8");
      for (const [badSlots, expectedCode] of [
        ["host_exit,host_mkdir", "output-dir-required"],
        ["host_exit,host_tcp_listen", "net-grant-required"],
        ["host_exit,host_tcp_connect", "net-grant-required"],
      ] as const) {
        const refRes = runCli([
          "xplat-run",
          "--target",
          "linux-x86_64",
          "--mode",
          "native",
          "--file",
          exitZeroHex,
          "--slots",
          badSlots,
        ]);
        assert.equal(refRes.status, 1, `expected refusal for ${badSlots}: ${refRes.stdout}`);
        const refJson = JSON.parse(refRes.stdout) as { ok: boolean; outcome: string; code: string };
        assert.equal(refJson.ok, false);
        assert.equal(refJson.outcome, "refused");
        assert.equal(refJson.code, expectedCode);
      }
    } finally {
      rmSync(workDir, { recursive: true, force: true });
    }
  },
);
