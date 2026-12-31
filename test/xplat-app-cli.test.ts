import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";

import { parseJson } from "../src/catalog/json.ts";
import { validateContract } from "../src/catalog/schema.ts";
import { parseHexInput } from "../src/verify/parse-hex.ts";
import { packAppPayloadV1, verifyAppPayloadV1ForIsa } from "../src/xplat/app-payload.ts";
import { verifyPinnedAppImage } from "../src/xplat/app-image.ts";
import { readCatalogContract } from "./harness.ts";

const ROOT = resolve(import.meta.dirname, "..");

function runCli(args: readonly string[]): { status: number | null; stdout: string; stderr: string } {
  const zeroBin = process.env["ZERO_BIN"];
  const r =
    zeroBin !== undefined && zeroBin.length > 0
      ? spawnSync(zeroBin, args, { cwd: ROOT, encoding: "utf8", timeout: 30_000 })
      : spawnSync(process.execPath, [join(ROOT, "src", "cli.ts"), ...args], {
          cwd: ROOT,
          encoding: "utf8",
          timeout: 30_000,
        });
  return { status: r.status, stdout: r.stdout ?? "", stderr: r.stderr ?? "" };
}

test("xplat-app-pack and xplat-app-run answer --help / -h cleanly while keeping default --help untouched", () => {
  const def = runCli(["--help"]);
  assert.equal(def.status, 0);
  assert.equal(def.stdout.includes("xplat-app-pack"), false);
  assert.equal(def.stdout.includes("xplat-app-run"), false);

  for (const cmd of ["xplat-app-pack", "xplat-app-run"]) {
    const h1 = runCli([cmd, "--help"]);
    assert.equal(h1.status, 0, `${cmd} --help failed: ${h1.stderr}`);
    assert.ok(h1.stdout.includes(`Usage: zero ${cmd}`));
    assert.equal(h1.stderr, "");
    const h2 = runCli([cmd, "-h"]);
    assert.equal(h2.status, 0);
    assert.equal(h2.stdout, h1.stdout);
  }
});

test("xplat-app-pack produces verified deterministic ZLAPPV1 payloads and patches + re-derives a compiled Linux ELF template", () => {
  const dir = mkdtempSync(join(tmpdir(), "zl-app-cli-pack-"));
  try {
    const arcadeX64 = join(ROOT, "examples", "app-arcade-v1", "x86_64", "core.hex");
    const arcadeArm = join(ROOT, "examples", "app-arcade-v1", "aarch64", "core.hex");
    const payOut1 = join(dir, "arcade-x64-1.zlapp");
    const payOut2 = join(dir, "arcade-x64-2.zlapp");

    const p1 = runCli([
      "xplat-app-pack",
      "--target",
      "linux-x86_64",
      "--file",
      arcadeX64,
      "--slots",
      "host_exit,host_read,host_write",
      "--ftz-daz",
      "--out",
      payOut1,
    ]);
    assert.equal(p1.status, 0, `payload pack failed: ${p1.stdout} ${p1.stderr}`);
    const j1 = JSON.parse(p1.stdout) as {
      ok: boolean;
      mode: string;
      format: string;
      payload_sha256: string;
      ftz_daz: boolean;
    };
    assert.equal(j1.ok, true);
    assert.equal(j1.mode, "payload");
    assert.equal(j1.format, "zlappv1");
    assert.equal(j1.ftz_daz, true);

    const p2 = runCli([
      "xplat-app-pack",
      "--target",
      "linux-x86_64",
      "--file",
      arcadeX64,
      "--slots",
      "host_write,host_exit,host_read",
      "--ftz-daz",
      "--compact",
      "--out",
      payOut2,
    ]);
    assert.equal(p2.status, 0, p2.stdout);
    const j2 = JSON.parse(p2.stdout) as { ok: boolean; payload_sha256: string };
    assert.equal(j2.payload_sha256, j1.payload_sha256, "ZLAPPV1 payload must be deterministic regardless of slot order");

    const rawPay = new Uint8Array(readFileSync(payOut1));
    const vPay = verifyAppPayloadV1ForIsa(rawPay, "x86_64");
    assert.equal(vPay.ok, true);

    // Also pack darwin-aarch64 payload cleanly on any host OS!
    const armOut = join(dir, "arcade-arm64.zlapp");
    const pArm = runCli([
      "xplat-app-pack",
      "--target",
      "darwin-aarch64",
      "--file",
      arcadeArm,
      "--slots",
      "host_exit,host_read,host_write",
      "--out",
      armOut,
    ]);
    assert.equal(pArm.status, 0, pArm.stdout);
    assert.equal(verifyAppPayloadV1ForIsa(new Uint8Array(readFileSync(armOut)), "aarch64").ok, true);

    // On Linux x86-64 with clang available: compile the real audited Linux template, patch via
    // `xplat-app-pack --template ... --verify-image`, and execute via `xplat-app-run --mode native`
    // comparing bit-for-bit against `xplat-app-run --target darwin-aarch64 --mode headless`!
    if (process.platform === "linux" && process.arch === "x64") {
      const tplPath = join(dir, "app-template-linux");
      const cc = spawnSync(
        "clang",
        ["-std=c11", "-O2", "-Wall", "-Wextra", "-Werror", join(ROOT, "native", "app-template-linux.c"), "-o", tplPath],
        { encoding: "utf8", timeout: 30_000 },
      );
      if (cc.status === 0) {
        const pinnedBin = join(dir, "arcade-linux");
        const pImg = runCli([
          "xplat-app-pack",
          "--target",
          "linux-x86_64",
          "--file",
          arcadeX64,
          "--template",
          tplPath,
          "--slots",
          "host_exit,host_read,host_write",
          "--verify-image",
          "--out",
          pinnedBin,
        ]);
        assert.equal(pImg.status, 0, `pinned ELF pack failed: ${pImg.stdout} ${pImg.stderr}`);
        const jImg = JSON.parse(pImg.stdout) as {
          ok: boolean;
          mode: string;
          format: string;
          template_sha256: string;
          image_sha256: string;
        };
        assert.equal(jImg.ok, true);
        assert.equal(jImg.mode, "pinned-image");
        assert.equal(jImg.format, "elf64");

        // Independent re-derivation check on the written file:
        const tplBytes = new Uint8Array(readFileSync(tplPath));
        const imgBytes = new Uint8Array(readFileSync(pinnedBin));
        const payNoFtzOut = join(dir, "arcade-no-ftz.zlapp");
        assert.equal(
          runCli(["xplat-app-pack", "--target", "linux-x86_64", "--file", arcadeX64, "--out", payNoFtzOut]).status,
          0,
        );
        const reder = verifyPinnedAppImage({
          format: "elf64",
          expectedTemplateSha256: jImg.template_sha256,
          templateBytes: tplBytes,
          payloadBytes: new Uint8Array(readFileSync(payNoFtzOut)),
          imageBytes: imgBytes,
        });
        assert.equal(reder.ok, true, reder.ok ? "" : reder.message);

        // Live native run via `zero xplat-app-run --mode native`:
        const rNative = runCli([
          "xplat-app-run",
          "--target",
          "linux-x86_64",
          "--mode",
          "native",
          "--template",
          tplPath,
          "--file",
          arcadeX64,
          "--stdin-hex",
          "01020002",
        ]);
        assert.equal(rNative.status, 0, `native run failed: ${rNative.stdout} ${rNative.stderr}`);
        const jNative = JSON.parse(rNative.stdout) as { ok: boolean; mode: string; exit: number; stdout_hex: string };
        assert.equal(jNative.ok, true);
        assert.equal(jNative.mode, "native");
        assert.equal(jNative.exit, 0);
        assert.equal(jNative.stdout_hex, "140000000c0000000f00000000000000");

        // Cross-ISA headless Replay v2 run on AArch64 MUST match native Linux x86-64 bit-for-bit!
        const rHeadless = runCli([
          "xplat-app-run",
          "--target",
          "darwin-aarch64",
          "--mode",
          "headless",
          "--file",
          arcadeArm,
          "--stdin-hex",
          "01020002",
        ]);
        assert.equal(rHeadless.status, 0, `headless run failed: ${rHeadless.stdout} ${rHeadless.stderr}`);
        const jHeadless = JSON.parse(rHeadless.stdout) as {
          ok: boolean;
          mode: string;
          exit: number;
          stdout_hex: string;
          transcript_sha256: string;
        };
        assert.equal(jHeadless.ok, true);
        assert.equal(jHeadless.mode, "headless");
        assert.equal(jHeadless.exit, 0);
        assert.equal(jHeadless.stdout_hex, jNative.stdout_hex, "native Linux x86-64 and headless AArch64 must match bit-for-bit");
        assert.match(jHeadless.transcript_sha256, /^sha256:[0-9a-f]{64}$/);
      }
    }
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("xplat-app-pack and xplat-app-run fail closed on symlinks, bad slots/targets/sub-ops, raw syscalls, missing template, and --stdin --help", () => {
  const dir = mkdtempSync(join(tmpdir(), "zl-app-cli-neg-"));
  try {
    const arcadeArm = join(ROOT, "examples", "app-arcade-v1", "aarch64", "core.hex");
    const arcadeX64 = join(ROOT, "examples", "app-arcade-v1", "x86_64", "core.hex");

    // 1. Unknown target -> exit 2 (usage); win32-aarch64 is now a supported target -> exit 0
    assert.equal(
      runCli(["xplat-app-pack", "--target", "bogus-target", "--file", arcadeArm, "--out", join(dir, "x.pay")]).status,
      2,
    );
    assert.equal(
      runCli(["xplat-app-pack", "--target", "win32-aarch64", "--file", arcadeArm, "--out", join(dir, "win-arm.pay")]).status,
      0,
    );
    assert.equal(runCli(["xplat-app-run", "--target", "bogus", "--file", arcadeArm]).status, 2);

    // 2. Invalid --sub-ops mask -> exit 2 (usage)
    assert.equal(
      runCli(["xplat-app-pack", "--target", "darwin-aarch64", "--file", arcadeArm, "--sub-ops", "0x10", "--out", join(dir, "x.pay")]).status,
      2,
    );

    // 3. Unknown / reserved host slot -> exit 1 (refusal)
    const badSlot = runCli([
      "xplat-app-pack",
      "--target",
      "darwin-aarch64",
      "--file",
      arcadeArm,
      "--slots",
      "host_exit,host_bogus_slot",
      "--out",
      join(dir, "badslot.pay"),
    ]);
    assert.equal(badSlot.status, 1);
    assert.equal((JSON.parse(badSlot.stdout) as { ok: boolean }).ok, false);

    // 4. Raw syscall core MUST be refused fail-closed before packing or running!
    const badCore = join(dir, "syscall.hex");
    writeFileSync(badCore, "0f 05 c3\n", "utf8"); // syscall; ret
    const rBadCore = runCli([
      "xplat-app-pack",
      "--target",
      "linux-x86_64",
      "--file",
      badCore,
      "--out",
      join(dir, "syscall.pay"),
    ]);
    assert.equal(rBadCore.status, 1);
    assert.equal((JSON.parse(rBadCore.stdout) as { ok: boolean }).ok, false);

    // 5. Symlink output path and symlink template/core path MUST be refused (`symlink-refused`)!
    const realTarget = join(dir, "real.bin");
    writeFileSync(realTarget, "x", "utf8");
    const symOut = join(dir, "sym-out.pay");
    symlinkSync(realTarget, symOut);
    const rSymOut = runCli([
      "xplat-app-pack",
      "--target",
      "darwin-aarch64",
      "--file",
      arcadeArm,
      "--out",
      symOut,
    ]);
    assert.equal(rSymOut.status, 1);
    assert.equal((JSON.parse(rSymOut.stdout) as { code: string }).code, "symlink-refused");

    const symCore = join(dir, "sym-core.hex");
    symlinkSync(arcadeArm, symCore);
    const rSymCore = runCli([
      "xplat-app-pack",
      "--target",
      "darwin-aarch64",
      "--file",
      symCore,
      "--out",
      join(dir, "ok.pay"),
    ]);
    assert.equal(rSymCore.status, 1);
    assert.equal((JSON.parse(rSymCore.stdout) as { code: string }).code, "symlink-refused");

    // 6. Native mode without --template MUST fail closed (`template-required`)!
    const rNoTpl = runCli([
      "xplat-app-run",
      "--target",
      "linux-x86_64",
      "--mode",
      "native",
      "--file",
      arcadeX64,
    ]);
    assert.equal(rNoTpl.status, 1);
    const jNoTpl = JSON.parse(rNoTpl.stdout) as { ok: boolean; code: string };
    assert.equal(jNoTpl.ok, false);
    assert.ok(jNoTpl.code === "template-required" || jNoTpl.code === "host-target-mismatch");

    // 7. Headless mode on x86_64 MUST fail closed (`headless-requires-aarch64`)!
    const rBadHeadless = runCli([
      "xplat-app-run",
      "--target",
      "linux-x86_64",
      "--mode",
      "headless",
      "--file",
      arcadeX64,
    ]);
    assert.equal(rBadHeadless.status, 1);
    assert.equal((JSON.parse(rBadHeadless.stdout) as { code: string }).code, "headless-requires-aarch64");

    // 8. `--stdin --help` passes `"--help"` as stdin data, NEVER prints CLI help!
    const rHelpVal = runCli([
      "xplat-app-run",
      "--target",
      "darwin-aarch64",
      "--mode",
      "headless",
      "--file",
      arcadeArm,
      "--stdin",
      "--help",
    ]);
    assert.equal(rHelpVal.status, 0, rHelpVal.stdout);
    const jHelpVal = JSON.parse(rHelpVal.stdout) as { ok: boolean; mode: string };
    assert.equal(jHelpVal.ok, true);
    assert.equal(jHelpVal.mode, "headless");

    // 9. Regression (PR #1325 discussion_r5070265808):
    // Headless guest calling host_exit(7) MUST return `ok: false`, CLI status 1, `outcome: "exited"`, `exit: 7`,
    // matching native execution semantics!
    //   00: mov x0, #7       ; d28000e0
    //   04: bl slotOffset(0) ; 97fffffb (host_exit at slot 0 = -16)
    const exit7Arm = join(dir, "exit7-arm64.hex");
    writeFileSync(exit7Arm, "e0 00 80 d2 fb ff ff 97\n", "utf8");
    const rExit7 = runCli([
      "xplat-app-run",
      "--target",
      "darwin-aarch64",
      "--mode",
      "headless",
      "--slots",
      "host_exit",
      "--file",
      exit7Arm,
    ]);
    assert.equal(rExit7.status, 1, `nonzero headless host_exit(7) must return CLI exit 1: ${rExit7.stdout}`);
    const jExit7 = JSON.parse(rExit7.stdout) as { ok: boolean; outcome: string; exit: number };
    assert.equal(jExit7.ok, false);
    assert.equal(jExit7.outcome, "exited");
    assert.equal(jExit7.exit, 7);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("xplat-app-verify-image, --strict-reads, --receipt (4-class byte accounting), and xplat-app-run --image work and fail closed", () => {
  const dir = mkdtempSync(join(tmpdir(), "zl-app-verify-cli-"));
  try {
    // 1. Help output for `xplat-app-verify-image`
    const rHelp = runCli(["xplat-app-verify-image", "--help"]);
    assert.equal(rHelp.status, 0);
    assert.match(rHelp.stdout, /xplat-app-verify-image/);
    assert.match(rHelp.stdout, /--expected-template-sha256/);

    // 2. Uninitialized stack read core (AArch64): passes non-strict pack, MUST fail closed with --strict-reads
    //    00: sub sp, sp, #16    ; ff 43 00 d1
    //    04: ldr x0, [sp]       ; e0 03 40 f9  (UNINITIALIZED stack read!)
    //    08: add sp, sp, #16    ; ff 43 00 91
    //    0c: bl -0x1c (slot 0)  ; f9 ff ff 97  (slot 0 = -16 = -0x10; -0x10 - 0x0c = -0x1c = -7 insns = 0x97fffff9)
    const uninitArm = join(dir, "uninit-arm64.hex");
    writeFileSync(uninitArm, "ff 43 00 d1 e0 03 40 f9 ff 43 00 91 f9 ff ff 97\n", "utf8");

    const payNoStrict = join(dir, "uninit-nostrict.pay");
    const recNoStrict = join(dir, "uninit-nostrict.receipt.json");
    const rPackNoStrict = runCli([
      "xplat-app-pack",
      "--target",
      "darwin-aarch64",
      "--slots",
      "host_exit",
      "--file",
      uninitArm,
      "--out",
      payNoStrict,
      "--receipt",
      recNoStrict,
    ]);
    assert.equal(rPackNoStrict.status, 0, `non-strict pack should accept: ${rPackNoStrict.stdout}`);
    const jNoStrict = JSON.parse(rPackNoStrict.stdout) as {
      ok: boolean;
      strict_reads: boolean;
      authored_core_bytes: number;
      catalog_bytes: number;
      host_template_bytes: number;
      shader_bytes: number;
      total_image_bytes: number;
      receipt: string;
    };
    assert.equal(jNoStrict.ok, true);
    assert.equal(jNoStrict.strict_reads, false);
    assert.equal(jNoStrict.authored_core_bytes, 16);
    assert.equal(jNoStrict.catalog_bytes, 0);
    assert.equal(jNoStrict.host_template_bytes, 0);
    assert.equal(jNoStrict.shader_bytes, 0);
    assert.equal(jNoStrict.receipt, recNoStrict);
    const recObj = JSON.parse(readFileSync(recNoStrict, "utf8")) as {
      schema: string;
      profile: string;
      strict_reads: boolean;
      authored_core_bytes: number;
      catalog_bytes: number;
      host_template_bytes: number;
      shader_bytes: number;
      total_image_bytes: number;
    };
    assert.equal(recObj.schema, "zerolang-app-receipt-v1");
    assert.equal(recObj.profile, "app-v1");
    assert.equal(recObj.strict_reads, false);
    assert.equal(recObj.authored_core_bytes, 16);
    assert.equal(recObj.catalog_bytes, 0);
    assert.equal(recObj.host_template_bytes, 0);
    assert.equal(recObj.shader_bytes, 0);
    assert.equal(recObj.total_image_bytes, jNoStrict.total_image_bytes);

    // Same uninitialized-read core MUST fail closed under `--strict-reads` in both pack and headless run!
    const rPackStrictFail = runCli([
      "xplat-app-pack",
      "--target",
      "darwin-aarch64",
      "--slots",
      "host_exit",
      "--strict-reads",
      "--file",
      uninitArm,
      "--out",
      join(dir, "uninit-strict.pay"),
    ]);
    assert.equal(rPackStrictFail.status, 1, `strict-reads pack must reject uninit stack read: ${rPackStrictFail.stdout}`);
    const rRunStrictFail = runCli([
      "xplat-app-run",
      "--target",
      "darwin-aarch64",
      "--mode",
      "headless",
      "--slots",
      "host_exit",
      "--strict-reads",
      "--file",
      uninitArm,
    ]);
    assert.equal(rRunStrictFail.status, 1, `strict-reads headless run must reject uninit stack read: ${rRunStrictFail.stdout}`);

    // Clean core (`examples/app-arcade-v1`) passes `--strict-reads` in headless mode!
    const arcadeArm = join(ROOT, "examples", "app-arcade-v1", "aarch64", "core.hex");
    const rArcadeStrict = runCli([
      "xplat-app-run",
      "--target",
      "darwin-aarch64",
      "--mode",
      "headless",
      "--strict-reads",
      "--file",
      arcadeArm,
      "--stdin-hex",
      "01020002",
    ]);
    assert.equal(rArcadeStrict.status, 0, `arcade strict-reads failed: ${rArcadeStrict.stdout}`);
    const jArcadeStrict = JSON.parse(rArcadeStrict.stdout) as { ok: boolean; strict_reads: boolean; stdout_hex: string };
    assert.equal(jArcadeStrict.ok, true);
    assert.equal(jArcadeStrict.strict_reads, true);
    assert.equal(jArcadeStrict.stdout_hex, "140000000c0000000f00000000000000");

    // --receipt equal to --out -> exit 2 (usage); --image in headless mode -> exit 2 (usage)
    assert.equal(
      runCli([
        "xplat-app-pack",
        "--target",
        "darwin-aarch64",
        "--file",
        arcadeArm,
        "--out",
        join(dir, "same.pay"),
        "--receipt",
        join(dir, "same.pay"),
      ]).status,
      2,
    );
    assert.equal(
      runCli([
        "xplat-app-run",
        "--target",
        "darwin-aarch64",
        "--mode",
        "headless",
        "--file",
        arcadeArm,
        "--image",
        join(dir, "fake.bin"),
      ]).status,
      2,
    );

    // 3. Real compiled Linux x86-64 ELF64 template: test `xplat-app-verify-image`, `--receipt`, and `xplat-app-run --image`
    if (process.platform === "linux" && process.arch === "x64") {
      const cc = spawnSync("cc", ["--version"], { encoding: "utf8" });
      if (cc.status === 0) {
        const tplPath = join(dir, "app-template-linux");
        const compile = spawnSync(
          "cc",
          ["-O2", "-Wall", "-Wextra", join(ROOT, "native", "app-template-linux.c"), "-o", tplPath, "-lpthread"],
          { encoding: "utf8" },
        );
        assert.equal(compile.status, 0, `compile failed: ${compile.stderr}`);

        const arcadeX64 = join(ROOT, "examples", "app-arcade-v1", "x86_64", "core.hex");
        const imgOut = join(dir, "arcade-strict-linux");
        const imgRec = join(dir, "arcade-strict-linux.receipt.json");
        const rPackImg = runCli([
          "xplat-app-pack",
          "--target",
          "linux-x86_64",
          "--file",
          arcadeX64,
          "--template",
          tplPath,
          "--out",
          imgOut,
          "--receipt",
          imgRec,
          "--strict-reads",
          "--verify-image",
        ]);
        assert.equal(rPackImg.status, 0, `strict template pack failed: ${rPackImg.stdout}`);
        const jPackImg = JSON.parse(rPackImg.stdout) as {
          ok: boolean;
          strict_reads: boolean;
          authored_core_bytes: number;
          catalog_bytes: number;
          host_template_bytes: number;
          shader_bytes: number;
          total_image_bytes: number;
          template_sha256: string;
          image_sha256: string;
        };
        assert.equal(jPackImg.ok, true);
        assert.equal(jPackImg.strict_reads, true);
        assert.ok(jPackImg.authored_core_bytes > 0);
        assert.equal(jPackImg.catalog_bytes, 0);
        assert.equal(jPackImg.host_template_bytes, readFileSync(tplPath).length);
        assert.equal(jPackImg.shader_bytes, 0);
        assert.equal(jPackImg.total_image_bytes, readFileSync(imgOut).length);

        // `zero xplat-app-verify-image` with pinned template SHA-256 + --strict-reads -> exit 0!
        const rVerOk = runCli([
          "xplat-app-verify-image",
          "--target",
          "linux-x86_64",
          "--file",
          arcadeX64,
          "--template",
          tplPath,
          "--image",
          imgOut,
          "--expected-template-sha256",
          jPackImg.template_sha256,
          "--strict-reads",
        ]);
        assert.equal(rVerOk.status, 0, `xplat-app-verify-image failed: ${rVerOk.stdout}`);
        const jVerOk = JSON.parse(rVerOk.stdout) as {
          ok: boolean;
          verified: boolean;
          strict_reads: boolean;
          image_sha256: string;
        };
        assert.equal(jVerOk.ok, true);
        assert.equal(jVerOk.verified, true);
        assert.equal(jVerOk.strict_reads, true);
        assert.equal(jVerOk.image_sha256, jPackImg.image_sha256);

        // Malformed `--expected-template-sha256` -> exit 2 (usage)
        assert.equal(
          runCli([
            "xplat-app-verify-image",
            "--target",
            "linux-x86_64",
            "--file",
            arcadeX64,
            "--template",
            tplPath,
            "--image",
            imgOut,
            "--expected-template-sha256",
            "not-a-sha256",
          ]).status,
          2,
        );

        // Mismatched `--expected-template-sha256` -> exit 1 (`app-template-digest-mismatch`)
        const rPinBad = runCli([
          "xplat-app-verify-image",
          "--target",
          "linux-x86_64",
          "--file",
          arcadeX64,
          "--template",
          tplPath,
          "--image",
          imgOut,
          "--expected-template-sha256",
          "sha256:" + "0".repeat(64),
        ]);
        assert.equal(rPinBad.status, 1);
        assert.equal((JSON.parse(rPinBad.stdout) as { code: string }).code, "app-template-digest-mismatch");

        // 1-byte tampered image -> MUST fail closed in BOTH `xplat-app-verify-image` AND `xplat-app-run --image`!
        const tamperedImg = join(dir, "arcade-tampered-linux");
        const imgBytes = new Uint8Array(readFileSync(imgOut));
        imgBytes[imgBytes.length - 1] = (imgBytes[imgBytes.length - 1]! ^ 0x01) & 0xff;
        writeFileSync(tamperedImg, imgBytes);

        const rVerTamper = runCli([
          "xplat-app-verify-image",
          "--target",
          "linux-x86_64",
          "--file",
          arcadeX64,
          "--template",
          tplPath,
          "--image",
          tamperedImg,
        ]);
        assert.equal(rVerTamper.status, 1, `tampered image must fail verify: ${rVerTamper.stdout}`);
        assert.equal((JSON.parse(rVerTamper.stdout) as { code: string }).code, "app-image-rederive-mismatch");

        // `xplat-app-run --image <authentic>` succeeds natively and sets `verified_prebuilt_image: true`
        const rRunPrebuilt = runCli([
          "xplat-app-run",
          "--target",
          "linux-x86_64",
          "--mode",
          "native",
          "--template",
          tplPath,
          "--image",
          imgOut,
          "--file",
          arcadeX64,
          "--strict-reads",
          "--stdin-hex",
          "01020002",
        ]);
        assert.equal(rRunPrebuilt.status, 0, `prebuilt native run failed: ${rRunPrebuilt.stdout}`);
        const jRunPrebuilt = JSON.parse(rRunPrebuilt.stdout) as {
          ok: boolean;
          strict_reads: boolean;
          verified_prebuilt_image: boolean;
          stdout_hex: string;
        };
        assert.equal(jRunPrebuilt.ok, true);
        assert.equal(jRunPrebuilt.strict_reads, true);
        assert.equal(jRunPrebuilt.verified_prebuilt_image, true);
        assert.equal(jRunPrebuilt.stdout_hex, "140000000c0000000f00000000000000");

        // `xplat-app-run --image <tampered>` MUST refuse before launching!
        const rRunTamper = runCli([
          "xplat-app-run",
          "--target",
          "linux-x86_64",
          "--mode",
          "native",
          "--template",
          tplPath,
          "--image",
          tamperedImg,
          "--file",
          arcadeX64,
          "--stdin-hex",
          "01020002",
        ]);
        assert.equal(rRunTamper.status, 1, `tampered --image must be refused before launch: ${rRunTamper.stdout}`);
        assert.equal((JSON.parse(rRunTamper.stdout) as { code: string }).code, "app-image-rederive-mismatch");
      }
    }

    // 4. Programmatic composed `packAppPayloadV1` + `verifyAppPayloadV1ForIsa` with real `core/memcpy@0.0.0`
    const memcpyDir = join(ROOT, "catalog", "core", "memcpy@0.0.0", "x86_64");
    const memcpyRaw = parseJson(JSON.stringify(readCatalogContract(memcpyDir)));
    assert.equal(memcpyRaw.ok, true);
    const memcpyContractRes = memcpyRaw.ok ? validateContract(memcpyRaw.value) : null;
    assert.ok(memcpyContractRes !== null && memcpyContractRes.ok);
    const memcpyHexRes = parseHexInput(readFileSync(join(memcpyDir, "code.hex"), "utf8"));
    assert.equal(memcpyHexRes.ok, true);
    if (memcpyContractRes !== null && memcpyContractRes.ok && memcpyHexRes.ok) {
      // Caller (35 bytes at 0x00..0x23): loads scratch from [rdi+40], initializes 4 bytes, calls placed
      // `core/memcpy` at 0x23, then exits 0 via slot 0 (-0x10).
      //   00: 4c 8b 67 28        ; mov r12, [rdi + 40] (scratch base)
      //   04: 41 c7 04 24 78 56 34 12 ; mov dword [r12], 0x12345678
      //   0c: 49 8d 7c 24 08     ; lea rdi, [r12 + 8]
      //   11: 4c 89 e6           ; mov rsi, r12
      //   14: ba 04 00 00 00     ; mov edx, 4
      //   19: e8 07 00 00 00     ; call 0x25 (next rip = 0x1e, target = 0x25 -> rel32 = +7)
      //   1e: 31 ff              ; xor edi, edi
      //   20: e8 cb ff ff ff     ; call -0x10 (next rip = 0x25, target = -0x10 -> rel32 = -0x35 = cb ff ff ff)
      const callerBytes = [
        0x4c, 0x8b, 0x67, 0x28,
        0x41, 0xc7, 0x04, 0x24, 0x78, 0x56, 0x34, 0x12,
        0x49, 0x8d, 0x7c, 0x24, 0x08,
        0x4c, 0x89, 0xe6,
        0xba, 0x04, 0x00, 0x00, 0x00,
        0xe8, 0x07, 0x00, 0x00, 0x00,
        0x31, 0xff,
        0xe8, 0xcb, 0xff, 0xff, 0xff,
      ];
      const composedBytes = [...callerBytes, ...memcpyHexRes.bytes];
      const placements = [
        {
          rangeStart: callerBytes.length,
          rangeEnd: composedBytes.length,
          entryOffset: callerBytes.length,
          contract: memcpyContractRes.value,
        },
      ];
      const compPack = packAppPayloadV1({
        isa: "x86_64",
        coreBytes: composedBytes,
        allowedSlotIndices: [0],
        strictReadSafety: true,
        placements,
      });
      assert.equal(compPack.ok, true, compPack.ok ? "" : `composed packAppPayloadV1 failed: ${compPack.message}`);
      if (compPack.ok) {
        assert.equal(compPack.authoredCoreBytes, callerBytes.length);
        assert.equal(compPack.catalogBytes, memcpyHexRes.bytes.length);
        assert.equal(compPack.shaderBytes, 0);
        assert.equal(compPack.strictReads, true);

        const compVer = verifyAppPayloadV1ForIsa(compPack.payload, "x86_64", {
          strictReadSafety: true,
          placements,
        });
        assert.equal(compVer.ok, true, compVer.ok ? "" : compVer.message);
      }
    }

    // 5. Regression (PR #1359 pullrequestreview-6530569742):
    // Under `app-v1` + `--strict-reads`, reading valid `HostAppInfo` fields at `HostContext + [64..128)`
    // (`ldr w1, [x0, #64]` and `ldr w2, [x0, #124]`) MUST succeed, while reading past `HostAppInfo`
    // at `HostContext + 128` (`ldr w1, [x0, #128]`) MUST still fail closed!
    //   00: ldr w1, [x0, #64]  ; 01 40 40 b9 (imm12=16 -> 16*4=64)
    //   04: ldr w2, [x0, #124] ; 02 7c 40 b9 (imm12=31 -> 31*4=124)
    //   08: mov x0, #0         ; 00 00 80 d2
    //   0c: bl -0x1c (slot 0)  ; f9 ff ff 97
    const appInfoReadOk = join(dir, "appinfo-read-ok-arm64.hex");
    writeFileSync(appInfoReadOk, "01 40 40 b9 02 7c 40 b9 00 00 80 d2 f9 ff ff 97\n", "utf8");
    const rAppInfoOk = runCli([
      "xplat-app-pack",
      "--target",
      "darwin-aarch64",
      "--slots",
      "host_exit",
      "--strict-reads",
      "--file",
      appInfoReadOk,
      "--out",
      join(dir, "appinfo-ok.pay"),
    ]);
    assert.equal(rAppInfoOk.status, 0, `valid HostAppInfo [64..128) read must pass --strict-reads: ${rAppInfoOk.stdout}`);

    //   00: ldr w1, [x0, #128] ; 01 80 40 b9 (imm12=32 -> 32*4=128, OUT OF BOUNDS!)
    //   04: mov x0, #0         ; 00 00 80 d2
    //   08: bl -0x18 (slot 0)  ; fa ff ff 97
    const appInfoReadOob = join(dir, "appinfo-read-oob-arm64.hex");
    writeFileSync(appInfoReadOob, "01 80 40 b9 00 00 80 d2 fa ff ff 97\n", "utf8");
    const rAppInfoOob = runCli([
      "xplat-app-pack",
      "--target",
      "darwin-aarch64",
      "--slots",
      "host_exit",
      "--strict-reads",
      "--file",
      appInfoReadOob,
      "--out",
      join(dir, "appinfo-oob.pay"),
    ]);
    assert.equal(rAppInfoOob.status, 1, `out-of-bounds HostContext+128 read must fail --strict-reads: ${rAppInfoOob.stdout}`);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
