import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";

import { verifyAppPayloadV1ForIsa } from "../src/xplat/app-payload.ts";
import { verifyPinnedAppImage } from "../src/xplat/app-image.ts";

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

    // 1. Unknown target -> exit 2 (usage)
    assert.equal(
      runCli(["xplat-app-pack", "--target", "win32-aarch64", "--file", arcadeArm, "--out", join(dir, "x.pay")]).status,
      2,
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
