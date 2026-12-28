import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";

import {
  APP_TEMPLATE_MANIFEST_FILENAME,
  APP_TEMPLATE_MANIFEST_SCHEMA,
  buildAppTemplate,
  detectHostTemplateTarget,
  planAppTemplateBuild,
  runBuildAppTemplates,
  type AppTemplateManifestV1,
} from "../scripts/build-app-templates.ts";

const ROOT = resolve(import.meta.dirname, "..");

function runZero(
  args: readonly string[],
  cwd: string = ROOT,
): { readonly status: number; readonly stdout: string; readonly stderr: string } {
  const zeroBin = process.env["ZERO_BIN"];
  const res =
    zeroBin !== undefined && zeroBin.length > 0
      ? spawnSync(resolve(ROOT, zeroBin), args, { cwd, encoding: "utf8" })
      : spawnSync(process.execPath, [join(ROOT, "src/cli.ts"), ...args], { cwd, encoding: "utf8" });
  return { status: res.status ?? -1, stdout: res.stdout ?? "", stderr: res.stderr ?? "" };
}

test("planAppTemplateBuild emits deterministic -Werror build plans for all 3 OS targets and rejects bad CLI args", () => {
  const linux = planAppTemplateBuild("linux-x86_64", { root: ROOT, outPath: "/tmp/t-linux" });
  assert.equal(linux.command, "clang");
  assert.ok(linux.args.includes("-Werror"));
  assert.ok(linux.args.includes("-Wl,--build-id=none"));

  const win = planAppTemplateBuild("win32-x86_64", { root: ROOT, outPath: "/tmp/t-win.exe" });
  assert.equal(win.command, "gcc");
  assert.ok(win.args.includes("-Werror"));
  assert.ok(win.args.includes("-Wl,--no-insert-timestamp"));

  const mac = planAppTemplateBuild("darwin-aarch64", {
    root: ROOT,
    outPath: "/tmp/t-mac",
    macosPayloadFile: "/tmp/e.pay",
    macosPinFile: "/tmp/e.pin",
  });
  assert.equal(mac.command, "clang");
  assert.ok(mac.args.includes("-Werror"));
  assert.ok(mac.args.includes("-Wl,-no_uuid"));
  assert.ok(mac.args.includes("-fobjc-arc"));

  assert.equal(detectHostTemplateTarget("linux", "x64"), "linux-x86_64");
  assert.equal(detectHostTemplateTarget("darwin", "arm64"), "darwin-aarch64");
  assert.equal(detectHostTemplateTarget("win32", "x64"), "win32-x86_64");
  assert.equal(detectHostTemplateTarget("freebsd", "x64"), null);

  const errs: string[] = [];
  const rcBad = runBuildAppTemplates(["--target", "solaris-sparc"], {
    stdout: () => {},
    stderr: (l) => errs.push(l),
  });
  assert.equal(rcBad, 2);
  assert.ok(errs.some((l) => l.includes("unsupported target")));
});

test("build-app-templates --verify-repro produces bit-for-bit reproducible Linux template + manifest, wired end-to-end into --bundled-template CLI", () => {
  if (process.platform !== "linux" || process.arch !== "x64") return;
  const cc = spawnSync("clang", ["--version"], { encoding: "utf8" });
  if (cc.status !== 0) return;

  const tmp = mkdtempSync(join(tmpdir(), "zl-app-tpl-builder-"));
  try {
    const tplDir = join(tmp, "templates");
    const built = buildAppTemplate("linux-x86_64", {
      root: ROOT,
      outDir: tplDir,
      verifyRepro: true,
    });
    assert.equal(built.ok, true, built.ok ? "" : built.message);
    if (!built.ok) return;
    assert.equal(built.reproVerified, true);
    assert.equal(built.entry.target, "linux-x86_64");
    assert.equal(built.entry.format, "elf64");
    assert.match(built.entry.sha256, /^sha256:[0-9a-f]{64}$/);

    // Verify manifest JSON schema and entry pin
    const manifest = JSON.parse(readFileSync(join(tplDir, APP_TEMPLATE_MANIFEST_FILENAME), "utf8")) as AppTemplateManifestV1;
    assert.equal(manifest.schema, APP_TEMPLATE_MANIFEST_SCHEMA);
    assert.equal(manifest.entries.length, 1);
    assert.equal(manifest.entries[0]!.sha256, built.entry.sha256);

    // Pack, verify-image, and run natively using --bundled-template --template-dir --expected-template-sha256!
    const coreHex = join(ROOT, "examples/app-arcade-v1/x86_64/core.hex");
    const outImg = join(tmp, "arcade-bundled");
    const packRes = runZero([
      "xplat-app-pack",
      "--target",
      "linux-x86_64",
      "--file",
      coreHex,
      "--bundled-template",
      "--template-dir",
      tplDir,
      "--expected-template-sha256",
      built.entry.sha256,
      "--slots",
      "host_exit,host_read,host_write",
      "--verify-image",
      "--out",
      outImg,
      "--compact",
    ]);
    assert.equal(packRes.status, 0, `pack --bundled-template failed: ${packRes.stdout} ${packRes.stderr}`);
    const packJson = JSON.parse(packRes.stdout.trim()) as { ok: boolean; template_sha256: string };
    assert.equal(packJson.ok, true);
    assert.equal(packJson.template_sha256, built.entry.sha256);

    const verRes = runZero([
      "xplat-app-verify-image",
      "--target",
      "linux-x86_64",
      "--file",
      coreHex,
      "--bundled-template",
      "--template-dir",
      tplDir,
      "--expected-template-sha256",
      built.entry.sha256,
      "--image",
      outImg,
      "--slots",
      "host_exit,host_read,host_write",
      "--compact",
    ]);
    assert.equal(verRes.status, 0, `verify-image --bundled-template failed: ${verRes.stdout} ${verRes.stderr}`);

    const runRes = runZero([
      "xplat-app-run",
      "--target",
      "linux-x86_64",
      "--mode",
      "native",
      "--file",
      coreHex,
      "--bundled-template",
      "--template-dir",
      tplDir,
      "--expected-template-sha256",
      built.entry.sha256,
      "--image",
      outImg,
      "--slots",
      "host_exit,host_read,host_write",
      "--stdin-hex",
      "01030201",
      "--compact",
    ]);
    assert.equal(runRes.status, 0, `run --bundled-template failed: ${runRes.stdout} ${runRes.stderr}`);
    const runJson = JSON.parse(runRes.stdout.trim()) as { ok: boolean; exit: number; stdout_hex: string };
    assert.equal(runJson.ok, true);
    assert.equal(runJson.exit, 0);
    assert.equal(runJson.stdout_hex, "140000000c0000000d00000000000000");

    // Negative 1: wrong --expected-template-sha256 MUST fail closed (`app-template-digest-mismatch`)!
    const badPin = runZero([
      "xplat-app-pack",
      "--target",
      "linux-x86_64",
      "--file",
      coreHex,
      "--bundled-template",
      "--template-dir",
      tplDir,
      "--expected-template-sha256",
      "sha256:" + "0".repeat(64),
      "--slots",
      "host_exit,host_read,host_write",
      "--out",
      join(tmp, "should-fail"),
      "--compact",
    ]);
    assert.equal(badPin.status, 1);
    assert.equal((JSON.parse(badPin.stdout.trim()) as { code: string }).code, "app-template-digest-mismatch");

    // Negative 2: tampered manifest SHA-256 MUST fail closed (`app-template-manifest-mismatch`)
    // even when `--expected-template-sha256` matches the template!
    const tamperedDir = join(tmp, "tampered-manifest");
    const built2 = buildAppTemplate("linux-x86_64", { root: ROOT, outDir: tamperedDir });
    assert.equal(built2.ok, true);
    if (!built2.ok) return;
    const mPath = join(tamperedDir, APP_TEMPLATE_MANIFEST_FILENAME);
    const mBad = JSON.parse(readFileSync(mPath, "utf8")) as { schema: string; entries: Array<Record<string, unknown>> };
    mBad.entries[0]!["sha256"] = "sha256:" + "f".repeat(64);
    writeFileSync(mPath, JSON.stringify(mBad, null, 2));
    const badManifestRun = runZero([
      "xplat-app-pack",
      "--target",
      "linux-x86_64",
      "--file",
      coreHex,
      "--bundled-template",
      "--template-dir",
      tamperedDir,
      "--expected-template-sha256",
      built2.entry.sha256,
      "--slots",
      "host_exit,host_read,host_write",
      "--out",
      join(tmp, "should-fail-2"),
      "--compact",
    ]);
    assert.equal(badManifestRun.status, 1);
    assert.equal((JSON.parse(badManifestRun.stdout.trim()) as { code: string }).code, "app-template-manifest-mismatch");

    // Negative 2b: `--bundled-template --template-dir` WITHOUT an independently trusted pin
    // (`--expected-template-sha256` or compiled-in release pin) MUST fail closed (`app-template-pin-required`)
    // even when a valid co-located `app-templates.manifest.json` sits beside the template!
    const unpinnedRes = runZero([
      "xplat-app-pack",
      "--target",
      "linux-x86_64",
      "--file",
      coreHex,
      "--bundled-template",
      "--template-dir",
      tplDir,
      "--slots",
      "host_exit,host_read,host_write",
      "--out",
      join(tmp, "should-fail-unpinned"),
      "--compact",
    ]);
    assert.equal(unpinnedRes.status, 1);
    assert.equal((JSON.parse(unpinnedRes.stdout.trim()) as { code: string }).code, "app-template-pin-required");

    // Negative 2c: Security regression — a host template planted in `<cwd>/dist/` MUST NEVER be
    // discovered or executed by `--bundled-template` (both pack and native run fail closed)!
    const untrustedCwd = join(tmp, "untrusted-project");
    const plantedDist = join(untrustedCwd, "dist");
    const planted = buildAppTemplate("linux-x86_64", { root: ROOT, outDir: plantedDist });
    assert.equal(planted.ok, true);
    if (planted.ok) {
      const cwdPackRes = runZero(
        [
          "xplat-app-pack",
          "--target",
          "linux-x86_64",
          "--file",
          coreHex,
          "--bundled-template",
          "--expected-template-sha256",
          planted.entry.sha256,
          "--slots",
          "host_exit,host_read,host_write",
          "--out",
          join(tmp, "should-fail-cwd-pack"),
          "--compact",
        ],
        untrustedCwd,
      );
      assert.equal(cwdPackRes.status, 1, `planted cwd/dist template must be refused on pack: ${cwdPackRes.stdout}`);
      assert.equal((JSON.parse(cwdPackRes.stdout.trim()) as { code: string }).code, "bundled-template-not-found");

      const cwdRunRes = runZero(
        [
          "xplat-app-run",
          "--target",
          "linux-x86_64",
          "--mode",
          "native",
          "--file",
          coreHex,
          "--bundled-template",
          "--expected-template-sha256",
          planted.entry.sha256,
          "--slots",
          "host_exit,host_read,host_write",
          "--compact",
        ],
        untrustedCwd,
      );
      assert.equal(cwdRunRes.status, 1, `planted cwd/dist template must be refused on run: ${cwdRunRes.stdout}`);
      assert.equal((JSON.parse(cwdRunRes.stdout.trim()) as { code: string }).code, "bundled-template-not-found");
    }

    // Negative 3: symlinked bundled template MUST fail closed (`template-symlink-refused`)!
    const symDir = join(tmp, "sym-tpl");
    const symOut = join(tmp, "should-fail-3");
    const b3 = buildAppTemplate("linux-x86_64", { root: ROOT, outDir: symDir });
    assert.equal(b3.ok, true);
    if (b3.ok) {
      rmSync(b3.outPath);
      symlinkSync(built.outPath, b3.outPath);
      const symRes = runZero([
        "xplat-app-pack",
        "--target",
        "linux-x86_64",
        "--file",
        coreHex,
        "--bundled-template",
        "--template-dir",
        symDir,
        "--expected-template-sha256",
        built.entry.sha256,
        "--slots",
        "host_exit,host_read,host_write",
        "--out",
        symOut,
        "--compact",
      ]);
      assert.equal(symRes.status, 1);
      assert.equal((JSON.parse(symRes.stdout.trim()) as { code: string }).code, "template-symlink-refused");
    }

    // Negative 4: mutually exclusive --template + --bundled-template MUST exit 2!
    const mutexRes = runZero([
      "xplat-app-pack",
      "--target",
      "linux-x86_64",
      "--file",
      coreHex,
      "--template",
      built.outPath,
      "--bundled-template",
      "--out",
      join(tmp, "should-fail-4"),
    ]);
    assert.equal(mutexRes.status, 2);
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});
