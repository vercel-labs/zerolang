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
  zeroMachOUuid,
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
  assert.equal(mac.args.includes("-Wl,-no_uuid"), false, "darwin-aarch64 must keep LC_UUID for macOS 26/27 dyld");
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

test("zeroMachOUuid zeroes 16-byte LC_UUID deterministically and fails closed on missing, malformed, or duplicate LC_UUID", () => {
  // Positive: Mach-O 64-bit LE with one LC_UUID (cmd=0x1b, cmdsize=24) carrying non-zero UUID bytes.
  const img = new Uint8Array(128);
  const dv = new DataView(img.buffer);
  dv.setUint32(0, 0xfeedfacf, true);
  dv.setUint32(4, 0x0100000c, true);
  dv.setUint32(16, 1, true); // ncmds
  dv.setUint32(20, 24, true); // sizeofcmds
  dv.setUint32(32, 0x1b, true); // LC_UUID
  dv.setUint32(36, 24, true); // cmdsize
  for (let i = 0; i < 16; i++) img[40 + i] = 0x10 + i;
  img[64] = 0xaa; // trailing byte must remain untouched

  const z = zeroMachOUuid(img);
  assert.equal(z.ok, true, z.ok ? "" : z.message);
  if (!z.ok) return;
  assert.equal(z.uuidOffset, 40);
  for (let i = 0; i < 16; i++) assert.equal(z.bytes[40 + i], 0);
  assert.equal(z.bytes[64], 0xaa);
  assert.equal(img[40], 0x10, "input buffer must not be mutated in place");

  // Negative 1: missing LC_UUID fails closed.
  const noUuid = new Uint8Array(64);
  const ndv = new DataView(noUuid.buffer);
  ndv.setUint32(0, 0xfeedfacf, true);
  ndv.setUint32(16, 0, true);
  ndv.setUint32(20, 0, true);
  const rMissing = zeroMachOUuid(noUuid);
  assert.equal(rMissing.ok, false);
  if (!rMissing.ok) assert.equal(rMissing.code, "template-macho-missing-uuid");

  // Negative 2: malformed LC_UUID cmdsize != 24 fails closed.
  const badSize = new Uint8Array(96);
  const bdv = new DataView(badSize.buffer);
  bdv.setUint32(0, 0xfeedfacf, true);
  bdv.setUint32(16, 1, true);
  bdv.setUint32(20, 16, true);
  bdv.setUint32(32, 0x1b, true);
  bdv.setUint32(36, 16, true);
  const rBadSize = zeroMachOUuid(badSize);
  assert.equal(rBadSize.ok, false);
  if (!rBadSize.ok) assert.equal(rBadSize.code, "template-macho-bad-uuid");

  // Negative 3: duplicate LC_UUID fails closed.
  const dup = new Uint8Array(128);
  const ddv = new DataView(dup.buffer);
  ddv.setUint32(0, 0xfeedfacf, true);
  ddv.setUint32(16, 2, true);
  ddv.setUint32(20, 48, true);
  ddv.setUint32(32, 0x1b, true);
  ddv.setUint32(36, 24, true);
  ddv.setUint32(56, 0x1b, true);
  ddv.setUint32(60, 24, true);
  const rDup = zeroMachOUuid(dup);
  assert.equal(rDup.ok, false);
  if (!rDup.ok) assert.equal(rDup.code, "template-macho-duplicate-uuid");

  // Negative 4: truncated / bad magic fails closed.
  assert.equal(zeroMachOUuid(new Uint8Array(16)).ok, false);
  assert.equal(zeroMachOUuid(new Uint8Array(64)).ok, false);
});

test("build-app-templates --verify-repro produces reproducible, validly signed darwin-aarch64 template and directly executable packed apps", () => {
  if (process.platform !== "darwin" || process.arch !== "arm64") return;
  const cc = spawnSync("clang", ["--version"], { encoding: "utf8" });
  if (cc.status !== 0) return;

  const tmp = mkdtempSync(join(tmpdir(), "zl-app-tpl-darwin-"));
  try {
    const tplDir = join(tmp, "templates");
    const built = buildAppTemplate("darwin-aarch64", {
      root: ROOT,
      outDir: tplDir,
      verifyRepro: true,
    });
    assert.equal(built.ok, true, built.ok ? "" : built.message);
    if (!built.ok) return;
    assert.equal(built.reproVerified, true);
    assert.equal(built.entry.target, "darwin-aarch64");
    assert.equal(built.entry.format, "macho64");

    // A 3rd independent build in a separate directory must match byte-for-byte.
    const tplDir3 = join(tmp, "templates-3");
    const built3 = buildAppTemplate("darwin-aarch64", { root: ROOT, outDir: tplDir3 });
    assert.equal(built3.ok, true, built3.ok ? "" : built3.message);
    if (!built3.ok) return;
    assert.equal(built3.entry.sha256, built.entry.sha256, "3rd darwin-aarch64 build must produce identical SHA-256");

    // Template binary must carry a zeroed LC_UUID and pass codesign --verify --strict.
    const tplBytes = new Uint8Array(readFileSync(built.outPath));
    const zCheck = zeroMachOUuid(tplBytes);
    assert.equal(zCheck.ok, true);
    if (zCheck.ok) {
      for (let i = 0; i < 16; i++) {
        assert.equal(tplBytes[zCheck.uuidOffset + i], 0, "LC_UUID bytes must be zeroed");
      }
    }
    const csTpl = spawnSync("codesign", ["--verify", "--strict", "-vv", built.outPath], { encoding: "utf8" });
    assert.equal(csTpl.status, 0, `template codesign --verify failed:\n${csTpl.stderr}`);

    // Pack app-arcade-v1 with --verify-image, verify codesign, execute directly, and run via xplat-app-run.
    const coreHex = join(ROOT, "examples/app-arcade-v1/aarch64/core.hex");
    const outImg = join(tmp, "arcade-darwin");
    const packRes = runZero([
      "xplat-app-pack",
      "--target",
      "darwin-aarch64",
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
    assert.equal(packRes.status, 0, `darwin pack failed: ${packRes.stdout} ${packRes.stderr}`);
    const packJson = JSON.parse(packRes.stdout.trim()) as {
      ok: boolean;
      template_sha256: string;
      image_sha256: string;
    };
    assert.equal(packJson.ok, true);
    assert.equal(packJson.template_sha256, built.entry.sha256);

    const csPacked = spawnSync("codesign", ["--verify", "--strict", "-vv", outImg], { encoding: "utf8" });
    assert.equal(csPacked.status, 0, `packed app codesign --verify failed:\n${csPacked.stderr}`);

    // Direct execution must pass dyld + code signing and produce the exact arcade output.
    const direct = spawnSync(outImg, [], { input: Buffer.from("01030201", "hex") });
    assert.equal(direct.signal, null, `packed app was killed by signal ${String(direct.signal)}`);
    assert.equal(direct.status, 0, `packed app exited ${String(direct.status)}: ${direct.stderr.toString("utf8")}`);
    assert.equal(direct.stdout.toString("hex"), "140000000c0000000d00000000000000");

    const verRes = runZero([
      "xplat-app-verify-image",
      "--target",
      "darwin-aarch64",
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
    assert.equal(verRes.status, 0, `darwin verify-image failed: ${verRes.stdout} ${verRes.stderr}`);

    const runRes = runZero([
      "xplat-app-run",
      "--target",
      "darwin-aarch64",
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
    assert.equal(runRes.status, 0, `darwin xplat-app-run failed: ${runRes.stdout} ${runRes.stderr}`);
    const runJson = JSON.parse(runRes.stdout.trim()) as {
      ok: boolean;
      exit: number;
      stdout_hex: string;
      image_sha256: string;
    };
    assert.equal(runJson.ok, true);
    assert.equal(runJson.exit, 0);
    assert.equal(runJson.stdout_hex, "140000000c0000000d00000000000000");
    assert.equal(runJson.image_sha256, packJson.image_sha256, "executed image digest must match packed image digest");
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});
