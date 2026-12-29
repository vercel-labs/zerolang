import { test } from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { spawnSync } from "node:child_process";
import {
  chmodSync,
  cpSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { homedir, tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";

import { ROOT, copyCatalogBundle } from "./harness.ts";
import {
  catalogDirCandidates,
  catalogModuleRoot,
  checkTrustedPosixCatalogDir,
  isCatalogRootDir,
  resolveCatalogRoot,
} from "../src/catalog/place.ts";

function sha256File(path: string): string {
  return createHash("sha256").update(readFileSync(path)).digest("hex");
}

function makeTemp(prefix: string): string {
  return mkdtempSync(join(tmpdir(), prefix));
}

function makeTrustedTemp(prefix: string): string {
  const dir = mkdtempSync(join(trustedTempBase(), "." + prefix));
  if (process.platform !== "win32") {
    chmodSync(dir, 0o755);
  }
  return dir;
}

/**
 * A scratch base whose ancestor chain the executable-adjacent catalog trust check accepts: the
 * home directory or the checkout when either is trusted, `tmpdir()` otherwise (never trusted on
 * POSIX, where a shared `/tmp` is world-writable).
 */
function trustedTempBase(): string {
  if (process.platform !== "win32") {
    for (const base of [homedir(), ROOT]) {
      if (checkTrustedPosixCatalogDir(base).ok) return base;
    }
  }
  return tmpdir();
}

function runBin(
  bin: string,
  args: readonly string[],
  cwd: string,
  envOverrides: Record<string, string | undefined>,
): { status: number; stdout: string; stderr: string } {
  const env: NodeJS.ProcessEnv = { ...process.env };
  for (const [k, v] of Object.entries(envOverrides)) {
    if (v === undefined) delete env[k];
    else env[k] = v;
  }
  const r = spawnSync(bin, args, { cwd, env, encoding: "utf8", timeout: 30_000 });
  return { status: r.status ?? -1, stdout: r.stdout ?? "", stderr: r.stderr ?? "" };
}

test("catalogModuleRoot decodes spaces in a file URL", () => {
  const url = process.platform === "win32"
    ? "file:///C:/zero%20cat/src/catalog/place.ts"
    : "file:///tmp/zero%20cat/src/catalog/place.ts";
  assert.match(catalogModuleRoot(url), /zero cat$/);
});

test("catalogDirCandidates anchors to executable, skips unparseable build URL, and never searches cwd", () => {
  const saved = process.env.ZERO_CATALOG_DIR;
  delete process.env.ZERO_CATALOG_DIR;
  const fakeCwd = makeTemp("zerolang-cat-cwd-");
  try {
    const fakeExec = join(fakeCwd, "prefix", "bin", "zero");
    const candidates = catalogDirCandidates({
      moduleUrl: "file:///home/runner/zero%2Fcat/src/catalog/place.ts",
      execPath: fakeExec,
    });
    if (process.platform === "win32") {
      // Automatic catalog discovery is disabled on Windows (require explicit --catalog-dir / ZERO_CATALOG_DIR).
      assert.deepEqual(candidates, []);
    } else {
      assert.deepEqual(candidates, [
        resolve(join(dirname(fakeExec), "catalog")),
        resolve(join(dirname(fakeExec), "..", "catalog")),
        resolve(join(dirname(fakeExec), "..", "share", "zerolang", "catalog")),
        resolve(join(homedir(), ".zerolang", "catalog")),
      ]);
      assert.equal(candidates.indexOf(resolve(join(process.cwd(), "catalog"))) < 0 || resolve(join(process.cwd(), "catalog")) === resolve(join(homedir(), ".zerolang", "catalog")), true);
    }
    // Always verify win32 candidate policy regardless of host OS
    assert.deepEqual(
      catalogDirCandidates({
        moduleUrl: "file:///home/runner/zero%2Fcat/src/catalog/place.ts",
        execPath: fakeExec,
        platform: "win32",
      }),
      [],
    );
  } finally {
    if (saved === undefined) delete process.env.ZERO_CATALOG_DIR;
    else process.env.ZERO_CATALOG_DIR = saved;
    rmSync(fakeCwd, { recursive: true, force: true });
  }
});

test("catalogRoot skips an empty beside catalog dir and honors ZERO_CATALOG_DIR fail-closed", () => {
  // The beside-binary catalog is only auto-used when its whole ancestor chain is trusted, so the
  // fixture has to live outside a shared world-writable directory such as /tmp.
  const tmp = mkdtempSync(join(trustedTempBase(), "zerolang-cat-root-"));
  const saved = process.env.ZERO_CATALOG_DIR;
  try {
    const binDir = join(tmp, "prefix", "bin");
    mkdirSync(join(binDir, "catalog"), { recursive: true }); // empty decoy beside binary
    const parentCat = join(tmp, "prefix", "catalog");
    mkdirSync(join(parentCat, "core", "dummy@0.0.0"), { recursive: true });
    writeFileSync(join(parentCat, "core", "dummy@0.0.0", "manifest.json"), "{}\n");
    const fakeBin = join(binDir, "zero");
    writeFileSync(fakeBin, "");

    assert.equal(isCatalogRootDir(join(binDir, "catalog")), false);
    assert.equal(isCatalogRootDir(parentCat), true);

    delete process.env.ZERO_CATALOG_DIR;
    if (process.platform === "win32") {
      assert.throws(
        () =>
          resolveCatalogRoot({
            moduleUrl: "file:///nonexistent-build-host/src/catalog/place.ts",
            execPath: fakeBin,
          }),
        /automatic catalog discovery is disabled on Windows/i,
      );
    } else {
      const picked = resolveCatalogRoot({
        moduleUrl: "file:///nonexistent-build-host/src/catalog/place.ts",
        execPath: fakeBin,
      });
      assert.equal(picked, resolve(parentCat));
    }
    // Always verify win32 fail-closed throw regardless of host OS
    assert.throws(
      () =>
        resolveCatalogRoot({
          moduleUrl: "file:///nonexistent-build-host/src/catalog/place.ts",
          execPath: fakeBin,
          platform: "win32",
        }),
      /automatic catalog discovery is disabled on Windows/i,
    );

    const emptyOverride = join(tmp, "empty-override");
    mkdirSync(emptyOverride, { recursive: true });
    process.env.ZERO_CATALOG_DIR = emptyOverride;
    assert.equal(
      resolveCatalogRoot({
        moduleUrl: "file:///nonexistent-build-host/src/catalog/place.ts",
        execPath: fakeBin,
      }),
      resolve(emptyOverride),
    );
  } finally {
    if (saved === undefined) delete process.env.ZERO_CATALOG_DIR;
    else process.env.ZERO_CATALOG_DIR = saved;
    rmSync(tmp, { recursive: true, force: true });
  }
});

test("packaged dist/zero binary discovers bundled ../catalog outside checkout, via symlink, and ignores cwd decoy", () => {
  if (process.platform === "win32") {
    // Automatic executable-adjacent catalog discovery is disabled on Windows (requires --catalog-dir / ZERO_CATALOG_DIR).
    return;
  }
  const distZero = join(ROOT, "dist", "zero");
  if (!existsSync(distZero)) {
    // Under `test:node` before `pnpm run build`, still verify CLI behavior via runCli with ZERO_CATALOG_DIR.
    const tmp = makeTemp("zerolang-cat-node-");
    try {
      const emptyDir = join(tmp, "empty");
      mkdirSync(emptyDir, { recursive: true });
      const emptySearch = runBin(
        process.execPath,
        [join(ROOT, "src", "cli.ts"), "catalog", "search", "--q", "find_byte", "--json"],
        tmp,
        { ZERO_CATALOG_DIR: emptyDir },
      );
      assert.equal(emptySearch.status, 0, emptySearch.stderr);
      const parsed = JSON.parse(emptySearch.stdout) as { ok: boolean; matched: number };
      assert.equal(parsed.ok, true);
      assert.equal(parsed.matched, 0);
    } finally {
      rmSync(tmp, { recursive: true, force: true });
    }
    return;
  }

  const tmp = makeTrustedTemp("zerolang-cat-pkg-");
  try {
    const prefix = join(tmp, "prefix");
    const binDir = join(prefix, "bin");
    const pkgBin = join(binDir, "zero");
    const pkgCat = join(prefix, "catalog");
    const workDir = join(tmp, "work");
    const emptyHome = join(tmp, "empty-home");
    const emptyOverride = join(tmp, "empty-override");
    mkdirSync(binDir, { recursive: true });
    mkdirSync(workDir, { recursive: true });
    mkdirSync(emptyHome, { recursive: true });
    mkdirSync(emptyOverride, { recursive: true });

    cpSync(distZero, pkgBin);
    chmodSync(pkgBin, 0o755);
    const distGuest = join(ROOT, "dist", "guest-exec");
    if (existsSync(distGuest)) {
      const pkgGuest = join(binDir, "guest-exec");
      cpSync(distGuest, pkgGuest);
      chmodSync(pkgGuest, 0o755);
    }
    // Copy a minimal subset of real verified catalog bundles into $prefix/catalog.
    mkdirSync(join(pkgCat, "core"), { recursive: true });
    copyCatalogBundle(join(ROOT, "catalog", "core", "x86_64", "find_byte@0.0.0"), join(pkgCat, "core", "find_byte@0.0.0"));

    // Place a poisoned decoy catalog inside cwd to verify cwd is never consulted.
    mkdirSync(join(workDir, "catalog", "core", "x86_64", "find_byte@0.0.0"), { recursive: true });
    writeFileSync(join(workDir, "catalog", "core", "x86_64", "find_byte@0.0.0", "manifest.json"), "{invalid json");

    const cleanEnv: Record<string, string | undefined> = {
      HOME: emptyHome,
      ZERO_CATALOG_DIR: undefined,
      ZEROLANG_KEY_FILE: join(tmp, "eval.key"),
    };

    // 1) Direct invocation from outside checkout: search, show, create, place, verify.
    const searchRes = runBin(pkgBin, ["catalog", "search", "--q", "find_byte", "--json"], workDir, cleanEnv);
    assert.equal(searchRes.status, 0, searchRes.stdout + searchRes.stderr);
    const searchJson = JSON.parse(searchRes.stdout) as { ok: boolean; matched: number; matches: { id: string }[] };
    assert.equal(searchJson.ok, true);
    assert.ok(searchJson.matched >= 1);
    assert.equal(searchJson.matches.some((m) => m.id === "core/find_byte"), true);

    const showRes = runBin(pkgBin, ["catalog", "show", "--id", "core/find_byte", "--json"], workDir, cleanEnv);
    assert.equal(showRes.status, 0, showRes.stdout + showRes.stderr);
    assert.equal((JSON.parse(showRes.stdout) as { ok: boolean }).ok, true);

    const projDir = join(workDir, "app-proj");
    const createRes = runBin(
      pkgBin,
      ["create", projDir, "--range", "caller:4096:64", "--range", "helper:4160:64", "--leaf", "31 c0 c3"],
      workDir,
      cleanEnv,
    );
    assert.equal(createRes.status, 0, createRes.stdout + createRes.stderr);

    const placeRes = runBin(
      pkgBin,
      ["catalog", "place", "--project", projDir, "--id", "core/find_byte", "--range", "helper"],
      workDir,
      cleanEnv,
    );
    assert.equal(placeRes.status, 0, placeRes.stdout + placeRes.stderr);
    assert.equal((JSON.parse(placeRes.stdout) as { ok: boolean }).ok, true);

    const verifyRes = runBin(pkgBin, ["verify", "--project", projDir, "--full", "--json"], workDir, cleanEnv);
    assert.equal(verifyRes.status, 0, verifyRes.stdout + verifyRes.stderr);
    assert.equal((JSON.parse(verifyRes.stdout) as { ok: boolean }).ok, true);

    // 2) Invocation through a symlink in another directory still finds $prefix/catalog.
    {
      const linkDir = join(tmp, "links");
      mkdirSync(linkDir, { recursive: true });
      const linkBin = join(linkDir, "zero");
      symlinkSync(pkgBin, linkBin);
      const symSearch = runBin(linkBin, ["catalog", "search", "--q", "find_byte", "--json"], workDir, cleanEnv);
      assert.equal(symSearch.status, 0, symSearch.stdout + symSearch.stderr);
      const symJson = JSON.parse(symSearch.stdout) as { ok: boolean; matches: { id: string }[] };
      assert.equal(symJson.ok, true);
      assert.equal(symJson.matches.some((m) => m.id === "core/find_byte"), true);
    }

    // 3) Negative: ZERO_CATALOG_DIR pointing at an empty directory fails closed (no fallback).
    const overrideEnv = { ...cleanEnv, ZERO_CATALOG_DIR: emptyOverride };
    const emptySearch = runBin(pkgBin, ["catalog", "search", "--q", "find_byte", "--json"], workDir, overrideEnv);
    assert.equal(emptySearch.status, 0, emptySearch.stdout + emptySearch.stderr);
    assert.equal((JSON.parse(emptySearch.stdout) as { matched: number }).matched, 0);

    const failPlace = runBin(
      pkgBin,
      ["catalog", "place", "--project", projDir, "--id", "core/find_byte", "--range", "caller"],
      workDir,
      overrideEnv,
    );
    assert.equal(failPlace.status, 1);
    assert.equal((JSON.parse(failPlace.stdout) as { code: string }).code, "not-found");
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test("install.sh installs and checksum-verifies catalog.tar.gz so the installed zero finds the catalog", () => {
  if (process.platform !== "linux" || process.arch !== "x64") {
    return;
  }
  const distZero = join(ROOT, "dist", "zero");
  if (!existsSync(distZero)) {
    return;
  }

  const tmp = makeTrustedTemp("zerolang-install-sh-");
  try {
    const dlDir = join(tmp, "releases", "latest", "download");
    const catSrc = join(tmp, "cat-src");
    const workDir = join(tmp, "work");
    const emptyHome = join(tmp, "home");
    const installPrefix = join(tmp, "installed");
    mkdirSync(dlDir, { recursive: true });
    mkdirSync(join(catSrc, "catalog", "core"), { recursive: true });
    mkdirSync(workDir, { recursive: true });
    mkdirSync(emptyHome, { recursive: true });

    // Determine whether host is musl or glibc the same way install.sh does.
    const isMusl = spawnSync("sh", ["-c", "for c in /lib/ld-musl-*.so.1; do [ -e \"$c\" ] && exit 0; done; exit 1"]).status === 0;
    const assetName = isMusl ? "zero-linux-musl-x64" : "zero-linux-x64";

    const assetPath = join(dlDir, assetName);
    cpSync(distZero, assetPath);
    chmodSync(assetPath, 0o755);

    copyCatalogBundle(join(ROOT, "catalog", "core", "x86_64", "find_byte@0.0.0"), join(catSrc, "catalog", "core", "x86_64", "find_byte@0.0.0"));
    const catTar = join(dlDir, "catalog.tar.gz");
    const tarRes = spawnSync("tar", ["-czf", catTar, "-C", catSrc, "catalog"], { encoding: "utf8" });
    assert.equal(tarRes.status, 0, tarRes.stderr);

    const lines: string[] = [
      `${sha256File(assetPath)}  ${assetName}`,
      `${sha256File(catTar)}  catalog.tar.gz`,
    ];
    const distGuest = join(ROOT, "dist", "guest-exec");
    if (existsSync(distGuest)) {
      const helperPath = join(dlDir, "guest-exec-linux-x64");
      cpSync(distGuest, helperPath);
      chmodSync(helperPath, 0o755);
      lines.push(`${sha256File(helperPath)}  guest-exec-linux-x64`);
    }
    writeFileSync(join(dlDir, "CHECKSUMS.txt"), lines.join("\n") + "\n");

    const installSh = join(ROOT, "docs", "public", "install.sh");
    const inst = spawnSync("sh", [installSh], {
      cwd: workDir,
      env: {
        ...process.env,
        HOME: emptyHome,
        ZEROLANG_PREFIX: installPrefix,
        ZEROLANG_RELEASES: `file://${join(tmp, "releases")}`,
      },
      encoding: "utf8",
      timeout: 30_000,
    });
    assert.equal(inst.status, 0, inst.stdout + inst.stderr);

    const installedZero = join(installPrefix, "bin", "zero");
    assert.equal(existsSync(installedZero), true);
    assert.equal(existsSync(join(installPrefix, "catalog", "core", "x86_64", "find_byte@0.0.0", "manifest.json")), true);

    const cleanEnv: Record<string, string | undefined> = {
      HOME: emptyHome,
      ZERO_CATALOG_DIR: undefined,
      ZEROLANG_KEY_FILE: join(tmp, "eval.key"),
    };
    const searchRes = runBin(installedZero, ["catalog", "search", "--q", "find_byte", "--json"], workDir, cleanEnv);
    assert.equal(searchRes.status, 0, searchRes.stdout + searchRes.stderr);
    const searchJson = JSON.parse(searchRes.stdout) as { ok: boolean; matches: { id: string }[] };
    assert.equal(searchJson.ok, true);
    assert.equal(searchJson.matches.some((m) => m.id === "core/find_byte"), true);

    const projDir = join(workDir, "inst-proj");
    assert.equal(
      runBin(installedZero, ["create", projDir, "--range", "caller:4096:64", "--range", "helper:4160:64", "--leaf", "31 c0 c3"], workDir, cleanEnv).status,
      0,
    );
    const placeRes = runBin(
      installedZero,
      ["catalog", "place", "--project", projDir, "--id", "core/find_byte", "--range", "helper"],
      workDir,
      cleanEnv,
    );
    assert.equal(placeRes.status, 0, placeRes.stdout + placeRes.stderr);
    assert.equal((JSON.parse(placeRes.stdout) as { ok: boolean }).ok, true);

    // Negative: tampered catalog.tar.gz must fail checksum verification.
    const badPrefix = join(tmp, "bad-install");
    writeFileSync(catTar, Buffer.concat([readFileSync(catTar), Buffer.from([0x00])]));
    const badInst = spawnSync("sh", [installSh], {
      cwd: workDir,
      env: {
        ...process.env,
        HOME: emptyHome,
        ZEROLANG_PREFIX: badPrefix,
        ZEROLANG_RELEASES: `file://${join(tmp, "releases")}`,
      },
      encoding: "utf8",
      timeout: 30_000,
    });
    assert.notEqual(badInst.status, 0);
    assert.match(badInst.stderr, /checksum mismatch for catalog\.tar\.gz/);
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});
