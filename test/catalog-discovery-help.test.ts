import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { chmodSync, mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { homedir, tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { pathToFileURL } from "node:url";

import { checkTrustedPosixCatalogDir, resolveCatalogRoot } from "../src/catalog/place.ts";

const ROOT = join(import.meta.dirname, "..");
const CLI = join(ROOT, "src", "cli.ts");

function runCli(
  args: readonly string[],
  cwd: string = ROOT,
  envExtra?: Record<string, string>,
): { status: number; stdout: string; stderr: string } {
  const res = spawnSync(process.execPath, [CLI, ...args], {
    cwd,
    encoding: "utf8",
    env: envExtra !== undefined ? { ...process.env, ...envExtra } : process.env,
  });
  return { status: res.status ?? 1, stdout: res.stdout ?? "", stderr: res.stderr ?? "" };
}

test("resolveCatalogRoot discovers catalog via ZERO_CATALOG_DIR and trusted executable-anchored dirs without trusting cwd or shared POSIX dirs", () => {
  const fakeModuleUrl = "file:///nonexistent-ci-runner/work/zerolang/src/catalog/place.ts";

  // Pick a scratch base whose ancestor chain is trusted on POSIX (e.g. $HOME or repo root, never /tmp).
  let trustedBase = tmpdir();
  if (process.platform !== "win32") {
    for (const candidateBase of [homedir(), ROOT]) {
      if (checkTrustedPosixCatalogDir(candidateBase).ok) {
        trustedBase = candidateBase;
        break;
      }
    }
  }

  const envDir = mkdtempSync(join(tmpdir(), "zerolang-cat-env-"));
  const emptyDir = mkdtempSync(join(trustedBase, ".zerolang-cat-empty-"));
  const binRoot = mkdtempSync(join(trustedBase, ".zerolang-cat-bin-"));
  const sharedTmpRoot = mkdtempSync(join(tmpdir(), "zerolang-cat-shared-"));
  try {
    if (process.platform !== "win32") {
      chmodSync(emptyDir, 0o755);
      chmodSync(binRoot, 0o755);
    }

    // 1. ZERO_CATALOG_DIR env override takes precedence (fail-closed even if empty or under /tmp)
    assert.equal(
      resolveCatalogRoot({ moduleUrl: fakeModuleUrl, execPath: "/nonexistent/bin/zero", envDir }),
      resolve(envDir),
    );

    // 2. Beside execPath (`<prefix>/bin/zero` with `<prefix>/share/zerolang/catalog`) in a trusted directory
    const shareCat = join(binRoot, "share", "zerolang", "catalog");
    mkdirSync(shareCat, { recursive: true, mode: 0o755 });
    writeFileSync(join(shareCat, "exceptions.json"), "{}", "utf8");
    if (process.platform !== "win32") {
      chmodSync(join(binRoot, "share"), 0o755);
      chmodSync(join(binRoot, "share", "zerolang"), 0o755);
      chmodSync(shareCat, 0o755);
    }
    if (process.platform === "win32" || checkTrustedPosixCatalogDir(shareCat).ok) {
      assert.equal(
        resolveCatalogRoot({
          moduleUrl: fakeModuleUrl,
          execPath: join(binRoot, "bin", "zero"),
          envDir: null,
        }),
        resolve(shareCat),
      );
    }

    // 3. `<prefix>/catalog` beside `<prefix>/bin/zero` takes precedence over `share/zerolang/catalog`
    const prefixCat = join(binRoot, "catalog");
    mkdirSync(join(prefixCat, "core", "find_byte@0.0.0"), { recursive: true, mode: 0o755 });
    writeFileSync(join(prefixCat, "core", "find_byte@0.0.0", "manifest.json"), "{}", "utf8");
    if (process.platform !== "win32") {
      chmodSync(prefixCat, 0o755);
    }
    if (process.platform === "win32" || checkTrustedPosixCatalogDir(prefixCat).ok) {
      assert.equal(
        resolveCatalogRoot({
          moduleUrl: fakeModuleUrl,
          execPath: join(binRoot, "bin", "zero"),
          envDir: null,
        }),
        resolve(prefixCat),
      );
    }

    // 4. Negative control: an unrelated empty `./catalog` dir is NOT mistaken for a zerolang catalog root
    mkdirSync(join(emptyDir, "catalog"), { recursive: true, mode: 0o755 });
    const fallback = resolveCatalogRoot({
      moduleUrl: fakeModuleUrl,
      execPath: join(emptyDir, "zero"),
      envDir: null,
    });
    assert.notEqual(fallback, resolve(join(emptyDir, "catalog")));

    // 5. Security regression (POSIX): executable-adjacent catalogs under shared/world-writable dirs
    //    (e.g. /tmp or a group/world-writable directory) MUST be ignored with a clear warning,
    //    AND when the executable-adjacent dir and the baked-in build root are the SAME untrusted
    //    directory (including via symlink), the build-root fallback must never return it and must
    //    fail with a clear error when nothing trusted remains!
    if (process.platform !== "win32") {
      const plantedTmpCat = join(sharedTmpRoot, "catalog");
      mkdirSync(plantedTmpCat, { recursive: true, mode: 0o755 });
      writeFileSync(join(plantedTmpCat, "exceptions.json"), "{}", "utf8");
      const tmpWarnings: string[] = [];
      assert.throws(
        () =>
          resolveCatalogRoot({
            moduleUrl: fakeModuleUrl,
            execPath: join(sharedTmpRoot, "zero"),
            envDir: null,
            onWarning: (msg) => tmpWarnings.push(msg),
          }),
        /no trusted routine catalog found.*pass --catalog-dir or ZERO_CATALOG_DIR/,
        "when only an untrusted /tmp executable-adjacent catalog exists, must fail closed with clear message",
      );
      assert.ok(
        tmpWarnings.some((w) => w.includes("ignoring untrusted executable-adjacent catalog") && w.includes("writable")),
        `expected clear untrusted-catalog warning, got: ${JSON.stringify(tmpWarnings)}`,
      );

      // Same untrusted directory as BOTH executable-adjacent (`<sharedTmpRoot>/dist/zero`)
      // AND baked-in build root (`file://<sharedTmpRoot>/src/catalog/place.ts`) — plus symlink alias!
      const sameBuildUrl = pathToFileURL(join(sharedTmpRoot, "src", "catalog", "place.ts")).href;
      const sameWarnings: string[] = [];
      assert.throws(
        () =>
          resolveCatalogRoot({
            moduleUrl: sameBuildUrl,
            execPath: join(sharedTmpRoot, "dist", "zero"),
            envDir: null,
            onWarning: (msg) => sameWarnings.push(msg),
          }),
        /no trusted routine catalog found/,
        "build-root fallback must never return the same untrusted catalog directory rejected as executable-adjacent",
      );
      assert.ok(
        sameWarnings.some((w) => w.includes("ignoring untrusted") && w.includes("writable")),
        `expected clear warning when adjacent == build root, got: ${JSON.stringify(sameWarnings)}`,
      );

      // Symlink alias to the same untrusted build root must also be rejected via realpath comparison
      const aliasRoot = join(sharedTmpRoot, "alias-root");
      symlinkSync(sharedTmpRoot, aliasRoot);
      const aliasBuildUrl = pathToFileURL(join(aliasRoot, "src", "catalog", "place.ts")).href;
      assert.throws(
        () =>
          resolveCatalogRoot({
            moduleUrl: aliasBuildUrl,
            execPath: join(sharedTmpRoot, "dist", "zero"),
            envDir: null,
            quiet: true,
          }),
        /no trusted routine catalog found/,
        "realpath-equivalent build-root fallback must never return an untrusted rejected directory",
      );

      // Group-writable catalog dir inside an otherwise trusted prefix must be ignored and fall through to trusted shareCat
      chmodSync(prefixCat, 0o775);
      const grpWarnings: string[] = [];
      const grpResolved = resolveCatalogRoot({
        moduleUrl: fakeModuleUrl,
        execPath: join(binRoot, "bin", "zero"),
        envDir: null,
        onWarning: (msg) => grpWarnings.push(msg),
      });
      assert.notEqual(grpResolved, resolve(prefixCat), "group-writable executable-adjacent catalog must be ignored");
      assert.equal(grpResolved, resolve(shareCat), "should fall through to trusted share/zerolang/catalog");
      assert.ok(
        grpWarnings.some((w) => w.includes("ignoring untrusted executable-adjacent catalog") && w.includes("0775")),
        `expected clear group-writable warning, got: ${JSON.stringify(grpWarnings)}`,
      );
      chmodSync(prefixCat, 0o755);

      // Security regression (PRRT_kwDOSejWrM7JC0MJ): a symlink inside a trusted dir whose intermediate
      // hop traverses a writable directory (trusted/catalog -> /tmp/.../hop -> trusted/real-catalog)
      // MUST fail the trust check so other users in the writable dir cannot redirect the catalog!
      const hopPrefix = mkdtempSync(join(trustedBase, ".zerolang-cat-hop-"));
      try {
        chmodSync(hopPrefix, 0o755);
        const hopInTmp = join(sharedTmpRoot, "intermediate-hop");
        symlinkSync(prefixCat, hopInTmp);
        const chainedCatalog = join(hopPrefix, "catalog");
        symlinkSync(hopInTmp, chainedCatalog);
        const hopTrust = checkTrustedPosixCatalogDir(chainedCatalog);
        assert.equal(hopTrust.ok, false, "symlink traversing an intermediate hop in /tmp must be rejected");
        if (hopTrust.ok === false) {
          assert.match(hopTrust.reason, /writable/);
        }
        const hopWarnings: string[] = [];
        assert.throws(
          () =>
            resolveCatalogRoot({
              moduleUrl: fakeModuleUrl,
              execPath: join(hopPrefix, "zero"),
              envDir: null,
              onWarning: (msg) => hopWarnings.push(msg),
            }),
          /no trusted routine catalog found/,
          "resolveCatalogRoot must reject a catalog symlink traversing a writable intermediate directory",
        );
        assert.ok(
          hopWarnings.some((w) => w.includes("ignoring untrusted executable-adjacent catalog") && w.includes("writable")),
          `expected clear intermediate-hop warning, got: ${JSON.stringify(hopWarnings)}`,
        );
      } finally {
        rmSync(hopPrefix, { recursive: true, force: true });
      }
    }
  } finally {
    rmSync(envDir, { recursive: true, force: true });
    rmSync(emptyDir, { recursive: true, force: true });
    rmSync(binRoot, { recursive: true, force: true });
    rmSync(sharedTmpRoot, { recursive: true, force: true });
  }
});

test("zero catalog subcommand --help documents --catalog-dir and search/show work from checkout root and subdirectories", () => {
  for (const args of [
    ["catalog", "--help"],
    ["catalog", "search", "--help"],
    ["catalog", "show", "--help"],
    ["catalog", "place", "--help"],
  ]) {
    const res = runCli(args);
    assert.equal(res.status, 0, `${args.join(" ")}: ${res.stdout}${res.stderr}`);
    assert.ok(res.stdout.includes("--catalog-dir"), `${args.join(" ")} missing --catalog-dir:\n${res.stdout}`);
  }

  // `zero catalog search` & `show` work from checkout root and nested subdir without `--catalog-dir`
  const searchRes = runCli(["catalog", "search", "--q", "crc32", "--limit", "3"], join(ROOT, "src"));
  assert.equal(searchRes.status, 0, searchRes.stdout + searchRes.stderr);
  const searchObj = JSON.parse(searchRes.stdout) as { ok: boolean; matched: number };
  assert.equal(searchObj.ok, true);
  assert.ok(searchObj.matched >= 1);
});
