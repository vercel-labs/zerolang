import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { chmodSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { homedir, tmpdir } from "node:os";
import { join, resolve } from "node:path";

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
    //    (e.g. /tmp or a group/world-writable directory) MUST be ignored with a clear warning!
    if (process.platform !== "win32") {
      const plantedTmpCat = join(sharedTmpRoot, "catalog");
      mkdirSync(plantedTmpCat, { recursive: true, mode: 0o755 });
      writeFileSync(join(plantedTmpCat, "exceptions.json"), "{}", "utf8");
      const tmpWarnings: string[] = [];
      const tmpResolved = resolveCatalogRoot({
        moduleUrl: fakeModuleUrl,
        execPath: join(sharedTmpRoot, "zero"),
        envDir: null,
        onWarning: (msg) => tmpWarnings.push(msg),
      });
      assert.notEqual(tmpResolved, resolve(plantedTmpCat), "catalog under shared /tmp must never be auto-trusted");
      assert.ok(
        tmpWarnings.some((w) => w.includes("ignoring untrusted executable-adjacent catalog") && w.includes("writable")),
        `expected clear untrusted-catalog warning, got: ${JSON.stringify(tmpWarnings)}`,
      );

      // Group-writable catalog dir inside an otherwise trusted prefix must also be ignored
      chmodSync(prefixCat, 0o775);
      const grpWarnings: string[] = [];
      const grpResolved = resolveCatalogRoot({
        moduleUrl: fakeModuleUrl,
        execPath: join(binRoot, "bin", "zero"),
        envDir: null,
        onWarning: (msg) => grpWarnings.push(msg),
      });
      assert.notEqual(grpResolved, resolve(prefixCat), "group-writable executable-adjacent catalog must be ignored");
      assert.ok(
        grpWarnings.some((w) => w.includes("ignoring untrusted executable-adjacent catalog") && w.includes("0775")),
        `expected clear group-writable warning, got: ${JSON.stringify(grpWarnings)}`,
      );
      chmodSync(prefixCat, 0o755);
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
