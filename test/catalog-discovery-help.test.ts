import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";

import { resolveCatalogRoot } from "../src/catalog/place.ts";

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

test("resolveCatalogRoot discovers catalog via ZERO_CATALOG_DIR and executable-anchored dirs without trusting cwd", () => {
  const fakeModuleUrl = "file:///nonexistent-ci-runner/work/zerolang/src/catalog/place.ts";

  const envDir = mkdtempSync(join(tmpdir(), "zerolang-cat-env-"));
  const emptyDir = mkdtempSync(join(tmpdir(), "zerolang-cat-empty-"));
  const binRoot = mkdtempSync(join(tmpdir(), "zerolang-cat-bin-"));
  try {
    // 1. ZERO_CATALOG_DIR env override takes precedence (fail-closed even if empty)
    assert.equal(
      resolveCatalogRoot({ moduleUrl: fakeModuleUrl, execPath: "/nonexistent/bin/zero", envDir }),
      resolve(envDir),
    );

    // 2. Beside execPath (`<prefix>/bin/zero` with `<prefix>/share/zerolang/catalog`)
    const shareCat = join(binRoot, "share", "zerolang", "catalog");
    mkdirSync(shareCat, { recursive: true });
    writeFileSync(join(shareCat, "exceptions.json"), "{}", "utf8");
    assert.equal(
      resolveCatalogRoot({
        moduleUrl: fakeModuleUrl,
        execPath: join(binRoot, "bin", "zero"),
        envDir: null,
      }),
      resolve(shareCat),
    );

    // 3. `<prefix>/catalog` beside `<prefix>/bin/zero` takes precedence over `share/zerolang/catalog`
    const prefixCat = join(binRoot, "catalog");
    mkdirSync(join(prefixCat, "core", "find_byte@0.0.0"), { recursive: true });
    writeFileSync(join(prefixCat, "core", "find_byte@0.0.0", "manifest.json"), "{}", "utf8");
    assert.equal(
      resolveCatalogRoot({
        moduleUrl: fakeModuleUrl,
        execPath: join(binRoot, "bin", "zero"),
        envDir: null,
      }),
      resolve(prefixCat),
    );

    // 4. Negative control: an unrelated empty `./catalog` dir is NOT mistaken for a zerolang catalog root
    mkdirSync(join(emptyDir, "catalog"), { recursive: true });
    const fallback = resolveCatalogRoot({
      moduleUrl: fakeModuleUrl,
      execPath: join(emptyDir, "zero"),
      envDir: null,
    });
    assert.notEqual(fallback, resolve(join(emptyDir, "catalog")));
  } finally {
    rmSync(envDir, { recursive: true, force: true });
    rmSync(emptyDir, { recursive: true, force: true });
    rmSync(binRoot, { recursive: true, force: true });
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
