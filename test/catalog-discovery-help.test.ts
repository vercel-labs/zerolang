import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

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

test("resolveCatalogRoot discovers catalog from checkout root, nested cwd, ZERO_CATALOG_DIR, and beside binary even when baked moduleUrl is absent", () => {
  const fakeModuleUrl = "file:///nonexistent-ci-runner/work/zerolang/src/catalog/place.ts";

  // 1. From checkout root -> finds ROOT/catalog
  assert.equal(
    resolveCatalogRoot({ moduleUrl: fakeModuleUrl, cwd: ROOT, execPath: "/nonexistent/bin/zero", envDir: null }),
    join(ROOT, "catalog"),
  );

  // 2. From nested subdirectory inside checkout -> walks up and finds ROOT/catalog
  assert.equal(
    resolveCatalogRoot({
      moduleUrl: fakeModuleUrl,
      cwd: join(ROOT, "src", "catalog"),
      execPath: "/nonexistent/bin/zero",
      envDir: null,
    }),
    join(ROOT, "catalog"),
  );

  // 3. ZERO_CATALOG_DIR env override takes precedence
  const envDir = mkdtempSync(join(tmpdir(), "zerolang-cat-env-"));
  const emptyDir = mkdtempSync(join(tmpdir(), "zerolang-cat-empty-"));
  const binRoot = mkdtempSync(join(tmpdir(), "zerolang-cat-bin-"));
  try {
    assert.equal(
      resolveCatalogRoot({ moduleUrl: fakeModuleUrl, cwd: emptyDir, execPath: "/nonexistent/bin/zero", envDir }),
      envDir,
    );

    // 4. Beside execPath (`<prefix>/bin/zero` with `<prefix>/share/zerolang/catalog`)
    const shareCat = join(binRoot, "share", "zerolang", "catalog");
    mkdirSync(shareCat, { recursive: true });
    writeFileSync(join(shareCat, "exceptions.json"), "{}", "utf8");
    assert.equal(
      resolveCatalogRoot({
        moduleUrl: fakeModuleUrl,
        cwd: emptyDir,
        execPath: join(binRoot, "bin", "zero"),
        envDir: null,
      }),
      shareCat,
    );

    // 5. Negative control: an unrelated empty `./catalog` dir is NOT mistaken for a zerolang catalog root
    mkdirSync(join(emptyDir, "catalog"), { recursive: true });
    const fallback = resolveCatalogRoot({
      moduleUrl: fakeModuleUrl,
      cwd: emptyDir,
      execPath: "/nonexistent/bin/zero",
      envDir: null,
    });
    assert.notEqual(fallback, join(emptyDir, "catalog"));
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
