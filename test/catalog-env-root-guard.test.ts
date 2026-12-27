import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { chmodSync, mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";

import { resolveCatalogRoot } from "../src/catalog/place.ts";
import { cli, ROOT } from "./harness.ts";

test("resolveCatalogRoot refuses symlinked, group/world-writable, or MCP-workspace ZERO_CATALOG_DIR overrides", () => {
  const work = mkdtempSync(join(tmpdir(), "zerolang-cat-guard-"));
  const prevMcpWs = process.env["ZEROLANG_MCP_WORKSPACE_DIR"];
  try {
    // Positive control: private 0700 directory outside workspace works.
    const goodDir = join(work, "good-catalog");
    mkdirSync(goodDir, { mode: 0o700 });
    chmodSync(goodDir, 0o700);
    assert.equal(resolveCatalogRoot({ envDir: goodDir }), goodDir);

    // Negative 1: symlinked ZERO_CATALOG_DIR MUST fail closed.
    const linkDir = join(work, "link-catalog");
    symlinkSync(goodDir, linkDir);
    assert.throws(
      () => resolveCatalogRoot({ envDir: linkDir }),
      /symlink|untrusted/i,
      "symlinked ZERO_CATALOG_DIR must be refused",
    );

    // Negative 2: world-writable ZERO_CATALOG_DIR MUST fail closed on POSIX.
    if (process.platform !== "win32") {
      const wwDir = join(work, "ww-catalog");
      mkdirSync(wwDir, { mode: 0o777 });
      chmodSync(wwDir, 0o777);
      assert.throws(
        () => resolveCatalogRoot({ envDir: wwDir }),
        /writable|untrusted/i,
        "group/world-writable ZERO_CATALOG_DIR must be refused",
      );
      chmodSync(wwDir, 0o700);
    }

    // Negative 3: ZERO_CATALOG_DIR inside ZERO_MCP_WORKSPACE_DIR or ZEROLANG_MCP_WORKSPACE_DIR MUST fail closed.
    const prevZeroMcpWs = process.env["ZERO_MCP_WORKSPACE_DIR"];
    try {
      const wsDir = join(work, "mcp-workspace");
      const wsCat = join(wsDir, "planted-catalog");
      mkdirSync(wsCat, { recursive: true, mode: 0o700 });
      chmodSync(wsDir, 0o700);
      chmodSync(wsCat, 0o700);
      delete process.env["ZEROLANG_MCP_WORKSPACE_DIR"];
      process.env["ZERO_MCP_WORKSPACE_DIR"] = wsDir;
      assert.throws(
        () => resolveCatalogRoot({ envDir: wsCat }),
        /workspace|untrusted/i,
        "ZERO_CATALOG_DIR inside ZERO_MCP_WORKSPACE_DIR must be refused",
      );
      delete process.env["ZERO_MCP_WORKSPACE_DIR"];
      process.env["ZEROLANG_MCP_WORKSPACE_DIR"] = wsDir;
      assert.throws(
        () => resolveCatalogRoot({ envDir: wsCat }),
        /workspace|untrusted/i,
        "ZERO_CATALOG_DIR inside ZEROLANG_MCP_WORKSPACE_DIR must be refused",
      );
    } finally {
      if (prevZeroMcpWs === undefined) delete process.env["ZERO_MCP_WORKSPACE_DIR"];
      else process.env["ZERO_MCP_WORKSPACE_DIR"] = prevZeroMcpWs;
    }
  } finally {
    if (prevMcpWs === undefined) delete process.env["ZEROLANG_MCP_WORKSPACE_DIR"];
    else process.env["ZEROLANG_MCP_WORKSPACE_DIR"] = prevMcpWs;
    rmSync(work, { recursive: true, force: true });
  }
});

test("commands that need the catalog report an unusable catalog root as a catalog-unavailable refusal", () => {
  const work = mkdtempSync(join(tmpdir(), "zerolang-cat-refusal-"));
  try {
    const zero = cli();
    const project = join(work, "project");
    const planted = join(work, "catalog");
    mkdirSync(planted, { mode: 0o700 });
    const elf = join(work, "app");
    writeFileSync(elf, "not an elf", "utf8");

    const run = (args: readonly string[], env: Record<string, string>): { status: number | null; stdout: string; stderr: string } => {
      const childEnv: Record<string, string | undefined> = { ...process.env, ...env };
      if (env["ZERO_CATALOG_DIR"] === undefined) delete childEnv["ZERO_CATALOG_DIR"];
      const res = spawnSync(zero.file, [...zero.prefix, ...args], { cwd: ROOT, encoding: "utf8", env: childEnv });
      return { status: res.status, stdout: res.stdout, stderr: res.stderr };
    };
    assert.equal(run(["new", project], {}).status, 0);

    const commands: readonly (readonly string[])[] = [
      ["verify", "--project", project],
      ["verify-elf", "--elf", elf, "--project", project],
      ["catalog", "search", "--q", "crc"],
      ["catalog", "show", "--id", "core/crc32"],
    ];
    const refusals: { env: Record<string, string>; message: RegExp }[] = [
      {
        env: { ZERO_CATALOG_DIR: planted, ZERO_MCP_WORKSPACE_DIR: work },
        message: /^refusing untrusted ZERO_CATALOG_DIR inside workspace directory/,
      },
    ];
    // Windows has no automatic discovery, so an unset ZERO_CATALOG_DIR is refused there.
    if (process.platform === "win32") {
      refusals.push({ env: {}, message: /^automatic catalog discovery is disabled on Windows/ });
    }
    for (const refusal of refusals) {
      for (const args of commands) {
        const res = run(args, refusal.env);
        const label = args.slice(0, 2).join(" ");
        assert.equal(res.stderr, "", label);
        assert.equal(res.status, 1, label);
        const report = JSON.parse(res.stdout) as Record<string, unknown>;
        assert.equal(report["ok"], false, label);
        assert.equal(report["code"], "catalog-unavailable", label);
        assert.match(String(report["message"]), refusal.message, label);
      }
    }

    // Positive control: a catalog root the commands may use is searched as before.
    const searched = run(["catalog", "search", "--q", "crc"], {
      ZERO_CATALOG_DIR: planted,
      ZERO_MCP_WORKSPACE_DIR: "",
      ZEROLANG_MCP_WORKSPACE_DIR: "",
    });
    assert.equal(searched.status, 0, searched.stderr);
    assert.equal((JSON.parse(searched.stdout) as Record<string, unknown>)["ok"], true);
  } finally {
    rmSync(work, { recursive: true, force: true });
  }
});
