import assert from "node:assert/strict";
import { chmodSync, mkdirSync, mkdtempSync, rmSync, symlinkSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";

import { resolveCatalogRoot } from "../src/catalog/place.ts";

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
