/**
 * Verifies every example migrated to the `zerolang-manifest-v2` program layout:
 * - `manifest.json` (`kind: "program"`) passes `zero catalog validate --dir` (Node and `dist/zero`)
 * - `intent.md`, `src/<arch>/*.hex`, and `tests/*.test.ts` exist and are sealed
 * - every `specs/*.spec.json` passes `zero --experimental=prove spec-check`
 * - no compiled/packed binaries are committed under migrated examples (except the packed modules that the static
 *   pages in `examples/ocean-wasm` and `examples/fireworks` fetch)
 * - `zero test --scripts --dir examples/ocean-wasm` passes end to end
 */
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { existsSync, readdirSync, statSync } from "node:fs";
import { join } from "node:path";
import test from "node:test";

import { ROOT, runCli } from "./harness.ts";

const EXAMPLES_DIR = join(ROOT, "examples");
const DISALLOWED_BIN_EXT = /\.(bin|elf|exe|o|so|wasm)$/i;
const ALLOWED_COMMITTED_BINARIES = new Set<string>([
  "ocean-wasm/ocean.wasm",
  "ocean-wasm/ocean-threads.wasm",
  "fireworks/fireworks.wasm",
  "fireworks/fireworks-threads.wasm",
]);

function walkRelFiles(baseDir: string, prefix = ""): string[] {
  const out: string[] = [];
  for (const name of readdirSync(baseDir).sort()) {
    const full = join(baseDir, name);
    const rel = prefix ? `${prefix}/${name}` : name;
    const st = statSync(full);
    if (st.isDirectory()) {
      out.push(...walkRelFiles(full, rel));
    } else if (st.isFile()) {
      out.push(rel);
    }
  }
  return out;
}

test("migrated examples validate as zerolang-manifest-v2 program bundles with zero stray binaries", () => {
  const migrated: string[] = [];
  for (const name of readdirSync(EXAMPLES_DIR).sort()) {
    const dir = join(EXAMPLES_DIR, name);
    if (!statSync(dir).isDirectory()) continue;
    if (!existsSync(join(dir, "manifest.json"))) continue;
    migrated.push(name);

    const val = runCli(["catalog", "validate", "--dir", dir]);
    assert.equal(val.status, 0, `examples/${name} manifest validation failed: ${val.stdout} ${val.stderr}`);
    const parsed = JSON.parse(val.stdout) as { ok: boolean; kind: string; id: string };
    assert.equal(parsed.ok, true);
    assert.equal(parsed.kind, "program");
    assert.equal(parsed.id, `examples/${name}`);

    assert.equal(existsSync(join(dir, "intent.md")), true, `examples/${name} missing intent.md`);

    const files = walkRelFiles(dir);
    assert.ok(
      files.some((f) => /^src\/(x86_64|aarch64|wasm32)\/[^/]+\.hex$/.test(f)),
      `examples/${name} must contain at least one src/<arch>/*.hex file`,
    );
    assert.ok(
      files.some((f) => /^tests\/[^/]+\.test\.ts$/.test(f)),
      `examples/${name} must contain at least one tests/*.test.ts suite`,
    );

    for (const rel of files) {
      if (DISALLOWED_BIN_EXT.test(rel)) {
        const key = `${name}/${rel}`;
        assert.ok(
          ALLOWED_COMMITTED_BINARIES.has(key),
          `disallowed committed binary in examples/${key} (only the ocean-wasm and fireworks modules are permitted)`,
        );
      }
      if (/^specs\/[^/]+\.spec\.json$/.test(rel)) {
        const sp = runCli(["--experimental=prove", "spec-check", "--spec", join(dir, rel)]);
        assert.equal(sp.status, 0, `examples/${name}/${rel} spec-check failed: ${sp.stdout} ${sp.stderr}`);
      }
    }
  }

  assert.ok(migrated.includes("ocean-wasm"), "expected examples/ocean-wasm to be migrated");
  assert.ok(migrated.includes("fireworks"), "expected examples/fireworks to be migrated");
  assert.ok(migrated.includes("ocean"), "expected examples/ocean to be migrated");
  assert.ok(migrated.includes("render3d"), "expected examples/render3d to be migrated");
});

test("zero test --scripts runs migrated examples/ocean-wasm suite end to end", () => {
  const prevKey = process.env.ZEROLANG_KEY_FILE;
  process.env.ZEROLANG_KEY_FILE = "";
  try {
    const res = runCli(["test", "--scripts", "--dir", join(EXAMPLES_DIR, "ocean-wasm")]);
    const report = JSON.parse(res.stdout) as { ok: boolean; code: string; passed: number; failed: number };
    if (res.status === 1 && report.code === "test-script-unsafe") {
      // Host lacks OS filesystem isolation (e.g. bwrap/sandbox-exec); verify the example suite directly.
      const direct = spawnSync(
        process.execPath,
        ["--test", join(EXAMPLES_DIR, "ocean-wasm", "tests", "ocean-wasm.test.ts")],
        { cwd: ROOT, encoding: "utf8", timeout: 60_000 },
      );
      assert.equal(direct.status, 0, direct.stdout + direct.stderr);
      return;
    }
    assert.equal(res.status, 0, res.stdout + res.stderr);
    assert.equal(report.ok, true);
    assert.equal(report.passed, 1);
    assert.equal(report.failed, 0);
  } finally {
    if (prevKey !== undefined) process.env.ZEROLANG_KEY_FILE = prevKey;
    else delete process.env.ZEROLANG_KEY_FILE;
  }
});
