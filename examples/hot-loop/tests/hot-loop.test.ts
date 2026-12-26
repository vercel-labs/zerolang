import assert from "node:assert/strict";
import { dirname, join } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";

import { buildGuest } from "../../../src/host/guest-exec.ts";
import { runCli } from "../../../test/harness.ts";

const DIR = dirname(fileURLToPath(import.meta.url));
const HEX_PATH = join(DIR, "..", "src", "x86_64", "adler32_avx2.hex");

test("hot-loop Adler-32 AVX2 leaf verifies, lints, and passes RFC 1950 cases", () => {
  const ver = runCli(["verify-leaf", "--profile", "zerolang-avx2-v1", "--file", HEX_PATH]);
  assert.equal(ver.status, 0, ver.stdout + ver.stderr);
  const verJson = JSON.parse(ver.stdout) as { ok: boolean; bytes?: number; leaf?: { bytes: number } };
  assert.equal(verJson.ok, true);
  assert.equal(verJson.bytes ?? verJson.leaf?.bytes, 474);

  const lint = runCli(["lint", "--file", HEX_PATH]);
  assert.equal(lint.status, 0, lint.stdout + lint.stderr);
  assert.equal((JSON.parse(lint.stdout) as { ok: boolean }).ok, true);

  if (process.platform === "linux" && process.arch === "x64") {
    const built = buildGuest();
    assert.equal(built.error, "", `guest-exec build failed: ${built.detail}`);
    const run = runCli([
      "run-leaf",
      "--profile",
      "zerolang-avx2-v1",
      "--file",
      HEX_PATH,
      "--case",
      "=1",
      "--case",
      "61=6422626",
      "--case",
      "616263=38600999",
      "--case",
      "57696b697065646961=300286872",
    ]);
    assert.equal(run.status, 0, run.stdout + run.stderr);
    const runJson = JSON.parse(run.stdout) as { ok: boolean; passed: number; cases: number };
    assert.equal(runJson.ok, true);
    assert.equal(runJson.passed, 4);
    assert.equal(runJson.cases, 4);
  }
});
