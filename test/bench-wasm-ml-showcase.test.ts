import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";

import { formatSpeedDelta, runShowcase } from "../bench/wasm-ml-showcase/harness.ts";
import { parseHexInput } from "../src/verify/parse-hex.ts";
import {
  WASM32_KERNEL_PROFILE,
  WASM32_KERNEL_THREADS_PROFILE,
  verifyWasmModuleLeaf,
} from "../src/wasm/index.ts";
import { ROOT, runCli } from "./harness.ts";

const KERNELS_HEX = join(ROOT, "bench/wasm-ml-showcase/src/wasm32/ml_kernels.hex");

test("ml_kernels.hex passes fmt/lint, verifies under unshared and shared strict kernel profiles with 1-byte diff, and fails closed on wrong sharedness", () => {
  assert.equal(runCli(["fmt", "--target", "wasm32", "--file", KERNELS_HEX, "--check"]).status, 0);
  assert.equal(runCli(["lint", "--target", "wasm32", "--file", KERNELS_HEX]).status, 0);

  const parsed = parseHexInput(readFileSync(KERNELS_HEX, "utf8"));
  assert.equal(parsed.ok, true);
  if (!parsed.ok) return;
  const unshared = parsed.bytes;
  assert.equal(unshared.length, 1772);

  // Positive: unshared verifies under kernel-v1, shared (1-byte flip at 0x3d) verifies under kernel-threads-v1
  const vUnshared = verifyWasmModuleLeaf(unshared, { profile: WASM32_KERNEL_PROFILE });
  assert.equal(vUnshared.ok, true);
  const shared = unshared.slice();
  assert.equal(shared[0x3d], 0x01);
  shared[0x3d] = 0x03;
  const vShared = verifyWasmModuleLeaf(shared, { profile: WASM32_KERNEL_THREADS_PROFILE });
  assert.equal(vShared.ok, true);

  // Negative: wrong sharedness fails closed under the opposite profile
  assert.equal(verifyWasmModuleLeaf(unshared, { profile: WASM32_KERNEL_THREADS_PROFILE }).ok, false);
  assert.equal(verifyWasmModuleLeaf(shared, { profile: WASM32_KERNEL_PROFILE }).ok, false);
});

test("end-to-end 4-thread LLM + Image showcase harness runs A/B and A/A with 0 fallbacks, bit-exact Q4_K/Q4_0 rows, <=1e-4 FP error, and N× faster/slower formatting", async () => {
  const tmp = mkdtempSync(join(tmpdir(), "zl-ml-showcase-test-"));
  try {
    const abJsonl = join(tmp, "ab.jsonl");
    const ab = await runShowcase({ preset: "smoke", mode: "ab", threads: 4, iters: 4, warmup: 1, outJsonl: abJsonl });
    assert.equal(ab.schema, "zerolang-wasm-ml-showcase-v1");
    assert.equal(ab.threads, 4);
    assert.equal(ab.fallbacks, 0);
    assert.equal(ab.verification.catalogBundlesValidated, 11);
    assert.equal(ab.verification.siblingDiffBytes, 1);
    assert.equal(ab.verification.unsharedProfileVerified, true);
    assert.equal(ab.verification.sharedProfileVerified, true);
    assert.equal(ab.correctness.llmQ4KBitExactRows, 256);
    assert.equal(ab.correctness.llmQ40BitExactRows, 256);
    assert.ok(ab.correctness.llmMaxLogitErr <= 1e-4);
    assert.ok(ab.correctness.imageMaxConvErr <= 1e-4);
    assert.ok(ab.correctness.imageCatalogCrossCheckMaxErr <= 1e-4);
    assert.ok(ab.timings.length >= 2);
    const speedRe = /^\d+\.\d{2}× (faster|slower)$/;
    for (const t of ab.timings) {
      assert.match(t.speedDelta, speedRe);
      assert.match(t.ci95Low, speedRe);
      assert.match(t.ci95High, speedRe);
    }
    const rawLines = readFileSync(abJsonl, "utf8").trim().split("\n");
    assert.equal(rawLines.length, ab.timings.length * 4);

    // A/A noise-floor calibration mode
    const aa = await runShowcase({ preset: "smoke", mode: "aa", threads: 4, iters: 2, warmup: 1 });
    assert.equal(aa.mode, "aa");
    assert.equal(aa.fallbacks, 0);
    assert.equal(aa.timings.length, 2);
    for (const t of aa.timings) {
      assert.match(t.speedDelta, speedRe);
    }
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }

  assert.equal(formatSpeedDelta(20, 10), "2.00× faster");
  assert.equal(formatSpeedDelta(10, 20), "2.00× slower");

  // Negative validation regressions: non-numeric / out-of-range --threads must fail closed instead of hanging
  await assert.rejects(() => runShowcase({ preset: "smoke", threads: Number.NaN }), /threads must be an integer/);
  await assert.rejects(() => runShowcase({ preset: "smoke", threads: 0 }), /threads must be an integer/);
  await assert.rejects(() => runShowcase({ preset: "smoke", iters: Number.NaN }), /iters must be an integer/);
  const badCli = spawnSync(
    process.execPath,
    [join(ROOT, "bench/wasm-ml-showcase/harness.ts"), "--threads", "abc"],
    { encoding: "utf8" },
  );
  assert.equal(badCli.status, 2);
  assert.match(badCli.stderr, /--threads must be an integer/);
});
