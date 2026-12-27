/**
 * Real-compiler tests for `verify-leaf --max-leaf-bytes` (on a >4 KiB compiled function)
 * and `--elf-calls auto` (on a real caller/callee pair in a clang-compiled ELF64 binary).
 */
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";

import { runCli } from "../harness.ts";

function hasTool(name: string): boolean {
  return spawnSync("which", [name], { encoding: "utf8" }).status === 0;
}

test("foreign clang: verify-leaf --max-leaf-bytes verifies >4 KiB function and --elf-calls auto verifies direct calls", (t) => {
  if (process.platform !== "linux" || process.arch !== "x64" || !hasTool("clang")) {
    t.skip("requires Linux x86-64 with clang");
    return;
  }
  const dir = mkdtempSync(join(tmpdir(), "zerolang-foreign-calls-"));
  try {
    // Generate a real >5 KiB straight-line mixing function plus a caller -> callee pair.
    const lines: string[] = [
      "#include <stdint.h>",
      "__attribute__((noinline)) uint64_t mix_helper(uint64_t x) {",
      "  x ^= x >> 17;",
      "  x *= 0xed5ad4bbULL;",
      "  x ^= x >> 11;",
      "  return x;",
      "}",
      "__attribute__((noinline)) uint64_t outer_caller(uint64_t x) {",
      "  uint64_t a = mix_helper(x & 0xffffULL);",
      "  return a + 7;",
      "}",
      "__attribute__((noinline)) uint64_t large_mix(uint64_t x) {",
      "  uint64_t a = x ^ 0x9e3779b97f4a7c15ULL;",
    ];
    for (let i = 0; i < 320; i++) {
      lines.push(`  a = (a ^ (a >> ${String(5 + (i % 19))})) * ${String(0x1000001b3 + i * 2)}ULL + ${String(i * 17 + 3)}ULL;`);
    }
    lines.push("  return a;");
    lines.push("}");
    lines.push("int main(int argc, char **argv) { (void)argv; return (int)(outer_caller((uint64_t)argc) ^ large_mix((uint64_t)argc)); }");

    const cSrc = join(dir, "calls.c");
    const cBin = join(dir, "calls_bin");
    writeFileSync(cSrc, lines.join("\n") + "\n");
    const cc = spawnSync("clang", ["-O2", "-fno-inline", "-o", cBin, cSrc], { encoding: "utf8" });
    assert.equal(cc.status, 0, cc.stderr || cc.stdout);

    // 1. large_mix (>4 KiB) fails default 4096 B cap, passes with --max-leaf-bytes 32768.
    const tooSmall = runCli([
      "verify-leaf",
      "--elf", cBin,
      "--symbol", "large_mix",
      "--profile", "zerolang-func-v2",
      "--abi", "sysv",
      "--signature", "u64-to-u64",
    ]);
    assert.equal(tooSmall.status, 1);
    assert.equal((JSON.parse(tooSmall.stdout) as { code: string }).code, "capacity-overflow");

    const bigOk = runCli([
      "verify-leaf",
      "--elf", cBin,
      "--symbol", "large_mix",
      "--profile", "zerolang-func-v2",
      "--max-leaf-bytes", "32768",
      "--abi", "sysv",
      "--signature", "u64-to-u64",
    ]);
    assert.equal(bigOk.status, 0, bigOk.stderr + bigOk.stdout);
    const bigJson = JSON.parse(bigOk.stdout) as { ok: boolean; leaf: { bytes: number } };
    assert.equal(bigJson.ok, true);
    assert.ok(bigJson.leaf.bytes > 4096, `expected large_mix > 4096 bytes, got ${String(bigJson.leaf.bytes)}`);

    // 2. outer_caller calling mix_helper verifies with --elf-calls auto.
    const callOk = runCli([
      "verify-leaf",
      "--elf", cBin,
      "--symbol", "outer_caller",
      "--profile", "zerolang-func-v2",
      "--abi", "sysv",
      "--signature", "u64-to-u64",
      "--elf-calls", "auto",
    ]);
    assert.equal(callOk.status, 0, callOk.stderr + callOk.stdout);
    const callJson = JSON.parse(callOk.stdout) as {
      ok: boolean;
      pinned_call_targets: { symbol: string; verified: boolean }[];
    };
    assert.equal(callJson.ok, true);
    assert.equal(callJson.pinned_call_targets.length, 1);
    assert.equal(callJson.pinned_call_targets[0]!.symbol, "mix_helper");
    assert.equal(callJson.pinned_call_targets[0]!.verified, true);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
