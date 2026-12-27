/**
 * Real-compiler tests for `zero disassemble --elf --symbol` on x86-64-v3 binaries compiled
 * with clang and rustc (exercising VEX FP/FMA3, TLS fs:, indirect calls, shld/shrd, and 16-bit/66 forms).
 */
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";

import { parseForeignElf } from "../../src/foreign/elf-symbols.ts";
import { runCli } from "../harness.ts";

function hasTool(name: string): boolean {
  return spawnSync("which", [name], { encoding: "utf8" }).status === 0;
}

test("foreign clang & rustc -march=x86-64-v3: zero disassemble --elf --symbol decodes VEX, fs:, indirect call, and shld", (t) => {
  if (process.platform !== "linux" || process.arch !== "x64") {
    t.skip("requires Linux x86-64 host");
    return;
  }
  const hasClang = hasTool("clang");
  const hasRustc = hasTool("rustc");
  if (!hasClang && !hasRustc) {
    t.skip("neither clang nor rustc is on PATH");
    return;
  }
  const dir = mkdtempSync(join(tmpdir(), "zerolang-x64-v3-disasm-"));
  try {
    if (hasClang) {
      const cSrc = join(dir, "v3.c");
      const cBin = join(dir, "v3_clang");
      writeFileSync(
        cSrc,
        [
          "#include <stdint.h>",
          "#include <stdio.h>",
          "__thread uint64_t tls_acc = 7;",
          "typedef uint64_t (*fn_t)(uint64_t);",
          "__attribute__((noinline)) uint64_t helper(uint64_t x) { return x + 1; }",
          "__attribute__((noinline)) double fp_work(double a, double b, float c) { return (a * b + (double)c) / (a - b + 1.0); }",
          "__attribute__((noinline)) uint64_t ind_call(fn_t f, uint64_t x) { return f(x) + tls_acc; }",
          "__attribute__((noinline)) uint64_t shift128(unsigned __int128 x) { return (uint64_t)(x >> 13) ^ (uint64_t)((x << 7) >> 64); }",
          "int main(int argc, char **argv) {",
          "  (void)argv;",
          '  printf("%g %lu %lu\\n", fp_work(argc, 2.5, 1.5f), ind_call(helper, argc), shift128((unsigned __int128)argc * 0x123456789abcdefULL));',
          "  return 0;",
          "}",
          "",
        ].join("\n"),
      );
      const cc = spawnSync("clang", ["-O2", "-march=x86-64-v3", "-fPIE", "-pie", "-o", cBin, cSrc], { encoding: "utf8" });
      assert.equal(cc.status, 0, cc.stderr || cc.stdout);
      for (const sym of ["helper", "fp_work", "ind_call", "shift128", "main"]) {
        const res = runCli(["disassemble", "--elf", cBin, "--symbol", sym]);
        assert.equal(res.status, 0, `clang ${sym}: ${res.stderr}${res.stdout}`);
        const json = JSON.parse(res.stdout) as { ok: boolean; count: number };
        assert.equal(json.ok, true);
        assert.ok(json.count > 0);
      }
    }

    if (hasRustc) {
      const rsSrc = join(dir, "audit.rs");
      const rsBin = join(dir, "audit_rs");
      writeFileSync(
        rsSrc,
        [
          "#[inline(never)] pub fn fp_sum(xs: &[f64]) -> f64 { xs.iter().copied().fold(0.0, |a, b| a * 1.01 + b) }",
          "#[inline(never)] pub fn sh128(x: u128) -> u64 { ((x >> 13) ^ (x << 7 >> 64)) as u64 }",
          "#[inline(never)] pub fn call_dyn(f: &dyn Fn(u64) -> u64, x: u64) -> u64 { f(x) }",
          "fn main() {",
          "  let a = [1.5f64, 2.5, 3.5, 4.5, 5.5];",
          '  println!("{} {} {}", fp_sum(&a), sh128(1234567890123456789012345), call_dyn(&|x| x + 1, 41));',
          "}",
          "",
        ].join("\n"),
      );
      const rc = spawnSync("rustc", ["-O", "-C", "target-cpu=x86-64-v3", "-o", rsBin, rsSrc], { encoding: "utf8" });
      assert.equal(rc.status, 0, rc.stderr || rc.stdout);
      const parsed = parseForeignElf(new Uint8Array(readFileSync(rsBin)));
      assert.equal(parsed.ok, true);
      if (!parsed.ok) return;
      const syms = parsed.elf.symbols.filter((s) => s.size > 0 && s.executable && /audit/.test(s.name));
      assert.ok(syms.length >= 3, "expected rustc audit symbols");
      for (const s of syms) {
        const res = runCli(["disassemble", "--elf", rsBin, "--symbol", s.name]);
        assert.equal(res.status, 0, `rustc ${s.name}: ${res.stderr}${res.stdout}`);
        assert.equal((JSON.parse(res.stdout) as { ok: boolean }).ok, true);
      }
    }
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
