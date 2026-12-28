/**
 * Real-compiler integration tests for `zero inspect-elf` across clang, rustc, and go
 * binaries when those toolchains are available on PATH.
 */
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";

import { INSPECT_ELF_SCHEMA, type InspectElfReport } from "../../src/foreign/inspect-elf.ts";
import { runCli } from "../harness.ts";

function hasTool(name: string): boolean {
  return spawnSync("which", [name], { encoding: "utf8" }).status === 0;
}

test("foreign compilers: zero inspect-elf reports honest tiered facts on clang, rustc, and stripped go binaries", (t) => {
  if (process.platform !== "linux" || process.arch !== "x64") {
    t.skip("requires linux-x86_64 host");
    return;
  }
  const hasClang = hasTool("clang");
  const hasRustc = hasTool("rustc");
  const hasGo = hasTool("go");
  if (!hasClang && !hasRustc && !hasGo) {
    t.skip("none of clang, rustc, or go is on PATH");
    return;
  }

  const dir = mkdtempSync(join(tmpdir(), "zerolang-foreign-inspect-"));
  try {
    if (hasClang) {
      const cSrc = join(dir, "prog.c");
      const cBin = join(dir, "prog_c");
      writeFileSync(
        cSrc,
        [
          "#include <stdint.h>",
          "#include <unistd.h>",
          "__attribute__((noinline))",
          "uint64_t sum_bytes(const uint8_t *p, uint64_t n) {",
          "  uint64_t a = 0;",
          "  for (uint64_t i = 0; i < n; i++) a += p[i];",
          "  return a;",
          "}",
          "int main(void) {",
          "  uint8_t b[4] = {1, 2, 3, 4};",
          "  uint8_t o = (uint8_t)sum_bytes(b, 4);",
          "  return write(1, &o, 1) == 1 ? 0 : 1;",
          "}",
          "",
        ].join("\n"),
      );
      const cc = spawnSync("clang", ["-O2", "-fPIE", "-pie", "-Wl,-z,relro,-z,now", "-o", cBin, cSrc], { encoding: "utf8" });
      assert.equal(cc.status, 0, cc.stderr || cc.stdout);

      const res = runCli(["inspect-elf", "--elf", cBin, "--symbol", "sum_bytes"]);
      assert.equal(res.status, 0, res.stderr + res.stdout);
      const report = JSON.parse(res.stdout) as InspectElfReport;
      assert.equal(report.schema, INSPECT_ELF_SCHEMA);
      assert.equal(report.whole_image_verified, false);
      assert.equal(report.binary_class, "dynamic-pie");
      assert.equal(report.recommended_elf_mode, "dynamic-pie");
      assert.equal(report.recommended_allow_syscalls, "runtime-libc");
      assert.equal(report.tiers.container, "hardening-verified");
      assert.equal(report.container.hardening.relro, "full");
      assert.equal(report.tiers.leaf_audit, "all-verified");
      assert.equal(report.leaf_audit.symbols[0]?.tier, "verified-leaf");
    }

    if (hasRustc) {
      const rsSrc = join(dir, "prog.rs");
      const rsBin = join(dir, "prog_rs");
      writeFileSync(
        rsSrc,
        [
          "#[unsafe(no_mangle)]",
          "#[inline(never)]",
          "pub extern \"C\" fn sum_bytes(ptr: *const u8, len: usize) -> u64 {",
          "    let mut acc: u64 = 0;",
          "    let mut i: usize = 0;",
          "    while i < len { acc = acc.wrapping_add(unsafe { *ptr.add(i) } as u64); i += 1; }",
          "    acc",
          "}",
          "fn main() { let b = [1u8, 2, 3]; println!(\"{}\", sum_bytes(b.as_ptr(), b.len())); }",
          "",
        ].join("\n"),
      );
      const rc = spawnSync("rustc", ["-O", "-o", rsBin, rsSrc], { encoding: "utf8" });
      assert.equal(rc.status, 0, rc.stderr || rc.stdout);

      const res = runCli(["inspect-elf", "--elf", rsBin, "--symbol", "sum_bytes"]);
      assert.equal(res.status, 0, res.stderr + res.stdout);
      const report = JSON.parse(res.stdout) as InspectElfReport;
      assert.equal(report.whole_image_verified, false);
      assert.equal(report.binary_class, "dynamic-pie");
      assert.equal(report.tiers.container, "hardening-verified");
      assert.equal(report.tiers.leaf_audit, "all-verified");
      assert.equal(report.leaf_audit.symbols[0]?.tier, "verified-leaf");
    }

    if (hasGo) {
      const goSrc = join(dir, "prog.go");
      const goBin = join(dir, "prog_go");
      writeFileSync(
        goSrc,
        [
          "package main",
          "//go:noinline",
          "func sumBytes(b []byte) uint64 {",
          "  var a uint64",
          "  for i := 0; i < len(b); i++ { a += uint64(b[i]) }",
          "  return a",
          "}",
          "func main() { _ = sumBytes([]byte{1, 2, 3}) }",
          "",
        ].join("\n"),
      );
      const gc = spawnSync("go", ["build", "-ldflags=-s -w", "-o", goBin, goSrc], {
        encoding: "utf8",
        env: { ...process.env, CGO_ENABLED: "0" },
      });
      assert.equal(gc.status, 0, gc.stderr || gc.stdout);

      const res = runCli([
        "inspect-elf",
        "--elf",
        goBin,
        "--symbol",
        "main.sumBytes",
        "--caller-stack-bytes",
        "64",
      ]);
      assert.equal(res.status, 0, res.stderr + res.stdout);
      const report = JSON.parse(res.stdout) as InspectElfReport;
      assert.equal(report.whole_image_verified, false);
      assert.equal(report.recommended_allow_syscalls, "runtime-go");
      assert.equal(report.symbols.source_table, "gopclntab");
      assert.equal(report.leaf_audit.abi, "go-internal");
      assert.equal(report.tiers.leaf_audit, "all-verified");
      assert.equal(report.leaf_audit.symbols[0]?.tier, "verified-leaf");
    }
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
