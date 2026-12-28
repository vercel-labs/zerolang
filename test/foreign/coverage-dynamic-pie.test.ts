/**
 * Real-compiler integration tests for opt-in unverified foreign ELF64 coverage collection
 * (`zero coverage --elf <path> --unverified`) on dynamically linked PIE clang and rustc binaries.
 */
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { existsSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";

import type { CoverageSummaryReport } from "../../src/coverage/types.ts";
import { ROOT, runCli } from "../harness.ts";

function hasTool(name: string): boolean {
  return spawnSync("which", [name], { encoding: "utf8" }).status === 0;
}

test("foreign compilers: zero coverage --elf --unverified collects real dynamic-PIE coverage on clang and rustc binaries", (t) => {
  if (process.platform !== "linux" || process.arch !== "x64") {
    t.skip("requires linux-x86_64 host");
    return;
  }
  if (!existsSync(join(ROOT, "dist", "guest-debug"))) {
    t.skip("dist/guest-debug not built");
    return;
  }
  const hasClang = hasTool("clang");
  const hasRustc = hasTool("rustc");
  if (!hasClang && !hasRustc) {
    t.skip("neither clang nor rustc is on PATH");
    return;
  }

  const dir = mkdtempSync(join(tmpdir(), "zerolang-foreign-cov-dyn-"));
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
          "  uint8_t buf[32];",
          "  ssize_t n = read(0, buf, sizeof(buf));",
          "  if (n < 0) n = 0;",
          "  uint8_t out = (uint8_t)(sum_bytes(buf, (uint64_t)n) & 0xff);",
          "  (void)write(1, &out, 1);",
          "  return 0;",
          "}",
          "",
        ].join("\n"),
      );
      const cc = spawnSync("clang", ["-O2", "-fPIE", "-pie", "-o", cBin, cSrc], { encoding: "utf8" });
      assert.equal(cc.status, 0, cc.stderr || cc.stdout);

      // Whole-binary unverified dynamic-PIE coverage (auto-detects dynamic-pie + runtime-libc, breaks at main)
      const wholeRes = runCli([
        "coverage",
        "--elf",
        cBin,
        "--unverified",
        "--stdin-hex",
        "68656c6c6f",
        "--allow-no-namespaces",
      ]);
      assert.equal(wholeRes.status, 0, wholeRes.stderr + wholeRes.stdout);
      const report = JSON.parse(wholeRes.stdout) as CoverageSummaryReport;
      assert.equal(report.ok, true);
      assert.equal(report.unverified, true);
      assert.equal(report.whole_image_verified, false);
      assert.equal(report.verification_subject_digest, null);
      assert.ok(report.summary.instructions.covered > 0, "expected real dynamic-PIE instructions covered");
      assert.ok(report.summary.routines.covered >= 2, "expected both main and sum_bytes covered");
    }

    if (hasRustc) {
      const rsSrc = join(dir, "prog.rs");
      const rsBin = join(dir, "prog_rs");
      writeFileSync(
        rsSrc,
        [
          "use std::io::{self, Read, Write};",
          "#[unsafe(no_mangle)]",
          "#[inline(never)]",
          "pub extern \"C\" fn sum_bytes(ptr: *const u8, len: usize) -> u64 {",
          "    let mut acc: u64 = 0;",
          "    let mut i: usize = 0;",
          "    while i < len { acc = acc.wrapping_add(unsafe { *ptr.add(i) } as u64); i += 1; }",
          "    acc",
          "}",
          "fn main() {",
          "    let mut buf = [0u8; 32];",
          "    let n = io::stdin().read(&mut buf).unwrap_or(0);",
          "    let s = sum_bytes(buf.as_ptr(), n);",
          "    let out = [(s & 0xff) as u8];",
          "    let _ = io::stdout().write_all(&out);",
          "}",
          "",
        ].join("\n"),
      );
      const rc = spawnSync("rustc", ["-O", "-o", rsBin, rsSrc], { encoding: "utf8" });
      assert.equal(rc.status, 0, rc.stderr || rc.stdout);

      // Single-symbol --run-elf dynamic-PIE coverage on real rustc binary
      const rsRes = runCli([
        "coverage",
        "--elf",
        rsBin,
        "--symbol",
        "sum_bytes",
        "--unverified",
        "--run-elf",
        "--stdin-hex",
        "68656c6c6f",
        "--allow-no-namespaces",
      ]);
      assert.equal(rsRes.status, 0, rsRes.stderr + rsRes.stdout);
      const rsReport = JSON.parse(rsRes.stdout) as CoverageSummaryReport;
      assert.equal(rsReport.ok, true);
      assert.equal(rsReport.unverified, true);
      assert.equal(rsReport.whole_image_verified, false);
      assert.equal(rsReport.verification_subject_digest, null);
      assert.ok(rsReport.summary.instructions.covered > 0, "expected real rustc sum_bytes instructions covered");
      assert.equal(rsReport.summary.routines.covered, 1);
    }
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
