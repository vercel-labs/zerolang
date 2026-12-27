/**
 * Real-compiler tests for `zero verify-elf --layout hardening` on dynamically linked
 * PIE ELF64 binaries (including > 1 MiB images) compiled with clang and rustc.
 */
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";

import { MAX_IMAGE_BYTES, type ElfVerifyResult } from "../../src/verify/elf.ts";
import { runCli } from "../harness.ts";

function hasTool(name: string): boolean {
  return spawnSync("which", [name], { encoding: "utf8" }).status === 0;
}

test("foreign clang & rustc: verify-elf --layout hardening audits dynamic PIE and >1 MiB binaries", (t) => {
  if (process.platform !== "linux") {
    t.skip("requires Linux ELF toolchains");
    return;
  }
  const hasClang = hasTool("clang");
  const hasRustc = hasTool("rustc");
  if (!hasClang && !hasRustc) {
    t.skip("neither clang nor rustc is on PATH");
    return;
  }
  const dir = mkdtempSync(join(tmpdir(), "zerolang-foreign-hardening-"));
  try {
    if (hasClang) {
      const cSrc = join(dir, "large_pie.c");
      const cBin = join(dir, "large_pie");
      writeFileSync(
        cSrc,
        [
          "#include <stdint.h>",
          "const uint8_t large_pad[1200000] = { 1, 2, 3, 4 };",
          "int main(void) { return (int)large_pad[0] - 1; }",
          "",
        ].join("\n"),
      );
      const cc = spawnSync("clang", ["-O2", "-fPIE", "-pie", "-Wl,-z,relro,-z,now", "-o", cBin, cSrc], { encoding: "utf8" });
      assert.equal(cc.status, 0, cc.stderr || cc.stdout);
      assert.ok(statSync(cBin).size > MAX_IMAGE_BYTES, "clang binary should exceed 1 MiB");

      const res = runCli(["verify-elf", "--elf", cBin, "--layout", "hardening"]);
      assert.equal(res.status, 0, res.stderr + res.stdout);
      const report = JSON.parse(res.stdout) as ElfVerifyResult;
      assert.equal(report.ok, true);
      assert.equal(report.whole_image_verified, false);
      assert.equal(report.elf.hardening.nx_stack, true);
      assert.equal(report.elf.hardening.wx, true);
      assert.equal(report.elf.hardening.pie, true);
      assert.equal(report.elf.hardening.has_interp, true);
      assert.equal(report.elf.hardening.has_dynamic, true);
      assert.equal(report.elf.hardening.relro, "full");
    }

    if (hasRustc) {
      const rsSrc = join(dir, "hello.rs");
      const rsBin = join(dir, "hello_rs");
      writeFileSync(rsSrc, 'fn main() { println!("ok"); }\n');
      const rc = spawnSync("rustc", ["-O", "-o", rsBin, rsSrc], { encoding: "utf8" });
      assert.equal(rc.status, 0, rc.stderr || rc.stdout);

      const res = runCli(["verify-elf", "--elf", rsBin, "--layout", "hardening"]);
      assert.equal(res.status, 0, res.stderr + res.stdout);
      const report = JSON.parse(res.stdout) as ElfVerifyResult;
      assert.equal(report.ok, true);
      assert.equal(report.whole_image_verified, false);
      assert.equal(report.elf.hardening.nx_stack, true);
      assert.equal(report.elf.hardening.wx, true);
      assert.equal(report.elf.hardening.pie, true);
      assert.equal(report.elf.hardening.has_interp, true);
    }
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
