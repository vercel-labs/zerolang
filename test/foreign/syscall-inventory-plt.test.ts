/**
 * Real-compiler tests for `zero syscalls-inventory --elf` on dynamically linked clang PIE
 * binaries: verifies PLT/GOT libc wrapper resolution (`puts`/`write`, `fopen`/`openat`,
 * `system`/`execve` forbidden detection) AND zero false positives on `0f 05` / `cd 80` bytes
 * embedded inside instruction immediates/displacements.
 */
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";

import type { ForeignSyscallInventoryReport } from "../../src/foreign/syscall-inventory.ts";
import { runCli } from "../harness.ts";

function hasTool(name: string): boolean {
  return spawnSync("which", [name], { encoding: "utf8" }).status === 0;
}

test("foreign clang: syscalls-inventory resolves libc PLT/GOT calls and filters embedded 0f 05 immediate false positives", (t) => {
  if (process.platform !== "linux" || process.arch !== "x64" || !hasTool("clang")) {
    t.skip("requires Linux x86-64 with clang");
    return;
  }
  const dir = mkdtempSync(join(tmpdir(), "zerolang-plt-inv-"));
  try {
    const cSrc = join(dir, "libc_calls.c");
    const cBin = join(dir, "libc_calls");
    writeFileSync(
      cSrc,
      [
        "#include <stdint.h>",
        "#include <stdio.h>",
        "#include <stdlib.h>",
        "__attribute__((noinline)) uint32_t has_embedded_bytes(uint32_t x) {",
        "  // Immediate 0x0000050f embeds 0f 05 inside a mov/add instruction; must NOT be reported as a syscall site.",
        "  return (x ^ 0x0000050fu) + 0x000080cdu;",
        "}",
        "__attribute__((noinline)) void run_libc(int flag) {",
        '  puts("hello");',
        "  if (flag > 10) {",
        '    FILE *f = fopen("/dev/null", "r");',
        "    if (f) fclose(f);",
        "  }",
        "  if (flag > 20) {",
        '    (void)system("true");',
        "  }",
        "}",
        "int main(int argc, char **argv) {",
        "  (void)argv;",
        "  run_libc(argc);",
        "  return (int)(has_embedded_bytes((uint32_t)argc) & 1u);",
        "}",
        "",
      ].join("\n"),
    );
    const cc = spawnSync("clang", ["-O2", "-fPIE", "-pie", "-o", cBin, cSrc], { encoding: "utf8" });
    assert.equal(cc.status, 0, cc.stderr || cc.stdout);

    // 1. Embedded 0f 05 / cd 80 inside `has_embedded_bytes` must be filtered out (0 raw syscall sites).
    const embRes = runCli(["syscalls-inventory", "--elf", cBin, "--match", "has_embedded_bytes"]);
    assert.equal(embRes.status, 0, embRes.stderr + embRes.stdout);
    const embRep = JSON.parse(embRes.stdout) as ForeignSyscallInventoryReport;
    assert.equal(embRep.ok, true);
    assert.equal(embRep.site_count, 0, `expected 0 false-positive sites, got ${JSON.stringify(embRep.sites)}`);
    assert.ok(embRep.false_positive_bytes_filtered >= 1, "expected embedded 0f 05 / cd 80 bytes to be counted as filtered");

    // 2. Dynamic libc PLT/GOT calls in `run_libc` resolve puts, fopen, fclose, and system (-> forbidden execve).
    const libcRes = runCli(["syscalls-inventory", "--elf", cBin, "--match", "run_libc"]);
    assert.equal(libcRes.status, 0, libcRes.stderr + libcRes.stdout);
    const libcRep = JSON.parse(libcRes.stdout) as ForeignSyscallInventoryReport;
    assert.equal(libcRep.ok, true);
    assert.ok(libcRep.plt_call_count >= 3, `expected >= 3 PLT/GOT calls, got ${String(libcRep.plt_call_count)}`);
    const symNames = libcRep.imported_symbols.map((s) => s.symbol);
    assert.ok(symNames.some((n) => n.startsWith("puts")), `expected puts in ${JSON.stringify(symNames)}`);
    assert.ok(symNames.some((n) => n.startsWith("fopen")), `expected fopen in ${JSON.stringify(symNames)}`);
    assert.ok(symNames.some((n) => n.startsWith("system")), `expected system in ${JSON.stringify(symNames)}`);
    assert.ok(libcRep.conditional_syscalls.includes("write"));
    assert.ok(libcRep.conditional_syscalls.includes("openat"));
    assert.ok(libcRep.forbidden_candidates.includes("execve"), `expected execve in forbidden_candidates: ${JSON.stringify(libcRep.forbidden_candidates)}`);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
