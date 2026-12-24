import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

const ZERO_BIN = process.env["ZERO_BIN"] ?? "";

function runCli(args: readonly string[]): { status: number; stdout: string; stderr: string } {
  const env = { ...process.env, ZERO_OUTPUT: "full" };
  const res =
    ZERO_BIN !== ""
      ? spawnSync(ZERO_BIN, args, { encoding: "utf8", env })
      : spawnSync(process.execPath, ["src/cli.ts", ...args], { encoding: "utf8", env });
  return {
    status: res.status ?? -1,
    stdout: res.stdout ?? "",
    stderr: res.stderr ?? "",
  };
}

const X64_SUM_LEAF = [
  "0000: 31 c0          ; xor eax, eax",
  "0002: 48 85 f6       ; test rsi, rsi",
  "0005: 74 11          ; jz done",
  "0007: 31 d2          ; xor edx, edx",
  "0009: 0f b6 0c 17    ; loop: movzx ecx, byte [rdi+rdx]",
  "000d: 48 01 c8       ; add rax, rcx",
  "0010: 48 ff c2       ; inc rdx",
  "0013: 48 39 f2       ; cmp rdx, rsi",
  "0016: 72 f1          ; jb loop",
  "0018: c3             ; done: ret",
].join("\n");

const ARM64_LE32_SUM_LEAF = [
  "; word-order: le32",
  "0000: aa0003e3 ; mov x3, x0",
  "0004: d2800000 ; mov x0, #0",
  "0008: b40000e1 ; cbz x1, done",
  "000c: d2800002 ; mov x2, #0",
  "0010: 38626864 ; loop: ldrb w4, [x3, x2]",
  "0014: 8b040000 ; add x0, x0, x4",
  "0018: 91000442 ; add x2, x2, #1",
  "001c: eb01005f ; cmp x2, x1",
  "0020: 54ffff83 ; b.lo loop",
  "0024: d65f03c0 ; done: ret",
].join("\n");

test("run-leaf --file and --case/--cases verify and test multiple x86-64 and AArch64 cases in one call", () => {
  const dir = mkdtempSync(join(tmpdir(), "zerolang-batch-leaf-"));
  try {
    const x64File = join(dir, "sum_x64.hex");
    const armFile = join(dir, "sum_arm64.hex");
    const casesFile = join(dir, "cases.json");
    writeFileSync(x64File, X64_SUM_LEAF + "\n");
    writeFileSync(armFile, ARM64_LE32_SUM_LEAF + "\n");
    writeFileSync(
      casesFile,
      JSON.stringify({
        cases: [
          { name: "empty", stdin_hex: "", stdout: "0\n", exit: 0 },
          { name: "abc", stdin_hex: "616263", stdout: "294\n", exit: 0 },
        ],
      }),
    );

    // 1. x86-64 --file + repeatable --case with expected values + --compact.
    const x64Pass = runCli([
      "run-leaf",
      "--file",
      x64File,
      "--case",
      "=0",
      "--case",
      "61=97",
      "--case",
      "616263=294",
      "--compact",
    ]);
    assert.equal(x64Pass.status, 0, x64Pass.stderr);
    assert.equal(x64Pass.stdout.trimEnd().includes("\n"), false);
    const x64Obj = JSON.parse(x64Pass.stdout) as { ok: boolean; verified: boolean; cases: number; passed: number };
    assert.equal(x64Obj.ok, true);
    assert.equal(x64Obj.verified, true);
    assert.equal(x64Obj.cases, 3);
    assert.equal(x64Obj.passed, 3);

    // 2. --case without expected values returns results array under --compact.
    const noExp = runCli(["run-leaf", "--file", x64File, "--case", "", "--case", "616263", "--compact"]);
    assert.equal(noExp.status, 0, noExp.stderr);
    const noExpObj = JSON.parse(noExp.stdout) as { ok: boolean; results: Array<{ resultDec: string }> };
    assert.equal(noExpObj.ok, true);
    assert.equal(noExpObj.results.length, 2);
    assert.equal(noExpObj.results[0]?.resultDec, "0");
    assert.equal(noExpObj.results[1]?.resultDec, "294");

    // 3. Mismatch exits 1 and reports failed case details.
    const mismatch = runCli(["run-leaf", "--file", x64File, "--case", "616263=999", "--compact"]);
    assert.equal(mismatch.status, 1);
    const mmObj = JSON.parse(mismatch.stdout) as { ok: boolean; passed: number; failed: Array<{ expected: string; resultDec: string }> };
    assert.equal(mmObj.ok, false);
    assert.equal(mmObj.passed, 0);
    assert.equal(mmObj.failed.length, 1);
    assert.equal(mmObj.failed[0]?.expected, "999");
    assert.equal(mmObj.failed[0]?.resultDec, "294");

    // 4. --cases JSON file works identically.
    const fromFile = runCli(["run-leaf", "--file", x64File, "--cases", casesFile, "--compact"]);
    assert.equal(fromFile.status, 0, fromFile.stderr);
    assert.equal((JSON.parse(fromFile.stdout) as { passed: number }).passed, 2);

    // 5. AArch64 `; word-order: le32` --file + --case works without manual byte swapping.
    const armPass = runCli([
      "run-leaf",
      "--target",
      "linux-aarch64",
      "--file",
      armFile,
      "--case",
      "=0",
      "--case",
      "616263=294",
      "--compact",
    ]);
    assert.equal(armPass.status, 0, armPass.stderr);
    assert.equal((JSON.parse(armPass.stdout) as { ok: boolean; passed: number }).passed, 2);

    // 6. Negative: word-order: le32 without --target linux-aarch64 exits 2.
    assert.equal(runCli(["run-leaf", "--file", armFile, "--case", "=0"]).status, 2);

    // 7. Negative: unverified leaf still refuses with exit 1.
    const badFile = join(dir, "bad.hex");
    writeFileSync(badFile, "0000: 0f 05 c3 ; syscall; ret\n");
    const unv = runCli(["run-leaf", "--file", badFile, "--case", "=0", "--compact"]);
    assert.equal(unv.status, 1);
    assert.equal((JSON.parse(unv.stdout) as { error: string }).error, "unverified");

    // 8. Negative: incompatible flag combinations exit 2.
    assert.equal(runCli(["run-leaf", "--file", x64File, "--stdin-hex", "61", "--case", "=0"]).status, 2);
    assert.equal(runCli(["trace-leaf", "--file", x64File, "--case", "=0"]).status, 2);
    assert.equal(runCli(["run-leaf", "--file", x64File, "--code-hex", "31c0c3", "--case", "=0"]).status, 2);
    assert.equal(runCli(["run-leaf", "--file", x64File, "--case", "zz=0"]).status, 2);
    assert.equal(runCli(["run-leaf", "--file", x64File, "--case", "6g=6"]).status, 2);
    assert.equal(runCli(["run-leaf", "--file", x64File, "--case", "-1=255"]).status, 2);
    assert.equal(runCli(["run-leaf", "--file", x64File, "--case", "+1=1"]).status, 2);
    assert.equal(runCli(["run-leaf", "--file", x64File, "--stdin-hex", "6g"]).status, 2);
    assert.equal(runCli(["run-leaf", "--file", x64File, "--case", "61=notanumber"]).status, 2);
    // Space-separated hex bytes remain accepted on --code-hex and --case.
    assert.equal(runCli(["run-leaf", "--code-hex", "31 c0 c3", "--case", "61 62=0", "--compact"]).status, 0);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("catalog search, catalog show, and observe --compact emit concise single-line summaries", () => {
  const srchFull = runCli(["catalog", "search", "--q", "fnv", "--target", "linux-x86_64"]);
  const srchCmp = runCli(["catalog", "search", "--q", "fnv", "--target", "linux-x86_64", "--compact"]);
  assert.equal(srchFull.status, 0);
  assert.equal(srchCmp.status, 0, srchCmp.stderr);
  assert.equal(srchCmp.stdout.trimEnd().includes("\n"), false);
  assert.ok(srchCmp.stdout.length < srchFull.stdout.length);
  const srchObj = JSON.parse(srchCmp.stdout) as { ok: boolean; matches: Array<{ id: string; bytes: number }> };
  assert.equal(srchObj.ok, true);
  assert.ok(srchObj.matches.length >= 1);
  assert.ok(srchObj.matches[0]?.id.includes("@"));

  const showFull = runCli(["catalog", "show", "--id", "core/fnv1a_64@0.0.0", "--hex"]);
  const showCmp = runCli(["catalog", "show", "--id", "core/fnv1a_64@0.0.0", "--hex", "--compact"]);
  assert.equal(showFull.status, 0);
  assert.equal(showCmp.status, 0, showCmp.stderr);
  assert.equal(showCmp.stdout.trimEnd().includes("\n"), false);
  assert.ok(showCmp.stdout.length < showFull.stdout.length);
  const showObj = JSON.parse(showCmp.stdout) as { ok: boolean; id: string; hex?: string; params: string[] };
  assert.equal(showObj.ok, true);
  assert.equal(showObj.id, "core/fnv1a_64@0.0.0");
  assert.equal(typeof showObj.hex, "string");
  assert.ok(showObj.params.length >= 1);

  const dir = mkdtempSync(join(tmpdir(), "zerolang-obs-compact-"));
  try {
    const proj = join(dir, "demo");
    assert.equal(runCli(["new", proj, "--template", "elf64-pie"]).status, 0);
    const obsFull = runCli(["observe", "--project", proj, "--range", "leaf_main"]);
    const obsCmp = runCli(["observe", "--project", proj, "--range", "leaf_main", "--compact"]);
    assert.equal(obsFull.status, 0);
    assert.equal(obsCmp.status, 0, obsCmp.stderr);
    assert.equal(obsCmp.stdout.trimEnd().includes("\n"), false);
    assert.ok(obsCmp.stdout.length * 2 < obsFull.stdout.length);
    const obsObj = JSON.parse(obsCmp.stdout) as { ok: boolean; range_id: string; instructions: number };
    assert.equal(obsObj.ok, true);
    assert.equal(obsObj.range_id, "leaf_main");
    assert.equal(typeof obsObj.instructions, "number");

    // Negative: observe --flow --compact exits 2.
    assert.equal(runCli(["observe", "--project", proj, "--range", "leaf_main", "--flow", "--compact"]).status, 2);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
