/**
 * Verification tests for the `os-cap` runner-capability benchmark suite
 * (`bench/gate-eval/manifest-os-cap.json`, `bench/gate-eval/oracles-os-cap.ts`,
 * and `bench/gate-eval/runner.ts --suite os-cap`).
 */
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";

import {
  OSCAP_EMU1_STARTER_HEX,
  evaluateOsCapTaskDeliverable,
  prepareOsCapTaskWorkspace,
} from "../bench/gate-eval/oracles-os-cap.ts";
import {
  isEvalSuiteId,
  loadSuiteManifest,
  validateSuiteManifest,
} from "../bench/gate-eval/runner.ts";
import { buildGuest } from "../src/host/guest-exec.ts";

const IS_LINUX_X64 = process.platform === "linux" && process.arch === "x64";

const X64_NEWLINE_COUNT_HEX = [
  "0000: 31 c0          ; xor eax, eax",
  "0002: 31 c9          ; xor ecx, ecx",
  "0004: 48 85 f6       ; test rsi, rsi",
  "0007: 74 14          ; jz done",
  "0009: 0f b6 14 0f    ; movzx edx, byte [rdi + rcx]",
  "000d: 83 fa 0a       ; cmp edx, 0x0a",
  "0010: 75 03          ; jne next",
  "0012: 48 ff c0       ; inc rax",
  "0015: 48 ff c1       ; inc rcx",
  "0018: 48 39 f1       ; cmp rcx, rsi",
  "001b: 72 ec          ; jb loop",
  "001d: c3             ; ret",
].join("\n") + "\n";

const X64_XOR_BYTES_HEX = [
  "0000: 31 c0          ; xor eax, eax",
  "0002: 31 c9          ; xor ecx, ecx",
  "0004: 48 85 f6       ; test rsi, rsi",
  "0007: 74 0e          ; jz done",
  "0009: 0f b6 14 0f    ; movzx edx, byte [rdi + rcx]",
  "000d: 31 d0          ; xor eax, edx",
  "000f: 48 ff c1       ; inc rcx",
  "0012: 48 39 f1       ; cmp rcx, rsi",
  "0015: 72 f2          ; jb loop",
  "0017: c3             ; ret",
].join("\n") + "\n";

const ARM64_DIGIT_COUNT_HEX = OSCAP_EMU1_STARTER_HEX.replace(
  "0014: 7100209f ; cmp w4, #8          ; BUG: misses '9' (0x39)",
  "0014: 7100249f ; cmp w4, #9",
);

function uleb(n: number): number[] {
  const out: number[] = [];
  let v = n >>> 0;
  do {
    let b = v & 0x7f;
    v >>>= 7;
    if (v !== 0) b |= 0x80;
    out.push(b);
  } while (v !== 0);
  return out;
}

function section(id: number, payload: readonly number[]): number[] {
  return [id, ...uleb(payload.length), ...payload];
}

function makeWasiWriteModule(msg: string, exitCode: number): Uint8Array {
  const msgBytes = [...Buffer.from(msg, "utf8")];
  const str = (s: string): number[] => {
    const b = [...Buffer.from(s, "utf8")];
    return [...uleb(b.length), ...b];
  };
  // Type 0: (i32, i32, i32, i32) -> (i32) [fd_write]
  // Type 1: (i32) -> ()                   [proc_exit]
  // Type 2: () -> ()                      [_start]
  const typeSec = section(1, [
    3,
    0x60, 4, 0x7f, 0x7f, 0x7f, 0x7f, 1, 0x7f,
    0x60, 1, 0x7f, 0,
    0x60, 0, 0,
  ]);
  const importSec = section(2, [
    2,
    ...str("wasi_snapshot_preview1"), ...str("fd_write"), 0x00, 0,
    ...str("wasi_snapshot_preview1"), ...str("proc_exit"), 0x00, 1,
  ]);
  const funcSec = section(3, [1, 2]);
  const memSec = section(5, [1, 0x01, 1, 1]);
  const exportSec = section(7, [
    2,
    ...str("memory"), 0x02, 0,
    ...str("_start"), 0x00, 2,
  ]);
  const body = [
    0x00,
    0x41, 0x10, 0x41, 0x00, 0x36, 0x02, 0x00,                  // i32.store [16] = 0
    0x41, 0x14, 0x41, ...uleb(msgBytes.length), 0x36, 0x02, 0x00, // i32.store [20] = len
    0x41, 0x01, 0x41, 0x10, 0x41, 0x01, 0x41, 0x20, 0x10, 0x00, 0x1a, // fd_write(1, 16, 1, 32); drop
    0x41, ...uleb(exitCode), 0x10, 0x01,                       // proc_exit(exitCode)
    0x0b,
  ];
  const codeSec = section(10, [1, ...uleb(body.length), ...body]);
  const dataSec = section(11, [1, 0x00, 0x41, 0x00, 0x0b, ...uleb(msgBytes.length), ...msgBytes]);
  return Uint8Array.from([
    0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
    ...typeSec,
    ...importSec,
    ...funcSec,
    ...memSec,
    ...exportSec,
    ...codeSec,
    ...dataSec,
  ]);
}

function runCli(args: string[], cwd: string = process.cwd()): { status: number | null; stdout: string; stderr: string } {
  const res = spawnSync(process.execPath, ["src/cli.ts", ...args], {
    cwd,
    encoding: "utf8",
  });
  return { status: res.status, stdout: res.stdout, stderr: res.stderr };
}

test("manifest-os-cap.json validates cleanly and runner supports --suite os-cap verify-fixtures and mock A/A", () => {
  assert.equal(isEvalSuiteId("os-cap"), true);
  const manifest = loadSuiteManifest("os-cap");
  const check = validateSuiteManifest("os-cap", manifest);
  assert.equal(check.ok, true, check.ok ? "" : check.errors.join("; "));
  assert.deepEqual(
    manifest.tasks.map((t) => t.id),
    ["OSCAP-FS1", "OSCAP-NET1", "OSCAP-EMU1", "OSCAP-WASI1"],
  );

  const vf = spawnSync(
    process.execPath,
    ["bench/gate-eval/runner.ts", "--suite", "os-cap", "--mode", "verify-fixtures"],
    { cwd: process.cwd(), encoding: "utf8" },
  );
  assert.equal(vf.status, 0, vf.stdout + vf.stderr);
  const vfJson = JSON.parse(vf.stdout) as { ok: boolean; checked: Array<{ id: string; ok: boolean }> };
  assert.equal(vfJson.ok, true);
  assert.equal(vfJson.checked.length, 4);

  const aa = spawnSync(
    process.execPath,
    ["bench/gate-eval/runner.ts", "--suite", "os-cap", "--mode", "aa", "--provider", "mock", "--reps", "3"],
    { cwd: process.cwd(), encoding: "utf8" },
  );
  assert.equal(aa.status, 0, aa.stdout + aa.stderr);
  const aaJson = JSON.parse(aa.stdout) as { suite: string; comparisons: Array<{ catalog_harness_scorecard: { ok: boolean } }> };
  assert.equal(aaJson.suite, "os-cap");
  assert.equal(aaJson.comparisons.every((c) => c.catalog_harness_scorecard.ok), true);
});

test("all 4 os-cap tasks pass end-to-end with reference solutions and fail closed on wrong or forbidden deliverables", () => {
  const manifest = loadSuiteManifest("os-cap");
  const taskById = new Map(manifest.tasks.map((t) => [t.id, t]));
  const scratch = mkdtempSync(join(tmpdir(), "zero-oscap-e2e-"));

  if (IS_LINUX_X64) {
    const built = buildGuest();
    assert.equal(built.error, "", `building native/guest-exec.c failed: ${built.detail}`);
  }

  try {
    // 1. OSCAP-FS1: x86-64 project newline counter via zero verify + guest-exec run-elf
    if (IS_LINUX_X64) {
      const task = taskById.get("OSCAP-FS1")!;
      const workDir = join(scratch, "fs1");
      prepareOsCapTaskWorkspace(task, workDir);
      const leafFile = join(workDir, "leaf.hex");
      writeFileSync(leafFile, X64_NEWLINE_COUNT_HEX);
      const wr = runCli(["write", "--project", join(workDir, "project"), "--range", "leaf_main", "--leaf-file", leafFile]);
      assert.equal(wr.status, 0, wr.stdout + wr.stderr);
      const ev = evaluateOsCapTaskDeliverable(task, workDir);
      assert.equal(ev.hostUnavailable, false, `guest-exec should be available: ${ev.detail}`);
      assert.equal(ev.verified, true, ev.detail);
      assert.equal(ev.passed, ev.total, ev.detail);
      assert.equal(ev.failed, 0);
    }

    // 2. OSCAP-NET1: x86-64 project XOR checksum with allowed_syscalls + zero fuzz --project
    if (IS_LINUX_X64) {
      const task = taskById.get("OSCAP-NET1")!;
      const workDir = join(scratch, "net1");
      prepareOsCapTaskWorkspace(task, workDir);
      const leafFile = join(workDir, "leaf.hex");
      writeFileSync(leafFile, X64_XOR_BYTES_HEX);
      const wr = runCli(["write", "--project", join(workDir, "project"), "--range", "leaf_main", "--leaf-file", leafFile]);
      assert.equal(wr.status, 0, wr.stdout + wr.stderr);
      const ev = evaluateOsCapTaskDeliverable(task, workDir);
      assert.equal(ev.hostUnavailable, false, `guest-exec should be available: ${ev.detail}`);
      assert.equal(ev.verified, true, ev.detail);
      assert.equal(ev.passed, ev.total, ev.detail);
      assert.equal(ev.failed, 0);

      // Negative: injecting a permanently forbidden syscall into project.json must fail closed!
      const pjPath = join(workDir, "project", "project.json");
      const pj = JSON.parse(readFileSync(pjPath, "utf8")) as Record<string, unknown>;
      pj["allowed_syscalls"] = ["read", "write", "execve", "exit_group"];
      writeFileSync(pjPath, JSON.stringify(pj, null, 2));
      const badEv = evaluateOsCapTaskDeliverable(task, workDir);
      assert.equal(badEv.verified, false);
      assert.equal(badEv.failed, badEv.total);
    }

    // 3. OSCAP-EMU1: AArch64 digit counter on built-in ARM64 emulator
    {
      const task = taskById.get("OSCAP-EMU1")!;
      const workDir = join(scratch, "emu1");
      prepareOsCapTaskWorkspace(task, workDir);

      // Negative: unmodified buggy starter fails hidden '9' cases
      writeFileSync(join(workDir, "solution.hex"), OSCAP_EMU1_STARTER_HEX);
      const badEv = evaluateOsCapTaskDeliverable(task, workDir);
      assert.equal(badEv.verified, true);
      assert.ok(badEv.failed > 0, "buggy starter missing '9' must fail oracle cases");

      // Positive: fixed digit counter passes 8/8 cases
      writeFileSync(join(workDir, "solution.hex"), ARM64_DIGIT_COUNT_HEX);
      const okEv = evaluateOsCapTaskDeliverable(task, workDir);
      assert.equal(okEv.verified, true, okEv.detail);
      assert.equal(okEv.passed, okEv.total, okEv.detail);
      assert.equal(okEv.failed, 0);
    }

    // 4. OSCAP-WASI1: wasm32-wasi module executed under built-in WASI preview1 runtime
    {
      const task = taskById.get("OSCAP-WASI1")!;
      const workDir = join(scratch, "wasi1");
      prepareOsCapTaskWorkspace(task, workDir);

      // Negative: wrong stdout fails oracle
      writeFileSync(join(workDir, "mod.wasm"), makeWasiWriteModule("NO\n", 0));
      const badEv = evaluateOsCapTaskDeliverable(task, workDir);
      assert.equal(badEv.verified, true);
      assert.equal(badEv.failed, 1);

      // Positive: exact "OK\n" + exit 0 passes validation, verification, and WASI trace
      writeFileSync(join(workDir, "mod.wasm"), makeWasiWriteModule("OK\n", 0));
      const okEv = evaluateOsCapTaskDeliverable(task, workDir);
      assert.equal(okEv.verified, true, okEv.detail);
      assert.equal(okEv.passed, 1, okEv.detail);
      assert.equal(okEv.failed, 0);
    }
  } finally {
    rmSync(scratch, { recursive: true, force: true });
  }
});
