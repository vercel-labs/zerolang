/**
 * Default `.hex` and project compatibility matrix.
 *
 * Pins the behavior of default `zero` commands (exit codes, JSON shapes, verifier
 * acceptance, project receipts, and leaf seccomp defaults) so shared changes introduced
 * by the foreign-binary roadmap never break or drift default `.hex` workflows.
 *
 * Runs with zero external compiler toolchains under both Node and `ZERO_BIN=dist/zero`.
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { existsSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { ROOT, cli, runCli } from "../harness.ts";

/** Valid x86-64 `zerolang-leaf-v1` byte-sum leaf (25 bytes). */
const SUM_LEAF_X64: string =
  "31 c0 48 85 f6 74 11 31 d2 0f b6 0c 17 48 01 c8 48 ff c2 48 39 f2 72 f1 c3";

/** Valid AArch64 `zerolang-leaf-arm64-v1` leaf (`mov x0, #0`, `ret`). */
const ZERO_LEAF_ARM64: string = "00 00 80 d2 c0 03 5f d6";

/** Raw `syscall` followed by `ret` (refused under default leaf profile). */
const SYSCALL_LEAF_X64: string = "0f 05 c3";

function withTempDir(fn: (dir: string) => void): void {
  const dir = mkdtempSync(join(tmpdir(), "zerolang-compat-"));
  try {
    fn(dir);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

test("compat: --version --json keeps exact default target and leaf ABI", () => {
  const res = runCli(["--version", "--json"]);
  assert.equal(res.status, 0, res.stderr);
  assert.equal(res.stderr, "");
  const json = JSON.parse(res.stdout) as Record<string, unknown>;
  assert.equal(json["name"], "zero");
  assert.equal(json["target"], "linux-x86_64");
  assert.equal(json["leafAbi"], "zerolang-leaf-v1");
  assert.equal(json["contract"], "v1");
});

test("compat: unknown flags fail closed with exit code 2", () => {
  const res = runCli(["verify-leaf", "--hex", SUM_LEAF_X64, "--not-a-real-flag"]);
  assert.equal(res.status, 2);
  assert.match(res.stderr, /--not-a-real-flag/);
});

test("compat: verify-leaf default x86-64 and arm64 behavior stays pinned", () => {
  const okX64 = runCli(["verify-leaf", "--hex", SUM_LEAF_X64]);
  assert.equal(okX64.status, 0, okX64.stderr);
  const x64Report = JSON.parse(okX64.stdout) as {
    ok: boolean;
    code: string;
    leaf: { profile: string; bytes: number };
    elf_symbol?: unknown;
  };
  assert.equal(x64Report.ok, true);
  assert.equal(x64Report.code, "verified");
  assert.equal(x64Report.leaf.profile, "zerolang-leaf-v1");
  assert.equal(x64Report.leaf.bytes, 25);
  assert.equal(x64Report.elf_symbol, undefined);

  const badSyscall = runCli(["verify-leaf", "--hex", SYSCALL_LEAF_X64]);
  assert.equal(badSyscall.status, 1);
  const sysReport = JSON.parse(badSyscall.stdout) as { ok: boolean; code: string };
  assert.equal(sysReport.ok, false);
  assert.equal(sysReport.code, "opcode-not-allowed");

  const okArm = runCli(["verify-leaf", "--target", "linux-aarch64", "--hex", ZERO_LEAF_ARM64]);
  assert.equal(okArm.status, 0, okArm.stderr);
  const armReport = JSON.parse(okArm.stdout) as { ok: boolean; leaf: { profile: string } };
  assert.equal(armReport.ok, true);
  assert.equal(armReport.leaf.profile, "zerolang-leaf-arm64-v1");

  const mismatch = runCli([
    "verify-leaf",
    "--target",
    "linux-aarch64",
    "--profile",
    "zerolang-func-v2",
    "--hex",
    ZERO_LEAF_ARM64,
  ]);
  assert.equal(mismatch.status, 2);
});

test("compat: infer-contract on default v1 leaf succeeds", () => {
  const res = runCli(["infer-contract", "--hex", SUM_LEAF_X64]);
  assert.equal(res.status, 0, res.stderr);
  const report = JSON.parse(res.stdout) as { ok: boolean; code: string };
  assert.equal(report.ok, true);
  assert.equal(report.code, "verified");
});

test("compat: default elf64-pie project workflow, verify, verify-elf, receipt, and audit", () => {
  withTempDir((dir) => {
    const projectDir = join(dir, "proj");
    const created = runCli(["create", projectDir, "--template", "elf64-pie"]);
    assert.equal(created.status, 0, created.stderr);

    const verified = runCli(["verify", "--project", projectDir, "--full"]);
    assert.equal(verified.status, 0, verified.stderr);
    const verifyReport = JSON.parse(verified.stdout) as {
      ok: boolean;
      abi: string;
      elf: { ok: boolean; elf: { hardening: { wx: boolean; nx_stack: boolean } } };
    };
    assert.equal(verifyReport.ok, true);
    assert.equal(verifyReport.abi, "zerolang-leaf-v1");
    assert.equal(verifyReport.elf.ok, true);
    assert.equal(verifyReport.elf.elf.hardening.wx, true);
    assert.equal(verifyReport.elf.elf.hardening.nx_stack, true);

    const elfRes = runCli(["verify-elf", "--elf", join(projectDir, "app"), "--project", projectDir]);
    assert.equal(elfRes.status, 0, elfRes.stderr);
    const elfReport = JSON.parse(elfRes.stdout) as { ok: boolean; code: string };
    assert.equal(elfReport.ok, true);
    assert.equal(elfReport.code, "verified");

    const observed = runCli(["observe", "--project", projectDir, "--range", "leaf_main"]);
    assert.equal(observed.status, 0, observed.stderr);

    const receipt = runCli(["receipt", "--project", projectDir]);
    assert.equal(receipt.status, 0, receipt.stderr);
    const receiptReport = JSON.parse(receipt.stdout) as { ok: boolean };
    assert.equal(receiptReport.ok, true);

    const audited = runCli(["audit", "--project", projectDir]);
    assert.equal(audited.status, 0, audited.stderr);
    const auditReport = JSON.parse(audited.stdout) as { ok: boolean };
    assert.equal(auditReport.ok, true);

    const badFile = join(dir, "not-an-elf");
    writeFileSync(badFile, Buffer.from("not an elf image"));
    const badElf = runCli(["verify-elf", "--elf", badFile, "--project", projectDir]);
    assert.equal(badElf.status, 1);
    const badElfReport = JSON.parse(badElf.stdout) as { ok: boolean; code: string };
    assert.equal(badElfReport.ok, false);
    assert.equal(badElfReport.code, "elf-malformed");
  });
});

test("compat: run-leaf refuses unverified syscall bytes and keeps default leaf seccomp allowlist", () => {
  const refused = runCli(["run-leaf", "--code-hex", "0f05c3", "--stdin-hex", "616263"]);
  assert.equal(refused.status, 1);
  const refusedJson = JSON.parse(refused.stdout) as { ok: boolean; error: string };
  assert.equal(refusedJson.ok, false);
  assert.equal(refusedJson.error, "unverified");

  const guestPath = join(ROOT, "dist", "guest-exec");
  if (process.platform === "linux" && process.arch === "x64" && existsSync(guestPath)) {
    const okRun = runCli([
      "run-leaf",
      "--code-hex",
      SUM_LEAF_X64.replace(/\s+/g, ""),
      "--stdin-hex",
      "616263",
      "--allow-no-namespaces",
    ]);
    assert.equal(okRun.status, 0, okRun.stderr + okRun.stdout);
    const runJson = JSON.parse(okRun.stdout) as {
      ok: boolean;
      outcome: string;
      resultDec: string;
      verified: boolean;
      syscalls: { declared: string[] };
    };
    assert.equal(runJson.ok, true);
    assert.equal(runJson.outcome, "returned");
    assert.equal(runJson.resultDec, "294");
    assert.equal(runJson.verified, true);
    assert.deepEqual(runJson.syscalls.declared, ["read", "write", "exit_group", "rt_sigreturn"]);
  }
});

test("compat: default verify-leaf runs cleanly with no external compilers on PATH", () => {
  const { file, prefix } = cli();
  const res = spawnSync(file, [...prefix, "verify-leaf", "--hex", SUM_LEAF_X64], {
    cwd: ROOT,
    encoding: "utf8",
    timeout: 30_000,
    env: {
      PATH: "",
      ZEROLANG_KEY_FILE: process.env.ZEROLANG_KEY_FILE ?? "",
    },
  });
  assert.equal(res.status, 0, res.stderr);
  const report = JSON.parse(res.stdout) as { ok: boolean; code: string };
  assert.equal(report.ok, true);
  assert.equal(report.code, "verified");
});
