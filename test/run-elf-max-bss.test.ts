/**
 * Tests for opt-in bounded `--max-bss-bytes` on `zero run-elf`, `zero test`, and `zero fuzz`.
 *
 * Uses a real `elf64-pie-arm64` project whose zero-filled RW `.bss` `PT_LOAD` segment
 * (`p_filesz === 0`) is expanded to 2 MiB (past the default 1 MiB image bound) so every
 * command is exercised end-to-end (ELF verification + execution / coverage / fuzzing),
 * paired with negative tests for default refusal, insufficient bounds, and out-of-range
 * or malformed CLI values.
 */
import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { after, test } from "node:test";

import { MAX_BSS_BYTES, MAX_IMAGE_BYTES } from "../src/verify/elf.ts";
import { runCli } from "./harness.ts";

const scratchDirs: string[] = [];

function makeScratch(prefix: string): string {
  const dir = mkdtempSync(join(tmpdir(), prefix));
  scratchDirs.push(dir);
  return dir;
}

after(() => {
  for (const dir of scratchDirs) {
    rmSync(dir, { recursive: true, force: true });
  }
});

type JsonRecord = Record<string, unknown>;

function parseJsonOut(stdout: string): JsonRecord {
  return JSON.parse(stdout) as JsonRecord;
}

function readU16Le(buf: Uint8Array, at: number): number {
  return ((buf[at] as number) | ((buf[at + 1] as number) << 8)) >>> 0;
}

function readU32Le(buf: Uint8Array, at: number): number {
  return (
    ((buf[at] as number) |
      ((buf[at + 1] as number) << 8) |
      ((buf[at + 2] as number) << 16) |
      ((buf[at + 3] as number) << 24)) >>>
    0
  );
}

function readU64Le(buf: Uint8Array, at: number): number {
  const lo = readU32Le(buf, at);
  const hi = readU32Le(buf, at + 4);
  return hi * 4294967296 + lo;
}

function writeU64Le(buf: Uint8Array, at: number, value: number): void {
  const lo = value >>> 0;
  const hi = Math.floor(value / 4294967296) >>> 0;
  buf[at] = lo & 0xff;
  buf[at + 1] = (lo >>> 8) & 0xff;
  buf[at + 2] = (lo >>> 16) & 0xff;
  buf[at + 3] = (lo >>> 24) & 0xff;
  buf[at + 4] = hi & 0xff;
  buf[at + 5] = (hi >>> 8) & 0xff;
  buf[at + 6] = (hi >>> 16) & 0xff;
  buf[at + 7] = (hi >>> 24) & 0xff;
}

/**
 * Creates a clean `elf64-pie-arm64` project whose zero-filled RW `.bss` `PT_LOAD`
 * segment maps `bssBytes` bytes in memory (default 2 MiB, exceeding the 1 MiB bound).
 */
function makeLargeBssArm64Project(bssBytes: number = 2 * 1024 * 1024): string {
  const root = makeScratch("zerolang-large-bss-");
  const templateDir = join(root, "tmpl");
  const created = runCli(["new", templateDir, "--template", "elf64-pie-arm64"]);
  assert.equal(created.status, 0, created.stdout + created.stderr);

  const app = new Uint8Array(readFileSync(join(templateDir, "app")));
  const phoff = readU64Le(app, 32);
  const phentsize = readU16Le(app, 54);
  const phnum = readU16Le(app, 56);
  let patchedBss = false;
  for (let i = 0; i < phnum; i++) {
    const at = phoff + i * phentsize;
    const pType = readU32Le(app, at);
    const pFlags = readU32Le(app, at + 4);
    const pFilesz = readU64Le(app, at + 32);
    if (pType === 1 && (pFlags & 1) === 0 && pFilesz === 0) {
      writeU64Le(app, at + 40, bssBytes);
      patchedBss = true;
      break;
    }
  }
  assert.equal(patchedBss, true, "expected a zero-filled RW PT_LOAD segment in elf64-pie-arm64 template");

  // Copy into a fresh project directory without stale revision receipts so `zero test`
  // exercises fresh verification against the modified ELF image.
  const projDir = join(root, "proj");
  mkdirSync(join(projDir, "tests"), { recursive: true });
  writeFileSync(join(projDir, "app"), app);
  writeFileSync(join(projDir, "project.json"), readFileSync(join(templateDir, "project.json")));
  writeFileSync(join(projDir, "intent.md"), readFileSync(join(templateDir, "intent.md")));
  writeFileSync(
    join(projDir, "tests", "public.json"),
    JSON.stringify({ cases: [{ name: "empty", stdin_hex: "", stdout: "0\n", exit: 0 }] }, null, 2) + "\n",
    "utf8",
  );
  return projDir;
}

test("run-elf caps .bss at 1 MiB by default and honors bounded opt-in --max-bss-bytes", () => {
  const dir = makeLargeBssArm64Project(2 * 1024 * 1024);
  const elfPath = join(dir, "app");

  // Negative 1: default 1 MiB cap refuses the 2 MiB BSS segment before running.
  const defRes = runCli(["run-elf", "--elf", elfPath, "--project", dir, "--stdin-hex", "616263", "--no-compact"]);
  assert.equal(defRes.status, 1, defRes.stdout + defRes.stderr);
  const defJson = parseJsonOut(defRes.stdout);
  assert.equal(defJson.ok, false);
  assert.equal(defJson.code, "elf-layout");
  assert.match(String(defJson.message), /segment \d+ maps 2097152 bytes, past the 1048576-byte image bound/);

  // Negative 2: --max-bss-bytes below the segment size still refuses.
  const smallRes = runCli([
    "run-elf", "--elf", elfPath, "--project", dir,
    "--max-bss-bytes", String(MAX_IMAGE_BYTES),
    "--stdin-hex", "616263", "--no-compact",
  ]);
  assert.equal(smallRes.status, 1, smallRes.stdout + smallRes.stderr);
  assert.equal(parseJsonOut(smallRes.stdout).code, "elf-layout");

  // Positive 1: decimal --max-bss-bytes admits and executes the verified ELF.
  const okRes = runCli([
    "run-elf", "--elf", elfPath, "--project", dir,
    "--max-bss-bytes", String(4 * 1024 * 1024),
    "--stdin-hex", "616263", "--no-compact",
  ]);
  assert.equal(okRes.status, 0, okRes.stdout + okRes.stderr);
  const okJson = parseJsonOut(okRes.stdout);
  assert.equal(okJson.ok, true);
  assert.equal(okJson.verified, true);
  assert.equal(okJson.outcome, "exited");
  assert.equal(okJson.exit, 0);

  // Positive 2: 0x-prefixed hex --max-bss-bytes matches verify/verify-elf parsing.
  const hexRes = runCli([
    "run-elf", "--elf", elfPath, "--project", dir,
    "--max-bss-bytes", "0x400000",
    "--stdin-hex", "616263", "--compact",
  ]);
  assert.equal(hexRes.status, 0, hexRes.stdout + hexRes.stderr);
  assert.equal(parseJsonOut(hexRes.stdout).ok, true);

  // Negative 3: out-of-range and malformed --max-bss-bytes values fail with usage exit 2.
  for (const bad of [String(MAX_IMAGE_BYTES - 1), String(MAX_BSS_BYTES + 1), "0", "-1", "abc", "1.5"]) {
    const res = runCli(["run-elf", "--elf", elfPath, "--project", dir, "--max-bss-bytes", bad]);
    assert.equal(res.status, 2, `expected exit 2 for --max-bss-bytes ${bad}: ${res.stdout} ${res.stderr}`);
    assert.match(res.stderr, /--max-bss-bytes must be an integer between/);
  }
});

test("test --project caps .bss at 1 MiB by default and honors bounded opt-in --max-bss-bytes", () => {
  const dir = makeLargeBssArm64Project(2 * 1024 * 1024);
  const covFailDir = join(makeScratch("zerolang-test-bss-cov-fail-"), "cov");
  const covOkDir = join(makeScratch("zerolang-test-bss-cov-ok-"), "cov");

  // Negative 1: default 1 MiB cap refuses ELF verification in `test --coverage`.
  const defRes = runCli(["test", "--project", dir, "--coverage", "--coverage-dir", covFailDir]);
  assert.equal(defRes.status, 1, defRes.stdout + defRes.stderr);
  const defJson = parseJsonOut(defRes.stdout);
  assert.equal(defJson.ok, false);
  assert.equal(defJson.code, "elf-layout");
  assert.match(String(defJson.message), /segment \d+ maps 2097152 bytes, past the 1048576-byte image bound/);

  // Positive 1: --max-bss-bytes admits ELF verification and collects test coverage.
  const okCovRes = runCli([
    "test", "--project", dir,
    "--coverage", "--coverage-dir", covOkDir,
    "--max-bss-bytes", String(4 * 1024 * 1024),
  ]);
  assert.equal(okCovRes.status, 0, okCovRes.stdout + okCovRes.stderr);
  const okCovJson = parseJsonOut(okCovRes.stdout);
  assert.equal(okCovJson.ok, true);
  assert.equal(okCovJson.executed, true);
  assert.equal(typeof okCovJson.coverage_file, "string");

  // Positive 2: non-coverage `test --project` also accepts valid --max-bss-bytes.
  const okPlainRes = runCli([
    "test", "--project", dir,
    "--max-bss-bytes", "0x400000",
    "--no-compact",
  ]);
  assert.equal(okPlainRes.status, 0, okPlainRes.stdout + okPlainRes.stderr);
  assert.equal(parseJsonOut(okPlainRes.stdout).ok, true);

  // Negative 2: out-of-range, malformed, or missing --max-bss-bytes fails with usage exit 2.
  for (const bad of [String(MAX_IMAGE_BYTES - 1), String(MAX_BSS_BYTES + 1), "0", "-4", "notint"]) {
    const res = runCli(["test", "--project", dir, "--max-bss-bytes", bad]);
    assert.equal(res.status, 2, `expected exit 2 for --max-bss-bytes ${bad}: ${res.stdout} ${res.stderr}`);
    assert.match(res.stderr, /--max-bss-bytes must be an integer between/);
  }
  const missingVal = runCli(["test", "--project", dir, "--max-bss-bytes"]);
  assert.equal(missingVal.status, 2, missingVal.stdout + missingVal.stderr);
});

test("fuzz caps .bss at 1 MiB by default and honors bounded opt-in --max-bss-bytes", () => {
  const dir = makeLargeBssArm64Project(2 * 1024 * 1024);
  const elfPath = join(dir, "app");
  const covDir = join(makeScratch("zerolang-fuzz-bss-cov-"), "cov");

  // Negative 1: default 1 MiB cap refuses `fuzz --project` during ELF syscall derivation.
  const defRes = runCli([
    "fuzz", "--project", dir,
    "--iterations", "4", "--seed", "1", "--allow-no-namespaces",
  ]);
  assert.equal(defRes.status, 1, defRes.stdout + defRes.stderr);
  const defJson = parseJsonOut(defRes.stdout);
  assert.equal(defJson.ok, false);
  assert.equal(defJson.code, "elf-layout");
  assert.match(String(defJson.message), /segment \d+ maps 2097152 bytes, past the 1048576-byte image bound/);

  // Positive 1: --max-bss-bytes admits and fuzzes the 2 MiB BSS project.
  const okRes = runCli([
    "fuzz", "--project", dir,
    "--iterations", "4", "--seed", "1", "--allow-no-namespaces",
    "--max-bss-bytes", String(4 * 1024 * 1024),
  ]);
  assert.equal(okRes.status, 0, okRes.stdout + okRes.stderr);
  const okJson = parseJsonOut(okRes.stdout);
  assert.equal(okJson.ok, true);

  // Positive 2: --max-bss-bytes also flows into coverage mapping on `fuzz --project --coverage`.
  const okCovRes = runCli([
    "fuzz", "--project", dir,
    "--iterations", "4", "--seed", "1", "--allow-no-namespaces",
    "--coverage", "--coverage-dir", covDir,
    "--max-bss-bytes", "0x400000",
  ]);
  assert.equal(okCovRes.status, 0, okCovRes.stdout + okCovRes.stderr);
  const okCovJson = parseJsonOut(okCovRes.stdout);
  assert.equal(okCovJson.ok, true);
  assert.equal(typeof okCovJson.coverage_file, "string");

  // Negative 2: out-of-range and malformed --max-bss-bytes fail with exit 2 on both --project and --elf.
  for (const bad of [String(MAX_IMAGE_BYTES - 1), String(MAX_BSS_BYTES + 1), "0", "bogus"]) {
    const pRes = runCli(["fuzz", "--project", dir, "--iterations", "2", "--max-bss-bytes", bad]);
    assert.equal(pRes.status, 2, `expected exit 2 for fuzz --project --max-bss-bytes ${bad}: ${pRes.stderr}`);
    assert.match(pRes.stderr, /--max-bss-bytes must be an integer between/);

    const eRes = runCli(["fuzz", "--elf", elfPath, "--iterations", "2", "--max-bss-bytes", bad]);
    assert.equal(eRes.status, 2, `expected exit 2 for fuzz --elf --max-bss-bytes ${bad}: ${eRes.stderr}`);
    assert.match(eRes.stderr, /--max-bss-bytes must be an integer between/);
  }
});

test("coverage report, merge, show, export, and one-step honor bounded opt-in --max-bss-bytes", () => {
  const dir = makeLargeBssArm64Project(2 * 1024 * 1024);
  const scratch = makeScratch("zerolang-cov-subcmd-bss-");
  const covDir = join(scratch, "cov");
  const mergedOut = join(scratch, "merged.covraw.json");
  const exportOut = join(scratch, "exported.json");

  // Collect sealed coverage counters using `test --coverage --max-bss-bytes`.
  const collectRes = runCli([
    "test", "--project", dir,
    "--coverage", "--coverage-dir", covDir,
    "--max-bss-bytes", String(4 * 1024 * 1024),
  ]);
  assert.equal(collectRes.status, 0, collectRes.stdout + collectRes.stderr);

  // Negative 1: default 1 MiB cap refuses coverage report/merge/show/export on the 2 MiB BSS project.
  const defReport = runCli(["coverage", "report", "--project", dir, "--counters", covDir]);
  assert.equal(defReport.status, 1, defReport.stdout + defReport.stderr);
  assert.equal(parseJsonOut(defReport.stdout).code, "elf-layout");

  const defMerge = runCli(["coverage", "merge", "--project", dir, "--counters", covDir, "-o", mergedOut]);
  assert.equal(defMerge.status, 1, defMerge.stdout + defMerge.stderr);
  assert.equal(parseJsonOut(defMerge.stdout).code, "elf-layout");

  const defShow = runCli(["coverage", "show", "--project", dir, "--counters", covDir]);
  assert.equal(defShow.status, 1, defShow.stdout + defShow.stderr);
  assert.equal(parseJsonOut(defShow.stdout).code, "elf-layout");

  const defExport = runCli([
    "coverage", "export", "--project", dir, "--counters", covDir, "--format", "json", "-o", exportOut,
  ]);
  assert.equal(defExport.status, 1, defExport.stdout + defExport.stderr);
  assert.equal(parseJsonOut(defExport.stdout).code, "elf-layout");

  // Positive: --max-bss-bytes (both space-separated and `=`) allows consuming the collected counters.
  const okReport = runCli([
    "coverage", "report", "--project", dir, "--counters", covDir,
    "--max-bss-bytes", String(4 * 1024 * 1024),
  ]);
  assert.equal(okReport.status, 0, okReport.stdout + okReport.stderr);
  assert.equal(parseJsonOut(okReport.stdout).ok, true);

  const okMerge = runCli([
    "coverage", "merge", "--project", dir, "--counters", covDir, "-o", mergedOut,
    "--max-bss-bytes=0x400000",
  ]);
  assert.equal(okMerge.status, 0, okMerge.stdout + okMerge.stderr);
  assert.equal(parseJsonOut(okMerge.stdout).ok, true);

  const okShow = runCli([
    "coverage", "show", "--project", dir, "--counters", covDir,
    "--max-bss-bytes", String(4 * 1024 * 1024),
  ]);
  assert.equal(okShow.status, 0, okShow.stdout + okShow.stderr);
  assert.ok(okShow.stdout.length > 0);

  const okExport = runCli([
    "coverage", "export", "--project", dir, "--counters", covDir, "--format", "json", "-o", exportOut,
    "--max-bss-bytes=4194304",
  ]);
  assert.equal(okExport.status, 0, okExport.stdout + okExport.stderr);
  assert.equal(parseJsonOut(okExport.stdout).ok, true);

  const okOneStep = runCli([
    "coverage", "--project", dir, "--max-bss-bytes", String(4 * 1024 * 1024),
  ]);
  assert.equal(okOneStep.status, 0, okOneStep.stdout + okOneStep.stderr);
  assert.equal(parseJsonOut(okOneStep.stdout).ok, true);

  // Negative 2: out-of-range and malformed --max-bss-bytes fail with exit 2 across coverage subcommands.
  for (const subcmd of ["report", "merge", "show", "export"]) {
    const extra = subcmd === "merge" || subcmd === "export" ? ["-o", mergedOut] : [];
    for (const bad of [String(MAX_IMAGE_BYTES - 1), String(MAX_BSS_BYTES + 1), "nope"]) {
      const res = runCli([
        "coverage", subcmd, "--project", dir, "--counters", covDir, ...extra, "--max-bss-bytes", bad,
      ]);
      assert.equal(res.status, 2, `expected exit 2 for coverage ${subcmd} --max-bss-bytes ${bad}: ${res.stderr}`);
      assert.match(res.stderr, /--max-bss-bytes must be an integer between/);
    }
  }
});
