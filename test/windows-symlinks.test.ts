/**
 * Regression checks for symlink refusal on platforms where `O_NOFOLLOW` is `0` (Windows).
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { constants, mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { readProjectExceptions } from "../src/audit/exceptions.ts";
import { loadAndValidateExclusions } from "../src/coverage/exclusions.ts";
import type { CoverageMap } from "../src/coverage/types.ts";
import { runProjectFuzz } from "../src/fuzz/project-fuzz.ts";
import { runCli } from "./harness.ts";

function emptyCoverageMap(): CoverageMap {
  return {
    schema: "zerolang-coverage-map-v1",
    target: "linux-x86_64",
    project: "test",
    image_sha256: "sha256:" + "0".repeat(64),
    map_digest: "sha256:" + "0".repeat(64),
    selector_mode: "distinct-arcs",
    routines: [],
    insn_by_offset: new Map(),
    branch_by_offset: new Map(),
  };
}

test("readProjectExceptions refuses a symlinked exceptions.json", () => {
  const dir = mkdtempSync(join(tmpdir(), "zerolang-sym-exc-"));
  try {
    const target = join(dir, "real.json");
    writeFileSync(target, '{"schema":"zerolang-exceptions-v1","exceptions":[]}');
    symlinkSync(target, join(dir, "exceptions.json"));
    const res = readProjectExceptions(dir);
    assert.equal(res.kind, "error");
    if (res.kind === "error") {
      assert.equal(res.code, "exception-invalid");
    }
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("loadAndValidateExclusions refuses a symlinked exclusions file", () => {
  const dir = mkdtempSync(join(tmpdir(), "zerolang-sym-cov-"));
  try {
    const target = join(dir, "real.json");
    const link = join(dir, "excl.json");
    writeFileSync(target, '{"schema":"zerolang-coverage-exclusions-v1","entries":[]}');
    symlinkSync(target, link);
    const res = loadAndValidateExclusions(link, emptyCoverageMap());
    assert.equal(res.ok, false);
    if (res.ok === false) {
      assert.equal(res.code, "cov-exclusions-invalid");
    }
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("runProjectFuzz refuses a symlinked tests/fuzz.json", () => {
  const dir = mkdtempSync(join(tmpdir(), "zerolang-sym-fuzz-"));
  try {
    const testsDir = join(dir, "tests");
    mkdirSync(testsDir, { recursive: true });
    writeFileSync(join(dir, "intent.md"), "# test\n");
    writeFileSync(join(testsDir, "public.json"), '{"cases":[]}\n');
    writeFileSync(join(dir, "app"), Buffer.from([0x31, 0xc0, 0xc3]));
    writeFileSync(
      join(dir, "project.json"),
      JSON.stringify({
        schema: "zerolang-project-v1",
        target: "linux-x86_64",
        abi: "zerolang-leaf-v1",
        ranges: [{ range_id: "leaf_main", file_offset: 0, capacity: 3, used_length: 3, allowed_edges: [0] }],
      }),
    );
    const target = join(dir, "real.json");
    writeFileSync(target, "{}");
    symlinkSync(target, join(testsDir, "fuzz.json"));
    const res = runProjectFuzz({
      projectDir: dir,
      iterations: 1,
      seed: 1,
      maxInput: 16,
      timeoutMs: 1000,
      cpuMs: 500,
      rssBytes: 16 * 1024 * 1024,
      requireNamespaces: true,
    });
    assert.equal(res.kind, "refusal");
    if (res.kind === "refusal") {
      assert.equal(res.code, "fuzz-config-invalid");
      assert.match(res.detail, /cannot open tests\/fuzz\.json:.*(symbolic link|ELOOP)/i);
    }
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("fuzz refuses a symlinked --stdin-seed file", () => {
  const dir = mkdtempSync(join(tmpdir(), "zerolang-sym-seed-"));
  try {
    const elf = join(dir, "dummy.elf");
    const target = join(dir, "real.bin");
    const link = join(dir, "seed.bin");
    writeFileSync(elf, "not-an-elf");
    writeFileSync(target, "abc");
    symlinkSync(target, link);
    const res = runCli(["fuzz", "--elf", elf, "--stdin-seed", link]);
    assert.equal(res.status, 2);
    const err = JSON.parse(res.stderr) as Record<string, unknown>;
    assert.equal(err["ok"], false);
    assert.equal(err["error"], "stdin-unreadable");
    const hasNoFollow = (constants.O_NOFOLLOW ?? 0) !== 0;
    assert.equal(err["detail"], hasNoFollow ? link : link + " is not a regular file");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
