/**
 * Range-scoped incremental verification for `zero edit` and `zero write`.
 *
 * When a change stays inside one authored range and the base revision's authenticated
 * receipt matches the current verifier, profile, target, and ABI, only the edited range is
 * re-verified. Any contract or placement change, or any verifier mismatch, falls back to
 * verifying every range.
 */
import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";

import {
  incrementalScopeFor,
  verifyRangesScoped,
  LEAF_ABI,
  TARGET,
  VERIFIER_VERSION,
} from "../src/cli/commands.ts";
import { loadProject, type Project, type RangeSpec } from "../src/project/project.ts";
import type { Receipt } from "../src/receipt/receipt.ts";
import { LEAF_PROFILE } from "../src/verify/isa-profile.ts";
import { runCli } from "./harness.ts";

/** Sums the input bytes into rax: a bounded-loop leaf that exercises the full verifier. */
const LOOP_LEAF = "31 c0 48 85 f6 74 11 31 d2 0f b6 0c 17 48 01 c8 48 ff c2 48 39 f2 72 f1 c3";
/** `mov eax, 1 ; ret`: 6 bytes. */
const MOV_ONE = "b8 01 00 00 00 c3";
/** `xor eax, eax ; ret`: 3 bytes. */
const RET_ZERO = "31 c0 c3";

function fresh(): string {
  return mkdtempSync(join(tmpdir(), "zerolang-incr-"));
}

function json(result: { stdout: string }): Record<string, unknown> {
  return JSON.parse(result.stdout) as Record<string, unknown>;
}

function baseReceipt(overrides: Partial<{
  version: string;
  profile: string;
  target: string;
  abi: string;
}> = {}): Receipt {
  return {
    schema: "zerolang-receipt-v1",
    app_digest: "sha256:" + "0".repeat(64),
    intent_digest: "sha256:" + "0".repeat(64),
    tests_digest: "sha256:" + "0".repeat(64),
    parent_digest: null,
    verifier: {
      name: "zero",
      version: overrides.version ?? VERIFIER_VERSION,
      profile: overrides.profile ?? LEAF_PROFILE.id,
    },
    target: overrides.target ?? TARGET,
    abi: overrides.abi ?? LEAF_ABI,
    envelope_digest: "none:unpinned",
    results: { public: [], hidden: [] },
    ranges: [],
  };
}

function multiRangeProject(count: number): { dir: string; ranges: string[] } {
  const dir = fresh();
  const args: string[] = ["create", dir];
  const ids: string[] = [];
  for (let i = 0; i < count; i++) {
    const id = "r" + String(i);
    ids.push(id);
    args.push("--range", id + ":" + String(i * 64) + ":64");
  }
  args.push("--leaf", LOOP_LEAF);
  const created = runCli(args);
  assert.equal(created.status, 0, created.stdout + created.stderr);
  return { dir, ranges: ids };
}

test("unchanged-contract zero write and zero edit verify only the edited range", () => {
  const { dir } = multiRangeProject(4);

  const wroteB = runCli(["write", "--project", dir, "--range", "r1", "--leaf-hex", MOV_ONE]);
  assert.equal(wroteB.status, 0, wroteB.stdout + wroteB.stderr);
  assert.deepEqual(json(wroteB).verified_ranges, ["r1"]);

  const wroteC = runCli(["write", "--project", dir, "--range", "r2", "--leaf-hex", LOOP_LEAF]);
  assert.equal(wroteC.status, 0, wroteC.stdout + wroteC.stderr);
  assert.deepEqual(json(wroteC).verified_ranges, ["r2"]);

  const editedB = runCli([
    "edit", "--project", dir, "--range", "r1", "--offset", "1", "--expected", "01", "--new", "02",
  ]);
  assert.equal(editedB.status, 0, editedB.stdout + editedB.stderr);
  assert.deepEqual(json(editedB).verified_ranges, ["r1"]);

  const receipt = runCli(["receipt", "--project", dir]);
  assert.equal(receipt.status, 0, receipt.stdout);
  const tested = runCli(["test", "--project", dir]);
  assert.equal(tested.status, 0, tested.stdout);
});

test("incrementalScopeFor scopes authored unchanged-contract edits and falls back on contract or verifier changes", () => {
  const authored: RangeSpec = { range_id: "r1", file_offset: 64, capacity: 64, used_length: 6, allowed_edges: [] };
  const placed: RangeSpec = {
    range_id: "memchr",
    file_offset: 128,
    capacity: 64,
    used_length: 28,
    allowed_edges: [],
    catalog: { id: "core/memchr", version: "0.0.0", bundle_digest: "sha256:" + "a".repeat(64) },
  };
  const project: Project = {
    dir: "/tmp/unused",
    file: { schema: "zerolang-project-v1", target: TARGET, abi: LEAF_ABI, ranges: [authored, placed] },
    intent: "",
    tests: '{"cases":[]}\n',
    app: [],
  };

  assert.equal(incrementalScopeFor(baseReceipt(), project, authored), "r1");
  assert.equal(incrementalScopeFor(baseReceipt(), project, placed), null);
  assert.equal(incrementalScopeFor(baseReceipt({ version: "0.0.1" }), project, authored), null);
  assert.equal(incrementalScopeFor(baseReceipt({ profile: "zerolang-simd-v1" }), project, authored), null);
  assert.equal(incrementalScopeFor(baseReceipt({ target: "linux-aarch64" }), project, authored), null);
  assert.equal(incrementalScopeFor(baseReceipt({ abi: "zerolang-simd-v1" }), project, authored), null);
});

test("range-scoped verification fails closed on bad edits, tampered untouched ranges, and placement edits", () => {
  const { dir } = multiRangeProject(3);
  assert.equal(runCli(["write", "--project", dir, "--range", "r1", "--leaf-hex", MOV_ONE]).status, 0);

  // Bad instruction in edited range is refused.
  const badEdit = runCli([
    "edit", "--project", dir, "--range", "r1", "--offset", "0", "--expected", "b8 01 00", "--new", "0f 05 90",
  ]);
  assert.equal(badEdit.status, 1);
  assert.equal(json(badEdit).code, "opcode-not-allowed");

  // Bad write in edited range is refused.
  const badWrite = runCli(["write", "--project", dir, "--range", "r2", "--leaf-hex", "0f 05 c3"]);
  assert.equal(badWrite.status, 1);
  assert.equal(json(badWrite).code, "opcode-not-allowed");

  // Tampering with an untouched range in `app` is refused as stale-base before verification.
  const appPath = join(dir, "app");
  const original = readFileSync(appPath);
  const tampered = Buffer.from(original);
  tampered[0] = (tampered[0] as number) ^ 0xff;
  writeFileSync(appPath, tampered);
  const stale = runCli([
    "edit", "--project", dir, "--range", "r1", "--offset", "1", "--expected", "01", "--new", "03",
  ]);
  assert.equal(stale.status, 1);
  assert.equal(json(stale).code, "stale-base");
  writeFileSync(appPath, original);

  // Hand-editing an untouched range in `project.json` is refused as receipt-untrusted.
  const projPath = join(dir, "project.json");
  const origProj = readFileSync(projPath, "utf8");
  const parsed = JSON.parse(origProj) as { ranges: { used_length: number }[] };
  parsed.ranges[0]!.used_length = 3;
  writeFileSync(projPath, JSON.stringify(parsed, null, 2) + "\n");
  const drift = runCli(["write", "--project", dir, "--range", "r1", "--leaf-hex", RET_ZERO]);
  assert.equal(drift.status, 1);
  assert.equal(json(drift).code, "receipt-untrusted");
  writeFileSync(projPath, origProj);
});

test("editing a range that calls a catalog placement verifies only the edited range while checking the pin", () => {
  const dir = fresh();
  const created = runCli([
    "create", dir,
    "--range", "call:4096:128",
    "--range", "other:4224:128",
    "--range", "memchr:4352:128",
    "--leaf", RET_ZERO,
  ]);
  assert.equal(created.status, 0, created.stdout + created.stderr);
  assert.equal(runCli(["write", "--project", dir, "--range", "other", "--leaf-hex", LOOP_LEAF]).status, 0);
  const placed = runCli([
    "catalog", "place", "--project", dir, "--bundle", "catalog/core/x86_64/memchr@0.0.0", "--range", "memchr",
  ]);
  assert.equal(placed.status, 0, placed.stdout + placed.stderr);

  // mov edx, 10 ; call rel32 (4352 - (4096 + 10) = 246 = 0xf6) ; ret
  const caller = "ba 0a 00 00 00 e8 f6 00 00 00 c3";
  const wrote = runCli(["write", "--project", dir, "--range", "call", "--leaf-hex", caller]);
  assert.equal(wrote.status, 0, wrote.stdout + wrote.stderr);
  assert.deepEqual(json(wrote).verified_ranges, ["call"]);

  // Replacing the placed bundle with core/strlen (different contract) must still re-verify `call`
  // or check compatibility through full verification in `catalog place`.
  const editedMemchr = runCli(["write", "--project", dir, "--range", "memchr", "--leaf-hex", RET_ZERO]);
  assert.equal(editedMemchr.status, 1);
  assert.equal(json(editedMemchr).code, "catalog-digest-mismatch");
});

test("verifyRangesScoped on one range of a 12-range project skips untouched ranges and runs faster", () => {
  const { dir, ranges } = multiRangeProject(12);
  for (let i = 1; i < ranges.length; i++) {
    const res = runCli(["write", "--project", dir, "--range", ranges[i] as string, "--leaf-hex", LOOP_LEAF]);
    assert.equal(res.status, 0, res.stdout + res.stderr);
  }
  const loaded = loadProject(dir);
  if (loaded.ok === false) {
    assert.fail(loaded.message);
  }
  const project = loaded.project;

  const fullTimes: number[] = [];
  const scopedTimes: number[] = [];
  let fullVerified: string[] = [];
  let scopedVerified: string[] = [];
  for (let rep = 0; rep < 5; rep++) {
    const t0 = process.hrtime.bigint();
    const full = verifyRangesScoped(project.app, project.file.ranges, true, null);
    fullTimes.push(Number(process.hrtime.bigint() - t0) / 1e6);
    assert.equal(full.refusal, null);
    fullVerified = full.verifiedRanges;

    const t1 = process.hrtime.bigint();
    const scoped = verifyRangesScoped(project.app, project.file.ranges, true, "r6");
    scopedTimes.push(Number(process.hrtime.bigint() - t1) / 1e6);
    assert.equal(scoped.refusal, null);
    scopedVerified = scoped.verifiedRanges;
  }
  fullTimes.sort((a, b) => a - b);
  scopedTimes.sort((a, b) => a - b);
  const fullMedian = fullTimes[2] as number;
  const scopedMedian = scopedTimes[2] as number;

  assert.equal(fullVerified.length, 12);
  assert.deepEqual(scopedVerified, ["r6"]);
  assert.ok(
    scopedMedian < fullMedian,
    "expected scoped verification (" + scopedMedian.toFixed(2) + " ms) to beat full (" + fullMedian.toFixed(2) + " ms)",
  );
});
