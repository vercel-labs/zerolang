import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";

import { ROOT, runCli } from "./harness.ts";
import {
  mergedRangeOutcomesDigest,
  parseJobsFlag,
  resolveWorkerCount,
  runParallelAuthoredRanges,
  verifyCatalogBundlesParallel,
} from "../src/verify/parallel-pool.ts";
import { verifyProject } from "../src/verify/project-verify.ts";

function sha256Text(s: string): string {
  return createHash("sha256").update(s, "utf8").digest("hex");
}

function buildMultiRangeElfProject(
  authoredCount: number,
  corruptIndex: number = -1,
): { dir: string; appBytes: number[]; cleanup: () => void } {
  const dir = mkdtempSync(join(tmpdir(), "zl-parallel-elf-"));
  const createRes = runCli(["create", dir, "--template", "elf64-pie-simd"]);
  assert.equal(createRes.status, 0, createRes.stdout + createRes.stderr);

  const projPath = join(dir, "project.json");
  const appPath = join(dir, "app");
  const proj = JSON.parse(readFileSync(projPath, "utf8")) as {
    ranges: Array<{
      range_id: string;
      file_offset: number;
      capacity: number;
      used_length: number;
      allowed_edges: string[];
      catalog?: unknown;
    }>;
  };
  const app = Buffer.from(readFileSync(appPath));
  const authored0 = proj.ranges.find((r) => r.catalog === undefined)!;
  const goodBody = Buffer.from(
    app.subarray(authored0.file_offset, authored0.file_offset + authored0.used_length),
  );
  // 0f 05 c3 -> syscall; ret (disallowed in authored range without allowed_syscalls)
  const badBody = Buffer.from([0x0f, 0x05, 0xc3]);

  const slotCap = Math.floor(authored0.capacity / authoredCount);
  assert.ok(slotCap >= goodBody.length, `slotCap ${String(slotCap)} too small`);

  const baseOff = authored0.file_offset;
  const totalCap = authored0.capacity;
  app.fill(0xcc, baseOff, baseOff + totalCap);

  const newRanges: typeof proj.ranges = [];
  for (let i = 0; i < authoredCount; i++) {
    const off = baseOff + i * slotCap;
    const cap = i === authoredCount - 1 ? baseOff + totalCap - off : slotCap;
    const body = i === corruptIndex ? badBody : goodBody;
    body.copy(app, off);
    newRanges.push({
      range_id: `authored_${String(i)}`,
      file_offset: off,
      capacity: cap,
      used_length: body.length,
      allowed_edges: [],
    });
  }
  for (const r of proj.ranges) {
    if (r.catalog !== undefined) newRanges.push(r);
  }
  proj.ranges = newRanges;
  writeFileSync(appPath, app);
  writeFileSync(projPath, JSON.stringify(proj, null, 2) + "\n");
  // Remove receipt store so every range verifies fresh without receipt cache hits.
  rmSync(join(dir, ".zerolang"), { recursive: true, force: true });
  return {
    dir,
    appBytes: Array.from(app),
    cleanup: () => rmSync(dir, { recursive: true, force: true }),
  };
}

test("parseJobsFlag and resolveWorkerCount default to 1 and reject invalid --jobs values", () => {
  assert.deepEqual(parseJobsFlag(null), { ok: true, jobs: 1 });
  assert.deepEqual(parseJobsFlag("1"), { ok: true, jobs: 1 });
  assert.deepEqual(parseJobsFlag("4"), { ok: true, jobs: 4 });
  assert.deepEqual(parseJobsFlag("auto"), { ok: true, jobs: "auto" });
  assert.equal(parseJobsFlag("0").ok, false);
  assert.equal(parseJobsFlag("-2").ok, false);
  assert.equal(parseJobsFlag("33").ok, false);
  assert.equal(parseJobsFlag("bogus").ok, false);

  assert.equal(resolveWorkerCount(1, 20, false), 1);
  assert.equal(resolveWorkerCount(4, 1, false), 1);
  assert.equal(resolveWorkerCount(4, 3, false), 3);
  assert.equal(resolveWorkerCount("auto", 3, false), 1);

  const badCli = runCli(["verify", "--project", ROOT, "--jobs", "0"]);
  assert.equal(badCli.status, 2);
});

test("multi-thread verifyProject (--jobs 4) produces byte-identical report and merged hash to single-thread (--jobs 1)", () => {
  const fixture = buildMultiRangeElfProject(16);
  try {
    const seq = verifyProject({ projectDir: fixture.dir, verifierVersion: "0.18.1", full: true, jobs: 1 });
    const par = verifyProject({ projectDir: fixture.dir, verifierVersion: "0.18.1", full: true, jobs: 4 });
    assert.equal(seq.ok, true);
    assert.equal(par.ok, true);
    assert.equal(sha256Text(JSON.stringify(par)), sha256Text(JSON.stringify(seq)));

    // Also test via CLI (exercises both Node and compiled dist/zero under ZERO_BIN).
    const cliSeq = runCli(["verify", "--project", fixture.dir, "--full", "--jobs", "1", "--json"]);
    const cliPar = runCli(["verify", "--project", fixture.dir, "--full", "--jobs", "4", "--json"]);
    assert.equal(cliSeq.status, 0, cliSeq.stdout + cliSeq.stderr);
    assert.equal(cliPar.status, 0, cliPar.stdout + cliPar.stderr);
    assert.equal(sha256Text(cliPar.stdout), sha256Text(cliSeq.stdout));
  } finally {
    fixture.cleanup();
  }
});

test("refusal fallback: failing range under --jobs 4 replays sequentially and matches --jobs 1 byte-for-byte", () => {
  const fixture = buildMultiRangeElfProject(12, 7);
  try {
    const cliSeq = runCli(["verify", "--project", fixture.dir, "--full", "--jobs", "1", "--json"]);
    const cliPar = runCli(["verify", "--project", fixture.dir, "--full", "--jobs", "4", "--json"]);
    assert.equal(cliSeq.status, 1);
    assert.equal(cliPar.status, 1);
    assert.equal(sha256Text(cliPar.stdout), sha256Text(cliSeq.stdout));
  } finally {
    fixture.cleanup();
  }
});

test("post-join SAB integrity check detects mutation and triggers deterministic fallback", () => {
  const fixture = buildMultiRangeElfProject(8);
  try {
    const proj = JSON.parse(readFileSync(join(fixture.dir, "project.json"), "utf8")) as {
      target: string;
      abi: string;
      ranges: Array<{ range_id: string; file_offset: number; used_length: number; catalog?: unknown }>;
    };
    const authored = proj.ranges
      .filter((r) => r.catalog === undefined)
      .map((r) => ({
        rangeId: r.range_id,
        fileOffset: r.file_offset,
        usedLength: r.used_length,
        codeVa: null,
        allowedSyscalls: null,
      }));

    const clean = runParallelAuthoredRanges(
      fixture.appBytes,
      proj.target,
      proj.abi,
      true,
      [],
      [],
      authored,
      4,
    );
    assert.equal(clean.ok, true);
    if (clean.ok) {
      assert.equal(clean.workerCount, 4);
      assert.equal(clean.mergedDigest, mergedRangeOutcomesDigest(clean.outcomes));
    }

    // Mutate 1 byte of the SharedArrayBuffer after join -> must fail integrity check!
    const tampered = runParallelAuthoredRanges(
      fixture.appBytes,
      proj.target,
      proj.abi,
      true,
      [],
      [],
      authored,
      4,
      30_000,
      (sab) => {
        const view = new Uint8Array(sab);
        view[0] = (view[0]! ^ 0xff) & 0xff;
      },
    );
    assert.equal(tampered.ok, false);
    if (!tampered.ok) {
      assert.equal(tampered.fallbackReason, "sab-integrity-mismatch");
    }
  } finally {
    fixture.cleanup();
  }
});

test("verifyCatalogBundlesParallel matches single-thread merged hash and falls back on SAB mutation", () => {
  const dirs = [
    join(ROOT, "catalog/core/strlen@0.0.0"),
    join(ROOT, "catalog/core/memchr@0.0.0"),
    join(ROOT, "catalog/core/memcmp@0.0.0"),
    join(ROOT, "catalog/core/memcpy@0.0.0"),
    join(ROOT, "catalog/core/memset@0.0.0"),
    join(ROOT, "catalog/core/crc32@0.0.0"),
    join(ROOT, "catalog/core/adler32@0.0.0"),
    join(ROOT, "catalog/core/fnv1a_64@0.0.0"),
  ];
  const seq = verifyCatalogBundlesParallel(dirs, 1, false);
  const par = verifyCatalogBundlesParallel(dirs, 4, false);
  assert.equal(seq.usedWorkers, 1);
  assert.equal(par.usedWorkers, 4);
  assert.equal(par.fallbackReason, null);
  assert.equal(par.mergedDigest, seq.mergedDigest);
  assert.deepEqual(par.results, seq.results);

  const tampered = verifyCatalogBundlesParallel(dirs, 4, false, 30_000, (sab) => {
    const view = new Uint8Array(sab);
    view[0] = (view[0]! ^ 0xff) & 0xff;
  });
  assert.equal(tampered.usedWorkers, 1);
  assert.equal(tampered.fallbackReason, "sab-integrity-mismatch");
  assert.equal(tampered.mergedDigest, seq.mergedDigest);
});
