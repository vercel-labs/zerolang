/**
 * The range-table checks `loadProject` runs before it authenticates a receipt.
 *
 * A project file is untrusted input, so the overlap check has to stay cheap for a table as
 * large as the image allows, and it has to find an overlap however the entries are ordered.
 */
import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";

import { loadProject, PROJECT_SCHEMA, type RangeSpec } from "../src/project/project.ts";

type RangeEntry = {
  range_id: string;
  file_offset: number;
  capacity: number;
  used_length: number;
  allowed_edges: number[];
};

function projectWith(ranges: readonly RangeSpec[], extra: Record<string, unknown> = {}): string {
  const dir = mkdtempSync(join(tmpdir(), "zerolang-ranges-"));
  mkdirSync(join(dir, "tests"), { recursive: true });
  writeFileSync(join(dir, "intent.md"), "# Intent\n\nReturn 0.\n");
  writeFileSync(join(dir, "tests", "public.json"), '{\n  "cases": []\n}\n');
  const entries: RangeEntry[] = [];
  for (const range of ranges) {
    entries.push({
      range_id: range.range_id,
      file_offset: range.file_offset,
      capacity: range.capacity,
      used_length: range.used_length,
      allowed_edges: range.allowed_edges,
    });
  }
  const file = { schema: PROJECT_SCHEMA, target: "x86_64-linux", abi: "zerolang-leaf-v1", ranges: entries, ...extra };
  writeFileSync(join(dir, "project.json"), JSON.stringify(file) + "\n");
  return dir;
}

function range(id: string, offset: number, capacity: number): RangeSpec {
  return { range_id: id, file_offset: offset, capacity, used_length: capacity, allowed_edges: [] };
}

test("a table of one hundred thousand disjoint ranges is accepted", () => {
  const ranges: RangeSpec[] = [];
  for (let i = 0; i < 100_000; i++) {
    ranges.push(range("r" + String(i), i, 1));
  }
  const dir = projectWith(ranges);
  const started = process.hrtime.bigint();
  const loaded = loadProject(dir);
  const elapsedMs = Number(process.hrtime.bigint() - started) / 1_000_000;
  assert.equal(loaded.ok, true, loaded.ok === false ? loaded.message : "");
  assert.equal(elapsedMs < 2000, true, `loading took ${elapsedMs.toFixed(1)} ms, past the 2000 ms the sweep allows`);
});

test("an overlap is found among entries the file lists out of offset order", () => {
  // A pair scan in file order sees `outer` against `middle` first; the sweep has to keep the
  // furthest end it has passed, because `outer` also covers `inner`.
  const dir = projectWith([
    range("outer", 0, 100),
    range("middle", 150, 10),
    range("inner", 50, 10),
  ]);
  const loaded = loadProject(dir);
  assert.equal(loaded.ok, false);
  assert.equal(loaded.ok === false ? loaded.code : "", "project-invalid");
  assert.match(loaded.ok === false ? loaded.message : "", /range outer at 0\.\.100 overlaps range inner at 50\.\.60/);
});

test("an overlap between adjacent entries after the sort is refused", () => {
  const dir = projectWith([range("second", 64, 64), range("first", 0, 65)]);
  const loaded = loadProject(dir);
  assert.equal(loaded.ok, false);
  assert.equal(loaded.ok === false ? loaded.code : "", "project-invalid");
  assert.match(loaded.ok === false ? loaded.message : "", /range first at 0\.\.65 overlaps range second at 64\.\.128/);
});

test("two ranges with the same id are refused even when they do not overlap", () => {
  const dir = projectWith([range("leaf_a", 0, 64), range("leaf_a", 128, 64)]);
  const loaded = loadProject(dir);
  assert.equal(loaded.ok, false);
  assert.equal(loaded.ok === false ? loaded.code : "", "project-invalid");
  assert.match(loaded.ok === false ? loaded.message : "", /two ranges are named leaf_a/);
});

test("a table with no overlap and one entry is accepted", () => {
  const loaded = loadProject(projectWith([range("only", 0, 64)]));
  assert.equal(loaded.ok, true, loaded.ok === false ? loaded.message : "");
});
