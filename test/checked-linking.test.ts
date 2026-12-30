import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";

import {
  ALL_LINKING_AXES,
  evaluateCheckedImageLinking,
  type LinkedRangeSummary,
} from "../src/verify/checked-linking.ts";
import { findTemplate, templateEnvelope, templateHeader } from "../src/templates/templates.ts";
import { parseHexInput } from "../src/verify/parse-hex.ts";
import { verifyProject } from "../src/verify/project-verify.ts";
import { ROOT } from "./harness.ts";

function fullRange(range_id: string, overrides: Partial<LinkedRangeSummary> = {}): LinkedRangeSummary {
  return {
    range_id,
    verified: true,
    abi: "sysv-x86_64",
    accepts_secret: true,
    proved_axes: ALL_LINKING_AXES,
    waived_axes: [],
    ...overrides,
  };
}

test("evaluateCheckedImageLinking accepts closed acyclic and ranked-recursive whole images", () => {
  const acyclic = evaluateCheckedImageLinking({
    entry_range_id: "main",
    root_abi: "sysv-x86_64",
    ranges: [fullRange("main"), fullRange("helper")],
    edges: [{ from_range: "main", to_range: "helper", kind: "call", passes_secret: true }],
  });
  assert.equal(acyclic.ok, true, JSON.stringify(acyclic.violations));
  assert.deepEqual(acyclic.effective_image_axes, ALL_LINKING_AXES);
  assert.deepEqual(acyclic.invalidated_axes, []);

  const ranked = evaluateCheckedImageLinking({
    entry_range_id: "a",
    root_abi: "sysv-x86_64",
    ranges: [fullRange("a"), fullRange("b")],
    edges: [
      { from_range: "a", to_range: "b", kind: "tail_call", passes_secret: false, rank_decrease: 1 },
      { from_range: "b", to_range: "a", kind: "tail_call", passes_secret: false, rank_decrease: 1 },
    ],
  });
  assert.equal(ranked.ok, true, JSON.stringify(ranked.violations));
});

test("evaluateCheckedImageLinking negative controls reject unranked tail cycles, secret leaks, dangling targets, and transitively invalidate waived callee dependencies", () => {
  const badCycle = evaluateCheckedImageLinking({
    entry_range_id: "a",
    root_abi: "sysv-x86_64",
    ranges: [fullRange("a"), fullRange("b")],
    edges: [
      { from_range: "a", to_range: "b", kind: "tail_call", passes_secret: false },
      { from_range: "b", to_range: "a", kind: "tail_call", passes_secret: false },
    ],
  });
  assert.equal(badCycle.ok, false);
  assert.ok(badCycle.violations.some((v) => v.code === "unranked-call-cycle"));
  assert.deepEqual(badCycle.effective_image_axes, []);

  const secretLeak = evaluateCheckedImageLinking({
    entry_range_id: "main",
    root_abi: "sysv-x86_64",
    ranges: [fullRange("main"), fullRange("pub_callee", { accepts_secret: false })],
    edges: [{ from_range: "main", to_range: "pub_callee", kind: "call", passes_secret: true }],
  });
  assert.equal(secretLeak.ok, false);
  assert.ok(secretLeak.violations.some((v) => v.code === "cross-boundary-secret-leak"));

  const dangling = evaluateCheckedImageLinking({
    entry_range_id: "main",
    root_abi: "sysv-x86_64",
    ranges: [fullRange("main")],
    edges: [{ from_range: "main", to_range: "ghost", kind: "call", passes_secret: false }],
  });
  assert.equal(dangling.ok, false);
  assert.ok(dangling.violations.some((v) => v.code === "dangling-call-target"));

  const waivedCallee = evaluateCheckedImageLinking({
    entry_range_id: "main",
    root_abi: "sysv-x86_64",
    ranges: [
      fullRange("main"),
      fullRange("mid"),
      fullRange("leaf", { waived_axes: ["control_flow"] }),
    ],
    edges: [
      { from_range: "main", to_range: "mid", kind: "call", passes_secret: false },
      { from_range: "mid", to_range: "leaf", kind: "call", passes_secret: false },
    ],
  });
  assert.equal(waivedCallee.ok, true);
  assert.ok(!waivedCallee.effective_image_axes.includes("control_flow"));
  assert.ok(!waivedCallee.effective_image_axes.includes("ct_timing"));
  assert.ok(!waivedCallee.effective_image_axes.includes("functional_partial"));
  assert.ok(!waivedCallee.effective_image_axes.includes("functional_total"));
  assert.ok(waivedCallee.effective_image_axes.includes("memory_spatial"));
});

test("verifyProject computes checked_linking summary and invalidates waived spatial axes", () => {
  const buildFixture = (tmp: string, name: string): string => {
    const src = join(ROOT, "test", "fixtures", "exceptions", name);
    const parsed = parseHexInput(readFileSync(join(src, "code.hex"), "utf8"));
    assert.equal(parsed.ok, true);
    if (!parsed.ok) throw new Error("unreachable");
    const pdir = join(tmp, name);
    mkdirSync(join(pdir, "tests"), { recursive: true });
    writeFileSync(join(pdir, "app"), Buffer.from(parsed.bytes));
    writeFileSync(join(pdir, "intent.md"), `# ${name}\n`);
    writeFileSync(join(pdir, "tests", "public.json"), '{"cases":[]}\n');
    writeFileSync(join(pdir, "project.json"), readFileSync(join(src, "project.json"), "utf8"));
    writeFileSync(join(pdir, "exceptions.json"), readFileSync(join(src, "exceptions.json"), "utf8"));
    return pdir;
  };

  const tmp = mkdtempSync(join(tmpdir(), "zerolang-checked-linking-proj-"));
  try {
    // 1. Positive: clean unwaived project keeps memory_spatial, control_flow, syscalls, termination intact.
    const cleanDir = buildFixture(tmp, "valid-empty");
    const cleanRes = verifyProject({ projectDir: cleanDir, verifierVersion: "0.20.0", requireCheckedLinking: true });
    assert.equal(cleanRes.ok, true, cleanRes.message);
    assert.ok(cleanRes.checked_linking !== undefined);
    assert.equal(cleanRes.checked_linking.ok, true);
    assert.ok(cleanRes.checked_linking.effective_image_axes.includes("memory_spatial"));
    assert.ok(cleanRes.checked_linking.effective_image_axes.includes("control_flow"));

    // 2. Waived mem-bounds project strips memory_spatial (and dependent axes) in checked_linking.
    const waivedDir = buildFixture(tmp, "valid-mem-bounds");
    const waivedRes = verifyProject({ projectDir: waivedDir, verifierVersion: "0.20.0", requireCheckedLinking: true });
    assert.equal(waivedRes.ok, true, waivedRes.message);
    assert.ok(waivedRes.checked_linking !== undefined);
    assert.equal(waivedRes.checked_linking.ok, true);
    assert.ok(!waivedRes.checked_linking.effective_image_axes.includes("memory_spatial"));
    assert.ok(waivedRes.checked_linking.invalidated_axes.includes("memory_spatial"));
    assert.ok(waivedRes.checked_linking.effective_image_axes.includes("control_flow"));

    // 3. Standalone ELF whose actual entry range is NOT the first range in project.json
    //    (Agent Review regression + real cross-range call-edge extraction):
    //    - `helper` is listed FIRST in project.json (at leafOff + 16) with a `mem-bounds` waiver.
    //    - `entry` is listed SECOND in project.json (at leafOff, the real startup-envelope handoff target).
    const tpl = findTemplate("elf64-pie");
    assert.ok(tpl !== null && tpl.capacity >= 32, "expected elf64-pie template with >= 32B capacity");
    const leafOff = tpl.file_offset;
    const helperOff = leafOff + 16;
    const helperCode = [0x8b, 0x07, 0xc3]; // mov eax, [rdi]; ret
    const helperSha = "sha256:" + createHash("sha256").update(Buffer.from(helperCode)).digest("hex");

    const buildPieMulti = (
      name: string,
      entryCode: readonly number[],
      helperCodeBytes: readonly number[],
      waivedRangeId: "helper" | "entry",
    ): string => {
      const dir = join(tmp, name);
      mkdirSync(join(dir, "tests"), { recursive: true });
      const img = Buffer.alloc(tpl.image_size, 0x00);
      const hdr = templateHeader(tpl);
      const env = templateEnvelope(tpl);
      assert.ok(hdr !== null && env !== null && tpl.envelope_offset !== null);
      for (let i = 0; i < hdr.length; i++) img[i] = hdr[i]!;
      for (let i = tpl.envelope_offset; i < tpl.image_size; i++) img[i] = 0xcc;
      for (let i = 0; i < env.length; i++) img[tpl.envelope_offset + i] = env[i]!;
      for (let i = 0; i < entryCode.length; i++) img[leafOff + i] = entryCode[i]!;
      for (let i = 0; i < helperCodeBytes.length; i++) img[helperOff + i] = helperCodeBytes[i]!;
      writeFileSync(join(dir, "app"), img);
      writeFileSync(join(dir, "intent.md"), `# ${name}\n`);
      writeFileSync(join(dir, "tests", "public.json"), '{"cases":[]}\n');
      writeFileSync(
        join(dir, "project.json"),
        JSON.stringify({
          schema: "zerolang-project-v1",
          target: "linux-x86_64",
          abi: tpl.abi,
          ranges: [
            // Deliberately list `helper` FIRST and real entry `entry` SECOND!
            { range_id: "helper", file_offset: helperOff, capacity: tpl.capacity - 16, used_length: helperCodeBytes.length, allowed_edges: [] },
            { range_id: "entry", file_offset: leafOff, capacity: 16, used_length: entryCode.length, allowed_edges: [] },
          ],
        }),
      );
      const waivedBytes = waivedRangeId === "helper" ? helperCodeBytes : entryCode;
      const waivedSha = "sha256:" + createHash("sha256").update(Buffer.from(waivedBytes)).digest("hex");
      writeFileSync(
        join(dir, "exceptions.json"),
        JSON.stringify({
          schema: "zerolang-exceptions-v1",
          max_exceptions: 1,
          exceptions: [
            {
              id: `ex-${waivedRangeId}-1`,
              range_id: waivedRangeId,
              offset: 0,
              length: waivedBytes.length,
              bytes_sha256: waivedSha,
              kind: "mem-bounds",
              invariant: "Caller guarantees rdi points to 4 readable bytes",
              mitigation: "Covered by checked-linking standalone ELF test",
              reviewed_by: "test",
            },
          ],
        }),
      );
      return dir;
    };

    // 3a. `[waived helper, clean entry]`: real entry is `entry` (second range), so checked_linking
    //     MUST evaluate `entry` and preserve `memory_spatial` (NOT copy waived `helper`).
    const cleanEntryDir = buildPieMulti("pie-clean-entry-second", [0x31, 0xc0, 0xc3], helperCode, "helper");
    const cleanEntryRes = verifyProject({ projectDir: cleanEntryDir, verifierVersion: "0.20.0", requireCheckedLinking: true });
    assert.equal(cleanEntryRes.ok, true, cleanEntryRes.message);
    assert.ok(cleanEntryRes.checked_linking !== undefined);
    assert.equal(cleanEntryRes.checked_linking.ok, true);
    assert.ok(
      cleanEntryRes.checked_linking.effective_image_axes.includes("memory_spatial"),
      "standalone ELF must resolve real entry range (`entry`) rather than first listed range (`helper`)",
    );

    // 3b. `[clean decoy helper, waived entry]`: real entry is `entry` (second range, waived on
    //     mem-bounds); checked_linking MUST NOT be fooled by the clean decoy listed first and MUST
    //     strip `memory_spatial` from `effective_image_axes`!
    const waivedEntryDir = buildPieMulti("pie-waived-entry-second", helperCode, [0x31, 0xc0, 0xc3], "entry");
    const waivedEntryRes = verifyProject({ projectDir: waivedEntryDir, verifierVersion: "0.20.0", requireCheckedLinking: true });
    assert.equal(waivedEntryRes.ok, true, waivedEntryRes.message);
    assert.ok(waivedEntryRes.checked_linking !== undefined);
    assert.equal(waivedEntryRes.checked_linking.ok, true);
    assert.ok(
      !waivedEntryRes.checked_linking.effective_image_axes.includes("memory_spatial"),
      "standalone ELF with waived second-range entry must strip memory_spatial even when first listed range is clean",
    );
    assert.ok(waivedEntryRes.checked_linking.invalidated_axes.includes("memory_spatial"));
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});
