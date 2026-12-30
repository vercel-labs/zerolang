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
import { decodeWasmModule } from "../src/wasm/decode.ts";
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

test("verifyProject builds real wasm32 cross-range call & call_indirect graphs and strips waived callee termination", () => {
  const lebU32 = (v: number): number[] => {
    const out: number[] = [];
    let x = v >>> 0;
    do {
      let b = x & 0x7f;
      x >>>= 7;
      if (x !== 0) b |= 0x80;
      out.push(b);
    } while (x !== 0);
    return out;
  };
  const section = (id: number, payload: number[]): number[] => [id, ...lebU32(payload.length), ...payload];
  const funcBodyWithLocals = (locals: number[], code: number[]): number[] => {
    const inner = [...locals, ...code, 0x0b];
    return [...lebU32(inner.length), ...inner];
  };
  const funcBody = (code: number[]): number[] => funcBodyWithLocals([0x00], code);

  // Build 2-function wasm32 module:
  //   type 0: () -> ()
  //   func 0 ("entry", exported): calls func 1 (`call 1` or `i32.const 0; call_indirect 0 0`)
  //   func 1 ("helper"): non-monotone loop (`i += 1; i -= 1; br 0`, waivable via `loop-termination`)
  const buildTwoFuncWasm = (mode: "direct" | "indirect"): Buffer => {
    const typeSec = section(1, [0x01, 0x60, 0x00, 0x00]); // 1 type: () -> ()
    const funcSec = section(3, [0x02, 0x00, 0x00]);       // 2 funcs of type 0
    const tableSec = mode === "indirect" ? section(4, [0x01, 0x70, 0x01, 0x01, 0x01]) : []; // 1 funcref table [1..1]
    const exportName = Array.from(Buffer.from("entry", "utf8"));
    const exportSec = section(7, [0x01, ...lebU32(exportName.length), ...exportName, 0x00, 0x00]); // export "entry" -> func 0
    const elemSec =
      mode === "indirect"
        ? section(9, [0x01, 0x00, 0x41, 0x00, 0x0b, 0x01, 0x01]) // table 0, offset i32.const 0, [func 1]
        : [];
    const entryBody =
      mode === "direct"
        ? [0x10, 0x01] // call 1
        : [0x41, 0x00, 0x11, 0x00, 0x00]; // i32.const 0; call_indirect (type 0, table 0)
    // Non-monotone loop on local 0 (i32): `loop; local.get 0; i32.const 1; i32.add; local.set 0; local.get 0; i32.const 1; i32.sub; local.set 0; br 0; end`
    const helperBody = [
      0x03, 0x40,
      0x20, 0x00, 0x41, 0x01, 0x6a, 0x21, 0x00,
      0x20, 0x00, 0x41, 0x01, 0x6b, 0x21, 0x00,
      0x0c, 0x00, 0x0b,
    ];
    const codeSec = section(10, [0x02, ...funcBody(entryBody), ...funcBodyWithLocals([0x01, 0x01, 0x7f], helperBody)]);
    return Buffer.from([0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00, ...typeSec, ...funcSec, ...tableSec, ...exportSec, ...elemSec, ...codeSec]);
  };

  const tmp = mkdtempSync(join(tmpdir(), "zerolang-checked-linking-wasm-"));
  try {
    for (const mode of ["direct", "indirect"] as const) {
      const wasmBuf = buildTwoFuncWasm(mode);
      const dec = decodeWasmModule(wasmBuf);
      assert.equal(dec.ok, true);
      if (!dec.ok) throw new Error("unreachable");
      const c0 = dec.module.codes[0]!;
      const c1 = dec.module.codes[1]!;
      const r0Len = c0.bodyOffset + c0.bodySize - c0.instructionsOffset;
      const r1Len = c1.bodyOffset + c1.bodySize - c1.instructionsOffset;

      // Probe exact waiver failure offset/length on unwaived project first so exceptions.json pins the real loop site.
      const dir = join(tmp, `wasm-${mode}`);
      mkdirSync(join(dir, "tests"), { recursive: true });
      writeFileSync(join(dir, "app"), wasmBuf);
      writeFileSync(join(dir, "intent.md"), `# wasm-${mode}\n`);
      writeFileSync(join(dir, "tests", "public.json"), '{"cases":[]}\n');
      writeFileSync(
        join(dir, "project.json"),
        JSON.stringify({
          schema: "zerolang-project-v1",
          target: "wasm32-core",
          abi: "zerolang-wasm32-leaf-v1",
          ranges: [
            { range_id: "entry", file_offset: c0.instructionsOffset, capacity: r0Len, used_length: r0Len, allowed_edges: [] },
            { range_id: "helper", file_offset: c1.instructionsOffset, capacity: r1Len, used_length: r1Len, allowed_edges: [] },
          ],
        }),
      );
      const probe = verifyProject({ projectDir: dir, verifierVersion: "0.21.0" });
      assert.equal(probe.ok, false, `unwaived wasm-${mode} helper unbounded loop must fail`);
      const helperSummary = probe.ranges.find((r) => r.range_id === "helper");
      assert.ok(helperSummary !== undefined && helperSummary.offset !== null);
      const loopRelOff = helperSummary.offset;
      const loopSlice = wasmBuf.subarray(c1.instructionsOffset + loopRelOff, c1.instructionsOffset + loopRelOff + 2);
      const loopSha = "sha256:" + createHash("sha256").update(loopSlice).digest("hex");
      writeFileSync(
        join(dir, "exceptions.json"),
        JSON.stringify({
          schema: "zerolang-exceptions-v1",
          max_exceptions: 1,
          exceptions: [
            {
              id: `ex-wasm-term-${mode}`,
              range_id: "helper",
              offset: loopRelOff,
              length: loopSlice.length,
              bytes_sha256: loopSha,
              kind: "loop-termination",
              invariant: "Test termination-waived wasm helper",
              mitigation: "Checked-linking propagation regression test",
              reviewed_by: "test",
            },
          ],
        }),
      );

      // 1. Wasm entry calling termination-waived helper across ranges MUST NOT report termination proved!
      const res = verifyProject({ projectDir: dir, verifierVersion: "0.21.0", requireCheckedLinking: true });
      assert.equal(res.ok, true, `wasm-${mode} waived project should verify: ${res.message}`);
      assert.ok(res.checked_linking !== undefined);
      assert.equal(res.checked_linking.ok, true);
      assert.ok(
        !res.checked_linking.effective_image_axes.includes("termination"),
        `wasm-${mode} entry calling termination-waived helper must NOT report termination proved`,
      );
      assert.ok(res.checked_linking.invalidated_axes.includes("termination"));
      assert.ok(!res.checked_linking.effective_image_axes.includes("functional_total"));
    }

    // 2. Fail-closed: wasm entry calls a defined function NOT covered by any declared range -> checked-linking-failed!
    const unmappedDir = join(tmp, "wasm-unmapped-callee");
    mkdirSync(join(unmappedDir, "tests"), { recursive: true });
    // Simple terminating 2-func module where entry (func 0) calls helper (func 1 = nop; end),
    // but project.json omits func 1's range!
    const typeSec = section(1, [0x01, 0x60, 0x00, 0x00]);
    const funcSec = section(3, [0x02, 0x00, 0x00]);
    const exportName = Array.from(Buffer.from("entry", "utf8"));
    const exportSec = section(7, [0x01, ...lebU32(exportName.length), ...exportName, 0x00, 0x00]);
    const codeSec = section(10, [0x02, ...funcBody([0x10, 0x01]), ...funcBody([0x01])]);
    const termWasm = Buffer.from([0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00, ...typeSec, ...funcSec, ...exportSec, ...codeSec]);
    const decTerm = decodeWasmModule(termWasm);
    assert.equal(decTerm.ok, true);
    if (!decTerm.ok) throw new Error("unreachable");
    const c0 = decTerm.module.codes[0]!;
    const r0Len = c0.bodyOffset + c0.bodySize - c0.instructionsOffset;
    writeFileSync(join(unmappedDir, "app"), termWasm);
    writeFileSync(join(unmappedDir, "intent.md"), "# wasm-unmapped\n");
    writeFileSync(join(unmappedDir, "tests", "public.json"), '{"cases":[]}\n');
    writeFileSync(
      join(unmappedDir, "project.json"),
      JSON.stringify({
        schema: "zerolang-project-v1",
        target: "wasm32-core",
        abi: "zerolang-wasm32-leaf-v1",
        ranges: [
          { range_id: "entry", file_offset: c0.instructionsOffset, capacity: r0Len, used_length: r0Len, allowed_edges: [] },
        ],
      }),
    );
    const unmappedRes = verifyProject({ projectDir: unmappedDir, verifierVersion: "0.21.0", requireCheckedLinking: true });
    assert.equal(unmappedRes.ok, false, "wasm entry calling unmapped defined function must fail closed under requireCheckedLinking");
    assert.equal(unmappedRes.code, "checked-linking-failed");
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});
