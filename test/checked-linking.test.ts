import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";

import {
  ALL_LINKING_AXES,
  MAX_LINKING_RECURSION_DEPTH,
  evaluateCheckedImageLinking,
  type LinkedRangeSummary,
} from "../src/verify/checked-linking.ts";
import { parseJson } from "../src/catalog/json.ts";
import { createCatalogSnapshotRegistry } from "../src/catalog/place.ts";
import { validateContract } from "../src/catalog/schema.ts";
import { computeBundleDigest, sha256Buffer } from "../src/catalog/validate.ts";
import { loadProject } from "../src/project/project.ts";
import { openEvaluatorKey } from "../src/receipt/key.ts";
import { RECEIPT_SCHEMA, digestBuffer, digestText, sealReceipt, type Receipt } from "../src/receipt/receipt.ts";
import { findTemplate, templateEnvelope, templateHeader } from "../src/templates/templates.ts";
import { createVerifyCacheCapability } from "../src/verify/cache.ts";
import { verifyLeaf } from "../src/verify/index.ts";
import { FUNC_V2_PROFILE } from "../src/verify/isa-profile.ts";
import { parseCachedLeafPayload, serializeCachedLeafPayload } from "../src/verify/leaf-cache.ts";
import { parseHexInput } from "../src/verify/parse-hex.ts";
import { verifyProject } from "../src/verify/project-verify.ts";
import { decodeWasmModule } from "../src/wasm/decode.ts";
import { ROOT, copyCatalogBundle } from "./harness.ts";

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
    ranges: [fullRange("a", { frame_bytes: 32 }), fullRange("b", { frame_bytes: 48 })],
    edges: [
      { from_range: "a", to_range: "b", kind: "tail_call", passes_secret: false, measure_id: "n", rank_decrease: 1 },
      { from_range: "b", to_range: "a", kind: "tail_call", passes_secret: false, measure_id: "n", rank_decrease: 1 },
    ],
  });
  assert.equal(ranked.ok, true, JSON.stringify(ranked.violations));
  assert.equal(ranked.worst_case_stack_bytes, 48);
  assert.equal(ranked.sccs.length, 1);
  assert.equal(ranked.sccs[0]!.cyclic, true);
  assert.equal(ranked.sccs[0]!.all_tail, true);
  assert.equal(ranked.sccs[0]!.measure_id, "n");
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

    // 3. Multi-range Wasm function (Security Review Finding 2): a single exported function spans
    //    `entry_head` (clean prefix) and `entry_tail` (loop-termination waived). Termination MUST
    //    NOT be reported proved even though `entry_head` itself has zero waivers!
    const splitDir = join(tmp, "wasm-split-func-tail-waiver");
    mkdirSync(join(splitDir, "tests"), { recursive: true });
    const splitPrefix = [0x01, 0x01, 0x01, 0x01]; // 4x nop
    const splitTail = [
      0x03, 0x40,
      0x20, 0x00, 0x41, 0x01, 0x6a, 0x21, 0x00,
      0x20, 0x00, 0x41, 0x01, 0x6b, 0x21, 0x00,
      0x0c, 0x00, 0x0b,
    ];
    const splitWasm = Buffer.from([
      0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
      ...section(1, [0x01, 0x60, 0x00, 0x00]),
      ...section(3, [0x01, 0x00]),
      ...section(7, [0x01, ...lebU32(exportName.length), ...exportName, 0x00, 0x00]),
      ...section(10, [0x01, ...funcBodyWithLocals([0x01, 0x01, 0x7f], [...splitPrefix, ...splitTail])]),
    ]);
    const decSplit = decodeWasmModule(splitWasm);
    assert.equal(decSplit.ok, true);
    if (!decSplit.ok) throw new Error("unreachable");
    const sc0 = decSplit.module.codes[0]!;
    const headStart = sc0.instructionsOffset;
    const headLen = splitPrefix.length;
    const tailStart = headStart + headLen;
    const tailLen = sc0.bodyOffset + sc0.bodySize - tailStart;
    writeFileSync(join(splitDir, "app"), splitWasm);
    writeFileSync(join(splitDir, "intent.md"), "# wasm-split-func\n");
    writeFileSync(join(splitDir, "tests", "public.json"), '{"cases":[]}\n');
    writeFileSync(
      join(splitDir, "project.json"),
      JSON.stringify({
        schema: "zerolang-project-v1",
        target: "wasm32-core",
        abi: "zerolang-wasm32-leaf-v1",
        ranges: [
          { range_id: "entry_head", file_offset: headStart, capacity: headLen, used_length: headLen, allowed_edges: [] },
          { range_id: "entry_tail", file_offset: tailStart, capacity: tailLen, used_length: tailLen, allowed_edges: [] },
        ],
      }),
    );
    const splitProbe = verifyProject({ projectDir: splitDir, verifierVersion: "0.21.0" });
    assert.equal(splitProbe.ok, false, "unwaived tail loop must fail");
    const tailSummary = splitProbe.ranges.find((r) => r.range_id === "entry_tail");
    assert.ok(tailSummary !== undefined && tailSummary.offset !== null);
    const tailLoopSlice = splitWasm.subarray(tailStart + tailSummary.offset, tailStart + tailSummary.offset + 2);
    const tailLoopSha = "sha256:" + createHash("sha256").update(tailLoopSlice).digest("hex");
    writeFileSync(
      join(splitDir, "exceptions.json"),
      JSON.stringify({
        schema: "zerolang-exceptions-v1",
        max_exceptions: 1,
        exceptions: [
          {
            id: "ex-wasm-tail-term",
            range_id: "entry_tail",
            offset: tailSummary.offset,
            length: tailLoopSlice.length,
            bytes_sha256: tailLoopSha,
            kind: "loop-termination",
            invariant: "Test tail-range waiver on multi-range wasm function",
            mitigation: "Checked-linking multi-range function test",
            reviewed_by: "test",
          },
        ],
      }),
    );
    const splitRes = verifyProject({ projectDir: splitDir, verifierVersion: "0.21.0", requireCheckedLinking: true });
    assert.equal(splitRes.ok, true, `split waived wasm function should verify: ${splitRes.message}`);
    assert.ok(splitRes.checked_linking !== undefined);
    assert.equal(splitRes.checked_linking.ok, true);
    assert.ok(
      !splitRes.checked_linking.effective_image_axes.includes("termination"),
      "multi-range wasm function with termination waiver in tail range MUST NOT report termination proved",
    );
    assert.ok(splitRes.checked_linking.invalidated_axes.includes("termination"));

    // 4. Passive element segment (Security Review Finding 1): passive segments MUST NOT populate
    //    static table targets or cause edge-expansion DoS; when table 0 is populated by an active
    //    segment `[func 1 (clean)]`, a 500-entry passive segment referencing `func 2 (waived)` MUST
    //    NOT be expanded as live call_indirect targets (no blowup, no false passive target).
    const passiveDir = join(tmp, "wasm-passive-elem-call-indirect");
    mkdirSync(join(passiveDir, "tests"), { recursive: true });
    // Element section: 2 segments:
    //   seg 0: active (flags=0), table 0, offset i32.const 0, [func 1]
    //   seg 1: passive (flags=1), elemkind 0x00, 500 entries pointing to func 2
    const activeSeg = [0x00, 0x41, 0x00, 0x0b, 0x01, 0x01];
    const passiveFuncs: number[] = [];
    for (let i = 0; i < 500; i++) passiveFuncs.push(0x02);
    const passiveSeg = [0x01, 0x00, ...lebU32(passiveFuncs.length), ...passiveFuncs];
    const elemSecBoth = section(9, [0x02, ...activeSeg, ...passiveSeg]);
    const passiveWasm = Buffer.from([
      0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
      ...section(1, [0x01, 0x60, 0x00, 0x00]),
      ...section(3, [0x03, 0x00, 0x00, 0x00]),
      ...section(4, [0x01, 0x70, 0x01, 0x01, 0x01]),
      ...section(7, [0x01, ...lebU32(exportName.length), ...exportName, 0x00, 0x00]),
      ...elemSecBoth,
      ...section(10, [
        0x03,
        // func 0 ("entry"): 10 repeated `call_indirect` instructions (deduped per (range, table, kind))
        ...funcBody([
          0x41, 0x00, 0x11, 0x00, 0x00,
          0x41, 0x00, 0x11, 0x00, 0x00,
          0x41, 0x00, 0x11, 0x00, 0x00,
          0x41, 0x00, 0x11, 0x00, 0x00,
        ]),
        // func 1 ("clean_helper"): nop
        ...funcBody([0x01]),
        // func 2 ("passive_only_func"): nop (NOT mapped in project.json! If passive segment were
        // treated as live table targets, checked-linking would emit unmapped-wasm-func@2 and fail!)
        ...funcBody([0x01]),
      ]),
    ]);
    const decPassive = decodeWasmModule(passiveWasm);
    assert.equal(decPassive.ok, true);
    if (!decPassive.ok) throw new Error("unreachable");
    const pc0 = decPassive.module.codes[0]!;
    const pc1 = decPassive.module.codes[1]!;
    const pr0Len = pc0.bodyOffset + pc0.bodySize - pc0.instructionsOffset;
    const pr1Len = pc1.bodyOffset + pc1.bodySize - pc1.instructionsOffset;
    writeFileSync(join(passiveDir, "app"), passiveWasm);
    writeFileSync(join(passiveDir, "intent.md"), "# wasm-passive-elem\n");
    writeFileSync(join(passiveDir, "tests", "public.json"), '{"cases":[]}\n');
    writeFileSync(
      join(passiveDir, "project.json"),
      JSON.stringify({
        schema: "zerolang-project-v1",
        target: "wasm32-core",
        abi: "zerolang-wasm32-leaf-v1",
        ranges: [
          { range_id: "entry", file_offset: pc0.instructionsOffset, capacity: pr0Len, used_length: pr0Len, allowed_edges: [] },
          { range_id: "clean_helper", file_offset: pc1.instructionsOffset, capacity: pr1Len, used_length: pr1Len, allowed_edges: [] },
        ],
      }),
    );
    const passiveRes = verifyProject({ projectDir: passiveDir, verifierVersion: "0.21.0", requireCheckedLinking: true });
    assert.equal(passiveRes.ok, true, `passive element segment must not be expanded as live table targets: ${passiveRes.message}`);
    assert.ok(passiveRes.checked_linking !== undefined && passiveRes.checked_linking.ok === true);
    assert.ok(passiveRes.checked_linking.effective_image_axes.includes("termination"));

    // 5. Mixed-signature Wasm table (Agent Review r5098633819):
    //    Table 0 holds BOTH `func 0` (`() -> ()`, entry) AND `func 1` (`(i32) -> ()`, callee).
    //    `func 0` calls `func 1` via `call_indirect (type 1)`, and `func 1` calls nothing.
    //    `func 1` ALSO has a `call_indirect (type 1)`? No: `func 0` calls type 1 (`(i32) -> ()`)
    //    and `func 1` calls type 2 (`(i32, i32) -> ()` -> `func 2`). Without signature filtering,
    //    `func 1` would appear to call `func 0` (impossible type mismatch!) creating a false cycle!
    const mixedDir = join(tmp, "wasm-mixed-sig-table");
    mkdirSync(join(mixedDir, "tests"), { recursive: true });
    const mixedWasm = Buffer.from([
      0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
      // 3 distinct types: type 0 = ()->(), type 1 = (i32)->(), type 2 = (i32, i32)->()
      ...section(1, [0x03, 0x60, 0x00, 0x00, 0x60, 0x01, 0x7f, 0x00, 0x60, 0x02, 0x7f, 0x7f, 0x00]),
      ...section(3, [0x03, 0x00, 0x01, 0x02]),
      ...section(4, [0x01, 0x70, 0x01, 0x03, 0x03]), // funcref table [3..3]
      ...section(7, [0x01, ...lebU32(exportName.length), ...exportName, 0x00, 0x00]),
      // active elem at offset 0: [func 0, func 1, func 2]
      ...section(9, [0x01, 0x00, 0x41, 0x00, 0x0b, 0x03, 0x00, 0x01, 0x02]),
      ...section(10, [
        0x03,
        // func 0 (type 0): i32.const 7; i32.const 1; call_indirect (type 1, table 0) -> only func 1 matches!
        ...funcBody([0x41, 0x07, 0x41, 0x01, 0x11, 0x01, 0x00]),
        // func 1 (type 1): i32.const 1; i32.const 2; i32.const 2; call_indirect (type 2, table 0) -> only func 2 matches!
        ...funcBody([0x41, 0x01, 0x41, 0x02, 0x41, 0x02, 0x11, 0x02, 0x00]),
        // func 2 (type 2): nop
        ...funcBody([0x01]),
      ]),
    ]);
    const decMixed = decodeWasmModule(mixedWasm);
    assert.equal(decMixed.ok, true);
    if (!decMixed.ok) throw new Error("unreachable");
    const mc0 = decMixed.module.codes[0]!;
    const mc1 = decMixed.module.codes[1]!;
    const mc2 = decMixed.module.codes[2]!;
    writeFileSync(join(mixedDir, "app"), mixedWasm);
    writeFileSync(join(mixedDir, "intent.md"), "# wasm-mixed-sig\n");
    writeFileSync(join(mixedDir, "tests", "public.json"), '{"cases":[]}\n');
    writeFileSync(
      join(mixedDir, "project.json"),
      JSON.stringify({
        schema: "zerolang-project-v1",
        target: "wasm32-core",
        abi: "zerolang-wasm32-leaf-v1",
        ranges: [
          { range_id: "r0", file_offset: mc0.instructionsOffset, capacity: mc0.bodyOffset + mc0.bodySize - mc0.instructionsOffset, used_length: mc0.bodyOffset + mc0.bodySize - mc0.instructionsOffset, allowed_edges: [] },
          { range_id: "r1", file_offset: mc1.instructionsOffset, capacity: mc1.bodyOffset + mc1.bodySize - mc1.instructionsOffset, used_length: mc1.bodyOffset + mc1.bodySize - mc1.instructionsOffset, allowed_edges: [] },
          { range_id: "r2", file_offset: mc2.instructionsOffset, capacity: mc2.bodyOffset + mc2.bodySize - mc2.instructionsOffset, used_length: mc2.bodyOffset + mc2.bodySize - mc2.instructionsOffset, allowed_edges: [] },
        ],
      }),
    );
    const mixedRes = verifyProject({ projectDir: mixedDir, verifierVersion: "0.21.0", requireCheckedLinking: true });
    assert.equal(mixedRes.ok, true, `mixed-signature acyclic table must not create false call cycle: ${mixedRes.message}`);
    assert.ok(mixedRes.checked_linking !== undefined && mixedRes.checked_linking.ok === true);

    // 6. Exported Wasm table exposing a termination-waived helper (Agent Review r5098633834):
    //    `func 0` ("entry", exported func) is clean and does NOT call `func 1`.
    //    `func 1` ("helper", termination-waived) is NOT exported as a func, ONLY placed in
    //    exported table "tbl" (kind=0x01). Checked linking MUST include exported table entries
    //    and strip `termination` from `effective_image_axes`!
    const expTblDir = join(tmp, "wasm-exported-table-waived");
    mkdirSync(join(expTblDir, "tests"), { recursive: true });
    const tblName = Array.from(Buffer.from("tbl", "utf8"));
    const expTblWasm = Buffer.from([
      0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
      ...section(1, [0x01, 0x60, 0x00, 0x00]),
      ...section(3, [0x02, 0x00, 0x00]),
      ...section(4, [0x01, 0x70, 0x01, 0x01, 0x01]),
      // 2 exports: func 0 ("entry", kind=0x00) AND table 0 ("tbl", kind=0x01)
      ...section(7, [0x02, ...lebU32(exportName.length), ...exportName, 0x00, 0x00, ...lebU32(tblName.length), ...tblName, 0x01, 0x00]),
      // active elem puts func 1 in table 0 slot 0
      ...section(9, [0x01, 0x00, 0x41, 0x00, 0x0b, 0x01, 0x01]),
      ...section(10, [
        0x02,
        ...funcBody([0x01]), // func 0: clean nop
        ...funcBodyWithLocals([0x01, 0x01, 0x7f], splitTail), // func 1: termination-waived loop
      ]),
    ]);
    const decExpTbl = decodeWasmModule(expTblWasm);
    assert.equal(decExpTbl.ok, true);
    if (!decExpTbl.ok) throw new Error("unreachable");
    const ec0 = decExpTbl.module.codes[0]!;
    const ec1 = decExpTbl.module.codes[1]!;
    const er0Len = ec0.bodyOffset + ec0.bodySize - ec0.instructionsOffset;
    const er1Len = ec1.bodyOffset + ec1.bodySize - ec1.instructionsOffset;
    writeFileSync(join(expTblDir, "app"), expTblWasm);
    writeFileSync(join(expTblDir, "intent.md"), "# wasm-exported-table\n");
    writeFileSync(join(expTblDir, "tests", "public.json"), '{"cases":[]}\n');
    writeFileSync(
      join(expTblDir, "project.json"),
      JSON.stringify({
        schema: "zerolang-project-v1",
        target: "wasm32-core",
        abi: "zerolang-wasm32-leaf-v1",
        ranges: [
          { range_id: "entry", file_offset: ec0.instructionsOffset, capacity: er0Len, used_length: er0Len, allowed_edges: [] },
          { range_id: "tbl_helper", file_offset: ec1.instructionsOffset, capacity: er1Len, used_length: er1Len, allowed_edges: [] },
        ],
      }),
    );
    const expTblProbe = verifyProject({ projectDir: expTblDir, verifierVersion: "0.21.0" });
    assert.equal(expTblProbe.ok, false);
    const tblHelperSum = expTblProbe.ranges.find((r) => r.range_id === "tbl_helper");
    assert.ok(tblHelperSum !== undefined && tblHelperSum.offset !== null);
    const tblLoopSlice = expTblWasm.subarray(ec1.instructionsOffset + tblHelperSum.offset, ec1.instructionsOffset + tblHelperSum.offset + 2);
    const tblLoopSha = "sha256:" + createHash("sha256").update(tblLoopSlice).digest("hex");
    writeFileSync(
      join(expTblDir, "exceptions.json"),
      JSON.stringify({
        schema: "zerolang-exceptions-v1",
        max_exceptions: 1,
        exceptions: [
          {
            id: "ex-wasm-exptbl-term",
            range_id: "tbl_helper",
            offset: tblHelperSum.offset,
            length: tblLoopSlice.length,
            bytes_sha256: tblLoopSha,
            kind: "loop-termination",
            invariant: "Test exported-table termination-waived helper",
            mitigation: "Checked-linking exported table test",
            reviewed_by: "test",
          },
        ],
      }),
    );
    const expTblRes = verifyProject({ projectDir: expTblDir, verifierVersion: "0.21.0", requireCheckedLinking: true });
    assert.equal(expTblRes.ok, true, `exported-table waived project should verify: ${expTblRes.message}`);
    assert.ok(expTblRes.checked_linking !== undefined && expTblRes.checked_linking.ok === true);
    assert.ok(
      !expTblRes.checked_linking.effective_image_axes.includes("termination"),
      "termination-waived function exposed via exported Wasm table MUST strip termination from image axes",
    );
    assert.ok(expTblRes.checked_linking.invalidated_axes.includes("termination"));

    // 7. Many export aliases of one Wasm table (Security Review DoS fix):
    //    Export table 0 under 200 distinct aliases ("t0".."t199") alongside func 0 + func 1;
    //    table 0 MUST be expanded strictly once (no alias blowup) and verify cleanly.
    const aliasDir = join(tmp, "wasm-aliased-table-exports");
    mkdirSync(join(aliasDir, "tests"), { recursive: true });
    const aliasExports: number[] = [...lebU32(exportName.length), ...exportName, 0x00, 0x00];
    const ALIAS_COUNT = 200;
    for (let a = 0; a < ALIAS_COUNT; a++) {
      const nm = Array.from(Buffer.from(`t${String(a)}`, "utf8"));
      aliasExports.push(...lebU32(nm.length), ...nm, 0x01, 0x00);
    }
    const aliasWasm = Buffer.from([
      0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
      ...section(1, [0x01, 0x60, 0x00, 0x00]),
      ...section(3, [0x02, 0x00, 0x00]),
      ...section(4, [0x01, 0x70, 0x01, 0x01, 0x01]),
      ...section(7, [...lebU32(1 + ALIAS_COUNT), ...aliasExports]),
      ...section(9, [0x01, 0x00, 0x41, 0x00, 0x0b, 0x01, 0x01]),
      ...section(10, [0x02, ...funcBody([0x01]), ...funcBody([0x01])]),
    ]);
    const decAlias = decodeWasmModule(aliasWasm);
    assert.equal(decAlias.ok, true);
    if (!decAlias.ok) throw new Error("unreachable");
    const ac0 = decAlias.module.codes[0]!;
    const ac1 = decAlias.module.codes[1]!;
    writeFileSync(join(aliasDir, "app"), aliasWasm);
    writeFileSync(join(aliasDir, "intent.md"), "# wasm-aliased-table\n");
    writeFileSync(join(aliasDir, "tests", "public.json"), '{"cases":[]}\n');
    writeFileSync(
      join(aliasDir, "project.json"),
      JSON.stringify({
        schema: "zerolang-project-v1",
        target: "wasm32-core",
        abi: "zerolang-wasm32-leaf-v1",
        ranges: [
          { range_id: "entry", file_offset: ac0.instructionsOffset, capacity: ac0.bodyOffset + ac0.bodySize - ac0.instructionsOffset, used_length: ac0.bodyOffset + ac0.bodySize - ac0.instructionsOffset, allowed_edges: [] },
          { range_id: "helper", file_offset: ac1.instructionsOffset, capacity: ac1.bodyOffset + ac1.bodySize - ac1.instructionsOffset, used_length: ac1.bodyOffset + ac1.bodySize - ac1.instructionsOffset, allowed_edges: [] },
        ],
      }),
    );
    const aliasRes = verifyProject({ projectDir: aliasDir, verifierVersion: "0.21.0", requireCheckedLinking: true });
    assert.equal(aliasRes.ok, true, `200 export aliases of one table must dedupe cleanly: ${aliasRes.message}`);
    assert.ok(aliasRes.checked_linking !== undefined && aliasRes.checked_linking.ok === true);

    // 8. Exported funcref global exposing a termination-waived helper (Agent Review r5098720934):
    //    `func 0` ("entry") is clean and does not call `func 1`; `func 1` ("glob_helper") is
    //    exposed ONLY through exported immutable `funcref` global "g" = `(ref.func 1)`.
    //    Checked linking MUST include `func 1` as an entry root and strip `termination`!
    const expGlobDir = join(tmp, "wasm-exported-funcref-global");
    mkdirSync(join(expGlobDir, "tests"), { recursive: true });
    const globName = Array.from(Buffer.from("g", "utf8"));
    const expGlobWasm = Buffer.from([
      0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
      ...section(1, [0x01, 0x60, 0x00, 0x00]),
      ...section(3, [0x02, 0x00, 0x00]),
      // Global section (id=6): 1 immutable funcref global (0x70, mut=0x00), init = ref.func 1 (0xd2 0x01), end (0x0b)
      ...section(6, [0x01, 0x70, 0x00, 0xd2, 0x01, 0x0b]),
      // Export section: func 0 ("entry", kind=0x00) AND global 0 ("g", kind=0x03)
      ...section(7, [0x02, ...lebU32(exportName.length), ...exportName, 0x00, 0x00, ...lebU32(globName.length), ...globName, 0x03, 0x00]),
      // Declarative element segment (flags=3, elemkind=0x00, [func 1]) to satisfy Wasm validation of ref.func 1
      ...section(9, [0x01, 0x03, 0x00, 0x01, 0x01]),
      ...section(10, [
        0x02,
        ...funcBody([0x01]),
        ...funcBodyWithLocals([0x01, 0x01, 0x7f], splitTail),
      ]),
    ]);
    const decExpGlob = decodeWasmModule(expGlobWasm);
    assert.equal(decExpGlob.ok, true);
    if (!decExpGlob.ok) throw new Error("unreachable");
    const gc0 = decExpGlob.module.codes[0]!;
    const gc1 = decExpGlob.module.codes[1]!;
    const gr0Len = gc0.bodyOffset + gc0.bodySize - gc0.instructionsOffset;
    const gr1Len = gc1.bodyOffset + gc1.bodySize - gc1.instructionsOffset;
    writeFileSync(join(expGlobDir, "app"), expGlobWasm);
    writeFileSync(join(expGlobDir, "intent.md"), "# wasm-exported-funcref-global\n");
    writeFileSync(join(expGlobDir, "tests", "public.json"), '{"cases":[]}\n');
    writeFileSync(
      join(expGlobDir, "project.json"),
      JSON.stringify({
        schema: "zerolang-project-v1",
        target: "wasm32-core",
        abi: "zerolang-wasm32-leaf-v1",
        ranges: [
          { range_id: "entry", file_offset: gc0.instructionsOffset, capacity: gr0Len, used_length: gr0Len, allowed_edges: [] },
          { range_id: "glob_helper", file_offset: gc1.instructionsOffset, capacity: gr1Len, used_length: gr1Len, allowed_edges: [] },
        ],
      }),
    );
    const expGlobProbe = verifyProject({ projectDir: expGlobDir, verifierVersion: "0.21.0" });
    assert.equal(expGlobProbe.ok, false);
    const globHelperSum = expGlobProbe.ranges.find((r) => r.range_id === "glob_helper");
    assert.ok(globHelperSum !== undefined && globHelperSum.offset !== null);
    const globLoopSlice = expGlobWasm.subarray(gc1.instructionsOffset + globHelperSum.offset, gc1.instructionsOffset + globHelperSum.offset + 2);
    const globLoopSha = "sha256:" + createHash("sha256").update(globLoopSlice).digest("hex");
    writeFileSync(
      join(expGlobDir, "exceptions.json"),
      JSON.stringify({
        schema: "zerolang-exceptions-v1",
        max_exceptions: 1,
        exceptions: [
          {
            id: "ex-wasm-expglob-term",
            range_id: "glob_helper",
            offset: globHelperSum.offset,
            length: globLoopSlice.length,
            bytes_sha256: globLoopSha,
            kind: "loop-termination",
            invariant: "Test exported funcref global termination-waived helper",
            mitigation: "Checked-linking exported funcref global test",
            reviewed_by: "test",
          },
        ],
      }),
    );
    const expGlobRes = verifyProject({ projectDir: expGlobDir, verifierVersion: "0.21.0", requireCheckedLinking: true });
    assert.equal(expGlobRes.ok, true, `exported funcref global waived project should verify: ${expGlobRes.message}`);
    assert.ok(expGlobRes.checked_linking !== undefined && expGlobRes.checked_linking.ok === true);
    assert.ok(
      !expGlobRes.checked_linking.effective_image_axes.includes("termination"),
      "termination-waived function exposed via exported funcref global MUST strip termination from image axes",
    );
    assert.ok(expGlobRes.checked_linking.invalidated_axes.includes("termination"));
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test("verifyProject indexes Wasm ranges and charges work budget during checked-linking even with requireCheckedLinking off", () => {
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
  const funcBody = (code: number[]): number[] => {
    const inner = [0x00, ...code, 0x0b];
    return [...lebU32(inner.length), ...inner];
  };

  const N = 1200;
  const funcTypeIndices: number[] = [...lebU32(N)];
  const codeBodies: number[] = [...lebU32(N)];
  for (let i = 0; i < N; i++) {
    funcTypeIndices.push(0x00);
    codeBodies.push(...funcBody([0x01])); // nop; end
  }
  const exportName = Array.from(Buffer.from("entry", "utf8"));
  const wasmBuf = Buffer.from([
    0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
    ...section(1, [0x01, 0x60, 0x00, 0x00]),
    ...section(3, funcTypeIndices),
    ...section(7, [0x01, ...lebU32(exportName.length), ...exportName, 0x00, 0x00]),
    ...section(10, codeBodies),
  ]);
  const dec = decodeWasmModule(wasmBuf);
  assert.equal(dec.ok, true);
  if (!dec.ok) throw new Error("unreachable");

  const tmp = mkdtempSync(join(tmpdir(), "zerolang-wasm-linking-budget-"));
  try {
    mkdirSync(join(tmp, "tests"), { recursive: true });
    writeFileSync(join(tmp, "app"), wasmBuf);
    writeFileSync(join(tmp, "intent.md"), "# many-tiny-wasm-funcs\n");
    writeFileSync(join(tmp, "tests", "public.json"), '{"cases":[]}\n');
    const ranges = dec.module.codes.map((c, idx) => {
      const len = c.bodyOffset + c.bodySize - c.instructionsOffset;
      return {
        range_id: `fn_${String(idx)}`,
        file_offset: c.instructionsOffset,
        capacity: len,
        used_length: len,
        allowed_edges: [],
      };
    });
    writeFileSync(
      join(tmp, "project.json"),
      JSON.stringify({
        schema: "zerolang-project-v1",
        target: "wasm32-core",
        abi: "zerolang-wasm32-leaf-v1",
        ranges,
      }),
    );

    // 1. Default budget succeeds quickly in O((R + F) log R) and charges wasmWorkBudget
    //    strictly less than quadratic (N * N = 1,440,000 >> 250,000).
    const fullBudget = { remaining: 250_000 };
    const fullRes = verifyProject({
      projectDir: tmp,
      verifierVersion: "0.21.0",
      requireCheckedLinking: false,
      wasmWorkBudget: fullBudget,
    });
    assert.equal(fullRes.ok, true, fullRes.message);
    const totalUsed = 250_000 - fullBudget.remaining;
    assert.ok(totalUsed > 0, "expected verifyProject to charge wasmWorkBudget");
    assert.ok(totalUsed < 250_000, `expected sub-quadratic budget usage, used ${String(totalUsed)}`);

    // 2. Tight budget exhausted during automatic checked-linking MUST fail closed with
    //    wasm-verify-budget even when requireCheckedLinking is false.
    const tightBudget = { remaining: Math.max(1, totalUsed - 50) };
    const tightRes = verifyProject({
      projectDir: tmp,
      verifierVersion: "0.21.0",
      requireCheckedLinking: false,
      wasmWorkBudget: tightBudget,
    });
    assert.equal(tightRes.ok, false, "tight budget must fail closed during Wasm checked-linking even when requireCheckedLinking is false");
    assert.equal(tightRes.code, "wasm-verify-budget");
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test("checked-linking error nodes and multi-entry roots cannot be impersonated by attacker-chosen range_ids", () => {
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
  const funcBody = (code: number[]): number[] => {
    const inner = [0x00, ...code, 0x0b];
    return [...lebU32(inner.length), ...inner];
  };
  const exportName = Array.from(Buffer.from("entry", "utf8"));

  const tmp = mkdtempSync(join(tmpdir(), "zerolang-checked-linking-impersonate-"));
  try {
    // 1. Impersonating `unmapped-wasm-func@1`:
    //    func 0 ("entry") calls func 1 (unmapped in project.json!), while attacker adds a clean
    //    decoy range covering func 2 literally named "unmapped-wasm-func@1".
    const imp1Dir = join(tmp, "imp-unmapped-func");
    mkdirSync(join(imp1Dir, "tests"), { recursive: true });
    const wasm1 = Buffer.from([
      0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
      ...section(1, [0x01, 0x60, 0x00, 0x00]),
      ...section(3, [0x03, 0x00, 0x00, 0x00]),
      ...section(7, [0x01, ...lebU32(exportName.length), ...exportName, 0x00, 0x00]),
      ...section(10, [0x03, ...funcBody([0x10, 0x01]), ...funcBody([0x01]), ...funcBody([0x01])]),
    ]);
    const dec1 = decodeWasmModule(wasm1);
    assert.equal(dec1.ok, true);
    if (!dec1.ok) throw new Error("unreachable");
    const c0 = dec1.module.codes[0]!;
    const c2 = dec1.module.codes[2]!;
    writeFileSync(join(imp1Dir, "app"), wasm1);
    writeFileSync(join(imp1Dir, "intent.md"), "# imp-unmapped-func\n");
    writeFileSync(join(imp1Dir, "tests", "public.json"), '{"cases":[]}\n');
    writeFileSync(
      join(imp1Dir, "project.json"),
      JSON.stringify({
        schema: "zerolang-project-v1",
        target: "wasm32-core",
        abi: "zerolang-wasm32-leaf-v1",
        ranges: [
          { range_id: "entry", file_offset: c0.instructionsOffset, capacity: c0.bodyOffset + c0.bodySize - c0.instructionsOffset, used_length: c0.bodyOffset + c0.bodySize - c0.instructionsOffset, allowed_edges: [] },
          { range_id: "unmapped-wasm-func@1", file_offset: c2.instructionsOffset, capacity: c2.bodyOffset + c2.bodySize - c2.instructionsOffset, used_length: c2.bodyOffset + c2.bodySize - c2.instructionsOffset, allowed_edges: [] },
        ],
      }),
    );
    const res1 = verifyProject({ projectDir: imp1Dir, verifierVersion: "0.21.0", requireCheckedLinking: true });
    assert.equal(res1.ok, false, "attacker-named range 'unmapped-wasm-func@1' MUST NOT suppress dangling-call-target");
    assert.equal(res1.code, "checked-linking-failed");

    // 2. Impersonating `unresolvable-wasm-exported-global@0`:
    //    Export a mutable funcref global (unresolvable target set at checked-linking) while
    //    attacker names func 1's range "unresolvable-wasm-exported-global@0".
    const imp2Dir = join(tmp, "imp-unresolvable-exported-global");
    mkdirSync(join(imp2Dir, "tests"), { recursive: true });
    const gName = Array.from(Buffer.from("g", "utf8"));
    const wasm2 = Buffer.from([
      0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
      ...section(1, [0x01, 0x60, 0x00, 0x00]),
      ...section(3, [0x02, 0x00, 0x00]),
      // Mutable funcref global 0 initialized to ref.null func (0xd0 0x70 0x0b)
      ...section(6, [0x01, 0x70, 0x01, 0xd0, 0x70, 0x0b]),
      ...section(7, [0x02, ...lebU32(exportName.length), ...exportName, 0x00, 0x00, ...lebU32(gName.length), ...gName, 0x03, 0x00]),
      ...section(10, [0x02, ...funcBody([0x01]), ...funcBody([0x01])]),
    ]);
    const dec2 = decodeWasmModule(wasm2);
    assert.equal(dec2.ok, true);
    if (!dec2.ok) throw new Error("unreachable");
    const i0 = dec2.module.codes[0]!;
    const i1 = dec2.module.codes[1]!;
    writeFileSync(join(imp2Dir, "app"), wasm2);
    writeFileSync(join(imp2Dir, "intent.md"), "# imp-unresolvable-exported-global\n");
    writeFileSync(join(imp2Dir, "tests", "public.json"), '{"cases":[]}\n');
    writeFileSync(
      join(imp2Dir, "project.json"),
      JSON.stringify({
        schema: "zerolang-project-v1",
        target: "wasm32-core",
        abi: "zerolang-wasm32-leaf-v1",
        ranges: [
          { range_id: "entry", file_offset: i0.instructionsOffset, capacity: i0.bodyOffset + i0.bodySize - i0.instructionsOffset, used_length: i0.bodyOffset + i0.bodySize - i0.instructionsOffset, allowed_edges: [] },
          { range_id: "unresolvable-wasm-exported-global@0", file_offset: i1.instructionsOffset, capacity: i1.bodyOffset + i1.bodySize - i1.instructionsOffset, used_length: i1.bodyOffset + i1.bodySize - i1.instructionsOffset, allowed_edges: [] },
        ],
      }),
    );
    const res2 = verifyProject({ projectDir: imp2Dir, verifierVersion: "0.21.0", requireCheckedLinking: true });
    assert.equal(res2.ok, false, "attacker-named range 'unresolvable-wasm-exported-global@0' MUST NOT suppress missing-entry-range error");
    assert.equal(res2.code, "checked-linking-failed");

    // 3. Multi-export module must NOT inject a synthetic `__wasm_exports_root__` node into
    //    `per_range_effective_axes`, and direct `evaluateCheckedImageLinking` with `entry_range_ids`
    //    handles a range literally named `__wasm_exports_root__` without colliding.
    const imp3Dir = join(tmp, "multi-export-no-synthetic-root");
    mkdirSync(join(imp3Dir, "tests"), { recursive: true });
    const exp2 = Array.from(Buffer.from("entry2", "utf8"));
    const wasm3 = Buffer.from([
      0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
      ...section(1, [0x01, 0x60, 0x00, 0x00]),
      ...section(3, [0x02, 0x00, 0x00]),
      ...section(7, [0x02, ...lebU32(exportName.length), ...exportName, 0x00, 0x00, ...lebU32(exp2.length), ...exp2, 0x00, 0x01]),
      ...section(10, [0x02, ...funcBody([0x01]), ...funcBody([0x01])]),
    ]);
    const dec3 = decodeWasmModule(wasm3);
    assert.equal(dec3.ok, true);
    if (!dec3.ok) throw new Error("unreachable");
    const r0 = dec3.module.codes[0]!;
    const r1 = dec3.module.codes[1]!;
    writeFileSync(join(imp3Dir, "app"), wasm3);
    writeFileSync(join(imp3Dir, "intent.md"), "# multi-export-no-synthetic-root\n");
    writeFileSync(join(imp3Dir, "tests", "public.json"), '{"cases":[]}\n');
    writeFileSync(
      join(imp3Dir, "project.json"),
      JSON.stringify({
        schema: "zerolang-project-v1",
        target: "wasm32-core",
        abi: "zerolang-wasm32-leaf-v1",
        ranges: [
          { range_id: "entry1", file_offset: r0.instructionsOffset, capacity: r0.bodyOffset + r0.bodySize - r0.instructionsOffset, used_length: r0.bodyOffset + r0.bodySize - r0.instructionsOffset, allowed_edges: [] },
          { range_id: "entry2", file_offset: r1.instructionsOffset, capacity: r1.bodyOffset + r1.bodySize - r1.instructionsOffset, used_length: r1.bodyOffset + r1.bodySize - r1.instructionsOffset, allowed_edges: [] },
        ],
      }),
    );
    const res3 = verifyProject({ projectDir: imp3Dir, verifierVersion: "0.21.0", requireCheckedLinking: true });
    assert.equal(res3.ok, true, `multi-export project should verify: ${res3.message}`);
    assert.ok(res3.checked_linking !== undefined);
    assert.equal(Object.prototype.hasOwnProperty.call(res3.checked_linking.per_range_effective_axes, "__wasm_exports_root__"), false);

    const directMulti = evaluateCheckedImageLinking({
      entry_range_id: "__wasm_exports_root__",
      entry_range_ids: ["__wasm_exports_root__", "entry2"],
      root_abi: "sysv-x86_64",
      ranges: [fullRange("__wasm_exports_root__"), fullRange("entry2", { waived_axes: ["termination"] })],
      edges: [],
    });
    assert.equal(directMulti.ok, true);
    assert.ok(!directMulti.effective_image_axes.includes("termination"));
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test("checked linking includes functions returned or escaping as funcref results in the callable set", () => {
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
  const exportName = Array.from(Buffer.from("get_fn", "utf8"));
  const nonMonotoneLoop = [
    0x03, 0x40,
    0x20, 0x00, 0x41, 0x01, 0x6a, 0x21, 0x00,
    0x20, 0x00, 0x41, 0x01, 0x6b, 0x21, 0x00,
    0x0c, 0x00, 0x0b,
  ];

  const tmp = mkdtempSync(join(tmpdir(), "zerolang-checked-linking-funcref-escape-"));
  try {
    const runWaivedEscapeCase = (name: string, wasmBuf: Buffer): void => {
      const dir = join(tmp, name);
      mkdirSync(join(dir, "tests"), { recursive: true });
      const dec = decodeWasmModule(wasmBuf);
      assert.equal(dec.ok, true, `${name} decode failed`);
      if (!dec.ok) throw new Error("unreachable");
      const c0 = dec.module.codes[0]!;
      const c1 = dec.module.codes[1]!;
      const r0Len = c0.bodyOffset + c0.bodySize - c0.instructionsOffset;
      const r1Len = c1.bodyOffset + c1.bodySize - c1.instructionsOffset;
      writeFileSync(join(dir, "app"), wasmBuf);
      writeFileSync(join(dir, "intent.md"), `# ${name}\n`);
      writeFileSync(join(dir, "tests", "public.json"), '{"cases":[]}\n');
      writeFileSync(
        join(dir, "project.json"),
        JSON.stringify({
          schema: "zerolang-project-v1",
          target: "wasm32-core",
          abi: "zerolang-wasm32-leaf-v1",
          ranges: [
            { range_id: "entry", file_offset: c0.instructionsOffset, capacity: r0Len, used_length: r0Len, allowed_edges: [] },
            { range_id: "escaped_helper", file_offset: c1.instructionsOffset, capacity: r1Len, used_length: r1Len, allowed_edges: [] },
          ],
        }),
      );
      const probe = verifyProject({ projectDir: dir, verifierVersion: "0.21.0" });
      assert.equal(probe.ok, false, `${name}: unwaived helper loop must fail`);
      const helperSum = probe.ranges.find((r) => r.range_id === "escaped_helper");
      assert.ok(helperSum !== undefined && helperSum.offset !== null);
      const loopSlice = wasmBuf.subarray(c1.instructionsOffset + helperSum.offset, c1.instructionsOffset + helperSum.offset + 2);
      const loopSha = "sha256:" + createHash("sha256").update(loopSlice).digest("hex");
      writeFileSync(
        join(dir, "exceptions.json"),
        JSON.stringify({
          schema: "zerolang-exceptions-v1",
          max_exceptions: 1,
          exceptions: [
            {
              id: `ex-${name}`,
              range_id: "escaped_helper",
              offset: helperSum.offset,
              length: loopSlice.length,
              bytes_sha256: loopSha,
              kind: "loop-termination",
              invariant: "Test escaping funcref termination-waived helper",
              mitigation: "Checked-linking funcref escape test",
              reviewed_by: "test",
            },
          ],
        }),
      );
      const res = verifyProject({ projectDir: dir, verifierVersion: "0.21.0", requireCheckedLinking: true });
      assert.equal(res.ok, true, `${name} waived project should verify: ${res.message}`);
      assert.ok(res.checked_linking !== undefined && res.checked_linking.ok === true);
      assert.ok(
        !res.checked_linking.effective_image_axes.includes("termination"),
        `${name}: termination-waived function escaping as funcref MUST strip termination from effective_image_axes`,
      );
      assert.ok(res.checked_linking.invalidated_axes.includes("termination"));
    };

    // 1. Direct `ref.func 1` returned as a `funcref` result from exported `get_fn`.
    //    type 0: () -> funcref (0x70), type 1: () -> ()
    //    declarative elem segment declares func 1 for Wasm validation of `ref.func 1`.
    const directRefWasm = Buffer.from([
      0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
      ...section(1, [0x02, 0x60, 0x00, 0x01, 0x70, 0x60, 0x00, 0x00]),
      ...section(3, [0x02, 0x00, 0x01]),
      ...section(7, [0x01, ...lebU32(exportName.length), ...exportName, 0x00, 0x00]),
      ...section(9, [0x01, 0x03, 0x00, 0x01, 0x01]),
      ...section(10, [0x02, ...funcBody([0xd2, 0x01]), ...funcBodyWithLocals([0x01, 0x01, 0x7f], nonMonotoneLoop)]),
    ]);
    runWaivedEscapeCase("direct-ref-func-result", directRefWasm);

    // 2. Non-exported funcref global returned via `global.get 0` from exported `get_fn`.
    const globalRefWasm = Buffer.from([
      0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
      ...section(1, [0x02, 0x60, 0x00, 0x01, 0x70, 0x60, 0x00, 0x00]),
      ...section(3, [0x02, 0x00, 0x01]),
      ...section(6, [0x01, 0x70, 0x00, 0xd2, 0x01, 0x0b]),
      ...section(7, [0x01, ...lebU32(exportName.length), ...exportName, 0x00, 0x00]),
      ...section(9, [0x01, 0x03, 0x00, 0x01, 0x01]),
      ...section(10, [0x02, ...funcBody([0x23, 0x00]), ...funcBodyWithLocals([0x01, 0x01, 0x7f], nonMonotoneLoop)]),
    ]);
    runWaivedEscapeCase("non-exported-global-get-result", globalRefWasm);

    // 3. Non-exported table read via `table.get 0` and returned as `funcref` result from exported `get_fn`.
    const tableGetWasm = Buffer.from([
      0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
      ...section(1, [0x02, 0x60, 0x00, 0x01, 0x70, 0x60, 0x00, 0x00]),
      ...section(3, [0x02, 0x00, 0x01]),
      ...section(4, [0x01, 0x70, 0x01, 0x01, 0x01]),
      ...section(7, [0x01, ...lebU32(exportName.length), ...exportName, 0x00, 0x00]),
      ...section(9, [0x01, 0x00, 0x41, 0x00, 0x0b, 0x01, 0x01]),
      ...section(10, [0x02, ...funcBody([0x41, 0x00, 0x25, 0x00]), ...funcBodyWithLocals([0x01, 0x01, 0x7f], nonMonotoneLoop)]),
    ]);
    runWaivedEscapeCase("non-exported-table-get-result", tableGetWasm);

    // 4. Unmapped function returned via `ref.func 1` MUST fail closed under `requireCheckedLinking: true`.
    const unmappedDir = join(tmp, "unmapped-ref-func-result");
    mkdirSync(join(unmappedDir, "tests"), { recursive: true });
    const unmappedWasm = Buffer.from([
      0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
      ...section(1, [0x02, 0x60, 0x00, 0x01, 0x70, 0x60, 0x00, 0x00]),
      ...section(3, [0x02, 0x00, 0x01]),
      ...section(7, [0x01, ...lebU32(exportName.length), ...exportName, 0x00, 0x00]),
      ...section(9, [0x01, 0x03, 0x00, 0x01, 0x01]),
      ...section(10, [0x02, ...funcBody([0xd2, 0x01]), ...funcBody([0x01])]),
    ]);
    const decUnmapped = decodeWasmModule(unmappedWasm);
    assert.equal(decUnmapped.ok, true);
    if (!decUnmapped.ok) throw new Error("unreachable");
    const uc0 = decUnmapped.module.codes[0]!;
    writeFileSync(join(unmappedDir, "app"), unmappedWasm);
    writeFileSync(join(unmappedDir, "intent.md"), "# unmapped-ref-func-result\n");
    writeFileSync(join(unmappedDir, "tests", "public.json"), '{"cases":[]}\n');
    writeFileSync(
      join(unmappedDir, "project.json"),
      JSON.stringify({
        schema: "zerolang-project-v1",
        target: "wasm32-core",
        abi: "zerolang-wasm32-leaf-v1",
        ranges: [
          { range_id: "entry", file_offset: uc0.instructionsOffset, capacity: uc0.bodyOffset + uc0.bodySize - uc0.instructionsOffset, used_length: uc0.bodyOffset + uc0.bodySize - uc0.instructionsOffset, allowed_edges: [] },
        ],
      }),
    );
    const unmappedRes = verifyProject({ projectDir: unmappedDir, verifierVersion: "0.21.0", requireCheckedLinking: true });
    assert.equal(unmappedRes.ok, false, "unmapped function returned as funcref result must fail closed");
    assert.equal(unmappedRes.code, "checked-linking-failed");
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test("evaluateCheckedImageLinking verifies shared-measure ranked cycles with non-decreasing relay edges, condensation DAG order, and exact worst-case SCC stack", () => {
  // 1. Classic recursive descent: expr --(0)--> term --(0)--> factor --(1)--> expr, plus external callee `leaf`.
  const parser = evaluateCheckedImageLinking({
    entry_range_id: "expr",
    root_abi: "sysv-x86_64",
    max_stack_bytes: 304,
    ranges: [
      fullRange("expr", { frame_bytes: 32, max_depth: 2 }),
      fullRange("term", { frame_bytes: 32, max_depth: 2 }),
      fullRange("factor", { frame_bytes: 32, max_depth: 2 }),
      fullRange("leaf", { frame_bytes: 16 }),
    ],
    edges: [
      { from_range: "expr", to_range: "term", kind: "call", passes_secret: false, measure_id: "ast_depth", rank_decrease: 0 },
      { from_range: "term", to_range: "factor", kind: "call", passes_secret: false, measure_id: "ast_depth", rank_decrease: 0 },
      { from_range: "factor", to_range: "expr", kind: "call", passes_secret: false, measure_id: "ast_depth", rank_decrease: 1 },
      { from_range: "factor", to_range: "leaf", kind: "call", passes_secret: false },
    ],
  });
  assert.equal(parser.ok, true, JSON.stringify(parser.violations));
  assert.deepEqual(parser.effective_image_axes, ALL_LINKING_AXES);
  // Bottom-up condensation DAG order: `leaf` SCC must appear strictly before `{expr, factor, term}` SCC.
  assert.equal(parser.sccs.length, 2);
  assert.deepEqual(parser.sccs[0]!.range_ids, ["leaf"]);
  assert.equal(parser.sccs[0]!.cyclic, false);
  assert.equal(parser.sccs[0]!.worst_case_stack_bytes, 16);
  assert.deepEqual(parser.sccs[1]!.range_ids, ["expr", "factor", "term"]);
  assert.equal(parser.sccs[1]!.cyclic, true);
  assert.equal(parser.sccs[1]!.measure_id, "ast_depth");
  assert.equal(parser.sccs[1]!.all_tail, false);
  assert.equal(parser.sccs[1]!.max_zero_decrease_path, 2);
  // Exact worst-case stack:
  //   m=0: factor=32+16=48, term=32+48=80, expr=32+80=112
  //   m=1: factor=32+112=144, term=176, expr=208
  //   m=2: factor=32+208=240, term=272, expr=304
  assert.equal(parser.per_range_worst_case_stack_bytes["leaf"], 16);
  assert.equal(parser.per_range_worst_case_stack_bytes["factor"], 240);
  assert.equal(parser.per_range_worst_case_stack_bytes["term"], 272);
  assert.equal(parser.per_range_worst_case_stack_bytes["expr"], 304);
  assert.equal(parser.worst_case_stack_bytes, 304);

  // 2. Two independent cyclic SCCs with distinct measures connected by a cross-SCC call edge.
  const nestedSccs = evaluateCheckedImageLinking({
    entry_range_id: "expr",
    root_abi: "sysv-x86_64",
    ranges: [
      fullRange("expr", { frame_bytes: 32, max_depth: 1 }),
      fullRange("term", { frame_bytes: 32, max_depth: 1 }),
      fullRange("gcd", { frame_bytes: 24, max_depth: 3 }),
    ],
    edges: [
      { from_range: "expr", to_range: "term", kind: "call", passes_secret: false, measure_id: "ast", rank_decrease: 0 },
      { from_range: "term", to_range: "expr", kind: "call", passes_secret: false, measure_id: "ast", rank_decrease: 1 },
      { from_range: "term", to_range: "gcd", kind: "call", passes_secret: false },
      { from_range: "gcd", to_range: "gcd", kind: "tail_call", passes_secret: false, measure_id: "euclid_b", rank_decrease: 1 },
    ],
  });
  assert.equal(nestedSccs.ok, true, JSON.stringify(nestedSccs.violations));
  assert.equal(nestedSccs.sccs.length, 2);
  assert.deepEqual(nestedSccs.sccs[0]!.range_ids, ["gcd"]);
  assert.equal(nestedSccs.sccs[0]!.measure_id, "euclid_b");
  assert.equal(nestedSccs.sccs[0]!.all_tail, true);
  assert.equal(nestedSccs.per_range_worst_case_stack_bytes["gcd"], 24);
  assert.deepEqual(nestedSccs.sccs[1]!.range_ids, ["expr", "term"]);
  assert.equal(nestedSccs.sccs[1]!.measure_id, "ast");
  // base(term) = 32 + 24 = 56, dp[0][expr] = 32 + 56 = 88, dp[1][term] = 32 + 88 = 120, dp[1][expr] = 152.
  assert.equal(nestedSccs.worst_case_stack_bytes, 152);

  // 3. Mixed non-tail + tail cycle: only all-tail cycles qualify for constant stack.
  const mixedTail = evaluateCheckedImageLinking({
    entry_range_id: "a",
    root_abi: "sysv-x86_64",
    ranges: [
      fullRange("a", { frame_bytes: 32, max_depth: 2 }),
      fullRange("b", { frame_bytes: 48, max_depth: 2 }),
    ],
    edges: [
      { from_range: "a", to_range: "b", kind: "call", passes_secret: false, measure_id: "m", rank_decrease: 0 },
      { from_range: "b", to_range: "a", kind: "tail_call", passes_secret: false, measure_id: "m", rank_decrease: 1 },
    ],
  });
  assert.equal(mixedTail.ok, true, JSON.stringify(mixedTail.violations));
  assert.equal(mixedTail.sccs[0]!.all_tail, false);
  assert.equal(mixedTail.per_range_worst_case_stack_bytes["a"], 144);
  assert.equal(mixedTail.per_range_worst_case_stack_bytes["b"], 112);

  // 4. All-tail relay cycle qualifies for constant stack without requiring max_depth.
  const allTailRelay = evaluateCheckedImageLinking({
    entry_range_id: "a",
    root_abi: "sysv-x86_64",
    ranges: [
      fullRange("a", { frame_bytes: 32 }),
      fullRange("b", { frame_bytes: 48 }),
    ],
    edges: [
      { from_range: "a", to_range: "b", kind: "tail_call", passes_secret: false, measure_id: "m", rank_decrease: 0 },
      { from_range: "b", to_range: "a", kind: "tail_call", passes_secret: false, measure_id: "m", rank_decrease: 1 },
    ],
  });
  assert.equal(allTailRelay.ok, true, JSON.stringify(allTailRelay.violations));
  assert.equal(allTailRelay.sccs[0]!.all_tail, true);
  assert.equal(allTailRelay.worst_case_stack_bytes, 48);

  // 5. Direct self-recursion with source-measure rank_decrease = 2 over max_depth = 3 nested calls:
  //    `max_depth` is in call steps (not source-measure units), so worst-case stack is 3 * 32 + 32 = 128 B.
  const stepTwo = evaluateCheckedImageLinking({
    entry_range_id: "f",
    root_abi: "sysv-x86_64",
    ranges: [fullRange("f", { frame_bytes: 32, max_depth: 3 })],
    edges: [
      { from_range: "f", to_range: "f", kind: "call", passes_secret: false, measure_id: "n", rank_decrease: 2 },
    ],
  });
  assert.equal(stepTwo.ok, true, JSON.stringify(stepTwo.violations));
  assert.equal(stepTwo.worst_case_stack_bytes, 128);

  // Negative: source-measure rank_decrease >= 2 must NEVER under-count stack and approve an unsafe budget.
  const stepTwoUnsafeBudget = evaluateCheckedImageLinking({
    entry_range_id: "f",
    root_abi: "sysv-x86_64",
    max_stack_bytes: 64,
    ranges: [fullRange("f", { frame_bytes: 32, max_depth: 3, stack_budget_bytes: 96 })],
    edges: [
      { from_range: "f", to_range: "f", kind: "call", passes_secret: false, measure_id: "n", rank_decrease: 2 },
    ],
  });
  assert.equal(stepTwoUnsafeBudget.ok, false);
  assert.equal(stepTwoUnsafeBudget.worst_case_stack_bytes, 128);
  assert.ok(stepTwoUnsafeBudget.violations.some((v) => v.code === "stack-budget-exceeded"));
});

test("evaluateCheckedImageLinking negative controls reject missing/mismatched measure_id, absent rank_decrease, zero-decrease cycles, stack budget overflow, and linking budget exhaustion", () => {
  // 1. Missing measure_id even when rank_decrease > 0 must fail closed.
  const noMeasure = evaluateCheckedImageLinking({
    entry_range_id: "a",
    root_abi: "sysv-x86_64",
    ranges: [fullRange("a"), fullRange("b")],
    edges: [
      { from_range: "a", to_range: "b", kind: "tail_call", passes_secret: false, rank_decrease: 1 },
      { from_range: "b", to_range: "a", kind: "tail_call", passes_secret: false, rank_decrease: 1 },
    ],
  });
  assert.equal(noMeasure.ok, false);
  assert.ok(noMeasure.violations.some((v) => v.code === "unranked-call-cycle" && v.message.includes("measure_id")));
  assert.equal(noMeasure.worst_case_stack_bytes, null);

  // 2. Mismatched measure_id inside the same cyclic SCC must fail closed (independent registers do not compose).
  const mixedMeasure = evaluateCheckedImageLinking({
    entry_range_id: "a",
    root_abi: "sysv-x86_64",
    ranges: [fullRange("a"), fullRange("b")],
    edges: [
      { from_range: "a", to_range: "b", kind: "tail_call", passes_secret: false, measure_id: "rdi", rank_decrease: 1 },
      { from_range: "b", to_range: "a", kind: "tail_call", passes_secret: false, measure_id: "rsi", rank_decrease: 1 },
    ],
  });
  assert.equal(mixedMeasure.ok, false);
  assert.ok(mixedMeasure.violations.some((v) => v.code === "unranked-call-cycle" && v.message.includes("incompatible measures")));

  // 3. Unknown rank_decrease (`undefined`) on a relay edge must fail closed (distinct from explicit `0`).
  const unknownRelay = evaluateCheckedImageLinking({
    entry_range_id: "expr",
    root_abi: "sysv-x86_64",
    ranges: [fullRange("expr"), fullRange("term")],
    edges: [
      { from_range: "expr", to_range: "term", kind: "tail_call", passes_secret: false, measure_id: "ast" },
      { from_range: "term", to_range: "expr", kind: "tail_call", passes_secret: false, measure_id: "ast", rank_decrease: 1 },
    ],
  });
  assert.equal(unknownRelay.ok, false);
  assert.ok(unknownRelay.violations.some((v) => v.code === "unranked-call-cycle" && v.message.includes("unknown/absent")));

  // 4. Zero-decrease sub-cycle (`a -> b -> a` all 0) inside an SCC that also has positive edges must fail closed.
  const zeroSubCycle = evaluateCheckedImageLinking({
    entry_range_id: "entry",
    root_abi: "sysv-x86_64",
    ranges: [fullRange("entry"), fullRange("a"), fullRange("b"), fullRange("c")],
    edges: [
      { from_range: "entry", to_range: "a", kind: "call", passes_secret: false },
      { from_range: "a", to_range: "b", kind: "tail_call", passes_secret: false, measure_id: "m", rank_decrease: 0 },
      { from_range: "b", to_range: "a", kind: "tail_call", passes_secret: false, measure_id: "m", rank_decrease: 0 },
      { from_range: "b", to_range: "c", kind: "tail_call", passes_secret: false, measure_id: "m", rank_decrease: 1 },
      { from_range: "c", to_range: "a", kind: "tail_call", passes_secret: false, measure_id: "m", rank_decrease: 1 },
    ],
  });
  assert.equal(zeroSubCycle.ok, false);
  assert.ok(zeroSubCycle.violations.some((v) => v.code === "unranked-call-cycle" && v.message.includes("zero-decrease cycle")));
  // Unranked cycle must strip termination/functional_total transitively from caller `entry`.
  assert.ok(!zeroSubCycle.per_range_effective_axes["entry"]!.includes("termination"));
  assert.ok(!zeroSubCycle.per_range_effective_axes["entry"]!.includes("functional_total"));
  assert.equal(zeroSubCycle.per_range_worst_case_stack_bytes["entry"], null);

  // 5. Zero-decrease self-loop and parallel zero-decrease edge fail closed.
  const zeroSelf = evaluateCheckedImageLinking({
    entry_range_id: "a",
    root_abi: "sysv-x86_64",
    ranges: [fullRange("a")],
    edges: [
      { from_range: "a", to_range: "a", kind: "tail_call", passes_secret: false, measure_id: "m", rank_decrease: 1 },
      { from_range: "a", to_range: "a", kind: "tail_call", passes_secret: false, measure_id: "m", rank_decrease: 0 },
    ],
  });
  assert.equal(zeroSelf.ok, false);
  assert.ok(zeroSelf.violations.some((v) => v.code === "unranked-call-cycle" && v.message.includes("zero-decrease cycle")));

  // 6. Negative rank_decrease fails closed.
  const negRank = evaluateCheckedImageLinking({
    entry_range_id: "a",
    root_abi: "sysv-x86_64",
    ranges: [fullRange("a")],
    edges: [
      { from_range: "a", to_range: "a", kind: "tail_call", passes_secret: false, measure_id: "m", rank_decrease: -1 },
    ],
  });
  assert.equal(negRank.ok, false);
  assert.ok(negRank.violations.some((v) => v.code === "unranked-call-cycle" && v.message.includes("invalid rank_decrease")));

  // 7. Non-tail cyclic SCC without max_depth fails closed with stack-budget-exceeded.
  const nonTailNoDepth = evaluateCheckedImageLinking({
    entry_range_id: "a",
    root_abi: "sysv-x86_64",
    ranges: [fullRange("a", { frame_bytes: 32 }), fullRange("b", { frame_bytes: 32 })],
    edges: [
      { from_range: "a", to_range: "b", kind: "call", passes_secret: false, measure_id: "m", rank_decrease: 0 },
      { from_range: "b", to_range: "a", kind: "tail_call", passes_secret: false, measure_id: "m", rank_decrease: 1 },
    ],
  });
  assert.equal(nonTailNoDepth.ok, false);
  assert.ok(nonTailNoDepth.violations.some((v) => v.code === "stack-budget-exceeded"));

  // 8. Mismatched max_depth across SCC members fails closed with stack-budget-exceeded.
  const mismatchedDepth = evaluateCheckedImageLinking({
    entry_range_id: "a",
    root_abi: "sysv-x86_64",
    ranges: [
      fullRange("a", { frame_bytes: 32, max_depth: 2 }),
      fullRange("b", { frame_bytes: 32, max_depth: 4 }),
    ],
    edges: [
      { from_range: "a", to_range: "b", kind: "call", passes_secret: false, measure_id: "m", rank_decrease: 0 },
      { from_range: "b", to_range: "a", kind: "call", passes_secret: false, measure_id: "m", rank_decrease: 1 },
    ],
  });
  assert.equal(mismatchedDepth.ok, false);
  assert.ok(mismatchedDepth.violations.some((v) => v.code === "stack-budget-exceeded" && v.message.includes("mismatched max_depth")));

  // 9. Per-range stack_budget_bytes and whole-image max_stack_bytes enforcement.
  const overBudget = evaluateCheckedImageLinking({
    entry_range_id: "expr",
    root_abi: "sysv-x86_64",
    max_stack_bytes: 200,
    ranges: [
      fullRange("expr", { frame_bytes: 32, max_depth: 2, stack_budget_bytes: 256 }),
      fullRange("term", { frame_bytes: 32, max_depth: 2 }),
      fullRange("factor", { frame_bytes: 32, max_depth: 2 }),
    ],
    edges: [
      { from_range: "expr", to_range: "term", kind: "call", passes_secret: false, measure_id: "m", rank_decrease: 0 },
      { from_range: "term", to_range: "factor", kind: "call", passes_secret: false, measure_id: "m", rank_decrease: 0 },
      { from_range: "factor", to_range: "expr", kind: "call", passes_secret: false, measure_id: "m", rank_decrease: 1 },
    ],
  });
  assert.equal(overBudget.ok, false);
  assert.equal(overBudget.worst_case_stack_bytes, 288);
  assert.ok(overBudget.violations.some((v) => v.code === "stack-budget-exceeded" && v.message.includes("stack_budget_bytes")));
  assert.ok(overBudget.violations.some((v) => v.code === "stack-budget-exceeded" && v.message.includes("max_stack_bytes")));

  // 10. Dedicated `linking-budget-exceeded` for edge cap, DP work cap, and max_depth cap.
  const edgeCap = evaluateCheckedImageLinking({
    entry_range_id: "a",
    root_abi: "sysv-x86_64",
    max_edges: 1,
    ranges: [fullRange("a"), fullRange("b"), fullRange("c")],
    edges: [
      { from_range: "a", to_range: "b", kind: "call", passes_secret: false },
      { from_range: "b", to_range: "c", kind: "call", passes_secret: false },
    ],
  });
  assert.equal(edgeCap.ok, false);
  assert.equal(edgeCap.violations[0]!.code, "linking-budget-exceeded");

  const dpCap = evaluateCheckedImageLinking({
    entry_range_id: "a",
    root_abi: "sysv-x86_64",
    max_dp_work: 5,
    ranges: [fullRange("a", { frame_bytes: 32, max_depth: 10 })],
    edges: [
      { from_range: "a", to_range: "a", kind: "call", passes_secret: false, measure_id: "m", rank_decrease: 1 },
    ],
  });
  assert.equal(dpCap.ok, false);
  assert.ok(dpCap.violations.some((v) => v.code === "linking-budget-exceeded"));

  const depthCap = evaluateCheckedImageLinking({
    entry_range_id: "a",
    root_abi: "sysv-x86_64",
    ranges: [fullRange("a", { frame_bytes: 32, max_depth: MAX_LINKING_RECURSION_DEPTH + 1 })],
    edges: [
      { from_range: "a", to_range: "a", kind: "call", passes_secret: false, measure_id: "m", rank_decrease: 1 },
    ],
  });
  assert.equal(depthCap.ok, false);
  assert.ok(depthCap.violations.some((v) => v.code === "linking-budget-exceeded"));
});

test("evaluateCheckedImageLinking enforces requires_ct and requires_secret_erasure across transitive invalidation", () => {
  // Positive: both ranges prove ct_timing and secret_erasure.
  const okCt = evaluateCheckedImageLinking({
    entry_range_id: "main",
    root_abi: "sysv-x86_64",
    ranges: [
      fullRange("main", { requires_ct: true, requires_secret_erasure: true }),
      fullRange("crypto_helper", { accepts_secret: true, requires_ct: true }),
    ],
    edges: [{ from_range: "main", to_range: "crypto_helper", kind: "call", passes_secret: true }],
  });
  assert.equal(okCt.ok, true, JSON.stringify(okCt.violations));

  // Negative: callee waives control_flow -> strips ct_timing transitively -> caller's requires_ct fails closed.
  const badCt = evaluateCheckedImageLinking({
    entry_range_id: "main",
    root_abi: "sysv-x86_64",
    ranges: [
      fullRange("main", { requires_ct: true }),
      fullRange("crypto_helper", { accepts_secret: true, waived_axes: ["control_flow"] }),
    ],
    edges: [{ from_range: "main", to_range: "crypto_helper", kind: "call", passes_secret: true }],
  });
  assert.equal(badCt.ok, false);
  assert.ok(badCt.violations.some((v) => v.code === "cross-boundary-secret-leak" && v.message.includes("requires ct_timing")));

  // Negative: callee waives memory_spatial -> strips secret_erasure transitively -> caller's requires_secret_erasure fails closed.
  const badErasure = evaluateCheckedImageLinking({
    entry_range_id: "main",
    root_abi: "sysv-x86_64",
    ranges: [
      fullRange("main", { requires_secret_erasure: true }),
      fullRange("crypto_helper", { accepts_secret: true, waived_axes: ["memory_spatial"] }),
    ],
    edges: [{ from_range: "main", to_range: "crypto_helper", kind: "call", passes_secret: true }],
  });
  assert.equal(badErasure.ok, false);
  assert.ok(badErasure.violations.some((v) => v.code === "cross-boundary-secret-leak" && v.message.includes("requires secret_erasure")));
});

test("verifyProject wires secret_interface annotations, validates schema strictly, and emits dedicated linking-budget-exceeded", () => {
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
  const funcBody = (code: number[]): number[] => {
    const inner = [0x00, ...code, 0x0b];
    return [...lebU32(inner.length), ...inner];
  };
  const exportName = Array.from(Buffer.from("entry", "utf8"));

  // 2-function Wasm module: func 0 ("entry") calls func 1 ("helper" = nop; end), with active table element.
  const wasm = Buffer.from([
    0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
    ...section(1, [0x01, 0x60, 0x00, 0x00]),
    ...section(3, [0x02, 0x00, 0x00]),
    ...section(4, [0x01, 0x70, 0x00, 0x01]),
    ...section(7, [0x01, ...lebU32(exportName.length), ...exportName, 0x00, 0x00]),
    ...section(9, [0x01, 0x00, 0x41, 0x00, 0x0b, 0x01, 0x01]),
    ...section(10, [0x02, ...funcBody([0x10, 0x01]), ...funcBody([0x01])]),
  ]);
  const dec = decodeWasmModule(wasm);
  assert.equal(dec.ok, true);
  if (!dec.ok) throw new Error("unreachable");
  const c0 = dec.module.codes[0]!;
  const c1 = dec.module.codes[1]!;

  const tmp = mkdtempSync(join(tmpdir(), "zerolang-checked-linking-secret-"));
  try {
    const writeProj = (name: string, ranges: unknown[]): string => {
      const pdir = join(tmp, name);
      mkdirSync(join(pdir, "tests"), { recursive: true });
      writeFileSync(join(pdir, "app"), wasm);
      writeFileSync(join(pdir, "intent.md"), `# ${name}\n`);
      writeFileSync(join(pdir, "tests", "public.json"), '{"cases":[]}\n');
      writeFileSync(
        join(pdir, "project.json"),
        JSON.stringify({
          schema: "zerolang-project-v1",
          target: "wasm32-core",
          abi: "zerolang-wasm32-leaf-v1",
          ranges,
        }),
      );
      return pdir;
    };

    const r0Base = {
      range_id: "entry",
      file_offset: c0.instructionsOffset,
      capacity: c0.bodyOffset + c0.bodySize - c0.instructionsOffset,
      used_length: c0.bodyOffset + c0.bodySize - c0.instructionsOffset,
      allowed_edges: [],
    };
    const r1Base = {
      range_id: "helper",
      file_offset: c1.instructionsOffset,
      capacity: c1.bodyOffset + c1.bodySize - c1.instructionsOffset,
      used_length: c1.bodyOffset + c1.bodySize - c1.instructionsOffset,
      allowed_edges: [],
    };

    // 1. Positive: entry passes secret to helper via secret_callees, and helper declares accepts_secret: true.
    const okDir = writeProj("secret-ok", [
      { ...r0Base, secret_interface: { accepts_secret: true, secret_callees: ["helper"] } },
      { ...r1Base, secret_interface: { accepts_secret: true } },
    ]);
    const okRes = verifyProject({ projectDir: okDir, verifierVersion: "0.21.3", requireCheckedLinking: true });
    assert.equal(okRes.ok, true, okRes.message);
    assert.equal(okRes.checked_linking?.ok, true);

    // 2. Negative: entry passes secret to helper, which is public-only (accepts_secret: false).
    const leakDir = writeProj("secret-leak", [
      { ...r0Base, secret_interface: { accepts_secret: true, passes_secret: true } },
      { ...r1Base, secret_interface: { accepts_secret: false } },
    ]);
    const leakRes = verifyProject({ projectDir: leakDir, verifierVersion: "0.21.3", requireCheckedLinking: true });
    assert.equal(leakRes.ok, false);
    assert.equal(leakRes.code, "checked-linking-failed");
    assert.ok(leakRes.checked_linking?.violations.some((v) => v.code === "cross-boundary-secret-leak"));

    // 3. Negative: requires_ct: true fails closed when ct_timing is not proved (annotation never self-grants CT).
    const ctDir = writeProj("secret-requires-ct", [
      { ...r0Base, secret_interface: { accepts_secret: true, requires_ct: true } },
      { ...r1Base, secret_interface: { accepts_secret: true } },
    ]);
    const ctRes = verifyProject({ projectDir: ctDir, verifierVersion: "0.21.3", requireCheckedLinking: true });
    assert.equal(ctRes.ok, false);
    assert.equal(ctRes.code, "checked-linking-failed");
    assert.ok(ctRes.checked_linking?.violations.some((v) => v.code === "cross-boundary-secret-leak" && v.message.includes("requires ct_timing")));

    // 4. Dedicated `linking-budget-exceeded` when graph edge budget or table target budget is exceeded.
    const edgeBudgetRes = verifyProject({
      projectDir: okDir,
      verifierVersion: "0.21.3",
      requireCheckedLinking: true,
      maxLinkingGraphEdges: 0,
    });
    assert.equal(edgeBudgetRes.ok, false);
    assert.equal(edgeBudgetRes.code, "linking-budget-exceeded");
    assert.equal(edgeBudgetRes.checked_linking?.violations[0]!.code, "linking-budget-exceeded");

    const tableBudgetRes = verifyProject({
      projectDir: okDir,
      verifierVersion: "0.21.3",
      requireCheckedLinking: true,
      maxLinkingTableTargets: 0,
    });
    assert.equal(tableBudgetRes.ok, false);
    assert.equal(tableBudgetRes.code, "linking-budget-exceeded");
    assert.equal(tableBudgetRes.checked_linking?.violations[0]!.code, "linking-budget-exceeded");

    // 5. Negative schema validation in loadProject: unknown key, unknown callee, non-boolean flag.
    const badKeyDir = writeProj("secret-bad-key", [
      { ...r0Base, secret_interface: { accepts_secret: true, forged_axis: "ct_timing" } },
      r1Base,
    ]);
    const badKeyLoaded = loadProject(badKeyDir);
    assert.equal(badKeyLoaded.ok, false);
    if (!badKeyLoaded.ok) assert.equal(badKeyLoaded.code, "project-invalid");

    const badCalleeDir = writeProj("secret-bad-callee", [
      { ...r0Base, secret_interface: { accepts_secret: true, secret_callees: ["nonexistent"] } },
      r1Base,
    ]);
    const badCalleeLoaded = loadProject(badCalleeDir);
    assert.equal(badCalleeLoaded.ok, false);
    if (!badCalleeLoaded.ok) assert.equal(badCalleeLoaded.code, "project-invalid");
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test("verifyLeaf exports proved recursion edge witnesses compatible with evaluateCheckedImageLinking", () => {
  // Hand-authored direct-recursive x86-64 sum_to_n(rdi):
  //   00: test rdi, rdi ; jz +0x11 ; push rbx ; mov rbx, rdi ; dec rdi ; call -17 ; add rax, rbx ; pop rbx ; ret ; xor eax, eax ; ret
  const sumToN: number[] = [
    0x48, 0x85, 0xff,
    0x74, 0x11,
    0x53,
    0x48, 0x89, 0xfb,
    0x48, 0xff, 0xcf,
    0xe8, 0xef, 0xff, 0xff, 0xff,
    0x48, 0x01, 0xd8,
    0x5b,
    0xc3,
    0x31, 0xc0,
    0xc3,
  ];
  const rawContract = {
    schema: "zerolang-contract-v1",
    id: "test/sum_to_n",
    version: "0.0.0",
    target: "linux-x86_64",
    isa_profile: "zerolang-func-v2",
    verification_mode: "self_verified",
    code_sha256: "sha256:" + "0".repeat(64),
    code_bytes: sumToN.length,
    rodata: null,
    allowed_entry_offsets: [0],
    abi: {
      params: [{ reg: "rdi", name: "n", kind: "int", width: 64, signed: false, min: 0, max: 8 }],
      returns: [{ reg: "rax", name: "out", kind: "int", width: 64, signed: false, min: 0, max: "profile.max_u64" }],
      clobbers: ["rax", "rcx", "rdx", "rsi", "rdi", "r8", "r9", "r10", "r11", "flags"],
      preserves: ["rbx", "rbp", "rsp", "r12", "r13", "r14", "r15"],
      stack_bytes: 256,
      stack_align: 8,
      recursion: { measure_reg: "rdi", max_depth: 8 },
    },
    memory: { side_effect_class: "pure", disjoint_pairs: [], writes_only_declared_params: true },
    termination: { kind: "bounded_recursion" },
  };
  const parsed = parseJson(JSON.stringify(rawContract));
  assert.equal(parsed.ok, true);
  if (!parsed.ok) throw new Error("unreachable");
  const validated = validateContract(parsed.value);
  assert.equal(validated.ok, true);
  if (!validated.ok) throw new Error("unreachable");
  const contract = validated.value;

  const callCtx = {
    callerRangeId: "sum_to_n",
    callerVa: 0x401000,
    targets: [
      {
        rangeId: "sum_to_n",
        entryVa: 0x401000,
        allowedOffsets: [0],
        contract,
        callees: ["sum_to_n"],
      },
    ],
  };

  const leafRes = verifyLeaf(sumToN, FUNC_V2_PROFILE, callCtx, contract);
  assert.equal(leafRes.ok, true, leafRes.message);
  assert.ok(leafRes.facts !== null);
  assert.equal(leafRes.facts.maxRecursionDepth, 8);
  assert.ok(leafRes.facts.recursionEdgeWitnesses !== undefined && leafRes.facts.recursionEdgeWitnesses.length === 1);
  const w = leafRes.facts.recursionEdgeWitnesses[0]!;
  assert.equal(w.targetRangeId, "sum_to_n");
  assert.equal(w.kind, "call");
  assert.equal(w.rankDecrease, 1);
  assert.ok(w.measureId.length > 0);
  assert.equal(w.callStackBytes, 16); // push rbx (8) + call return address (8)

  const linked = evaluateCheckedImageLinking({
    entry_range_id: "sum_to_n",
    root_abi: "sysv-x86_64",
    ranges: [
      fullRange("sum_to_n", {
        frame_bytes: leafRes.facts.ownFrameBytes,
        stack_budget_bytes: contract.abi.stack_bytes,
        max_depth: leafRes.facts.maxRecursionDepth,
      }),
    ],
    edges: [
      {
        from_range: "sum_to_n",
        to_range: w.targetRangeId,
        kind: w.kind,
        passes_secret: false,
        measure_id: w.measureId,
        rank_decrease: w.rankDecrease,
        call_stack_bytes: w.callStackBytes,
      },
    ],
  });
  assert.equal(linked.ok, true, JSON.stringify(linked.violations));
  // 8 recursive calls * 16B + base frame 16B = 144B <= 256B.
  assert.equal(linked.worst_case_stack_bytes, 144);

  // Leaf-cache round-trip MUST preserve `ownFrameBytes` and `recursionEdgeWitnesses` verbatim.
  const tmpCache = mkdtempSync(join(tmpdir(), "zerolang-leaf-cache-rec-"));
  try {
    const cacheDir = join(tmpCache, "cache");
    const keyPath = join(tmpCache, "cache-key");
    const fp = "sha256:test-leaf-cache-rec-fp";
    const env = { ZERO_NO_CACHE: "0" };
    const cap1 = createVerifyCacheCapability({
      command: "verify-leaf",
      full: false,
      cacheDir,
      keyPathOverride: keyPath,
      fingerprintOverride: fp,
      platform: "linux",
      env,
      toolVersion: "0.21.3",
    });
    assert.ok(cap1 !== null);
    const cold = verifyLeaf(sumToN, FUNC_V2_PROFILE, callCtx, contract, null, "bytes", null, null, null, null, null, cap1);
    cap1.flush();
    assert.equal(cold.ok, true, cold.message);
    assert.equal(cap1.stats.writes, 1);

    const cap2 = createVerifyCacheCapability({
      command: "verify-leaf",
      full: false,
      cacheDir,
      keyPathOverride: keyPath,
      fingerprintOverride: fp,
      platform: "linux",
      env,
      toolVersion: "0.21.3",
    });
    assert.ok(cap2 !== null);
    const warm = verifyLeaf(sumToN, FUNC_V2_PROFILE, callCtx, contract, null, "bytes", null, null, null, null, null, cap2);
    assert.equal(warm.ok, true, warm.message);
    assert.equal(cap2.stats.hits, 1, "expected warm verifyLeaf cache hit");
    assert.deepEqual(warm.facts, cold.facts, "warm leaf-cache hit must preserve ownFrameBytes and recursionEdgeWitnesses");

    // Stale payloads missing `ownFrameBytes` (for calls > 0) or `recursionEdgeWitnesses` (for maxRecursionDepth > 0) fail closed.
    const rawGood = serializeCachedLeafPayload({
      facts: cold.facts!,
      oracleName: cold.oracle.name,
      oracleChecked: cold.oracle.checked,
      tailCallOffsets: [],
      roSlices: [],
    });
    const parsedGood = parseCachedLeafPayload(rawGood);
    assert.ok(parsedGood !== null);
    assert.deepEqual(parsedGood.facts, cold.facts);

    const missingOwnObj = JSON.parse(rawGood) as { facts: Record<string, unknown> };
    delete missingOwnObj.facts.ownFrameBytes;
    assert.equal(parseCachedLeafPayload(JSON.stringify(missingOwnObj)), null);

    const missingWitObj = JSON.parse(rawGood) as { facts: Record<string, unknown> };
    delete missingWitObj.facts.recursionEdgeWitnesses;
    assert.equal(parseCachedLeafPayload(JSON.stringify(missingWitObj)), null);
  } finally {
    rmSync(tmpCache, { recursive: true, force: true });
  }
});

test("trustLocalReceipt never defaults cached ranges to zero stack under maxLinkingStackBytes", () => {
  // Hand-authored x86-64 leaf allocating a 64-byte stack frame:
  //   48 83 ec 40   sub rsp, 64
  //   48 83 c4 40   add rsp, 64
  //   31 c0         xor eax, eax
  //   c3            ret
  const frameLeaf = Buffer.from([0x48, 0x83, 0xec, 0x40, 0x48, 0x83, 0xc4, 0x40, 0x31, 0xc0, 0xc3]);
  const cap = 64;
  const appBuf = Buffer.alloc(cap, 0xcc);
  frameLeaf.copy(appBuf, 0);

  const tmp = mkdtempSync(join(tmpdir(), "zerolang-checked-linking-receipt-stack-"));
  try {
    mkdirSync(join(tmp, "tests"), { recursive: true });
    const intentText = "# receipt stack test\n";
    const testsText = '{"cases":[]}\n';
    const projJson = {
      schema: "zerolang-project-v1",
      target: "linux-x86_64",
      abi: "zerolang-func-v2",
      ranges: [
        {
          range_id: "leaf_main",
          file_offset: 0,
          capacity: cap,
          used_length: frameLeaf.length,
          allowed_edges: [],
        },
      ],
    };
    writeFileSync(join(tmp, "app"), appBuf);
    writeFileSync(join(tmp, "intent.md"), intentText);
    writeFileSync(join(tmp, "tests", "public.json"), testsText);
    writeFileSync(join(tmp, "project.json"), JSON.stringify(projJson, null, 2) + "\n");

    const keyRes = openEvaluatorKey();
    assert.equal(keyRes.ok, true);
    if (!keyRes.ok) throw new Error("unreachable");

    const appDigest = digestBuffer(appBuf);
    const revId = appDigest.replace("sha256:", "");
    const revDir = join(tmp, "revisions", revId);
    mkdirSync(join(revDir, "tests"), { recursive: true });
    writeFileSync(join(revDir, "app"), appBuf);
    writeFileSync(join(revDir, "intent.md"), intentText);
    writeFileSync(join(revDir, "tests", "public.json"), testsText);

    const receipt: Receipt = {
      schema: RECEIPT_SCHEMA,
      app_digest: appDigest,
      intent_digest: digestText(intentText),
      tests_digest: digestText(testsText),
      parent_digest: null,
      verifier: { name: "zero", version: "0.21.3", profile: "zerolang-func-v2" },
      target: projJson.target,
      abi: projJson.abi,
      envelope_digest: "none:unpinned",
      results: { public: [], hidden: [] },
      ranges: [
        {
          range_id: "leaf_main",
          file_offset: 0,
          image_relative_va: 0,
          capacity: cap,
          used_length: frameLeaf.length,
          digest: digestBuffer(frameLeaf),
          allowed_edges: [],
        },
      ],
    };
    writeFileSync(join(revDir, "receipt.json"), JSON.stringify(sealReceipt(receipt, keyRes.key), null, 2) + "\n");
    writeFileSync(
      join(tmp, "current.json"),
      JSON.stringify({ schema: "zerolang-current-v1", digest: appDigest }, null, 2) + "\n",
    );

    // 1. Without maxLinkingStackBytes, receipt shortcut hits and honestly reports unknown (`null`) stack rather than 0.
    const cachedRes = verifyProject({
      projectDir: tmp,
      verifierVersion: "0.21.3",
      trustLocalReceipt: true,
      requireCheckedLinking: true,
    });
    assert.equal(cachedRes.ok, true, cachedRes.message);
    assert.equal(cachedRes.cached_ranges, 1);
    assert.equal(cachedRes.checked_linking?.worst_case_stack_bytes, null);

    // 2. With maxLinkingStackBytes: 32 (under the real 64-byte frame), MUST bypass receipt cache and fail closed!
    const overRes = verifyProject({
      projectDir: tmp,
      verifierVersion: "0.21.3",
      trustLocalReceipt: true,
      requireCheckedLinking: true,
      maxLinkingStackBytes: 32,
    });
    assert.equal(overRes.ok, false, "over-budget image must fail closed even with trustLocalReceipt: true");
    assert.equal(overRes.code, "checked-linking-failed");
    assert.equal(overRes.cached_ranges, 0);
    assert.equal(overRes.checked_linking?.worst_case_stack_bytes, 64);
    assert.ok(overRes.checked_linking?.violations.some((v) => v.code === "stack-budget-exceeded"));

    // 3. With maxLinkingStackBytes: 64 (exact match), verifies fresh and passes with measured stack = 64.
    const exactRes = verifyProject({
      projectDir: tmp,
      verifierVersion: "0.21.3",
      trustLocalReceipt: true,
      requireCheckedLinking: true,
      maxLinkingStackBytes: 64,
    });
    assert.equal(exactRes.ok, true, exactRes.message);
    assert.equal(exactRes.cached_ranges, 0);
    assert.equal(exactRes.checked_linking?.worst_case_stack_bytes, 64);

    // 4. Direct unit check: frame_bytes_unknown fails closed under max_stack_bytes.
    const unknownFrame = evaluateCheckedImageLinking({
      entry_range_id: "cached_fn",
      root_abi: "sysv-x86_64",
      max_stack_bytes: 64,
      ranges: [fullRange("cached_fn", { frame_bytes_unknown: true })],
      edges: [],
    });
    assert.equal(unknownFrame.ok, false);
    assert.equal(unknownFrame.worst_case_stack_bytes, null);
    assert.ok(unknownFrame.violations.some((v) => v.code === "stack-budget-exceeded"));
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test("recursion edge witness with measure decrement >= 2 never under-counts stack in checked linking", () => {
  // Hand-authored direct-recursive x86-64 routine decrementing `rdi` by 2 per call:
  //   00: 48 83 ff 02       cmp rdi, 2
  //   04: 72 12             jb +0x12 (0x18: base)
  //   06: 53                push rbx
  //   07: 48 89 fb          mov rbx, rdi
  //   0a: 48 83 ef 02       sub rdi, 2
  //   0e: e8 ed ff ff ff    call 0x00 (rel32 = -19)
  //   13: 48 01 d8          add rax, rbx
  //   16: 5b                pop rbx
  //   17: c3                ret
  //   18: 31 c0             xor eax, eax
  //   1a: c3                ret
  const sumStep2: number[] = [
    0x48, 0x83, 0xff, 0x02,
    0x72, 0x12,
    0x53,
    0x48, 0x89, 0xfb,
    0x48, 0x83, 0xef, 0x02,
    0xe8, 0xed, 0xff, 0xff, 0xff,
    0x48, 0x01, 0xd8,
    0x5b,
    0xc3,
    0x31, 0xc0,
    0xc3,
  ];
  const rawContract = {
    schema: "zerolang-contract-v1",
    id: "test/sum_step2",
    version: "0.0.0",
    target: "linux-x86_64",
    isa_profile: "zerolang-func-v2",
    verification_mode: "self_verified",
    code_sha256: "sha256:" + "0".repeat(64),
    code_bytes: sumStep2.length,
    rodata: null,
    allowed_entry_offsets: [0],
    abi: {
      params: [{ reg: "rdi", name: "n", kind: "int", width: 64, signed: false, min: 0, max: 5 }],
      returns: [{ reg: "rax", name: "out", kind: "int", width: 64, signed: false, min: 0, max: "profile.max_u64" }],
      clobbers: ["rax", "rcx", "rdx", "rsi", "rdi", "r8", "r9", "r10", "r11", "flags"],
      preserves: ["rbx", "rbp", "rsp", "r12", "r13", "r14", "r15"],
      stack_bytes: 80,
      stack_align: 8,
      recursion: { measure_reg: "rdi", max_depth: 4 },
    },
    memory: { side_effect_class: "pure", disjoint_pairs: [], writes_only_declared_params: true },
    termination: { kind: "bounded_recursion" },
  };
  const parsed = parseJson(JSON.stringify(rawContract));
  assert.equal(parsed.ok, true);
  if (!parsed.ok) throw new Error("unreachable");
  const validated = validateContract(parsed.value);
  assert.equal(validated.ok, true);
  if (!validated.ok) throw new Error("unreachable");
  const contract = validated.value;

  const callCtx = {
    callerRangeId: "sum_step2",
    callerVa: 0x401000,
    targets: [
      {
        rangeId: "sum_step2",
        entryVa: 0x401000,
        allowedOffsets: [0],
        contract,
        callees: ["sum_step2"],
      },
    ],
  };

  const leafRes = verifyLeaf(sumStep2, FUNC_V2_PROFILE, callCtx, contract);
  assert.equal(leafRes.ok, true, leafRes.message);
  assert.ok(leafRes.facts !== null);
  assert.equal(leafRes.facts.maxRecursionDepth, 4);
  assert.equal(leafRes.facts.stackBytes, 72); // 4 nested calls * 16 B + 8 B base frame
  assert.ok(leafRes.facts.recursionEdgeWitnesses !== undefined && leafRes.facts.recursionEdgeWitnesses.length === 1);
  const w = leafRes.facts.recursionEdgeWitnesses[0]!;
  assert.equal(w.rankDecrease, 2, "expected raw source-measure decrement of 2");
  assert.equal(w.callStackBytes, 16);

  // Negative: an unsafe 64-byte stack budget MUST be rejected even though rankDecrease is 2
  // (mixing call-depth max_depth=4 with rank_decrease=2 would erroneously compute 2*16+16 = 48 B <= 64 B).
  const unsafeBudget = evaluateCheckedImageLinking({
    entry_range_id: "sum_step2",
    root_abi: "sysv-x86_64",
    max_stack_bytes: 64,
    ranges: [
      fullRange("sum_step2", {
        frame_bytes: leafRes.facts.ownFrameBytes,
        stack_budget_bytes: 64,
        max_depth: leafRes.facts.maxRecursionDepth,
      }),
    ],
    edges: [
      {
        from_range: "sum_step2",
        to_range: w.targetRangeId,
        kind: w.kind,
        passes_secret: false,
        measure_id: w.measureId,
        rank_decrease: w.rankDecrease,
        call_stack_bytes: w.callStackBytes,
      },
    ],
  });
  assert.equal(unsafeBudget.ok, false, "decrement >= 2 must not under-count stack and approve an unsafe budget");
  assert.equal(unsafeBudget.worst_case_stack_bytes, 80);
  assert.ok(unsafeBudget.violations.some((v) => v.code === "stack-budget-exceeded"));

  // Positive: exact 80-byte budget matches verifyLeaf's worst-case stack and passes.
  const safeBudget = evaluateCheckedImageLinking({
    entry_range_id: "sum_step2",
    root_abi: "sysv-x86_64",
    max_stack_bytes: 80,
    ranges: [
      fullRange("sum_step2", {
        frame_bytes: leafRes.facts.ownFrameBytes,
        stack_budget_bytes: contract.abi.stack_bytes,
        max_depth: leafRes.facts.maxRecursionDepth,
      }),
    ],
    edges: [
      {
        from_range: "sum_step2",
        to_range: w.targetRangeId,
        kind: w.kind,
        passes_secret: false,
        measure_id: w.measureId,
        rank_decrease: w.rankDecrease,
        call_stack_bytes: w.callStackBytes,
      },
    ],
  });
  assert.equal(safeBudget.ok, true, JSON.stringify(safeBudget.violations));
  assert.equal(safeBudget.worst_case_stack_bytes, 80);
});

test("verifyProject ignores unverified catalog abi.recursion.frame_bytes smaller than abi.stack_bytes", () => {
  // Hand-authored x86-64 routine allocating a 64-byte stack frame:
  //   48 83 ec 40   sub rsp, 64
  //   48 83 c4 40   add rsp, 64
  //   31 c0         xor eax, eax
  //   c3            ret
  const codeHex = "0000: 48 83 ec 40 ; sub rsp, 64\n0004: 48 83 c4 40 ; add rsp, 64\n0008: 31 c0 ; xor eax, eax\n000a: c3 ; ret\n";
  const codeBytes = Buffer.from([0x48, 0x83, 0xec, 0x40, 0x48, 0x83, 0xc4, 0x40, 0x31, 0xc0, 0xc3]);
  const codeSha = sha256Buffer(codeBytes);

  const tmp = mkdtempSync(join(tmpdir(), "zerolang-checked-linking-cat-frame-"));
  try {
    const catRoot = join(tmp, "catalog");
    const bundleDir = join(catRoot, "core", "find_byte@0.0.0");
    copyCatalogBundle(join(ROOT, "catalog", "core", "find_byte@0.0.0", "x86_64"), bundleDir);

    writeFileSync(join(bundleDir, "x86_64", "code.hex"), codeHex, "utf8");
    const contract = JSON.parse(readFileSync(join(bundleDir, "contract.json"), "utf8")) as {
      id: string;
      version: string;
      isa_profile: string;
      code_bytes: number;
      code_sha256: string;
      abi: {
        params: unknown[];
        returns: unknown[];
        clobbers: string[];
        preserves: string[];
        stack_bytes: number;
        stack_align: number;
        recursion?: { measure_reg: string; max_depth: number; frame_bytes: number };
      };
      termination: { kind: string };
    };
    contract.isa_profile = "zerolang-func-v2";
    contract.code_bytes = codeBytes.length;
    contract.code_sha256 = codeSha;
    contract.abi.stack_bytes = 64;
    contract.abi.recursion = { measure_reg: "rsi", max_depth: 4, frame_bytes: 0 };
    contract.termination = { kind: "straight_line" };
    writeFileSync(join(bundleDir, "contract.json"), JSON.stringify(contract, null, 2) + "\n", "utf8");

    const manifest = JSON.parse(readFileSync(join(bundleDir, "manifest.json"), "utf8")) as {
      schema?: string;
      kind?: "routine";
      isa_profile?: string;
      bundle_digest: string;
      files: Record<string, string>;
    };
    if (manifest.isa_profile !== undefined) manifest.isa_profile = "zerolang-func-v2";
    const manifestEntries: { path: string; sha256: string }[] = [];
    for (const relPath of Object.keys(manifest.files)) {
      const raw = readFileSync(join(bundleDir, relPath));
      const digest = sha256Buffer(raw);
      manifest.files[relPath] = digest;
      manifestEntries.push({ path: relPath, sha256: digest });
    }
    const bundleDigest = computeBundleDigest(
      manifestEntries,
      manifest.schema === "zerolang-manifest-v2" ? manifest.kind : undefined,
    );
    manifest.bundle_digest = bundleDigest;
    writeFileSync(join(bundleDir, "manifest.json"), JSON.stringify(manifest, null, 2) + "\n", "utf8");

    const projDir = join(tmp, "proj");
    mkdirSync(join(projDir, "tests"), { recursive: true });
    const slotCap = 64;
    const appBuf = Buffer.alloc(slotCap, 0xcc);
    codeBytes.copy(appBuf, 0);
    writeFileSync(join(projDir, "app"), appBuf);
    writeFileSync(join(projDir, "intent.md"), "# proj\n");
    writeFileSync(join(projDir, "tests", "public.json"), '{"cases":[]}\n');
    writeFileSync(
      join(projDir, "project.json"),
      JSON.stringify(
        {
          schema: "zerolang-project-v1",
          target: "linux-x86_64",
          abi: "zerolang-func-v2",
          ranges: [
            {
              range_id: "cat_slot",
              file_offset: 0,
              capacity: slotCap,
              used_length: codeBytes.length,
              allowed_edges: [0],
              catalog: {
                id: "core/find_byte",
                version: "0.0.0",
                bundle_digest: bundleDigest,
              },
            },
          ],
        },
        null,
        2,
      ) + "\n",
    );

    const reg = createCatalogSnapshotRegistry(catRoot);

    // Negative: under maxLinkingStackBytes=32, checked linking MUST use verified abi.stack_bytes (64),
    // NOT unverified abi.recursion.frame_bytes (0), and reject the over-budget image.
    const overRes = verifyProject({
      projectDir: projDir,
      verifierVersion: "0.21.3",
      catalogRegistry: reg,
      requireCheckedLinking: true,
      maxLinkingStackBytes: 32,
    });
    assert.equal(overRes.ok, false, "catalog range with understated recursion.frame_bytes=0 must not bypass maxLinkingStackBytes");
    assert.equal(overRes.code, "checked-linking-failed", overRes.message);
    assert.equal(overRes.checked_linking?.worst_case_stack_bytes, 64);
    assert.ok(overRes.checked_linking?.violations.some((v) => v.code === "stack-budget-exceeded"));

    // Positive: at maxLinkingStackBytes=64 (matching verified abi.stack_bytes), image passes.
    const okRes = verifyProject({
      projectDir: projDir,
      verifierVersion: "0.21.3",
      catalogRegistry: reg,
      requireCheckedLinking: true,
      maxLinkingStackBytes: 64,
    });
    assert.equal(okRes.ok, true, okRes.message);
    assert.equal(okRes.checked_linking?.worst_case_stack_bytes, 64);
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});
