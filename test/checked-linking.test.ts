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
