import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { loadProject, PROJECT_SCHEMA, type RangeSpec } from "../src/project/project.ts";
import { verifyProject } from "../src/verify/project-verify.ts";
import { decodeWasmModule } from "../src/wasm/decode.ts";
import type { WasmMemorySubRegion } from "../src/wasm/verify-leaf.ts";

function withTempDir(fn: (dir: string) => void): void {
  const dir = mkdtempSync(join(tmpdir(), "zerolang-wasm-data-"));
  try {
    fn(dir);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

function uleb(v: number): number[] {
  const out: number[] = [];
  let n = v >>> 0;
  do {
    let b = n & 0x7f;
    n >>>= 7;
    if (n !== 0) b |= 0x80;
    out.push(b);
  } while (n !== 0);
  return out;
}

function sleb64(v: number): number[] {
  const out: number[] = [];
  let n = BigInt(v);
  while (true) {
    const b = Number(n & 0x7fn);
    n >>= 7n;
    const signBit = (b & 0x40) !== 0;
    if ((n === 0n && !signBit) || (n === -1n && signBit)) {
      out.push(b);
      break;
    }
    out.push(b | 0x80);
  }
  return out;
}

function section(id: number, payload: number[]): number[] {
  return [id, ...uleb(payload.length), ...payload];
}

function strBytes(s: string): number[] {
  const b = Array.from(Buffer.from(s, "utf8"));
  return [...uleb(b.length), ...b];
}

type BuiltSeg =
  | { mode: "active"; offset: number; bytes: number[] }
  | { mode: "passive"; bytes: number[] };

function buildModule(opts: {
  memory64: boolean;
  pages?: number;
  maxPages?: number;
  exportName?: string;
  bodyBytes?: number[];
  funcCount?: number;
  segments: BuiltSeg[];
}): Uint8Array {
  const valType = opts.memory64 ? 0x7e : 0x7f; // i64 vs i32
  const pages = opts.pages ?? 1;
  const maxPages = opts.maxPages ?? pages;
  const expName = opts.exportName ?? "leaf_main";
  const funcCount = opts.funcCount ?? 1;
  // Default safe leaf: return param 1 (`local.get 1; end`)
  const body = opts.bodyBytes ?? [0x00, 0x20, 0x01, 0x0b];

  const typeSec = section(1, [0x01, 0x60, 0x02, valType, valType, 0x01, valType]);
  const funcPayload: number[] = [...uleb(funcCount)];
  for (let i = 0; i < funcCount; i++) funcPayload.push(0x00);
  const funcSec = section(3, funcPayload);
  const memFlags = opts.memory64 ? 0x05 : 0x01; // bounded memory64 vs bounded memory32
  const memSec = section(5, [0x01, memFlags, ...uleb(pages), ...uleb(maxPages)]);
  const exportSec = section(7, [
    0x02,
    ...strBytes("memory"), 0x02, 0x00,
    ...strBytes(expName), 0x00, 0x00,
  ]);
  const hasPassive = opts.segments.some((s) => s.mode === "passive");
  const dataCountSec = hasPassive ? section(12, uleb(opts.segments.length)) : [];
  const codePayload: number[] = [...uleb(funcCount)];
  for (let i = 0; i < funcCount; i++) {
    codePayload.push(...uleb(body.length), ...body);
  }
  const codeSec = section(10, codePayload);

  const dataPayload: number[] = [...uleb(opts.segments.length)];
  for (const seg of opts.segments) {
    if (seg.mode === "passive") {
      dataPayload.push(0x01, ...uleb(seg.bytes.length), ...seg.bytes);
    } else {
      const offExpr = opts.memory64
        ? [0x42, ...sleb64(seg.offset), 0x0b]
        : [0x41, ...sleb64(seg.offset), 0x0b];
      dataPayload.push(0x00, ...offExpr, ...uleb(seg.bytes.length), ...seg.bytes);
    }
  }
  const dataSec = opts.segments.length > 0 ? section(11, dataPayload) : [];

  return Uint8Array.from([
    0x00, 0x61, 0x73, 0x6d,
    0x01, 0x00, 0x00, 0x00,
    ...typeSec,
    ...funcSec,
    ...memSec,
    ...exportSec,
    ...dataCountSec,
    ...codeSec,
    ...dataSec,
  ]);
}

function writeWasmProject(
  dir: string,
  opts: {
    target: string;
    abi: string;
    wasm: Uint8Array;
    ranges: RangeSpec[];
    memory_subregions?: WasmMemorySubRegion[];
  },
): void {
  mkdirSync(join(dir, "tests"), { recursive: true });
  writeFileSync(join(dir, "intent.md"), "# Intent\n", "utf8");
  writeFileSync(join(dir, "tests", "public.json"), '{"cases":[]}\n', "utf8");
  writeFileSync(join(dir, "app"), opts.wasm);
  writeFileSync(
    join(dir, "project.json"),
    JSON.stringify({
      schema: PROJECT_SCHEMA,
      target: opts.target,
      abi: opts.abi,
      ranges: opts.ranges,
      ...(opts.memory_subregions !== undefined ? { memory_subregions: opts.memory_subregions } : {}),
    }),
    "utf8",
  );
}

test("wasm32-core project verifies active and passive data ranges", () => {
  withTempDir((dir) => {
    const wasm = buildModule({
      memory64: false,
      segments: [
        { mode: "active", offset: 64, bytes: [1, 2, 3, 4, 5, 6, 7, 8] },
        { mode: "passive", bytes: [0xaa, 0xbb, 0xcc, 0xdd] },
      ],
    });
    const dec = decodeWasmModule(wasm, { simd: false, memory64: false });
    assert.equal(dec.ok, true);
    if (!dec.ok) return;

    const code0 = dec.module.codes[0]!;
    const seg0 = dec.module.data[0]!;
    const seg1 = dec.module.data[1]!;

    const pDir = join(dir, "ok-wasm32");
    writeWasmProject(pDir, {
      target: "wasm32-core",
      abi: "zerolang-wasm32-leaf-v1",
      wasm,
      ranges: [
        {
          range_id: "leaf_main",
          file_offset: code0.bodyOffset,
          capacity: code0.bodySize,
          used_length: code0.bodySize,
          allowed_edges: [],
        },
        {
          range_id: "ro_table",
          kind: "data",
          file_offset: seg0.dataOffset + 2,
          capacity: 4,
          used_length: 4,
          allowed_edges: [],
          wasm_data_segment: 0,
          segment_mode: "active",
          memory_index: 0,
          memory_offset: 66,
          access: "read",
        },
        {
          range_id: "passive_lut",
          kind: "data",
          file_offset: seg1.dataOffset,
          capacity: 4,
          used_length: 4,
          allowed_edges: [],
          wasm_data_segment: 1,
          segment_mode: "passive",
          memory_offset: null,
        },
      ],
      memory_subregions: [{ name: "ro", base: 64, size: 64, access: "read" }],
    });

    const rep = verifyProject({ projectDir: pDir, verifierVersion: "test" });
    assert.equal(rep.ok, true, rep.message);
    assert.equal(rep.ranges.length, 3);
    assert.equal(rep.ranges[1]!.kind, "data");
    assert.equal(rep.ranges[1]!.code, "verified");
    assert.equal(rep.ranges[2]!.kind, "data");
    assert.equal(rep.ranges[2]!.code, "verified");
    // Data ranges must NOT inflate audit.total_code_bytes
    assert.ok(rep.audit !== null);
    assert.equal(rep.audit!.total_code_bytes, code0.bodySize);
  });
});

test("wasm64-core and wasm64-browser projects verify with active/passive data ranges and memory_subregions", () => {
  withTempDir((dir) => {
    const wasm64 = buildModule({
      memory64: true,
      pages: 2,
      maxPages: 2,
      exportName: "run",
      segments: [
        { mode: "active", offset: 256, bytes: [10, 20, 30, 40, 50, 60, 70, 80] },
        { mode: "passive", bytes: [0xde, 0xad, 0xbe, 0xef] },
      ],
    });
    const dec = decodeWasmModule(wasm64, { simd: false, memory64: true });
    assert.equal(dec.ok, true);
    if (!dec.ok) return;
    const code0 = dec.module.codes[0]!;
    const seg0 = dec.module.data[0]!;
    const seg1 = dec.module.data[1]!;

    const pCore = join(dir, "wasm64-core-proj");
    writeWasmProject(pCore, {
      target: "wasm64-core",
      abi: "zerolang-wasm64-leaf-v1",
      wasm: buildModule({
        memory64: true,
        pages: 1,
        maxPages: 1,
        exportName: "leaf_main",
        segments: [{ mode: "active", offset: 128, bytes: [1, 2, 3, 4] }],
      }),
      ranges: [],
    });
    const decCore = decodeWasmModule(
      buildModule({
        memory64: true,
        pages: 1,
        maxPages: 1,
        exportName: "leaf_main",
        segments: [{ mode: "active", offset: 128, bytes: [1, 2, 3, 4] }],
      }),
      { simd: false, memory64: true },
    );
    assert.equal(decCore.ok, true);
    if (!decCore.ok) return;
    writeWasmProject(pCore, {
      target: "wasm64-core",
      abi: "zerolang-wasm64-leaf-v1",
      wasm: buildModule({
        memory64: true,
        pages: 1,
        maxPages: 1,
        exportName: "leaf_main",
        segments: [{ mode: "active", offset: 128, bytes: [1, 2, 3, 4] }],
      }),
      ranges: [
        {
          range_id: "leaf_main",
          file_offset: decCore.module.codes[0]!.bodyOffset,
          capacity: decCore.module.codes[0]!.bodySize,
          used_length: decCore.module.codes[0]!.bodySize,
          allowed_edges: [],
        },
        {
          range_id: "lut64",
          kind: "data",
          file_offset: decCore.module.data[0]!.dataOffset,
          capacity: 4,
          used_length: 4,
          allowed_edges: [],
          wasm_data_segment: 0,
          segment_mode: "active",
          memory_offset: 128,
          access: "read",
        },
      ],
      memory_subregions: [{ name: "ro64", base: 128, size: 64, access: "read" }],
    });
    const repCore = verifyProject({ projectDir: pCore, verifierVersion: "test" });
    assert.equal(repCore.ok, true, repCore.message);

    const pBrowser = join(dir, "wasm64-browser-proj");
    writeWasmProject(pBrowser, {
      target: "wasm64-browser",
      abi: "zerolang-wasm64-browser-v1",
      wasm: wasm64,
      ranges: [
        {
          range_id: "run",
          file_offset: code0.bodyOffset,
          capacity: code0.bodySize,
          used_length: code0.bodySize,
          allowed_edges: [],
        },
        {
          range_id: "active64",
          kind: "data",
          file_offset: seg0.dataOffset,
          capacity: 8,
          used_length: 8,
          allowed_edges: [],
          wasm_data_segment: 0,
          segment_mode: "active",
          memory_offset: 256,
          access: "read_write",
        },
        {
          range_id: "passive64",
          kind: "data",
          file_offset: seg1.dataOffset,
          capacity: 4,
          used_length: 4,
          allowed_edges: [],
          wasm_data_segment: 1,
          segment_mode: "passive",
          memory_offset: null,
        },
      ],
      memory_subregions: [{ name: "rw64", base: 256, size: 256, access: "read_write" }],
    });
    const repBrowser = verifyProject({ projectDir: pBrowser, verifierVersion: "test" });
    assert.equal(repBrowser.ok, true, repBrowser.message);
  });
});

test("wasm data ranges fail closed on capacity overflow, offset/mode/subregion mismatch, code overlap, and whole-module failure", () => {
  withTempDir((dir) => {
    const wasm = buildModule({
      memory64: false,
      segments: [
        { mode: "active", offset: 64, bytes: [1, 2, 3, 4] },
        { mode: "passive", bytes: [9, 8, 7, 6] },
      ],
    });
    const dec = decodeWasmModule(wasm, { simd: false, memory64: false });
    assert.equal(dec.ok, true);
    if (!dec.ok) return;
    const code0 = dec.module.codes[0]!;
    const seg0 = dec.module.data[0]!;
    const seg1 = dec.module.data[1]!;

    // 1. Full capacity exceeds segment payload even when used_length fits -> wasm-data-range-out-of-segment
    const pCap = join(dir, "cap-overflow");
    writeWasmProject(pCap, {
      target: "wasm32-core",
      abi: "zerolang-wasm32-leaf-v1",
      wasm,
      ranges: [
        {
          range_id: "bad_cap",
          kind: "data",
          file_offset: seg0.dataOffset,
          capacity: 8,
          used_length: 4,
          allowed_edges: [],
          wasm_data_segment: 0,
          segment_mode: "active",
          memory_offset: 64,
        },
      ],
    });
    const rCap = verifyProject({ projectDir: pCap, verifierVersion: "test" });
    assert.equal(rCap.ok, false);
    assert.equal(rCap.code, "wasm-data-range-out-of-segment");

    // 2. Active memory_offset disagrees with decoded i32.const -> wasm-data-memory-offset-mismatch
    const pOff = join(dir, "bad-mem-off");
    writeWasmProject(pOff, {
      target: "wasm32-core",
      abi: "zerolang-wasm32-leaf-v1",
      wasm,
      ranges: [
        {
          range_id: "bad_off",
          kind: "data",
          file_offset: seg0.dataOffset,
          capacity: 4,
          used_length: 4,
          allowed_edges: [],
          wasm_data_segment: 0,
          segment_mode: "active",
          memory_offset: 128,
        },
      ],
    });
    const rOff = verifyProject({ projectDir: pOff, verifierVersion: "test" });
    assert.equal(rOff.ok, false);
    assert.equal(rOff.code, "wasm-data-memory-offset-mismatch");

    // 3. Passive range declaring numeric memory_offset -> project-invalid
    const pPasNum = join(dir, "passive-num-off");
    writeWasmProject(pPasNum, {
      target: "wasm32-core",
      abi: "zerolang-wasm32-leaf-v1",
      wasm,
      ranges: [
        {
          range_id: "bad_passive",
          kind: "data",
          file_offset: seg1.dataOffset,
          capacity: 4,
          used_length: 4,
          allowed_edges: [],
          wasm_data_segment: 1,
          segment_mode: "passive",
          memory_offset: 0,
        },
      ],
    });
    const lPas = loadProject(pPasNum);
    assert.equal(lPas.ok, false);
    if (!lPas.ok) assert.equal(lPas.code, "project-invalid");

    // 4. Mode mismatch (declaring passive on active seg 0) -> wasm-data-segment-mode-mismatch
    const pMode = join(dir, "bad-mode");
    writeWasmProject(pMode, {
      target: "wasm32-core",
      abi: "zerolang-wasm32-leaf-v1",
      wasm,
      ranges: [
        {
          range_id: "bad_mode",
          kind: "data",
          file_offset: seg0.dataOffset,
          capacity: 4,
          used_length: 4,
          allowed_edges: [],
          wasm_data_segment: 0,
          segment_mode: "passive",
        },
      ],
    });
    const rMode = verifyProject({ projectDir: pMode, verifierVersion: "test" });
    assert.equal(rMode.ok, false);
    assert.equal(rMode.code, "wasm-data-segment-mode-mismatch");

    // 5. Missing segment index -> wasm-data-segment-missing
    const pMiss = join(dir, "missing-seg");
    writeWasmProject(pMiss, {
      target: "wasm32-core",
      abi: "zerolang-wasm32-leaf-v1",
      wasm,
      ranges: [
        {
          range_id: "missing",
          kind: "data",
          file_offset: seg0.dataOffset,
          capacity: 4,
          used_length: 4,
          allowed_edges: [],
          wasm_data_segment: 9,
          segment_mode: "active",
          memory_offset: 64,
        },
      ],
    });
    const rMiss = verifyProject({ projectDir: pMiss, verifierVersion: "test" });
    assert.equal(rMiss.ok, false);
    assert.equal(rMiss.code, "wasm-data-segment-missing");

    // 6. Data range pointing at code body -> data-range-covers-code
    const pCode = join(dir, "covers-code");
    writeWasmProject(pCode, {
      target: "wasm32-core",
      abi: "zerolang-wasm32-leaf-v1",
      wasm,
      ranges: [
        {
          range_id: "bad_code_overlap",
          kind: "data",
          file_offset: code0.bodyOffset,
          capacity: code0.bodySize,
          used_length: code0.bodySize,
          allowed_edges: [],
          wasm_data_segment: 0,
          segment_mode: "active",
          memory_offset: 64,
        },
      ],
    });
    const rCode = verifyProject({ projectDir: pCode, verifierVersion: "test" });
    assert.equal(rCode.ok, false);
    assert.equal(rCode.code, "data-range-covers-code");

    // 7. Active data range with read_write access inside read-only subregion -> wasm-data-subregion-mismatch
    const pSub = join(dir, "bad-subregion");
    writeWasmProject(pSub, {
      target: "wasm32-core",
      abi: "zerolang-wasm32-leaf-v1",
      wasm,
      ranges: [
        {
          range_id: "rw_in_ro",
          kind: "data",
          file_offset: seg0.dataOffset,
          capacity: 4,
          used_length: 4,
          allowed_edges: [],
          wasm_data_segment: 0,
          segment_mode: "active",
          memory_offset: 64,
          access: "read_write",
        },
      ],
      memory_subregions: [{ name: "ro", base: 64, size: 64, access: "read" }],
    });
    const rSub = verifyProject({ projectDir: pSub, verifierVersion: "test" });
    assert.equal(rSub.ok, false);
    assert.equal(rSub.code, "wasm-data-subregion-mismatch");

    // 8. Whole-module verification failure (unguarded OOB load) still fails closed with valid data range
    const badCodeWasm = buildModule({
      memory64: false,
      // local.get 0; i32.load align=0 offset=0; end (unguarded -> memory-out-of-bounds)
      bodyBytes: [0x00, 0x20, 0x00, 0x28, 0x00, 0x00, 0x0b],
      segments: [{ mode: "active", offset: 64, bytes: [1, 2, 3, 4] }],
    });
    const decBad = decodeWasmModule(badCodeWasm, { simd: false, memory64: false });
    assert.equal(decBad.ok, true);
    if (!decBad.ok) return;
    const pWhole = join(dir, "bad-whole-mod");
    writeWasmProject(pWhole, {
      target: "wasm32-core",
      abi: "zerolang-wasm32-leaf-v1",
      wasm: badCodeWasm,
      ranges: [
        {
          range_id: "ro_valid",
          kind: "data",
          file_offset: decBad.module.data[0]!.dataOffset,
          capacity: 4,
          used_length: 4,
          allowed_edges: [],
          wasm_data_segment: 0,
          segment_mode: "active",
          memory_offset: 64,
        },
      ],
    });
    const rWhole = verifyProject({ projectDir: pWhole, verifierVersion: "test" });
    assert.equal(rWhole.ok, false);
    assert.equal(rWhole.code, "memory-out-of-bounds");

    // 9. Native ELF target declaring kind: "data" -> project-invalid
    const pNative = join(dir, "native-data");
    writeWasmProject(pNative, {
      target: "linux-x86_64",
      abi: "zerolang-leaf-v1",
      wasm: Uint8Array.from([0xc3, 0xcc, 0xcc, 0xcc]),
      ranges: [
        {
          range_id: "d0",
          kind: "data",
          file_offset: 0,
          capacity: 4,
          used_length: 4,
          allowed_edges: [],
          wasm_data_segment: 0,
          segment_mode: "active",
          memory_offset: 0,
        },
      ],
    });
    const lNat = loadProject(pNative);
    assert.equal(lNat.ok, false);
    if (!lNat.ok) assert.equal(lNat.code, "project-invalid");
  });
});

test("wasm data-range validation enforces module work budget, stops after failure, and uses sorted interval checks", () => {
  withTempDir((dir) => {
    // 1. Stop after whole-module failure: when verifyWasmModuleLeaf fails, data-range
    // validation must not run or overwrite the module failure code on data ranges.
    const badCodeWasm = buildModule({
      memory64: false,
      bodyBytes: [0x00, 0x20, 0x00, 0x28, 0x00, 0x00, 0x0b],
      segments: [{ mode: "active", offset: 64, bytes: [1, 2, 3, 4] }],
    });
    const decBad = decodeWasmModule(badCodeWasm, { simd: false, memory64: false });
    assert.equal(decBad.ok, true);
    if (!decBad.ok) return;
    const pFailStop = join(dir, "stop-after-mod-fail");
    writeWasmProject(pFailStop, {
      target: "wasm32-core",
      abi: "zerolang-wasm32-leaf-v1",
      wasm: badCodeWasm,
      ranges: [
        {
          range_id: "bad_data_ignored_after_mod_fail",
          kind: "data",
          file_offset: decBad.module.data[0]!.dataOffset,
          capacity: 4,
          used_length: 4,
          allowed_edges: [],
          wasm_data_segment: 99,
          segment_mode: "active",
          memory_offset: 64,
        },
      ],
    });
    const rFailStop = verifyProject({ projectDir: pFailStop, verifierVersion: "test" });
    assert.equal(rFailStop.ok, false);
    assert.equal(rFailStop.code, "memory-out-of-bounds");
    assert.equal(rFailStop.ranges.length, 1);
    assert.equal(rFailStop.ranges[0]!.code, "memory-out-of-bounds");

    // 2. Stop after first data-range failure: once one data range fails, later data ranges
    // must not continue burning validation work.
    const okSmall = buildModule({
      memory64: false,
      segments: [{ mode: "active", offset: 64, bytes: [1, 2, 3, 4, 5, 6, 7, 8] }],
    });
    const decSmall = decodeWasmModule(okSmall, { simd: false, memory64: false });
    assert.equal(decSmall.ok, true);
    if (!decSmall.ok) return;
    const pDataStop = join(dir, "stop-after-data-fail");
    writeWasmProject(pDataStop, {
      target: "wasm32-core",
      abi: "zerolang-wasm32-leaf-v1",
      wasm: okSmall,
      ranges: [
        {
          range_id: "first_bad",
          kind: "data",
          file_offset: decSmall.module.data[0]!.dataOffset,
          capacity: 4,
          used_length: 4,
          allowed_edges: [],
          wasm_data_segment: 99,
          segment_mode: "active",
          memory_offset: 64,
        },
        {
          range_id: "second_not_checked",
          kind: "data",
          file_offset: decSmall.module.data[0]!.dataOffset + 4,
          capacity: 4,
          used_length: 4,
          allowed_edges: [],
          wasm_data_segment: 0,
          segment_mode: "passive",
        },
      ],
    });
    const rDataStop = verifyProject({ projectDir: pDataStop, verifierVersion: "test" });
    assert.equal(rDataStop.ok, false);
    assert.equal(rDataStop.code, "wasm-data-segment-missing");
    assert.equal(rDataStop.ranges.length, 1);
    assert.equal(rDataStop.ranges[0]!.range_id, "first_bad");

    // 3. Sorted interval checks across many functions & sub-regions: positive + overlap at first/mid/last code body.
    const manyFuncWasm = buildModule({
      memory64: false,
      funcCount: 128,
      segments: [{ mode: "active", offset: 128, bytes: new Array<number>(256).fill(0x5a) }],
    });
    const decMany = decodeWasmModule(manyFuncWasm, { simd: false, memory64: false });
    assert.equal(decMany.ok, true);
    if (!decMany.ok) return;
    const segMany = decMany.module.data[0]!;
    const subRegions: WasmMemorySubRegion[] = [
      { name: "s2", base: 256, size: 128, access: "read_write" },
      { name: "s0", base: 128, size: 64, access: "read" },
      { name: "s1", base: 192, size: 64, access: "read" },
    ];
    const pSortedOk = join(dir, "sorted-ok");
    writeWasmProject(pSortedOk, {
      target: "wasm32-core",
      abi: "zerolang-wasm32-leaf-v1",
      wasm: manyFuncWasm,
      ranges: [
        {
          range_id: "d_s0",
          kind: "data",
          file_offset: segMany.dataOffset,
          capacity: 64,
          used_length: 64,
          allowed_edges: [],
          wasm_data_segment: 0,
          segment_mode: "active",
          memory_offset: 128,
          access: "read",
        },
        {
          range_id: "d_s2",
          kind: "data",
          file_offset: segMany.dataOffset + 128,
          capacity: 128,
          used_length: 128,
          allowed_edges: [],
          wasm_data_segment: 0,
          segment_mode: "active",
          memory_offset: 256,
          access: "read_write",
        },
      ],
      memory_subregions: subRegions,
    });
    const rSortedOk = verifyProject({ projectDir: pSortedOk, verifierVersion: "test" });
    assert.equal(rSortedOk.ok, true, rSortedOk.message);

    for (const ci of [0, 64, 127]) {
      const code = decMany.module.codes[ci]!;
      const pOverlap = join(dir, `overlap-${String(ci)}`);
      writeWasmProject(pOverlap, {
        target: "wasm32-core",
        abi: "zerolang-wasm32-leaf-v1",
        wasm: manyFuncWasm,
        ranges: [
          {
            range_id: `ov_${String(ci)}`,
            kind: "data",
            file_offset: code.sizeOffset,
            capacity: 2,
            used_length: 2,
            allowed_edges: [],
            wasm_data_segment: 0,
            segment_mode: "active",
            memory_offset: 128,
          },
        ],
      });
      const rOv = verifyProject({ projectDir: pOverlap, verifierVersion: "test" });
      assert.equal(rOv.ok, false);
      assert.equal(rOv.code, "data-range-covers-code");
    }

    // 4. Module work budget enforcement: many data ranges against a multi-function module must
    // charge the shared module work budget and fail closed with wasm-verify-budget.
    const budgetDataLen = 30000;
    const budgetWasm = buildModule({
      memory64: false,
      pages: 1,
      maxPages: 1,
      funcCount: 256,
      segments: [{ mode: "active", offset: 0, bytes: new Array<number>(budgetDataLen).fill(0x11) }],
    });
    const decBudget = decodeWasmModule(budgetWasm, { simd: false, memory64: false });
    assert.equal(decBudget.ok, true);
    if (!decBudget.ok) return;
    const bSeg = decBudget.module.data[0]!;
    const manyRanges: RangeSpec[] = [];
    for (let i = 0; i < budgetDataLen; i++) {
      manyRanges.push({
        range_id: `d${String(i)}`,
        kind: "data",
        file_offset: bSeg.dataOffset + i,
        capacity: 1,
        used_length: 1,
        allowed_edges: [],
        wasm_data_segment: 0,
        segment_mode: "active",
        memory_offset: i,
      });
    }
    const pBudget = join(dir, "budget-exceeded");
    writeWasmProject(pBudget, {
      target: "wasm32-core",
      abi: "zerolang-wasm32-leaf-v1",
      wasm: budgetWasm,
      ranges: manyRanges,
    });
    const rBudget = verifyProject({
      projectDir: pBudget,
      verifierVersion: "test",
      wasmWorkBudget: { remaining: 250_000 },
    });
    assert.equal(rBudget.ok, false);
    assert.equal(rBudget.code, "wasm-verify-budget");
  });
});
