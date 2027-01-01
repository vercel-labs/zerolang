import { test } from "node:test";
import assert from "node:assert/strict";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import {
  parseScopeSpec,
  resolveScopeForElf,
  resolveScopeForHexSource,
  resolveScopeForWasmBinary,
} from "../src/hex-index/scope.ts";
import { loadProject, PROJECT_SCHEMA, type RangeSpec } from "../src/project/project.ts";
import {
  checkReceipt,
  digestBytes,
  digestText,
  RECEIPT_SCHEMA,
  sealReceipt,
  serializeReceipt,
  type RangeRecord,
  type Receipt,
} from "../src/receipt/receipt.ts";
import { commitRevision } from "../src/store/store.ts";
import { NONE_ENVELOPE_DIGEST } from "../src/verify/elf.ts";
import { verifyProject } from "../src/verify/project-verify.ts";
import { decodeWasmModule } from "../src/wasm/decode.ts";
import { KEY_FILE, runCli } from "./harness.ts";

function withTempDir(fn: (dir: string) => void): void {
  const dir = mkdtempSync(join(tmpdir(), "zerolang-wasm-854-"));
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

function buildWasmModule(opts: {
  memory64: boolean;
  exportName?: string;
  bodyBytes?: number[];
  segments: BuiltSeg[];
}): Uint8Array {
  const valType = opts.memory64 ? 0x7e : 0x7f;
  const expName = opts.exportName ?? "leaf_main";
  // Safe leaf body: return param 1 (`local.get 1; end`).
  const body = opts.bodyBytes ?? [0x00, 0x20, 0x01, 0x0b];
  const typeSec = section(1, [0x01, 0x60, 0x02, valType, valType, 0x01, valType]);
  const funcSec = section(3, [0x01, 0x00]);
  const memFlags = opts.memory64 ? 0x05 : 0x01;
  const memSec = section(5, [0x01, memFlags, ...uleb(1), ...uleb(1)]);
  const exportSec = section(7, [
    0x02,
    ...strBytes("memory"), 0x02, 0x00,
    ...strBytes(expName), 0x00, 0x00,
  ]);
  const hasPassive = opts.segments.some((s) => s.mode === "passive");
  const dataCountSec = hasPassive ? section(12, uleb(opts.segments.length)) : [];
  const codeSec = section(10, [0x01, ...uleb(body.length), ...body]);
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

function makeReceipt(
  app: readonly number[],
  intent: string,
  tests: string,
  target: string,
  abi: string,
  ranges: RangeRecord[],
): Receipt {
  return {
    schema: RECEIPT_SCHEMA,
    app_digest: digestBytes(app),
    intent_digest: digestText(intent),
    tests_digest: digestText(tests),
    parent_digest: null,
    verifier: { name: "zero", version: "0.20.0", profile: abi },
    target,
    abi,
    envelope_digest: NONE_ENVELOPE_DIGEST,
    results: { public: [], hidden: [] },
    ranges,
  };
}

function writeJson(result: { stdout: string }): Record<string, unknown> {
  return JSON.parse(result.stdout) as Record<string, unknown>;
}

test("parseScopeSpec accepts data:<index> and rejects malformed data scopes", () => {
  const ok0 = parseScopeSpec("data:0");
  assert.equal(ok0.ok, true);
  if (ok0.ok) assert.deepEqual(ok0.spec, { kind: "data", raw: "data:0", index: 0 });

  const ok12 = parseScopeSpec("data:12");
  assert.equal(ok12.ok, true);
  if (ok12.ok) assert.deepEqual(ok12.spec, { kind: "data", raw: "data:12", index: 12 });

  assert.equal(parseScopeSpec("data:").ok, false);
  assert.equal(parseScopeSpec("data:-1").ok, false);
  assert.equal(parseScopeSpec("data:abc").ok, false);
  assert.equal(parseScopeSpec("data:0x1").ok, false);

  const hexUnsupported = resolveScopeForHexSource(ok0.ok ? ok0.spec : { kind: "data", raw: "data:0", index: 0 }, "00", "a.hex", "wasm32", null);
  assert.equal(hexUnsupported.ok, false);
  if (!hexUnsupported.ok) assert.equal(hexUnsupported.code, "scope-unsupported");

  const elfUnsupported = resolveScopeForElf(ok0.ok ? ok0.spec : { kind: "data", raw: "data:0", index: 0 }, [], 64);
  assert.equal(elfUnsupported.ok, false);
  if (!elfUnsupported.ok) assert.equal(elfUnsupported.code, "scope-unsupported");
});

test("resolveScopeForWasmBinary resolves data:<index> and data_<index> for wasm32 and wasm64", () => {
  for (const memory64 of [false, true]) {
    const wasm = buildWasmModule({
      memory64,
      segments: [
        { mode: "active", offset: 16, bytes: [0x48, 0x65, 0x6c, 0x6c, 0x6f] },
        { mode: "passive", bytes: [0xaa, 0xbb, 0xcc, 0xdd] },
      ],
    });
    const bytes = Array.from(wasm);
    const decoded = decodeWasmModule(bytes, { simd: true, memory64, threads: false });
    assert.equal(decoded.ok, true);
    if (!decoded.ok) continue;
    const seg0 = decoded.module.data[0]!;
    const seg1 = decoded.module.data[1]!;

    const s0 = resolveScopeForWasmBinary({ kind: "data", raw: "data:0", index: 0 }, bytes, memory64);
    assert.equal(s0.ok, true);
    if (s0.ok) {
      assert.equal(s0.scope.kind, "data");
      assert.equal(s0.scope.name, "data_0");
      assert.equal(s0.scope.startOffset, seg0.dataOffset);
      assert.equal(s0.scope.endOffset, seg0.dataOffset + seg0.dataLength);
    }

    const s1 = resolveScopeForWasmBinary({ kind: "routine", raw: "data_1", name: "data_1" }, bytes, memory64);
    assert.equal(s1.ok, true);
    if (s1.ok) {
      assert.equal(s1.scope.kind, "data");
      assert.equal(s1.scope.name, "data_1");
      assert.equal(s1.scope.startOffset, seg1.dataOffset);
      assert.equal(s1.scope.endOffset, seg1.dataOffset + seg1.dataLength);
    }

    const miss = resolveScopeForWasmBinary({ kind: "data", raw: "data:9", index: 9 }, bytes, memory64);
    assert.equal(miss.ok, false);
    if (!miss.ok) assert.equal(miss.code, "scope-not-found");
  }

  // Exported function literally named `data_0` keeps precedence over segment fallback.
  const shadowed = buildWasmModule({
    memory64: false,
    exportName: "data_0",
    segments: [{ mode: "active", offset: 0, bytes: [1, 2, 3, 4] }],
  });
  const resShadow = resolveScopeForWasmBinary({ kind: "routine", raw: "data_0", name: "data_0" }, Array.from(shadowed), false);
  assert.equal(resShadow.ok, true);
  if (resShadow.ok) assert.equal(resShadow.scope.kind, "routine");
});

test("CLI validate-wasm and verify-wasm-leaf support --scope data:0 for wasm32 and wasm64", () => {
  withTempDir((dir) => {
    for (const cfg of [
      { memory64: false, target: "wasm32-core", profile: "zerolang-wasm32-simd-v1", name: "ok32.wasm" },
      { memory64: true, target: "wasm64-core", profile: "zerolang-wasm64-simd-v1", name: "ok64.wasm" },
    ]) {
      const wasm = buildWasmModule({
        memory64: cfg.memory64,
        segments: [{ mode: "active", offset: 32, bytes: [0x11, 0x22, 0x33, 0x44] }],
      });
      const wasmPath = join(dir, cfg.name);
      writeFileSync(wasmPath, wasm);

      const valRes = runCli(["validate-wasm", "--wasm", wasmPath, "--target", cfg.target, "--scope", "data:0"]);
      assert.equal(valRes.status, 0, valRes.stdout + valRes.stderr);
      const valJson = writeJson(valRes);
      assert.equal(valJson.ok, true);
      const valScope = valJson.scope as Record<string, unknown>;
      assert.equal(valScope.kind, "data");
      assert.equal(valScope.name, "data_0");
      assert.equal(valScope.failureInScope, false);

      const verRes = runCli([
        "verify-wasm-leaf",
        "--wasm", wasmPath,
        "--target", cfg.target,
        "--profile", cfg.profile,
        "--scope", "data:0",
      ]);
      assert.equal(verRes.status, 0, verRes.stdout + verRes.stderr);
      const verJson = writeJson(verRes);
      assert.equal(verJson.ok, true);
      const verScope = verJson.scope as Record<string, unknown>;
      assert.equal(verScope.kind, "data");
      assert.equal(verScope.failureInScope, false);
    }

    // Failure inside code body (`memory.grow`, disallowed under default leaf profile)
    // is outside data:0 and still fails closed.
    const badWasm = buildWasmModule({
      memory64: false,
      bodyBytes: [0x00, 0x41, 0x01, 0x40, 0x00, 0x0b],
      segments: [{ mode: "active", offset: 0, bytes: [0xde, 0xad, 0xbe, 0xef] }],
    });
    const badPath = join(dir, "bad32.wasm");
    writeFileSync(badPath, badWasm);
    const badRes = runCli([
      "verify-wasm-leaf",
      "--wasm", badPath,
      "--target", "wasm32-core",
      "--profile", "zerolang-wasm32-simd-v1",
      "--scope", "data:0",
    ]);
    assert.equal(badRes.status, 1, badRes.stdout + badRes.stderr);
    const badJson = writeJson(badRes);
    assert.equal(badJson.ok, false);
    const badScope = badJson.scope as Record<string, unknown>;
    assert.equal(badScope.kind, "data");
    assert.equal(badScope.brokenElsewhere, true);
    assert.equal(badScope.failureInScope, false);
  });
});

test("receipts pin and validate WASM data-segment fields without altering legacy receipts", () => {
  const app = [0x00, 0x61, 0x73, 0x6d, 0x01, 0x02, 0x03, 0x04];
  const intent = "# Intent\n";
  const tests = '{"cases":[]}\n';
  const key = "test-key";

  // Legacy code range emits no WASM data fields.
  const legacyRec: RangeRecord = {
    range_id: "r0",
    file_offset: 0,
    image_relative_va: 0,
    capacity: 4,
    used_length: 4,
    digest: digestBytes(app.slice(0, 4)),
    allowed_edges: [],
  };
  const legacyText = serializeReceipt(makeReceipt(app, intent, tests, "linux-x86_64", "zerolang-leaf-v1", [legacyRec]));
  assert.equal(legacyText.includes("wasm_data_segment"), false);
  assert.equal(legacyText.includes("segment_mode"), false);

  // Valid active & passive WASM data records seal and verify.
  const activeRec: RangeRecord = {
    range_id: "ro_data",
    file_offset: 0,
    image_relative_va: 0,
    capacity: 4,
    used_length: 4,
    digest: digestBytes(app.slice(0, 4)),
    allowed_edges: [],
    kind: "data",
    wasm_data_segment: 0,
    segment_mode: "active",
    memory_index: 0,
    memory_offset: 16,
    access: "read",
  };
  const passiveRec: RangeRecord = {
    range_id: "pas_data",
    file_offset: 4,
    image_relative_va: 4,
    capacity: 4,
    used_length: 4,
    digest: digestBytes(app.slice(4, 8)),
    allowed_edges: [],
    kind: "data",
    wasm_data_segment: 1,
    segment_mode: "passive",
    memory_offset: null,
  };
  const sealed = sealReceipt(
    makeReceipt(app, intent, tests, "wasm32-core", "zerolang-wasm32-simd-v1", [activeRec, passiveRec]),
    key,
  );
  const okCheck = checkReceipt(sealed, { app, intent, tests }, key);
  assert.equal(okCheck.ok, true);

  // Invalid combinations fail closed.
  const badCases: RangeRecord[] = [
    { ...activeRec, kind: undefined },
    { ...activeRec, wasm_data_segment: undefined },
    { ...activeRec, memory_offset: null },
    { ...passiveRec, memory_offset: 8 },
    { ...passiveRec, memory_index: 0 },
  ];
  for (const bad of badCases) {
    const res = checkReceipt(
      sealReceipt(makeReceipt(app, intent, tests, "wasm64-core", "zerolang-wasm64-simd-v1", [bad]), key),
      { app, intent, tests },
      key,
    );
    assert.equal(res.ok, false);
  }
});

test("revisions detect WASM data-segment drift and rollback preserves project.json fields (wasm32 & wasm64)", () => {
  // Ensure harness KEY_FILE exists (created automatically on evaluator writes).
  if (!existsSync(KEY_FILE)) {
    writeFileSync(KEY_FILE, "0".repeat(64) + "\n", "utf8");
  }
  const key = readFileSync(KEY_FILE, "utf8").trim();

  for (const cfg of [
    { memory64: false, target: "wasm32-core", abi: "zerolang-wasm32-simd-v1" },
    { memory64: true, target: "wasm64-core", abi: "zerolang-wasm64-simd-v1" },
  ]) {
    withTempDir((dir) => {
      const wasm = buildWasmModule({
        memory64: cfg.memory64,
        segments: [
          { mode: "active", offset: 64, bytes: [1, 2, 3, 4] },
          { mode: "passive", bytes: [5, 6, 7, 8] },
        ],
      });
      const bytes = Array.from(wasm);
      const decoded = decodeWasmModule(bytes, { simd: true, memory64: cfg.memory64, threads: false });
      assert.equal(decoded.ok, true);
      if (!decoded.ok) return;
      const seg0 = decoded.module.data[0]!;
      const seg1 = decoded.module.data[1]!;

      const ranges: RangeSpec[] = [
        {
          range_id: "active_ro",
          file_offset: seg0.dataOffset,
          capacity: seg0.dataLength,
          used_length: seg0.dataLength,
          allowed_edges: [],
          kind: "data",
          wasm_data_segment: 0,
          segment_mode: "active",
          memory_index: 0,
          memory_offset: 64,
          access: "read",
        },
        {
          range_id: "passive_blob",
          file_offset: seg1.dataOffset,
          capacity: seg1.dataLength,
          used_length: seg1.dataLength,
          allowed_edges: [],
          kind: "data",
          wasm_data_segment: 1,
          segment_mode: "passive",
          memory_offset: null,
        },
      ];
      const intent = "# WASM data test\n";
      const tests = '{"cases":[]}\n';
      mkdirSync(join(dir, "tests"), { recursive: true });
      writeFileSync(join(dir, "intent.md"), intent, "utf8");
      writeFileSync(join(dir, "tests", "public.json"), tests, "utf8");
      writeFileSync(join(dir, "app"), wasm);
      writeFileSync(
        join(dir, "project.json"),
        JSON.stringify({ schema: PROJECT_SCHEMA, target: cfg.target, abi: cfg.abi, ranges }, null, 2) + "\n",
        "utf8",
      );

      const rangeRecords: RangeRecord[] = ranges.map((r) => ({
        range_id: r.range_id,
        file_offset: r.file_offset,
        image_relative_va: r.file_offset,
        capacity: r.capacity,
        used_length: r.used_length,
        digest: digestBytes(bytes.slice(r.file_offset, r.file_offset + r.used_length)),
        allowed_edges: [],
        kind: "data",
        wasm_data_segment: r.wasm_data_segment,
        segment_mode: r.segment_mode,
        ...(r.memory_index !== undefined ? { memory_index: r.memory_index } : {}),
        ...(r.memory_offset !== undefined ? { memory_offset: r.memory_offset } : {}),
        ...(r.access !== undefined ? { access: r.access } : {}),
      }));
      const appDigest = digestBytes(bytes);
      const sealed = sealReceipt(makeReceipt(bytes, intent, tests, cfg.target, cfg.abi, rangeRecords), key);
      const committed = commitRevision(dir, {
        app: bytes,
        sealed,
        expectedBase: null,
        intent,
        tests,
      });
      assert.equal(committed.ok, true);
      if (!committed.ok) return;

      // Receipt passes when project.json matches sealed WASM data metadata.
      const okReceipt = runCli(["receipt", "--project", dir]);
      assert.equal(okReceipt.status, 0, okReceipt.stdout + okReceipt.stderr);

      // Tampering access (`read` -> `read_write`) is caught as `receipt-untrusted`.
      const tamperedRanges = ranges.map((r, i) => (i === 0 ? { ...r, access: "read_write" } : r));
      writeFileSync(
        join(dir, "project.json"),
        JSON.stringify({ schema: PROJECT_SCHEMA, target: cfg.target, abi: cfg.abi, ranges: tamperedRanges }, null, 2) + "\n",
        "utf8",
      );
      const driftRes = runCli(["receipt", "--project", dir]);
      assert.equal(driftRes.status, 1, driftRes.stdout + driftRes.stderr);
      assert.equal(writeJson(driftRes).code, "receipt-untrusted");

      // Rollback restores all WASM data-segment fields into a valid, verifiable project.json.
      const rbRes = runCli(["rollback", "--project", dir, "--to", appDigest]);
      assert.equal(rbRes.status, 0, rbRes.stdout + rbRes.stderr);

      const reloaded = loadProject(dir);
      assert.equal(reloaded.ok, true);
      if (!reloaded.ok) return;
      assert.deepEqual(reloaded.project.file.ranges[0], ranges[0]);
      assert.deepEqual(reloaded.project.file.ranges[1], ranges[1]);

      const verified = verifyProject({ projectDir: dir, verifierVersion: "0.20.0" });
      assert.equal(verified.ok, true, verified.message);
    });
  }
});
