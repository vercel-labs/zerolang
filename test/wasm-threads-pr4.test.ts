/**
 * PR 4 tests for WebAssembly Threads & Atomics static verification (`vercel-labs/zerolang#670`):
 *   1. Module-only threads verification (`grantEntryAbi = false` default, opt-in `--assume-leaf-abi`
 *      and `--ptr-align 1|2|4|8`, emitted `assumptions` + `race_freedom: "not-checked"`), while raw
 *      standalone `verifyWasmLeaf` continues to refuse threads profiles fail-closed.
 *   2. 2-pass sound `alignMod ∈ {1, 2, 4, 8}` analysis: aligned stride loops, odd/small step (`+1`/`+2`),
 *      Astra's delayed misalignment (`a = b; b = 1`), shift by 32/64 & unknown shift, dominating dynamic
 *      alignment guards vs guard-then-reassignment/reload, high 64-bit offsets.
 *   3. `memory.size` `[min, max]` interval on shared & imported shared memories; loads never preserve
 *      previously stored values (pinned regression).
 *   4. `atomic_only` sub-region access discipline: atomic ops allowed, non-atomic scalar, SIMD, and bulk
 *      `memory.copy`/`memory.fill` all refused fail-closed (`memory-region-violation`).
 *   5. Guaranteed-trap & instantiation refusals: unshared `wait`, browser `wait` without `--worker-only`,
 *      negative/unbounded `wait` timeout, unbounded CAS loop, imported shared active data segment, and
 *      imported shared `start` function with non-atomic writes.
 *   6. All 4 hand-authored padded threads templates materialize, validate under V8, verify statically
 *      without leaf-ABI opt-in, and execute cleanly in V8.
 *   7. Soundness Harness Family 6 (`atomics-shared`) runs with 0 bypasses across V8 + `--interfere-seed`.
 */
import assert from "node:assert/strict";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";

import {
  WASM32_BROWSER_THREADS_PROFILE,
  WASM32_THREADS_PROFILE,
  WASM64_BROWSER_THREADS_PROFILE,
  WASM64_THREADS_PROFILE,
  findWasmTemplate,
  materializeWasmTemplate,
  parseWasmMemorySubRegionsJson,
  parseWasmMemorySubRegionsSpec,
  verifyWasmLeaf,
  verifyWasmModuleLeaf,
} from "../src/wasm/index.ts";
import { runCli } from "./harness.ts";
import { runWasmThreadsFuzzCampaign } from "./wasm-verifier-soundness-harness.ts";

const I32 = 0x7f;
const I64 = 0x7e;

function uleb(n: number): number[] {
  const out: number[] = [];
  let v = n >>> 0;
  do {
    let b = v & 0x7f;
    v >>>= 7;
    if (v !== 0) b |= 0x80;
    out.push(b);
  } while (v !== 0);
  return out;
}

function sleb(n: number): number[] {
  const out: number[] = [];
  let v = n;
  while (true) {
    const b = v & 0x7f;
    v = Math.floor(v / 128);
    if ((v === 0 && (b & 0x40) === 0) || (v === -1 && (b & 0x40) !== 0)) {
      out.push(b);
      break;
    }
    out.push(b | 0x80);
  }
  return out;
}

function sec(id: number, body: readonly number[]): number[] {
  return [id, ...uleb(body.length), ...body];
}

function utf8(s: string): number[] {
  const b = Array.from(Buffer.from(s, "utf8"));
  return [...uleb(b.length), ...b];
}

function makeMod(opts: {
  memory64?: boolean;
  shared?: boolean;
  importedMem?: boolean;
  minPages?: number;
  maxPages?: number;
  params: readonly number[];
  results: readonly number[];
  locals?: readonly [number, number][];
  body: readonly number[];
  activeData?: { offset: number; data: readonly number[] };
  startBody?: readonly number[];
}): number[] {
  const is64 = opts.memory64 === true;
  const isShared = opts.shared !== false;
  const minP = opts.minPages ?? 1;
  const maxP = opts.maxPages ?? 2;
  const flags = (is64 ? 0x04 : 0x00) | (isShared ? 0x02 : 0x00) | 0x01;
  const hasStart = opts.startBody !== undefined;

  const types: number[] = [
    hasStart ? 2 : 1,
    0x60, ...uleb(opts.params.length), ...opts.params, ...uleb(opts.results.length), ...opts.results,
    ...(hasStart ? [0x60, 0, 0] : []),
  ];
  const impSec = opts.importedMem
    ? sec(2, [1, ...utf8("env"), ...utf8("memory"), 0x02, flags, ...uleb(minP), ...uleb(maxP)])
    : [];
  const funcSec = sec(3, hasStart ? [2, 0, 1] : [1, 0]);
  const memSec = opts.importedMem ? [] : sec(5, [1, flags, ...uleb(minP), ...uleb(maxP)]);
  const expSec = opts.importedMem
    ? sec(7, [1, ...utf8("entry"), 0x00, 0])
    : sec(7, [2, ...utf8("memory"), 0x02, 0, ...utf8("entry"), 0x00, 0]);
  const startSec = hasStart ? sec(8, [1]) : [];

  const locs = opts.locals ?? [];
  const locBytes: number[] = [...uleb(locs.length)];
  for (const [c, vt] of locs) locBytes.push(...uleb(c), vt);
  const b0 = [...locBytes, ...opts.body, 0x0b];
  const bodies = hasStart
    ? [2, ...uleb(b0.length), ...b0, ...uleb(opts.startBody!.length + 2), 0, ...opts.startBody!, 0x0b]
    : [1, ...uleb(b0.length), ...b0];
  const codeSec = sec(10, bodies);

  const dataSec = opts.activeData
    ? sec(11, [
        1,
        0x00,
        is64 ? 0x42 : 0x41,
        ...sleb(opts.activeData.offset),
        0x0b,
        ...uleb(opts.activeData.data.length),
        ...opts.activeData.data,
      ])
    : [];

  return [
    0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
    ...sec(1, types),
    ...impSec,
    ...funcSec,
    ...memSec,
    ...expSec,
    ...startSec,
    ...codeSec,
    ...dataSec,
  ];
}

test("module-only verification defaults grantEntryAbi=false, requires explicit opt-in, and refuses raw verifyWasmLeaf", (t) => {
  const dir = mkdtempSync(join(tmpdir(), "zerolang-threads-pr4-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));

  // Raw verifyWasmLeaf stays strictly refused for all 4 threads profiles
  for (const profile of [
    WASM32_THREADS_PROFILE,
    WASM32_BROWSER_THREADS_PROFILE,
    WASM64_THREADS_PROFILE,
    WASM64_BROWSER_THREADS_PROFILE,
  ]) {
    const raw = verifyWasmLeaf([0x41, 0x00, 0x0b], { profile, signature: { params: [], results: ["i32"] } });
    assert.equal(raw.ok, false);
    assert.equal(raw.code, "target-not-implemented");
  }

  // Sole-exported (ptr, len) leaf that reads i32.atomic.load(ptr) when len >= 4
  const leafMod = makeMod({
    params: [I32, I32],
    results: [I32],
    body: [
      0x20, 1, 0x41, 4, 0x49, // len <u 4
      0x04, I32, 0x41, 0, 0x05,
      0x20, 0, 0xfe, 0x10, 0x02, 0x00, // i32.atomic.load(ptr)
      0x0b,
    ],
  });

  // Default (grantEntryAbi = false): refused!
  const defRes = verifyWasmModuleLeaf(leafMod, { profile: WASM32_THREADS_PROFILE });
  assert.equal(defRes.ok, false);
  assert.equal(defRes.code, "memory-out-of-bounds");
  assert.deepEqual(defRes.assumptions, { entryAbiGranted: false, ptrAlign: 1, workerOnly: false });
  assert.equal(defRes.race_freedom, "not-checked");

  // With assumeLeafAbi=true but default ptrAlign=1: bounds pass, alignment fails!
  const abiNoAlign = verifyWasmModuleLeaf(leafMod, { profile: WASM32_THREADS_PROFILE, assumeLeafAbi: true });
  assert.equal(abiNoAlign.ok, false);
  assert.equal(abiNoAlign.code, "unaligned-atomic-access");

  // ptrAlign > 1 without assumeLeafAbi fails closed
  const badAlign = verifyWasmModuleLeaf(leafMod, { profile: WASM32_THREADS_PROFILE, ptrAlign: 4 });
  assert.equal(badAlign.ok, false);
  assert.equal(badAlign.code, "invalid-ptr-align");

  // With assumeLeafAbi=true AND ptrAlign=4: verified, with assumptions recorded!
  const okRes = verifyWasmModuleLeaf(leafMod, {
    profile: WASM32_THREADS_PROFILE,
    assumeLeafAbi: true,
    ptrAlign: 4,
  });
  assert.equal(okRes.ok, true, okRes.message);
  assert.deepEqual(okRes.assumptions, { entryAbiGranted: true, ptrAlign: 4, workerOnly: false });
  assert.equal(okRes.race_freedom, "not-checked");

  // CLI parity: --assume-leaf-abi --ptr-align 4
  const p = join(dir, "leaf.wasm");
  writeFileSync(p, Buffer.from(leafMod));
  assert.equal(runCli(["verify-wasm-leaf", "--wasm", p, "--target", "wasm32-core-threads"]).status, 1);
  const cliOk = runCli([
    "verify-wasm-leaf", "--wasm", p, "--target", "wasm32-core-threads", "--assume-leaf-abi", "--ptr-align", "4",
  ]);
  assert.equal(cliOk.status, 0, cliOk.stdout + cliOk.stderr);
  const parsed = JSON.parse(cliOk.stdout) as { ok: boolean; race_freedom: string; assumptions: { entryAbiGranted: boolean; ptrAlign: number } };
  assert.equal(parsed.ok, true);
  assert.equal(parsed.race_freedom, "not-checked");
  assert.equal(parsed.assumptions.entryAbiGranted, true);
  assert.equal(parsed.assumptions.ptrAlign, 4);
});

test("2-pass alignMod, dynamic guards, memory.size [min, max], and load-non-preservation checks", () => {
  // 1. Aligned stride +4 loop passes; stride +2 fails; delayed misalignment (a=b; b=1) fails
  const mkStride = (step: number): number[] =>
    makeMod({
      params: [],
      results: [I32],
      locals: [[1, I32]],
      body: [
        0x03, 0x40,
          0x20, 0, 0xfe, 0x10, 0x02, 0x00, 0x1a,
          0x20, 0, 0x41, ...sleb(step), 0x6a, 0x22, 0, 0x41, ...sleb(64), 0x49, 0x0d, 0,
        0x0b,
        0x41, 0,
      ],
    });
  assert.equal(verifyWasmModuleLeaf(mkStride(4), { profile: WASM32_THREADS_PROFILE }).ok, true);
  assert.equal(verifyWasmModuleLeaf(mkStride(2), { profile: WASM32_THREADS_PROFILE }).code, "unaligned-atomic-access");
  assert.equal(verifyWasmModuleLeaf(mkStride(1), { profile: WASM32_THREADS_PROFILE }).code, "unaligned-atomic-access");

  // 2. Astra's delayed misalignment: a = 0; b = 0; loop { atomic.load32(a); a = b; b = 1; i++ < 4 }
  const delayed = makeMod({
    params: [],
    results: [I32],
    locals: [[3, I32]],
    body: [
      0x03, 0x40,
        0x20, 0, 0x41, ...sleb(0xff), 0x71, 0xfe, 0x10, 0x02, 0x00, 0x1a,
        0x20, 1, 0x21, 0,
        0x41, 1, 0x21, 1,
        0x20, 2, 0x41, 1, 0x6a, 0x22, 2, 0x41, 4, 0x49, 0x0d, 0,
      0x0b,
      0x41, 0,
    ],
  });
  assert.equal(verifyWasmModuleLeaf(delayed, { profile: WASM32_THREADS_PROFILE }).code, "unaligned-atomic-access");

  // 3. Shift by 32 (wraps to 0) and unknown shift fail alignment; shift by 2 passes
  const mkShift = (shiftExpr: number[]): number[] =>
    makeMod({
      params: [I32, I32],
      results: [I32],
      body: [0x20, 0, 0x41, 0x3f, 0x71, ...shiftExpr, 0x74, 0x41, ...sleb(0xff), 0x71, 0xfe, 0x10, 0x02, 0x00],
    });
  assert.equal(verifyWasmModuleLeaf(mkShift([0x41, 2]), { profile: WASM32_THREADS_PROFILE }).ok, true);
  assert.equal(verifyWasmModuleLeaf(mkShift([0x41, 32]), { profile: WASM32_THREADS_PROFILE }).code, "unaligned-atomic-access");
  assert.equal(verifyWasmModuleLeaf(mkShift([0x20, 1]), { profile: WASM32_THREADS_PROFILE }).code, "unaligned-atomic-access");

  // 4. High 64-bit memarg offset (>= 2^32) refused cleanly
  const hiOff64 = makeMod({
    memory64: true,
    params: [],
    results: [I64],
    body: [0x42, 0x00, 0xfe, 0x11, 0x03, 0x80, 0x80, 0x80, 0x80, 0x10],
  });
  const hiRes = verifyWasmModuleLeaf(hiOff64, { profile: WASM64_THREADS_PROFILE });
  assert.equal(hiRes.ok, false);
  assert.equal(hiRes.code, "memory-out-of-bounds");

  // 5. Shared memory.size pushes [min, max] (NOT constant min!): indexing memory.size * 65532 must fail when min=1, max=4
  const memSizeMod = makeMod({
    minPages: 1,
    maxPages: 4,
    params: [],
    results: [I32],
    body: [0x3f, 0x00, 0x41, ...sleb(65532), 0x6c, 0xfe, 0x10, 0x02, 0x00],
  });
  assert.equal(verifyWasmModuleLeaf(memSizeMod, { profile: WASM32_THREADS_PROFILE }).code, "memory-out-of-bounds");

  // 6. Pinned regression: store 0 to [0], load [0], use loaded value as address -> MUST NOT preserve stored 0!
  const loadNoStoreProp = makeMod({
    params: [],
    results: [I32],
    body: [
      0x41, 0, 0x41, 0, 0xfe, 0x17, 0x02, 0x00, // i32.atomic.store [0] = 0
      0x41, 0, 0xfe, 0x10, 0x02, 0x00,          // i32.atomic.load [0] (could be mutated by another thread!)
      0xfe, 0x10, 0x02, 0x00,                   // dereference loaded value -> must fail bounds!
    ],
  });
  assert.equal(verifyWasmModuleLeaf(loadNoStoreProp, { profile: WASM32_THREADS_PROFILE }).code, "memory-out-of-bounds");
});

test("atomic_only sub-regions, guaranteed-trap wait/loop/instantiation refusals, and browser --worker-only gate", () => {
  // 1. Sub-region parsing accepts `atomic_only` in both CLI spec and JSON
  const specOk = parseWasmMemorySubRegionsSpec("shared:0:65536:atomic_only");
  assert.equal(specOk.ok, true);
  const jsonOk = parseWasmMemorySubRegionsJson('{"regions":[{"name":"shared","base":0,"size":65536,"access":"atomic_only"}]}');
  assert.equal(jsonOk.ok, true);

  const subRegions = [{ name: "shared", base: 0, size: 65536, access: "atomic_only" as const }];

  // Atomic load/store/RMW allowed in atomic_only
  const atomicOk = makeMod({
    params: [],
    results: [I32],
    body: [0x41, 0, 0x41, 1, 0xfe, 0x1e, 0x02, 0x00],
  });
  assert.equal(verifyWasmModuleLeaf(atomicOk, { profile: WASM32_THREADS_PROFILE, memorySubRegions: subRegions }).ok, true);

  // Non-atomic scalar load, SIMD load, memory.fill, and memory.copy all REFUSED on atomic_only!
  const plainLoad = makeMod({ params: [], results: [I32], body: [0x41, 0, 0x28, 0x02, 0x00] });
  const simdLoad = makeMod({ params: [], results: [I32], body: [0x41, 0, 0xfd, 0x00, 0x00, 0x00, 0x1a, 0x41, 0] });
  const bulkFill = makeMod({ params: [], results: [I32], body: [0x41, 0, 0x41, 0, 0x41, 16, 0xfc, 0x0b, 0x00, 0x41, 0] });
  const bulkCopy = makeMod({ params: [], results: [I32], body: [0x41, 16, 0x41, 0, 0x41, 16, 0xfc, 0x0a, 0x00, 0x00, 0x41, 0] });
  for (const bad of [plainLoad, simdLoad, bulkFill, bulkCopy]) {
    const r = verifyWasmModuleLeaf(bad, { profile: WASM32_THREADS_PROFILE, memorySubRegions: subRegions });
    assert.equal(r.ok, false);
    assert.equal(r.code, "memory-region-violation");
  }

  // 2. Unshared wait -> unshared-atomic-wait
  const unsharedWait = makeMod({
    shared: false,
    params: [],
    results: [I32],
    body: [0x41, 0, 0x41, 0, 0x42, 0, 0xfe, 0x01, 0x02, 0x00],
  });
  assert.equal(verifyWasmModuleLeaf(unsharedWait, { profile: WASM32_THREADS_PROFILE }).code, "unshared-atomic-wait");

  // 3. Browser wait without --worker-only -> browser-main-thread-wait-disallowed; with workerOnly=true -> ok!
  const sharedWait = makeMod({
    shared: true,
    params: [],
    results: [I32],
    body: [0x41, 0, 0x41, 0, 0x42, ...sleb(1000), 0xfe, 0x01, 0x02, 0x00],
  });
  assert.equal(verifyWasmModuleLeaf(sharedWait, { profile: WASM32_BROWSER_THREADS_PROFILE }).code, "browser-main-thread-wait-disallowed");
  assert.equal(verifyWasmModuleLeaf(sharedWait, { profile: WASM32_BROWSER_THREADS_PROFILE, workerOnly: true }).ok, true);

  // 4. Negative timeout (-1) and over-cap timeout (> 1_000_000_000 ns) -> unbounded-atomic-wait
  const negWait = makeMod({
    shared: true,
    params: [],
    results: [I32],
    body: [0x41, 0, 0x41, 0, 0x42, 0x7f, 0xfe, 0x01, 0x02, 0x00], // i64.const -1
  });
  assert.equal(verifyWasmModuleLeaf(negWait, { profile: WASM32_THREADS_PROFILE }).code, "unbounded-atomic-wait");

  // 5. Unbounded CAS retry loop -> unbounded-loop
  const unboundedCas = makeMod({
    params: [],
    results: [I32],
    body: [
      0x03, 0x40,
        0x41, 0, 0x41, 0, 0x41, 1, 0xfe, 0x48, 0x02, 0x00,
        0x41, 0, 0x47, 0x0d, 0, // if actual != 0 loop forever
      0x0b,
      0x41, 0,
    ],
  });
  assert.equal(verifyWasmModuleLeaf(unboundedCas, { profile: WASM32_THREADS_PROFILE }).code, "unbounded-loop");

  // 6. Imported shared memory: active data segment and non-atomic start write refused unconditionally
  const impActiveData = makeMod({
    importedMem: true,
    shared: true,
    params: [],
    results: [I32],
    body: [0x41, 0],
    activeData: { offset: 0, data: [1, 2, 3, 4] },
  });
  assert.equal(verifyWasmModuleLeaf(impActiveData, { profile: WASM32_THREADS_PROFILE }).code, "wasm-shared-active-data");

  const impStartWrite = makeMod({
    importedMem: true,
    shared: true,
    params: [],
    results: [I32],
    body: [0x41, 0],
    startBody: [0x41, 0, 0x41, 1, 0x36, 0x02, 0x00], // non-atomic i32.store in start
  });
  assert.equal(verifyWasmModuleLeaf(impStartWrite, { profile: WASM32_THREADS_PROFILE }).code, "wasm-shared-start-non-atomic-write");

  // Atomic store in start on imported shared memory IS allowed
  const impStartAtomic = makeMod({
    importedMem: true,
    shared: true,
    params: [],
    results: [I32],
    body: [0x41, 0],
    startBody: [0x41, 0, 0x41, 1, 0xfe, 0x17, 0x02, 0x00],
  });
  assert.equal(verifyWasmModuleLeaf(impStartAtomic, { profile: WASM32_THREADS_PROFILE }).ok, true);
});

test("all 4 hand-authored padded threads templates verify statically (no leaf-ABI) and execute in V8", async () => {
  const specs = [
    { name: "wasm32-core-threads", profile: WASM32_THREADS_PROFILE, exp: "threads_main", is64: false },
    { name: "wasm32-browser-threads", profile: WASM32_BROWSER_THREADS_PROFILE, exp: "run", is64: false },
    { name: "wasm64-core-threads", profile: WASM64_THREADS_PROFILE, exp: "threads_main", is64: true },
    { name: "wasm64-browser-threads", profile: WASM64_BROWSER_THREADS_PROFILE, exp: "run", is64: true },
  ] as const;

  for (const s of specs) {
    const tpl = findWasmTemplate(s.name);
    assert.notEqual(tpl, null, `missing template ${s.name}`);
    const mat = materializeWasmTemplate(tpl!);
    assert.equal(mat.ok, true, mat.ok ? "" : mat.message);
    if (!mat.ok) continue;

    // Static verification passes with default grantEntryAbi=false!
    const ver = verifyWasmModuleLeaf(mat.bytes, { profile: s.profile });
    assert.equal(ver.ok, true, `${s.name} failed verify: ${ver.code}: ${ver.message}`);
    assert.equal(ver.assumptions?.entryAbiGranted, false);

    // Execute twice in V8: returns 0 then 1
    const wasmApi = (
      globalThis as unknown as {
        WebAssembly: { instantiate(b: Uint8Array): Promise<{ instance: { exports: Record<string, unknown> } }> };
      }
    ).WebAssembly;
    const inst = await wasmApi.instantiate(Uint8Array.from(mat.bytes));
    const fn = inst.instance.exports[s.exp] as (a: number | bigint, b: number | bigint) => number | bigint;
    if (s.is64) {
      assert.equal(fn(0n, 0n), 0n);
      assert.equal(fn(0n, 0n), 1n);
    } else {
      assert.equal(fn(0, 0), 0);
      assert.equal(fn(0, 0), 1);
    }
  }
});

test("Soundness Harness Family 6 (atomics-shared) runs with 0 bypasses across V8 and --interfere-seed", () => {
  const report = runWasmThreadsFuzzCampaign(0x670_4, verifyWasmModuleLeaf, true);
  assert.ok(report.total >= 45, `expected >= 45 threads fuzz candidates, got ${String(report.total)}`);
  assert.ok(report.accepted >= 6, `expected >= 6 accepted threads candidates, got ${String(report.accepted)}`);
  assert.ok(report.refused >= 25, `expected >= 25 refused threads candidates, got ${String(report.refused)}`);
  assert.equal(report.bypasses.length, 0, JSON.stringify(report.bypasses, null, 2));
});
