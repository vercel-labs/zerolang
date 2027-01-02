/**
 * Positive and negative verification tests for lifted WebAssembly caps and
 * Memory64 (`wasm64`) > 4 GiB + exact `(lo32, hi32)` constant/bound tracking:
 *   - Slot caps (4 KiB leaf, 64 KiB SIMD/module, 128 KiB `--max-func-bytes`)
 *   - Local caps (256 leaf, 1024 non-leaf & SMT prover)
 *   - Unified 1024 control-nesting depth, 256/1024 operand stack depth, 64/256 call depth
 *   - Work budget (`4,000,000` matching `WASM_MAX_VALIDATION_WORK`) and metadata caps
 *   - Memory64 > 4 GiB (up to 16 GiB = 262,144 pages matching V8/SpiderMonkey),
 *     64-bit `memarg` offsets, active data segments, shared threads ownership,
 *     SMT prover > 4 GiB, and exact `(lo32, hi32)` constants > 2^53 - 1 (zero BigInt).
 */
import assert from "node:assert/strict";
import { test } from "node:test";

import { parseAndValidateSpec } from "../src/experimental/prove/schema.ts";
import { emitWasm32ProofVcs, emitWasm64ProofVcs } from "../src/experimental/prove/smt-wasm32.ts";
import {
  WASM32_BROWSER_PROFILE,
  WASM32_LEAF_PROFILE,
  WASM32_SIMD_PROFILE,
  WASM64_BROWSER_MAX_MEMORY_PAGES,
  WASM64_BROWSER_PROFILE,
  WASM64_BROWSER_THREADS_PROFILE,
  WASM64_LEAF_PROFILE,
  WASM64_SAFE_MAX_PAGES,
  WASM64_SIMD_PROFILE,
  WASM_CORE_LEAF_MAX_BYTES,
  WASM_CORE_SIMD_MAX_BYTES,
  WASM_HARD_MAX_SLOT_BYTES,
  WASM_MODULE_SLOT_MAX_BYTES,
  decodeWasmModule,
  safeU64Pages,
  validateWasmMemoryLimits,
  validateWasmModuleBytes,
  verifyWasmLeaf,
  verifyWasmModuleLeaf,
} from "../src/wasm/index.ts";
import { verifyWasmThreadsOwnership } from "../src/wasm/ownership.ts";
import {
  MAX_LOCAL_SNAPSHOT_SLOTS,
  MAX_MODULE_VERIFY_WORK,
  MAX_WASM_ALLOWED_IMPORTS,
  MAX_WASM_STRUCT_FIELDS,
  MAX_WASM_STRUCT_PARAMS,
  MAX_WASM_STRUCT_TYPES,
  MAX_WASM_SUB_REGIONS,
  validateSubRegionsStructure,
  type WasmMemorySubRegion,
} from "../src/wasm/verify-leaf.ts";
import { runCli } from "./harness.ts";

const I32 = 0x7f;
const I64 = 0x7e;

const wasmApi = (globalThis as unknown as { WebAssembly: { validate(b: Uint8Array): boolean } }).WebAssembly;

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

function uleb64(lo: number, hi: number): number[] {
  const out: number[] = [];
  let l = lo >>> 0;
  let h = hi >>> 0;
  for (;;) {
    let b = l & 0x7f;
    l = ((l >>> 7) | ((h & 0x7f) << 25)) >>> 0;
    h = h >>> 7;
    if (l !== 0 || h !== 0) b |= 0x80;
    out.push(b);
    if (l === 0 && h === 0) break;
  }
  return out;
}

function sleb64(lo: number, hi: number): number[] {
  const out: number[] = [];
  let l = lo >>> 0;
  let h = hi | 0;
  for (;;) {
    let b = l & 0x7f;
    const signBit = (b & 0x40) !== 0;
    l = ((l >>> 7) | ((h & 0x7f) << 25)) >>> 0;
    h = h >> 7;
    const done = (h === 0 && l === 0 && !signBit) || (h === -1 && l === 0xffffffff && signBit);
    if (!done) b |= 0x80;
    out.push(b);
    if (done) break;
  }
  return out;
}

function sec(id: number, payload: readonly number[]): number[] {
  return [id, ...uleb(payload.length), ...payload];
}

function strBytes(s: string): number[] {
  const b = [...Buffer.from(s, "utf8")];
  return [...uleb(b.length), ...b];
}

function funcType(params: readonly number[], results: readonly number[]): number[] {
  return [0x60, ...uleb(params.length), ...params, ...uleb(results.length), ...results];
}

function codeBody(locals: readonly (readonly [number, number])[], insns: readonly number[]): number[] {
  const body: number[] = [...uleb(locals.length)];
  for (const [count, valType] of locals) {
    body.push(...uleb(count), valType);
  }
  body.push(...insns, 0x0b);
  return [...uleb(body.length), ...body];
}

function wasm(...sections: readonly (readonly number[])[]): number[] {
  const out: number[] = [0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00];
  for (const s of sections) out.push(...s);
  return out;
}

function buildWasm64Module(opts: {
  minPagesLo: number;
  minPagesHi?: number;
  maxPagesLo: number;
  maxPagesHi?: number;
  shared?: boolean;
  params?: readonly number[];
  results?: readonly number[];
  locals?: readonly (readonly [number, number])[];
  insns: readonly number[];
  activeData?: readonly { offLo: number; offHi: number; bytes: readonly number[] }[];
}): number[] {
  const params = opts.params ?? [];
  const results = opts.results ?? [I64];
  const flags = opts.shared === true ? 0x07 : 0x05;
  const sections: number[][] = [
    sec(1, [1, ...funcType(params, results)]),
    sec(3, [1, 0]),
    sec(5, [
      1,
      flags,
      ...uleb64(opts.minPagesLo, opts.minPagesHi ?? 0),
      ...uleb64(opts.maxPagesLo, opts.maxPagesHi ?? 0),
    ]),
    sec(7, [2, ...strBytes("memory"), 0x02, 0, ...strBytes("f"), 0x00, 0]),
    sec(10, [1, ...codeBody(opts.locals ?? [], opts.insns)]),
  ];
  if (opts.activeData !== undefined && opts.activeData.length > 0) {
    const payload: number[] = [...uleb(opts.activeData.length)];
    for (const seg of opts.activeData) {
      payload.push(
        0x00,
        0x42,
        ...sleb64(seg.offLo, seg.offHi),
        0x0b,
        ...uleb(seg.bytes.length),
        ...seg.bytes,
      );
    }
    sections.push(sec(11, payload));
  }
  return wasm(...sections);
}

test("lifted Wasm slot, local, depth, work, and metadata cap constants match profile contract", () => {
  assert.equal(WASM_CORE_LEAF_MAX_BYTES, 4096);
  assert.equal(WASM_CORE_SIMD_MAX_BYTES, 65536);
  assert.equal(WASM_MODULE_SLOT_MAX_BYTES, 65536);
  assert.equal(WASM_HARD_MAX_SLOT_BYTES, 131072);
  assert.equal(WASM64_BROWSER_MAX_MEMORY_PAGES, 262144);
  assert.equal(MAX_MODULE_VERIFY_WORK, 4_000_000);
  assert.equal(MAX_WASM_SUB_REGIONS, 1024);
  assert.equal(MAX_WASM_STRUCT_TYPES, 256);
  assert.equal(MAX_WASM_STRUCT_FIELDS, 256);
  assert.equal(MAX_WASM_STRUCT_PARAMS, 256);
  assert.equal(MAX_WASM_ALLOWED_IMPORTS, 1024);

  assert.equal(WASM32_LEAF_PROFILE.maxLocals, 256);
  assert.equal(WASM32_LEAF_PROFILE.maxStackDepth, 256);
  assert.equal(WASM32_LEAF_PROFILE.maxCallDepth, 64);
  assert.equal(WASM64_LEAF_PROFILE.maxLocals, 256);
  assert.equal(WASM64_LEAF_PROFILE.maxStackDepth, 256);
  assert.equal(WASM64_LEAF_PROFILE.maxCallDepth, 64);

  for (const p of [WASM32_SIMD_PROFILE, WASM32_BROWSER_PROFILE, WASM64_SIMD_PROFILE, WASM64_BROWSER_PROFILE, WASM64_BROWSER_THREADS_PROFILE]) {
    assert.equal(p.maxSlotBytes, 65536, p.id);
    assert.equal(p.maxLocals, 1024, p.id);
    assert.equal(p.maxStackDepth, 1024, p.id);
    assert.equal(p.maxCallDepth, 256, p.id);
  }
});

test("slot caps accept 1 KiB leaves and 16 KiB SIMD/module functions and fail closed past 4 KiB / 64 KiB", () => {
  // Positive: 1,000-byte leaf body on wasm32 & wasm64 leaf profiles (previously > 256 B refused).
  const leaf1k = [0x00, ...new Array<number>(996).fill(0x01), 0x41, 0x00, 0x0f];
  assert.equal(verifyWasmLeaf(leaf1k, { profile: WASM32_LEAF_PROFILE }).ok, true);
  const leaf1k64 = [0x00, ...new Array<number>(996).fill(0x01), 0x42, 0x00, 0x0f];
  assert.equal(verifyWasmLeaf(leaf1k64, { profile: WASM64_LEAF_PROFILE }).ok, true);

  // Negative: 4,097-byte leaf body fails closed on leaf profiles.
  const leaf4097 = [0x00, ...new Array<number>(4093).fill(0x01), 0x41, 0x00, 0x0f];
  assert.equal(verifyWasmLeaf(leaf4097, { profile: WASM32_LEAF_PROFILE }).code, "capacity-overflow");
  const leaf4097_64 = [0x00, ...new Array<number>(4093).fill(0x01), 0x42, 0x00, 0x0f];
  assert.equal(verifyWasmLeaf(leaf4097_64, { profile: WASM64_LEAF_PROFILE }).code, "capacity-overflow");

  // Positive: 16 KiB function body on SIMD / browser profiles (previously > 8 KiB refused).
  const simd16k = [0x00, ...new Array<number>(16380).fill(0x01), 0x41, 0x00, 0x0f];
  assert.equal(verifyWasmLeaf(simd16k, { profile: WASM32_SIMD_PROFILE }).ok, true);
  const simd16k64 = [0x00, ...new Array<number>(16380).fill(0x01), 0x42, 0x00, 0x0f];
  assert.equal(verifyWasmLeaf(simd16k64, { profile: WASM64_BROWSER_PROFILE }).ok, true);

  // Negative: 65,537-byte function body fails closed on SIMD / browser profiles.
  const over64k = [0x00, ...new Array<number>(65534).fill(0x01), 0x41, 0x00, 0x0f];
  assert.equal(verifyWasmLeaf(over64k, { profile: WASM32_SIMD_PROFILE }).code, "capacity-overflow");

  // CLI --max-func-bytes accepts up to 131072 (128 KiB WebAssembly JS API cap) and refuses 131073.
  const okCli = runCli(["verify-wasm-leaf", "--hex", "00 41 00 0f", "--max-func-bytes", "131072"]);
  assert.equal(okCli.status, 0, okCli.stderr);
  const badCli = runCli(["verify-wasm-leaf", "--hex", "00 41 00 0f", "--max-func-bytes", "131073"]);
  assert.equal(badCli.status, 2);
});

test("local, stack-depth, control-depth, call-depth, loop-back-edge, and subregion caps lift cleanly and fail closed at ceiling", () => {
  // 1. Locals: 200 locals pass on leaf (256 cap); 257 fail closed. 512 pass on SIMD (1024 cap); 1025 fail closed.
  const locMod = (count: number) =>
    wasm(
      sec(1, [1, ...funcType([], [I32])]),
      sec(3, [1, 0]),
      sec(5, [1, 0x01, 1, 1]),
      sec(7, [1, ...strBytes("f"), 0x00, 0]),
      sec(10, [1, ...codeBody([[count, I32]], [0x41, 0x00])]),
    );
  assert.equal(verifyWasmModuleLeaf(locMod(200), { profile: WASM32_LEAF_PROFILE }).ok, true);
  assert.equal(validateWasmModuleBytes(locMod(257), { profile: WASM32_LEAF_PROFILE }).code, "wasm-locals-limit");
  assert.equal(verifyWasmModuleLeaf(locMod(257), { profile: WASM32_LEAF_PROFILE }).code, "capacity-overflow");
  assert.equal(verifyWasmLeaf([0x01, ...uleb(257), I32, 0x41, 0x00, 0x0f], { profile: WASM32_LEAF_PROFILE }).code, "wasm-locals-limit");
  assert.equal(verifyWasmModuleLeaf(locMod(512), { profile: WASM32_SIMD_PROFILE }).ok, true);
  assert.equal(validateWasmModuleBytes(locMod(1025), { profile: WASM32_SIMD_PROFILE }).code, "wasm-locals-limit");
  assert.equal(verifyWasmModuleLeaf(locMod(1025), { profile: WASM32_SIMD_PROFILE }).code, "capacity-overflow");
  assert.equal(verifyWasmLeaf([0x01, ...uleb(1025), I32, 0x41, 0x00, 0x0f], { profile: WASM32_SIMD_PROFILE }).code, "wasm-locals-limit");

  // SMT prover accepts 512 locals and refuses 1025 locals with prove-local-limit.
  const locMod1 = (count: number) =>
    wasm(
      sec(1, [1, ...funcType([I32], [I32])]),
      sec(3, [1, 0]),
      sec(5, [1, 0x01, 1, 1]),
      sec(7, [1, ...strBytes("f"), 0x00, 0]),
      sec(10, [1, ...codeBody([[count, I32]], [0x20, 0x00])]),
    );
  const specParsed = parseAndValidateSpec(
    JSON.stringify({
      schema: "zerolang-spec-v1",
      params: [{ name: "x", kind: "int", sort: "u32" }],
      returns: [{ name: "r", sort: "u32" }],
      requires: [],
      ensures: [{ op: "eq", a: { op: "result", name: "r" }, b: { op: "param", name: "x" } }],
    }),
    null,
  );
  assert.equal(specParsed.ok, true, specParsed.ok ? "" : specParsed.message);
  if (specParsed.ok) {
    const ok512 = emitWasm32ProofVcs(locMod1(512), "f", specParsed.spec, null);
    assert.equal(ok512.ok, true, ok512.ok ? "" : ok512.message);
    const overProveLocals = emitWasm32ProofVcs(locMod1(1025), "f", specParsed.spec, null);
    assert.equal(overProveLocals.ok, false);
    if (!overProveLocals.ok) assert.equal(overProveLocals.code, "prove-local-limit");
  }

  // 2. Unified 1024 control-nesting depth: 300 nested blocks pass validator & verifier; 1025 fail closed.
  const buildNestedBlocksMod = (depth: number) => {
    const insns: number[] = [];
    for (let i = 0; i < depth; i++) insns.push(0x02, 0x40);
    for (let i = 0; i < depth; i++) insns.push(0x0b);
    insns.push(0x41, 0x00);
    return wasm(
      sec(1, [1, ...funcType([], [I32])]),
      sec(3, [1, 0]),
      sec(5, [1, 0x01, 1, 1]),
      sec(7, [1, ...strBytes("f"), 0x00, 0]),
      sec(10, [1, ...codeBody([], insns)]),
    );
  };
  const blocks300 = buildNestedBlocksMod(300);
  assert.equal(validateWasmModuleBytes(blocks300, { profile: WASM32_LEAF_PROFILE }).ok, true);
  assert.equal(verifyWasmModuleLeaf(blocks300, { profile: WASM32_LEAF_PROFILE }).ok, true);
  const blocks1025 = buildNestedBlocksMod(1025);
  assert.equal(validateWasmModuleBytes(blocks1025, { profile: WASM32_SIMD_PROFILE }).code, "wasm-control-depth");
  assert.equal(verifyWasmModuleLeaf(blocks1025, { profile: WASM32_SIMD_PROFILE }).code, "wasm-control-depth");

  // 3. Operand stack depth: 400 passes on SIMD (cap 1024), 1025 fails closed; 257 fails on leaf (cap 256).
  const buildStackLeaf = (depth: number): number[] => {
    const out: number[] = [0x00];
    for (let i = 0; i < depth; i++) out.push(0x41, 0x00);
    for (let i = 0; i < depth - 1; i++) out.push(0x1a);
    out.push(0x0f);
    return out;
  };
  assert.equal(verifyWasmLeaf(buildStackLeaf(400), { profile: WASM32_SIMD_PROFILE }).ok, true);
  assert.equal(verifyWasmLeaf(buildStackLeaf(1025), { profile: WASM32_SIMD_PROFILE }).code, "wasm-stack-depth-limit");
  assert.equal(verifyWasmLeaf(buildStackLeaf(257), { profile: WASM32_LEAF_PROFILE }).code, "wasm-stack-depth-limit");

  // 4. Static call depth: 32 passes on leaf (cap 64), 65 fails; 120 passes on SIMD (cap 256), 257 fails.
  const makeCallChain = (n: number) => {
    const callees = [];
    for (let i = 1; i <= n; i++) {
      callees.push({
        index: i,
        params: ["i32", "i32"] as const,
        results: ["i32"] as const,
        calls: i < n ? [i + 1] : [],
        pure: true,
      });
    }
    return callees;
  };
  const call1Leaf = [0x00, 0x20, 0x00, 0x20, 0x01, 0x10, 0x01, 0x0f];
  assert.equal(verifyWasmLeaf(call1Leaf, { profile: WASM32_LEAF_PROFILE, callContext: { selfIndex: 0, callees: makeCallChain(32) } }).ok, true);
  assert.equal(verifyWasmLeaf(call1Leaf, { profile: WASM32_LEAF_PROFILE, callContext: { selfIndex: 0, callees: makeCallChain(65) } }).code, "call-depth-exceeded");
  assert.equal(verifyWasmLeaf(call1Leaf, { profile: WASM32_SIMD_PROFILE, callContext: { selfIndex: 0, callees: makeCallChain(120) } }).ok, true);
  assert.equal(verifyWasmLeaf(call1Leaf, { profile: WASM32_SIMD_PROFILE, callContext: { selfIndex: 0, callees: makeCallChain(257) } }).code, "call-depth-exceeded");

  // 5. Loop back-edges: 300 bounded back-edges pass (cap 1024); 1025 fail closed.
  const buildBackEdgesLeaf = (nEdges: number): number[] => {
    const out: number[] = [
      0x01, 0x01, I32, // local 2 = i
      0x03, 0x40, // loop
      0x20, 0x02, 0x41, 0x01, 0x6a, 0x21, 0x02, // i = i + 1
    ];
    for (let k = 0; k < nEdges; k++) {
      out.push(0x20, 0x02, 0x41, 0x10, 0x49, 0x0d, 0x00); // br_if 0 (i <u 16)
    }
    out.push(0x0b, 0x20, 0x02, 0x0f);
    return out;
  };
  assert.equal(verifyWasmLeaf(buildBackEdgesLeaf(300), { profile: WASM32_SIMD_PROFILE }).ok, true);
  assert.equal(verifyWasmLeaf(buildBackEdgesLeaf(1025), { profile: WASM32_SIMD_PROFILE }).code, "wasm-verify-budget");

  // 6. Sub-region metadata cap: 512 disjoint sub-regions pass (cap 1024); 1025 fail closed.
  const makeRegions = (n: number): WasmMemorySubRegion[] => {
    const regs: WasmMemorySubRegion[] = [];
    for (let i = 0; i < n; i++) {
      regs.push({ name: `r${String(i)}`, base: i * 16, size: 16, access: "read" });
    }
    return regs;
  };
  assert.equal(validateSubRegionsStructure(makeRegions(512), false).ok, true);
  assert.equal(validateSubRegionsStructure(makeRegions(1025), false).ok, false);
});

test("wasm64 > 4 GiB verifies up to 16 GiB (V8/SpiderMonkey ceiling) with 64-bit offsets, active data, ownership, and SMT", () => {
  // 5 GiB = 81,920 pages = 0x1_4000_0000 bytes; 16 GiB = 262,144 pages = 0x4_0000_0000 bytes.
  const PAGES_5GIB = 81920;
  const PAGES_16GIB = 262144;

  // Positive 1: 5 GiB module with static memarg offset = 0x1_0000_0000 (4 GiB, offsetHi=1) and active data at 4 GiB.
  const loadAbove4G = buildWasm64Module({
    minPagesLo: PAGES_5GIB,
    maxPagesLo: PAGES_16GIB,
    insns: [
      0x42, 0x00, // i64.const 0
      0x29, 0x03, ...uleb64(0, 1), // i64.load align=3 offset=0x1_0000_0000
    ],
    activeData: [{ offLo: 0, offHi: 1, bytes: [1, 2, 3, 4, 5, 6, 7, 8] }],
  });
  assert.equal(wasmApi.validate(Uint8Array.from(loadAbove4G)), true, "V8 must validate 5..16 GiB memory64 module");
  assert.equal(validateWasmModuleBytes(loadAbove4G, { profile: WASM64_BROWSER_PROFILE }).ok, true);
  const vAbove4G = verifyWasmModuleLeaf(loadAbove4G, { profile: WASM64_BROWSER_PROFILE });
  assert.equal(vAbove4G.ok, true, vAbove4G.message);
  assert.equal(vAbove4G.facts?.memoryBytes, PAGES_5GIB * 65536);

  // Positive 2: exact 16 GiB (262,144 pages) boundary accepted by V8, validator, and verifier.
  const at16G = buildWasm64Module({
    minPagesLo: PAGES_16GIB,
    maxPagesLo: PAGES_16GIB,
    insns: [
      0x42, ...sleb64(0xfffffff8, 3), // i64.const 0x3_ffff_fff8 (last 8 bytes of 16 GiB)
      0x29, 0x03, 0x00, // i64.load align=3 offset=0
    ],
  });
  assert.equal(wasmApi.validate(Uint8Array.from(at16G)), true);
  assert.equal(verifyWasmModuleLeaf(at16G, { profile: WASM64_BROWSER_PROFILE }).ok, true);

  // Positive 3: wasm64-browser-threads 5 GiB shared memory with atomic load at offset 0x1_0000_0008 + ownership proof!
  const sharedAbove4G = buildWasm64Module({
    minPagesLo: PAGES_5GIB,
    maxPagesLo: PAGES_5GIB,
    shared: true,
    params: [I64],
    results: [I64],
    insns: [
      0x42, 0x00, // i64.const 0
      0xfe, 0x11, 0x03, ...uleb64(8, 1), // i64.atomic.load align=3 offset=0x1_0000_0008 (8-byte aligned)
    ],
  });
  assert.equal(wasmApi.validate(Uint8Array.from(sharedAbove4G)), true);
  const vShared = verifyWasmModuleLeaf(sharedAbove4G, { profile: WASM64_BROWSER_THREADS_PROFILE });
  assert.equal(vShared.ok, true, vShared.message);
  const decShared = decodeWasmModule(sharedAbove4G, { simd: true, memory64: true, threads: true });
  assert.equal(decShared.ok, true);
  if (decShared.ok) {
    const ownOk = verifyWasmThreadsOwnership(
      decShared.module,
      {
        tidParam: 0,
        maxThreads: 4,
        regions: [{ name: "high_atomics", kind: "atomic_only", base: 4294967296, size: 65536 }],
      },
      WASM64_BROWSER_THREADS_PROFILE,
    );
    assert.equal(ownOk.ok, true, ownOk.ok ? "" : ownOk.message);
  }

  // Positive 4: SMT prover lowers 5 GiB wasm64 module cleanly without 4 GiB rejection.
  const loadAbove4GProve = buildWasm64Module({
    minPagesLo: PAGES_5GIB,
    maxPagesLo: PAGES_16GIB,
    params: [I64],
    results: [I64],
    insns: [
      0x42, 0x00, // i64.const 0
      0x29, 0x03, ...uleb64(0, 1), // i64.load align=3 offset=0x1_0000_0000
    ],
  });
  const proveSpec = parseAndValidateSpec(
    JSON.stringify({
      schema: "zerolang-spec-v1",
      params: [{ name: "x", kind: "int", sort: "u64" }],
      returns: [{ name: "r", sort: "u64" }],
      requires: [],
      ensures: [{ op: "eq", a: { op: "result", name: "r" }, b: { op: "result", name: "r" } }],
    }),
    null,
  );
  assert.equal(proveSpec.ok, true, proveSpec.ok ? "" : proveSpec.message);
  if (proveSpec.ok) {
    const vc5G = emitWasm64ProofVcs(loadAbove4GProve, "f", proveSpec.spec, null);
    assert.equal(vc5G.ok, true, vc5G.ok ? "" : vc5G.message);

    // Negative: SMT prover still fails closed above W3C Memory64 2^48-page architectural limit.
    const overArchMod = buildWasm64Module({
      minPagesLo: 1,
      minPagesHi: 0x10000, // 2^48 + 1 > W3C Memory64 2^48-page architectural limit
      maxPagesLo: 1,
      maxPagesHi: 0x10000,
      params: [I64],
      results: [I64],
      insns: [0x20, 0x00],
    });
    const vcOverArch = emitWasm64ProofVcs(overArchMod, "f", proveSpec.spec, null);
    assert.equal(vcOverArch.ok, false);
    if (!vcOverArch.ok) assert.equal(vcOverArch.code, "prove-invalid-module");
  }

  // Negative 1: > 16 GiB (262,145 pages) fails closed on wasm64-browser (and V8).
  const over16G = buildWasm64Module({
    minPagesLo: 1,
    maxPagesLo: PAGES_16GIB + 1,
    insns: [0x42, 0x00],
  });
  assert.equal(wasmApi.validate(Uint8Array.from(over16G)), false);
  assert.equal(validateWasmModuleBytes(over16G, { profile: WASM64_BROWSER_PROFILE }).code, "memory-limit-exceeded");
  assert.equal(verifyWasmModuleLeaf(over16G, { profile: WASM64_BROWSER_PROFILE }).code, "memory-limit-exceeded");
  assert.equal(
    validateWasmMemoryLimits({ min: 1, max: PAGES_16GIB + 1, minHi: 0, maxHi: 0, memory64: true }, WASM64_BROWSER_PROFILE).ok,
    false,
  );
  assert.equal(safeU64Pages(0, 0x20), null);
  assert.equal(safeU64Pages(0xffffffff, 0x1f), WASM64_SAFE_MAX_PAGES);

  // Negative 2: OOB static memarg offset at exact 5 GiB boundary (`0x1_4000_0000`) fails closed.
  const oobAt5G = buildWasm64Module({
    minPagesLo: PAGES_5GIB,
    maxPagesLo: PAGES_5GIB,
    insns: [0x42, 0x00, 0x29, 0x03, ...uleb64(0x40000000, 1)],
  });
  assert.equal(verifyWasmModuleLeaf(oobAt5G, { profile: WASM64_BROWSER_PROFILE }).code, "memory-out-of-bounds");

  // Negative 3: static memarg offset with `offsetHi = 0x00200000` (2^53 > safe-u64) fails closed with memory-wrap-unsafe.
  const wrapOff = buildWasm64Module({
    minPagesLo: PAGES_5GIB,
    maxPagesLo: PAGES_5GIB,
    insns: [0x42, 0x00, 0x29, 0x03, ...uleb64(0, 0x00200000)],
  });
  assert.equal(verifyWasmModuleLeaf(wrapOff, { profile: WASM64_BROWSER_PROFILE }).code, "memory-wrap-unsafe");

  // Negative 4: active data segment past 5 GiB fails closed with memory-out-of-bounds.
  const badData5G = buildWasm64Module({
    minPagesLo: PAGES_5GIB,
    maxPagesLo: PAGES_5GIB,
    insns: [0x42, 0x00],
    activeData: [{ offLo: 0x40000000, offHi: 1, bytes: [0xaa] }],
  });
  assert.equal(verifyWasmModuleLeaf(badData5G, { profile: WASM64_BROWSER_PROFILE }).code, "memory-out-of-bounds");

  // Negative 5: unaligned atomic load at 0x1_0000_0004 (offsetHi=1, mod 8 == 4) fails closed with unaligned-atomic-access.
  const unalignedShared = buildWasm64Module({
    minPagesLo: PAGES_5GIB,
    maxPagesLo: PAGES_5GIB,
    shared: true,
    insns: [0x42, 0x00, 0xfe, 0x11, 0x03, ...uleb64(4, 1)],
  });
  assert.equal(verifyWasmModuleLeaf(unalignedShared, { profile: WASM64_BROWSER_THREADS_PROFILE }).code, "unaligned-atomic-access");
});

test("exact (lo32, hi32) 64-bit constant arithmetic tracks constants > 2^53 - 1 and fails closed on direct high-bit dereference", () => {
  const PAGES_5GIB = 81920;

  // Positive 1: `((0x8000_0000_0000_0000 + 0x1_0000_0008) & 0x0000_0003_ffff_ffff)` == `0x1_0000_0008` (4 GiB + 8, in-bounds of 5 GiB).
  const maskedHiConst = buildWasm64Module({
    minPagesLo: PAGES_5GIB,
    maxPagesLo: PAGES_5GIB,
    insns: [
      0x42, ...sleb64(0x00000000, 0x80000000 | 0), // 0x8000_0000_0000_0000 (> 2^53 - 1!)
      0x42, ...sleb64(0x00000008, 0x00000001),     // 0x0000_0001_0000_0008
      0x7c,                                        // i64.add -> 0x8000_0001_0000_0008
      0x42, ...sleb64(0xffffffff, 0x00000003),     // 0x0000_0003_ffff_ffff
      0x83,                                        // i64.and -> 0x0000_0001_0000_0008
      0x29, 0x03, 0x00,                            // i64.load align=3 offset=0
    ],
  });
  assert.equal(wasmApi.validate(Uint8Array.from(maskedHiConst)), true);
  assert.equal(verifyWasmModuleLeaf(maskedHiConst, { profile: WASM64_BROWSER_PROFILE }).ok, true);

  // Positive 2: `(0x8000_0000_0000_0010 - 0x8000_0000_0000_0000)` == `0x10` (in-bounds).
  const subHiConst = buildWasm64Module({
    minPagesLo: 1,
    maxPagesLo: 1,
    insns: [
      0x42, ...sleb64(0x00000010, 0x80000000 | 0),
      0x42, ...sleb64(0x00000000, 0x80000000 | 0),
      0x7d, // i64.sub -> 0x10
      0x29, 0x03, 0x00,
    ],
  });
  assert.equal(verifyWasmModuleLeaf(subHiConst, { profile: WASM64_BROWSER_PROFILE }).ok, true);

  // Positive 3: `((1i64 << 60) >>> 52)` == `0x100` (in-bounds).
  const shiftHiConst = buildWasm64Module({
    minPagesLo: 1,
    maxPagesLo: 1,
    insns: [
      0x42, 0x01,
      0x42, 60,
      0x86, // i64.shl -> 0x1000_0000_0000_0000 (> 2^53 - 1!)
      0x42, 52,
      0x88, // i64.shr_u -> 0x100
      0x29, 0x03, 0x00,
    ],
  });
  assert.equal(verifyWasmModuleLeaf(shiftHiConst, { profile: WASM64_BROWSER_PROFILE }).ok, true);

  // Positive 4: `((param0 & 0xfff) & -8i64)` preserves bounded range AND 8-byte alignment for atomic load.
  const alignMaskAtomic = buildWasm64Module({
    minPagesLo: 1,
    maxPagesLo: 1,
    shared: true,
    params: [I64],
    results: [I64],
    insns: [
      0x20, 0x00,
      0x42, ...sleb64(0x0fff, 0),
      0x83, // param0 & 0xfff -> [0, 4095]
      0x42, ...sleb64(0xfffffff8, -1), // i64.const -8 (0xffff_ffff_ffff_fff8 > 2^53 - 1)
      0x83, // i64.and -> [0, 4095], alignMod = 8
      0xfe, 0x11, 0x03, 0x00, // i64.atomic.load align=3 offset=0
    ],
  });
  assert.equal(verifyWasmModuleLeaf(alignMaskAtomic, { profile: WASM64_BROWSER_THREADS_PROFILE }).ok, true);

  // Negative: directly dereferencing `i64.const 0x8000_0000_0000_0000` MUST fail closed (`memory-out-of-bounds`).
  const rawHiConstLoad = buildWasm64Module({
    minPagesLo: PAGES_5GIB,
    maxPagesLo: PAGES_5GIB,
    insns: [
      0x42, ...sleb64(0x00000000, 0x80000000 | 0),
      0x29, 0x03, 0x00,
    ],
  });
  assert.equal(verifyWasmModuleLeaf(rawHiConstLoad, { profile: WASM64_BROWSER_PROFILE }).code, "memory-out-of-bounds");

  // Negative: 64-bit wrapping constant arithmetic (add, mul, shl) MUST stay top and fail closed on load.
  const wrappedAddLoad = buildWasm64Module({
    minPagesLo: 1,
    maxPagesLo: 1,
    insns: [
      0x42, ...sleb64(0xffffffff, -1), // 2^64 - 1
      0x42, 0x01,                      // + 1 -> wraps mod 2^64 to 0
      0x7c,
      0x29, 0x03, 0x00,
    ],
  });
  assert.equal(verifyWasmModuleLeaf(wrappedAddLoad, { profile: WASM64_BROWSER_PROFILE }).code, "memory-out-of-bounds");

  const wrappedShlLoad = buildWasm64Module({
    minPagesLo: 1,
    maxPagesLo: 1,
    insns: [
      0x42, 0x01,
      0x42, 60,
      0x86, // 1 << 60
      0x42, 4,
      0x86, // << 4 -> wraps mod 2^64 to 0
      0x29, 0x03, 0x00,
    ],
  });
  assert.equal(verifyWasmModuleLeaf(wrappedShlLoad, { profile: WASM64_BROWSER_PROFILE }).code, "memory-out-of-bounds");
});

test("security review regression: many sequential loops x 1024 locals stay memory-bounded and fail closed on retained snapshot budget", () => {
  assert.equal(MAX_LOCAL_SNAPSHOT_SLOTS, 262_144);

  // 1. 19,000 sequential back-edge-free loops (`loop; end`, ~57 KiB) with 1,024 locals:
  //    allocates zero loop-entry snapshots and verifies quickly without retaining ~20M objects.
  const emptyLoopInsns: number[] = [];
  for (let i = 0; i < 19_000; i++) {
    emptyLoopInsns.push(0x03, 0x40, 0x0b); // loop (void) end
  }
  emptyLoopInsns.push(0x41, 0x00);
  const emptyLoopsMod = wasm(
    sec(1, [1, ...funcType([], [I32])]),
    sec(3, [1, 0]),
    sec(5, [1, 0x01, 1, 1]),
    sec(7, [1, ...strBytes("f"), 0x00, 0]),
    sec(10, [1, ...codeBody([[1024, I32]], emptyLoopInsns)]),
  );
  const t0 = performance.now();
  const rEmpty = verifyWasmModuleLeaf(emptyLoopsMod, { profile: WASM32_SIMD_PROFILE, skipOracle: true });
  const dtEmpty = performance.now() - t0;
  assert.equal(rEmpty.ok, true, `${rEmpty.code}: ${rEmpty.message}`);
  assert.ok(dtEmpty < 3000, `19,000 sequential empty loops x 1024 locals took too long: ${dtEmpty.toFixed(1)} ms`);

  // 2. Positive control: 10 sequential bounded loops with back-edges x 1,024 locals verify cleanly
  //    (10 * 2 * 1024 = 20,480 retained slots << 262,144).
  const makeBoundedLoopsMod = (nLoops: number): number[] => {
    const insns: number[] = [];
    for (let k = 0; k < nLoops; k++) {
      // local 0 = 0; loop: local 0 += 1; br_if 0 (local 0 <u 4); end
      insns.push(
        0x41, 0x00, 0x21, 0x00,
        0x03, 0x40,
        0x20, 0x00, 0x41, 0x01, 0x6a, 0x22, 0x00,
        0x41, 0x04, 0x49, 0x0d, 0x00,
        0x0b,
      );
    }
    insns.push(0x20, 0x00);
    return wasm(
      sec(1, [1, ...funcType([], [I32])]),
      sec(3, [1, 0]),
      sec(5, [1, 0x01, 1, 1]),
      sec(7, [1, ...strBytes("f"), 0x00, 0]),
      sec(10, [1, ...codeBody([[1024, I32]], insns)]),
    );
  };
  const rSmall = verifyWasmModuleLeaf(makeBoundedLoopsMod(10), { profile: WASM32_SIMD_PROFILE, skipOracle: true });
  assert.equal(rSmall.ok, true, `${rSmall.code}: ${rSmall.message}`);

  // 3. Negative (memory DoS): 500 sequential bounded loops with back-edges x 1,024 locals (~9.5 KiB body,
  //    well under 64 KiB slot cap and instruction/nesting/back-edge budgets) MUST fail closed immediately
  //    with `wasm-verify-budget` once retained snapshot slots exceed MAX_LOCAL_SNAPSHOT_SLOTS.
  const t1 = performance.now();
  const rManyBack = verifyWasmModuleLeaf(makeBoundedLoopsMod(500), { profile: WASM32_SIMD_PROFILE, skipOracle: true });
  const dtManyBack = performance.now() - t1;
  assert.equal(rManyBack.ok, false, "500 sequential back-edge loops x 1024 locals must hit retained snapshot budget");
  assert.equal(rManyBack.code, "wasm-verify-budget");
  assert.ok(dtManyBack < 3000, `500 sequential back-edge loops budget refusal took too long: ${dtManyBack.toFixed(1)} ms`);

  // 4. Negative (memory DoS): 300 nested `if` blocks x 1,024 locals (under MAX_CTRL_DEPTH = 1024)
  //    MUST fail closed with `wasm-verify-budget` before retaining 300K+ live cloned locals.
  const nestedIfInsns: number[] = [];
  for (let i = 0; i < 300; i++) nestedIfInsns.push(0x41, 0x01, 0x04, 0x40);
  for (let i = 0; i < 300; i++) nestedIfInsns.push(0x0b);
  nestedIfInsns.push(0x41, 0x00);
  const nestedIfMod = wasm(
    sec(1, [1, ...funcType([], [I32])]),
    sec(3, [1, 0]),
    sec(5, [1, 0x01, 1, 1]),
    sec(7, [1, ...strBytes("f"), 0x00, 0]),
    sec(10, [1, ...codeBody([[1024, I32]], nestedIfInsns)]),
  );
  const t2 = performance.now();
  const rNestedIf = verifyWasmModuleLeaf(nestedIfMod, { profile: WASM32_SIMD_PROFILE, skipOracle: true });
  const dtNestedIf = performance.now() - t2;
  assert.equal(rNestedIf.ok, false, "300 nested if blocks x 1024 locals must hit retained snapshot budget");
  assert.equal(rNestedIf.code, "wasm-verify-budget");
  assert.ok(dtNestedIf < 3000, `nested if budget refusal took too long: ${dtNestedIf.toFixed(1)} ms`);

  // 5. Soundness regression: single-fallthrough `loop; end` / `block; end` fast path MUST NOT
  //    mark code after `end` unreachable — an OOB load right after `loop; end` MUST fail closed.
  const oobAfterEmptyLoop = wasm(
    sec(1, [1, ...funcType([], [I32])]),
    sec(3, [1, 0]),
    sec(5, [1, 0x01, 1, 1]),
    sec(7, [1, ...strBytes("f"), 0x00, 0]),
    sec(10, [1, ...codeBody([[16, I32]], [0x03, 0x40, 0x0b, 0x41, ...uleb(65536), 0x2d, 0x00, 0x00])]),
  );
  const rOobAfterLoop = verifyWasmModuleLeaf(oobAfterEmptyLoop, { profile: WASM32_SIMD_PROFILE });
  assert.equal(rOobAfterLoop.ok, false);
  assert.equal(rOobAfterLoop.code, "memory-out-of-bounds");
});
