import { test } from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { isNonOverridableCode } from "../src/audit/exceptions.ts";
import { WASM32_LEAF_PROFILE, WASM32_SIMD_PROFILE, WASM32_WASI_PROFILE } from "../src/wasm/targets.ts";
import {
  parseWasmMemorySubRegionsJson,
  parseWasmMemorySubRegionsSpec,
  verifyWasmLeaf,
  verifyWasmModuleLeaf,
  type WasmMemorySubRegion,
} from "../src/wasm/verify-leaf.ts";
import { runCli } from "./harness.ts";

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

function section(id: number, payload: number[]): number[] {
  return [id, ...uleb(payload.length), ...payload];
}

function vec(items: number[][]): number[] {
  const out = uleb(items.length);
  for (const item of items) out.push(...item);
  return out;
}

function encodeFuncType(params: number[], results: number[]): number[] {
  return [0x60, ...uleb(params.length), ...params, ...uleb(results.length), ...results];
}

function encodeCodeBody(locals: [number, number][], insns: number[]): number[] {
  const body = [...uleb(locals.length)];
  for (const [count, vt] of locals) body.push(...uleb(count), vt);
  body.push(...insns, 0x0b);
  return [...uleb(body.length), ...body];
}

function buildModule(sections: number[][]): number[] {
  const out = [0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00];
  for (const s of sections) out.push(...s);
  return out;
}

const I32 = 0x7f;

test("wasm32 sub-regions: enforces read/read_write containment and fails closed on read-only writes, boundary straddles, and overlaps", () => {
  const subRegions: WasmMemorySubRegion[] = [
    { name: "rodata", base: 0, size: 1024, access: "read" },
    { name: "scratch", base: 1024, size: 1024, access: "read_write" },
  ];

  // Positive: load from rodata [0..4) and store to scratch [1024..1028)
  // locals=0; i32.const 1024; i32.const 0; i32.load align=2 off=0; i32.store align=2 off=0; i32.const 0; end
  const goodBody = [0x00, 0x41, 0x80, 0x08, 0x41, 0x00, 0x28, 0x02, 0x00, 0x36, 0x02, 0x00, 0x41, 0x00, 0x0b];
  const ok = verifyWasmLeaf(goodBody, {
    profile: WASM32_SIMD_PROFILE,
    signature: { params: [], results: ["i32"] },
    memoryPages: 1,
    memorySubRegions: subRegions,
  });
  assert.equal(ok.ok, true, `expected valid sub-region access: ${ok.code} ${ok.message}`);

  // Negative 1: store into read-only sub-region [0..4) fails closed!
  const writeRo = [0x00, 0x41, 0x00, 0x41, 0x2a, 0x36, 0x02, 0x00, 0x41, 0x00, 0x0b];
  const badRo = verifyWasmLeaf(writeRo, {
    profile: WASM32_SIMD_PROFILE,
    signature: { params: [], results: ["i32"] },
    memoryPages: 1,
    memorySubRegions: subRegions,
  });
  assert.equal(badRo.ok, false);
  assert.equal(badRo.code, "memory-region-violation");

  // Negative 2: load straddling rodata/scratch boundary [1022..1026) fails closed!
  const straddle = [0x00, 0x41, 0xfe, 0x07, 0x28, 0x02, 0x00, 0x0b];
  const badStraddle = verifyWasmLeaf(straddle, {
    profile: WASM32_SIMD_PROFILE,
    signature: { params: [], results: ["i32"] },
    memoryPages: 1,
    memorySubRegions: subRegions,
  });
  assert.equal(badStraddle.ok, false);
  assert.equal(badStraddle.code, "memory-region-violation");

  // Negative 3: access in unmapped gap [2048..2052) fails closed!
  const inGap = [0x00, 0x41, 0x80, 0x10, 0x28, 0x02, 0x00, 0x0b];
  const badGap = verifyWasmLeaf(inGap, {
    profile: WASM32_SIMD_PROFILE,
    signature: { params: [], results: ["i32"] },
    memoryPages: 1,
    memorySubRegions: subRegions,
  });
  assert.equal(badGap.ok, false);
  assert.equal(badGap.code, "memory-region-violation");

  // Negative 4: bulk memory.fill into read-only sub-region fails closed!
  const fillRo = [0x00, 0x41, 0x00, 0x41, 0x55, 0x41, 0x10, 0xfc, 0x0b, 0x00, 0x41, 0x00, 0x0b];
  const badFill = verifyWasmLeaf(fillRo, {
    profile: WASM32_SIMD_PROFILE,
    signature: { params: [], results: ["i32"] },
    memoryPages: 1,
    memorySubRegions: subRegions,
  });
  assert.equal(badFill.ok, false);
  assert.equal(badFill.code, "memory-region-violation");

  // Negative 5: overlapping sub-regions fail closed with invalid-memory-region!
  const badOverlap = verifyWasmLeaf(goodBody, {
    profile: WASM32_SIMD_PROFILE,
    signature: { params: [], results: ["i32"] },
    memoryPages: 1,
    memorySubRegions: [
      { name: "a", base: 0, size: 1024, access: "read" },
      { name: "b", base: 512, size: 1024, access: "read_write" },
    ],
  });
  assert.equal(badOverlap.ok, false);
  assert.equal(badOverlap.code, "invalid-memory-region");
});

function buildIndirectModule(opts: {
  exportTable?: boolean;
  growableTable?: boolean;
  mutateWithTableSet?: boolean;
  selfCycleInTable?: boolean;
  impureTarget?: boolean;
}): number[] {
  // Type 0: (i32) -> (i32)
  // Type 1: (i32, i32) -> (i32) [caller(x, idx)]
  const typeSec = section(1, vec([encodeFuncType([I32], [I32]), encodeFuncType([I32, I32], [I32])]));
  // Funcs:
  //   0: add1(x) = x + 1 (or stores to mem[0] if impureTarget)
  //   1: add2(x) = x + 2
  //   2: dispatch(x, idx) = call_indirect type 0 table 0 (x, idx)
  //   (optional 3: mutator() = table.set 0 ...)
  const funcTypes = opts.mutateWithTableSet ? [0, 0, 1, 0] : [0, 0, 1];
  const funcSec = section(3, [...uleb(funcTypes.length), ...funcTypes.map((t) => t)]);

  // Table 0: funcref, limits: min=2, max=2 (or max=4 if growableTable)
  const tblLimits = opts.growableTable ? [0x01, 0x02, 0x04] : [0x01, 0x02, 0x02];
  const tableSec = section(4, vec([[0x70, ...tblLimits]]));

  // Memory 0: min=1, max=1
  const memSec = section(5, vec([[0x01, 0x01, 0x01]]));

  // Exports
  const expItems: number[][] = [[0x08, ...Buffer.from("dispatch"), 0x00, 0x02]];
  if (opts.exportTable) {
    expItems.push([0x03, ...Buffer.from("tbl"), 0x01, 0x00]);
  }
  const exportSec = section(7, vec(expItems));

  // Element segment: active table 0, offset i32.const 0, func indices [0, 1]
  // When selfCycleInTable is true, func 0 (type 0) invokes `call_indirect type 0 table 0`, forming a real cycle `0 -> 0`!
  const elemFuncs = [0x00, 0x01];
  const elemSec = section(9, vec([[0x00, 0x41, 0x00, 0x0b, ...uleb(elemFuncs.length), ...elemFuncs]]));

  // Func 0 body:
  const f0Body = opts.selfCycleInTable
    ? // local.get 0; i32.const 0; call_indirect type 0 table 0 -> self cycle!
      encodeCodeBody([], [0x20, 0x00, 0x41, 0x00, 0x11, 0x00, 0x00])
    : opts.impureTarget
    ? // i32.const 0; local.get 0; i32.store; local.get 0
      encodeCodeBody([], [0x41, 0x00, 0x20, 0x00, 0x36, 0x02, 0x00, 0x20, 0x00])
    : // local.get 0; i32.const 1; i32.add
      encodeCodeBody([], [0x20, 0x00, 0x41, 0x01, 0x6a]);

  // Func 1 body: local.get 0; i32.const 2; i32.add
  const f1Body = encodeCodeBody([], [0x20, 0x00, 0x41, 0x02, 0x6a]);

  // Func 2 body: local.get 0; local.get 1; call_indirect type 0 table 0
  const f2Body = encodeCodeBody([], [0x20, 0x00, 0x20, 0x01, 0x11, 0x00, 0x00]);

  const bodies = [f0Body, f1Body, f2Body];
  if (opts.mutateWithTableSet) {
    // Func 3: i32.const 0; ref.null func; table.set 0; local.get 0
    bodies.push(encodeCodeBody([], [0x41, 0x00, 0xd0, 0x70, 0x26, 0x00, 0x20, 0x00]));
  }
  const codeSec = section(10, vec(bodies));
  return buildModule([typeSec, funcSec, tableSec, memSec, exportSec, elemSec, codeSec]);
}

test("wasm32 call_indirect: accepts immutable local funcref tables and refuses exported, growable, mutated, cyclic, or impure targets", () => {
  // Positive: immutable local table with pure targets under WASM32_LEAF_PROFILE
  const goodMod = buildIndirectModule({});
  const ok = verifyWasmModuleLeaf(goodMod, { profile: WASM32_LEAF_PROFILE, funcSelector: "dispatch" });
  assert.equal(ok.ok, true, `immutable table call_indirect should verify: ${ok.code} ${ok.message}`);
  assert.equal(ok.facts?.indirectCalls, 1);

  // Negative 1: exported table (host-mutable!) fails closed!
  const expMod = buildIndirectModule({ exportTable: true });
  const badExp = verifyWasmModuleLeaf(expMod, { profile: WASM32_LEAF_PROFILE, funcSelector: "dispatch" });
  assert.equal(badExp.ok, false);
  assert.equal(badExp.code, "indirect-call-disallowed");

  // Negative 2: growable table (max !== min) fails closed!
  const growMod = buildIndirectModule({ growableTable: true });
  const badGrow = verifyWasmModuleLeaf(growMod, { profile: WASM32_LEAF_PROFILE, funcSelector: "dispatch" });
  assert.equal(badGrow.ok, false);
  assert.equal(badGrow.code, "indirect-call-disallowed");

  // Negative 3: table mutated by `table.set` anywhere in module fails closed!
  const mutMod = buildIndirectModule({ mutateWithTableSet: true });
  const badMut = verifyWasmModuleLeaf(mutMod, { profile: WASM32_LEAF_PROFILE, funcSelector: "dispatch" });
  assert.equal(badMut.ok, false);
  assert.equal(badMut.code, "indirect-call-disallowed");

  // Negative 4: recursive cycle through call_indirect fails closed with call-cycle!
  const cycMod = buildIndirectModule({ selfCycleInTable: true });
  const badCyc = verifyWasmModuleLeaf(cycMod, { profile: WASM32_LEAF_PROFILE, funcSelector: "dispatch" });
  assert.equal(badCyc.ok, false);
  assert.equal(badCyc.code, "call-cycle");

  // Negative 5: impure callee in immutable table under pure profile fails closed!
  const impMod = buildIndirectModule({ impureTarget: true });
  const badImp = verifyWasmModuleLeaf(impMod, { profile: WASM32_LEAF_PROFILE, funcSelector: "dispatch" });
  assert.equal(badImp.ok, false);
  assert.equal(badImp.code, "side-effect-disallowed");
});

test("wasm32 memory.grow: verifies bounded growth under WASI profile and refuses unbounded, over-max, cumulative, loop, and disallowed growth", () => {
  // Positive: under WASM32_WASI_PROFILE, min=1 max=4, grow by constant 2 pages -> ok!
  const grow2 = [0x00, 0x41, 0x02, 0x40, 0x00, 0x0b];
  const ok = verifyWasmLeaf(grow2, {
    profile: WASM32_WASI_PROFILE,
    signature: { params: [], results: ["i32"] },
    memoryPages: 1,
    memoryMaxPages: 4,
  });
  assert.equal(ok.ok, true, `bounded memory.grow(2) within 1..4 should verify: ${ok.code} ${ok.message}`);

  // Negative 1: profile without allowMemoryGrow fails closed with memory-grow-disallowed
  const badProf = verifyWasmLeaf(grow2, {
    profile: WASM32_LEAF_PROFILE,
    signature: { params: [], results: ["i32"] },
    memoryPages: 1,
    memoryMaxPages: 4,
  });
  assert.equal(badProf.ok, false);
  assert.equal(badProf.code, "memory-grow-disallowed");

  // Negative 2: dynamic unbounded delta (`local.get 0; memory.grow 0`) fails closed!
  const growDyn = [0x00, 0x20, 0x00, 0x40, 0x00, 0x0b];
  const badDyn = verifyWasmLeaf(growDyn, {
    profile: WASM32_WASI_PROFILE,
    signature: { params: ["i32"], results: ["i32"] },
    memoryPages: 1,
    memoryMaxPages: 4,
  });
  assert.equal(badDyn.ok, false);
  assert.equal(badDyn.code, "memory-grow-unbounded");

  // Negative 3: constant delta exceeding remaining capacity (`4 > 4 - 1 = 3`) fails closed!
  const grow4 = [0x00, 0x41, 0x04, 0x40, 0x00, 0x0b];
  const badOver = verifyWasmLeaf(grow4, {
    profile: WASM32_WASI_PROFILE,
    signature: { params: [], results: ["i32"] },
    memoryPages: 1,
    memoryMaxPages: 4,
  });
  assert.equal(badOver.ok, false);
  assert.equal(badOver.code, "memory-grow-unbounded");

  // Negative 4: cumulative growth (`2 + 2 = 4 > 3`) fails closed!
  const grow2Twice = [0x00, 0x41, 0x02, 0x40, 0x00, 0x1a, 0x41, 0x02, 0x40, 0x00, 0x0b];
  const badCum = verifyWasmLeaf(grow2Twice, {
    profile: WASM32_WASI_PROFILE,
    signature: { params: [], results: ["i32"] },
    memoryPages: 1,
    memoryMaxPages: 4,
  });
  assert.equal(badCum.ok, false);
  assert.equal(badCum.code, "memory-grow-unbounded");

  // Negative 5: memory.grow inside a bounded loop fails closed!
  // locals: 1 i32 (idx 0 = counter); loop { i32.const 1; memory.grow 0; drop; local.get 0; i32.const 1; i32.add; local.tee 0; i32.const 2; i32.lt_u; br_if 0 }; i32.const 0
  const growInLoop = [
    0x01, 0x01, 0x7f,
    0x03, 0x40,
      0x41, 0x01, 0x40, 0x00, 0x1a,
      0x20, 0x00, 0x41, 0x01, 0x6a, 0x22, 0x00, 0x41, 0x02, 0x49, 0x0d, 0x00,
    0x0b,
    0x41, 0x00,
    0x0b,
  ];
  const badLoop = verifyWasmLeaf(growInLoop, {
    profile: WASM32_WASI_PROFILE,
    signature: { params: [], results: ["i32"] },
    memoryPages: 1,
    memoryMaxPages: 8,
  });
  assert.equal(badLoop.ok, false);
  assert.equal(badLoop.code, "memory-grow-unbounded");
});

test("wasm32 call_indirect: mixed-signature table filters nonmatching targets before calleeMap lookup", () => {
  // Type 0: (i32) -> (i32), Type 1: (i32, i32) -> (i32)
  // Func 0: type 0 (add1)
  // Func 1: type 1 (unselected helper, not in dispatch's call graph)
  // Func 2: type 1 (dispatch: dynamic call_indirect type 0 table 0)
  // Func 3: type 0 (const_bad: constant call_indirect type 0 table 0 at slot 1 -> type mismatch)
  // Table 0: size 2 -> [func 0 (type 0), func 1 (type 1)]
  const typeSec = section(1, vec([encodeFuncType([I32], [I32]), encodeFuncType([I32, I32], [I32])]));
  const funcSec = section(3, [...uleb(4), 0, 1, 1, 0]);
  const tableSec = section(4, vec([[0x70, 0x01, 0x02, 0x02]]));
  const memSec = section(5, vec([[0x01, 0x01, 0x01]]));
  const exportSec = section(
    7,
    vec([
      [0x08, ...Buffer.from("dispatch"), 0x00, 0x02],
      [0x09, ...Buffer.from("const_bad"), 0x00, 0x03],
    ]),
  );
  const elemSec = section(9, vec([[0x00, 0x41, 0x00, 0x0b, 0x02, 0x00, 0x01]]));
  const f0 = encodeCodeBody([], [0x20, 0x00, 0x41, 0x01, 0x6a]);
  const f1 = encodeCodeBody([], [0x20, 0x00, 0x20, 0x01, 0x6a]);
  const f2 = encodeCodeBody([], [0x20, 0x00, 0x20, 0x01, 0x11, 0x00, 0x00]);
  const f3 = encodeCodeBody([], [0x20, 0x00, 0x41, 0x01, 0x11, 0x00, 0x00]);
  const codeSec = section(10, vec([f0, f1, f2, f3]));
  const mod = buildModule([typeSec, funcSec, tableSec, memSec, exportSec, elemSec, codeSec]);

  const okDyn = verifyWasmModuleLeaf(mod, { profile: WASM32_LEAF_PROFILE, funcSelector: "dispatch" });
  assert.equal(okDyn.ok, true, `mixed-signature dynamic call_indirect must verify: ${okDyn.code} ${okDyn.message}`);

  const badConst = verifyWasmModuleLeaf(mod, { profile: WASM32_LEAF_PROFILE, funcSelector: "const_bad" });
  assert.equal(badConst.ok, false);
  assert.equal(badConst.code, "wasm-type-mismatch");
});

test("wasm32 call_indirect: signature interning, single-pass table preprocessing, and budget caps prevent DoS", () => {
  // 1. Aliased 1024-slot table with duplicate 32-param signatures and repeated call_indirect sites
  const wideParams: number[] = [];
  for (let i = 0; i < 32; i++) wideParams.push(I32);
  const typeSec1 = section(
    1,
    vec([
      encodeFuncType(wideParams, [I32]),
      encodeFuncType(wideParams, [I32]),
      encodeFuncType([I32], [I32]),
    ]),
  );
  const funcSec1 = section(3, [...uleb(2), 0, 2]);
  const tableSec1 = section(4, vec([[0x70, 0x01, ...uleb(1024), ...uleb(1024)]]));
  const memSec1 = section(5, vec([[0x01, 0x01, 0x01]]));
  const exportSec1 = section(7, vec([[0x08, ...Buffer.from("dispatch"), 0x00, 0x01]]));
  const aliasedSlots: number[] = [];
  for (let i = 0; i < 1024; i++) aliasedSlots.push(0);
  const elemSec1 = section(9, vec([[0x00, 0x41, 0x00, 0x0b, ...uleb(1024), ...aliasedSlots]]));
  const f0Body1 = encodeCodeBody([], [0x20, 0x00]);
  const dispInsns: number[] = [];
  for (let call = 0; call < 3; call++) {
    for (let p = 0; p < 32; p++) dispInsns.push(0x41, 0x01);
    dispInsns.push(0x20, 0x00, 0x11, 0x01, 0x00); // call_indirect type 1 (structural alias of type 0) table 0
    if (call < 2) dispInsns.push(0x1a); // drop
  }
  const f1Body1 = encodeCodeBody([], dispInsns);
  const mod1 = buildModule([typeSec1, funcSec1, tableSec1, memSec1, exportSec1, elemSec1, section(10, vec([f0Body1, f1Body1]))]);
  const res1 = verifyWasmModuleLeaf(mod1, { profile: WASM32_LEAF_PROFILE, funcSelector: "dispatch", skipOracle: true });
  assert.equal(res1.ok, true, `interned aliased call_indirect must verify quickly: ${res1.code} ${res1.message}`);

  // 2. Many local tables without call_indirect skip immutable-table preprocessing entirely
  const tables2: number[][] = [];
  for (let i = 0; i < 120; i++) tables2.push([0x70, 0x01, ...uleb(1024), ...uleb(1024)]);
  const mod2 = buildModule([
    section(1, vec([encodeFuncType([I32], [I32])])),
    section(3, [0x01, 0x00]),
    section(4, vec(tables2)),
    section(5, vec([[0x01, 0x01, 0x01]])),
    section(7, vec([[0x02, ...Buffer.from("id"), 0x00, 0x00]])),
    section(10, vec([encodeCodeBody([], [0x20, 0x00])])),
  ]);
  const res2 = verifyWasmModuleLeaf(mod2, { profile: WASM32_LEAF_PROFILE, funcSelector: "id", skipOracle: true });
  assert.equal(res2.ok, true, `tables with no call_indirect must not exhaust budget: ${res2.code} ${res2.message}`);

  // 3. Referenced immutable tables exceeding MAX_TOTAL_IMMUTABLE_SLOTS (9 * 1024 = 9216 > 8192) fail closed with wasm-verify-budget
  const tables3: number[][] = [];
  const callAllTables: number[] = [];
  for (let t = 0; t < 9; t++) {
    tables3.push([0x70, 0x01, ...uleb(1024), ...uleb(1024)]);
    callAllTables.push(0x41, 0x00, 0x20, 0x00, 0x11, 0x00, ...uleb(t));
    if (t < 8) callAllTables.push(0x1a);
  }
  const mod3 = buildModule([
    section(1, vec([encodeFuncType([I32], [I32])])),
    section(3, [0x02, 0x00, 0x00]),
    section(4, vec(tables3)),
    section(5, vec([[0x01, 0x01, 0x01]])),
    section(7, vec([[0x04, ...Buffer.from("many"), 0x00, 0x01]])),
    section(10, vec([encodeCodeBody([], [0x20, 0x00]), encodeCodeBody([], callAllTables)])),
  ]);
  const res3 = verifyWasmModuleLeaf(mod3, { profile: WASM32_LEAF_PROFILE, funcSelector: "many", skipOracle: true });
  assert.equal(res3.ok, false);
  assert.equal(res3.code, "wasm-verify-budget");
});

const I64 = 0x7e;

function encodeStr(s: string): number[] {
  const bytes = Array.from(Buffer.from(s, "utf8"));
  return [...uleb(bytes.length), ...bytes];
}

function sleb(n: number): number[] {
  const out: number[] = [];
  let v = n | 0;
  let more = true;
  while (more) {
    let b = v & 0x7f;
    v >>= 7;
    const signBit = (b & 0x40) !== 0;
    if ((v === 0 && !signBit) || (v === -1 && signBit)) {
      more = false;
    } else {
      b |= 0x80;
    }
    out.push(b);
  }
  return out;
}

function buildWasiSubRegionModule(opts: {
  importName: string;
  importParams: number[];
  importResults: number[];
  bodyInsns: number[];
  indirect?: boolean;
}): number[] {
  // Type 0: import signature; Type 1: () -> ()
  const typeSec = section(
    1,
    vec([encodeFuncType(opts.importParams, opts.importResults), encodeFuncType([], [])]),
  );
  const importSec = section(
    2,
    vec([[...encodeStr("wasi_snapshot_preview1"), ...encodeStr(opts.importName), 0x00, 0x00]]),
  );
  const funcSec = section(3, [0x01, 0x01]);
  const memSec = section(5, vec([[0x01, 0x01, 0x01]]));
  const exportSec = section(7, vec([[...encodeStr("run"), 0x00, 0x01]]));
  const codeSec = section(10, vec([encodeCodeBody([], opts.bodyInsns)]));
  const sections: number[][] = [typeSec, importSec, funcSec];
  if (opts.indirect) {
    // Immutable local funcref table [min=1, max=1] holding imported func 0
    sections.push(section(4, vec([[0x70, 0x01, 0x01, 0x01]])));
  }
  sections.push(memSec, exportSec);
  if (opts.indirect) {
    sections.push(section(9, vec([[0x00, 0x41, 0x00, 0x0b, 0x01, 0x00]])));
  }
  sections.push(codeSec);
  return buildModule(sections);
}

test("wasm32 sub-regions: models WASI import memory reads and writes and refuses read-only, undeclared, straddling, or indirect accesses", () => {
  const splitRegions: WasmMemorySubRegion[] = [
    { name: "rodata", base: 0, size: 1024, access: "read" },
    { name: "scratch", base: 1024, size: 1024, access: "read_write" },
  ];
  const fullRwRegion: WasmMemorySubRegion[] = [
    { name: "all", base: 0, size: 65536, access: "read_write" },
  ];

  // 1. random_get(buf, buf_len) -> i32
  // Positive: writable scratch [1024, 1040)
  const randGood = buildWasiSubRegionModule({
    importName: "random_get",
    importParams: [I32, I32],
    importResults: [I32],
    bodyInsns: [0x41, ...sleb(1024), 0x41, ...sleb(16), 0x10, 0x00, 0x1a],
  });
  const resRandGood = verifyWasmModuleLeaf(randGood, {
    profile: WASM32_WASI_PROFILE,
    memorySubRegions: splitRegions,
    skipOracle: true,
  });
  assert.equal(resRandGood.ok, true, `random_get in scratch must verify: ${resRandGood.code} ${resRandGood.message}`);

  // Negative: random_get into read-only rodata [0, 16)
  const randRo = buildWasiSubRegionModule({
    importName: "random_get",
    importParams: [I32, I32],
    importResults: [I32],
    bodyInsns: [0x41, ...sleb(0), 0x41, ...sleb(16), 0x10, 0x00, 0x1a],
  });
  const resRandRo = verifyWasmModuleLeaf(randRo, {
    profile: WASM32_WASI_PROFILE,
    memorySubRegions: splitRegions,
    skipOracle: true,
  });
  assert.equal(resRandRo.ok, false);
  assert.equal(resRandRo.code, "memory-region-violation");

  // Negative: random_get into undeclared gap [2048, 2064)
  const randGap = buildWasiSubRegionModule({
    importName: "random_get",
    importParams: [I32, I32],
    importResults: [I32],
    bodyInsns: [0x41, ...sleb(2048), 0x41, ...sleb(16), 0x10, 0x00, 0x1a],
  });
  const resRandGap = verifyWasmModuleLeaf(randGap, {
    profile: WASM32_WASI_PROFILE,
    memorySubRegions: splitRegions,
    skipOracle: true,
  });
  assert.equal(resRandGap.ok, false);
  assert.equal(resRandGap.code, "memory-region-violation");

  // Negative: random_get via call_indirect into read-only rodata [0, 16)
  const randIndirectRo = buildWasiSubRegionModule({
    importName: "random_get",
    importParams: [I32, I32],
    importResults: [I32],
    bodyInsns: [0x41, ...sleb(0), 0x41, ...sleb(16), 0x41, 0x00, 0x11, 0x00, 0x00, 0x1a],
    indirect: true,
  });
  const resRandInd = verifyWasmModuleLeaf(randIndirectRo, {
    profile: WASM32_WASI_PROFILE,
    memorySubRegions: splitRegions,
    skipOracle: true,
  });
  assert.equal(resRandInd.ok, false);
  assert.equal(resRandInd.code, "memory-region-violation");

  // 2. clock_time_get(id, precision, time_ptr) -> i32 (writes 8 bytes at time_ptr)
  const clockGood = buildWasiSubRegionModule({
    importName: "clock_time_get",
    importParams: [I32, I64, I32],
    importResults: [I32],
    bodyInsns: [0x41, 0x00, 0x42, 0x00, 0x41, ...sleb(1024), 0x10, 0x00, 0x1a],
  });
  assert.equal(
    verifyWasmModuleLeaf(clockGood, { profile: WASM32_WASI_PROFILE, memorySubRegions: splitRegions, skipOracle: true }).ok,
    true,
  );

  // Negative: clock_time_get out-param in rodata [0, 8)
  const clockRo = buildWasiSubRegionModule({
    importName: "clock_time_get",
    importParams: [I32, I64, I32],
    importResults: [I32],
    bodyInsns: [0x41, 0x00, 0x42, 0x00, 0x41, ...sleb(0), 0x10, 0x00, 0x1a],
  });
  const resClockRo = verifyWasmModuleLeaf(clockRo, {
    profile: WASM32_WASI_PROFILE,
    memorySubRegions: splitRegions,
    skipOracle: true,
  });
  assert.equal(resClockRo.ok, false);
  assert.equal(resClockRo.code, "memory-region-violation");

  // Negative: clock_time_get out-param straddling end of scratch [2044, 2052)
  const clockStraddle = buildWasiSubRegionModule({
    importName: "clock_time_get",
    importParams: [I32, I64, I32],
    importResults: [I32],
    bodyInsns: [0x41, 0x00, 0x42, 0x00, 0x41, ...sleb(2044), 0x10, 0x00, 0x1a],
  });
  const resClockStraddle = verifyWasmModuleLeaf(clockStraddle, {
    profile: WASM32_WASI_PROFILE,
    memorySubRegions: splitRegions,
    skipOracle: true,
  });
  assert.equal(resClockStraddle.ok, false);
  assert.equal(resClockStraddle.code, "memory-region-violation");

  // 3. path_filestat_get(fd, flags, path, path_len, buf) -> i32 (reads path, writes 64 bytes at buf)
  const statGood = buildWasiSubRegionModule({
    importName: "path_filestat_get",
    importParams: [I32, I32, I32, I32, I32],
    importResults: [I32],
    bodyInsns: [0x41, 0x03, 0x41, 0x00, 0x41, ...sleb(0), 0x41, ...sleb(16), 0x41, ...sleb(1024), 0x10, 0x00, 0x1a],
  });
  assert.equal(
    verifyWasmModuleLeaf(statGood, { profile: WASM32_WASI_PROFILE, memorySubRegions: splitRegions, skipOracle: true }).ok,
    true,
  );

  // Negative: path_filestat_get reads path from undeclared gap [2048, 2064)
  const statBadRead = buildWasiSubRegionModule({
    importName: "path_filestat_get",
    importParams: [I32, I32, I32, I32, I32],
    importResults: [I32],
    bodyInsns: [0x41, 0x03, 0x41, 0x00, 0x41, ...sleb(2048), 0x41, ...sleb(16), 0x41, ...sleb(1024), 0x10, 0x00, 0x1a],
  });
  const resStatBadRead = verifyWasmModuleLeaf(statBadRead, {
    profile: WASM32_WASI_PROFILE,
    memorySubRegions: splitRegions,
    skipOracle: true,
  });
  assert.equal(resStatBadRead.ok, false);
  assert.equal(resStatBadRead.code, "memory-region-violation");

  // 4. fd_read(fd, iovs, iovs_len, nread) -> i32: indirect iovec writes must fail closed under split sub-regions
  const fdReadMod = buildWasiSubRegionModule({
    importName: "fd_read",
    importParams: [I32, I32, I32, I32],
    importResults: [I32],
    bodyInsns: [0x41, 0x03, 0x41, ...sleb(1024), 0x41, 0x01, 0x41, ...sleb(1040), 0x10, 0x00, 0x1a],
  });
  const resFdReadSplit = verifyWasmModuleLeaf(fdReadMod, {
    profile: WASM32_WASI_PROFILE,
    memorySubRegions: splitRegions,
    skipOracle: true,
  });
  assert.equal(resFdReadSplit.ok, false);
  assert.equal(resFdReadSplit.code, "memory-region-violation");
  assert.equal(
    verifyWasmModuleLeaf(fdReadMod, { profile: WASM32_WASI_PROFILE, memorySubRegions: fullRwRegion, skipOracle: true }).ok,
    true,
  );

  // 5. args_get(argv, argv_buf) -> i32: unbounded writes fail closed under split sub-regions
  const argsGetMod = buildWasiSubRegionModule({
    importName: "args_get",
    importParams: [I32, I32],
    importResults: [I32],
    bodyInsns: [0x41, ...sleb(1024), 0x41, ...sleb(1280), 0x10, 0x00, 0x1a],
  });
  const resArgsSplit = verifyWasmModuleLeaf(argsGetMod, {
    profile: WASM32_WASI_PROFILE,
    memorySubRegions: splitRegions,
    skipOracle: true,
  });
  assert.equal(resArgsSplit.ok, false);
  assert.equal(resArgsSplit.code, "memory-region-violation");
  assert.equal(
    verifyWasmModuleLeaf(argsGetMod, { profile: WASM32_WASI_PROFILE, memorySubRegions: fullRwRegion, skipOracle: true }).ok,
    true,
  );

  // 6. proc_exit(code) -> (): no memory access, allowed under split sub-regions
  const exitMod = buildWasiSubRegionModule({
    importName: "proc_exit",
    importParams: [I32],
    importResults: [],
    bodyInsns: [0x41, 0x00, 0x10, 0x00],
  });
  assert.equal(
    verifyWasmModuleLeaf(exitMod, { profile: WASM32_WASI_PROFILE, memorySubRegions: splitRegions, skipOracle: true }).ok,
    true,
  );
});

test("wasm32 bulk/WASI ranges: refuses symbolic pointer parameter passed as byte length to random_get, memory.fill, and memory.copy", () => {
  const splitRegions: WasmMemorySubRegion[] = [
    { name: "rodata", base: 0, size: 1024, access: "read" },
    { name: "scratch", base: 1024, size: 1024, access: "read_write" },
  ];

  // 1. Exported (ptr: i32, len: i32) -> () calling random_get(1024, ptr)
  // param 0 is tagged `kind: "ptr"` with relative offset [0, 0], NOT absolute length 0!
  const typeSec = section(1, vec([encodeFuncType([I32, I32], [I32]), encodeFuncType([I32, I32], [])]));
  const importSec = section(
    2,
    vec([[...encodeStr("wasi_snapshot_preview1"), ...encodeStr("random_get"), 0x00, 0x00]]),
  );
  const funcSec = section(3, [0x01, 0x01]);
  const memSec = section(5, vec([[0x01, 0x01, 0x01]]));
  const exportSec = section(7, vec([[...encodeStr("run"), 0x00, 0x01]]));
  const randPtrLenBody = encodeCodeBody([], [0x41, ...sleb(1040), 0x20, 0x00, 0x10, 0x00, 0x1a]);
  const randPtrLenMod = buildModule([typeSec, importSec, funcSec, memSec, exportSec, section(10, vec([randPtrLenBody]))]);
  const resRand = verifyWasmModuleLeaf(randPtrLenMod, {
    profile: WASM32_WASI_PROFILE,
    memorySubRegions: splitRegions,
    skipOracle: true,
  });
  assert.equal(resRand.ok, false, "random_get with symbolic ptr parameter as length must fail closed");
  assert.equal(resRand.code, "memory-out-of-bounds");

  // 2. memory.fill(1040, 0x55, ptr) in (ptr: i32, len: i32) -> (i32)
  const fillPtrLen = [0x00, 0x41, ...sleb(1040), 0x41, 0x55, 0x20, 0x00, 0xfc, 0x0b, 0x00, 0x41, 0x00, 0x0b];
  const resFill = verifyWasmLeaf(fillPtrLen, {
    profile: WASM32_SIMD_PROFILE,
    signature: { params: ["i32", "i32"], results: ["i32"] },
    memoryPages: 1,
    memorySubRegions: splitRegions,
    skipOracle: true,
  });
  assert.equal(resFill.ok, false, "memory.fill with symbolic ptr parameter as length must fail closed");
  assert.equal(resFill.code, "memory-out-of-bounds");

  // 3. memory.copy(1040, 0, ptr) in (ptr: i32, len: i32) -> (i32)
  const copyPtrLen = [0x00, 0x41, ...sleb(1040), 0x41, 0x00, 0x20, 0x00, 0xfc, 0x0a, 0x00, 0x00, 0x41, 0x00, 0x0b];
  const resCopy = verifyWasmLeaf(copyPtrLen, {
    profile: WASM32_SIMD_PROFILE,
    signature: { params: ["i32", "i32"], results: ["i32"] },
    memoryPages: 1,
    memorySubRegions: splitRegions,
    skipOracle: true,
  });
  assert.equal(resCopy.ok, false, "memory.copy with symbolic ptr parameter as length must fail closed");
  assert.equal(resCopy.code, "memory-out-of-bounds");
});

test("CLI verify-wasm-leaf and scoped verify-wasm-leaf enforce --memory-subregions and --memory-subregions-file", () => {
  // Parser checks: valid inline & JSON, plus negative malformed/overlapping/duplicate/unknown-key inputs.
  const okInline = parseWasmMemorySubRegionsSpec("ro:0:0x400:read,rw:1024:1024:read_write");
  assert.equal(okInline.ok, true);
  if (okInline.ok) {
    assert.equal(okInline.regions.length, 2);
    assert.equal(okInline.regions[0]!.name, "ro");
    assert.equal(okInline.regions[0]!.size, 1024);
  }
  assert.equal(parseWasmMemorySubRegionsSpec("ro:0:1024:read,dup:512:1024:read_write").ok, false);
  assert.equal(parseWasmMemorySubRegionsSpec("ro:0:1024:read,ro:1024:1024:read_write").ok, false);
  assert.equal(parseWasmMemorySubRegionsSpec("ro:0:1024:write_only").ok, false);
  assert.equal(parseWasmMemorySubRegionsJson('{"regions":[{"name":"ro","base":0,"size":1024,"access":"read","extra":1}]}').ok, false);
  assert.equal(isNonOverridableCode("memory-region-violation"), true);
  assert.equal(isNonOverridableCode("invalid-memory-region"), true);
  assert.equal(isNonOverridableCode("elf-bti-pac"), true);

  const dir = mkdtempSync(join(tmpdir(), "zl-p4-wasm-cli-"));
  try {
    // Module 1: reads from ro [0, 1024) and writes to rw [1024, 2048) -> must pass
    const goodMod = buildModule([
      section(1, vec([encodeFuncType([], [I32])])),
      section(3, [0x01, 0x00]),
      section(5, vec([[0x01, 0x01, 0x01]])),
      section(7, vec([[...encodeStr("run"), 0x00, 0x00]])),
      section(10, vec([encodeCodeBody([], [0x41, ...sleb(1024), 0x41, 0x00, 0x28, 0x02, 0x00, 0x36, 0x02, 0x00, 0x41, 0x00])])),
    ]);
    const goodWasm = join(dir, "good.wasm");
    writeFileSync(goodWasm, Uint8Array.from(goodMod));

    // Module 2: writes into ro [0, 1024) -> must fail with memory-region-violation
    const badRoWriteMod = buildModule([
      section(1, vec([encodeFuncType([], [I32])])),
      section(3, [0x01, 0x00]),
      section(5, vec([[0x01, 0x01, 0x01]])),
      section(7, vec([[...encodeStr("run"), 0x00, 0x00]])),
      section(10, vec([encodeCodeBody([], [0x41, 0x00, 0x41, 0x2a, 0x36, 0x02, 0x00, 0x41, 0x00])])),
    ]);
    const badWasm = join(dir, "bad-ro-write.wasm");
    writeFileSync(badWasm, Uint8Array.from(badRoWriteMod));

    const regionsJson = join(dir, "regions.json");
    writeFileSync(
      regionsJson,
      JSON.stringify({
        regions: [
          { name: "ro", base: 0, size: 1024, access: "read" },
          { name: "rw", base: 1024, size: 1024, access: "read_write" },
        ],
      }),
    );

    // 1. CLI --wasm + --memory-subregions (positive & negative)
    const rGood = runCli([
      "verify-wasm-leaf",
      "--wasm",
      goodWasm,
      "--profile",
      "zerolang-wasm32-simd-v1",
      "--memory-subregions",
      "ro:0:1024:read,rw:1024:1024:read_write",
    ]);
    assert.equal(rGood.status, 0, rGood.stdout + rGood.stderr);
    assert.equal((JSON.parse(rGood.stdout) as { ok: boolean }).ok, true);

    const rBad = runCli([
      "verify-wasm-leaf",
      "--wasm",
      badWasm,
      "--profile",
      "zerolang-wasm32-simd-v1",
      "--memory-subregions-file",
      regionsJson,
    ]);
    assert.equal(rBad.status, 1, rBad.stdout + rBad.stderr);
    assert.equal((JSON.parse(rBad.stdout) as { code: string }).code, "memory-region-violation");

    // 2. CLI --hex + --memory-subregions (read from ro passes, write to ro fails closed)
    const rHexBad = runCli([
      "verify-wasm-leaf",
      "--hex",
      "00 41 00 41 2a 36 02 00 41 00 0b",
      "--params",
      "",
      "--results",
      "i32",
      "--profile",
      "zerolang-wasm32-simd-v1",
      "--memory-pages",
      "1",
      "--memory-subregions",
      "ro:0:1024:read,rw:1024:1024:read_write",
    ]);
    assert.equal(rHexBad.status, 1, rHexBad.stdout + rHexBad.stderr);
    assert.equal((JSON.parse(rHexBad.stdout) as { code: string }).code, "memory-region-violation");

    // 3. Passing both --memory-subregions and --memory-subregions-file -> usage error (exit 2)
    const rBoth = runCli([
      "verify-wasm-leaf",
      "--wasm",
      goodWasm,
      "--memory-subregions",
      "ro:0:1024:read",
      "--memory-subregions-file",
      regionsJson,
    ]);
    assert.equal(rBoth.status, 2);

    // 4. Symlink passed to --memory-subregions-file -> refused (exit 2)
    const symPath = join(dir, "regions-link.json");
    symlinkSync(regionsJson, symPath);
    const rSym = runCli([
      "verify-wasm-leaf",
      "--wasm",
      goodWasm,
      "--memory-subregions-file",
      symPath,
    ]);
    assert.equal(rSym.status, 2);

    // 5. Experimental hex-index scoped verify-wasm-leaf parity
    const rScopedBad = runCli([
      "--experimental=hex-index",
      "verify-wasm-leaf",
      "--wasm",
      badWasm,
      "--profile",
      "zerolang-wasm32-simd-v1",
      "--scope",
      "run",
      "--memory-subregions",
      "ro:0:1024:read,rw:1024:1024:read_write",
    ]);
    assert.equal(rScopedBad.status, 1, rScopedBad.stdout + rScopedBad.stderr);
    assert.equal((JSON.parse(rScopedBad.stdout) as { code: string }).code, "memory-region-violation");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("zero verify --project enforces wasm32 project.json memory_subregions, refuses non-overridable waivers, and rejects CLI overrides", () => {
  const dir = mkdtempSync(join(tmpdir(), "zl-p4-wasm-proj-"));
  try {
    const goodMod = buildModule([
      section(1, vec([encodeFuncType([], [I32])])),
      section(3, [0x01, 0x00]),
      section(5, vec([[0x01, 0x01, 0x01]])),
      section(7, vec([[...encodeStr("run"), 0x00, 0x00]])),
      section(10, vec([encodeCodeBody([], [0x41, ...sleb(1024), 0x41, 0x00, 0x28, 0x02, 0x00, 0x36, 0x02, 0x00, 0x41, 0x00])])),
    ]);
    const badRoWriteMod = buildModule([
      section(1, vec([encodeFuncType([], [I32])])),
      section(3, [0x01, 0x00]),
      section(5, vec([[0x01, 0x01, 0x01]])),
      section(7, vec([[...encodeStr("run"), 0x00, 0x00]])),
      section(10, vec([encodeCodeBody([], [0x41, 0x00, 0x41, 0x2a, 0x36, 0x02, 0x00, 0x41, 0x00])])),
    ]);

    const makeProj = (sub: string, bytes: readonly number[], subRegions?: WasmMemorySubRegion[], target = "wasm32-core", abi = "zerolang-wasm32-simd-v1"): string => {
      const pdir = join(dir, sub);
      mkdirSync(join(pdir, "tests"), { recursive: true });
      writeFileSync(join(pdir, "app"), Uint8Array.from(bytes));
      writeFileSync(join(pdir, "intent.md"), "# wasm sub-region test\n");
      writeFileSync(join(pdir, "tests", "public.json"), '{"cases":[]}\n');
      writeFileSync(
        join(pdir, "project.json"),
        JSON.stringify({
          schema: "zerolang-project-v1",
          target,
          abi,
          ranges: [{ range_id: "main", file_offset: 0, capacity: bytes.length, used_length: bytes.length, allowed_edges: [] }],
          ...(subRegions !== undefined ? { memory_subregions: subRegions } : {}),
        }),
      );
      return pdir;
    };

    const regions: WasmMemorySubRegion[] = [
      { name: "ro", base: 0, size: 1024, access: "read" },
      { name: "rw", base: 1024, size: 1024, access: "read_write" },
    ];

    // 1. Valid wasm32 project with pinned memory_subregions passes `zero verify --project`
    const pGood = makeProj("good", goodMod, regions);
    const vGood = runCli(["verify", "--project", pGood, "--json"]);
    assert.equal(vGood.status, 0, vGood.stdout + vGood.stderr);
    assert.equal((JSON.parse(vGood.stdout) as { ok: boolean }).ok, true);

    // 2. Conflicting CLI --memory-subregions when project.json already pins memory_subregions fails closed!
    const vConflict = runCli(["verify", "--project", pGood, "--memory-subregions", "all:0:65536:read_write", "--json"]);
    assert.equal(vConflict.status, 1, vConflict.stdout + vConflict.stderr);
    assert.equal((JSON.parse(vConflict.stdout) as { code: string }).code, "invalid-memory-region");

    // 3. Project writing to RO sub-region fails closed with memory-region-violation, even with an exceptions.json entry!
    const pBad = makeProj("bad", badRoWriteMod, regions);
    const vBad = runCli(["verify", "--project", pBad, "--json"]);
    assert.equal(vBad.status, 1, vBad.stdout + vBad.stderr);
    const badRep = JSON.parse(vBad.stdout) as { ok: boolean; code: string; ranges: { offset: number | null }[] };
    assert.equal(badRep.ok, false);
    assert.equal(badRep.code, "memory-region-violation");

    const failOff = badRep.ranges[0]?.offset ?? 0;
    const siteBytes = Uint8Array.from(badRoWriteMod.slice(failOff, failOff + 3));
    const siteDigest = "sha256:" + createHash("sha256").update(siteBytes).digest("hex");
    writeFileSync(
      join(pBad, "exceptions.json"),
      JSON.stringify({
        schema: "zerolang-exceptions-v1",
        max_exceptions: 1,
        exceptions: [
          {
            id: "try-waive-ro-write",
            range_id: "main",
            offset: failOff,
            length: 3,
            bytes_sha256: siteDigest,
            kind: "mem-bounds",
            invariant: "attempt to waive RO sub-region write",
            mitigation: "must be refused as non-overridable",
            reviewed_by: "test",
            reviewed_revision: "00000000",
          },
        ],
      }),
    );
    const vStillBad = runCli(["verify", "--project", pBad, "--json"]);
    assert.equal(vStillBad.status, 1, "memory-region-violation must never be waived by exceptions.json");
    assert.equal((JSON.parse(vStillBad.stdout) as { code: string }).code, "memory-region-violation");

    // 4. Native project.json declaring memory_subregions is refused as project-invalid
    const pNative = makeProj("native-bad", [0x31, 0xc0, 0xc3], regions, "linux-x86_64", "zerolang-leaf-v1");
    const vNative = runCli(["verify", "--project", pNative, "--json"]);
    assert.equal(vNative.status, 1);
    assert.equal((JSON.parse(vNative.stdout) as { code: string }).code, "project-invalid");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
