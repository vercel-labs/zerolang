import { test } from "node:test";
import assert from "node:assert/strict";

import { WASM32_LEAF_PROFILE, WASM32_SIMD_PROFILE, WASM32_WASI_PROFILE } from "../src/wasm/targets.ts";
import {
  verifyWasmLeaf,
  verifyWasmModuleLeaf,
  type WasmMemorySubRegion,
} from "../src/wasm/verify-leaf.ts";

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
