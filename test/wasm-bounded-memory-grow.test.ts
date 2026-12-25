/**
 * Opt-in bounded `memory.grow` verification, validation, and cross-callee soundness tests
 * across wasm32 and wasm64 module profiles.
 */
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";

import {
  WASM32_BROWSER_PROFILE,
  WASM32_BROWSER_THREADS_PROFILE,
  WASM32_LEAF_PROFILE,
  WASM32_SIMD_PROFILE,
  WASM32_THREADS_PROFILE,
  WASM32_WASI_PROFILE,
  WASM64_BROWSER_PROFILE,
  WASM64_BROWSER_THREADS_PROFILE,
  WASM64_LEAF_PROFILE,
  WASM64_SIMD_PROFILE,
  WASM64_THREADS_PROFILE,
  resolveEffectiveAllowMemoryGrow,
} from "../src/wasm/targets.ts";
import { traceWasmModule } from "../src/wasm/trace.ts";
import { validateWasmModuleBytes } from "../src/wasm/validate.ts";
import { verifyWasmLeaf, verifyWasmModuleLeaf } from "../src/wasm/verify-leaf.ts";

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
  let v = n | 0;
  let more = true;
  while (more) {
    let b = v & 0x7f;
    v >>= 7;
    if ((v === 0 && (b & 0x40) === 0) || (v === -1 && (b & 0x40) !== 0)) {
      more = false;
    } else {
      b |= 0x80;
    }
    out.push(b);
  }
  return out;
}

function section(id: number, payload: readonly number[]): number[] {
  return [id, ...uleb(payload.length), ...payload];
}

function vec(items: readonly (readonly number[])[]): number[] {
  const out = [...uleb(items.length)];
  for (const it of items) out.push(...it);
  return out;
}

function encodeFuncType(params: readonly number[], results: readonly number[]): number[] {
  return [0x60, ...uleb(params.length), ...params, ...uleb(results.length), ...results];
}

function encodeExport(name: string, kind: number, index: number): number[] {
  const bytes = [...Buffer.from(name, "utf8")];
  return [...uleb(bytes.length), ...bytes, kind, ...uleb(index)];
}

function encodeBody(body: readonly number[]): number[] {
  return [...uleb(body.length), ...body];
}

function buildModule(sections: readonly (readonly number[])[]): number[] {
  const out = [0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00];
  for (const s of sections) out.push(...s);
  return out;
}

function makeSimpleGrow32Module(minPages: number, maxPages: number | null, delta: number): number[] {
  const typeSec = section(1, vec([encodeFuncType([], [I32])]));
  const funcSec = section(3, [...uleb(1), 0]);
  const memLim =
    maxPages !== null
      ? [0x01, ...uleb(minPages), ...uleb(maxPages)]
      : [0x00, ...uleb(minPages)];
  const memSec = section(5, vec([memLim]));
  const expSec = section(7, vec([encodeExport("grow", 0x00, 0)]));
  // locals=0; i32.const delta; memory.grow 0; end
  const codeSec = section(10, vec([encodeBody([0x00, 0x41, ...sleb(delta), 0x40, 0x00, 0x0b])]));
  return buildModule([typeSec, funcSec, memSec, expSec, codeSec]);
}

function makeSimpleGrow64Module(minPages: number, maxPages: number | null, delta: number): number[] {
  const typeSec = section(1, vec([encodeFuncType([], [I64])]));
  const funcSec = section(3, [...uleb(1), 0]);
  const memLim =
    maxPages !== null
      ? [0x05, ...uleb(minPages), ...uleb(maxPages)]
      : [0x04, ...uleb(minPages)];
  const memSec = section(5, vec([memLim]));
  const expSec = section(7, vec([encodeExport("grow64", 0x00, 0)]));
  // locals=0; i64.const delta; memory.grow 0; i64.const -1; i64.eq; if (i64) i64.const 0 else memory.size 0 end; end
  const body = [
    0x00,
    0x42, ...sleb(delta),
    0x40, 0x00,
    0x42, 0x7f, // i64.const -1 (0xffffffffffffffff)
    0x51,       // i64.eq
    0x04, I64,
      0x42, 0x00,
    0x05,
      0x3f, 0x00, // memory.size 0 -> i64
    0x0b,
    0x0b,
  ];
  const codeSec = section(10, vec([encodeBody(body)]));
  return buildModule([typeSec, funcSec, memSec, expSec, codeSec]);
}

function makeSharedGrow32Module(): number[] {
  const typeSec = section(1, vec([encodeFuncType([], [I32])]));
  const funcSec = section(3, [...uleb(1), 0]);
  const memSec = section(5, vec([[0x03, ...uleb(1), ...uleb(4)]]));
  const expSec = section(7, vec([encodeExport("grow", 0x00, 0)]));
  const codeSec = section(10, vec([encodeBody([0x00, 0x41, 0x01, 0x40, 0x00, 0x0b])]));
  return buildModule([typeSec, funcSec, memSec, expSec, codeSec]);
}

test("resolveEffectiveAllowMemoryGrow: permits opt-in only on non-leaf, non-shared module profiles", () => {
  assert.equal(resolveEffectiveAllowMemoryGrow(WASM32_WASI_PROFILE, false), true);
  assert.equal(resolveEffectiveAllowMemoryGrow(WASM32_BROWSER_PROFILE, false), false);
  assert.equal(resolveEffectiveAllowMemoryGrow(WASM32_BROWSER_PROFILE, true), true);
  assert.equal(resolveEffectiveAllowMemoryGrow(WASM32_SIMD_PROFILE, true), true);
  assert.equal(resolveEffectiveAllowMemoryGrow(WASM64_BROWSER_PROFILE, false), false);
  assert.equal(resolveEffectiveAllowMemoryGrow(WASM64_BROWSER_PROFILE, true), true);
  assert.equal(resolveEffectiveAllowMemoryGrow(WASM64_SIMD_PROFILE, true), true);

  // Leaf profiles and all shared/threads profiles ALWAYS refuse memory.grow even with opt-in.
  assert.equal(resolveEffectiveAllowMemoryGrow(WASM32_LEAF_PROFILE, true), false);
  assert.equal(resolveEffectiveAllowMemoryGrow(WASM64_LEAF_PROFILE, true), false);
  assert.equal(resolveEffectiveAllowMemoryGrow(WASM32_THREADS_PROFILE, true), false);
  assert.equal(resolveEffectiveAllowMemoryGrow(WASM32_BROWSER_THREADS_PROFILE, true), false);
  assert.equal(resolveEffectiveAllowMemoryGrow(WASM64_THREADS_PROFILE, true), false);
  assert.equal(resolveEffectiveAllowMemoryGrow(WASM64_BROWSER_THREADS_PROFILE, true), false);
});

test("wasm32 & wasm64 opt-in bounded memory.grow verifies, validates, and executes; default/leaf/shared/unbounded fail closed", () => {
  const mod32 = makeSimpleGrow32Module(1, 4, 2);

  // Default browser profile still refuses memory.grow
  assert.equal(validateWasmModuleBytes(mod32, { profile: WASM32_BROWSER_PROFILE }).code, "memory-grow-disallowed");
  assert.equal(verifyWasmModuleLeaf(mod32, { profile: WASM32_BROWSER_PROFILE }).code, "memory-grow-disallowed");

  // Opt-in on wasm32-browser and wasm32-simd passes validation + verification + execution
  for (const prof of [WASM32_BROWSER_PROFILE, WASM32_SIMD_PROFILE]) {
    const valOk = validateWasmModuleBytes(mod32, { profile: prof, allowBoundedMemoryGrow: true });
    assert.equal(valOk.ok, true, `${prof.id} validate failed: ${valOk.code} ${valOk.message}`);
    const verOk = verifyWasmModuleLeaf(mod32, { profile: prof, allowBoundedMemoryGrow: true });
    assert.equal(verOk.ok, true, `${prof.id} verify failed: ${verOk.code} ${verOk.message}`);
    assert.equal(verOk.facts?.maxGrowPages, 2);
    assert.equal(verOk.facts?.writesMemory, true);
  }
  const trace32 = traceWasmModule(Uint8Array.from(mod32), { exportName: "grow" });
  assert.equal(trace32.ok, true);
  assert.equal(trace32.values[0]?.dec, "1"); // previous page count before growing by 2

  // Leaf profile refuses even with opt-in (1-page memory fits leaf limit so refusal is specifically memory-grow-disallowed)
  const leafGrow32 = makeSimpleGrow32Module(1, 1, 0);
  assert.equal(
    validateWasmModuleBytes(leafGrow32, { profile: WASM32_LEAF_PROFILE, allowBoundedMemoryGrow: true }).code,
    "memory-grow-disallowed",
  );
  assert.equal(
    verifyWasmModuleLeaf(leafGrow32, { profile: WASM32_LEAF_PROFILE, allowBoundedMemoryGrow: true }).code,
    "memory-grow-disallowed",
  );

  // Shared memory profile refuses even with opt-in
  const shared32 = makeSharedGrow32Module();
  for (const prof of [WASM32_THREADS_PROFILE, WASM32_BROWSER_THREADS_PROFILE]) {
    assert.equal(
      validateWasmModuleBytes(shared32, { profile: prof, allowBoundedMemoryGrow: true }).code,
      "memory-grow-disallowed",
    );
    assert.equal(
      verifyWasmModuleLeaf(shared32, { profile: prof, allowBoundedMemoryGrow: true }).code,
      "memory-grow-disallowed",
    );
  }

  // Missing explicit max fails closed: section 5 rejects with memory-unbounded; raw leaf without memoryMaxPages rejects with memory-grow-unbounded
  const noMax32 = makeSimpleGrow32Module(1, null, 1);
  assert.equal(
    validateWasmModuleBytes(noMax32, { profile: WASM32_WASI_PROFILE, allowBoundedMemoryGrow: true }).code,
    "memory-unbounded",
  );
  assert.equal(
    verifyWasmModuleLeaf(noMax32, { profile: WASM32_WASI_PROFILE, allowBoundedMemoryGrow: true }).code,
    "memory-unbounded",
  );
  assert.equal(
    verifyWasmLeaf([0x00, 0x41, 0x01, 0x40, 0x00, 0x0b], {
      profile: WASM32_BROWSER_PROFILE,
      signature: { params: [], results: ["i32"] },
      memoryPages: 1,
      allowBoundedMemoryGrow: true,
    }).code,
    "memory-grow-unbounded",
  );

  // wasm64-browser and wasm64-simd with exact i64 failure sentinel (-1i64)
  const mod64 = makeSimpleGrow64Module(1, 4, 2);
  assert.equal(validateWasmModuleBytes(mod64, { profile: WASM64_BROWSER_PROFILE }).code, "memory-grow-disallowed");
  for (const prof of [WASM64_BROWSER_PROFILE, WASM64_SIMD_PROFILE]) {
    const valOk = validateWasmModuleBytes(mod64, { profile: prof, allowBoundedMemoryGrow: true });
    assert.equal(valOk.ok, true, `${prof.id} validate failed: ${valOk.code} ${valOk.message}`);
    const verOk = verifyWasmModuleLeaf(mod64, { profile: prof, allowBoundedMemoryGrow: true });
    assert.equal(verOk.ok, true, `${prof.id} verify failed: ${verOk.code} ${verOk.message}`);
    assert.equal(verOk.facts?.maxGrowPages, 2);
  }
  const trace64 = traceWasmModule(Uint8Array.from(mod64), { exportName: "grow64" });
  assert.equal(trace64.ok, true);
  assert.equal(trace64.values[0]?.dec, "3"); // 1 + 2 = 3 pages

  // wasm64 dynamic unbounded delta fails closed
  const dyn64Leaf = [0x00, 0x20, 0x00, 0x40, 0x00, 0x0b];
  const badDyn64 = verifyWasmLeaf(dyn64Leaf, {
    profile: WASM64_BROWSER_PROFILE,
    signature: { params: ["i64"], results: ["i64"] },
    memoryPages: 1,
    memoryMaxPages: 4,
    allowBoundedMemoryGrow: true,
  });
  assert.equal(badDyn64.ok, false);
  assert.equal(badDyn64.code, "memory-grow-unbounded");
});

test("cross-callee, call_indirect, loop-wrapped callee, and start+entry cumulative memory.grow accounting", () => {
  // 1. Positive cross-callee: helper() grows 1 page, entry() calls helper() twice within 1..4 (2 <= 3).
  const makeTwoCallModule = (helperDelta: number, maxPages: number): number[] => {
    const typeSec = section(1, vec([encodeFuncType([], [I32])]));
    const funcSec = section(3, [...uleb(2), 0, 0]);
    const memSec = section(5, vec([[0x01, ...uleb(1), ...uleb(maxPages)]]));
    const expSec = section(7, vec([encodeExport("entry", 0x00, 1)]));
    const helperBody = [0x00, 0x41, ...sleb(helperDelta), 0x40, 0x00, 0x0b];
    const entryBody = [0x00, 0x10, 0x00, 0x1a, 0x10, 0x00, 0x0b];
    const codeSec = section(10, vec([encodeBody(helperBody), encodeBody(entryBody)]));
    return buildModule([typeSec, funcSec, memSec, expSec, codeSec]);
  };

  const okCross = verifyWasmModuleLeaf(makeTwoCallModule(1, 4), {
    profile: WASM32_BROWSER_PROFILE,
    allowBoundedMemoryGrow: true,
  });
  assert.equal(okCross.ok, true, `expected cross-callee 1+1 <= 3 to pass: ${okCross.code} ${okCross.message}`);
  assert.equal(okCross.facts?.maxGrowPages, 2);

  // 2. Negative cross-callee overflow: helper() grows 2 pages, entry() calls helper() twice (2 + 2 = 4 > 3).
  const badCross = verifyWasmModuleLeaf(makeTwoCallModule(2, 4), {
    profile: WASM32_BROWSER_PROFILE,
    allowBoundedMemoryGrow: true,
  });
  assert.equal(badCross.ok, false);
  assert.equal(badCross.code, "memory-grow-unbounded");

  // 3. Negative loop-wrapped growing callee: helper() grows 1 page, entry() calls helper() inside a bounded loop.
  {
    const typeSec = section(1, vec([encodeFuncType([], [I32])]));
    const funcSec = section(3, [...uleb(2), 0, 0]);
    const memSec = section(5, vec([[0x01, ...uleb(1), ...uleb(8)]]));
    const expSec = section(7, vec([encodeExport("entry", 0x00, 1)]));
    const helperBody = [0x00, 0x41, 0x01, 0x40, 0x00, 0x0b];
    const loopCallerBody = [
      0x01, 0x01, I32,
      0x03, 0x40,
        0x10, 0x00, 0x1a,
        0x20, 0x00, 0x41, 0x01, 0x6a, 0x22, 0x00, 0x41, 0x02, 0x49, 0x0d, 0x00,
      0x0b,
      0x41, 0x00,
      0x0b,
    ];
    const codeSec = section(10, vec([encodeBody(helperBody), encodeBody(loopCallerBody)]));
    const loopMod = buildModule([typeSec, funcSec, memSec, expSec, codeSec]);
    const badLoopCallee = verifyWasmModuleLeaf(loopMod, {
      profile: WASM32_BROWSER_PROFILE,
      allowBoundedMemoryGrow: true,
    });
    assert.equal(badLoopCallee.ok, false);
    assert.equal(badLoopCallee.code, "memory-grow-unbounded");
  }

  // 4. Negative call_indirect overflow: table holds helper() growing 2 pages; entry calls indirectly twice (4 > 3).
  {
    const typeSec = section(1, vec([encodeFuncType([], [I32])]));
    const funcSec = section(3, [...uleb(2), 0, 0]);
    const tableSec = section(4, vec([[0x70, 0x01, 0x01, 0x01]]));
    const memSec = section(5, vec([[0x01, ...uleb(1), ...uleb(4)]]));
    const expSec = section(7, vec([encodeExport("entry", 0x00, 1)]));
    const elemSec = section(9, vec([[0x00, 0x41, 0x00, 0x0b, ...uleb(1), 0x00]]));
    const helperBody = [0x00, 0x41, 0x02, 0x40, 0x00, 0x0b];
    const entryBody = [
      0x00,
      0x41, 0x00, 0x11, 0x00, 0x00, 0x1a,
      0x41, 0x00, 0x11, 0x00, 0x00,
      0x0b,
    ];
    const codeSec = section(10, vec([encodeBody(helperBody), encodeBody(entryBody)]));
    const indMod = buildModule([typeSec, funcSec, tableSec, memSec, expSec, elemSec, codeSec]);
    const badInd = verifyWasmModuleLeaf(indMod, {
      profile: WASM32_BROWSER_PROFILE,
      allowBoundedMemoryGrow: true,
    });
    assert.equal(badInd.ok, false);
    assert.equal(badInd.code, "memory-grow-unbounded");
  }

  // 5. Negative start + entry combined overflow: start grows 2 pages + entry grows 2 pages (4 > 3).
  {
    const typeSec = section(1, vec([encodeFuncType([], []), encodeFuncType([], [I32])]));
    const funcSec = section(3, [...uleb(2), 0, 1]);
    const memSec = section(5, vec([[0x01, ...uleb(1), ...uleb(4)]]));
    const expSec = section(7, vec([encodeExport("entry", 0x00, 1)]));
    const startSec = section(8, [...uleb(0)]);
    const startBody = [0x00, 0x41, 0x02, 0x40, 0x00, 0x1a, 0x0b];
    const entryBody = [0x00, 0x41, 0x02, 0x40, 0x00, 0x0b];
    const codeSec = section(10, vec([encodeBody(startBody), encodeBody(entryBody)]));
    const startMod = buildModule([typeSec, funcSec, memSec, expSec, startSec, codeSec]);
    const badStart = verifyWasmModuleLeaf(startMod, {
      profile: WASM32_BROWSER_PROFILE,
      allowBoundedMemoryGrow: true,
    });
    assert.equal(badStart.ok, false);
    assert.equal(badStart.code, "memory-grow-unbounded");
  }

  // 6. Positive start-only private helper growth: private helper grows 2 pages, start calls helper,
  //    exported entry grows 0 pages (2 + 0 = 2 <= 3 on 1..4) -> must NOT double-count the private helper.
  {
    const typeSec = section(1, vec([encodeFuncType([], []), encodeFuncType([], [I32])]));
    const funcSec = section(3, [...uleb(3), 0, 0, 1]);
    const memSec = section(5, vec([[0x01, ...uleb(1), ...uleb(4)]]));
    const expSec = section(7, vec([encodeExport("entry", 0x00, 2)]));
    const startSec = section(8, [...uleb(1)]);
    const privateHelperBody = [0x00, 0x41, 0x02, 0x40, 0x00, 0x1a, 0x0b]; // func 0 (private)
    const startBody = [0x00, 0x10, 0x00, 0x0b];                            // func 1 (start -> helper)
    const entryBody = [0x00, 0x41, 0x2a, 0x0b];                            // func 2 (exported, 0 growth)
    const codeSec = section(10, vec([encodeBody(privateHelperBody), encodeBody(startBody), encodeBody(entryBody)]));
    const okStartHelperMod = buildModule([typeSec, funcSec, memSec, expSec, startSec, codeSec]);
    const okRes = verifyWasmModuleLeaf(okStartHelperMod, {
      profile: WASM32_BROWSER_PROFILE,
      allowBoundedMemoryGrow: true,
    });
    assert.equal(okRes.ok, true, `safe start-only private helper growth should verify: ${okRes.code} ${okRes.message}`);
    assert.equal(okRes.facts?.maxGrowPages, 2);
  }

  // 7. Negative exported start function: start grows 2 pages AND is also exported, so instantiation
  //    plus an exported call grows 2 + 2 = 4 > 3 on 1..4 -> must fail closed with memory-grow-unbounded.
  {
    const typeSec = section(1, vec([encodeFuncType([], [])]));
    const funcSec = section(3, [...uleb(1), 0]);
    const memSec = section(5, vec([[0x01, ...uleb(1), ...uleb(4)]]));
    const expSec = section(7, vec([encodeExport("init", 0x00, 0)]));
    const startSec = section(8, [...uleb(0)]);
    const startBody = [0x00, 0x41, 0x02, 0x40, 0x00, 0x1a, 0x0b];
    const codeSec = section(10, vec([encodeBody(startBody)]));
    const expStartMod = buildModule([typeSec, funcSec, memSec, expSec, startSec, codeSec]);
    const badExpStart = verifyWasmModuleLeaf(expStartMod, {
      profile: WASM32_BROWSER_PROFILE,
      allowBoundedMemoryGrow: true,
    });
    assert.equal(badExpStart.ok, false);
    assert.equal(badExpStart.code, "memory-grow-unbounded");
  }

  // 8. Negative exported funcref table entry: start grows 2 pages and a non-exported function placed
  //    in an exported funcref table grows 2 pages (2 + 2 = 4 > 3 on 1..4) -> host can invoke the
  //    table function after start, so full-module verification must fail closed with memory-grow-unbounded.
  {
    const typeSec = section(1, vec([encodeFuncType([], []), encodeFuncType([], [I32])]));
    const funcSec = section(3, [...uleb(2), 0, 1]);
    const tableSec = section(4, vec([[0x70, 0x01, 0x01, 0x01]]));
    const memSec = section(5, vec([[0x01, ...uleb(1), ...uleb(4)]]));
    const expSec = section(7, vec([encodeExport("tbl", 0x01, 0)])); // export table 0 (kind 0x01), no exported funcs
    const startSec = section(8, [...uleb(0)]);
    const elemSec = section(9, vec([[0x00, 0x41, 0x00, 0x0b, ...uleb(1), 0x01]])); // table[0] = func 1
    const startBody = [0x00, 0x41, 0x02, 0x40, 0x00, 0x1a, 0x0b]; // func 0 (start, grows 2)
    const tblFnBody = [0x00, 0x41, 0x02, 0x40, 0x00, 0x0b];       // func 1 (in exported table, grows 2)
    const codeSec = section(10, vec([encodeBody(startBody), encodeBody(tblFnBody)]));
    const expTblMod = buildModule([typeSec, funcSec, tableSec, memSec, expSec, startSec, elemSec, codeSec]);
    const badExpTbl = verifyWasmModuleLeaf(expTblMod, {
      profile: WASM32_BROWSER_PROFILE,
      allowBoundedMemoryGrow: true,
    });
    assert.equal(badExpTbl.ok, false);
    assert.equal(badExpTbl.code, "memory-grow-unbounded");
  }

  // 9. Negative exported funcref global: start grows 2 pages and an exported funcref global holds
  //    ref.func 1 (growing 2 pages, no table at all) -> 2 + 2 = 4 > 3 must fail closed!
  {
    const typeSec = section(1, vec([encodeFuncType([], []), encodeFuncType([], [I32])]));
    const funcSec = section(3, [...uleb(2), 0, 1]);
    const memSec = section(5, vec([[0x01, ...uleb(1), ...uleb(4)]]));
    const globalSec = section(6, vec([[0x70, 0x00, 0xd2, 0x01, 0x0b]])); // immutable funcref global = ref.func 1
    const expSec = section(7, vec([encodeExport("cb", 0x03, 0)]));       // export global 0 (kind 0x03)
    const startSec = section(8, [...uleb(0)]);
    const startBody = [0x00, 0x41, 0x02, 0x40, 0x00, 0x1a, 0x0b];
    const cbBody = [0x00, 0x41, 0x02, 0x40, 0x00, 0x0b];
    const codeSec = section(10, vec([encodeBody(startBody), encodeBody(cbBody)]));
    const expGlobMod = buildModule([typeSec, funcSec, memSec, globalSec, expSec, startSec, codeSec]);
    const badExpGlob = verifyWasmModuleLeaf(expGlobMod, {
      profile: WASM32_BROWSER_PROFILE,
      allowBoundedMemoryGrow: true,
    });
    assert.equal(badExpGlob.ok, false);
    assert.equal(badExpGlob.code, "memory-grow-unbounded");
  }

  // 10. Negative exported function returning funcref: start grows 2 pages, exported getter returns
  //     ref.func 1 (declared via declarative elem segment, grows 2 pages) -> 2 + 2 = 4 > 3 must fail closed!
  {
    const typeSec = section(1, vec([encodeFuncType([], []), encodeFuncType([], [I32]), encodeFuncType([], [0x70])]));
    const funcSec = section(3, [...uleb(3), 0, 1, 2]);
    const memSec = section(5, vec([[0x01, ...uleb(1), ...uleb(4)]]));
    const expSec = section(7, vec([encodeExport("get_cb", 0x00, 2)]));
    const startSec = section(8, [...uleb(0)]);
    const elemSec = section(9, vec([[0x03, 0x00, ...uleb(1), 0x01]])); // declarative elem declaring func 1
    const startBody = [0x00, 0x41, 0x02, 0x40, 0x00, 0x1a, 0x0b];
    const cbBody = [0x00, 0x41, 0x02, 0x40, 0x00, 0x0b];
    const getterBody = [0x00, 0xd2, 0x01, 0x0b]; // ref.func 1
    const codeSec = section(10, vec([encodeBody(startBody), encodeBody(cbBody), encodeBody(getterBody)]));
    const expRetMod = buildModule([typeSec, funcSec, memSec, expSec, startSec, elemSec, codeSec]);
    const badExpRet = verifyWasmModuleLeaf(expRetMod, {
      profile: WASM32_BROWSER_PROFILE,
      allowBoundedMemoryGrow: true,
    });
    assert.equal(badExpRet.ok, false);
    assert.equal(badExpRet.code, "memory-grow-unbounded");
  }

  // 11. Performance/budget regression: exporting a single function with a long non-funcref
  //     result vector under many aliases scans its result type once and completes in linear time.
  {
    const longResults: number[] = [];
    for (let i = 0; i < 256; i++) longResults.push(I32);
    const typeSec = section(1, vec([encodeFuncType([], longResults)]));
    const funcSec = section(3, [...uleb(1), 0]);
    const memSec = section(5, vec([[0x01, ...uleb(1), ...uleb(4)]]));
    const exportEntries: number[][] = [];
    for (let i = 0; i < 500; i++) {
      exportEntries.push(encodeExport("alias_" + String(i), 0x00, 0));
    }
    const expSec = section(7, vec(exportEntries));
    const body: number[] = [0x00];
    for (let i = 0; i < 256; i++) body.push(0x41, 0x00);
    body.push(0x0b);
    const codeSec = section(10, vec([encodeBody(body)]));
    const aliasMod = buildModule([typeSec, funcSec, memSec, expSec, codeSec]);
    const t0 = performance.now();
    const res = verifyWasmModuleLeaf(aliasMod, {
      profile: WASM32_BROWSER_PROFILE,
      allowBoundedMemoryGrow: true,
      skipOracle: true,
    });
    const elapsedMs = performance.now() - t0;
    assert.equal(res.ok, true, `many-alias module should verify quickly: ${res.code} ${res.message}`);
    assert.ok(elapsedMs < 2000, `many-alias scan took too long: ${String(elapsedMs)}ms`);
  }
});

test("CLI validate-wasm and verify-wasm-leaf enforce --allow-bounded-memory-grow opt-in", () => {
  const scratch = mkdtempSync(join(tmpdir(), "zero-bounded-grow-"));
  try {
    const wasmPath = join(scratch, "grow32.wasm");
    writeFileSync(wasmPath, Uint8Array.from(makeSimpleGrow32Module(1, 4, 2)));

    const runCli = (cliArgs: string[]) =>
      spawnSync(process.execPath, ["src/cli.ts", ...cliArgs], {
        cwd: process.cwd(),
        encoding: "utf8",
      });

    // Without flag: refused on wasm32-browser
    const valRefused = runCli(["validate-wasm", "--wasm", wasmPath, "--target", "wasm32-browser"]);
    assert.equal(valRefused.status, 1);
    assert.equal((JSON.parse(valRefused.stdout) as { code: string }).code, "memory-grow-disallowed");

    const verRefused = runCli(["verify-wasm-leaf", "--wasm", wasmPath, "--target", "wasm32-browser"]);
    assert.equal(verRefused.status, 1);
    assert.equal((JSON.parse(verRefused.stdout) as { code: string }).code, "memory-grow-disallowed");

    // With --allow-bounded-memory-grow: accepted on wasm32-browser
    const valOk = runCli(["validate-wasm", "--wasm", wasmPath, "--target", "wasm32-browser", "--allow-bounded-memory-grow"]);
    assert.equal(valOk.status, 0, valOk.stdout + valOk.stderr);
    assert.equal((JSON.parse(valOk.stdout) as { ok: boolean }).ok, true);

    const verOk = runCli(["verify-wasm-leaf", "--wasm", wasmPath, "--target", "wasm32-browser", "--allow-bounded-memory-grow"]);
    assert.equal(verOk.status, 0, verOk.stdout + verOk.stderr);
    const verParsed = JSON.parse(verOk.stdout) as { ok: boolean; facts: { maxGrowPages: number } };
    assert.equal(verParsed.ok, true);
    assert.equal(verParsed.facts.maxGrowPages, 2);
  } finally {
    rmSync(scratch, { recursive: true, force: true });
  }
});
