/**
 * Positive and negative tests for WebAssembly loop generality in `src/wasm/verify-leaf.ts`:
 *   1. Single-base loop-carried pointers (`ptr` provenance across loop headers)
 *   2. Multi-cursor induction variables and bounded widening+narrowing rounds
 *   3. `if`/`else` must-def + max-path step DP (UTF-8 variable-step loops)
 *   4. Nested outer-cursor updates (lexers advancing a shared cursor inside inner loops)
 *   5. `if (cmp) br $exit` and monotone conjunctive/disjunctive compound guards
 *   6. Fuel-guarded `br_table` dispatch loops
 *   7. `i64` termination bounds decoupled from `mem0MinBytes`
 */
import assert from "node:assert/strict";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";

import {
  WASM32_BROWSER_PROFILE,
  WASM32_KERNEL_PROFILE,
  WASM32_LEAF_PROFILE,
  WASM64_LEAF_PROFILE,
  verifyWasmLeaf,
  verifyWasmModuleLeaf,
} from "../src/wasm/index.ts";
import {
  VAL_I32,
  callExport,
  decodeWasmModule,
  i32Val,
  instantiateModule,
} from "../src/wasm/interp/index.ts";
import { runCli } from "./harness.ts";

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

function sleb32(n: number): number[] {
  const out: number[] = [];
  let v = n | 0;
  while (true) {
    const b = v & 0x7f;
    v >>= 7;
    const done = (v === 0 && (b & 0x40) === 0) || (v === -1 && (b & 0x40) !== 0);
    out.push(done ? b : b | 0x80);
    if (done) break;
  }
  return out;
}

function sleb64(n: bigint): number[] {
  const out: number[] = [];
  let v = n;
  while (true) {
    const b = Number(v & 0x7fn);
    v >>= 7n;
    const done = (v === 0n && (b & 0x40) === 0) || (v === -1n && (b & 0x40) !== 0);
    out.push(done ? b : b | 0x80);
    if (done) break;
  }
  return out;
}

function sec(id: number, payload: readonly number[]): number[] {
  return [id, ...uleb(payload.length), ...payload];
}

function funcType(params: readonly number[], results: readonly number[]): number[] {
  return [0x60, ...uleb(params.length), ...params, ...uleb(results.length), ...results];
}

function codeBody(locals: readonly (readonly [number, number])[], body: readonly number[]): number[] {
  const payload: number[] = [...uleb(locals.length)];
  for (const [count, vt] of locals) {
    payload.push(...uleb(count), vt);
  }
  payload.push(...body, 0x0b);
  return [...uleb(payload.length), ...payload];
}

function encStr(s: string): number[] {
  const out: number[] = [...uleb(s.length)];
  for (let i = 0; i < s.length; i++) out.push(s.charCodeAt(i));
  return out;
}

function wasm(...sections: (readonly number[])[]): number[] {
  const out: number[] = [0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00];
  for (const s of sections) {
    for (let i = 0; i < s.length; i++) out.push(s[i] as number);
  }
  return out;
}

function makeMemMod(
  params: readonly number[],
  results: readonly number[],
  localDecls: readonly (readonly [number, number])[],
  body: readonly number[],
  opts?: { minPages?: number; maxPages?: number | null; memory64?: boolean; omitMemory?: boolean; exportMem?: boolean },
): number[] {
  const minPages = opts?.minPages ?? 1;
  const maxPages = opts?.maxPages === undefined ? minPages : opts.maxPages;
  const memory64 = opts?.memory64 === true;
  const omitMemory = opts?.omitMemory === true;
  const exportMem = opts?.exportMem !== false && !omitMemory;
  const sections: number[][] = [
    sec(1, [1, ...funcType(params, results)]),
    sec(3, [1, 0]),
  ];
  if (!omitMemory) {
    const flags = (memory64 ? 0x04 : 0x00) | (maxPages !== null ? 0x01 : 0x00);
    const lim = maxPages !== null ? [flags, ...uleb(minPages), ...uleb(maxPages)] : [flags, ...uleb(minPages)];
    sections.push(sec(5, [1, ...lim]));
  }
  const exportsPayload: number[] = exportMem
    ? [2, ...encStr("memory"), 0x02, 0, ...encStr("run"), 0x00, 0]
    : [1, ...encStr("run"), 0x00, 0];
  sections.push(sec(7, exportsPayload));
  sections.push(sec(10, [1, ...codeBody(localDecls, body)]));
  return wasm(...sections);
}

const get = (l: number): number[] => [0x20, ...uleb(l)];
const set = (l: number): number[] => [0x21, ...uleb(l)];
const tee = (l: number): number[] => [0x22, ...uleb(l)];
const c32 = (n: number): number[] => [0x41, ...sleb32(n)];
const c64 = (n: bigint): number[] => [0x42, ...sleb64(n)];

// ---------------------------------------------------------------------------
// 1. Single-base loop-carried pointers (`ptr` provenance across loop headers)
// ---------------------------------------------------------------------------

test("single-base loop-carried pointers: ascending, strided, bottom-tested, descending, lockstep, and negative checks", () => {
  // Positive 1a: `end = ptr + len; p = ptr; while (p <u end) { sum += load8_u(p); p += 1; } return sum;`
  const ascPtrMod = makeMemMod(
    [I32, I32],
    [I32],
    [[3, I32]], // 2=p, 3=end, 4=sum
    [
      ...get(0), ...set(2),
      ...get(0), ...get(1), 0x6a, ...set(3),
      0x02, 0x40,
        0x03, 0x40,
          ...get(2), ...get(3), 0x4f, // p >=u end
          0x04, 0x40, 0x0c, 0x02, 0x0b, // if (p >=u end) br $exit
          ...get(4), ...get(2), 0x2d, 0x00, 0x00, 0x6a, ...set(4), // sum += load8_u(p)
          ...get(2), ...c32(1), 0x6a, ...set(2), // p += 1
          0x0c, 0x00,
        0x0b,
      0x0b,
      ...get(4),
    ],
  );
  const rAsc = verifyWasmModuleLeaf(ascPtrMod, { profile: WASM32_LEAF_PROFILE });
  assert.equal(rAsc.ok, true, rAsc.message);

  // Execute Positive 1a in built-in Wasm interpreter to confirm exact semantics.
  const decAsc = decodeWasmModule(new Uint8Array(ascPtrMod));
  assert.equal(decAsc.ok, true);
  if (decAsc.ok) {
    const inst = instantiateModule(decAsc.module);
    assert.equal(inst.ok, true);
    if (inst.ok) {
      const mem = inst.instance.memories[0]!.bytes;
      mem.set([10, 20, 30, 40], 100);
      const runRes = callExport(inst.instance, "run", [i32Val(100), i32Val(4)]);
      assert.equal(runRes.status, "returned");
      if (runRes.status === "returned") {
        assert.equal(runRes.values[0]!.tag, VAL_I32);
        assert.equal(runRes.values[0]!.a | 0, 100);
      }
    }
  }

  // Positive 1b: strided 4-byte `while (p + 4 <=u end) { sum += i32.load(p); p += 4; } return p - ptr;`
  const stridePtrMod = makeMemMod(
    [I32, I32],
    [I32],
    [[3, I32]], // 2=p, 3=end, 4=sum
    [
      ...get(0), ...set(2),
      ...get(0), ...get(1), 0x6a, ...set(3),
      0x02, 0x40,
        0x03, 0x40,
          ...get(2), ...c32(4), 0x6a, ...get(3), 0x4b, 0x0d, 0x01, // br_if $exit (p + 4 >u end)
          ...get(4), ...get(2), 0x28, 0x02, 0x00, 0x6a, ...set(4), // sum += i32.load(p)
          ...get(2), ...c32(4), 0x6a, ...set(2), // p += 4
          0x0c, 0x00,
        0x0b,
      0x0b,
      ...get(2), ...get(0), 0x6b, // p - ptr
    ],
  );
  const rStride = verifyWasmModuleLeaf(stridePtrMod, { profile: WASM32_LEAF_PROFILE });
  assert.equal(rStride.ok, true, rStride.message);

  // Positive 1c: bottom-tested `if (len == 0) return 0; do { sum += load8_u(p); p += 1; } while (p <u end)`
  const botPtrMod = makeMemMod(
    [I32, I32],
    [I32],
    [[3, I32]], // 2=p, 3=end, 4=sum
    [
      ...get(1), 0x45, 0x04, 0x40, ...c32(0), 0x0f, 0x0b,
      ...get(0), ...set(2),
      ...get(0), ...get(1), 0x6a, ...set(3),
      0x03, 0x40,
        ...get(4), ...get(2), 0x2d, 0x00, 0x00, 0x6a, ...set(4),
        ...get(2), ...c32(1), 0x6a, ...tee(2),
        ...get(3), 0x49, 0x0d, 0x00, // br_if $L (p <u end)
      0x0b,
      ...get(4),
    ],
  );
  const rBot = verifyWasmModuleLeaf(botPtrMod, { profile: WASM32_LEAF_PROFILE });
  assert.equal(rBot.ok, true, rBot.message);

  // Positive 1d: lockstep `p = ptr; rem = len; while (rem >=u 4) { sum += i32.load(p); p += 4; rem -= 4; }`
  const lockstepRemMod = makeMemMod(
    [I32, I32],
    [I32],
    [[3, I32]], // 2=p, 3=rem, 4=sum
    [
      ...get(0), ...set(2),
      ...get(1), ...set(3),
      0x02, 0x40,
        0x03, 0x40,
          ...get(3), ...c32(4), 0x49, 0x0d, 0x01, // br_if $exit (rem <u 4)
          ...get(4), ...get(2), 0x28, 0x02, 0x00, 0x6a, ...set(4),
          ...get(2), ...c32(4), 0x6a, ...set(2),
          ...get(3), ...c32(4), 0x6b, ...set(3),
          0x0c, 0x00,
        0x0b,
      0x0b,
      ...get(4),
    ],
  );
  const rLockRem = verifyWasmModuleLeaf(lockstepRemMod, { profile: WASM32_LEAF_PROFILE });
  assert.equal(rLockRem.ok, true, rLockRem.message);

  // Positive 1e: descending pointer `p = ptr + len; while (p >u ptr) { p -= 1; sum += load8_u(p); }`
  const descPtrMod = makeMemMod(
    [I32, I32],
    [I32],
    [[2, I32]], // 2=p, 3=sum
    [
      ...get(0), ...get(1), 0x6a, ...set(2),
      0x02, 0x40,
        0x03, 0x40,
          ...get(2), ...get(0), 0x4d, 0x0d, 0x01, // br_if $exit (p <=u ptr)
          ...get(2), ...c32(1), 0x6b, ...set(2), // p -= 1
          ...get(3), ...get(2), 0x2d, 0x00, 0x00, 0x6a, ...set(3),
          0x0c, 0x00,
        0x0b,
      0x0b,
      ...get(3),
    ],
  );
  const rDesc = verifyWasmModuleLeaf(descPtrMod, { profile: WASM32_LEAF_PROFILE });
  assert.equal(rDesc.ok, true, rDesc.message);

  // Negative 1a: `p <u end` (only 1 byte left) followed by 4-byte `i32.load(p)` -> refused OOB!
  const badWidthPtrMod = makeMemMod(
    [I32, I32],
    [I32],
    [[3, I32]],
    [
      ...get(0), ...set(2),
      ...get(0), ...get(1), 0x6a, ...set(3),
      0x02, 0x40,
        0x03, 0x40,
          ...get(2), ...get(3), 0x4f, 0x0d, 0x01,
          ...get(4), ...get(2), 0x28, 0x02, 0x00, 0x6a, ...set(4), // 4-byte load with only 1 byte left!
          ...get(2), ...c32(1), 0x6a, ...set(2),
          0x0c, 0x00,
        0x0b,
      0x0b,
      ...get(4),
    ],
  );
  const rBadW = verifyWasmModuleLeaf(badWidthPtrMod, { profile: WASM32_LEAF_PROFILE });
  assert.equal(rBadW.ok, false);
  assert.equal(rBadW.code, "memory-out-of-bounds");

  // Negative 1b: `p` stepped in a loop bounded only by an unrelated counter `iter < 100` -> refused OOB!
  const badUnrelatedPtrMod = makeMemMod(
    [I32, I32],
    [I32],
    [[3, I32]], // 2=p, 3=iter, 4=sum
    [
      ...get(0), ...set(2),
      0x02, 0x40,
        0x03, 0x40,
          ...get(3), ...c32(100), 0x4f, 0x0d, 0x01,
          ...get(4), ...get(2), 0x2d, 0x00, 0x00, 0x6a, ...set(4), // p not bounded by len!
          ...get(2), ...c32(1), 0x6a, ...set(2),
          ...get(3), ...c32(1), 0x6a, ...set(3),
          0x0c, 0x00,
        0x0b,
      0x0b,
      ...get(4),
    ],
  );
  const rBadUnrel = verifyWasmModuleLeaf(badUnrelatedPtrMod, { profile: WASM32_LEAF_PROFILE });
  assert.equal(rBadUnrel.ok, false);
  assert.equal(rBadUnrel.code, "memory-out-of-bounds");

  // Negative 1c: lockstep `p += 4` BEFORE `i32.load(p)` -> refused OOB!
  const badLockOrderMod = makeMemMod(
    [I32, I32],
    [I32],
    [[3, I32]],
    [
      ...get(0), ...set(2),
      ...get(1), ...set(3),
      0x02, 0x40,
        0x03, 0x40,
          ...get(3), ...c32(4), 0x49, 0x0d, 0x01,
          ...get(2), ...c32(4), 0x6a, ...set(2), // stepped BEFORE load!
          ...get(4), ...get(2), 0x28, 0x02, 0x00, 0x6a, ...set(4),
          ...get(3), ...c32(4), 0x6b, ...set(3),
          0x0c, 0x00,
        0x0b,
      0x0b,
      ...get(4),
    ],
  );
  const rBadLock = verifyWasmModuleLeaf(badLockOrderMod, { profile: WASM32_LEAF_PROFILE });
  assert.equal(rBadLock.ok, false);
  assert.equal(rBadLock.code, "memory-out-of-bounds");

  // Negative 1d: exported memory without explicit max (`allowUnboundedMemory: true`, where host can grow to 4 GiB) -> refused!
  const unbPtrMod = makeMemMod(
    [I32, I32],
    [I32],
    [[3, I32]],
    [
      ...get(0), ...set(2),
      ...get(0), ...get(1), 0x6a, ...set(3),
      0x02, 0x40,
        0x03, 0x40,
          ...get(2), ...get(3), 0x4f, 0x0d, 0x01,
          ...get(4), ...get(2), 0x2d, 0x00, 0x00, 0x6a, ...set(4),
          ...get(2), ...c32(1), 0x6a, ...set(2),
          0x0c, 0x00,
        0x0b,
      0x0b,
      ...get(4),
    ],
    { minPages: 1, maxPages: null, exportMem: true },
  );
  const rUnbPtr = verifyWasmModuleLeaf(unbPtrMod, { profile: WASM32_BROWSER_PROFILE, allowUnboundedMemory: true });
  assert.equal(rUnbPtr.ok, false);
  assert.equal(rUnbPtr.code, "loop-wrap-unsafe");
});

// ---------------------------------------------------------------------------
// 2. Multi-cursor IVs and bounded widening+narrowing rounds
// ---------------------------------------------------------------------------

test("multi-cursor IVs: 2-cursor compact/filter, nested coupled inner bound, dual guards, and negative checks", () => {
  // Positive 2a: 2-cursor filter/compact loop (`i = 0, j = 0; while (i < len) { b = load8(ptr+i); if (b != 0) { store8(ptr+j, b); j += 1; } i += 1; }`)
  const filterMod = makeMemMod(
    [I32, I32],
    [I32],
    [[3, I32]], // 2=i, 3=j, 4=b
    [
      0x02, 0x40,
        0x03, 0x40,
          ...get(2), ...get(1), 0x4f, 0x0d, 0x01, // br_if $exit (i >=u len)
          ...get(0), ...get(2), 0x6a, 0x2d, 0x00, 0x00, ...set(4), // b = load8(ptr + i)
          ...get(4), 0x04, 0x40,
            ...get(0), ...get(3), 0x6a, ...get(4), 0x3a, 0x00, 0x00, // store8(ptr + j, b)
            ...get(3), ...c32(1), 0x6a, ...set(3), // j += 1
          0x0b,
          ...get(2), ...c32(1), 0x6a, ...set(2), // i += 1
          0x0c, 0x00,
        0x0b,
      0x0b,
      ...get(3),
    ],
  );
  const rFilter = verifyWasmModuleLeaf(filterMod, { profile: WASM32_BROWSER_PROFILE });
  assert.equal(rFilter.ok, true, rFilter.message);

  // Positive 2b: bottom-tested outer loop `i < len` with nested inner loop `j < i`
  // (requires narrowing round 1 to propagate outer `i` refinement into inner loop `j`!)
  const nestedCoupledMod = makeMemMod(
    [I32, I32],
    [I32],
    [[3, I32]], // 2=i, 3=j, 4=sum
    [
      ...get(1), 0x45, 0x04, 0x40, ...c32(0), 0x0f, 0x0b, // if (len == 0) return 0
      0x03, 0x40, // outer do-while (i starts at 0, bottom-tested i < len)
        ...c32(0), ...set(3),
        0x02, 0x40,
          0x03, 0x40, // inner while (j <u i)
            ...get(3), ...get(2), 0x4f, 0x0d, 0x01, // br_if $in_exit (j >=u i)
            ...get(4), ...get(0), ...get(3), 0x6a, 0x2d, 0x00, 0x00, 0x6a, ...set(4), // sum += load8(ptr + j)
            ...get(3), ...c32(1), 0x6a, ...set(3),
            0x0c, 0x00,
          0x0b,
        0x0b,
        ...get(2), ...c32(1), 0x6a, ...tee(2),
        ...get(1), 0x49, 0x0d, 0x00, // br_if $outer (i <u len)
      0x0b,
      ...get(4),
    ],
  );
  const rNested = verifyWasmModuleLeaf(nestedCoupledMod, { profile: WASM32_LEAF_PROFILE });
  assert.equal(rNested.ok, true, rNested.message);

  // Negative 2a: 2-cursor filter where `j += 2` while `i += 1` (`j` outruns `i`) -> refused OOB!
  const badFastJMod = makeMemMod(
    [I32, I32],
    [I32],
    [[3, I32]],
    [
      0x02, 0x40,
        0x03, 0x40,
          ...get(2), ...get(1), 0x4f, 0x0d, 0x01,
          ...get(0), ...get(2), 0x6a, 0x2d, 0x00, 0x00, ...set(4),
          ...get(4), 0x04, 0x40,
            ...get(0), ...get(3), 0x6a, ...get(4), 0x3a, 0x00, 0x00,
            ...get(3), ...c32(2), 0x6a, ...set(3), // j += 2 > i += 1!
          0x0b,
          ...get(2), ...c32(1), 0x6a, ...set(2),
          0x0c, 0x00,
        0x0b,
      0x0b,
      ...get(3),
    ],
  );
  const rBadJ = verifyWasmModuleLeaf(badFastJMod, { profile: WASM32_BROWSER_PROFILE });
  assert.equal(rBadJ.ok, false);
  assert.equal(rBadJ.code, "memory-out-of-bounds");

  // Negative 2b: 2-cursor filter where `j += 1` executes BEFORE `store8(ptr + j, b)` -> refused OOB!
  const badOrderJMod = makeMemMod(
    [I32, I32],
    [I32],
    [[3, I32]],
    [
      0x02, 0x40,
        0x03, 0x40,
          ...get(2), ...get(1), 0x4f, 0x0d, 0x01,
          ...get(0), ...get(2), 0x6a, 0x2d, 0x00, 0x00, ...set(4),
          ...get(4), 0x04, 0x40,
            ...get(3), ...c32(1), 0x6a, ...set(3), // j += 1 BEFORE store!
            ...get(0), ...get(3), 0x6a, ...get(4), 0x3a, 0x00, 0x00,
          0x0b,
          ...get(2), ...c32(1), 0x6a, ...set(2),
          0x0c, 0x00,
        0x0b,
      0x0b,
      ...get(3),
    ],
  );
  const rBadOrderJ = verifyWasmModuleLeaf(badOrderJMod, { profile: WASM32_BROWSER_PROFILE });
  assert.equal(rBadOrderJ.ok, false);
  assert.equal(rBadOrderJ.code, "memory-out-of-bounds");

  // Negative 2c: bottom-tested wrap attack where `i` starts at `0xffffffff` and `j = 0`:
  // `i += 1` wraps to `0` while `j` becomes `1`, breaking `j <= i` -> MUST fail closed!
  const badWrapLockstepMod = makeMemMod(
    [I32, I32],
    [I32],
    [[2, I32]], // 2=i, 3=j
    [
      ...c32(-1), ...set(2), // i = 0xffffffff
      ...c32(0), ...set(3),  // j = 0
      0x03, 0x40,
        ...get(2), ...get(1), 0x49, 0x04, 0x40, // if (i <u len)
          ...get(0), ...get(3), 0x6a, ...c32(1), 0x3a, 0x00, 0x00, // store8(ptr + j, 1) -- OOB when len==1, i==0, j==1!
        0x0b,
        ...get(2), ...c32(1), 0x6a, ...tee(2),
        ...get(3), ...c32(1), 0x6a, ...set(3),
        ...get(1), 0x49, 0x0d, 0x00, // br_if $L (i <u len)
      0x0b,
      ...get(3),
    ],
  );
  const rBadWrapLock = verifyWasmModuleLeaf(badWrapLockstepMod, { profile: WASM32_BROWSER_PROFILE });
  assert.equal(rBadWrapLock.ok, false);
  assert.equal(rBadWrapLock.code, "memory-out-of-bounds");
});

// ---------------------------------------------------------------------------
// 3. `if/else` must-def + max-path step DP (UTF-8 variable-step loops)
// ---------------------------------------------------------------------------

test("if/else must-def and max-path step DP: UTF-8 1/2/3/4-byte step loop, split back edges, and negative checks", () => {
  // Positive 3a: UTF-8 1/2/3/4-byte step loop across nested `if/else`
  const utf8StepMod = makeMemMod(
    [I32, I32],
    [I32],
    [[3, I32]], // 2=i, 3=count, 4=b
    [
      0x02, 0x40,
        0x03, 0x40,
          ...get(2), ...get(1), 0x4f, 0x0d, 0x01, // br_if $exit (i >=u len)
          ...get(0), ...get(2), 0x6a, 0x2d, 0x00, 0x00, ...set(4),
          ...get(4), ...c32(0x80), 0x49, 0x04, 0x40,
            ...get(2), ...c32(1), 0x6a, ...set(2),
          0x05,
            ...get(4), ...c32(0xe0), 0x49, 0x04, 0x40,
              ...get(2), ...c32(2), 0x6a, ...set(2),
            0x05,
              ...get(4), ...c32(0xf0), 0x49, 0x04, 0x40,
                ...get(2), ...c32(3), 0x6a, ...set(2),
              0x05,
                ...get(2), ...c32(4), 0x6a, ...set(2),
              0x0b,
            0x0b,
          0x0b,
          ...get(3), ...c32(1), 0x6a, ...set(3),
          0x0c, 0x00,
        0x0b,
      0x0b,
      ...get(3),
    ],
  );
  const rUtf8 = verifyWasmModuleLeaf(utf8StepMod, { profile: WASM32_LEAF_PROFILE });
  assert.equal(rUtf8.ok, true, rUtf8.message);

  // Execute UTF-8 step loop in interpreter: 1-byte 'A', 2-byte U+00E9, 3-byte U+20AC, 4-byte U+1F600 -> 4 codepoints!
  const decUtf8 = decodeWasmModule(new Uint8Array(utf8StepMod));
  assert.equal(decUtf8.ok, true);
  if (decUtf8.ok) {
    const inst = instantiateModule(decUtf8.module);
    assert.equal(inst.ok, true);
    if (inst.ok) {
      const mem = inst.instance.memories[0]!.bytes;
      mem.set([0x41, 0xc3, 0xa9, 0xe2, 0x82, 0xac, 0xf0, 0x9f, 0x98, 0x80], 0);
      const res = callExport(inst.instance, "run", [i32Val(0), i32Val(10)]);
      assert.equal(res.status, "returned");
      if (res.status === "returned") {
        assert.equal(res.values[0]!.tag, VAL_I32);
        assert.equal(res.values[0]!.a | 0, 4);
      }
    }
  }

  // Positive 3b: `if/else` where `else` exits the loop (`br $exit`) and `then` steps `i += 2`
  const elseExitsMod = makeMemMod(
    [I32, I32],
    [I32],
    [[1, I32]], // 2=i
    [
      0x02, 0x40,
        0x03, 0x40,
          ...get(2), ...get(1), 0x4f, 0x0d, 0x01,
          ...get(0), ...get(2), 0x6a, 0x2d, 0x00, 0x00, 0x04, 0x40,
            ...get(2), ...c32(2), 0x6a, ...set(2),
          0x05,
            0x0c, 0x02, // br $exit
          0x0b,
          0x0c, 0x00,
        0x0b,
      0x0b,
      ...get(2),
    ],
  );
  assert.equal(verifyWasmModuleLeaf(elseExitsMod, { profile: WASM32_LEAF_PROFILE }).ok, true);

  // Negative 3a: `if` without `else` (`if (b) i += 1; br $L`) -> false arm skips step -> refused!
  const ifNoElseMod = makeMemMod(
    [I32, I32],
    [I32],
    [[1, I32]],
    [
      0x02, 0x40,
        0x03, 0x40,
          ...get(2), ...get(1), 0x4f, 0x0d, 0x01,
          ...get(0), ...get(2), 0x6a, 0x2d, 0x00, 0x00, 0x04, 0x40,
            ...get(2), ...c32(1), 0x6a, ...set(2),
          0x0b,
          0x0c, 0x00,
        0x0b,
      0x0b,
      ...get(2),
    ],
  );
  const rNoElse = verifyWasmModuleLeaf(ifNoElseMod, { profile: WASM32_LEAF_PROFILE });
  assert.equal(rNoElse.ok, false);
  assert.equal(rNoElse.code, "unbounded-loop");

  // Negative 3b: `if/else` where `then` does `br 0` skipping `i += 1` -> refused!
  const earlySkipMod = makeMemMod(
    [I32, I32],
    [I32],
    [[1, I32]],
    [
      0x02, 0x40,
        0x03, 0x40,
          ...get(2), ...get(1), 0x4f, 0x0d, 0x01,
          ...get(0), ...get(2), 0x6a, 0x2d, 0x00, 0x00, 0x04, 0x40,
            0x0c, 0x00, // jumps straight to end of `if`, skipping `i += 1`!
            ...get(2), ...c32(1), 0x6a, ...set(2),
          0x05,
            ...get(2), ...c32(2), 0x6a, ...set(2),
          0x0b,
          0x0c, 0x00,
        0x0b,
      0x0b,
      ...get(2),
    ],
  );
  const rEarlySkip = verifyWasmModuleLeaf(earlySkipMod, { profile: WASM32_LEAF_PROFILE });
  assert.equal(rEarlySkip.ok, false);
  assert.equal(rEarlySkip.code, "unbounded-loop");

  // Negative 3c: `if/else` variable step (1 vs 2) with `!=` guard (`i != len`, can skip past `len`) -> refused!
  const varStepNeMod = makeMemMod(
    [I32, I32],
    [I32],
    [[1, I32]],
    [
      0x02, 0x40,
        0x03, 0x40,
          ...get(2), ...get(1), 0x46, 0x0d, 0x01, // br_if $exit (i == len) -> continue when i != len!
          ...get(0), ...c32(0), 0x6a, 0x2d, 0x00, 0x00, 0x04, 0x40,
            ...get(2), ...c32(1), 0x6a, ...set(2),
          0x05,
            ...get(2), ...c32(2), 0x6a, ...set(2),
          0x0b,
          0x0c, 0x00,
        0x0b,
      0x0b,
      ...get(2),
    ],
  );
  const rVarNe = verifyWasmModuleLeaf(varStepNeMod, { profile: WASM32_LEAF_PROFILE });
  assert.equal(rVarNe.ok, false);
  assert.equal(rVarNe.code, "unbounded-loop");
});

// ---------------------------------------------------------------------------
// 4. Nested outer-cursor updates (lexers advancing `pos` inside inner loops)
// ---------------------------------------------------------------------------

test("nested outer-cursor updates: whitespace-skipping lexer, bottom-tested inner run, and negative checks", () => {
  // Positive 4a: lexer advancing `pos` inside top-tested inner whitespace loop + outer token step
  const lexerMod = makeMemMod(
    [I32, I32],
    [I32],
    [[3, I32]], // 2=pos, 3=tokens, 4=b
    [
      0x02, 0x40, // block $outer_exit
        0x03, 0x40, // loop $outer
          ...get(2), ...get(1), 0x4f, 0x0d, 0x01, // br_if $outer_exit (pos >=u len)
          0x02, 0x40, // block $inner_exit
            0x03, 0x40, // loop $inner (skip ASCII spaces 0x20)
              ...get(2), ...get(1), 0x4f, 0x0d, 0x01, // br_if $inner_exit (pos >=u len)
              ...get(0), ...get(2), 0x6a, 0x2d, 0x00, 0x00, ...tee(4),
              ...c32(0x20), 0x47, 0x0d, 0x01, // br_if $inner_exit (b != 0x20)
              ...get(2), ...c32(1), 0x6a, ...set(2), // pos += 1
              0x0c, 0x00, // br $inner
            0x0b,
          0x0b,
          ...get(2), ...get(1), 0x4f, 0x0d, 0x01, // br_if $outer_exit (pos >=u len)
          // consume non-space byte and count token
          ...get(0), ...get(2), 0x6a, 0x2d, 0x00, 0x00, 0x1a, // load8(ptr + pos); drop
          ...get(3), ...c32(1), 0x6a, ...set(3), // tokens += 1
          ...get(2), ...c32(1), 0x6a, ...set(2), // pos += 1
          0x0c, 0x00, // br $outer
        0x0b,
      0x0b,
      ...get(3),
    ],
  );
  const rLexer = verifyWasmModuleLeaf(lexerMod, { profile: WASM32_LEAF_PROFILE });
  assert.equal(rLexer.ok, true, rLexer.message);

  // Execute lexer in interpreter: "  a  bc " -> 3 non-space bytes
  const decLex = decodeWasmModule(new Uint8Array(lexerMod));
  assert.equal(decLex.ok, true);
  if (decLex.ok) {
    const inst = instantiateModule(decLex.module);
    assert.equal(inst.ok, true);
    if (inst.ok) {
      const mem = inst.instance.memories[0]!.bytes;
      mem.set([0x20, 0x20, 0x61, 0x20, 0x20, 0x62, 0x63, 0x20], 0);
      const res = callExport(inst.instance, "run", [i32Val(0), i32Val(8)]);
      assert.equal(res.status, "returned");
      if (res.status === "returned") {
        assert.equal(res.values[0]!.tag, VAL_I32);
        assert.equal(res.values[0]!.a | 0, 3);
      }
    }
  }

  // Positive 4b: bottom-tested inner loop unconditionally advances `pos += 1` before any exit (no outer step needed)
  const botInnerLexerMod = makeMemMod(
    [I32, I32],
    [I32],
    [[3, I32]], // 2=pos, 3=runs, 4=b
    [
      0x02, 0x40,
        0x03, 0x40,
          ...get(2), ...get(1), 0x4f, 0x0d, 0x01,
          0x03, 0x40, // inner do-while: reads byte at ptr+pos, always advances pos += 1 at least once
            ...get(0), ...get(2), 0x6a, 0x2d, 0x00, 0x00, ...set(4),
            ...get(2), ...c32(1), 0x6a, ...set(2),
            ...get(2), ...get(1), 0x49, // pos <u len
            ...get(4), ...c32(0x20), 0x46, // b == 0x20
            0x71, // (pos <u len) & (b == 0x20)
            0x0d, 0x00,
          0x0b,
          ...get(3), ...c32(1), 0x6a, ...set(3),
          0x0c, 0x00,
        0x0b,
      0x0b,
      ...get(3),
    ],
  );
  const rBotInner = verifyWasmModuleLeaf(botInnerLexerMod, { profile: WASM32_LEAF_PROFILE });
  assert.equal(rBotInner.ok, true, rBotInner.message);

  // Negative 4a: top-tested inner loop can exit in 0 iterations, with NO outer `pos += 1` -> infinite outer loop -> refused!
  const zeroStepInnerMod = makeMemMod(
    [I32, I32],
    [I32],
    [[2, I32]],
    [
      0x02, 0x40,
        0x03, 0x40,
          ...get(2), ...get(1), 0x4f, 0x0d, 0x01,
          0x02, 0x40,
            0x03, 0x40,
              ...get(2), ...get(1), 0x4f, 0x0d, 0x01,
              ...get(0), ...get(2), 0x6a, 0x2d, 0x00, 0x00, ...c32(0x20), 0x47, 0x0d, 0x01,
              ...get(2), ...c32(1), 0x6a, ...set(2),
              0x0c, 0x00,
            0x0b,
          0x0b,
          // missing outer `pos += 1`!
          0x0c, 0x00,
        0x0b,
      0x0b,
      ...get(2),
    ],
  );
  const rZeroInner = verifyWasmModuleLeaf(zeroStepInnerMod, { profile: WASM32_LEAF_PROFILE });
  assert.equal(rZeroInner.ok, false);
  assert.equal(rZeroInner.code, "unbounded-loop");

  // Negative 4b: inner loop moves `pos` in OPPOSITE direction (`pos -= 1`) -> refused!
  const oppDirInnerMod = makeMemMod(
    [I32, I32],
    [I32],
    [[2, I32]],
    [
      0x02, 0x40,
        0x03, 0x40,
          ...get(2), ...get(1), 0x4f, 0x0d, 0x01,
          0x02, 0x40,
            0x03, 0x40,
              ...get(2), 0x45, 0x0d, 0x01,
              ...get(2), ...c32(1), 0x6b, ...set(2), // pos -= 1 (opposite!)
              0x0c, 0x00,
            0x0b,
          0x0b,
          ...get(2), ...c32(1), 0x6a, ...set(2),
          0x0c, 0x00,
        0x0b,
      0x0b,
      ...get(2),
    ],
  );
  const rOppInner = verifyWasmModuleLeaf(oppDirInnerMod, { profile: WASM32_LEAF_PROFILE });
  assert.equal(rOppInner.ok, false);
  assert.equal(rOppInner.code, "non-monotone-back-edge");

  // Negative 4c: inner loop advances `pos += 1` bounded only by unrelated counter `k < 1000` (not certifying `pos`) -> refused!
  const uncertInnerMod = makeMemMod(
    [I32, I32],
    [I32],
    [[2, I32]], // 2=pos, 3=k
    [
      0x02, 0x40,
        0x03, 0x40,
          ...get(2), ...get(1), 0x4f, 0x0d, 0x01,
          ...c32(0), ...set(3),
          0x02, 0x40,
            0x03, 0x40,
              ...get(3), ...c32(1000), 0x4f, 0x0d, 0x01,
              ...get(2), ...c32(1), 0x6a, ...set(2), // pos mutated without certifying pos in inner loop!
              ...get(3), ...c32(1), 0x6a, ...set(3),
              0x0c, 0x00,
            0x0b,
          0x0b,
          ...get(2), ...c32(1), 0x6a, ...set(2),
          0x0c, 0x00,
        0x0b,
      0x0b,
      ...get(2),
    ],
  );
  const rUncertInner = verifyWasmModuleLeaf(uncertInnerMod, { profile: WASM32_LEAF_PROFILE });
  assert.equal(rUncertInner.ok, false);
  assert.equal(rUncertInner.code, "unbounded-loop");
});

// ---------------------------------------------------------------------------
// 5. `if (cmp) br $exit` and monotone conjunctive/disjunctive compound guards
// ---------------------------------------------------------------------------

test("compound guards and if(cmp) br $exit: conjunctive, disjunctive, if/else exit, and negative checks", () => {
  // Positive 5a: `if (i >=u len) { br $exit }` and `if (i <u len) { ... } else { br $exit }`
  const ifElseExitMod = makeMemMod(
    [I32, I32],
    [I32],
    [[2, I32]], // 2=i, 3=sum
    [
      0x02, 0x40,
        0x03, 0x40,
          ...get(2), ...get(1), 0x49, 0x04, 0x40, // if (i <u len)
            ...get(3), ...get(0), ...get(2), 0x6a, 0x2d, 0x00, 0x00, 0x6a, ...set(3),
            ...get(2), ...c32(1), 0x6a, ...set(2),
          0x05,
            0x0c, 0x02, // else br $exit
          0x0b,
          0x0c, 0x00,
        0x0b,
      0x0b,
      ...get(3),
    ],
  );
  assert.equal(verifyWasmModuleLeaf(ifElseExitMod, { profile: WASM32_LEAF_PROFILE }).ok, true);

  // Positive 5b: bottom-tested conjunctive guard `br_if $L ((i <u len) & (b != 0))` (strlen-style scan)
  const conjBackEdgeMod = makeMemMod(
    [I32, I32],
    [I32],
    [[2, I32]], // 2=i, 3=b
    [
      ...get(1), 0x45, 0x04, 0x40, ...c32(0), 0x0f, 0x0b,
      0x03, 0x40,
        ...get(0), ...get(2), 0x6a, 0x2d, 0x00, 0x00, ...set(3), // b = load8(ptr + i)
        ...get(2), ...c32(1), 0x6a, ...tee(2),
        ...get(1), 0x49, // i <u len
        ...get(3), ...c32(0), 0x47, // b != 0
        0x71, // &
        0x0d, 0x00, // br_if $L
      0x0b,
      ...get(2),
    ],
  );
  const rConj = verifyWasmModuleLeaf(conjBackEdgeMod, { profile: WASM32_LEAF_PROFILE });
  assert.equal(rConj.ok, true, rConj.message);

  // Positive 5c: top-tested disjunctive exit guard `if ((i >=u len) | (b == 0)) br $exit`
  const disjExitMod = makeMemMod(
    [I32, I32],
    [I32],
    [[2, I32]], // 2=i, 3=b
    [
      ...c32(1), ...set(3),
      0x02, 0x40,
        0x03, 0x40,
          ...get(2), ...get(1), 0x4f, // i >=u len
          ...get(3), 0x45, // b == 0
          0x72, // |
          0x04, 0x40, 0x0c, 0x02, 0x0b, // if (...) br $exit
          ...get(0), ...get(2), 0x6a, 0x2d, 0x00, 0x00, ...set(3),
          ...get(2), ...c32(1), 0x6a, ...set(2),
          0x0c, 0x00,
        0x0b,
      0x0b,
      ...get(2),
    ],
  );
  const rDisjExit = verifyWasmModuleLeaf(disjExitMod, { profile: WASM32_LEAF_PROFILE });
  assert.equal(rDisjExit.ok, true, rDisjExit.message);

  // Positive 5d: monotone cross-variable disjunctive back-edge guard `br_if $L ((i <u 100) | (j <u 200))`
  const crossDisjMod = makeMemMod(
    [],
    [I32],
    [[2, I32]], // 0=i, 1=j
    [
      0x03, 0x40,
        ...get(0), ...c32(1), 0x6a, ...set(0),
        ...get(1), ...c32(1), 0x6a, ...set(1),
        ...get(0), ...c32(100), 0x49,
        ...get(1), ...c32(200), 0x49,
        0x72, // |
        0x0d, 0x00,
      0x0b,
      ...get(0), ...get(1), 0x6a,
    ],
    { omitMemory: true },
  );
  const rCrossDisj = verifyWasmModuleLeaf(crossDisjMod, { profile: WASM32_KERNEL_PROFILE });
  assert.equal(rCrossDisj.ok, true, rCrossDisj.message);

  // Negative 5a: disjunctive back-edge guard `(i <u 100) | (flag != 0)` with uncertified disjunct -> refused!
  const badDisjFlagMod = makeMemMod(
    [I32],
    [I32],
    [[1, I32]], // 0=flag, 1=i
    [
      0x03, 0x40,
        ...get(1), ...c32(1), 0x6a, ...set(1),
        ...get(1), ...c32(100), 0x49,
        ...get(0), ...c32(0), 0x47,
        0x72, // |
        0x0d, 0x00,
      0x0b,
      ...get(1),
    ],
    { omitMemory: true },
  );
  const rBadDisjFlag = verifyWasmModuleLeaf(badDisjFlagMod, { profile: WASM32_KERNEL_PROFILE });
  assert.equal(rBadDisjFlag.ok, false);
  assert.equal(rBadDisjFlag.code, "unbounded-loop");

  // Negative 5b: `if (i >=u len) { br 0; br $exit }` (early `br 0` exits the `if`, not the loop!) -> refused!
  const badIfBr0Mod = makeMemMod(
    [I32, I32],
    [I32],
    [[1, I32]],
    [
      0x02, 0x40,
        0x03, 0x40,
          ...get(2), ...get(1), 0x4f, 0x04, 0x40,
            0x0c, 0x00, // exits `if`, NOT `$exit`!
            0x0c, 0x02,
          0x0b,
          ...get(2), ...c32(1), 0x6a, ...set(2),
          0x0c, 0x00,
        0x0b,
      0x0b,
      ...get(2),
    ],
  );
  const rBadIfBr0 = verifyWasmModuleLeaf(badIfBr0Mod, { profile: WASM32_LEAF_PROFILE });
  assert.equal(rBadIfBr0.ok, false);
  assert.equal(rBadIfBr0.code, "unbounded-loop");

  // Negative 5c: `if (i <u len) { i += 1 } else { i += 1; br $L }; br $L`
  // The `else` arm continues to `$L` instead of exiting the loop, spinning forever -> MUST be rejected!
  const badIfElseContinueMod = makeMemMod(
    [I32, I32],
    [I32],
    [[1, I32]], // 2=i
    [
      0x02, 0x40,
        0x03, 0x40,
          ...get(2), ...get(1), 0x49, 0x04, 0x40, // if (i <u len)
            ...get(2), ...c32(1), 0x6a, ...set(2),
          0x05, // else: continues back to $L (NOT an exit!)
            ...get(2), ...c32(1), 0x6a, ...set(2),
            0x0c, 0x01, // br $L
          0x0b,
          0x0c, 0x00, // br $L
        0x0b,
      0x0b,
      ...get(2),
    ],
  );
  const rBadIfElseCont = verifyWasmModuleLeaf(badIfElseContinueMod, { profile: WASM32_LEAF_PROFILE });
  assert.equal(rBadIfElseCont.ok, false);
  assert.equal(rBadIfElseCont.code, "unbounded-loop");

  // Negative 5d: `if (i >=u len) { i += 1; br $L }; i += 1; br $L` (then arm continues, spinning forever) -> rejected!
  const badIfThenContinueMod = makeMemMod(
    [I32, I32],
    [I32],
    [[1, I32]], // 2=i
    [
      0x02, 0x40,
        0x03, 0x40,
          ...get(2), ...get(1), 0x4f, 0x04, 0x40, // if (i >=u len)
            ...get(2), ...c32(1), 0x6a, ...set(2),
            0x0c, 0x01, // br $L (continue, NOT exit!)
          0x0b,
          ...get(2), ...c32(1), 0x6a, ...set(2),
          0x0c, 0x00, // br $L
        0x0b,
      0x0b,
      ...get(2),
    ],
  );
  const rBadIfThenCont = verifyWasmModuleLeaf(badIfThenContinueMod, { profile: WASM32_LEAF_PROFILE });
  assert.equal(rBadIfThenCont.ok, false);
  assert.equal(rBadIfThenCont.code, "unbounded-loop");

  // Negative 5e: `if (i >=u len) { i += 1; br $L } else { i += 1 }; br $L` (if/else then arm continues) -> rejected!
  const badIfElseThenContMod = makeMemMod(
    [I32, I32],
    [I32],
    [[1, I32]], // 2=i
    [
      0x02, 0x40,
        0x03, 0x40,
          ...get(2), ...get(1), 0x4f, 0x04, 0x40,
            ...get(2), ...c32(1), 0x6a, ...set(2),
            0x0c, 0x01, // br $L
          0x05,
            ...get(2), ...c32(1), 0x6a, ...set(2),
          0x0b,
          0x0c, 0x00,
        0x0b,
      0x0b,
      ...get(2),
    ],
  );
  const rBadIfElseThenCont = verifyWasmModuleLeaf(badIfElseThenContMod, { profile: WASM32_LEAF_PROFILE });
  assert.equal(rBadIfElseThenCont.ok, false);
  assert.equal(rBadIfElseThenCont.code, "unbounded-loop");

  // Negative 5f: two counters in opposite phases (`a = 0`, `b = 0x80000000`) alternating two disjunctive
  // back edges forever (`(a <u 0x90000000) | (a <u 0x90000000)` wraps `b` to 0, then `(b <u 0x90000000) | (b <u 0x90000000)` wraps `a` to 0) -> MUST be rejected!
  const badAltPhaseMod = makeMemMod(
    [],
    [I32],
    [[2, I32]], // 0=a, 1=b
    [
      ...c32(0), ...set(0),
      ...c32(-0x80000000), ...set(1), // 0x80000000 unsigned
      0x03, 0x40,
        ...get(0), ...c32(1), 0x6a, ...set(0),
        ...get(1), ...c32(1), 0x6a, ...set(1),
        // Back edge 1: (a <u 0x90000000) | (a <u 0x90000000)
        ...get(0), ...c32(-0x70000000), 0x49,
        ...get(0), ...c32(-0x70000000), 0x49,
        0x72,
        0x0d, 0x00,
        // Back edge 2: (b <u 0x90000000) | (b <u 0x90000000)
        ...get(1), ...c32(-0x70000000), 0x49,
        ...get(1), ...c32(-0x70000000), 0x49,
        0x72,
        0x0d, 0x00,
      0x0b,
      ...get(0),
    ],
    { omitMemory: true },
  );
  const rBadAltPhase = verifyWasmModuleLeaf(badAltPhaseMod, { profile: WASM32_KERNEL_PROFILE });
  assert.equal(rBadAltPhase.ok, false);
  assert.equal(rBadAltPhase.code, "unbounded-loop");

  // Negative 5g: four counters across two disjunctive back edges where edge 2's iteration count wraps edge 1's counters -> rejected!
  const badCrossEdgeWrapMod = makeMemMod(
    [],
    [I32],
    [[4, I32]], // 0=a, 1=b, 2=c, 3=d
    [
      ...c32(0x1000), ...set(0),
      ...c32(0x1000), ...set(1),
      ...c32(0), ...set(2),
      ...c32(0), ...set(3),
      0x03, 0x40,
        ...get(0), ...c32(1), 0x6a, ...set(0),
        ...get(1), ...c32(1), 0x6a, ...set(1),
        ...get(2), ...c32(1), 0x6a, ...set(2),
        ...get(3), ...c32(1), 0x6a, ...set(3),
        ...get(0), ...c32(0x2000), 0x49,
        ...get(1), ...c32(0x2000), 0x49,
        0x72,
        0x0d, 0x00,
        ...get(2), ...c32(-0x100), 0x49, // 0xffffff00 unsigned
        ...get(3), ...c32(-0x100), 0x49,
        0x72,
        0x0d, 0x00,
      0x0b,
      ...get(0),
    ],
    { omitMemory: true },
  );
  const rBadCrossWrap = verifyWasmModuleLeaf(badCrossEdgeWrapMod, { profile: WASM32_KERNEL_PROFILE });
  assert.equal(rBadCrossWrap.ok, false);
  assert.equal(rBadCrossWrap.code, "unbounded-loop");

  // Negative 5h: signed cross-variable disjunction `(a <s 100) | (b <u 0x90000000)` where `a` crosses 0x7fffffff into negative -> rejected!
  const badSignedCrossDisjMod = makeMemMod(
    [],
    [I32],
    [[2, I32]], // 0=a, 1=b
    [
      0x03, 0x40,
        ...get(0), ...c32(1), 0x6a, ...set(0),
        ...get(1), ...c32(1), 0x6a, ...set(1),
        ...get(0), ...c32(100), 0x48, // i32.lt_s
        ...get(1), ...c32(-0x70000000), 0x49, // i32.lt_u 0x90000000
        0x72,
        0x0d, 0x00,
      0x0b,
      ...get(0),
    ],
    { omitMemory: true },
  );
  const rBadSignedCross = verifyWasmModuleLeaf(badSignedCrossDisjMod, { profile: WASM32_KERNEL_PROFILE });
  assert.equal(rBadSignedCross.ok, false);
  assert.equal(rBadSignedCross.code, "unbounded-loop");

  // Negative 5i: two counters near UINT_MAX (`0xfffffffe`) with wrapping offset guards
  // `((a + 4) <u 100) | ((b + 4) <u 100)` — raw counter bound would give 0 iters while `a + 4`
  // wraps to 3 < 100 and loops past UINT_MAX -> MUST be rejected!
  const badOffsetNearMaxDisjMod = makeMemMod(
    [],
    [I32],
    [[2, I32]], // 0=a, 1=b
    [
      ...c32(-2), ...set(0), // 0xfffffffe unsigned
      ...c32(-2), ...set(1), // 0xfffffffe unsigned
      0x03, 0x40,
        ...get(0), ...c32(1), 0x6a, ...set(0),
        ...get(1), ...c32(1), 0x6a, ...set(1),
        ...get(0), ...c32(4), 0x6a, ...c32(100), 0x49, // (a + 4) <u 100
        ...get(1), ...c32(4), 0x6a, ...c32(100), 0x49, // (b + 4) <u 100
        0x72, // |
        0x0d, 0x00,
      0x0b,
      ...get(0),
    ],
    { omitMemory: true },
  );
  const rBadOffNearMax = verifyWasmModuleLeaf(badOffsetNearMaxDisjMod, { profile: WASM32_KERNEL_PROFILE });
  assert.equal(rBadOffNearMax.ok, false);
  assert.equal(rBadOffNearMax.code, "unbounded-loop");
});

// ---------------------------------------------------------------------------
// 6. Fuel-guarded `br_table` dispatch loops
// ---------------------------------------------------------------------------

test("fuel-guarded br_table loops: interpreter dispatch loop verifies and executes; unguarded/post-step br_table refused", () => {
  // Positive 6a: fuel-guarded bytecode interpreter loop with `br_table` targeting cases, `$dispatch`, and `$exit`
  const fuelBrTableMod = makeMemMod(
    [I32, I32],
    [I32],
    [[4, I32]], // 2=fuel, 3=pc, 4=acc, 5=op
    [
      ...get(1), ...set(2), // fuel = len
      0x02, 0x40, // block $exit
        0x03, 0x40, // loop $dispatch
          ...get(2), 0x45, 0x0d, 0x01, // br_if $exit (fuel == 0)
          ...get(2), ...c32(1), 0x6b, ...set(2), // fuel -= 1 BEFORE br_table!
          ...get(3), ...get(1), 0x4f, 0x0d, 0x01, // br_if $exit (pc >=u len)
          ...get(0), ...get(3), 0x6a, 0x2d, 0x00, 0x00, ...set(5), // op = load8(ptr + pc)
          ...get(3), ...c32(1), 0x6a, ...set(3), // pc += 1
          0x02, 0x40, // block $c1
            0x02, 0x40, // block $c0
              ...get(5),
              0x0e, 0x03, 0x00, 0x01, 0x02, 0x03, // br_table [$c0, $c1, $dispatch] default=$exit
            0x0b, // $c0: acc += 10
            ...get(4), ...c32(10), 0x6a, ...set(4),
            0x0c, 0x01, // br $dispatch
          0x0b, // $c1: acc += 100
          ...get(4), ...c32(100), 0x6a, ...set(4),
          0x0c, 0x00, // br $dispatch
        0x0b,
      0x0b,
      ...get(4),
    ],
  );
  const rFuel = verifyWasmModuleLeaf(fuelBrTableMod, { profile: WASM32_LEAF_PROFILE });
  assert.equal(rFuel.ok, true, rFuel.message);

  // Execute interpreter dispatch: ops [0 (+10), 2 (nop -> $dispatch), 1 (+100), 3 (halt -> $exit), 0] -> 110
  const decFuel = decodeWasmModule(new Uint8Array(fuelBrTableMod));
  assert.equal(decFuel.ok, true);
  if (decFuel.ok) {
    const inst = instantiateModule(decFuel.module);
    assert.equal(inst.ok, true);
    if (inst.ok) {
      const mem = inst.instance.memories[0]!.bytes;
      mem.set([0, 2, 1, 3, 0], 0);
      const res = callExport(inst.instance, "run", [i32Val(0), i32Val(5)]);
      assert.equal(res.status, "returned");
      if (res.status === "returned") {
        assert.equal(res.values[0]!.tag, VAL_I32);
        assert.equal(res.values[0]!.a | 0, 110);
      }
    }
  }

  // Negative 6a: `br_table` jumps directly to `$dispatch` BEFORE `fuel -= 1` -> refused `unbounded-loop`!
  const badPostFuelBrTableMod = makeMemMod(
    [I32, I32],
    [I32],
    [[2, I32]], // 2=fuel, 3=op
    [
      ...get(1), ...set(2),
      0x02, 0x40,
        0x03, 0x40,
          ...get(2), 0x45, 0x0d, 0x01, // br_if $exit (fuel == 0)
          0x02, 0x40,
            ...get(3),
            0x0e, 0x02, 0x00, 0x01, 0x02, // arm 1 jumps to $dispatch BEFORE fuel -= 1!
          0x0b,
          ...get(2), ...c32(1), 0x6b, ...set(2),
          0x0c, 0x00,
        0x0b,
      0x0b,
      ...get(2),
    ],
  );
  const rBadPostFuel = verifyWasmModuleLeaf(badPostFuelBrTableMod, { profile: WASM32_LEAF_PROFILE });
  assert.equal(rBadPostFuel.ok, false);
  assert.equal(rBadPostFuel.code, "unbounded-loop");

  // Negative 6b: `br_table` with `fuel -= 2` and `fuel == 0` guard -> underflows -> refused `loop-wrap-unsafe`!
  const badFuelStep2Mod = makeMemMod(
    [I32, I32],
    [I32],
    [[1, I32]], // 2=fuel
    [
      ...get(1), ...set(2),
      0x02, 0x40,
        0x03, 0x40,
          ...get(2), 0x45, 0x0d, 0x01,
          ...get(2), ...c32(2), 0x6b, ...set(2), // fuel -= 2 with == 0 guard!
          ...get(2),
          0x0e, 0x01, 0x00, 0x01,
        0x0b,
      0x0b,
      ...get(2),
    ],
  );
  const rBadStep2 = verifyWasmModuleLeaf(badFuelStep2Mod, { profile: WASM32_LEAF_PROFILE });
  assert.equal(rBadStep2.ok, false);
  assert.equal(rBadStep2.code, "loop-wrap-unsafe");
});

// ---------------------------------------------------------------------------
// 7. `i64` termination bound decoupling from `mem0MinBytes`
// ---------------------------------------------------------------------------

test("i64 bound decoupling: compute loops > mem0MinBytes verify (including zero-memory pure modules); unbounded i64 still refused", () => {
  // Positive 7a: pure zero-memory module (`mem0MinBytes === 0`) with `for (i = 0_i64; i <u 1_000_000_i64; i += 1)`
  const pureI64LoopMod = makeMemMod(
    [],
    [I64],
    [[2, I64]], // 0=i, 1=acc
    [
      0x03, 0x40,
        ...get(1), ...get(0), 0x7c, ...set(1),
        ...get(0), ...c64(1n), 0x7c, ...tee(0),
        ...c64(1_000_000n), 0x54, 0x0d, 0x00, // i <u 1_000_000
      0x0b,
      ...get(1),
    ],
    { omitMemory: true },
  );
  const rPure64 = verifyWasmModuleLeaf(pureI64LoopMod, { profile: WASM32_KERNEL_PROFILE });
  assert.equal(rPure64.ok, true, rPure64.message);

  // Positive 7b: 1-page memory (`mem0MinBytes = 65536`) with guarded i64 param `n <= 10_000_000`
  const guardedI64ParamMod = makeMemMod(
    [I64],
    [I64],
    [[1, I64]], // 0=n, 1=i
    [
      ...get(0), ...c64(10_000_000n), 0x56, 0x04, 0x40, ...c64(0n), 0x0f, 0x0b, // if (n >u 10_000_000) return 0
      0x02, 0x40,
        0x03, 0x40,
          ...get(1), ...get(0), 0x5a, 0x0d, 0x01, // br_if $exit (i >=u n)
          ...get(1), ...c64(1n), 0x7c, ...set(1),
          0x0c, 0x00,
        0x0b,
      0x0b,
      ...get(1),
    ],
    { memory64: true, minPages: 1, maxPages: 1 },
  );
  const rGuarded64 = verifyWasmModuleLeaf(guardedI64ParamMod, { profile: WASM64_LEAF_PROFILE });
  assert.equal(rGuarded64.ok, true, rGuarded64.message);

  // Positive 7c: i64 countdown from 1_000_000 on 1-page memory (`mem0MinBytes = 65536`)
  const i64CountdownMod = makeMemMod(
    [],
    [I64],
    [[1, I64]],
    [
      ...c64(1_000_000n), ...set(0),
      0x03, 0x40,
        ...get(0), ...c64(1n), 0x7d, ...tee(0),
        ...c64(0n), 0x56, 0x0d, 0x00, // v >u 0
      0x0b,
      ...get(0),
    ],
    { memory64: true, minPages: 1, maxPages: 1 },
  );
  const rCd64 = verifyWasmModuleLeaf(i64CountdownMod, { profile: WASM64_LEAF_PROFILE });
  assert.equal(rCd64.ok, true, rCd64.message);

  // Negative 7a: huge i64 constant `0x10_0000_0000_0000` (> U32_MAX, ~4.5e15 steps) -> refused `unbounded-loop`!
  const hugeI64ConstMod = makeMemMod(
    [],
    [I64],
    [[1, I64]],
    [
      0x03, 0x40,
        ...get(0), ...c64(1n), 0x7c, ...tee(0),
        ...c64(0x10_0000_0000_0000n), 0x54, 0x0d, 0x00,
      0x0b,
      ...get(0),
    ],
    { omitMemory: true },
  );
  const rHuge64 = verifyWasmModuleLeaf(hugeI64ConstMod, { profile: WASM32_KERNEL_PROFILE });
  assert.equal(rHuge64.ok, false);
  assert.equal(rHuge64.code, "unbounded-loop");

  // Negative 7b: unbounded i64 param `n` without upper guard -> refused `unbounded-loop`!
  const unboundedI64ParamMod = makeMemMod(
    [I64],
    [I64],
    [[1, I64]],
    [
      0x02, 0x40,
        0x03, 0x40,
          ...get(1), ...get(0), 0x5a, 0x0d, 0x01,
          ...get(1), ...c64(1n), 0x7c, ...set(1),
          0x0c, 0x00,
        0x0b,
      0x0b,
      ...get(1),
    ],
    { omitMemory: true },
  );
  const rUnb64 = verifyWasmModuleLeaf(unboundedI64ParamMod, { profile: WASM32_KERNEL_PROFILE });
  assert.equal(rUnb64.ok, false);
  assert.equal(rUnb64.code, "unbounded-loop");

  // Standalone leaf API & CLI check (exercises both Node and `dist/zero` under `ZERO_BIN=dist/zero`).
  const leafBody = [
    0x01, 0x01, I64, // 1 local i64 (local 2)
    0x03, 0x40,
      ...get(2), ...c64(1n), 0x7c, ...tee(2),
      ...c64(500_000n), 0x54, 0x0d, 0x00,
    0x0b,
    ...c32(0),
    0x0b,
  ];
  const leafRes = verifyWasmLeaf(leafBody);
  assert.equal(leafRes.ok, true, leafRes.message);

  const dir = mkdtempSync(join(tmpdir(), "zl-wasm-loop-gen-"));
  try {
    const okPath = join(dir, "ok.wasm");
    const badPath = join(dir, "bad.wasm");
    writeFileSync(okPath, new Uint8Array(pureI64LoopMod));
    writeFileSync(badPath, new Uint8Array(hugeI64ConstMod));
    const cliOk = runCli(["verify-wasm-leaf", "--wasm", okPath, "--profile", WASM32_KERNEL_PROFILE.id, "--json"]);
    assert.equal(cliOk.status, 0, cliOk.stderr);
    const cliBad = runCli(["verify-wasm-leaf", "--wasm", badPath, "--profile", WASM32_KERNEL_PROFILE.id, "--json"]);
    assert.equal(cliBad.status, 1, cliBad.stdout);
    const parsedBad = JSON.parse(cliBad.stdout) as { ok: boolean; code: string };
    assert.equal(parsedBad.ok, false);
    assert.equal(parsedBad.code, "unbounded-loop");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
