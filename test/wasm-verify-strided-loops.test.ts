/**
 * Tests for strided induction loops, SIMD v128 copy loops, and dominating-guard
 * bounds verification in `zero verify-wasm-leaf` (`src/wasm/verify-leaf.ts`).
 */
import assert from "node:assert/strict";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";

import {
  WASM32_BROWSER_PROFILE,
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
  while (true) {
    const b = v & 0x7f;
    v >>= 7;
    const done = (v === 0 && (b & 0x40) === 0) || (v === -1 && (b & 0x40) !== 0);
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

function makeBrowserMod(
  params: readonly number[],
  results: readonly number[],
  localDecls: readonly (readonly [number, number])[],
  body: readonly number[],
  pages: number = 1,
): number[] {
  return wasm(
    sec(1, [1, ...funcType(params, results)]),
    sec(3, [1, 0]),
    sec(5, [1, 0x01, ...uleb(pages), ...uleb(pages)]),
    sec(7, [
      2,
      ...encStr("memory"), 0x02, 0,
      ...encStr("run"), 0x00, 0,
    ]),
    sec(10, [1, ...codeBody(localDecls, body)]),
  );
}

const get = (l: number): number[] => [0x20, ...uleb(l)];
const set = (l: number): number[] => [0x21, ...uleb(l)];
const tee = (l: number): number[] => [0x22, ...uleb(l)];
const c32 = (n: number): number[] => [0x41, ...sleb(n)];

test("positive: strided 4-byte ascending copy loop with dominating guards and scalar tail verifies", () => {
  // fn(src=0, dst=1, n=2) -> i32; locals: 3=i, 4=tmp
  // Dominating guards:
  //   tmp = src + n; if (tmp <u src || tmp >u 65536) return -1
  //   tmp = dst + n; if (tmp <u dst || tmp >u 65536) return -1
  // Loop 1: while (i + 4 <=u n) { i32.store(dst + i, i32.load(src + i)); i += 4; }
  // Loop 2: while (i <u n) { i32.store8(dst + i, i32.load8_u(src + i)); i += 1; }
  const body = [
    ...get(0), ...get(2), 0x6a, ...set(4),
    ...get(4), ...get(0), 0x49, ...get(4), ...c32(65536), 0x4b, 0x72,
    0x04, 0x40, ...c32(-1), 0x0f, 0x0b,

    ...get(1), ...get(2), 0x6a, ...set(4),
    ...get(4), ...get(1), 0x49, ...get(4), ...c32(65536), 0x4b, 0x72,
    0x04, 0x40, ...c32(-1), 0x0f, 0x0b,

    0x02, 0x40,
      0x03, 0x40,
        ...get(3), ...c32(4), 0x6a, ...get(2), 0x4b, // (i + 4) >u n
        0x0d, 0x01,
        ...get(1), ...get(3), 0x6a,
        ...get(0), ...get(3), 0x6a,
        0x28, 0x00, 0x00, // i32.load
        0x36, 0x00, 0x00, // i32.store
        ...get(3), ...c32(4), 0x6a, ...set(3),
        0x0c, 0x00,
      0x0b,
    0x0b,

    0x02, 0x40,
      0x03, 0x40,
        ...get(3), ...get(2), 0x4f, // i >=u n
        0x0d, 0x01,
        ...get(1), ...get(3), 0x6a,
        ...get(0), ...get(3), 0x6a,
        0x2d, 0x00, 0x00, // i32.load8_u
        0x3a, 0x00, 0x00, // i32.store8
        ...get(3), ...c32(1), 0x6a, ...set(3),
        0x0c, 0x00,
      0x0b,
    0x0b,
    ...get(3),
  ];

  const mod = makeBrowserMod([I32, I32, I32], [I32], [[2, I32]], body, 1);
  const res = verifyWasmModuleLeaf(mod, { profile: WASM32_BROWSER_PROFILE, assumeLeafAbi: false });
  assert.equal(res.ok, true, `${res.code}: ${res.message}`);
  assert.equal(res.facts?.loops, 2);
  assert.equal(res.facts?.boundedLoops, 2);
});

test("positive: strided 4-byte copy loop using negated i32.eqz guard, subtraction guard, and aligned-limit mask verifies", () => {
  // Variant A: subtraction guard `if (src >u 65536) return -1; if (n >u 65536 - src) return -1;`
  // plus `br_if $exit (i32.eqz ((i + 4) <=u n))`.
  const bodySubEqz = [
    ...get(0), ...c32(65536), 0x4b, 0x04, 0x40, ...c32(-1), 0x0f, 0x0b,
    ...get(2), ...c32(65536), ...get(0), 0x6b, 0x4b, 0x04, 0x40, ...c32(-1), 0x0f, 0x0b,
    ...get(1), ...c32(65536), 0x4b, 0x04, 0x40, ...c32(-1), 0x0f, 0x0b,
    ...get(2), ...c32(65536), ...get(1), 0x6b, 0x4b, 0x04, 0x40, ...c32(-1), 0x0f, 0x0b,

    0x02, 0x40,
      0x03, 0x40,
        ...get(3), ...c32(4), 0x6a, ...get(2), 0x4d, 0x45, // i32.eqz((i + 4) <=u n)
        0x0d, 0x01,
        ...get(1), ...get(3), 0x6a,
        ...get(0), ...get(3), 0x6a,
        0x28, 0x00, 0x00,
        0x36, 0x00, 0x00,
        ...get(3), ...c32(4), 0x6a, ...set(3),
        0x0c, 0x00,
      0x0b,
    0x0b,
    ...get(3),
  ];
  const modA = makeBrowserMod([I32, I32, I32], [I32], [[1, I32]], bodySubEqz, 1);
  const resA = verifyWasmModuleLeaf(modA, { profile: WASM32_BROWSER_PROFILE, assumeLeafAbi: false });
  assert.equal(resA.ok, true, `sub+eqz failed: ${resA.code}: ${resA.message}`);

  // Variant B: aligned-limit mask `limit = n & -4; while (i <u limit) { i32.load/store; i += 4; }` + scalar tail
  // params: src=0, dst=1, n=2; locals: i=3, limit=4, tmp=5
  const bodyAlignedMask = [
    ...get(0), ...get(2), 0x6a, ...set(5),
    ...get(5), ...get(0), 0x49, ...get(5), ...c32(65536), 0x4b, 0x72,
    0x04, 0x40, ...c32(-1), 0x0f, 0x0b,

    ...get(1), ...get(2), 0x6a, ...set(5),
    ...get(5), ...get(1), 0x49, ...get(5), ...c32(65536), 0x4b, 0x72,
    0x04, 0x40, ...c32(-1), 0x0f, 0x0b,

    ...get(2), ...c32(-4), 0x71, ...set(4), // limit = n & -4 (alignMod = 4)

    0x02, 0x40,
      0x03, 0x40,
        ...get(3), ...get(4), 0x4f, // i >=u limit
        0x0d, 0x01,
        ...get(1), ...get(3), 0x6a,
        ...get(0), ...get(3), 0x6a,
        0x28, 0x00, 0x00,
        0x36, 0x00, 0x00,
        ...get(3), ...c32(4), 0x6a, ...set(3),
        0x0c, 0x00,
      0x0b,
    0x0b,

    0x02, 0x40,
      0x03, 0x40,
        ...get(3), ...get(2), 0x4f, // i >=u n
        0x0d, 0x01,
        ...get(1), ...get(3), 0x6a,
        ...get(0), ...get(3), 0x6a,
        0x2d, 0x00, 0x00,
        0x3a, 0x00, 0x00,
        ...get(3), ...c32(1), 0x6a, ...set(3),
        0x0c, 0x00,
      0x0b,
    0x0b,
    ...get(3),
  ];
  const modB = makeBrowserMod([I32, I32, I32], [I32], [[3, I32]], bodyAlignedMask, 1);
  const resB = verifyWasmModuleLeaf(modB, { profile: WASM32_BROWSER_PROFILE, assumeLeafAbi: false });
  assert.equal(resB.ok, true, `aligned-limit mask failed: ${resB.code}: ${resB.message}`);
});

test("positive: two-pointer ascending 4-byte copy loop with dual header guards verifies", () => {
  // params: ip=0, src_end=1, op=2, dst_end=3
  const body = [
    ...get(1), ...c32(65536), 0x4b, 0x04, 0x40, ...c32(-1), 0x0f, 0x0b,
    ...get(3), ...c32(65536), 0x4b, 0x04, 0x40, ...c32(-1), 0x0f, 0x0b,
    ...get(0), ...get(1), 0x4b, 0x04, 0x40, ...c32(-1), 0x0f, 0x0b,
    ...get(2), ...get(3), 0x4b, 0x04, 0x40, ...c32(-1), 0x0f, 0x0b,

    0x02, 0x40,
      0x03, 0x40,
        ...get(0), ...c32(4), 0x6a, ...get(1), 0x4b, // ip + 4 >u src_end
        ...get(2), ...c32(4), 0x6a, ...get(3), 0x4b, // op + 4 >u dst_end
        0x72, // ||
        0x0d, 0x01,
        ...get(2), ...get(0), 0x28, 0x00, 0x00, 0x36, 0x00, 0x00,
        ...get(0), ...c32(4), 0x6a, ...set(0),
        ...get(2), ...c32(4), 0x6a, ...set(2),
        0x0c, 0x00,
      0x0b,
    0x0b,
    ...get(2),
  ];
  const mod = makeBrowserMod([I32, I32, I32, I32], [I32], [], body, 1);
  const res = verifyWasmModuleLeaf(mod, { profile: WASM32_BROWSER_PROFILE, assumeLeafAbi: false });
  assert.equal(res.ok, true, `${res.code}: ${res.message}`);
});

test("positive: SIMD v128 16-byte indexed, aligned-limit, and lockstep countdown copy loops with scalar tail verify", () => {
  // 1. Indexed v128 loop (`i + 16 <=u n`) + scalar tail (`i <u n`)
  const bodyIndexedSimd = [
    ...get(0), ...get(2), 0x6a, ...set(4),
    ...get(4), ...get(0), 0x49, ...get(4), ...c32(65536), 0x4b, 0x72,
    0x04, 0x40, ...c32(-1), 0x0f, 0x0b,

    ...get(1), ...get(2), 0x6a, ...set(4),
    ...get(4), ...get(1), 0x49, ...get(4), ...c32(65536), 0x4b, 0x72,
    0x04, 0x40, ...c32(-1), 0x0f, 0x0b,

    0x02, 0x40,
      0x03, 0x40,
        ...get(3), ...c32(16), 0x6a, ...get(2), 0x4b, // (i + 16) >u n
        0x0d, 0x01,
        ...get(1), ...get(3), 0x6a,
        ...get(0), ...get(3), 0x6a,
        0xfd, 0x00, 0x00, 0x00, // v128.load
        0xfd, 0x0b, 0x00, 0x00, // v128.store
        ...get(3), ...c32(16), 0x6a, ...set(3),
        0x0c, 0x00,
      0x0b,
    0x0b,

    0x02, 0x40,
      0x03, 0x40,
        ...get(3), ...get(2), 0x4f,
        0x0d, 0x01,
        ...get(1), ...get(3), 0x6a,
        ...get(0), ...get(3), 0x6a,
        0x2d, 0x00, 0x00,
        0x3a, 0x00, 0x00,
        ...get(3), ...c32(1), 0x6a, ...set(3),
        0x0c, 0x00,
      0x0b,
    0x0b,
    ...get(3),
  ];
  const modSimd1 = makeBrowserMod([I32, I32, I32], [I32], [[2, I32]], bodyIndexedSimd, 1);
  const res1 = verifyWasmModuleLeaf(modSimd1, { profile: WASM32_BROWSER_PROFILE, assumeLeafAbi: false });
  assert.equal(res1.ok, true, `indexed v128 failed: ${res1.code}: ${res1.message}`);
  assert.equal(res1.facts?.usesSimd, true);

  // 2. Aligned-limit v128 loop (`limit = n & -16`, `i <u limit`) + scalar tail
  const bodyAlignedSimd = [
    ...get(0), ...get(2), 0x6a, ...set(5),
    ...get(5), ...get(0), 0x49, ...get(5), ...c32(65536), 0x4b, 0x72,
    0x04, 0x40, ...c32(-1), 0x0f, 0x0b,

    ...get(1), ...get(2), 0x6a, ...set(5),
    ...get(5), ...get(1), 0x49, ...get(5), ...c32(65536), 0x4b, 0x72,
    0x04, 0x40, ...c32(-1), 0x0f, 0x0b,

    ...get(2), ...c32(-16), 0x71, ...set(4), // limit = n & -16 (alignMod = 16)

    0x02, 0x40,
      0x03, 0x40,
        ...get(3), ...get(4), 0x4f, // i >=u limit
        0x0d, 0x01,
        ...get(1), ...get(3), 0x6a,
        ...get(0), ...get(3), 0x6a,
        0xfd, 0x00, 0x00, 0x00,
        0xfd, 0x0b, 0x00, 0x00,
        ...get(3), ...c32(16), 0x6a, ...set(3),
        0x0c, 0x00,
      0x0b,
    0x0b,
    ...get(3),
  ];
  const modSimd2 = makeBrowserMod([I32, I32, I32], [I32], [[3, I32]], bodyAlignedSimd, 1);
  const res2 = verifyWasmModuleLeaf(modSimd2, { profile: WASM32_BROWSER_PROFILE, assumeLeafAbi: false });
  assert.equal(res2.ok, true, `aligned-limit v128 failed: ${res2.code}: ${res2.message}`);

  // 3. Lockstep countdown 2x-unrolled v128 (stride 32, offsets 0 & 16) + 16-byte + 1-byte tail
  // params: ip=0, op=1, rem=2; local: tmp=3
  const bodyLockstepSimd = [
    ...get(0), ...get(2), 0x6a, ...set(3),
    ...get(3), ...get(0), 0x49, ...get(3), ...c32(65536), 0x4b, 0x72,
    0x04, 0x40, ...c32(-1), 0x0f, 0x0b,

    ...get(1), ...get(2), 0x6a, ...set(3),
    ...get(3), ...get(1), 0x49, ...get(3), ...c32(65536), 0x4b, 0x72,
    0x04, 0x40, ...c32(-1), 0x0f, 0x0b,

    // 32-byte bottom-tested loop
    ...get(2), ...c32(32), 0x4f,
    0x04, 0x40,
      0x03, 0x40,
        ...get(1), ...get(0), 0xfd, 0x00, 0x00, 0x00, 0xfd, 0x0b, 0x00, 0x00,
        ...get(1), ...get(0), 0xfd, 0x00, 0x00, 0x10, 0xfd, 0x0b, 0x00, 0x10,
        ...get(0), ...c32(32), 0x6a, ...set(0),
        ...get(1), ...c32(32), 0x6a, ...set(1),
        ...get(2), ...c32(32), 0x6b, ...tee(2),
        ...c32(32), 0x4f,
        0x0d, 0x00,
      0x0b,
    0x0b,

    // 16-byte top-tested loop
    0x02, 0x40,
      0x03, 0x40,
        ...get(2), ...c32(16), 0x49,
        0x0d, 0x01,
        ...get(1), ...get(0), 0xfd, 0x00, 0x00, 0x00, 0xfd, 0x0b, 0x00, 0x00,
        ...get(0), ...c32(16), 0x6a, ...set(0),
        ...get(1), ...c32(16), 0x6a, ...set(1),
        ...get(2), ...c32(16), 0x6b, ...set(2),
        0x0c, 0x00,
      0x0b,
    0x0b,

    // 1-byte scalar tail loop
    ...get(2),
    0x04, 0x40,
      0x03, 0x40,
        ...get(1), ...get(0), 0x2d, 0x00, 0x00, 0x3a, 0x00, 0x00,
        ...get(0), ...c32(1), 0x6a, ...set(0),
        ...get(1), ...c32(1), 0x6a, ...set(1),
        ...get(2), ...c32(1), 0x6b, ...tee(2),
        0x0d, 0x00,
      0x0b,
    0x0b,
    ...get(1),
  ];
  const modSimd3 = makeBrowserMod([I32, I32, I32], [I32], [[1, I32]], bodyLockstepSimd, 1);
  const res3 = verifyWasmModuleLeaf(modSimd3, { profile: WASM32_BROWSER_PROFILE, assumeLeafAbi: false });
  assert.equal(res3.ok, true, `lockstep v128 failed: ${res3.code}: ${res3.message}`);
  assert.equal(res3.facts?.loops, 3);
  assert.equal(res3.facts?.boundedLoops, 3);
  assert.equal(res3.facts?.usesSimd, true);
});

test("positive: dominating-guard unmasked access with self-offset wrap check and CLI verify-wasm-leaf", () => {
  // fn(addr=0) -> i32: if ((addr + 4) <u addr || (addr + 4) >u 65536) return -1; return i32.load(addr)
  const body = [
    ...get(0), ...c32(4), 0x6a, ...get(0), 0x49,
    ...get(0), ...c32(4), 0x6a, ...c32(65536), 0x4b,
    0x72,
    0x04, 0x40, ...c32(-1), 0x0f, 0x0b,
    ...get(0), 0x28, 0x00, 0x00,
  ];
  const mod = makeBrowserMod([I32], [I32], [], body, 1);
  const res = verifyWasmModuleLeaf(mod, { profile: WASM32_BROWSER_PROFILE, assumeLeafAbi: false });
  assert.equal(res.ok, true, `${res.code}: ${res.message}`);

  // Also check end-to-end CLI on the same browser module.
  const dir = mkdtempSync(join(tmpdir(), "zerolang-wasm-strided-cli-"));
  try {
    const wasmPath = join(dir, "dom-guard.wasm");
    writeFileSync(wasmPath, Buffer.from(mod));
    const cli = runCli(["verify-wasm-leaf", "--wasm", wasmPath, "--profile", "zerolang-wasm32-browser-v1", "--json"]);
    assert.equal(cli.status, 0, cli.stdout + cli.stderr);
    const parsed = JSON.parse(cli.stdout) as { ok: boolean; code: string };
    assert.equal(parsed.ok, true);
    assert.equal(parsed.code, "verified");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("negative: wrapping strided loops, missing guards, and off-by-one accesses fail closed", () => {
  // Neg 1: strided +4 against unbounded upper limit `n` -> loop-wrap-unsafe
  const negUnboundedStride = makeBrowserMod(
    [I32],
    [I32],
    [[1, I32]],
    [
      0x02, 0x40,
        0x03, 0x40,
          ...get(1), ...c32(4), 0x6a, ...get(0), 0x4b, // (i + 4) >u arbitrary_u32
          0x0d, 0x01,
          ...get(1), ...c32(4), 0x6a, ...set(1),
          0x0c, 0x00,
        0x0b,
      0x0b,
      ...get(1),
    ],
  );
  assert.equal(
    verifyWasmModuleLeaf(negUnboundedStride, { profile: WASM32_BROWSER_PROFILE, assumeLeafAbi: false }).code,
    "loop-wrap-unsafe",
    "Neg 1: strided +4 against unbounded n rejected",
  );

  // Neg 2: strided +4 with n bounded to U32_MAX - 2 (0xfffffffd) can still wrap 32 bits -> loop-wrap-unsafe
  const negNearMaxWrap = makeBrowserMod(
    [I32],
    [I32],
    [[1, I32]],
    [
      ...get(0), ...c32(-3), 0x4b, 0x04, 0x40, ...c32(-1), 0x0f, 0x0b, // n <=u 0xfffffffd
      0x02, 0x40,
        0x03, 0x40,
          ...get(1), ...c32(4), 0x6a, ...get(0), 0x4b,
          0x0d, 0x01,
          ...get(1), ...c32(4), 0x6a, ...set(1),
          0x0c, 0x00,
        0x0b,
      0x0b,
      ...get(1),
    ],
  );
  assert.equal(
    verifyWasmModuleLeaf(negNearMaxWrap, { profile: WASM32_BROWSER_PROFILE, assumeLeafAbi: false }).code,
    "loop-wrap-unsafe",
    "Neg 2: strided +4 against U32_MAX - 2 rejected",
  );

  // Neg 3: missing entry bound on `i` when header checks `(i + 4) <=u n` (i = 0xfffffffc wraps to 0 <= n -> OOB load!)
  const negEntryWrap = makeBrowserMod(
    [I32, I32],
    [I32],
    [],
    [
      ...get(1), ...c32(65536), 0x4b, 0x04, 0x40, ...c32(-1), 0x0f, 0x0b, // n <= 65536, but i (param 0) is unbounded!
      0x02, 0x40,
        0x03, 0x40,
          ...get(0), ...c32(4), 0x6a, ...get(1), 0x4b,
          0x0d, 0x01,
          ...get(0), 0x28, 0x00, 0x00, 0x1a, // i32.load(0xfffffffc)!
          ...get(0), ...c32(4), 0x6a, ...set(0),
          0x0c, 0x00,
        0x0b,
      0x0b,
      ...get(0),
    ],
  );
  assert.equal(
    verifyWasmModuleLeaf(negEntryWrap, { profile: WASM32_BROWSER_PROFILE, assumeLeafAbi: false }).ok,
    false,
    "Neg 3: unbounded entry i with (i + 4) <=u n rejected",
  );

  // Neg 4: off-by-one guard `(i + 3) <=u n` with 4-byte `i32.load` -> memory-out-of-bounds
  const negOffByOne4 = makeBrowserMod(
    [I32, I32],
    [I32],
    [[2, I32]],
    [
      ...get(0), ...get(1), 0x6a, ...set(3),
      ...get(3), ...get(0), 0x49, ...get(3), ...c32(65536), 0x4b, 0x72,
      0x04, 0x40, ...c32(-1), 0x0f, 0x0b,

      0x02, 0x40,
        0x03, 0x40,
          ...get(2), ...c32(3), 0x6a, ...get(1), 0x4b, // (i + 3) >u n (off by 1!)
          0x0d, 0x01,
          ...get(0), ...get(2), 0x6a, 0x28, 0x00, 0x00, 0x1a,
          ...get(2), ...c32(4), 0x6a, ...set(2),
          0x0c, 0x00,
        0x0b,
      0x0b,
      ...get(2),
    ],
  );
  assert.equal(
    verifyWasmModuleLeaf(negOffByOne4, { profile: WASM32_BROWSER_PROFILE, assumeLeafAbi: false }).code,
    "memory-out-of-bounds",
    "Neg 4: off-by-one (i + 3 <= n) with i32.load rejected",
  );

  // Neg 5: off-by-one guard `(i + 15) <=u n` with 16-byte `v128.load` -> memory-out-of-bounds
  const negOffByOne16 = makeBrowserMod(
    [I32, I32],
    [I32],
    [[2, I32]],
    [
      ...get(0), ...get(1), 0x6a, ...set(3),
      ...get(3), ...get(0), 0x49, ...get(3), ...c32(65536), 0x4b, 0x72,
      0x04, 0x40, ...c32(-1), 0x0f, 0x0b,

      0x02, 0x40,
        0x03, 0x40,
          ...get(2), ...c32(15), 0x6a, ...get(1), 0x4b, // (i + 15) >u n (off by 1!)
          0x0d, 0x01,
          ...get(0), ...get(2), 0x6a, 0xfd, 0x00, 0x00, 0x00, 0x1a,
          ...get(2), ...c32(16), 0x6a, ...set(2),
          0x0c, 0x00,
        0x0b,
      0x0b,
      ...get(2),
    ],
  );
  assert.equal(
    verifyWasmModuleLeaf(negOffByOne16, { profile: WASM32_BROWSER_PROFILE, assumeLeafAbi: false }).code,
    "memory-out-of-bounds",
    "Neg 5: off-by-one (i + 15 <= n) with v128.load rejected",
  );

  // Neg 6: off-by-one unrolled `v128.load offset=17` under `rem >= 32` -> memory-out-of-bounds
  const negOffByOneUnroll = makeBrowserMod(
    [I32, I32],
    [I32],
    [[1, I32]],
    [
      ...get(0), ...get(1), 0x6a, ...set(2),
      ...get(2), ...get(0), 0x49, ...get(2), ...c32(65536), 0x4b, 0x72,
      0x04, 0x40, ...c32(-1), 0x0f, 0x0b,

      ...get(1), ...c32(32), 0x4f,
      0x04, 0x40,
        0x03, 0x40,
          ...get(0), 0xfd, 0x00, 0x00, 0x11, 0x1a, // offset=17 + width=16 = 33 > 32!
          ...get(0), ...c32(32), 0x6a, ...set(0),
          ...get(1), ...c32(32), 0x6b, ...tee(1),
          ...c32(32), 0x4f,
          0x0d, 0x00,
        0x0b,
      0x0b,
      ...get(0),
    ],
  );
  assert.equal(
    verifyWasmModuleLeaf(negOffByOneUnroll, { profile: WASM32_BROWSER_PROFILE, assumeLeafAbi: false }).code,
    "memory-out-of-bounds",
    "Neg 6: off-by-one memarg offset=17 under rem>=32 rejected",
  );

  // Neg 7: missing wrap check `s <u src` on `s = src + n; if (s >u 65536) return -1` -> memory-out-of-bounds
  const negMissingWrapCheck = makeBrowserMod(
    [I32, I32],
    [I32],
    [[1, I32]],
    [
      ...get(0), ...get(1), 0x6a, ...set(2),
      ...get(2), ...c32(65536), 0x4b, // missing `s <u src` wrap check!
      0x04, 0x40, ...c32(-1), 0x0f, 0x0b,
      ...get(0), 0x2d, 0x00, 0x00,
    ],
  );
  assert.equal(
    verifyWasmModuleLeaf(negMissingWrapCheck, { profile: WASM32_BROWSER_PROFILE, assumeLeafAbi: false }).code,
    "memory-out-of-bounds",
    "Neg 7: sum bounds check without wrap check rejected",
  );

  // Neg 8: missing `src <= 65536` before `n >u 65536 - src` (subtraction underflows!) -> memory-out-of-bounds
  const negSubUnderflow = makeBrowserMod(
    [I32, I32],
    [I32],
    [],
    [
      ...get(1), ...c32(65536), ...get(0), 0x6b, 0x4b, // 65536 - src underflows when src > 65536!
      0x04, 0x40, ...c32(-1), 0x0f, 0x0b,
      ...get(0), 0x2d, 0x00, 0x00,
    ],
  );
  assert.equal(
    verifyWasmModuleLeaf(negSubUnderflow, { profile: WASM32_BROWSER_PROFILE, assumeLeafAbi: false }).code,
    "memory-out-of-bounds",
    "Neg 8: unguarded (65536 - src) subtraction rejected",
  );

  // Neg 9: unaligned `i = 1` with `limit = n & -4` and `i <u limit` -> memory-out-of-bounds
  const negUnalignedIdx = makeBrowserMod(
    [I32, I32],
    [I32],
    [[3, I32]],
    [
      ...get(0), ...get(1), 0x6a, ...set(4),
      ...get(4), ...get(0), 0x49, ...get(4), ...c32(65536), 0x4b, 0x72,
      0x04, 0x40, ...c32(-1), 0x0f, 0x0b,

      ...get(1), ...c32(-4), 0x71, ...set(3), // limit = n & -4
      ...c32(1), ...set(2),                   // i = 1 (unaligned!)

      0x02, 0x40,
        0x03, 0x40,
          ...get(2), ...get(3), 0x4f, // i >=u limit
          0x0d, 0x01,
          ...get(0), ...get(2), 0x6a, 0x28, 0x00, 0x00, 0x1a, // i=5, limit=8 -> 5+4=9 > 8!
          ...get(2), ...c32(4), 0x6a, ...set(2),
          0x0c, 0x00,
        0x0b,
      0x0b,
      ...get(2),
    ],
  );
  assert.equal(
    verifyWasmModuleLeaf(negUnalignedIdx, { profile: WASM32_BROWSER_PROFILE, assumeLeafAbi: false }).code,
    "memory-out-of-bounds",
    "Neg 9: unaligned i=1 with limit=n&-4 rejected",
  );

  // Neg 10: unmasked `limit = n` with `i = 0, i += 16, i <u n` and `v128.load` -> memory-out-of-bounds
  const negUnmaskedLimitSimd = makeBrowserMod(
    [I32, I32],
    [I32],
    [[2, I32]],
    [
      ...get(0), ...get(1), 0x6a, ...set(3),
      ...get(3), ...get(0), 0x49, ...get(3), ...c32(65536), 0x4b, 0x72,
      0x04, 0x40, ...c32(-1), 0x0f, 0x0b,

      0x02, 0x40,
        0x03, 0x40,
          ...get(2), ...get(1), 0x4f, // i >=u n (n not 16-aligned!)
          0x0d, 0x01,
          ...get(0), ...get(2), 0x6a, 0xfd, 0x00, 0x00, 0x00, 0x1a,
          ...get(2), ...c32(16), 0x6a, ...set(2),
          0x0c, 0x00,
        0x0b,
      0x0b,
      ...get(2),
    ],
  );
  assert.equal(
    verifyWasmModuleLeaf(negUnmaskedLimitSimd, { profile: WASM32_BROWSER_PROFILE, assumeLeafAbi: false }).code,
    "memory-out-of-bounds",
    "Neg 10: unmasked n with i<n and v128.load rejected",
  );

  // Neg 11: mismatched lockstep steps (`ip += 8`, `rem -= 4`) -> rejected
  const negMismatchedLockstep = makeBrowserMod(
    [I32, I32],
    [I32],
    [[1, I32]],
    [
      ...get(0), ...get(1), 0x6a, ...set(2),
      ...get(2), ...get(0), 0x49, ...get(2), ...c32(65536), 0x4b, 0x72,
      0x04, 0x40, ...c32(-1), 0x0f, 0x0b,

      ...get(1), ...c32(4), 0x4f,
      0x04, 0x40,
        0x03, 0x40,
          ...get(0), 0x28, 0x00, 0x00, 0x1a,
          ...get(0), ...c32(8), 0x6a, ...set(0), // +8 > 4!
          ...get(1), ...c32(4), 0x6b, ...tee(1),
          ...c32(4), 0x4f,
          0x0d, 0x00,
        0x0b,
      0x0b,
      ...get(0),
    ],
  );
  assert.equal(
    verifyWasmModuleLeaf(negMismatchedLockstep, { profile: WASM32_BROWSER_PROFILE, assumeLeafAbi: false }).ok,
    false,
    "Neg 11: mismatched lockstep steps (ip+=8, rem-=4) rejected",
  );

  // Neg 12: bottom-tested countdown missing entry `rem >= 16` check -> rejected
  const negMissingEntryRem = makeBrowserMod(
    [I32, I32],
    [I32],
    [[1, I32]],
    [
      ...get(0), ...get(1), 0x6a, ...set(2),
      ...get(2), ...get(0), 0x49, ...get(2), ...c32(65536), 0x4b, 0x72,
      0x04, 0x40, ...c32(-1), 0x0f, 0x0b,

      // Missing `if (rem >=u 16)`!
      0x03, 0x40,
        ...get(0), 0xfd, 0x00, 0x00, 0x00, 0x1a,
        ...get(0), ...c32(16), 0x6a, ...set(0),
        ...get(1), ...c32(16), 0x6b, ...tee(1),
        ...c32(16), 0x4f,
        0x0d, 0x00,
      0x0b,
      ...get(0),
    ],
  );
  assert.equal(
    verifyWasmModuleLeaf(negMissingEntryRem, { profile: WASM32_BROWSER_PROFILE, assumeLeafAbi: false }).ok,
    false,
    "Neg 12: bottom-tested v128 countdown without entry rem>=16 rejected",
  );

  // Neg 13: lockstep loop updating `ip += 4` BEFORE `i32.load(ip)` -> rejected
  const negUpdateBeforeLoad = makeBrowserMod(
    [I32, I32],
    [I32],
    [[1, I32]],
    [
      ...get(0), ...get(1), 0x6a, ...set(2),
      ...get(2), ...get(0), 0x49, ...get(2), ...c32(65536), 0x4b, 0x72,
      0x04, 0x40, ...c32(-1), 0x0f, 0x0b,

      ...get(1), ...c32(4), 0x4f,
      0x04, 0x40,
        0x03, 0x40,
          ...get(0), ...c32(4), 0x6a, ...set(0), // updated BEFORE load!
          ...get(0), 0x28, 0x00, 0x00, 0x1a,     // reads past end when rem==4!
          ...get(1), ...c32(4), 0x6b, ...tee(1),
          ...c32(4), 0x4f,
          0x0d, 0x00,
        0x0b,
      0x0b,
      ...get(0),
    ],
  );
  assert.equal(
    verifyWasmModuleLeaf(negUpdateBeforeLoad, { profile: WASM32_BROWSER_PROFILE, assumeLeafAbi: false }).ok,
    false,
    "Neg 13: lockstep update before load rejected",
  );

  // Neg 14: missing `off >u op` check before `msrc = op - off` -> rejected
  const negMissingOffCheck = makeBrowserMod(
    [I32, I32, I32],
    [I32],
    [[2, I32]],
    [
      // params: op=0, off=1, mlen=2; locals: msrc=3, tmp=4
      ...get(0), ...get(2), 0x6a, ...set(4),
      ...get(4), ...get(0), 0x49, ...get(4), ...c32(65536), 0x4b, 0x72,
      0x04, 0x40, ...c32(-1), 0x0f, 0x0b,

      // Only checks off != 0, MISSING `off >u op`!
      ...get(1), 0x45, 0x04, 0x40, ...c32(-1), 0x0f, 0x0b,
      ...get(0), ...get(1), 0x6b, ...set(3), // op - off can underflow!

      ...get(2), ...c32(4), 0x4f,
      0x04, 0x40,
        0x03, 0x40,
          ...get(3), 0x28, 0x00, 0x00, 0x1a,
          ...get(3), ...c32(4), 0x6a, ...set(3),
          ...get(2), ...c32(4), 0x6b, ...tee(2),
          ...c32(4), 0x4f,
          0x0d, 0x00,
        0x0b,
      0x0b,
      ...get(3),
    ],
  );
  assert.equal(
    verifyWasmModuleLeaf(negMissingOffCheck, { profile: WASM32_BROWSER_PROFILE, assumeLeafAbi: false }).ok,
    false,
    "Neg 14: missing off <= op before op - off rejected",
  );

  // Neg 15: two-pointer loop guarding ONLY `ip + 4 <= src_end` (missing `op` guard!) -> memory-wrap-unsafe
  const negMissingSecondPtrGuard = makeBrowserMod(
    [I32, I32, I32, I32],
    [I32],
    [],
    [
      ...get(1), ...c32(65536), 0x4b, 0x04, 0x40, ...c32(-1), 0x0f, 0x0b,
      ...get(3), ...c32(65536), 0x4b, 0x04, 0x40, ...c32(-1), 0x0f, 0x0b,
      ...get(0), ...get(1), 0x4b, 0x04, 0x40, ...c32(-1), 0x0f, 0x0b,
      ...get(2), ...get(3), 0x4b, 0x04, 0x40, ...c32(-1), 0x0f, 0x0b,

      0x02, 0x40,
        0x03, 0x40,
          ...get(0), ...c32(4), 0x6a, ...get(1), 0x4b, // guards ip ONLY, NOT op!
          0x0d, 0x01,
          ...get(2), ...get(0), 0x28, 0x00, 0x00, 0x36, 0x00, 0x00,
          ...get(0), ...c32(4), 0x6a, ...set(0),
          ...get(2), ...c32(4), 0x6a, ...set(2),
          0x0c, 0x00,
        0x0b,
      0x0b,
      ...get(2),
    ],
  );
  assert.equal(
    verifyWasmModuleLeaf(negMissingSecondPtrGuard, { profile: WASM32_BROWSER_PROFILE, assumeLeafAbi: false }).code,
    "memory-wrap-unsafe",
    "Neg 15: unguarded second pointer op in two-pointer loop rejected",
  );

  // Neg 16: countdown `rem -= 4` with `rem >=u 3` guard can underflow past 0 -> loop-wrap-unsafe
  const negCountdownUnderflow = makeBrowserMod(
    [I32],
    [I32],
    [],
    [
      0x02, 0x40,
        0x03, 0x40,
          ...get(0), ...c32(3), 0x49, // exit if rem <u 3 => fallthrough rem >=u 3, rem -= 4 underflows at 3!
          0x0d, 0x01,
          ...get(0), ...c32(4), 0x6b, ...set(0),
          0x0c, 0x00,
        0x0b,
      0x0b,
      ...get(0),
    ],
  );
  assert.equal(
    verifyWasmModuleLeaf(negCountdownUnderflow, { profile: WASM32_BROWSER_PROFILE, assumeLeafAbi: false }).code,
    "loop-wrap-unsafe",
    "Neg 16: countdown rem-=4 with rem>=3 guard rejected",
  );

  // Neg 17: stale sumMeta after mutating `a` before wrap check `if (s <u a || s >u 65536)` -> memory-out-of-bounds
  const negStaleSumMeta = makeBrowserMod(
    [I32, I32],
    [I32],
    [[1, I32]],
    [
      ...get(0), ...get(1), 0x6a, ...set(2), // s = a + b
      ...c32(0), ...set(0),                  // mutate a = 0!
      ...get(2), ...get(0), 0x49, ...get(2), ...c32(65536), 0x4b, 0x72, // s <u 0 is always false!
      0x04, 0x40, ...c32(-1), 0x0f, 0x0b,
      ...get(1), 0x2d, 0x00, 0x00,           // b is NOT bounded!
    ],
  );
  assert.equal(
    verifyWasmModuleLeaf(negStaleSumMeta, { profile: WASM32_BROWSER_PROFILE, assumeLeafAbi: false }).code,
    "memory-out-of-bounds",
    "Neg 17: stale sumMeta after mutating a rejected",
  );
});

test("positive: unrolled 4-byte and SIMD v128 LZ4 block decoders verify under wasm32-browser and execute accurately", () => {
  const buildLz4 = (useSimd: boolean): number[] => {
    const MEM_BYTES = 65536;
    const L_DST = 0;
    const L_DCAP = 1;
    const L_SRC = 2;
    const L_SLEN = 3;
    const L_IP = 4;
    const L_OP = 5;
    const L_SEND = 6;
    const L_DEND = 7;
    const L_TOK = 8;
    const L_LIT = 9;
    const L_MLEN = 10;
    const L_OFF = 11;
    const L_B = 12;
    const L_MSRC = 13;
    const L_TMP = 14;
    const L_OK = 15;
    const L_ITER = 16;

    const emitStrided = (
      srcP: number,
      dstP: number,
      rem: number,
      stride: number,
      copyOps: number[],
      minOff: number,
    ): number[] => {
      const cond =
        minOff > 0
          ? [...get(L_OFF), ...c32(minOff), 0x4f, ...get(rem), ...c32(stride), 0x4f, 0x71]
          : [...get(rem), ...c32(stride), 0x4f];
      return [
        ...cond,
        0x04, 0x40,
          0x03, 0x40,
            ...copyOps,
            ...get(srcP), ...c32(stride), 0x6a, ...set(srcP),
            ...get(dstP), ...c32(stride), 0x6a, ...set(dstP),
            ...get(rem), ...c32(stride), 0x6b, ...tee(rem),
            ...c32(stride), 0x4f,
            0x0d, 0x00,
          0x0b,
        0x0b,
      ];
    };

    const emitCopy = (srcP: number, dstP: number, rem: number, isMatch: boolean): number[] => {
      const out: number[] = [];
      if (useSimd) {
        out.push(
          ...emitStrided(
            srcP,
            dstP,
            rem,
            16,
            [...get(dstP), ...get(srcP), 0xfd, 0x00, 0x00, 0x00, 0xfd, 0x0b, 0x00, 0x00],
            isMatch ? 16 : 0,
          ),
        );
      }
      out.push(
        ...emitStrided(
          srcP,
          dstP,
          rem,
          4,
          [...get(dstP), ...get(srcP), 0x28, 0x00, 0x00, 0x36, 0x00, 0x00],
          isMatch ? 4 : 0,
        ),
      );
      out.push(
        ...get(rem),
        0x04, 0x40,
          0x03, 0x40,
            ...get(dstP), ...get(srcP), 0x2d, 0x00, 0x00, 0x3a, 0x00, 0x00,
            ...get(srcP), ...c32(1), 0x6a, ...set(srcP),
            ...get(dstP), ...c32(1), 0x6a, ...set(dstP),
            ...get(rem), ...c32(1), 0x6b, ...tee(rem),
            0x0d, 0x00,
          0x0b,
        0x0b,
      );
      return out;
    };

    const body = [
      ...get(L_SRC), ...get(L_SLEN), 0x6a, ...set(L_SEND),
      ...get(L_SEND), ...get(L_SRC), 0x49, ...get(L_SEND), ...c32(MEM_BYTES), 0x4b, 0x72,
      0x04, 0x40, ...c32(-1), 0x0f, 0x0b,

      ...get(L_DST), ...get(L_DCAP), 0x6a, ...set(L_DEND),
      ...get(L_DEND), ...get(L_DST), 0x49, ...get(L_DEND), ...c32(MEM_BYTES), 0x4b, 0x72,
      0x04, 0x40, ...c32(-1), 0x0f, 0x0b,

      ...get(L_SRC), ...set(L_IP),
      ...get(L_DST), ...set(L_OP),

      0x02, 0x40,
        0x03, 0x40,
          ...get(L_ITER), ...get(L_SLEN), 0x4f, 0x0d, 0x01,
          ...get(L_IP), ...get(L_SEND), 0x4f, 0x0d, 0x01,

          ...get(L_IP), 0x2d, 0x00, 0x00, ...tee(L_TOK),
          ...c32(4), 0x76, ...set(L_LIT),
          ...get(L_TOK), ...c32(15), 0x71, ...set(L_MLEN),
          ...get(L_IP), ...c32(1), 0x6a, ...set(L_IP),

          ...get(L_LIT), ...c32(15), 0x46,
          0x04, 0x40,
            ...c32(0), ...set(L_OK),
            0x02, 0x40,
              0x03, 0x40,
                ...get(L_IP), ...get(L_SEND), 0x4f, 0x0d, 0x01,
                ...get(L_IP), 0x2d, 0x00, 0x00, ...tee(L_B),
                ...get(L_LIT), 0x6a, ...tee(L_LIT),
                ...get(L_DCAP), 0x4b, 0x04, 0x40, ...c32(-1), 0x0f, 0x0b,
                ...get(L_IP), ...c32(1), 0x6a, ...set(L_IP),
                ...get(L_B), ...c32(255), 0x47,
                0x04, 0x40, ...c32(1), ...set(L_OK), 0x0c, 0x02, 0x0b,
                0x0c, 0x00,
              0x0b,
            0x0b,
            ...get(L_OK), 0x45, 0x04, 0x40, ...c32(-1), 0x0f, 0x0b,
          0x0b,

          ...get(L_IP), ...get(L_LIT), 0x6a, ...set(L_TMP),
          ...get(L_TMP), ...get(L_IP), 0x49, ...get(L_TMP), ...get(L_SEND), 0x4b, 0x72,
          0x04, 0x40, ...c32(-1), 0x0f, 0x0b,

          ...get(L_OP), ...get(L_LIT), 0x6a, ...set(L_TMP),
          ...get(L_TMP), ...get(L_OP), 0x49, ...get(L_TMP), ...get(L_DEND), 0x4b, 0x72,
          0x04, 0x40, ...c32(-1), 0x0f, 0x0b,

          ...emitCopy(L_IP, L_OP, L_LIT, false),

          ...get(L_IP), ...get(L_SEND), 0x46, 0x0d, 0x01,

          ...get(L_IP), ...c32(2), 0x6a, ...get(L_SEND), 0x4b,
          0x04, 0x40, ...c32(-1), 0x0f, 0x0b,
          ...get(L_IP), 0x2f, 0x00, 0x00, ...set(L_OFF),
          ...get(L_IP), ...c32(2), 0x6a, ...set(L_IP),

          ...get(L_OFF), 0x45, ...get(L_OFF), ...get(L_OP), 0x4b, 0x72,
          0x04, 0x40, ...c32(-1), 0x0f, 0x0b,
          ...get(L_OP), ...get(L_OFF), 0x6b, ...tee(L_MSRC),
          ...get(L_DST), 0x49,
          0x04, 0x40, ...c32(-1), 0x0f, 0x0b,

          ...get(L_MLEN), ...c32(15), 0x46,
          0x04, 0x40,
            ...c32(0), ...set(L_OK),
            0x02, 0x40,
              0x03, 0x40,
                ...get(L_IP), ...get(L_SEND), 0x4f, 0x0d, 0x01,
                ...get(L_IP), 0x2d, 0x00, 0x00, ...tee(L_B),
                ...get(L_MLEN), 0x6a, ...tee(L_MLEN),
                ...get(L_DCAP), 0x4b, 0x04, 0x40, ...c32(-1), 0x0f, 0x0b,
                ...get(L_IP), ...c32(1), 0x6a, ...set(L_IP),
                ...get(L_B), ...c32(255), 0x47,
                0x04, 0x40, ...c32(1), ...set(L_OK), 0x0c, 0x02, 0x0b,
                0x0c, 0x00,
              0x0b,
            0x0b,
            ...get(L_OK), 0x45, 0x04, 0x40, ...c32(-1), 0x0f, 0x0b,
          0x0b,

          ...get(L_MLEN), ...c32(4), 0x6a, ...set(L_MLEN),
          ...get(L_OP), ...get(L_MLEN), 0x6a, ...set(L_TMP),
          ...get(L_TMP), ...get(L_OP), 0x49, ...get(L_TMP), ...get(L_DEND), 0x4b, 0x72,
          0x04, 0x40, ...c32(-1), 0x0f, 0x0b,

          ...emitCopy(L_MSRC, L_OP, L_MLEN, true),

          ...get(L_ITER), ...c32(1), 0x6a, ...set(L_ITER),
          0x0c, 0x00,
        0x0b,
      0x0b,
      ...get(L_OP), ...get(L_DST), 0x6b,
    ];

    return makeBrowserMod([I32, I32, I32, I32], [I32], [[13, I32]], body, 1);
  };

  for (const useSimd of [false, true]) {
    const modBytes = buildLz4(useSimd);
    const res = verifyWasmModuleLeaf(modBytes, { profile: WASM32_BROWSER_PROFILE, assumeLeafAbi: false });
    assert.equal(res.ok, true, `LZ4 (simd=${String(useSimd)}) failed: ${res.code}: ${res.message}`);
    assert.equal(res.facts?.usesSimd, useSimd);
    const u8 = Uint8Array.from(modBytes);
    const decoded = decodeWasmModule(u8);
    assert.equal(decoded.ok, true, `LZ4 (simd=${String(useSimd)}) decode failed`);
    const inst = instantiateModule(decoded.module);
    assert.equal(inst.ok, true, `LZ4 (simd=${String(useSimd)}) instantiate failed`);
    const mem = inst.instance.memories[0]!.bytes;
    const fn = (d: number, dc: number, s: number, sl: number): number => {
      const r = callExport(inst.instance, "run", [i32Val(d), i32Val(dc), i32Val(s), i32Val(sl)]);
      assert.equal(r.status, "returned");
      const v = r.values[0]!;
      assert.equal(v.tag, VAL_I32);
      return v.a | 0;
    };

    // 1. Overlapping match (offset 2): "AB" + match(off=2, len=8) + "!!" -> "ABABABABAB!!"
    const blk1 = Uint8Array.from([0x24, 0x41, 0x42, 0x02, 0x00, 0x20, 0x21, 0x21]);
    mem.set(blk1, 0);
    assert.equal(fn(256, 64, 0, blk1.length), 12);
    assert.equal(Buffer.from(mem.subarray(256, 268)).toString("ascii"), "ABABABABAB!!");

    // 2. Non-overlapping 20-byte literal + 20-byte match (off=20): exercises both v128/i32 strided loops + tail
    const lit20 = Buffer.from("0123456789abcdefghij", "ascii");
    const blk2 = Uint8Array.from([0xff, 5, ...lit20, 20, 0, 1, 0x00]); // lit=15+5=20, mlen=4+15+1=20, off=20, trailing 0-lit
    mem.set(blk2, 0);
    assert.equal(fn(512, 128, 0, blk2.length), 40);
    assert.equal(
      Buffer.from(mem.subarray(512, 552)).toString("ascii"),
      "0123456789abcdefghij0123456789abcdefghij",
    );

    // 3. Invalid offset 0 returns -1
    const badBlk = Uint8Array.from([0x10, 0x41, 0x00, 0x00]);
    mem.set(badBlk, 0);
    assert.equal(fn(512, 64, 0, badBlk.length), -1);
  }
});

test("regression: many-counter many-exit loop refinement shares exit-guard work and enforces module work budget", () => {
  // Hostile function within slot/locals limits: 250 locals, 120 certified counters,
  // 520 top-of-loop exit guards, and 64 unconditional `br` back edges.
  const nLocals = 250;
  const nCounters = 120;
  const extraExits = 400;
  const nBackEdges = 64;
  const body: number[] = [0x02, 0x40, 0x03, 0x40];
  for (let k = 0; k < nCounters; k++) {
    body.push(...get(k), ...c32(100), 0x4f, 0x0d, 0x01);
  }
  for (let e = 0; e < extraExits; e++) {
    body.push(...get(0), ...c32(99), 0x4f, 0x0d, 0x01);
  }
  for (let k = 0; k < nCounters; k++) {
    body.push(...get(k), ...c32(1), 0x6a, ...set(k));
  }
  for (let b = 0; b < nBackEdges - 1; b++) {
    body.push(...c32(1), 0x04, 0x40, 0x0c, 0x01, 0x0b);
  }
  body.push(0x0c, 0x00, 0x0b, 0x0b, ...c32(0));

  const fnBody = codeBody([[nLocals, I32]], body);

  // Single function verifies quickly with shared per-loop guard precomputation (no O(C*B*E*L) blowup).
  const singleMod = wasm(
    sec(1, [1, ...funcType([], [I32])]),
    sec(3, [1, 0]),
    sec(5, [1, 0x01, 1, 1]),
    sec(10, [1, ...fnBody]),
  );
  const tSingle0 = performance.now();
  const singleRes = verifyWasmModuleLeaf(singleMod, {
    profile: WASM32_BROWSER_PROFILE,
    assumeLeafAbi: false,
    skipOracle: true,
  });
  const singleMs = performance.now() - tSingle0;
  assert.equal(singleRes.ok, true, `${singleRes.code}: ${singleRes.message}`);
  assert.ok(singleMs < 2000, `single many-counter function took too long: ${singleMs.toFixed(1)} ms`);

  // Multi-function module with 20 hostile functions charges refinement work to the shared module
  // work budget and fails closed with `wasm-verify-budget` quickly instead of stalling.
  const nFuncs = 20;
  const bodies: number[] = [];
  for (let f = 0; f < nFuncs; f++) {
    for (let i = 0; i < fnBody.length; i++) bodies.push(fnBody[i]!);
  }
  const multiMod = wasm(
    sec(1, [1, ...funcType([], [I32])]),
    sec(3, [...uleb(nFuncs), ...new Array<number>(nFuncs).fill(0)]),
    sec(5, [1, 0x01, 1, 1]),
    sec(10, [...uleb(nFuncs), ...bodies]),
  );
  const tMulti0 = performance.now();
  const multiRes = verifyWasmModuleLeaf(multiMod, {
    profile: WASM32_BROWSER_PROFILE,
    assumeLeafAbi: false,
    skipOracle: true,
    workBudget: { remaining: 250_000 },
  });
  const multiMs = performance.now() - tMulti0;
  assert.equal(multiRes.ok, false);
  assert.equal(multiRes.code, "wasm-verify-budget");
  assert.ok(multiMs < 3000, `multi-function hostile module took too long before budget cutoff: ${multiMs.toFixed(1)} ms`);
});
