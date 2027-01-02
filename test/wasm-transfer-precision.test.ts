import assert from "node:assert/strict";
import test from "node:test";

import {
  addDiffUpperFact,
  evalI64Sub,
  makeInt64,
  makeRelState,
} from "../src/wasm/transfer.ts";
import {
  WASM32_KERNEL_PROFILE,
  WASM32_KERNEL_THREADS_PROFILE,
  WASM32_SIMD_PROFILE,
  WASM32_THREADS_PROFILE,
  WASM64_LEAF_PROFILE,
  encodePaddedU32Leb,
  evalI32Add,
  evalI32DivU,
  evalI32ExtendS,
  evalI32Or,
  evalI32RemU,
  evalI32Sub,
  evalI32Xor,
  evalSimdI32Range,
  isDivS32NonTrapping,
  isDivS64NonTrapping,
  isDivU32NonTrapping,
  isDivU64NonTrapping,
  makeConst,
  makeConst64,
  makeInt,
  makeLen,
  makeTop,
  tnumAdd32,
  tnumAdd64,
  tnumAlignMod32,
  tnumAlignMod64,
  tnumAnd32,
  tnumAnd64,
  tnumArshift32,
  tnumConst32,
  tnumConst64Parts,
  tnumContains32,
  tnumContains64Parts,
  tnumFromRange32,
  tnumIntersect32,
  tnumJoin32,
  tnumLshift32,
  tnumMul32,
  tnumOr32,
  tnumOr64,
  tnumRefineLowBits32,
  tnumRshift32,
  tnumSub32,
  tnumSub64,
  tnumTop32,
  tnumXor32,
  tnumXor64,
  verifyWasmLeaf,
  verifyWasmModuleLeaf,
  type Tnum32,
} from "../src/wasm/index.ts";

function u32Leb(v: number): number[] {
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

function s32Leb(v: number): number[] {
  const out: number[] = [];
  let n = v | 0;
  while (true) {
    const b = n & 0x7f;
    n >>= 7;
    if ((n === 0 && (b & 0x40) === 0) || (n === -1 && (b & 0x40) !== 0)) {
      out.push(b);
      break;
    }
    out.push(b | 0x80);
  }
  return out;
}

function paddedLeb(v: number): number[] {
  const res = encodePaddedU32Leb(v);
  assert.equal(res.ok, true);
  return res.ok ? [...res.bytes] : [];
}

function section(id: number, payload: readonly number[], padded = true): number[] {
  const len = padded ? paddedLeb(payload.length) : u32Leb(payload.length);
  return [id, ...len, ...payload];
}

function strBytes(s: string): number[] {
  const bytes: number[] = [s.length];
  for (let i = 0; i < s.length; i++) bytes.push(s.charCodeAt(i));
  return bytes;
}

function buildKernelMod(opts: {
  shared?: boolean;
  minPages?: number;
  maxPages?: number;
  params: readonly number[];
  results: readonly number[];
  extraTypes?: readonly (readonly number[])[];
  locals?: readonly [number, number][];
  body: readonly number[];
}): number[] {
  const shared = opts.shared ?? false;
  const minPages = opts.minPages ?? 1;
  const maxPages = opts.maxPages ?? minPages;
  const types: number[][] = [
    [0x60, opts.params.length, ...opts.params, opts.results.length, ...opts.results],
  ];
  if (opts.extraTypes !== undefined) {
    for (const et of opts.extraTypes) types.push([...et]);
  }
  const typeSec = section(1, [types.length, ...types.flat()], true);
  const importSec = section(
    2,
    [1, ...strBytes("env"), ...strBytes("memory"), 0x02, shared ? 0x03 : 0x01, ...u32Leb(minPages), ...u32Leb(maxPages)],
    true,
  );
  const funcSec = section(3, [1, 0], true);
  const exportSec = section(7, [1, ...strBytes("run"), 0x00, 0x00], true);
  const localDecls = opts.locals ?? [];
  const localBytes: number[] = [localDecls.length];
  for (const [count, vt] of localDecls) {
    localBytes.push(...u32Leb(count), vt);
  }
  const bodyFull = [...localBytes, ...opts.body, 0x0b];
  const codeSec = section(10, [1, ...paddedLeb(bodyFull.length), ...bodyFull], true);
  return [
    0x00, 0x61, 0x73, 0x6d,
    0x01, 0x00, 0x00, 0x00,
    ...typeSec,
    ...importSec,
    ...funcSec,
    ...exportSec,
    ...codeSec,
  ];
}

function buildLocalMemMod(opts: {
  minPages?: number;
  maxPages?: number;
  params: readonly number[];
  results: readonly number[];
  extraTypes?: readonly (readonly number[])[];
  locals?: readonly [number, number][];
  body: readonly number[];
}): number[] {
  const minPages = opts.minPages ?? 1;
  const maxPages = opts.maxPages ?? minPages;
  const types: number[][] = [
    [0x60, opts.params.length, ...opts.params, opts.results.length, ...opts.results],
  ];
  if (opts.extraTypes !== undefined) {
    for (const et of opts.extraTypes) types.push([...et]);
  }
  const typeSec = section(1, [types.length, ...types.flat()], false);
  const funcSec = section(3, [1, 0], false);
  const memSec = section(5, [1, 0x01, ...u32Leb(minPages), ...u32Leb(maxPages)], false);
  const exportSec = section(7, [1, ...strBytes("run"), 0x00, 0x00], false);
  const localDecls = opts.locals ?? [];
  const localBytes: number[] = [localDecls.length];
  for (const [count, vt] of localDecls) {
    localBytes.push(...u32Leb(count), vt);
  }
  const bodyFull = [...localBytes, ...opts.body, 0x0b];
  const codeSec = section(10, [1, ...u32Leb(bodyFull.length), ...bodyFull], false);
  return [
    0x00, 0x61, 0x73, 0x6d,
    0x01, 0x00, 0x00, 0x00,
    ...typeSec,
    ...funcSec,
    ...memSec,
    ...exportSec,
    ...codeSec,
  ];
}

// ---------------------------------------------------------------------------
// 1. Exported `tnum` & transfer unit soundness tests
// ---------------------------------------------------------------------------

test("tnum32/tnum64 transfer soundness across concrete samples and edge values", () => {
  // Deterministic LCG for reproducible concretization checks.
  let seed = 0x12345678;
  const nextU32 = (): number => {
    seed = (Math.imul(seed, 1664525) + 1013904223) >>> 0;
    return seed;
  };
  const sampleFromTnum = (t: Tnum32): number => ((t.v | (nextU32() & t.m)) >>> 0);

  const tnums: Tnum32[] = [
    tnumTop32(),
    tnumConst32(0),
    tnumConst32(1),
    tnumConst32(4),
    tnumConst32(7),
    tnumConst32(0x7fffffff),
    tnumConst32(0x80000000),
    tnumConst32(0xffffffff),
    tnumFromRange32(0, 99),
    tnumFromRange32(16, 31),
    tnumRefineLowBits32(tnumTop32(), 4, 8),
    tnumRefineLowBits32(tnumTop32(), 0, 16),
    { v: 0x100, m: 0xff },
    { v: 0x80000004, m: 0x00ffff00 },
  ];

  for (let i = 0; i < tnums.length; i++) {
    const a = tnums[i]!;
    assert.equal((a.v & a.m) >>> 0, 0, "tnum invariant (v & m) === 0");
    for (let j = 0; j < tnums.length; j++) {
      const b = tnums[j]!;
      const tAdd = tnumAdd32(a, b);
      const tSub = tnumSub32(a, b);
      const tAnd = tnumAnd32(a, b);
      const tOr = tnumOr32(a, b);
      const tXor = tnumXor32(a, b);
      const tMul = tnumMul32(a, b);
      const tJoin = tnumJoin32(a, b);

      assert.equal((tAdd.v & tAdd.m) >>> 0, 0);
      assert.equal((tSub.v & tSub.m) >>> 0, 0);
      assert.equal((tAnd.v & tAnd.m) >>> 0, 0);
      assert.equal((tOr.v & tOr.m) >>> 0, 0);
      assert.equal((tXor.v & tXor.m) >>> 0, 0);
      assert.equal((tMul.v & tMul.m) >>> 0, 0);
      assert.equal((tJoin.v & tJoin.m) >>> 0, 0);

      for (let k = 0; k < 8; k++) {
        const x = sampleFromTnum(a);
        const y = sampleFromTnum(b);
        assert.equal(tnumContains32(tAdd, (x + y) >>> 0), true);
        assert.equal(tnumContains32(tSub, (x - y) >>> 0), true);
        assert.equal(tnumContains32(tAnd, (x & y) >>> 0), true);
        assert.equal(tnumContains32(tOr, (x | y) >>> 0), true);
        assert.equal(tnumContains32(tXor, (x ^ y) >>> 0), true);
        assert.equal(tnumContains32(tMul, Math.imul(x, y) >>> 0), true);
        assert.equal(tnumContains32(tJoin, x), true);
        assert.equal(tnumContains32(tJoin, y), true);
      }
    }
    for (const shift of [0, 1, 3, 7, 15, 31]) {
      const tShl = tnumLshift32(a, shift);
      const tShr = tnumRshift32(a, shift);
      const tSar = tnumArshift32(a, shift);
      for (let k = 0; k < 8; k++) {
        const x = sampleFromTnum(a);
        assert.equal(tnumContains32(tShl, (x << shift) >>> 0), true);
        assert.equal(tnumContains32(tShr, x >>> shift), true);
        assert.equal(tnumContains32(tSar, ((x | 0) >> shift) >>> 0), true);
      }
    }
  }

  // Exact residue alignment: (x === 4 mod 8) is 4-byte aligned, and +4/-4 makes it 8-byte aligned!
  const mod4of8 = tnumRefineLowBits32(tnumTop32(), 4, 8);
  assert.equal(tnumAlignMod32(mod4of8), 4);
  assert.equal(tnumAlignMod32(tnumAdd32(mod4of8, tnumConst32(4))), 8);
  assert.equal(tnumAlignMod32(tnumSub32(mod4of8, tnumConst32(4))), 8);
  assert.equal(tnumAlignMod32(tnumJoin32(tnumConst32(0), tnumConst32(4))), 4);
  assert.equal(tnumAlignMod32(tnumIntersect32(tnumFromRange32(0, 63), tnumRefineLowBits32(tnumTop32(), 0, 8))), 8);

  // 64-bit tnum carry/borrow & bitwise checks
  const a64 = tnumConst64Parts(0xfffffffc, 0);
  const b64 = tnumConst64Parts(4, 0);
  const sum64 = tnumAdd64(a64, b64);
  assert.equal(tnumContains64Parts(sum64, 0, 1), true);
  assert.equal(tnumAlignMod64(sum64), 16);
  const diff64 = tnumSub64(sum64, b64);
  assert.equal(tnumContains64Parts(diff64, 0xfffffffc, 0), true);
  assert.equal(tnumContains64Parts(tnumOr64(tnumConst64Parts(0x10, 0), tnumConst64Parts(0x05, 1)), 0x15, 1), true);
  assert.equal(tnumContains64Parts(tnumXor64(tnumConst64Parts(0xff, 2), tnumConst64Parts(0x0f, 3)), 0xf0, 1), true);
  assert.equal(tnumContains64Parts(tnumAnd64(tnumConst64Parts(0xff, 3), tnumConst64Parts(0x0f, 1)), 0x0f, 1), true);

  // Direct exported transfer helpers
  assert.equal(evalI32RemU(makeTop(32), makeConst(100)).hi, 99);
  assert.equal(evalI32DivU(makeInt(0, 1000), makeConst(10)).hi, 100);
  assert.equal(evalI32Or(makeInt(0, 0xff), makeConst(0x100)).lo, 0x100);
  assert.equal(evalI32Or(makeInt(0, 0xff), makeConst(0x100)).hi, 0x1ff);
  assert.equal(evalI32Xor(makeInt(0, 0xff), makeInt(0, 0xff)).hi, 0xff);
  assert.equal(evalI32ExtendS(makeInt(0, 127), 8).hi, 127);
  assert.equal(evalI32ExtendS(makeInt(0, 128), 8).kind, "top");
  assert.equal(evalSimdI32Range(100).hi, 0xffff); // i8x16.bitmask
  assert.equal(evalSimdI32Range(164).hi, 0xf); // i32x4.bitmask
  assert.equal(evalSimdI32Range(22).hi, 0xff); // i8x16.extract_lane_u
  assert.equal(evalSimdI32Range(21).kind, "top"); // i8x16.extract_lane_s
  assert.equal(evalSimdI32Range(83).hi, 1); // v128.any_true
  assert.equal(evalI32Sub(makeLen(0, 4096), makeInt(0, 4096, 0)).hi, 4096);
  assert.equal(evalI32Sub(makeLen(0, 4096), makeInt(10, 4096, -1)).lo, 1);
  assert.equal(evalI32Sub(makeLen(0, 4096), makeInt(10, 4096, -1)).hi, 4086);
  assert.equal(isDivU32NonTrapping(makeConst(10)), true);
  assert.equal(isDivU32NonTrapping(makeConst(0)), false);
  assert.equal(isDivS32NonTrapping(makeTop(32), makeConst(10)), true);
  assert.equal(isDivS32NonTrapping(makeTop(32), makeConst(0xffffffff)), false);
  assert.equal(isDivS32NonTrapping(makeInt(0, 0x7fffffff), makeInt(1, 0xffffffff)), true);
  assert.equal(isDivU64NonTrapping(makeConst64(10)), true);
  assert.equal(isDivS64NonTrapping(makeTop(64), makeConst64(10)), true);
  assert.equal(isDivS64NonTrapping(makeTop(64), makeTop(64, 1, undefined, tnumConst64Parts(0xffffffff, 0xffffffff))), false);
});

// ---------------------------------------------------------------------------
// 2. Scalar `rem_u`, `div_u`, `or`, `xor`, `extend*_s` (positive + negative)
// ---------------------------------------------------------------------------

test("scalar rem_u, div_u, or, xor, and extend*_s verify bounded accesses and fail closed when unbounded", () => {
  // Positive: non-power-of-two ring buffer `i32.load8_u(idx % 100)`
  const ringOk = verifyWasmLeaf(
    [0x00, 0x20, 0x00, 0x41, ...s32Leb(100), 0x70, 0x2d, 0x00, 0x00, 0x0b],
    { memoryPages: 1, signature: { params: ["i32"], results: ["i32"] } },
  );
  assert.equal(ringOk.ok, true, ringOk.message);

  // Positive: `i32.load((idx % 100) * 4)` (max 99*4 + 4 = 400 <= 65536)
  const ring4Ok = verifyWasmLeaf(
    [0x00, 0x20, 0x00, 0x41, ...s32Leb(100), 0x70, 0x41, 0x02, 0x74, 0x28, 0x02, 0x00, 0x0b],
    { memoryPages: 1, signature: { params: ["i32"], results: ["i32"] } },
  );
  assert.equal(ring4Ok.ok, true, ring4Ok.message);

  // Negative: `i32.load8_u(idx % 65537)` -> max 65536 OOB on 65536-byte memory
  const ringOob = verifyWasmLeaf(
    [0x00, 0x20, 0x00, 0x41, ...s32Leb(65537), 0x70, 0x2d, 0x00, 0x00, 0x0b],
    { memoryPages: 1, signature: { params: ["i32"], results: ["i32"] } },
  );
  assert.equal(ringOob.ok, false);
  assert.equal(ringOob.code, "memory-out-of-bounds");

  // Negative: `i32.load(idx % 65536)` -> 65535 + 4 = 65539 OOB
  const ringWidthOob = verifyWasmLeaf(
    [0x00, 0x20, 0x00, 0x41, ...s32Leb(65536), 0x70, 0x28, 0x02, 0x00, 0x0b],
    { memoryPages: 1, signature: { params: ["i32"], results: ["i32"] } },
  );
  assert.equal(ringWidthOob.ok, false);
  assert.equal(ringWidthOob.code, "memory-out-of-bounds");

  // Positive: `((idx & 0xff) / 10)` -> `[0, 25]`
  const divOk = verifyWasmLeaf(
    [0x00, 0x20, 0x00, 0x41, ...s32Leb(0xff), 0x71, 0x41, 0x0a, 0x6e, 0x28, 0x02, 0x00, 0x0b],
    { memoryPages: 1, signature: { params: ["i32"], results: ["i32"] } },
  );
  assert.equal(divOk.ok, true, divOk.message);

  // Negative: `i32.load8_u(idx / 10)` -> max 429496729 > 65536 OOB
  const divOob = verifyWasmLeaf(
    [0x00, 0x20, 0x00, 0x41, 0x0a, 0x6e, 0x2d, 0x00, 0x00, 0x0b],
    { memoryPages: 1, signature: { params: ["i32"], results: ["i32"] } },
  );
  assert.equal(divOob.ok, false);
  assert.equal(divOob.code, "memory-out-of-bounds");

  // Positive: `(idx & 0xff) | 0x100` -> `[256, 511]`
  const orOk = verifyWasmLeaf(
    [0x00, 0x20, 0x00, 0x41, ...s32Leb(0xff), 0x71, 0x41, ...s32Leb(0x100), 0x72, 0x2d, 0x00, 0x00, 0x0b],
    { memoryPages: 1, signature: { params: ["i32"], results: ["i32"] } },
  );
  assert.equal(orOk.ok, true, orOk.message);

  // Negative: `(idx & 0xff) | 0x10000` -> `[65536, 65791]` OOB
  const orOob = verifyWasmLeaf(
    [0x00, 0x20, 0x00, 0x41, ...s32Leb(0xff), 0x71, 0x41, ...s32Leb(0x10000), 0x72, 0x2d, 0x00, 0x00, 0x0b],
    { memoryPages: 1, signature: { params: ["i32"], results: ["i32"] } },
  );
  assert.equal(orOob.ok, false);
  assert.equal(orOob.code, "memory-out-of-bounds");

  // Positive: `(a & 0xff) ^ (b & 0xff)` -> `[0, 255]`
  const xorOk = verifyWasmLeaf(
    [0x00, 0x20, 0x00, 0x41, ...s32Leb(0xff), 0x71, 0x20, 0x01, 0x41, ...s32Leb(0xff), 0x71, 0x73, 0x2d, 0x00, 0x00, 0x0b],
    { memoryPages: 1, signature: { params: ["i32", "i32"], results: ["i32"] } },
  );
  assert.equal(xorOk.ok, true, xorOk.message);

  // Negative: unbounded `a ^ b` OOB
  const xorOob = verifyWasmLeaf(
    [0x00, 0x20, 0x00, 0x20, 0x01, 0x73, 0x2d, 0x00, 0x00, 0x0b],
    { memoryPages: 1, signature: { params: ["i32", "i32"], results: ["i32"] } },
  );
  assert.equal(xorOob.ok, false);
  assert.equal(xorOob.code, "memory-out-of-bounds");

  // Positive: `i32.extend8_s(x & 0x7f)` -> `[0, 127]`
  const ext8Ok = verifyWasmLeaf(
    [0x00, 0x20, 0x00, 0x41, ...s32Leb(0x7f), 0x71, 0xc0, 0x2d, 0x00, 0x00, 0x0b],
    { memoryPages: 1, signature: { params: ["i32"], results: ["i32"] } },
  );
  assert.equal(ext8Ok.ok, true, ext8Ok.message);

  // Negative: `i32.extend8_s(x & 0xff)` -> bit 7 may be 1 -> `0xffffff80` OOB
  const ext8Oob = verifyWasmLeaf(
    [0x00, 0x20, 0x00, 0x41, ...s32Leb(0xff), 0x71, 0xc0, 0x2d, 0x00, 0x00, 0x0b],
    { memoryPages: 1, signature: { params: ["i32"], results: ["i32"] } },
  );
  assert.equal(ext8Oob.ok, false);
  assert.equal(ext8Oob.code, "memory-out-of-bounds");

  // Positive: `i32.extend16_s(x & 0x7fff)` -> `[0, 32767]`
  const ext16Ok = verifyWasmLeaf(
    [0x00, 0x20, 0x00, 0x41, ...s32Leb(0x7fff), 0x71, 0xc1, 0x2d, 0x00, 0x00, 0x0b],
    { memoryPages: 1, signature: { params: ["i32"], results: ["i32"] } },
  );
  assert.equal(ext16Ok.ok, true, ext16Ok.message);

  // Negative: `i32.extend16_s(x & 0xffff)` -> bit 15 may be 1 -> OOB
  const ext16Oob = verifyWasmLeaf(
    [0x00, 0x20, 0x00, 0x41, ...s32Leb(0xffff), 0x71, 0xc1, 0x2d, 0x00, 0x00, 0x0b],
    { memoryPages: 1, signature: { params: ["i32"], results: ["i32"] } },
  );
  assert.equal(ext16Oob.ok, false);
  assert.equal(ext16Oob.code, "memory-out-of-bounds");

  // Positive (wasm64): `i64.extend_i32_s(x & 0x7fff)` -> `[0, 32767]`
  const extI64Ok = verifyWasmLeaf(
    [0x00, 0x20, 0x00, 0x41, ...s32Leb(0x7fff), 0x71, 0xac, 0x2d, 0x00, 0x00, 0x0b],
    { profile: WASM64_LEAF_PROFILE, memoryPages: 1, signature: { params: ["i32"], results: ["i32"] } },
  );
  assert.equal(extI64Ok.ok, true, extI64Ok.message);
});

// ---------------------------------------------------------------------------
// 3. Condition-refined `select` (positive + negative)
// ---------------------------------------------------------------------------

test("condition-refined select verifies branchless clamps and refuses unsound/stale selects", () => {
  // Positive: `(x <u 100) ? x : 99` -> `[0, 99]`
  const clampOk = verifyWasmLeaf(
    [
      0x00, 0x20, 0x00,             // v1 = x
      0x41, ...s32Leb(99),    // v2 = 99
      0x20, 0x00,             // x
      0x41, ...s32Leb(100),   // 100
      0x49,                   // i32.lt_u
      0x1b,                   // select
      0x2d, 0x00, 0x00,       // i32.load8_u
      0x0b,
    ],
    { memoryPages: 1, signature: { params: ["i32"], results: ["i32"] } },
  );
  assert.equal(clampOk.ok, true, clampOk.message);

  // Positive: reversed clamp `(x >=u 100) ? 99 : x` -> `[0, 99]`
  const clampRevOk = verifyWasmLeaf(
    [
      0x00, 0x41, ...s32Leb(99),    // v1 = 99
      0x20, 0x00,             // v2 = x
      0x20, 0x00,             // x
      0x41, ...s32Leb(100),   // 100
      0x4f,                   // i32.ge_u
      0x1b,                   // select
      0x2d, 0x00, 0x00,       // i32.load8_u
      0x0b,
    ],
    { memoryPages: 1, signature: { params: ["i32"], results: ["i32"] } },
  );
  assert.equal(clampRevOk.ok, true, clampRevOk.message);

  // Positive: typed select `(x <u 100) ? x : 99` (`0x1c 0x01 0x7f`)
  const typedSelOk = verifyWasmLeaf(
    [
      0x00, 0x20, 0x00,
      0x41, ...s32Leb(99),
      0x20, 0x00,
      0x41, ...s32Leb(100),
      0x49,
      0x1c, 0x01, 0x7f,
      0x2d, 0x00, 0x00,
      0x0b,
    ],
    { memoryPages: 1, signature: { params: ["i32"], results: ["i32"] } },
  );
  assert.equal(typedSelOk.ok, true, typedSelOk.message);

  // Negative: wrong direction `(x >u 100) ? x : 99` -> `[99, U32_MAX]` OOB
  const wrongDirOob = verifyWasmLeaf(
    [
      0x00, 0x20, 0x00,
      0x41, ...s32Leb(99),
      0x20, 0x00,
      0x41, ...s32Leb(100),
      0x4b,                   // i32.gt_u (WRONG!)
      0x1b,
      0x2d, 0x00, 0x00,
      0x0b,
    ],
    { memoryPages: 1, signature: { params: ["i32"], results: ["i32"] } },
  );
  assert.equal(wrongDirOob.ok, false);
  assert.equal(wrongDirOob.code, "memory-out-of-bounds");

  // Negative: off-by-one clamp `(x <=u 65536) ? x : 0` -> 65536 OOB on 65536-byte memory
  const offByOneOob = verifyWasmLeaf(
    [
      0x00, 0x20, 0x00,
      0x41, 0x00,
      0x20, 0x00,
      0x41, ...s32Leb(65536),
      0x4d,                   // i32.le_u
      0x1b,
      0x2d, 0x00, 0x00,
      0x0b,
    ],
    { memoryPages: 1, signature: { params: ["i32"], results: ["i32"] } },
  );
  assert.equal(offByOneOob.ok, false);
  assert.equal(offByOneOob.code, "memory-out-of-bounds");

  // Negative: stale local mutation between pushing v1 and evaluating condition
  const staleSelOob = verifyWasmLeaf(
    [
      0x00, 0x20, 0x00,             // push OLD x (version 0)
      0x41, ...s32Leb(99),    // v2 = 99
      0x20, 0x01,             // y
      0x21, 0x00,             // x = y (version 1!)
      0x20, 0x00,             // NEW x
      0x41, ...s32Leb(100),
      0x49,                   // NEW x < 100
      0x1b,                   // select picks OLD x when NEW x < 100!
      0x2d, 0x00, 0x00,
      0x0b,
    ],
    { memoryPages: 1, signature: { params: ["i32", "i32"], results: ["i32"] } },
  );
  assert.equal(staleSelOob.ok, false);
  assert.equal(staleSelOob.code, "memory-out-of-bounds");
});

// ---------------------------------------------------------------------------
// 4. Difference-bound `len - i` (`memory.copy(dst, src + i, len - i)`)
// ---------------------------------------------------------------------------

test("difference-bound len - i verifies memory.copy(dst, src + i, len - i) and fails closed on unsound variants", () => {
  // Positive: params (src=0, len=1, i=2): if (i <=u len) memory.copy(0, src + i, len - i)
  const copyOk = verifyWasmLeaf(
    [
      0x00, 0x20, 0x02,             // i
      0x20, 0x01,             // len
      0x4d,                   // i <=u len -> i.maxMinusLen = 0
      0x04, 0x40,             // if
      0x41, 0x00,             // dst = 0
      0x20, 0x00,             // src
      0x20, 0x02,             // i
      0x6a,                   // src + i
      0x20, 0x01,             // len
      0x20, 0x02,             // i
      0x6b,                   // len - i
      0xfc, 0x0a, 0x00, 0x00, // memory.copy 0 0
      0x0b,                   // end
      0x0b,
    ],
    { profile: WASM32_SIMD_PROFILE, memoryPages: 1, signature: { params: ["i32", "i32", "i32"], results: [] } },
  );
  assert.equal(copyOk.ok, true, copyOk.message);

  // Negative: unguarded `memory.copy(0, src + i, len - i)` without `i <=u len`
  const copyUnguarded = verifyWasmLeaf(
    [
      0x00, 0x41, 0x00,
      0x20, 0x00,
      0x20, 0x02,
      0x6a,
      0x20, 0x01,
      0x20, 0x02,
      0x6b,
      0xfc, 0x0a, 0x00, 0x00,
      0x0b,
    ],
    { profile: WASM32_SIMD_PROFILE, memoryPages: 1, signature: { params: ["i32", "i32", "i32"], results: [] } },
  );
  assert.equal(copyUnguarded.ok, false);
  assert.equal(copyUnguarded.code, "memory-out-of-bounds");

  // Negative: off-by-one `memory.copy(0, src + i + 1, len - i)` exceeds `[src, src + len)`
  const copyOffByOne = verifyWasmLeaf(
    [
      0x00, 0x20, 0x02,
      0x20, 0x01,
      0x4d,
      0x04, 0x40,
      0x41, 0x00,
      0x20, 0x00,
      0x20, 0x02,
      0x6a,
      0x41, 0x01,
      0x6a,                   // src + i + 1
      0x20, 0x01,
      0x20, 0x02,
      0x6b,                   // len - i
      0xfc, 0x0a, 0x00, 0x00,
      0x0b,
      0x0b,
    ],
    { profile: WASM32_SIMD_PROFILE, memoryPages: 1, signature: { params: ["i32", "i32", "i32"], results: [] } },
  );
  assert.equal(copyOffByOne.ok, false);
  assert.equal(copyOffByOne.code, "memory-out-of-bounds");

  // Negative: mutating `i` between computing `src + i` and `len - i`
  const copyMutated = verifyWasmLeaf(
    [
      0x00, 0x20, 0x02,
      0x20, 0x01,
      0x4d,
      0x04, 0x40,
      0x41, 0x00,             // dst = 0
      0x20, 0x00,             // src
      0x20, 0x02,             // i (old)
      0x6a,                   // src + i_old
      0x41, 0x00,
      0x21, 0x02,             // i = 0 (mutated!)
      0x20, 0x01,
      0x20, 0x02,             // i_new (0) -> len - 0 = len -> (src + i_old) + len OOB!
      0x6b,
      0xfc, 0x0a, 0x00, 0x00,
      0x0b,
      0x0b,
    ],
    { profile: WASM32_SIMD_PROFILE, memoryPages: 1, signature: { params: ["i32", "i32", "i32"], results: [] } },
  );
  assert.equal(copyMutated.ok, false);
  assert.equal(copyMutated.code, "memory-out-of-bounds");
});

// ---------------------------------------------------------------------------
// 5. Exact SIMD hardware bit-width ranges (positive + negative)
// ---------------------------------------------------------------------------

test("SIMD bitmask, extract_lane_u, and any_true/all_true use exact bit-width ranges and fail closed on OOB or signed extract", () => {
  // Positive: direct `i8x16.bitmask` LUT lookup (`i32.load8_u`) in 1-page (65536 B) memory WITHOUT `& 0xffff`
  const bitmaskLutOk = verifyWasmLeaf(
    [
      0x00, 0x41, 0x00,             // addr 0
      0xfd, 0x00, 0x00, 0x00, // v128.load
      0xfd, 0x64,             // i8x16.bitmask -> [0, 65535]
      0x2d, 0x00, 0x00,       // i32.load8_u (65535 + 1 <= 65536!)
      0x0b,
    ],
    { profile: WASM32_SIMD_PROFILE, memoryPages: 1, signature: { params: [], results: ["i32"] } },
  );
  assert.equal(bitmaskLutOk.ok, true, bitmaskLutOk.message);

  // Negative: `i8x16.bitmask` with 4-byte `i32.load` in 1-page memory -> 65535 + 4 = 65539 > 65536 OOB!
  const bitmaskWidthOob = verifyWasmLeaf(
    [
      0x00, 0x41, 0x00,
      0xfd, 0x00, 0x00, 0x00,
      0xfd, 0x64,             // i8x16.bitmask -> [0, 65535]
      0x28, 0x02, 0x00,       // i32.load (width 4 -> OOB!)
      0x0b,
    ],
    { profile: WASM32_SIMD_PROFILE, memoryPages: 1, signature: { params: [], results: ["i32"] } },
  );
  assert.equal(bitmaskWidthOob.ok, false);
  assert.equal(bitmaskWidthOob.code, "memory-out-of-bounds");

  // Positive: `i32x4.bitmask` -> `[0, 15]` indexing `i32.load` (15 + 4 <= 65536)
  const bitmask32Ok = verifyWasmLeaf(
    [
      0x00, 0x41, 0x00,
      0xfd, 0x00, 0x00, 0x00,
      0xfd, ...u32Leb(164),   // i32x4.bitmask -> [0, 15]
      0x28, 0x02, 0x00,
      0x0b,
    ],
    { profile: WASM32_SIMD_PROFILE, memoryPages: 1, signature: { params: [], results: ["i32"] } },
  );
  assert.equal(bitmask32Ok.ok, true, bitmask32Ok.message);

  // Positive: `i8x16.extract_lane_u 0` -> `[0, 255]` and `v128.any_true` -> `[0, 1]`
  const extractUOk = verifyWasmLeaf(
    [
      0x00, 0x41, 0x00,
      0xfd, 0x00, 0x00, 0x00,
      0xfd, 0x16, 0x00,       // i8x16.extract_lane_u 0 -> [0, 255]
      0x28, 0x02, 0x00,
      0x0b,
    ],
    { profile: WASM32_SIMD_PROFILE, memoryPages: 1, signature: { params: [], results: ["i32"] } },
  );
  assert.equal(extractUOk.ok, true, extractUOk.message);

  const anyTrueOk = verifyWasmLeaf(
    [
      0x00, 0x41, 0x00,
      0xfd, 0x00, 0x00, 0x00,
      0xfd, 0x53,             // v128.any_true -> [0, 1]
      0x28, 0x02, 0x00,
      0x0b,
    ],
    { profile: WASM32_SIMD_PROFILE, memoryPages: 1, signature: { params: [], results: ["i32"] } },
  );
  assert.equal(anyTrueOk.ok, true, anyTrueOk.message);

  // Negative: `i8x16.extract_lane_s 0` can be -1 (`0xffffffff`) -> MUST fail closed!
  const extractSOob = verifyWasmLeaf(
    [
      0x00, 0x41, 0x00,
      0xfd, 0x00, 0x00, 0x00,
      0xfd, 0x15, 0x00,       // i8x16.extract_lane_s 0 -> top
      0x2d, 0x00, 0x00,
      0x0b,
    ],
    { profile: WASM32_SIMD_PROFILE, memoryPages: 1, signature: { params: [], results: ["i32"] } },
  );
  assert.equal(extractSOob.ok, false);
  assert.equal(extractSOob.code, "memory-out-of-bounds");
});

// ---------------------------------------------------------------------------
// 6. `strictKernel` safe `div`/`rem` admission (positive + negative)
// ---------------------------------------------------------------------------

test("strictKernel admits provably non-trapping div/rem and refuses zero/overflow risks", () => {
  // Positive: decimal `x /u 10` and `x %u 10` in wasm32-kernel-v1
  const decDivU = buildKernelMod({
    params: [0x7f],
    results: [0x7f],
    body: [0x20, 0x00, 0x41, 0x0a, 0x6e, 0x41, 0x0a, 0x70, 0x0f],
  });
  assert.equal(verifyWasmModuleLeaf(decDivU, { profile: WASM32_KERNEL_PROFILE }).ok, true);

  // Positive: guarded `if (d != 0) return x /u d`
  const guardedDivU = buildKernelMod({
    params: [0x7f, 0x7f],
    results: [0x7f],
    body: [
      0x20, 0x01, 0x45,       // d == 0
      0x04, 0x40,
      0x41, 0x00, 0x0f,
      0x0b,
      0x20, 0x00, 0x20, 0x01, 0x6e, 0x0f,
    ],
  });
  assert.equal(verifyWasmModuleLeaf(guardedDivU, { profile: WASM32_KERNEL_PROFILE }).ok, true);

  // Positive: `x /s 10` and `x %s 10` (divisor is 10 != 0 and 10 != -1)
  const decDivS = buildKernelMod({
    params: [0x7f],
    results: [0x7f],
    body: [0x20, 0x00, 0x41, 0x0a, 0x6d, 0x41, 0x0a, 0x6f, 0x0f],
  });
  assert.equal(verifyWasmModuleLeaf(decDivS, { profile: WASM32_KERNEL_PROFILE }).ok, true);

  // Positive: `if (d == 0) return 0; if (d == -1) return 0; return x /s d`
  const guardedDivS = buildKernelMod({
    params: [0x7f, 0x7f],
    results: [0x7f],
    body: [
      0x20, 0x01, 0x45, 0x04, 0x40, 0x41, 0x00, 0x0f, 0x0b,
      0x20, 0x01, 0x41, 0x7f, 0x46, 0x04, 0x40, 0x41, 0x00, 0x0f, 0x0b, // d == -1
      0x20, 0x00, 0x20, 0x01, 0x6d, 0x0f,
    ],
  });
  assert.equal(verifyWasmModuleLeaf(guardedDivS, { profile: WASM32_KERNEL_PROFILE }).ok, true);

  // Positive: `if (x <s 0) return 0; if (d == 0) return 0; return x /s d` (x >= 0 != INT_MIN)
  const guardedNonNegDivS = buildKernelMod({
    params: [0x7f, 0x7f],
    results: [0x7f],
    body: [
      0x20, 0x00, 0x41, 0x00, 0x48, 0x04, 0x40, 0x41, 0x00, 0x0f, 0x0b, // x <s 0 -> fallthrough x >=s 0
      0x20, 0x01, 0x45, 0x04, 0x40, 0x41, 0x00, 0x0f, 0x0b,             // d == 0
      0x20, 0x00, 0x20, 0x01, 0x6d, 0x0f,
    ],
  });
  assert.equal(verifyWasmModuleLeaf(guardedNonNegDivS, { profile: WASM32_KERNEL_PROFILE }).ok, true);

  // Positive: 64-bit `x /u 10` and `x /s 10`
  const div64Ok = buildKernelMod({
    params: [0x7e],
    results: [0x7e],
    body: [0x20, 0x00, 0x42, 0x0a, 0x80, 0x42, 0x0a, 0x7f, 0x0f],
  });
  assert.equal(verifyWasmModuleLeaf(div64Ok, { profile: WASM32_KERNEL_PROFILE }).ok, true);

  // Negative: `x /u 0` MUST be refused!
  const divByZero = buildKernelMod({
    params: [0x7f],
    results: [0x7f],
    body: [0x20, 0x00, 0x41, 0x00, 0x6e, 0x0f],
  });
  assert.equal(verifyWasmModuleLeaf(divByZero, { profile: WASM32_KERNEL_PROFILE }).code, "trapping-op-disallowed");

  // Negative: `x /s -1` (when x may be INT32_MIN) MUST be refused!
  const divSByNeg1 = buildKernelMod({
    params: [0x7f],
    results: [0x7f],
    body: [0x20, 0x00, 0x41, 0x7f, 0x6d, 0x0f], // 0x7f in s32 LEB = -1
  });
  assert.equal(verifyWasmModuleLeaf(divSByNeg1, { profile: WASM32_KERNEL_PROFILE }).code, "trapping-op-disallowed");

  // Negative: `if (d != 0) x /s d` WITHOUT ruling out `(INT32_MIN, -1)` MUST be refused!
  const divSOnlyNonZero = buildKernelMod({
    params: [0x7f, 0x7f],
    results: [0x7f],
    body: [
      0x20, 0x01, 0x45, 0x04, 0x40, 0x41, 0x00, 0x0f, 0x0b,
      0x20, 0x00, 0x20, 0x01, 0x6d, 0x0f,
    ],
  });
  assert.equal(verifyWasmModuleLeaf(divSOnlyNonZero, { profile: WASM32_KERNEL_PROFILE }).code, "trapping-op-disallowed");

  // Negative: 64-bit `x /s -1` MUST be refused!
  const divS64ByNeg1 = buildKernelMod({
    params: [0x7e],
    results: [0x7e],
    body: [0x20, 0x00, 0x42, 0x7f, 0x7f, 0x0f], // i64.const -1; i64.div_s
  });
  assert.equal(verifyWasmModuleLeaf(divS64ByNeg1, { profile: WASM32_KERNEL_PROFILE }).code, "trapping-op-disallowed");
});

// ---------------------------------------------------------------------------
// 7. `tnum` alignment across joins & variable-stride atomic loops
// ---------------------------------------------------------------------------

test("tnum preserves alignment residues across joins and variable-stride atomic loops, failing closed on misaligned arms/strides", () => {
  // Positive: `(p + 4) & 7 == 0` -> if (c) { p += 8 } else { p += 16 } -> i64.atomic.load offset=4 (p)
  // After join, p is STILL proven `=== 4 (mod 8)` via tnum, so `p + 4 === 0 (mod 8)`!
  const joinResidueOk = buildKernelMod({
    shared: true,
    params: [0x7f, 0x7f], // p, c
    results: [0x7e],
    body: [
      // guard p <= 65500
      0x20, 0x00, 0x41, ...s32Leb(65500), 0x4b, 0x04, 0x40, 0x42, 0x00, 0x0f, 0x0b,
      // guard ((p + 4) & 7) == 0
      0x20, 0x00, 0x41, 0x04, 0x6a, 0x41, 0x07, 0x71, 0x04, 0x40, 0x42, 0x00, 0x0f, 0x0b,
      // if (c) { p = p + 8 } else { p = p + 16 }
      0x20, 0x01,
      0x04, 0x40,
      0x20, 0x00, 0x41, 0x08, 0x6a, 0x21, 0x00,
      0x05,
      0x20, 0x00, 0x41, 0x10, 0x6a, 0x21, 0x00,
      0x0b,
      // i64.atomic.load align=3 offset=4 (p)
      0x20, 0x00, 0xfe, 0x11, 0x03, 0x04, 0x0f,
    ],
  });
  const joinResidueRes = verifyWasmModuleLeaf(joinResidueOk, { profile: WASM32_KERNEL_THREADS_PROFILE });
  assert.equal(joinResidueRes.ok, true, joinResidueRes.message);

  // Negative: one arm adds 4 (misaligns mod 8!) -> MUST fail closed with `unaligned-atomic-access`!
  const joinResidueBad = buildKernelMod({
    shared: true,
    params: [0x7f, 0x7f],
    results: [0x7e],
    body: [
      0x20, 0x00, 0x41, ...s32Leb(65500), 0x4b, 0x04, 0x40, 0x42, 0x00, 0x0f, 0x0b,
      0x20, 0x00, 0x41, 0x04, 0x6a, 0x41, 0x07, 0x71, 0x04, 0x40, 0x42, 0x00, 0x0f, 0x0b,
      0x20, 0x01,
      0x04, 0x40,
      0x20, 0x00, 0x41, 0x08, 0x6a, 0x21, 0x00,
      0x05,
      0x20, 0x00, 0x41, 0x04, 0x6a, 0x21, 0x00, // +4 breaks mod-8!
      0x0b,
      0x20, 0x00, 0xfe, 0x11, 0x03, 0x04, 0x0f,
    ],
  });
  const joinResidueBadRes = verifyWasmModuleLeaf(joinResidueBad, { profile: WASM32_KERNEL_THREADS_PROFILE });
  assert.equal(joinResidueBadRes.ok, false);
  assert.equal(joinResidueBadRes.code, "unaligned-atomic-access");

  // Positive: variable-stride atomic loop where `stride` is guarded `(stride & 3) == 0`
  // params: p=0, stride=1, n=2; local: i=3, acc=4
  const varStrideOk = buildKernelMod({
    shared: true,
    params: [0x7f, 0x7f, 0x7f],
    results: [0x7f],
    locals: [[2, 0x7f]],
    body: [
      // guard (p & 3) == 0 and (stride & 3) == 0 and n <= 16
      0x20, 0x00, 0x41, 0x03, 0x71, 0x04, 0x40, 0x41, 0x00, 0x0f, 0x0b,
      0x20, 0x01, 0x41, 0x03, 0x71, 0x04, 0x40, 0x41, 0x00, 0x0f, 0x0b,
      0x20, 0x02, 0x41, 0x10, 0x4b, 0x04, 0x40, 0x41, 0x00, 0x0f, 0x0b,
      // loop (i from 0 to n): bottom-tested br_if loop with variable stride
      0x20, 0x02, 0x45, 0x04, 0x40, 0x41, 0x00, 0x0f, 0x0b, // if (n == 0) return 0
      0x03, 0x40,
      0x20, 0x00, 0x41, ...s32Leb(65532), 0x4b, 0x04, 0x40, 0x20, 0x04, 0x0f, 0x0b, // if (p > 65532) return acc
      0x20, 0x00, 0xfe, 0x10, 0x02, 0x00, // i32.atomic.load align=2 offset=0
      0x20, 0x04, 0x6a, 0x21, 0x04,
      0x20, 0x00, 0x20, 0x01, 0x6a, 0x21, 0x00, // p = p + stride (variable stride!)
      0x20, 0x03, 0x41, 0x01, 0x6a, 0x22, 0x03, // i = i + 1 (tee)
      0x20, 0x02, 0x49,                         // i <u n
      0x0d, 0x00,                               // br_if 0
      0x0b,
      0x20, 0x04, 0x0f,
    ],
  });
  const varStrideRes = verifyWasmModuleLeaf(varStrideOk, { profile: WASM32_KERNEL_THREADS_PROFILE });
  assert.equal(varStrideRes.ok, true, varStrideRes.message);

  // Negative: variable-stride atomic loop WITHOUT proving `(stride & 3) == 0` -> MUST fail closed!
  const varStrideBad = buildKernelMod({
    shared: true,
    params: [0x7f, 0x7f, 0x7f],
    results: [0x7f],
    locals: [[2, 0x7f]],
    body: [
      0x20, 0x00, 0x41, 0x03, 0x71, 0x04, 0x40, 0x41, 0x00, 0x0f, 0x0b,
      // missing stride alignment guard!
      0x20, 0x02, 0x41, 0x10, 0x4b, 0x04, 0x40, 0x41, 0x00, 0x0f, 0x0b,
      0x20, 0x02, 0x45, 0x04, 0x40, 0x41, 0x00, 0x0f, 0x0b,
      0x03, 0x40,
      0x20, 0x00, 0x41, ...s32Leb(65532), 0x4b, 0x04, 0x40, 0x20, 0x04, 0x0f, 0x0b,
      0x20, 0x00, 0xfe, 0x10, 0x02, 0x00,
      0x20, 0x04, 0x6a, 0x21, 0x04,
      0x20, 0x00, 0x20, 0x01, 0x6a, 0x21, 0x00,
      0x20, 0x03, 0x41, 0x01, 0x6a, 0x22, 0x03,
      0x20, 0x02, 0x49,
      0x0d, 0x00,
      0x0b,
      0x20, 0x04, 0x0f,
    ],
  });
  const varStrideBadRes = verifyWasmModuleLeaf(varStrideBad, { profile: WASM32_KERNEL_THREADS_PROFILE });
  assert.equal(varStrideBadRes.ok, false);
  assert.equal(varStrideBadRes.code, "unaligned-atomic-access");

  // Also test under WASM32_THREADS_PROFILE (non-kernel threads)
  assert.equal(verifyWasmModuleLeaf(joinResidueOk, { profile: WASM32_THREADS_PROFILE }).ok, true);
  assert.equal(verifyWasmModuleLeaf(joinResidueBad, { profile: WASM32_THREADS_PROFILE }).code, "unaligned-atomic-access");
});

// ---------------------------------------------------------------------------
// 8. Multi-value block / `if` / `else` / `br` result joins (positive + negative)
// ---------------------------------------------------------------------------

test("multi-value block and if/else result joins preserve bounds and fail closed when any arm is unbounded", () => {
  // Positive: `if (result i32) { 10 } else { 20 }` -> `[10, 20]` -> `i32.load`
  const ifResultOk = verifyWasmLeaf(
    [
      0x00, 0x20, 0x00,
      0x04, 0x7f,       // if (result i32)
      0x41, 0x0a,       // 10
      0x05,             // else
      0x41, 0x14,       // 20
      0x0b,             // end -> [10, 20]
      0x28, 0x02, 0x00, // i32.load
      0x0b,
    ],
    { memoryPages: 1, signature: { params: ["i32"], results: ["i32"] } },
  );
  assert.equal(ifResultOk.ok, true, ifResultOk.message);

  // Negative: `if (result i32) { 10 } else { param2 }` (param2 is unbounded top, not len) -> top -> OOB!
  const ifResultBad = verifyWasmLeaf(
    [
      0x00, 0x20, 0x00,
      0x04, 0x7f,
      0x41, 0x0a,
      0x05,
      0x20, 0x02,       // unbounded param
      0x0b,
      0x28, 0x02, 0x00,
      0x0b,
    ],
    { memoryPages: 1, signature: { params: ["i32", "i32", "i32"], results: ["i32"] } },
  );
  assert.equal(ifResultBad.ok, false);
  assert.equal(ifResultBad.code, "memory-out-of-bounds");

  // Positive: `block (param i32) (result i32)` preserves entry param bounds and `br_table` joins results
  const blockParamAndTableOk = buildLocalMemMod({
    params: [0x7f],
    results: [0x7f],
    extraTypes: [
      [0x60, 0x01, 0x7f, 0x01, 0x7f], // type 1: (i32) -> (i32)
    ],
    body: [
      0x41, 0x10,       // param = 16
      0x02, 0x01,       // block (param i32) (result i32)
      0x20, 0x00,       // selector
      0x0e, 0x01, 0x00, 0x00, // br_table [0] default 0 (passes 16 to block exit)
      0x0b,             // end -> [16, 16]
      0x28, 0x02, 0x00, // i32.load
    ],
  });
  const blockParamAndTableRes = verifyWasmModuleLeaf(blockParamAndTableOk);
  assert.equal(blockParamAndTableRes.ok, true, blockParamAndTableRes.message);

  // Positive: multi-value block `(result i32 i32)` returning `(10, 20)` via `br_if` or `(30, 40)` via fallthrough,
  // then dereferencing BOTH returned addresses!
  const multiValOk = buildLocalMemMod({
    params: [0x7f],
    results: [0x7f],
    extraTypes: [
      [0x60, 0x00, 0x02, 0x7f, 0x7f], // type 1: () -> (i32, i32)
    ],
    body: [
      0x02, 0x01,       // block (type 1: -> i32, i32)
      0x41, 0x0a,       // 10
      0x41, 0x14,       // 20
      0x20, 0x00,       // cond
      0x0d, 0x00,       // br_if 0 (if taken, exits with (10, 20))
      0x1a, 0x1a,       // drop, drop
      0x41, 0x1e,       // 30
      0x41, 0x28,       // 40
      0x0b,             // end -> ([10, 30], [20, 40])
      0x28, 0x02, 0x00, // i32.load from second result ([20, 40])
      0x1a,             // drop
      0x28, 0x02, 0x00, // i32.load from first result ([10, 30])
    ],
  });
  const multiValRes = verifyWasmModuleLeaf(multiValOk);
  assert.equal(multiValRes.ok, true, multiValRes.message);

  // Negative: multi-value block where one `br 0` passes an OOB address (65536) in slot 1 -> MUST fail closed!
  const multiValBad = buildLocalMemMod({
    params: [0x7f],
    results: [0x7f],
    extraTypes: [
      [0x60, 0x00, 0x02, 0x7f, 0x7f],
    ],
    body: [
      0x02, 0x01,
      0x41, 0x0a,
      0x41, ...s32Leb(65536), // OOB in slot 1!
      0x20, 0x00,
      0x0d, 0x00,
      0x1a, 0x1a,
      0x41, 0x1e,
      0x41, 0x28,
      0x0b,
      0x28, 0x02, 0x00, // deref slot 1 -> OOB!
      0x1a,
      0x28, 0x02, 0x00,
    ],
  });
  const multiValBadRes = verifyWasmModuleLeaf(multiValBad);
  assert.equal(multiValBadRes.ok, false);
  assert.equal(multiValBadRes.code, "memory-out-of-bounds");

  // Negative: loop block parameter MUST stay widened at header (soundness check!)
  const loopParamBad = buildLocalMemMod({
    params: [0x7f],
    results: [0x7f],
    extraTypes: [
      [0x60, 0x01, 0x7f, 0x01, 0x7f], // type 1: (i32) -> (i32)
    ],
    body: [
      0x41, 0x00,       // initial loop param = 0
      0x03, 0x01,       // loop (param i32) (result i32) -> param widened to top!
      0x28, 0x02, 0x00, // i32.load on loop param -> MUST fail closed!
      0x0b,
    ],
  });
  const loopParamBadRes = verifyWasmModuleLeaf(loopParamBad);
  assert.equal(loopParamBadRes.ok, false);
  assert.equal(loopParamBadRes.code, "memory-out-of-bounds");
});

test("evalI32Sub and evalI64Sub preserve maxMinusLen across non-underflowing range subtractions", () => {
  // Positive 1: direct non-underflowing range subtraction (a.lo >= b.hi) with non-constant b in [1, 8]
  const aDirect = makeInt(8, 4095, -1, 5, 0, 1);
  const bRange = makeInt(1, 8, null, 3, 0, 1);
  const subDirect = evalI32Sub(aDirect, bRange);
  assert.equal(subDirect.kind, "int");
  if (subDirect.kind === "int") {
    assert.equal(subDirect.lo, 0);
    assert.equal(subDirect.hi, 4094);
    assert.equal(subDirect.maxMinusLen, -2);
  }

  // Positive 2: relational non-underflowing subtraction (i >=u bpp, i.lo=1 < bpp.hi=8, i.maxMinusLen=-1)
  const localVersions = [0, 0, 0, 1, 0, 1];
  const rel = makeRelState();
  addDiffUpperFact(rel, 3, 5, 0, localVersions); // local[3] (bpp) - local[5] (i) <= 0 => i >= bpp
  const iVal = makeInt(1, 4095, -1, 5, 0, 1);
  const subRel = evalI32Sub(iVal, bRange, rel, localVersions);
  assert.equal(subRel.kind, "int");
  if (subRel.kind === "int") {
    assert.equal(subRel.lo, 0);
    assert.equal(subRel.hi, 4094);
    assert.equal(subRel.maxMinusLen, -2);
  }

  // Positive 3: 64-bit direct non-underflowing range subtraction preserves maxMinusLen
  const a64 = makeInt64(8, 4095, -1, 5, 0, 1);
  const b64 = makeInt64(1, 8, null, 3, 0, 1);
  const sub64 = evalI64Sub(a64, b64);
  assert.equal(sub64.kind, "int");
  if (sub64.kind === "int") {
    assert.equal(sub64.lo, 0);
    assert.equal(sub64.hi, 4094);
    assert.equal(sub64.maxMinusLen, -2);
  }

  // Negative: without relational i >= bpp when a.lo < b.hi, subtraction may underflow and must fail closed to top
  const subUnguarded = evalI32Sub(iVal, bRange, makeRelState(), localVersions);
  assert.equal(subUnguarded.kind, "top");

  // Negative: when a.maxMinusLen is null, result maxMinusLen must stay null
  const aNoRel = makeInt(8, 4095, null, 5, 0, 1);
  const subNoRel = evalI32Sub(aNoRel, bRange);
  assert.equal(subNoRel.kind, "int");
  if (subNoRel.kind === "int") {
    assert.equal(subNoRel.maxMinusLen, null);
  }
});
