import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { DEFAULT_LIMITS, decodeWasmModule, i32Val, instantiateModule, prepareCall, run } from "../src/wasm/interp/index.ts";
import { parseWasmRecursionFlag, wasmPrefixedOpStackArity } from "../src/wasm/recursion.ts";
import { WASM32_LEAF_PROFILE, WASM32_SIMD_PROFILE, WASM32_WASI_PROFILE, WASM64_LEAF_PROFILE } from "../src/wasm/targets.ts";
import { verifyWasmModuleLeaf, type WasmRecursionSpec } from "../src/wasm/verify-leaf.ts";

const ROOT = join(import.meta.dirname, "..");
const CLI = join(ROOT, "src", "cli.ts");

function runCli(args: readonly string[]): { status: number; stdout: string; stderr: string } {
  const res = spawnSync(process.execPath, [CLI, ...args], {
    cwd: ROOT,
    encoding: "utf8",
  });
  return { status: res.status ?? 1, stdout: res.stdout ?? "", stderr: res.stderr ?? "" };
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

function sleb(v: number): number[] {
  const out: number[] = [];
  let n = v | 0;
  while (true) {
    const b = n & 0x7f;
    n >>= 7;
    const sign = (b & 0x40) !== 0;
    if ((n === 0 && !sign) || (n === -1 && sign)) {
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

type FnDef = {
  typeIdx: number;
  exportName?: string;
  locals?: { count: number; type: number }[];
  body: number[];
};

function buildWasm(opts: {
  memory64?: boolean;
  maxMemPages?: number;
  types: { params: number[]; results: number[] }[];
  funcs: FnDef[];
  tableFuncs?: number[];
  exportTable?: boolean;
}): number[] {
  const typePayload: number[] = [...uleb(opts.types.length)];
  for (const t of opts.types) {
    typePayload.push(0x60, ...uleb(t.params.length), ...t.params, ...uleb(t.results.length), ...t.results);
  }
  const funcPayload: number[] = [...uleb(opts.funcs.length)];
  for (const f of opts.funcs) funcPayload.push(...uleb(f.typeIdx));

  const tableSec =
    opts.tableFuncs !== undefined
      ? section(4, [0x01, 0x70, 0x01, ...uleb(opts.tableFuncs.length), ...uleb(opts.tableFuncs.length)])
      : [];
  const memFlags = opts.memory64 ? 0x05 : 0x01;
  const maxPages = opts.maxMemPages ?? 1;
  const memSec = section(5, [0x01, memFlags, 0x01, ...uleb(maxPages)]);

  const exports: { name: string; kind: number; idx: number }[] = [{ name: "memory", kind: 0x02, idx: 0 }];
  if (opts.exportTable === true && opts.tableFuncs !== undefined) {
    exports.push({ name: "tbl", kind: 0x01, idx: 0 });
  }
  for (let i = 0; i < opts.funcs.length; i++) {
    const f = opts.funcs[i]!;
    if (f.exportName !== undefined) exports.push({ name: f.exportName, kind: 0x00, idx: i });
  }
  const expPayload: number[] = [...uleb(exports.length)];
  for (const e of exports) expPayload.push(...strBytes(e.name), e.kind, ...uleb(e.idx));

  const elemSec =
    opts.tableFuncs !== undefined
      ? section(9, [0x01, 0x00, 0x41, 0x00, 0x0b, ...uleb(opts.tableFuncs.length), ...opts.tableFuncs.flatMap((x) => uleb(x))])
      : [];

  const codePayload: number[] = [...uleb(opts.funcs.length)];
  for (const f of opts.funcs) {
    const localDecls: number[] =
      f.locals !== undefined && f.locals.length > 0
        ? [...uleb(f.locals.length), ...f.locals.flatMap((l) => [...uleb(l.count), l.type])]
        : [0x00];
    const full = [...localDecls, ...f.body, 0x0b];
    codePayload.push(...uleb(full.length), ...full);
  }

  return [
    0x00, 0x61, 0x73, 0x6d,
    0x01, 0x00, 0x00, 0x00,
    ...section(1, typePayload),
    ...section(3, funcPayload),
    ...tableSec,
    ...memSec,
    ...section(7, expPayload),
    ...elemSec,
    ...section(10, codePayload),
  ];
}

const I32 = 0x7f;
const I64 = 0x7e;
const F32 = 0x7d;

/**
 * Direct recursive `sum(n: i32) -> i32`:
 *   if (n > 10) return 0;
 *   if (n == 0) return 0;
 *   return n + sum(n - 1);
 */
function buildSumDirect(maxBound: number): number[] {
  return buildWasm({
    types: [{ params: [I32], results: [I32] }],
    funcs: [
      {
        typeIdx: 0,
        exportName: "sum",
        body: [
          // if (n >u maxBound) return 0;
          0x20, 0x00, 0x41, ...sleb(maxBound), 0x4b, // local.get 0; i32.const maxBound; i32.gt_u
          0x04, 0x40,                                // if (void)
            0x41, 0x00, 0x0f,                        // i32.const 0; return
          0x0b,
          // if (n == 0) return 0;
          0x20, 0x00, 0x45,                          // local.get 0; i32.eqz
          0x04, 0x40,
            0x41, 0x00, 0x0f,
          0x0b,
          // return n + sum(n - 1)
          0x20, 0x00,
          0x20, 0x00, 0x41, 0x01, 0x6b,              // local.get 0; i32.const 1; i32.sub
          0x10, 0x00,                                // call 0
          0x6a,                                      // i32.add
        ],
      },
    ],
  });
}

test("direct wasm32 recursion fails closed by default, passes with opt-in recursion + CLI, and agrees with interpreter", () => {
  const bytes = buildSumDirect(10);

  // Default (no recursion option): MUST fail closed with call-cycle!
  const defRes = verifyWasmModuleLeaf(bytes, { profile: WASM32_LEAF_PROFILE });
  assert.equal(defRes.ok, false);
  assert.equal(defRes.code, "call-cycle");

  // Opt-in recursion: passes cleanly!
  const recRes = verifyWasmModuleLeaf(bytes, {
    profile: WASM32_LEAF_PROFILE,
    recursion: { measureParam: 0, maxDepth: 10 },
  });
  assert.equal(recRes.ok, true, `${recRes.code}: ${recRes.message}`);

  // CLI `--recursion 0:10` passes & invalid `--recursion bad` exits 2!
  const dir = mkdtempSync(join(tmpdir(), "zerolang-wasm-rec-"));
  try {
    const p = join(dir, "sum.wasm");
    writeFileSync(p, Buffer.from(bytes));
    const cliNoRec = runCli(["verify-wasm-leaf", "--wasm", p, "--target", "wasm32-core"]);
    assert.equal(cliNoRec.status, 1);
    assert.equal((JSON.parse(cliNoRec.stdout) as { code: string }).code, "call-cycle");

    const cliOk = runCli(["verify-wasm-leaf", "--wasm", p, "--target", "wasm32-core", "--recursion", "0:10"]);
    assert.equal(cliOk.status, 0, cliOk.stdout + cliOk.stderr);
    assert.equal((JSON.parse(cliOk.stdout) as { ok: boolean }).ok, true);

    const cliBad = runCli(["verify-wasm-leaf", "--wasm", p, "--target", "wasm32-core", "--recursion", "bad"]);
    assert.equal(cliBad.status, 2);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }

  // Runtime interpreter parity: sum(10) === 55
  const dec = decodeWasmModule(Uint8Array.from(bytes));
  assert.equal(dec.ok, true);
  if (!dec.ok) return;
  const inst = instantiateModule(dec.module, { limits: DEFAULT_LIMITS, imports: [], hooks: null });
  assert.equal(inst.ok, true);
  if (!inst.ok) return;
  const prep = prepareCall(inst.instance, "sum", [i32Val(10)]);
  assert.equal(prep.ok, true);
  if (!prep.ok) return;
  const executed = run(inst.instance);
  assert.equal(executed.status, "returned");
  if (executed.status === "returned") {
    assert.equal(executed.values[0]?.a, 55);
  }
});

test("mutual recursion (2-node SCC), call_indirect self-recursion, wasm64 i64 recursion, and wrapper composed depth pass cleanly", () => {
  // 1. Mutual recursion: is_even(n) <-> is_odd(n)
  const mutual = buildWasm({
    types: [{ params: [I32], results: [I32] }],
    funcs: [
      {
        typeIdx: 0,
        exportName: "is_even",
        body: [
          0x20, 0x00, 0x41, 0x08, 0x4b, 0x04, 0x40, 0x41, 0x00, 0x0f, 0x0b, // if (n > 8) return 0
          0x20, 0x00, 0x45, 0x04, 0x40, 0x41, 0x01, 0x0f, 0x0b,             // if (n == 0) return 1
          0x20, 0x00, 0x41, 0x01, 0x6b, 0x10, 0x01,                         // return is_odd(n - 1)
        ],
      },
      {
        typeIdx: 0,
        exportName: "is_odd",
        body: [
          0x20, 0x00, 0x41, 0x08, 0x4b, 0x04, 0x40, 0x41, 0x00, 0x0f, 0x0b, // if (n > 8) return 0
          0x20, 0x00, 0x45, 0x04, 0x40, 0x41, 0x00, 0x0f, 0x0b,             // if (n == 0) return 0
          0x20, 0x00, 0x41, 0x01, 0x6b, 0x10, 0x00,                         // return is_even(n - 1)
        ],
      },
    ],
  });
  assert.equal(verifyWasmModuleLeaf(mutual, { profile: WASM32_LEAF_PROFILE }).code, "call-cycle");
  const mOk = verifyWasmModuleLeaf(mutual, {
    profile: WASM32_LEAF_PROFILE,
    recursion: { measureParam: 0, maxDepth: 8 },
  });
  assert.equal(mOk.ok, true, `${mOk.code}: ${mOk.message}`);

  // 2. call_indirect self-recursion through immutable table
  const indirectRec = buildWasm({
    types: [{ params: [I32], results: [I32] }],
    tableFuncs: [0],
    funcs: [
      {
        typeIdx: 0,
        exportName: "ind_sum",
        body: [
          0x20, 0x00, 0x41, 0x06, 0x4b, 0x04, 0x40, 0x41, 0x00, 0x0f, 0x0b, // if (n > 6) return 0
          0x20, 0x00, 0x45, 0x04, 0x40, 0x41, 0x00, 0x0f, 0x0b,             // if (n == 0) return 0
          0x20, 0x00,
          0x20, 0x00, 0x41, 0x01, 0x6b,
          0x41, 0x00,                                                       // table slot 0
          0x11, 0x00, 0x00,                                                 // call_indirect type 0 table 0
          0x6a,
        ],
      },
    ],
  });
  assert.equal(verifyWasmModuleLeaf(indirectRec, { profile: WASM32_LEAF_PROFILE }).code, "call-cycle");
  const indOk = verifyWasmModuleLeaf(indirectRec, {
    profile: WASM32_LEAF_PROFILE,
    recursion: { measureParam: 0, maxDepth: 6 },
  });
  assert.equal(indOk.ok, true, `${indOk.code}: ${indOk.message}`);

  // 3. wasm64 i64 recursion
  const wasm64Rec = buildWasm({
    memory64: true,
    types: [{ params: [I64], results: [I64] }],
    funcs: [
      {
        typeIdx: 0,
        exportName: "sum64",
        body: [
          0x20, 0x00, 0x42, 0x08, 0x56, 0x04, 0x40, 0x42, 0x00, 0x0f, 0x0b, // if (n >u 8) return 0
          0x20, 0x00, 0x50, 0x04, 0x40, 0x42, 0x00, 0x0f, 0x0b,             // if (n == 0) return 0
          0x20, 0x00,
          0x20, 0x00, 0x42, 0x01, 0x7d,                                     // n - 1
          0x10, 0x00,
          0x7c,                                                             // i64.add
        ],
      },
    ],
  });
  const w64Ok = verifyWasmModuleLeaf(wasm64Rec, {
    profile: WASM64_LEAF_PROFILE,
    recursion: { measureParam: 0, maxDepth: 8 },
  });
  assert.equal(w64Ok.ok, true, `${w64Ok.code}: ${w64Ok.message}`);

  // 4. Non-exported recursive helper called by exported wrapper with constant 8 (`1 + 8 = 9 <= 16`)
  const wrapped = buildWasm({
    types: [
      { params: [], results: [I32] },
      { params: [I32], results: [I32] },
    ],
    funcs: [
      {
        typeIdx: 0,
        exportName: "entry",
        body: [0x41, 0x08, 0x10, 0x01], // call helper(8)
      },
      {
        typeIdx: 1,
        body: [
          0x20, 0x00, 0x45, 0x04, 0x40, 0x41, 0x00, 0x0f, 0x0b, // if (n == 0) return 0
          0x20, 0x00, 0x20, 0x00, 0x41, 0x01, 0x6b, 0x10, 0x01, 0x6a,
        ],
      },
    ],
  });
  const recMap = new Map<number, WasmRecursionSpec>([[1, { measureParam: 0, maxDepth: 8 }]]);
  const wOk = verifyWasmModuleLeaf(wrapped, { profile: WASM32_LEAF_PROFILE, recursionByFunc: recMap });
  assert.equal(wOk.ok, true, `${wOk.code}: ${wOk.message}`);
});

test("bounded recursion fails closed on branching multiplicity, loop recursion, non-decreasing measure, missing underflow guard, unbounded entry, and composed depth overflow", () => {
  // 1. Branching recursion: fib(n-1) + fib(n-2) -> recursive-branching-multiplicity
  const fib = buildWasm({
    types: [{ params: [I32], results: [I32] }],
    funcs: [
      {
        typeIdx: 0,
        exportName: "fib",
        body: [
          0x20, 0x00, 0x41, 0x08, 0x4b, 0x04, 0x40, 0x41, 0x00, 0x0f, 0x0b, // if (n > 8) return 0
          0x20, 0x00, 0x41, 0x01, 0x4d, 0x04, 0x40, 0x20, 0x00, 0x0f, 0x0b, // if (n <= 1) return n
          0x20, 0x00, 0x41, 0x01, 0x6b, 0x10, 0x00,                         // fib(n - 1)
          0x20, 0x00, 0x41, 0x02, 0x6b, 0x10, 0x00,                         // fib(n - 2)
          0x6a,
        ],
      },
    ],
  });
  const rFib = verifyWasmModuleLeaf(fib, {
    profile: WASM32_LEAF_PROFILE,
    recursion: { measureParam: 0, maxDepth: 8 },
  });
  assert.equal(rFib.ok, false);
  assert.equal(rFib.code, "recursive-branching-multiplicity");

  // 2. Recursive call inside a loop -> recursive-branching-multiplicity
  const loopRec = buildWasm({
    types: [{ params: [I32], results: [I32] }],
    funcs: [
      {
        typeIdx: 0,
        exportName: "loop_rec",
        body: [
          0x20, 0x00, 0x41, 0x04, 0x4b, 0x04, 0x40, 0x41, 0x00, 0x0f, 0x0b,
          0x20, 0x00, 0x45, 0x04, 0x40, 0x41, 0x00, 0x0f, 0x0b,
          0x03, 0x40, // loop
            0x20, 0x00, 0x41, 0x01, 0x6b, 0x10, 0x00, 0x1a,
          0x0b,
          0x41, 0x00,
        ],
      },
    ],
  });
  const rLoop = verifyWasmModuleLeaf(loopRec, {
    profile: WASM32_LEAF_PROFILE,
    recursion: { measureParam: 0, maxDepth: 4 },
  });
  assert.equal(rLoop.ok, false);
  assert.equal(rLoop.code, "recursive-branching-multiplicity");

  // 3. Non-decreasing measure `call self(n)` -> recursion-measure-not-decreasing
  const nonDec = buildWasm({
    types: [{ params: [I32], results: [I32] }],
    funcs: [
      {
        typeIdx: 0,
        exportName: "bad",
        body: [
          0x20, 0x00, 0x41, 0x08, 0x4b, 0x04, 0x40, 0x41, 0x00, 0x0f, 0x0b,
          0x20, 0x00, 0x45, 0x04, 0x40, 0x41, 0x00, 0x0f, 0x0b,
          0x20, 0x00, 0x10, 0x00, // calls self(n) with delta 0!
        ],
      },
    ],
  });
  const rNonDec = verifyWasmModuleLeaf(nonDec, {
    profile: WASM32_LEAF_PROFILE,
    recursion: { measureParam: 0, maxDepth: 8 },
  });
  assert.equal(rNonDec.ok, false);
  assert.equal(rNonDec.code, "recursion-measure-not-decreasing");

  // 4. Missing base-case guard (`n - 1` can underflow when n == 0!) -> recursion-measure-not-decreasing
  const noBase = buildWasm({
    types: [{ params: [I32], results: [I32] }],
    funcs: [
      {
        typeIdx: 0,
        exportName: "underflow",
        body: [
          0x20, 0x00, 0x41, 0x08, 0x4b, 0x04, 0x40, 0x41, 0x00, 0x0f, 0x0b,
          0x20, 0x00, 0x41, 0x01, 0x6b, 0x10, 0x00, // NO n == 0 guard!
        ],
      },
    ],
  });
  const rNoBase = verifyWasmModuleLeaf(noBase, {
    profile: WASM32_LEAF_PROFILE,
    recursion: { measureParam: 0, maxDepth: 8 },
  });
  assert.equal(rNoBase.ok, false);
  assert.equal(rNoBase.code, "recursion-measure-not-decreasing");

  // 5. Exported recursive function missing `n <= maxDepth` entry guard -> recursion-entry-unbounded
  const noCap = buildWasm({
    types: [{ params: [I32], results: [I32] }],
    funcs: [
      {
        typeIdx: 0,
        exportName: "unbounded",
        body: [
          0x20, 0x00, 0x45, 0x04, 0x40, 0x41, 0x00, 0x0f, 0x0b, // only n == 0 guard, NO n <= 8!
          0x20, 0x00, 0x41, 0x01, 0x6b, 0x10, 0x00,
        ],
      },
    ],
  });
  const rNoCap = verifyWasmModuleLeaf(noCap, {
    profile: WASM32_LEAF_PROFILE,
    recursion: { measureParam: 0, maxDepth: 8 },
  });
  assert.equal(rNoCap.ok, false);
  assert.equal(rNoCap.code, "recursion-entry-unbounded");

  // 6. Composed depth overflow: wrapper -> scc1(maxDepth 10) -> scc2(maxDepth 10) = 1 + 10 + 1 + 10 = 22 > 16!
  const composedOv = buildWasm({
    types: [{ params: [I32], results: [I32] }],
    funcs: [
      {
        typeIdx: 0,
        exportName: "top",
        body: [
          0x20, 0x00, 0x41, 0x0a, 0x4b, 0x04, 0x40, 0x41, 0x00, 0x0f, 0x0b,
          0x20, 0x00, 0x45, 0x04, 0x40, 0x41, 0x05, 0x10, 0x01, 0x0f, 0x0b, // base calls scc2(5)
          0x20, 0x00, 0x41, 0x01, 0x6b, 0x10, 0x00,
        ],
      },
      {
        typeIdx: 0,
        body: [
          0x20, 0x00, 0x41, 0x0a, 0x4b, 0x04, 0x40, 0x41, 0x00, 0x0f, 0x0b,
          0x20, 0x00, 0x45, 0x04, 0x40, 0x41, 0x00, 0x0f, 0x0b,
          0x20, 0x00, 0x41, 0x01, 0x6b, 0x10, 0x01,
        ],
      },
    ],
  });
  const rComp = verifyWasmModuleLeaf(composedOv, {
    profile: WASM32_LEAF_PROFILE,
    recursion: { measureParam: 0, maxDepth: 35 },
  });
  assert.equal(rComp.ok, false);
  assert.equal(rComp.code, "call-depth-exceeded");

  // 7. Non-integer measure parameter (f32) -> invalid-recursion-spec
  const floatRec = buildWasm({
    types: [{ params: [F32], results: [F32] }],
    funcs: [
      {
        typeIdx: 0,
        exportName: "f",
        body: [0x20, 0x00, 0x10, 0x00],
      },
    ],
  });
  const rFloat = verifyWasmModuleLeaf(floatRec, {
    profile: WASM32_LEAF_PROFILE,
    recursion: { measureParam: 0, maxDepth: 4 },
  });
  assert.equal(rFloat.ok, false);
  assert.equal(rFloat.code, "invalid-recursion-spec");
});

test("security review regressions: cross-SCC entry bounds, caller loads, signed comparisons, br label targets, and value-producing if/else joining", () => {
  // 1. Cross-SCC call from bounded cyclic SCC A into unguarded cyclic SCC B with unbounded argument -> MUST refuse!
  const crossSccUnbounded = buildWasm({
    types: [
      { params: [I32, I32], results: [I32] },
      { params: [I32], results: [I32] },
    ],
    funcs: [
      {
        // SCC A: outer(n, m) guards n <= 4, recurses on n - 1, calls unguarded inner(m) in base case!
        typeIdx: 0,
        exportName: "outer",
        body: [
          0x20, 0x00, 0x41, 0x04, 0x4b, 0x04, 0x40, 0x41, 0x00, 0x0f, 0x0b, // if (n >u 4) return 0
          0x20, 0x00, 0x45, 0x04, 0x40, 0x20, 0x01, 0x10, 0x01, 0x0f, 0x0b, // if (n == 0) return inner(m)
          0x20, 0x00, 0x41, 0x01, 0x6b, 0x20, 0x01, 0x10, 0x00,             // outer(n - 1, m)
        ],
      },
      {
        // SCC B: internal unguarded inner(k) with NO k <= maxDepth guard!
        typeIdx: 1,
        body: [
          0x20, 0x00, 0x45, 0x04, 0x40, 0x41, 0x00, 0x0f, 0x0b, // if (k == 0) return 0
          0x20, 0x00, 0x41, 0x01, 0x6b, 0x10, 0x01,             // inner(k - 1)
        ],
      },
    ],
  });
  const rCross = verifyWasmModuleLeaf(crossSccUnbounded, {
    profile: WASM32_LEAF_PROFILE,
    recursion: { measureParam: 0, maxDepth: 4 },
  });
  assert.equal(rCross.ok, false);
  assert.equal(rCross.code, "recursion-entry-unbounded");

  // 2. External caller loads measure from memory (previously left stale `i32.const 0` address on abstract stack!) -> MUST refuse!
  const loadedMeasureCaller = buildWasm({
    types: [
      { params: [], results: [I32] },
      { params: [I32], results: [I32] },
    ],
    funcs: [
      {
        typeIdx: 0,
        exportName: "caller",
        body: [
          0x41, 0x00,             // i32.const 0 (address)
          0x28, 0x02, 0x00,       // i32.load align=4 offset=0 -> arbitrary runtime i32!
          0x10, 0x01,             // call inner(loaded)
        ],
      },
      {
        typeIdx: 1,
        body: [
          0x20, 0x00, 0x45, 0x04, 0x40, 0x41, 0x00, 0x0f, 0x0b,
          0x20, 0x00, 0x41, 0x01, 0x6b, 0x10, 0x01,
        ],
      },
    ],
  });
  const rLoad = verifyWasmModuleLeaf(loadedMeasureCaller, {
    profile: WASM32_LEAF_PROFILE,
    recursionByFunc: new Map<number, WasmRecursionSpec>([[1, { measureParam: 0, maxDepth: 8 }]]),
  });
  assert.equal(rLoad.ok, false);
  assert.equal(rLoad.code, "recursion-entry-unbounded");

  // 3. Signed comparison (`i32.gt_s` without non-negative guard) allows negative n = -1 to bypass cap -> MUST refuse!
  const signedNegativeBypass = buildWasm({
    types: [{ params: [I32], results: [I32] }],
    funcs: [
      {
        typeIdx: 0,
        exportName: "signed_bad",
        body: [
          0x20, 0x00, 0x41, 0x08, 0x4a, 0x04, 0x40, 0x41, 0x00, 0x0f, 0x0b, // if (n >s 8) return 0  <-- -1 passes!
          0x20, 0x00, 0x45, 0x04, 0x40, 0x41, 0x00, 0x0f, 0x0b,             // if (n == 0) return 0  <-- -1 passes!
          0x20, 0x00, 0x41, 0x01, 0x6b, 0x10, 0x00,                         // call self(n - 1) -> -2, -3, ...
        ],
      },
    ],
  });
  const rSignedBad = verifyWasmModuleLeaf(signedNegativeBypass, {
    profile: WASM32_LEAF_PROFILE,
    recursion: { measureParam: 0, maxDepth: 8 },
  });
  assert.equal(rSignedBad.ok, false);
  assert.equal(rSignedBad.code, "recursion-entry-unbounded");

  // Positive control for #3: explicit signed non-negative guard `n <s 0` followed by `n >s 8` IS sound!
  const signedGuardedOk = buildWasm({
    types: [{ params: [I32], results: [I32] }],
    funcs: [
      {
        typeIdx: 0,
        exportName: "signed_ok",
        body: [
          0x20, 0x00, 0x41, 0x00, 0x48, 0x04, 0x40, 0x41, 0x00, 0x0f, 0x0b, // if (n <s 0) return 0  -> proves n >=s 0!
          0x20, 0x00, 0x41, 0x08, 0x4a, 0x04, 0x40, 0x41, 0x00, 0x0f, 0x0b, // if (n >s 8) return 0  -> proves 0 <= n <= 8!
          0x20, 0x00, 0x45, 0x04, 0x40, 0x41, 0x00, 0x0f, 0x0b,             // if (n == 0) return 0
          0x20, 0x00, 0x41, 0x01, 0x6b, 0x10, 0x00,
        ],
      },
    ],
  });
  const rSignedOk = verifyWasmModuleLeaf(signedGuardedOk, {
    profile: WASM32_LEAF_PROFILE,
    recursion: { measureParam: 0, maxDepth: 8 },
  });
  assert.equal(rSignedOk.ok, true, `${rSignedOk.code}: ${rSignedOk.message}`);

  // 4. `br` to enclosing `block` label carrying unbounded `n > 8` (previously treated as function return!) -> MUST refuse!
  const brLabelBypass = buildWasm({
    types: [{ params: [I32], results: [I32] }],
    funcs: [
      {
        typeIdx: 0,
        exportName: "br_bypass",
        body: [
          0x02, 0x40,                                                 // block $b
            0x20, 0x00, 0x41, 0x08, 0x4b,                             // n >u 8
            0x04, 0x40,                                               // if (n >u 8)
              0x0c, 0x01,                                             //   br $b  <-- escapes block with n > 8!
            0x0b,
            0x41, 0x00, 0x0f,                                         // return 0 (for n <= 8)
          0x0b,                                                       // end $b (ONLY reachable with n > 8!)
          0x20, 0x00, 0x45, 0x04, 0x40, 0x41, 0x00, 0x0f, 0x0b,
          0x20, 0x00, 0x41, 0x01, 0x6b, 0x10, 0x00,
        ],
      },
    ],
  });
  const rBrBypass = verifyWasmModuleLeaf(brLabelBypass, {
    profile: WASM32_LEAF_PROFILE,
    recursion: { measureParam: 0, maxDepth: 8 },
  });
  assert.equal(rBrBypass.ok, false);
  assert.equal(rBrBypass.code, "recursion-entry-unbounded");

  // 4b. `br` after a recursive call to enclosing `block` followed by a 2nd recursive call -> MUST refuse multiplicity!
  const brMultiCall = buildWasm({
    types: [{ params: [I32], results: [I32] }],
    funcs: [
      {
        typeIdx: 0,
        exportName: "br_multi",
        body: [
          0x20, 0x00, 0x41, 0x08, 0x4b, 0x04, 0x40, 0x41, 0x00, 0x0f, 0x0b,
          0x20, 0x00, 0x45, 0x04, 0x40, 0x41, 0x00, 0x0f, 0x0b,
          0x02, 0x40,                                                 // block $b
            0x20, 0x00, 0x41, 0x01, 0x6b, 0x10, 0x00, 0x1a,           // 1st recursive call
            0x0c, 0x00,                                               // br $b (exits block with 1 call!)
          0x0b,
          0x20, 0x00, 0x41, 0x01, 0x6b, 0x10, 0x00,                   // 2nd recursive call!
        ],
      },
    ],
  });
  const rBrMulti = verifyWasmModuleLeaf(brMultiCall, {
    profile: WASM32_LEAF_PROFILE,
    recursion: { measureParam: 0, maxDepth: 8 },
  });
  assert.equal(rBrMulti.ok, false);
  assert.equal(rBrMulti.code, "recursive-branching-multiplicity");

  // 5. Value-producing `if/else` where `then` returns non-decreasing `n` and `else` returns `n - 1` -> MUST refuse!
  const ifElseArmBypass = buildWasm({
    types: [{ params: [I32, I32], results: [I32] }],
    funcs: [
      {
        typeIdx: 0,
        exportName: "if_arm_bypass",
        body: [
          0x20, 0x00, 0x41, 0x08, 0x4b, 0x04, 0x40, 0x41, 0x00, 0x0f, 0x0b, // if (n >u 8) return 0
          0x20, 0x00, 0x45, 0x04, 0x40, 0x41, 0x00, 0x0f, 0x0b,             // if (n == 0) return 0
          0x20, 0x01,                                                       // cond
          0x04, 0x7f,                                                       // if (result i32)
            0x20, 0x00,                                                     //   then: n (NOT decreasing!)
          0x05,                                                             // else
            0x20, 0x00, 0x41, 0x01, 0x6b,                                   //   else: n - 1
          0x0b,
          0x20, 0x01,                                                       // pass cond
          0x10, 0x00,                                                       // call self(if_result, cond)
        ],
      },
    ],
  });
  const rIfArm = verifyWasmModuleLeaf(ifElseArmBypass, {
    profile: WASM32_LEAF_PROFILE,
    recursion: { measureParam: 0, maxDepth: 8 },
  });
  assert.equal(rIfArm.ok, false);
  assert.equal(rIfArm.code, "recursion-measure-not-decreasing");

  // 6. Overflowing constant add/sub in guard expression -> MUST fail closed!
  const overflowConstGuard = buildWasm({
    types: [{ params: [I32], results: [I32] }],
    funcs: [
      {
        typeIdx: 0,
        exportName: "ov_guard",
        body: [
          // i32.sub(2147483647, -1) wraps to 0x80000000; unwrapped constant folding must never certify a small bound!
          0x20, 0x00,
          0x41, ...sleb(0x7fffffff), 0x41, ...sleb(-1), 0x6b,
          0x4b, 0x04, 0x40, 0x41, 0x00, 0x0f, 0x0b,
          0x20, 0x00, 0x45, 0x04, 0x40, 0x41, 0x00, 0x0f, 0x0b,
          0x20, 0x00, 0x41, 0x01, 0x6b, 0x10, 0x00,
        ],
      },
    ],
  });
  const rOvConst = verifyWasmModuleLeaf(overflowConstGuard, {
    profile: WASM32_LEAF_PROFILE,
    recursion: { measureParam: 0, maxDepth: 8 },
  });
  assert.equal(rOvConst.ok, false);
  assert.equal(rOvConst.code, "recursion-entry-unbounded");
});

test("security review regression 1: unmodeled opcode stack reset must not pop below nested frame base", () => {
  // 1a. Unmodeled opcode (`i32.trunc_sat_f32_s`, 0xfc 0x00) resets abstract stack to nested frame's
  // baseHeight; subsequent call arg pop must NOT read outer trusted constant from below baseHeight.
  const unmodeledUnderflowCaller = buildWasm({
    types: [
      { params: [F32], results: [I32] },
      { params: [I32], results: [I32] },
    ],
    funcs: [
      {
        typeIdx: 0,
        exportName: "entry",
        body: [
          0x41, 0x01,             // i32.const 1 (outer trusted constant below block base)
          0x02, 0x7f,             // block (result i32)  [baseHeight = 1]
            0x20, 0x00,           // local.get 0 (unbounded f32)
            0xfc, 0x00,           // i32.trunc_sat_f32_s (unmodeled -> wipes stack to baseHeight=1)
            0x10, 0x01,           // call inner(arg) -> MUST NOT pop outer const 1!
          0x0b,
          0x6a,                   // i32.add
        ],
      },
      {
        typeIdx: 1,
        body: [
          0x20, 0x00, 0x45, 0x04, 0x40, 0x41, 0x00, 0x0f, 0x0b,
          0x20, 0x00, 0x41, 0x01, 0x6b, 0x10, 0x01,
        ],
      },
    ],
  });
  const rUnderflowCaller = verifyWasmModuleLeaf(unmodeledUnderflowCaller, {
    profile: WASM32_LEAF_PROFILE,
    recursionByFunc: new Map<number, WasmRecursionSpec>([[1, { measureParam: 0, maxDepth: 8 }]]),
  });
  assert.equal(rUnderflowCaller.ok, false);
  assert.equal(rUnderflowCaller.code, "recursion-entry-unbounded");

  // 1b. Same frame-base underflow inside a recursive SCC member (`verifySccMemberMeasure`).
  const unmodeledUnderflowRec = buildWasm({
    types: [{ params: [I32, F32], results: [I32] }],
    funcs: [
      {
        typeIdx: 0,
        exportName: "rec",
        body: [
          0x20, 0x00, 0x41, 0x08, 0x4b, 0x04, 0x40, 0x41, 0x00, 0x0f, 0x0b, // if (n >u 8) return 0
          0x20, 0x00, 0x45, 0x04, 0x40, 0x41, 0x00, 0x0f, 0x0b,             // if (n == 0) return 0
          0x20, 0x00, 0x41, 0x01, 0x6b,                                     // n - 1 on outer stack (below block base)
          0x02, 0x7f,                                                       // block (result i32) [baseHeight = 1]
            0x20, 0x01,                                                     // local.get 1 (f32)
            0xfc, 0x00,                                                     // i32.trunc_sat_f32_s -> wipes to baseHeight
            0x20, 0x01,                                                     // arg 1 (f32)
            0x10, 0x00,                                                     // call rec(trunc(x), x) -> MUST NOT pop outer n - 1!
          0x0b,
          0x6a,
        ],
      },
    ],
  });
  const rUnderflowRec = verifyWasmModuleLeaf(unmodeledUnderflowRec, {
    profile: WASM32_LEAF_PROFILE,
    recursion: { measureParam: 0, maxDepth: 8 },
  });
  assert.equal(rUnderflowRec.ok, false);
  assert.equal(rUnderflowRec.code, "recursion-measure-not-decreasing");
});

test("security review regression 2: loop analysis must not keep first-iteration constants across back edges", () => {
  // 2a. Loop back-edge swaps in unbounded input on iteration 2 (cross-SCC caller calling inside loop).
  const loopBackEdgeCaller = buildWasm({
    types: [
      { params: [I32], results: [I32] },
    ],
    funcs: [
      {
        typeIdx: 0,
        exportName: "entry",
        locals: [{ count: 1, type: I32 }], // local 1 = counter (starts at 0)
        body: [
          0x41, 0x01,             // first-iteration loop param = 1 (<= maxDepth)
          0x03, 0x00,             // loop (type 0: param i32 -> result i32)
            0x10, 0x01,           //   call inner(loop_param) -> iter 1: 1, iter 2: unbounded param 0!
            0x1a,                 //   drop
            0x20, 0x00,           //   push unbounded param 0 as back-edge loop param (and result)
            0x20, 0x01, 0x41, 0x01, 0x6a, 0x22, 0x01, // counter = counter + 1 (tee)
            0x41, 0x02, 0x49,     //   counter <u 2
            0x0d, 0x00,           //   br_if 0 (back edge to loop!)
          0x0b,
        ],
      },
      {
        typeIdx: 0,
        body: [
          0x20, 0x00, 0x45, 0x04, 0x40, 0x41, 0x00, 0x0f, 0x0b,
          0x20, 0x00, 0x41, 0x01, 0x6b, 0x10, 0x01,
        ],
      },
    ],
  });
  const rLoopCaller = verifyWasmModuleLeaf(loopBackEdgeCaller, {
    profile: WASM32_LEAF_PROFILE,
    recursionByFunc: new Map<number, WasmRecursionSpec>([[1, { measureParam: 0, maxDepth: 8 }]]),
  });
  assert.equal(rLoopCaller.ok, false);
  assert.equal(rLoopCaller.code, "recursion-entry-unbounded");

  // 2b. Loop back-edge swaps `n - 1` for non-decreasing `n` on iteration 2, then exits to recursive call.
  const loopBackEdgeRec = buildWasm({
    types: [{ params: [I32], results: [I32] }],
    funcs: [
      {
        typeIdx: 0,
        exportName: "rec",
        locals: [{ count: 1, type: I32 }], // local 1 = counter (starts at 0)
        body: [
          0x20, 0x00, 0x41, 0x08, 0x4b, 0x04, 0x40, 0x41, 0x00, 0x0f, 0x0b, // if (n >u 8) return 0
          0x20, 0x00, 0x45, 0x04, 0x40, 0x41, 0x00, 0x0f, 0x0b,             // if (n == 0) return 0
          0x02, 0x7f,                                                       // block (result i32)
            0x20, 0x00, 0x41, 0x01, 0x6b,                                   //   first-iter loop param = n - 1
            0x03, 0x00,                                                     //   loop (param i32 -> result i32)
              0x20, 0x01, 0x41, 0x01, 0x4f,                                 //     counter >=u 1
              0x0d, 0x01,                                                   //     br_if 1 (exits block with loop_param!)
              0x20, 0x01, 0x41, 0x01, 0x6a, 0x21, 0x01,                     //     counter += 1
              0x1a,                                                         //     drop iter-1 param
              0x20, 0x00,                                                   //     push non-decreasing n!
              0x0c, 0x00,                                                   //     br 0 (back edge!)
            0x0b,
          0x0b,
          0x10, 0x00,                                                       // call rec(n) -> MUST refuse!
        ],
      },
    ],
  });
  const rLoopRec = verifyWasmModuleLeaf(loopBackEdgeRec, {
    profile: WASM32_LEAF_PROFILE,
    recursion: { measureParam: 0, maxDepth: 8 },
  });
  assert.equal(rLoopRec.ok, false);
  assert.equal(rLoopRec.code, "recursion-measure-not-decreasing");
});

test("security review regression 3: typed if must restore its input params at else", () => {
  // 3a. Typed `if (param i32) (result i32)` must restore its input parameter at `else`
  // instead of discarding it and popping an outer constant (cross-SCC caller).
  const typedIfElseCaller = buildWasm({
    types: [
      { params: [I32, I32], results: [I32] },
      { params: [I32], results: [I32] },
    ],
    funcs: [
      {
        typeIdx: 0,
        exportName: "entry",
        body: [
          0x41, 0x01,             // outer trusted constant 1
          0x20, 0x00,             // unbounded input param for typed `if`
          0x20, 0x01,             // cond
          0x04, 0x01,             // if (type 1: param i32 -> result i32)
            0x1a,                 //   drop param
            0x41, 0x00,           //   return 0
          0x05,                   // else (param i32 MUST be restored to unbounded!)
            0x10, 0x01,           //   call inner(if_param) -> MUST NOT pop outer const 1!
          0x0b,
          0x6a,                   // i32.add
        ],
      },
      {
        typeIdx: 1,
        body: [
          0x20, 0x00, 0x45, 0x04, 0x40, 0x41, 0x00, 0x0f, 0x0b,
          0x20, 0x00, 0x41, 0x01, 0x6b, 0x10, 0x01,
        ],
      },
    ],
  });
  const rTypedIfCaller = verifyWasmModuleLeaf(typedIfElseCaller, {
    profile: WASM32_LEAF_PROFILE,
    recursionByFunc: new Map<number, WasmRecursionSpec>([[1, { measureParam: 0, maxDepth: 8 }]]),
  });
  assert.equal(rTypedIfCaller.ok, false);
  assert.equal(rTypedIfCaller.code, "recursion-entry-unbounded");

  // 3b. Same typed `if/else` param restoration inside a recursive SCC member.
  const typedIfElseRec = buildWasm({
    types: [
      { params: [I32, I32], results: [I32] },
      { params: [I32], results: [I32] },
    ],
    funcs: [
      {
        typeIdx: 0,
        exportName: "rec",
        body: [
          0x20, 0x00, 0x41, 0x08, 0x4b, 0x04, 0x40, 0x41, 0x00, 0x0f, 0x0b, // if (n >u 8) return 0
          0x20, 0x00, 0x45, 0x04, 0x40, 0x41, 0x00, 0x0f, 0x0b,             // if (n == 0) return 0
          0x20, 0x00, 0x41, 0x01, 0x6b,                                     // outer n - 1
          0x20, 0x00,                                                       // typed `if` param = non-decreasing n
          0x20, 0x01,                                                       // cond
          0x04, 0x01,                                                       // if (param i32 -> result i32)
            0x1a, 0x41, 0x00,
          0x05,                                                             // else: param MUST be restored to n!
            0x20, 0x01,                                                     // arg 1 (cond)
            0x10, 0x00,                                                     // call rec(n, cond) -> MUST refuse!
          0x0b,
          0x6a,
        ],
      },
    ],
  });
  const rTypedIfRec = verifyWasmModuleLeaf(typedIfElseRec, {
    profile: WASM32_LEAF_PROFILE,
    recursion: { measureParam: 0, maxDepth: 8 },
  });
  assert.equal(rTypedIfRec.ok, false);
  assert.equal(rTypedIfRec.code, "recursion-measure-not-decreasing");
});

test("security review regression 4: measure join tracks [minDelta, maxDelta] range and never fabricates exact M_0 equality", () => {
  // 4a. Conditional-result join mixing `M_0` (delta 0) and `M_0 - 10` (delta -10) must NOT read as
  // exact `M_0` (`delta == 0`) and fabricate an entry cap when compared against `maxDepth`.
  const fabricatedCapSelect = buildWasm({
    types: [{ params: [I32, I32], results: [I32] }],
    funcs: [
      {
        typeIdx: 0,
        exportName: "bad_cap",
        body: [
          // Only lower bound: if (n <u 10) return 0  -> curMin = 10, NO upper bound!
          0x20, 0x00, 0x41, 0x0a, 0x49, 0x04, 0x40, 0x41, 0x00, 0x0f, 0x0b,
          // v = select(n, n - 10, cond) -> runtime value is n - 10 when cond == 0!
          0x20, 0x00,
          0x20, 0x00, 0x41, 0x0a, 0x6b,
          0x20, 0x01,
          0x1b,
          // if (v >u 4) return 0  -> does NOT bound n <= 4 (allows n = 14 when cond == 0)!
          0x41, 0x04, 0x4b, 0x04, 0x40, 0x41, 0x00, 0x0f, 0x0b,
          // recurse on n - 1
          0x20, 0x00, 0x41, 0x01, 0x6b,
          0x20, 0x01,
          0x10, 0x00,
        ],
      },
    ],
  });
  const rFabCap = verifyWasmModuleLeaf(fabricatedCapSelect, {
    profile: WASM32_LEAF_PROFILE,
    recursion: { measureParam: 0, maxDepth: 4 },
  });
  assert.equal(rFabCap.ok, false);
  assert.equal(rFabCap.code, "recursion-entry-unbounded");

  // 4b. Subtracting 1 from joined `select(n, n - 10, cond)` when `curMin == 10` can underflow on
  // the `n - 10` arm (`(10 - 10) - 1 = 0xffffffff`) -> MUST refuse!
  const joinedUnderflow = buildWasm({
    types: [{ params: [I32, I32], results: [I32] }],
    funcs: [
      {
        typeIdx: 0,
        exportName: "bad_sub",
        body: [
          0x20, 0x00, 0x41, 0x0c, 0x4b, 0x04, 0x40, 0x41, 0x00, 0x0f, 0x0b, // if (n >u 12) return 0
          0x20, 0x00, 0x41, 0x0a, 0x49, 0x04, 0x40, 0x41, 0x00, 0x0f, 0x0b, // if (n <u 10) return 0 -> curMin = 10
          // v = select(n, n - 10, cond) -> range [n - 10, n]
          0x20, 0x00,
          0x20, 0x00, 0x41, 0x0a, 0x6b,
          0x20, 0x01,
          0x1b,
          // v - 1 -> on the n - 10 arm with n = 10, wraps to 0xffffffff!
          0x41, 0x01, 0x6b,
          0x20, 0x01,
          0x10, 0x00,
        ],
      },
    ],
  });
  const rJoinUnderflow = verifyWasmModuleLeaf(joinedUnderflow, {
    profile: WASM32_LEAF_PROFILE,
    recursion: { measureParam: 0, maxDepth: 12 },
  });
  assert.equal(rJoinUnderflow.ok, false);
  assert.equal(rJoinUnderflow.code, "recursion-measure-not-decreasing");

  // 4c. Positive control: joining `n - 1` and `n - 2` when `n >= 2` soundly proves `0 <= arg <= n - 1`!
  const soundRangeJoinOk = buildWasm({
    types: [{ params: [I32, I32], results: [I32] }],
    funcs: [
      {
        typeIdx: 0,
        exportName: "good_join",
        body: [
          0x20, 0x00, 0x41, 0x08, 0x4b, 0x04, 0x40, 0x41, 0x00, 0x0f, 0x0b, // if (n >u 8) return 0
          0x20, 0x00, 0x41, 0x02, 0x49, 0x04, 0x40, 0x41, 0x00, 0x0f, 0x0b, // if (n <u 2) return 0
          0x20, 0x00, 0x41, 0x01, 0x6b,                                     // n - 1
          0x20, 0x00, 0x41, 0x02, 0x6b,                                     // n - 2
          0x20, 0x01,
          0x1b,                                                             // select -> [n - 2, n - 1], nonNeg
          0x20, 0x01,
          0x10, 0x00,
        ],
      },
    ],
  });
  const rSoundJoin = verifyWasmModuleLeaf(soundRangeJoinOk, {
    profile: WASM32_LEAF_PROFILE,
    recursion: { measureParam: 0, maxDepth: 8 },
  });
  assert.equal(rSoundJoin.ok, true, `${rSoundJoin.code}: ${rSoundJoin.message}`);
});

test("security review regressions (4 findings): tail calls in recursion, memory.grow in recursive SCC, local-count DoS, and exported funcref table entries", () => {
  // Finding 1a: mixed normal `call` + `return_call` cycle where `return_call` undoes the decreasing measure
  //   f(n): if (n > 8 || n == 0) return 0; return g(n - 1)   (normal call 0x10)
  //   g(n): if (n > 8) return 0; return_call f(n + 1)        (tail call 0x12 — increases n!)
  const mixedTailCycle = buildWasm({
    types: [{ params: [I32], results: [I32] }],
    funcs: [
      {
        typeIdx: 0,
        exportName: "f",
        body: [
          0x20, 0x00, 0x41, 0x08, 0x4b, 0x04, 0x40, 0x41, 0x00, 0x0f, 0x0b, // if (n >u 8) return 0
          0x20, 0x00, 0x45, 0x04, 0x40, 0x41, 0x00, 0x0f, 0x0b,             // if (n == 0) return 0
          0x20, 0x00, 0x41, 0x01, 0x6b,                                     // n - 1
          0x10, 0x01,                                                       // call g(n - 1)
        ],
      },
      {
        typeIdx: 0,
        body: [
          0x20, 0x00, 0x41, 0x08, 0x4b, 0x04, 0x40, 0x41, 0x00, 0x0f, 0x0b, // if (n >u 8) return 0
          0x20, 0x00, 0x41, 0x01, 0x6a,                                     // n + 1 (undoes decrease!)
          0x12, 0x00,                                                       // return_call f(n + 1)
        ],
      },
    ],
  });
  const rTailCycle = verifyWasmModuleLeaf(mixedTailCycle, {
    profile: WASM32_LEAF_PROFILE,
    recursion: { measureParam: 0, maxDepth: 8 },
    features: { tailCall: true, relaxedSimd: false, wideArithmetic: false },
  });
  assert.equal(rTailCycle.ok, false, "mixed call + return_call cycle undoing measure decrease MUST fail closed");
  assert.equal(rTailCycle.code, "recursion-measure-not-decreasing");

  // Finding 1b: external caller using `return_call` to invoke an unguarded recursive helper without entry bound
  const tailExtCaller = buildWasm({
    types: [{ params: [I32], results: [I32] }],
    funcs: [
      {
        typeIdx: 0,
        exportName: "entry",
        body: [
          0x20, 0x00, // unbounded n
          0x12, 0x01, // return_call helper(n)
        ],
      },
      {
        typeIdx: 0,
        body: [
          0x20, 0x00, 0x45, 0x04, 0x40, 0x41, 0x00, 0x0f, 0x0b, // if (n == 0) return 0
          0x20, 0x00, 0x41, 0x01, 0x6b,
          0x10, 0x01,                                           // call helper(n - 1)
        ],
      },
    ],
  });
  const rTailExt = verifyWasmModuleLeaf(tailExtCaller, {
    profile: WASM32_LEAF_PROFILE,
    recursion: { measureParam: 0, maxDepth: 8 },
    features: { tailCall: true, relaxedSimd: false, wideArithmetic: false },
  });
  assert.equal(rTailExt.ok, false, "external return_call into unguarded recursive helper MUST fail closed");
  assert.equal(rTailExt.code, "recursion-entry-unbounded");

  // Finding 2: `memory.grow` inside a recursive SCC (or a callee called from a recursive SCC) MUST fail closed
  // even when `--allow-bounded-memory-grow` is enabled on a WASI profile.
  const recMemGrow = buildWasm({
    maxMemPages: 4,
    types: [{ params: [I32], results: [I32] }],
    funcs: [
      {
        typeIdx: 0,
        exportName: "rec_grow",
        body: [
          0x20, 0x00, 0x41, 0x08, 0x4b, 0x04, 0x40, 0x41, 0x00, 0x0f, 0x0b, // if (n >u 8) return 0
          0x20, 0x00, 0x45, 0x04, 0x40, 0x41, 0x00, 0x0f, 0x0b,             // if (n == 0) return 0
          0x41, 0x01, 0x40, 0x00, 0x1a,                                     // memory.grow 1; drop
          0x20, 0x00, 0x41, 0x01, 0x6b,
          0x10, 0x00,                                                       // call rec_grow(n - 1)
        ],
      },
    ],
  });
  const rRecGrow = verifyWasmModuleLeaf(recMemGrow, {
    profile: WASM32_WASI_PROFILE,
    recursion: { measureParam: 0, maxDepth: 8 },
    allowBoundedMemoryGrow: true,
  });
  assert.equal(rRecGrow.ok, false, "memory.grow inside recursive SCC MUST be refused");
  assert.equal(rRecGrow.code, "memory-grow-disallowed");

  // Finding 3: verifier memory DoS — declared local count exceeding `profile.maxLocals` (1,000 locals,
  // which passes the binary decoder's limit) + 40 nested blocks in a tiny body MUST fail closed
  // immediately on `capacity-overflow` inside `certifyWasmCallGraph` before expanding locals.
  const nestedBlocks: number[] = [];
  for (let i = 0; i < 40; i++) nestedBlocks.push(0x02, 0x40);
  nestedBlocks.push(0x20, 0x00, 0x45, 0x04, 0x40, 0x41, 0x00, 0x0f, 0x0b);
  nestedBlocks.push(0x20, 0x00, 0x41, 0x01, 0x6b, 0x10, 0x00, 0x1a);
  for (let i = 0; i < 40; i++) nestedBlocks.push(0x0b);
  nestedBlocks.push(0x41, 0x00);
  const dosLocalsWasm = buildWasm({
    types: [{ params: [I32], results: [I32] }],
    funcs: [
      {
        typeIdx: 0,
        exportName: "dos",
        locals: [{ count: 1_000, type: I32 }],
        body: nestedBlocks,
      },
    ],
  });
  const t0 = Date.now();
  const rDosLocals = verifyWasmModuleLeaf(dosLocalsWasm, {
    profile: WASM32_LEAF_PROFILE,
    recursion: { measureParam: 0, maxDepth: 8 },
  });
  const elapsedMs = Date.now() - t0;
  assert.equal(rDosLocals.ok, false, "1,000 declared locals (> profile.maxLocals) MUST fail closed before expansion");
  assert.equal(rDosLocals.code, "capacity-overflow");
  assert.ok(elapsedMs < 2000, `local-count capacity refusal took too long: ${String(elapsedMs)}ms`);

  // Finding 4: unexported recursive helper reachable through an exported funcref table MUST require an
  // internal entry bound (cannot rely on only internal callers passing small constants).
  const exportedTableRec = buildWasm({
    types: [{ params: [I32], results: [I32] }],
    tableFuncs: [1],
    exportTable: true,
    funcs: [
      {
        typeIdx: 0,
        exportName: "wrapper",
        body: [
          0x41, 0x04, // internal caller passes bounded constant 4
          0x10, 0x01, // call unexported helper(4)
        ],
      },
      {
        // Unexported recursive helper with NO self-contained entry upper bound (`n <= 8`),
        // exposed to the host via exported table `tbl`!
        typeIdx: 0,
        body: [
          0x20, 0x00, 0x45, 0x04, 0x40, 0x41, 0x00, 0x0f, 0x0b, // if (n == 0) return 0
          0x20, 0x00, 0x41, 0x01, 0x6b,
          0x10, 0x01,                                           // call helper(n - 1)
        ],
      },
    ],
  });
  const rTableRec = verifyWasmModuleLeaf(exportedTableRec, {
    profile: WASM32_LEAF_PROFILE,
    recursion: { measureParam: 0, maxDepth: 8 },
  });
  assert.equal(rTableRec.ok, false, "unexported recursive helper in exported funcref table without entry bound MUST fail closed");
  assert.equal(rTableRec.code, "recursion-entry-unbounded");
});

test("security review rescan regressions (2 medium findings): block-arity / br_table CPU DoS and non-table ref.func escapes", () => {
  // Finding 1a: multi-value block signature arity (300 results > profile.maxStackDepth = 256) fails closed upfront
  // even when the function body itself is tiny (< 40 bytes, well below maxSlotBytes)!
  const manyResults: number[] = [];
  for (let i = 0; i < 300; i++) manyResults.push(I32);
  const bigBlockBody: number[] = [
    0x02, 0x01, // block (type 1: () -> 200 x i32)
    0x00,       // unreachable (polymorphic, satisfies 200 results in 1 byte!)
    0x0b,
    0x20, 0x00, 0x41, 0x08, 0x4b, 0x04, 0x40, 0x41, 0x00, 0x0f, 0x0b,
    0x20, 0x00, 0x45, 0x04, 0x40, 0x41, 0x00, 0x0f, 0x0b,
    0x20, 0x00, 0x41, 0x01, 0x6b, 0x10, 0x00,
  ];
  const bigBlockWasm = buildWasm({
    types: [
      { params: [I32], results: [I32] },
      { params: [], results: manyResults },
    ],
    funcs: [{ typeIdx: 0, exportName: "big_block", body: bigBlockBody }],
  });
  const rBigBlock = verifyWasmModuleLeaf(bigBlockWasm, {
    profile: WASM32_LEAF_PROFILE,
    recursion: { measureParam: 0, maxDepth: 8 },
  });
  assert.equal(rBigBlock.ok, false, "block signature exceeding profile.maxStackDepth MUST fail closed");
  assert.equal(rBigBlock.code, "stack-depth-exceeded");

  // Finding 1b: small module (well under WASI maxSlotBytes = 64 KiB) with br_table repeating the same target
  // 35,000 times into a 60-result block with 60 locals charges workBudget (35000 * 121 > 4,000,000) and fails closed fast.
  const res60: number[] = [];
  for (let i = 0; i < 60; i++) res60.push(I32);
  const repeatedTargets: number[] = [];
  for (let i = 0; i < 35000; i++) repeatedTargets.push(0x00);
  const brTabBody: number[] = [
    0x02, 0x01, // block (type 1: () -> 60 x i32)
    ...res60.flatMap(() => [0x41, 0x00]),
    0x41, 0x00,
    0x0e, ...uleb(repeatedTargets.length), ...repeatedTargets, 0x00,
    0x0b,
    ...res60.map(() => 0x1a),
    0x20, 0x00, 0x41, 0x08, 0x4b, 0x04, 0x40, 0x41, 0x00, 0x0f, 0x0b,
    0x20, 0x00, 0x45, 0x04, 0x40, 0x41, 0x00, 0x0f, 0x0b,
    0x20, 0x00, 0x41, 0x01, 0x6b, 0x10, 0x00,
  ];
  const brTabWasm = buildWasm({
    types: [
      { params: [I32], results: [I32] },
      { params: [], results: res60 },
    ],
    funcs: [
      {
        typeIdx: 0,
        exportName: "br_tab_dos",
        locals: [{ count: 60, type: I32 }],
        body: brTabBody,
      },
    ],
  });
  const t0 = Date.now();
  const rBrTab = verifyWasmModuleLeaf(brTabWasm, {
    profile: WASM32_WASI_PROFILE,
    recursion: { measureParam: 0, maxDepth: 8 },
  });
  const dt = Date.now() - t0;
  assert.equal(rBrTab.ok, false, "br_table repeating target 2,500 times times arity MUST fail closed on budget");
  assert.equal(rBrTab.code, "wasm-verify-budget");
  assert.ok(dt < 2000, `br_table budget refusal took too long: ${String(dt)}ms`);

  // Finding 2: funcref escaping outside tables (exported function returning `ref.func 1` for an
  // unexported recursive helper with no entry bound, with zero tables in the module!) MUST fail closed.
  const FUNCREF = 0x70;
  const typeSec = section(1, [
    0x02,
    0x60, 0x00, 0x01, FUNCREF,          // type 0: () -> funcref
    0x60, 0x01, I32, 0x01, I32,         // type 1: (i32) -> i32
  ]);
  const funcSec = section(3, [0x02, 0x00, 0x01]);
  const memSec = section(5, [0x01, 0x01, 0x01, 0x01]);
  const expSec = section(7, [
    0x02,
    ...strBytes("memory"), 0x02, 0x00,
    ...strBytes("get_cb"), 0x00, 0x00,
  ]);
  // Declarative elem segment (flags=3, elemkind=0x00, count=1, funcidx=1) declaring func 1 for ref.func
  const declElemSec = section(9, [0x01, 0x03, 0x00, 0x01, 0x01]);
  const body0 = [0x00, 0xd2, 0x01, 0x0b]; // ref.func 1; end
  const body1 = [
    0x00,
    0x20, 0x00, 0x45, 0x04, 0x40, 0x41, 0x00, 0x0f, 0x0b, // if (n == 0) return 0 (NO upper bound!)
    0x20, 0x00, 0x41, 0x01, 0x6b,
    0x10, 0x01,                                           // call func 1(n - 1)
    0x0b,
  ];
  const codeSec = section(10, [0x02, ...uleb(body0.length), ...body0, ...uleb(body1.length), ...body1]);
  const refEscapeWasm = [
    0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
    ...typeSec, ...funcSec, ...memSec, ...expSec, ...declElemSec, ...codeSec,
  ];
  const rRefEscape = verifyWasmModuleLeaf(refEscapeWasm, {
    profile: WASM32_LEAF_PROFILE,
    recursion: { measureParam: 0, maxDepth: 8 },
  });
  assert.equal(rRefEscape.ok, false, "unexported recursive helper escaping via ref.func without entry bound MUST fail closed");
  assert.equal(rRefEscape.code, "recursion-entry-unbounded");

  // Review regression (`discussion_r5059633100`): selecting an unexported recursive helper directly
  // by function index (`funcSelector: 1`) MUST enforce its entry-bound requirement as a public entry!
  const unexportedByIdxWasm = buildWasm({
    types: [{ params: [I32], results: [I32] }],
    funcs: [
      {
        typeIdx: 0,
        exportName: "wrapper",
        body: [0x41, 0x04, 0x10, 0x01],
      },
      {
        // Unexported recursive helper with NO self-contained upper bound (n <= 8)
        typeIdx: 0,
        body: [
          0x20, 0x00, 0x45, 0x04, 0x40, 0x41, 0x00, 0x0f, 0x0b,
          0x20, 0x00, 0x41, 0x01, 0x6b,
          0x10, 0x01,
        ],
      },
    ],
  });
  const rByIdx = verifyWasmModuleLeaf(unexportedByIdxWasm, {
    profile: WASM32_LEAF_PROFILE,
    funcSelector: 1,
    recursion: { measureParam: 0, maxDepth: 8 },
  });
  assert.equal(rByIdx.ok, false, "selecting unexported recursive func by index without entry bound MUST fail closed");
  assert.equal(rByIdx.code, "recursion-entry-unbounded");
});

test("security review regression: large dead-call cyclic SCC builds and shares SCC membership Set once in O(N) time within budget", () => {
  const sccSize = 400;
  const funcs: FnDef[] = [];
  for (let i = 0; i < sccSize; i++) {
    const nextIdx = (i + 1) % sccSize;
    funcs.push({
      typeIdx: 0,
      exportName: i === 0 ? "big_scc_entry" : undefined,
      // Immediately returns 0; the cyclic call to `(i + 1) % sccSize` is dead code so all 400 functions
      // form a single cyclic SCC without needing live measure proofs.
      body: [
        0x41, 0x00, 0x0f,                 // i32.const 0; return
        0x20, 0x00, 0x10, ...uleb(nextIdx), // dead call to next SCC member
      ],
    });
  }
  const bigSccWasm = buildWasm({
    types: [{ params: [I32], results: [I32] }],
    funcs,
  });
  const t0 = Date.now();
  const res = verifyWasmModuleLeaf(bigSccWasm, {
    profile: WASM32_WASI_PROFILE,
    recursion: { measureParam: 0, maxDepth: 8 },
  });
  const elapsedMs = Date.now() - t0;
  assert.equal(res.ok, true, `400-node dead-call SCC must verify cleanly: ${res.code}: ${res.message}`);
  assert.ok(elapsedMs < 2000, `400-node SCC verification took too long (${String(elapsedMs)}ms)`);
});

test("security review regression: many tiny acyclic functions sharing a wide result signature hit preflight work budget quickly", () => {
  // 4,500 tiny acyclic functions (`unreachable`, 1 byte each) all sharing one 1,000-result signature
  // (`4,500 * 1,000 = 4,500,000 > MAX_MODULE_VERIFY_WORK = 4,000,000`) MUST fail closed in preflight
  // with `wasm-verify-budget` before per-function verification runs.
  const wideResults: number[] = [];
  for (let i = 0; i < 1000; i++) wideResults.push(I32);
  const funcs: FnDef[] = [];
  for (let i = 0; i < 4500; i++) {
    funcs.push({
      typeIdx: 0,
      exportName: `f${String(i)}`,
      body: [0x00], // unreachable (polymorphic, satisfies 1,000 results in 1 byte)
    });
  }
  const wideAcyclicWasm = buildWasm({
    types: [{ params: [], results: wideResults }],
    funcs,
  });
  const t0 = Date.now();
  const res = verifyWasmModuleLeaf(wideAcyclicWasm, {
    profile: WASM32_WASI_PROFILE,
  });
  const elapsedMs = Date.now() - t0;
  assert.equal(res.ok, false, "4,500 tiny acyclic functions sharing a 1,000-result signature MUST fail closed");
  assert.equal(res.code, "wasm-verify-budget", `expected wasm-verify-budget, got ${res.code}: ${res.message}`);
  assert.ok(elapsedMs < 2000, `wide shared-signature acyclic refusal took too long (${String(elapsedMs)}ms)`);
});

test("security review regression: repeated constant-slot call_indirect with dead self-edges charges shared budget and memoizes target sets", () => {
  // Build a module with:
  //   - 400 tiny cyclic functions (each has a dead self-call `return 0; call self`), all placed in
  //     an immutable funcref table under shared signature `(i32) -> i32`.
  //   - 25 caller functions that each perform 450 repeated constant-slot `call_indirect` calls
  //     (passing `0` as measure) after a guard, totaling 11,250 indirect sites * 400 targets = 4,500,000
  //     target visits (> MAX_MODULE_VERIFY_WORK = 4,000,000).
  // Without target-set memoization + budget charging in recursion analysis, this explodes before
  // body verification runs; with the fix, it must fail closed with `wasm-verify-budget` quickly.
  const cyclicCount = 400;
  const funcs: FnDef[] = [];
  const tableIndices: number[] = [];
  for (let i = 0; i < cyclicCount; i++) {
    tableIndices.push(i);
    funcs.push({
      typeIdx: 0,
      // Unguarded helper with a dead self-call so it forms a cyclic SCC without an entry guard.
      body: [
        0x41, 0x00, 0x0f,                // i32.const 0; return
        0x20, 0x00, 0x10, ...uleb(i),    // dead self-call
      ],
    });
  }
  // Each caller invokes `call_indirect (type 0, table 0)` 450 times in a sequence (passing i32.const 0).
  const callerBody: number[] = [];
  for (let r = 0; r < 450; r++) {
    callerBody.push(
      0x41, 0x00,           // arg0 = 0 (within [0, 8])
      0x41, 0x00,           // table slot = 0
      0x11, 0x00, 0x00,     // call_indirect type=0 table=0
      0x1a,                 // drop
    );
  }
  callerBody.push(0x41, 0x00); // return 0
  for (let c = 0; c < 25; c++) {
    funcs.push({
      typeIdx: 0,
      exportName: `caller_${String(c)}`,
      body: callerBody,
    });
  }
  const indirectSpamWasm = buildWasm({
    types: [{ params: [I32], results: [I32] }],
    tableFuncs: tableIndices,
    funcs,
  });
  const t0 = Date.now();
  const res = verifyWasmModuleLeaf(indirectSpamWasm, {
    profile: WASM32_WASI_PROFILE,
    recursion: { measureParam: 0, maxDepth: 8 },
  });
  const elapsedMs = Date.now() - t0;
  assert.equal(res.ok, false, "repeated call_indirect over 200 cyclic table targets MUST hit shared work budget");
  assert.equal(res.code, "wasm-verify-budget", `expected wasm-verify-budget, got ${res.code}: ${res.message}`);
  assert.ok(elapsedMs < 2000, `indirect recursion budget refusal took too long (${String(elapsedMs)}ms)`);
});

test("security review regression: high-arity direct and indirect calls inside recursion analyses charge params+results to shared budget", () => {
  // Valid Wasm helper signature with 500 params -> 500 results (within maxStackDepth = 1024 so preflight
  // passes, while chaining 400 calls across 11 cyclic functions creates 11 * 400 * 1000 = 4,400,000 > 4,000,000
  // abstract-stack param/result operations in recursion analyses).
  const arity = 500;
  const wideTypes: number[] = [];
  for (let i = 0; i < arity; i++) wideTypes.push(I32);

  // Helper body (type 1: 500 x i32 -> 500 x i32): pushes its 500 params straight back as results.
  const wideHelperBody: number[] = [];
  for (let i = 0; i < arity; i++) wideHelperBody.push(0x20, ...uleb(i));

  // Direct-call case: 11 cyclic functions each push 500 zeros, chain 400 direct `call 0` instructions,
  // drop the 500 results, and end with a guarded self-call.
  const buildChainBody = (selfIdx: number, indirect: boolean): number[] => {
    const body: number[] = [
      // Entry guard: if (param0 > 8) return 0; if (param0 == 0) return 0;
      0x20, 0x00, 0x41, 0x08, 0x4b, 0x04, 0x40, 0x41, 0x00, 0x0f, 0x0b,
      0x20, 0x00, 0x45, 0x04, 0x40, 0x41, 0x00, 0x0f, 0x0b,
    ];
    for (let i = 0; i < arity; i++) body.push(0x41, 0x00);
    for (let c = 0; c < 400; c++) {
      if (indirect) {
        body.push(0x41, 0x00, 0x11, 0x01, 0x00); // i32.const 0; call_indirect type=1 table=0
      } else {
        body.push(0x10, 0x00); // call 0 (wideHelper)
      }
    }
    for (let i = 0; i < arity; i++) body.push(0x1a); // drop 500 results
    body.push(0x20, 0x00, 0x41, 0x01, 0x6b, 0x10, ...uleb(selfIdx)); // call self(n - 1)
    return body;
  };

  for (const [label, indirect] of [
    ["high-arity direct calls", false],
    ["high-arity indirect calls", true],
  ] as const) {
    const funcs: FnDef[] = [{ typeIdx: 1, body: wideHelperBody }];
    for (let f = 0; f < 11; f++) {
      funcs.push({
        typeIdx: 0,
        exportName: `rec_${String(f)}`,
        body: buildChainBody(f + 1, indirect),
      });
    }
    const wasm = buildWasm({
      types: [
        { params: [I32], results: [I32] },
        { params: wideTypes, results: wideTypes },
      ],
      tableFuncs: indirect ? [0] : undefined,
      funcs,
    });
    const t0 = Date.now();
    const res = verifyWasmModuleLeaf(wasm, {
      profile: WASM32_WASI_PROFILE,
      recursion: { measureParam: 0, maxDepth: 8 },
    });
    const elapsedMs = Date.now() - t0;
    assert.equal(res.ok, false, `${label}: MUST fail closed on shared work budget`);
    assert.equal(res.code, "wasm-verify-budget", `${label}: expected wasm-verify-budget, got ${res.code}: ${res.message}`);
    assert.ok(elapsedMs < 2000, `${label}: budget refusal took too long (${String(elapsedMs)}ms)`);
  }
});

test("cross-SCC caller bounds: local.get, branch guards, select clamp, bitmask/rem_u/shr_u, and sound negative controls", () => {
  // Unguarded internal recursive helper: sum(n) -> n == 0 ? 0 : n + sum(n - 1)
  const unguardedHelper: FnDef = {
    typeIdx: 0,
    body: [
      0x20, 0x00, 0x45, 0x04, 0x40, 0x41, 0x00, 0x0f, 0x0b, // if (n == 0) return 0
      0x20, 0x00, 0x20, 0x00, 0x41, 0x01, 0x6b, 0x10, 0x01, 0x6a,
    ],
  };
  const helperSpec = new Map<number, WasmRecursionSpec>([[1, { measureParam: 0, maxDepth: 8 }]]);

  // Positive 1: caller guards parameter with `if (n >u 8) return 0` then passes `local.get 0`.
  const guardedLocal = buildWasm({
    types: [{ params: [I32], results: [I32] }],
    funcs: [
      {
        typeIdx: 0,
        exportName: "entry",
        body: [
          0x20, 0x00, 0x41, 0x08, 0x4b, 0x04, 0x40, 0x41, 0x00, 0x0f, 0x0b,
          0x20, 0x00, 0x10, 0x01,
        ],
      },
      unguardedHelper,
    ],
  });
  const rGuarded = verifyWasmModuleLeaf(guardedLocal, { profile: WASM32_LEAF_PROFILE, recursionByFunc: helperSpec });
  assert.equal(rGuarded.ok, true, `${rGuarded.code}: ${rGuarded.message}`);

  // Positive 2: caller stores constant in local (`local.set 1; local.get 1; call helper`).
  const storedConstLocal = buildWasm({
    types: [{ params: [I32], results: [I32] }],
    funcs: [
      {
        typeIdx: 0,
        exportName: "entry",
        locals: [{ count: 1, type: I32 }],
        body: [0x41, 0x06, 0x21, 0x01, 0x20, 0x01, 0x10, 0x01],
      },
      unguardedHelper,
    ],
  });
  const rStored = verifyWasmModuleLeaf(storedConstLocal, { profile: WASM32_LEAF_PROFILE, recursionByFunc: helperSpec });
  assert.equal(rStored.ok, true, `${rStored.code}: ${rStored.message}`);

  // Positive 3: branchless clamp `select(8, n, n >u 8)` and bitmask `n & 7` and `rem_u(n, 8)` and `shr_u(n, 29)`.
  const clampedBodies: readonly [string, number[]][] = [
    ["select(8, n, n >u 8)", [0x41, 0x08, 0x20, 0x00, 0x20, 0x00, 0x41, 0x08, 0x4b, 0x1b, 0x10, 0x01]],
    ["select(n, 8, n <=u 8)", [0x20, 0x00, 0x41, 0x08, 0x20, 0x00, 0x41, 0x08, 0x4d, 0x1b, 0x10, 0x01]],
    ["n & 7", [0x20, 0x00, 0x41, 0x07, 0x71, 0x10, 0x01]],
    ["n %u 8", [0x20, 0x00, 0x41, 0x08, 0x70, 0x10, 0x01]],
    ["n >>> 29", [0x20, 0x00, 0x41, 0x1d, 0x76, 0x10, 0x01]],
    [
      "signed >=s 0 then <=s 8",
      [
        0x20, 0x00, 0x41, 0x00, 0x48, 0x04, 0x40, 0x41, 0x00, 0x0f, 0x0b, // if (n <s 0) return 0
        0x20, 0x00, 0x41, 0x08, 0x4a, 0x04, 0x40, 0x41, 0x00, 0x0f, 0x0b, // if (n >s 8) return 0
        0x20, 0x00, 0x10, 0x01,
      ],
    ],
  ];
  for (const [name, body] of clampedBodies) {
    const mod = buildWasm({
      types: [{ params: [I32], results: [I32] }],
      funcs: [{ typeIdx: 0, exportName: "entry", body }, unguardedHelper],
    });
    const res = verifyWasmModuleLeaf(mod, { profile: WASM32_LEAF_PROFILE, recursionByFunc: helperSpec });
    assert.equal(res.ok, true, `${name}: ${res.code}: ${res.message}`);
  }

  // Negative 1: caller guard off-by-one (`n >u 9` when maxDepth = 8) -> recursion-entry-unbounded.
  const offByOneCaller = buildWasm({
    types: [{ params: [I32], results: [I32] }],
    funcs: [
      {
        typeIdx: 0,
        exportName: "entry",
        body: [
          0x20, 0x00, 0x41, 0x09, 0x4b, 0x04, 0x40, 0x41, 0x00, 0x0f, 0x0b,
          0x20, 0x00, 0x10, 0x01,
        ],
      },
      unguardedHelper,
    ],
  });
  assert.equal(
    verifyWasmModuleLeaf(offByOneCaller, { profile: WASM32_LEAF_PROFILE, recursionByFunc: helperSpec }).code,
    "recursion-entry-unbounded",
  );

  // Negative 2: signed `if (n >s 8) return 0` WITHOUT `n >=s 0` guard (`-1` bypasses!) -> recursion-entry-unbounded.
  const signedNoNonNeg = buildWasm({
    types: [{ params: [I32], results: [I32] }],
    funcs: [
      {
        typeIdx: 0,
        exportName: "entry",
        body: [
          0x20, 0x00, 0x41, 0x08, 0x4a, 0x04, 0x40, 0x41, 0x00, 0x0f, 0x0b,
          0x20, 0x00, 0x10, 0x01,
        ],
      },
      unguardedHelper,
    ],
  });
  assert.equal(
    verifyWasmModuleLeaf(signedNoNonNeg, { profile: WASM32_LEAF_PROFILE, recursionByFunc: helperSpec }).code,
    "recursion-entry-unbounded",
  );

  // Negative 3: stale comparison invalidated by `local.set 0` before `if` -> recursion-entry-unbounded.
  const staleCmp = buildWasm({
    types: [
      { params: [I32], results: [I32] },
      { params: [I32, I32], results: [I32] },
    ],
    funcs: [
      {
        typeIdx: 1,
        exportName: "entry",
        body: [
          0x20, 0x00, 0x41, 0x08, 0x4d, // cmp = (p0 <=u 8)
          0x20, 0x01, 0x21, 0x00,       // p0 = p1 (unbounded!)
          0x04, 0x7f,                   // if (cmp)
            0x20, 0x00, 0x10, 0x01,     //   call helper(p0) -> MUST NOT reuse stale cmp!
          0x05,
            0x41, 0x00,
          0x0b,
        ],
      },
      unguardedHelper,
    ],
  });
  assert.equal(
    verifyWasmModuleLeaf(staleCmp, { profile: WASM32_LEAF_PROFILE, recursionByFunc: helperSpec }).code,
    "recursion-entry-unbounded",
  );

  // Negative 4: inverted `select(n, 8, n >u 8)` picks unbounded `n` -> recursion-entry-unbounded.
  const invertedSelect = buildWasm({
    types: [{ params: [I32], results: [I32] }],
    funcs: [
      {
        typeIdx: 0,
        exportName: "entry",
        body: [0x20, 0x00, 0x41, 0x08, 0x20, 0x00, 0x41, 0x08, 0x4b, 0x1b, 0x10, 0x01],
      },
      unguardedHelper,
    ],
  });
  assert.equal(
    verifyWasmModuleLeaf(invertedSelect, { profile: WASM32_LEAF_PROFILE, recursionByFunc: helperSpec }).code,
    "recursion-entry-unbounded",
  );

  // Negative 5: local mutated inside loop must NOT keep pre-loop constant -> recursion-entry-unbounded.
  const loopMutatedLocal = buildWasm({
    types: [{ params: [I32], results: [I32] }],
    funcs: [
      {
        typeIdx: 0,
        exportName: "entry",
        locals: [{ count: 2, type: I32 }], // local 1 = k, local 2 = i
        body: [
          0x41, 0x04, 0x21, 0x01, // k = 4
          0x03, 0x40,             // loop
            0x20, 0x01, 0x10, 0x01, 0x1a, // call helper(k); drop
            0x20, 0x00, 0x21, 0x01,       // k = param 0 (unbounded!)
            0x20, 0x02, 0x41, 0x01, 0x6a, 0x22, 0x02,
            0x41, 0x02, 0x49, 0x0d, 0x00,
          0x0b,
          0x41, 0x00,
        ],
      },
      unguardedHelper,
    ],
  });
  assert.equal(
    verifyWasmModuleLeaf(loopMutatedLocal, { profile: WASM32_LEAF_PROFILE, recursionByFunc: helperSpec }).code,
    "recursion-entry-unbounded",
  );
});

test("prefixed 0xfc/0xfd/0xfe stack arity preserves unrelated stack entries and fails closed on unmodeled ops or SIMD-derived measures", () => {
  // Unit-check exact arities across 0xfc, 0xfd (Fixed-Width + Relaxed SIMD), 0xfe, and unknown fail-closed null.
  assert.deepEqual(wasmPrefixedOpStackArity(0xfc, 0), { pops: 1, pushes: 1 });   // i32.trunc_sat_f32_s
  assert.deepEqual(wasmPrefixedOpStackArity(0xfc, 10), { pops: 3, pushes: 0 });  // memory.copy
  assert.deepEqual(wasmPrefixedOpStackArity(0xfc, 19), { pops: 4, pushes: 2 });  // i64.add128
  assert.deepEqual(wasmPrefixedOpStackArity(0xfc, 22), { pops: 2, pushes: 2 });  // i64.mul_wide_u
  assert.equal(wasmPrefixedOpStackArity(0xfc, 18), null);
  assert.equal(wasmPrefixedOpStackArity(0xfc, 23), null);
  assert.deepEqual(wasmPrefixedOpStackArity(0xfd, 12), { pops: 0, pushes: 1 });  // v128.const
  assert.deepEqual(wasmPrefixedOpStackArity(0xfd, 11), { pops: 2, pushes: 0 });  // v128.store
  assert.deepEqual(wasmPrefixedOpStackArity(0xfd, 17), { pops: 1, pushes: 1 });  // i32x4.splat
  assert.deepEqual(wasmPrefixedOpStackArity(0xfd, 27), { pops: 1, pushes: 1 });  // i32x4.extract_lane
  assert.deepEqual(wasmPrefixedOpStackArity(0xfd, 82), { pops: 3, pushes: 1 });  // v128.bitselect
  assert.deepEqual(wasmPrefixedOpStackArity(0xfd, 174), { pops: 2, pushes: 1 }); // i32x4.add
  assert.deepEqual(wasmPrefixedOpStackArity(0xfd, 0x105), { pops: 3, pushes: 1 }); // f32x4.relaxed_madd
  assert.equal(wasmPrefixedOpStackArity(0xfd, 0x114), null);
  assert.deepEqual(wasmPrefixedOpStackArity(0xfe, 0x03), { pops: 0, pushes: 0 }); // atomic.fence
  assert.deepEqual(wasmPrefixedOpStackArity(0xfe, 0x10), { pops: 1, pushes: 1 }); // i32.atomic.load
  assert.deepEqual(wasmPrefixedOpStackArity(0xfe, 0x48), { pops: 3, pushes: 1 }); // i32.atomic.rmw.cmpxchg
  assert.equal(wasmPrefixedOpStackArity(0xfe, 0x4f), null);
  assert.equal(wasmPrefixedOpStackArity(0xff, 0), null);

  // Positive 1: recursive function pushes `n - 1` onto vstack, computes SIMD arg 1 via
  // `i32x4.splat`, `v128.const`, `i32x4.add`, `i32x4.extract_lane 0`, then calls self(n - 1, acc').
  const simdRec = buildWasm({
    types: [{ params: [I32, I32], results: [I32] }],
    funcs: [
      {
        typeIdx: 0,
        exportName: "simd_rec",
        body: [
          0x20, 0x00, 0x41, 0x08, 0x4b, 0x04, 0x40, 0x20, 0x01, 0x0f, 0x0b, // if (n >u 8) return acc
          0x20, 0x00, 0x45, 0x04, 0x40, 0x20, 0x01, 0x0f, 0x0b,             // if (n == 0) return acc
          // Push arg 0 = n - 1 FIRST so it stays below SIMD operations on vstack!
          0x20, 0x00, 0x41, 0x01, 0x6b,
          // Compute arg 1 using 0xfd SIMD: extract_lane(i32x4.add(i32x4.splat(acc), v128.const(1,0,0,0)), 0)
          0x20, 0x01,
          0xfd, 0x11, // i32x4.splat (sub=17)
          0xfd, 0x0c, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, // v128.const (sub=12)
          0xfd, ...uleb(174), // i32x4.add (sub=174)
          0xfd, 0x1b, 0x00,   // i32x4.extract_lane 0 (sub=27)
          0x10, 0x00,         // call simd_rec(n - 1, acc + 1)
        ],
      },
    ],
  });
  const rSimdRec = verifyWasmModuleLeaf(simdRec, {
    profile: WASM32_SIMD_PROFILE,
    recursion: { measureParam: 0, maxDepth: 8 },
  });
  assert.equal(rSimdRec.ok, true, `${rSimdRec.code}: ${rSimdRec.message}`);

  // Positive 2: recursive function using `0xfc 0x00` (`i32.trunc_sat_f32_s`) for non-measure arg
  // while `n - 1` sits below on vstack.
  const truncSatRec = buildWasm({
    types: [{ params: [I32, F32], results: [I32] }],
    funcs: [
      {
        typeIdx: 0,
        exportName: "trunc_rec",
        body: [
          0x20, 0x00, 0x41, 0x08, 0x4b, 0x04, 0x40, 0x41, 0x00, 0x0f, 0x0b,
          0x20, 0x00, 0x45, 0x04, 0x40, 0x41, 0x00, 0x0f, 0x0b,
          0x20, 0x00, 0x41, 0x01, 0x6b, // n - 1 below on stack
          0x20, 0x01, 0xfc, 0x00, 0x1a, // i32.trunc_sat_f32_s(x); drop
          0x20, 0x01,                   // arg 1 = x
          0x10, 0x00,
        ],
      },
    ],
  });
  const rTruncRec = verifyWasmModuleLeaf(truncSatRec, {
    profile: WASM32_LEAF_PROFILE,
    recursion: { measureParam: 0, maxDepth: 8 },
  });
  assert.equal(rTruncRec.ok, true, `${rTruncRec.code}: ${rTruncRec.message}`);

  // Negative: passing a SIMD-extracted lane as the measure argument MUST STILL fail closed!
  const simdMeasureBad = buildWasm({
    types: [{ params: [I32, I32], results: [I32] }],
    funcs: [
      {
        typeIdx: 0,
        exportName: "simd_bad",
        body: [
          0x20, 0x00, 0x41, 0x08, 0x4b, 0x04, 0x40, 0x41, 0x00, 0x0f, 0x0b,
          0x20, 0x00, 0x45, 0x04, 0x40, 0x41, 0x00, 0x0f, 0x0b,
          0x20, 0x00, 0xfd, 0x11, 0xfd, 0x1b, 0x00, // extract_lane(splat(n), 0) -> TOP_MEAS!
          0x20, 0x01,
          0x10, 0x00,
        ],
      },
    ],
  });
  const rSimdBad = verifyWasmModuleLeaf(simdMeasureBad, {
    profile: WASM32_SIMD_PROFILE,
    recursion: { measureParam: 0, maxDepth: 8 },
  });
  assert.equal(rSimdBad.ok, false);
  assert.equal(rSimdBad.code, "recursion-measure-not-decreasing");
});

test("all-tail O(1)-stack cycles (> maxCallDepth) pass with termination proof and fail closed on mixed cycles or missing termination", () => {
  const TAIL_FEAT = { tailCall: true, relaxedSimd: false, wideArithmetic: false };

  // Positive 1: Self all-tail state machine running 200 steps (> WASM32_LEAF_PROFILE maxCallDepth = 16).
  // tail_sum(n, acc): if (n >u 200) return 0; if (n == 0) return acc; return_call tail_sum(n - 1, acc + n);
  const tailSum200 = buildWasm({
    types: [{ params: [I32, I32], results: [I32] }],
    funcs: [
      {
        typeIdx: 0,
        exportName: "tail_sum",
        body: [
          0x20, 0x00, 0x41, ...sleb(200), 0x4b, 0x04, 0x40, 0x41, 0x00, 0x0f, 0x0b,
          0x20, 0x00, 0x45, 0x04, 0x40, 0x20, 0x01, 0x0f, 0x0b,
          0x20, 0x00, 0x41, 0x01, 0x6b, // n - 1
          0x20, 0x01, 0x20, 0x00, 0x6a, // acc + n
          0x12, 0x00,                   // return_call 0
        ],
      },
    ],
  });
  // Without recursion -> call-cycle.
  assert.equal(
    verifyWasmModuleLeaf(tailSum200, { profile: WASM32_LEAF_PROFILE, features: TAIL_FEAT }).code,
    "call-cycle",
  );
  // Without tail-call feature -> wasm-unknown-opcode.
  assert.equal(
    verifyWasmModuleLeaf(tailSum200, {
      profile: WASM32_LEAF_PROFILE,
      recursion: { measureParam: 0, maxDepth: 200 },
    }).code,
    "wasm-unknown-opcode",
  );
  // With tail-call + recursion(0:200) -> PASSES on leaf profile (maxCallDepth = 16)!
  const rTail200 = verifyWasmModuleLeaf(tailSum200, {
    profile: WASM32_LEAF_PROFILE,
    features: TAIL_FEAT,
    recursion: { measureParam: 0, maxDepth: 200 },
  });
  assert.equal(rTail200.ok, true, `${rTail200.code}: ${rTail200.message}`);

  // Runtime interpreter parity: tail_sum(200, 0) === 20100 with O(1) stack frames!
  const dec = decodeWasmModule(Uint8Array.from(tailSum200), { features: TAIL_FEAT });
  assert.equal(dec.ok, true);
  if (dec.ok) {
    const inst = instantiateModule(dec.module, {
      limits: { ...DEFAULT_LIMITS, maxCallDepth: 16 },
      imports: [],
      hooks: null,
    });
    assert.equal(inst.ok, true);
    if (inst.ok) {
      const prep = prepareCall(inst.instance, "tail_sum", [i32Val(200), i32Val(0)]);
      assert.equal(prep.ok, true);
      if (prep.ok) {
        const exec = run(inst.instance);
        assert.equal(exec.status, "returned");
        if (exec.status === "returned") {
          assert.equal(exec.values[0]?.a, 20100);
        }
      }
    }
  }

  // Positive 2: Mutual 2-function all-tail cycle (f <-> g) with 150 steps on leaf profile.
  const mutualTail150 = buildWasm({
    types: [{ params: [I32], results: [I32] }],
    funcs: [
      {
        typeIdx: 0,
        exportName: "even_tail",
        body: [
          0x20, 0x00, 0x41, ...sleb(150), 0x4b, 0x04, 0x40, 0x41, 0x00, 0x0f, 0x0b,
          0x20, 0x00, 0x45, 0x04, 0x40, 0x41, 0x01, 0x0f, 0x0b,
          0x20, 0x00, 0x41, 0x01, 0x6b, 0x12, 0x01,
        ],
      },
      {
        typeIdx: 0,
        exportName: "odd_tail",
        body: [
          0x20, 0x00, 0x41, ...sleb(150), 0x4b, 0x04, 0x40, 0x41, 0x00, 0x0f, 0x0b,
          0x20, 0x00, 0x45, 0x04, 0x40, 0x41, 0x00, 0x0f, 0x0b,
          0x20, 0x00, 0x41, 0x01, 0x6b, 0x12, 0x00,
        ],
      },
    ],
  });
  const rMutTail = verifyWasmModuleLeaf(mutualTail150, {
    profile: WASM32_LEAF_PROFILE,
    features: TAIL_FEAT,
    recursion: { measureParam: 0, maxDepth: 150 },
  });
  assert.equal(rMutTail.ok, true, `${rMutTail.code}: ${rMutTail.message}`);

  // Positive 3: return_call_indirect all-tail cycle through immutable table with 120 steps.
  const indirectTail120 = buildWasm({
    types: [{ params: [I32], results: [I32] }],
    tableFuncs: [0],
    funcs: [
      {
        typeIdx: 0,
        exportName: "ind_tail",
        body: [
          0x20, 0x00, 0x41, ...sleb(120), 0x4b, 0x04, 0x40, 0x41, 0x00, 0x0f, 0x0b,
          0x20, 0x00, 0x45, 0x04, 0x40, 0x41, 0x01, 0x0f, 0x0b,
          0x20, 0x00, 0x41, 0x01, 0x6b, 0x41, 0x00, 0x13, 0x00, 0x00,
        ],
      },
    ],
  });
  const rIndTail = verifyWasmModuleLeaf(indirectTail120, {
    profile: WASM32_LEAF_PROFILE,
    features: TAIL_FEAT,
    recursion: { measureParam: 0, maxDepth: 120 },
  });
  assert.equal(rIndTail.ok, true, `${rIndTail.code}: ${rIndTail.message}`);

  // Negative 1: MIXED cycle (`f` uses normal `call 1`, `g` uses `return_call 0`) with maxDepth = 150
  // MUST NOT qualify for O(1) stack exemption -> call-depth-exceeded!
  const mixedCycle150 = buildWasm({
    types: [{ params: [I32], results: [I32] }],
    funcs: [
      {
        typeIdx: 0,
        exportName: "mixed_f",
        body: [
          0x20, 0x00, 0x41, ...sleb(150), 0x4b, 0x04, 0x40, 0x41, 0x00, 0x0f, 0x0b,
          0x20, 0x00, 0x45, 0x04, 0x40, 0x41, 0x01, 0x0f, 0x0b,
          0x20, 0x00, 0x41, 0x01, 0x6b, 0x10, 0x01, // NORMAL call 1!
        ],
      },
      {
        typeIdx: 0,
        exportName: "mixed_g",
        body: [
          0x20, 0x00, 0x41, ...sleb(150), 0x4b, 0x04, 0x40, 0x41, 0x00, 0x0f, 0x0b,
          0x20, 0x00, 0x45, 0x04, 0x40, 0x41, 0x00, 0x0f, 0x0b,
          0x20, 0x00, 0x41, 0x01, 0x6b, 0x12, 0x00, // return_call 0
        ],
      },
    ],
  });
  const rMixed = verifyWasmModuleLeaf(mixedCycle150, {
    profile: WASM32_LEAF_PROFILE,
    features: TAIL_FEAT,
    recursion: { measureParam: 0, maxDepth: 150 },
  });
  assert.equal(rMixed.ok, false);
  assert.equal(rMixed.code, "call-depth-exceeded");

  // Negative 2: All-tail cycle missing entry bound -> recursion-entry-unbounded.
  const tailNoCap = buildWasm({
    types: [{ params: [I32], results: [I32] }],
    funcs: [
      {
        typeIdx: 0,
        exportName: "tail_unbounded",
        body: [
          0x20, 0x00, 0x45, 0x04, 0x40, 0x41, 0x00, 0x0f, 0x0b,
          0x20, 0x00, 0x41, 0x01, 0x6b, 0x12, 0x00,
        ],
      },
    ],
  });
  assert.equal(
    verifyWasmModuleLeaf(tailNoCap, {
      profile: WASM32_LEAF_PROFILE,
      features: TAIL_FEAT,
      recursion: { measureParam: 0, maxDepth: 200 },
    }).code,
    "recursion-entry-unbounded",
  );

  // Negative 3: All-tail cycle with non-decreasing measure (`return_call self(n)`) -> recursion-measure-not-decreasing.
  const tailNonDec = buildWasm({
    types: [{ params: [I32], results: [I32] }],
    funcs: [
      {
        typeIdx: 0,
        exportName: "tail_loop",
        body: [
          0x20, 0x00, 0x41, ...sleb(200), 0x4b, 0x04, 0x40, 0x41, 0x00, 0x0f, 0x0b,
          0x20, 0x00, 0x45, 0x04, 0x40, 0x41, 0x00, 0x0f, 0x0b,
          0x20, 0x00, 0x12, 0x00,
        ],
      },
    ],
  });
  assert.equal(
    verifyWasmModuleLeaf(tailNonDec, {
      profile: WASM32_LEAF_PROFILE,
      features: TAIL_FEAT,
      recursion: { measureParam: 0, maxDepth: 200 },
    }).code,
    "recursion-measure-not-decreasing",
  );
});

test("hi - lo interval measures and div_u/shr_u logarithmic bounds count base activation and reject unsound midpoints", () => {
  // Positive 1: Recursive binary search over [lo, hi) with overflow-safe midpoint `mid = lo + ((hi - lo) >>> 1)`.
  // bsearch(lo: i32, hi: i32, target: i32) -> i32:
  //   if (lo >=u hi) return -1;
  //   if ((hi - lo) >u 32767) return -1;
  //   mid = lo + ((hi - lo) >>> 1);
  //   if (mid == target) return mid;
  //   if (mid <u target) return bsearch(mid + 1, hi, target);
  //   return bsearch(lo, mid, target);
  const buildBsearch = (opts: {
    maxSpan: number;
    useOverflowMid?: boolean;
    omitPlusOne?: boolean;
    omitLoLeHiGuard?: boolean;
    omitSpanGuard?: boolean;
  }): number[] => {
    const body: number[] = [];
    if (!opts.omitLoLeHiGuard) {
      // if (lo >=u hi) return -1
      body.push(0x20, 0x00, 0x20, 0x01, 0x4f, 0x04, 0x40, 0x41, ...sleb(-1), 0x0f, 0x0b);
    }
    if (!opts.omitSpanGuard) {
      // if ((hi - lo) >u maxSpan) return -1
      body.push(
        0x20, 0x01, 0x20, 0x00, 0x6b,
        0x41, ...sleb(opts.maxSpan), 0x4b,
        0x04, 0x40, 0x41, ...sleb(-1), 0x0f, 0x0b,
      );
    }
    if (opts.useOverflowMid) {
      // UNSOUND: mid = (lo + hi) >>> 1 (can wrap 32-bit!)
      body.push(0x20, 0x00, 0x20, 0x01, 0x6a, 0x41, 0x01, 0x76, 0x21, 0x03);
    } else {
      // SOUND: mid = lo + ((hi - lo) >>> 1)
      body.push(0x20, 0x00, 0x20, 0x01, 0x20, 0x00, 0x6b, 0x41, 0x01, 0x76, 0x6a, 0x21, 0x03);
    }
    // if (mid == target) return mid
    body.push(0x20, 0x03, 0x20, 0x02, 0x46, 0x04, 0x40, 0x20, 0x03, 0x0f, 0x0b);
    // if (mid <u target) return bsearch(mid + 1 (or mid), hi, target) else return bsearch(lo, mid, target)
    body.push(
      0x20, 0x03, 0x20, 0x02, 0x49,
      0x04, 0x7f,
        ...(opts.omitPlusOne ? [0x20, 0x03] : [0x20, 0x03, 0x41, 0x01, 0x6a]),
        0x20, 0x01,
        0x20, 0x02,
        0x10, 0x00,
      0x05,
        0x20, 0x00,
        0x20, 0x03,
        0x20, 0x02,
        0x10, 0x00,
      0x0b,
    );
    return buildWasm({
      types: [{ params: [I32, I32, I32], results: [I32] }],
      funcs: [{ typeIdx: 0, exportName: "bsearch", locals: [{ count: 1, type: I32 }], body }],
    });
  };

  // 32767 = 2^15 - 1 -> 15 steps + 1 base activation = 16 activations <= maxDepth 16 (WASM32_LEAF_PROFILE)!
  const bsOk = buildBsearch({ maxSpan: 32767 });
  const rBsOk = verifyWasmModuleLeaf(bsOk, {
    profile: WASM32_LEAF_PROFILE,
    recursion: { measureParam: 0, measureHiParam: 1, maxDepth: 16, maxMeasure: 32767 },
  });
  assert.equal(rBsOk.ok, true, `${rBsOk.code}: ${rBsOk.message}`);

  // Interpreter parity: bsearch(0, 1000, 731) === 731, bsearch(0, 1000, 2000) === -1.
  const decBs = decodeWasmModule(Uint8Array.from(bsOk));
  assert.equal(decBs.ok, true);
  if (decBs.ok) {
    const inst = instantiateModule(decBs.module, { limits: DEFAULT_LIMITS, imports: [], hooks: null });
    assert.equal(inst.ok, true);
    if (inst.ok) {
      const p1 = prepareCall(inst.instance, "bsearch", [i32Val(0), i32Val(1000), i32Val(731)]);
      assert.equal(p1.ok, true);
      if (p1.ok) {
        const e1 = run(inst.instance);
        assert.equal(e1.status, "returned");
        if (e1.status === "returned") assert.equal(e1.values[0]?.a, 731);
      }
      const p2 = prepareCall(inst.instance, "bsearch", [i32Val(0), i32Val(1000), i32Val(2000)]);
      assert.equal(p2.ok, true);
      if (p2.ok) {
        const e2 = run(inst.instance);
        assert.equal(e2.status, "returned");
        if (e2.status === "returned") assert.equal((e2.values[0]?.a ?? 0) | 0, -1);
      }
    }
  }

  // Negative 1 (base activation off-by-one): 32768 = 2^15 -> 16 steps + 1 base activation = 17 > 16!
  const bsOffByOne = buildBsearch({ maxSpan: 32768 });
  const rBsOff = verifyWasmModuleLeaf(bsOffByOne, {
    profile: WASM32_LEAF_PROFILE,
    recursion: { measureParam: 0, measureHiParam: 1, maxDepth: 16, maxMeasure: 32768 },
  });
  assert.equal(rBsOff.ok, false);
  assert.equal(rBsOff.code, "call-depth-exceeded");

  // Negative 2: unsound `bsearch(mid, hi)` missing `+ 1` (infinite loop when hi - lo == 1) -> fails closed!
  const bsNoPlusOne = buildBsearch({ maxSpan: 32767, omitPlusOne: true });
  assert.equal(
    verifyWasmModuleLeaf(bsNoPlusOne, {
      profile: WASM32_LEAF_PROFILE,
      recursion: { measureParam: 0, measureHiParam: 1, maxDepth: 16, maxMeasure: 32767 },
    }).code,
    "recursion-measure-not-decreasing",
  );

  // Negative 3: unsound overflow-prone `(lo + hi) >>> 1` -> fails closed!
  const bsOverflowMid = buildBsearch({ maxSpan: 32767, useOverflowMid: true });
  assert.equal(
    verifyWasmModuleLeaf(bsOverflowMid, {
      profile: WASM32_LEAF_PROFILE,
      recursion: { measureParam: 0, measureHiParam: 1, maxDepth: 16, maxMeasure: 32767 },
    }).code,
    "recursion-measure-not-decreasing",
  );

  // Negative 4: missing `lo <=u hi` guard (allows lo = 0xffffffff, hi = 1 wrapping hi - lo = 2!) -> fails closed!
  const bsNoOrder = buildBsearch({ maxSpan: 8, omitLoLeHiGuard: true });
  assert.equal(
    verifyWasmModuleLeaf(bsNoOrder, {
      profile: WASM32_LEAF_PROFILE,
      recursion: { measureParam: 0, measureHiParam: 1, maxDepth: 8, maxMeasure: 8 },
    }).code,
    "recursion-measure-not-decreasing",
  );

  // Positive 2: `i32.div_u` by 3 (`1000 -> 333 -> 111 -> 37 -> 12 -> 4 -> 1 -> 0` = 7 steps, 8 activations <= 8).
  const div3Mod = buildWasm({
    types: [{ params: [I32], results: [I32] }],
    funcs: [
      {
        typeIdx: 0,
        exportName: "log3",
        body: [
          0x20, 0x00, 0x41, ...sleb(1000), 0x4b, 0x04, 0x40, 0x41, 0x00, 0x0f, 0x0b,
          0x20, 0x00, 0x45, 0x04, 0x40, 0x41, 0x00, 0x0f, 0x0b,
          0x41, 0x01,
          0x20, 0x00, 0x41, 0x03, 0x6e, // i32.div_u(n, 3)
          0x10, 0x00,
          0x6a,
        ],
      },
    ],
  });
  const rDiv3 = verifyWasmModuleLeaf(div3Mod, {
    profile: WASM32_LEAF_PROFILE,
    recursion: { measureParam: 0, maxDepth: 8, maxMeasure: 1000 },
  });
  assert.equal(rDiv3.ok, true, `${rDiv3.code}: ${rDiv3.message}`);
  // Off-by-one: maxDepth 7 < 8 activations -> call-depth-exceeded!
  assert.equal(
    verifyWasmModuleLeaf(div3Mod, {
      profile: WASM32_LEAF_PROFILE,
      recursion: { measureParam: 0, maxDepth: 7, maxMeasure: 1000 },
    }).code,
    "call-depth-exceeded",
  );

  // Negative 5: `i32.div_u` by 1 (non-decreasing!) -> recursion-measure-not-decreasing.
  const div1Mod = buildWasm({
    types: [{ params: [I32], results: [I32] }],
    funcs: [
      {
        typeIdx: 0,
        exportName: "bad_div1",
        body: [
          0x20, 0x00, 0x41, 0x08, 0x4b, 0x04, 0x40, 0x41, 0x00, 0x0f, 0x0b,
          0x20, 0x00, 0x45, 0x04, 0x40, 0x41, 0x00, 0x0f, 0x0b,
          0x20, 0x00, 0x41, 0x01, 0x6e, 0x10, 0x00,
        ],
      },
    ],
  });
  assert.equal(
    verifyWasmModuleLeaf(div1Mod, {
      profile: WASM32_LEAF_PROFILE,
      recursion: { measureParam: 0, maxDepth: 8 },
    }).code,
    "recursion-measure-not-decreasing",
  );

  // Positive 3 + Negative 6: Full 32-bit unguarded `n >>> 1` needs floor(32/1) + 1 = 33 activations!
  const fullShrMod = buildWasm({
    types: [{ params: [I32], results: [I32] }],
    funcs: [
      {
        typeIdx: 0,
        exportName: "bitlen",
        body: [
          0x20, 0x00, 0x45, 0x04, 0x40, 0x41, 0x00, 0x0f, 0x0b,
          0x41, 0x01,
          0x20, 0x00, 0x41, 0x01, 0x76, // n >>> 1
          0x10, 0x00,
          0x6a,
        ],
      },
    ],
  });
  assert.equal(
    verifyWasmModuleLeaf(fullShrMod, {
      profile: WASM32_WASI_PROFILE,
      recursion: { measureParam: 0, maxDepth: 33 },
    }).ok,
    true,
  );
  // maxDepth: 32 misses the final base activation -> MUST fail closed!
  assert.equal(
    verifyWasmModuleLeaf(fullShrMod, {
      profile: WASM32_WASI_PROFILE,
      recursion: { measureParam: 0, maxDepth: 32 },
    }).code,
    "recursion-entry-unbounded",
  );

  // Positive 4 + Negative 7: Cross-SCC caller invoking unguarded `hi - lo` helper with ordered vs reversed args.
  const bsearchWrapped = (callerBody: number[]): number[] =>
    buildWasm({
      types: [
        { params: [I32, I32], results: [I32] },
        { params: [I32, I32, I32], results: [I32] },
      ],
      funcs: [
        { typeIdx: 0, exportName: "entry", body: callerBody },
        {
          typeIdx: 1,
          locals: [{ count: 1, type: I32 }],
          body: [
            0x20, 0x00, 0x20, 0x01, 0x4f, 0x04, 0x40, 0x41, ...sleb(-1), 0x0f, 0x0b, // if (lo >=u hi) return -1
            0x20, 0x00, 0x20, 0x01, 0x20, 0x00, 0x6b, 0x41, 0x01, 0x76, 0x6a, 0x21, 0x03, // mid
            0x20, 0x03, 0x20, 0x02, 0x46, 0x04, 0x40, 0x20, 0x03, 0x0f, 0x0b,
            0x20, 0x03, 0x20, 0x02, 0x49,
            0x04, 0x7f,
              0x20, 0x03, 0x41, 0x01, 0x6a, 0x20, 0x01, 0x20, 0x02, 0x10, 0x01,
            0x05,
              0x20, 0x00, 0x20, 0x03, 0x20, 0x02, 0x10, 0x01,
            0x0b,
          ],
        },
      ],
    });
  const bsRecMap = new Map<number, WasmRecursionSpec>([
    [1, { measureParam: 0, measureHiParam: 1, maxDepth: 15, maxMeasure: 16383 }],
  ]);
  // Positive caller: `if (p0 >u p1) return -1; if (p1 >u 16383) return -1; call bsearch(p0, p1, 42)`
  const goodBsCaller = bsearchWrapped([
    0x20, 0x00, 0x20, 0x01, 0x4b, 0x04, 0x40, 0x41, ...sleb(-1), 0x0f, 0x0b,
    0x20, 0x01, 0x41, ...sleb(16383), 0x4b, 0x04, 0x40, 0x41, ...sleb(-1), 0x0f, 0x0b,
    0x20, 0x00, 0x20, 0x01, 0x41, 0x2a, 0x10, 0x01,
  ]);
  const rGoodBsCaller = verifyWasmModuleLeaf(goodBsCaller, {
    profile: WASM32_LEAF_PROFILE,
    recursionByFunc: bsRecMap,
  });
  assert.equal(rGoodBsCaller.ok, true, `${rGoodBsCaller.code}: ${rGoodBsCaller.message}`);

  // Negative caller: reversed `call bsearch(10, 5, 42)` -> recursion-entry-unbounded!
  const badBsCaller = bsearchWrapped([0x41, 0x0a, 0x41, 0x05, 0x41, 0x2a, 0x10, 0x01]);
  assert.equal(
    verifyWasmModuleLeaf(badBsCaller, {
      profile: WASM32_LEAF_PROFILE,
      recursionByFunc: bsRecMap,
    }).code,
    "recursion-entry-unbounded",
  );
});

test("work-bounded tree recursion requires explicit maxWork, enforces W(B, D) and composed work, and parses extended --recursion CLI", () => {
  // Branching recursion: fib(n) = (n <= 1) ? n : fib(n - 1) + fib(n - 2)
  const buildFib = (cap: number): number[] =>
    buildWasm({
      types: [{ params: [I32], results: [I32] }],
      funcs: [
        {
          typeIdx: 0,
          exportName: "fib",
          body: [
            0x20, 0x00, 0x41, ...sleb(cap), 0x4b, 0x04, 0x40, 0x41, 0x00, 0x0f, 0x0b,
            0x20, 0x00, 0x41, 0x01, 0x4d, 0x04, 0x40, 0x20, 0x00, 0x0f, 0x0b,
            0x20, 0x00, 0x41, 0x01, 0x6b, 0x10, 0x00,
            0x20, 0x00, 0x41, 0x02, 0x6b, 0x10, 0x00,
            0x6a,
          ],
        },
      ],
    });

  const fib8 = buildFib(8);
  // Without maxWork -> recursive-branching-multiplicity.
  assert.equal(
    verifyWasmModuleLeaf(fib8, {
      profile: WASM32_LEAF_PROFILE,
      recursion: { measureParam: 0, maxDepth: 8 },
    }).code,
    "recursive-branching-multiplicity",
  );
  // Exact worst-case work W(2, 8) = 2^9 - 1 = 511 -> maxWork 511 PASSES, maxWork 510 FAILS CLOSED!
  const rFibOk = verifyWasmModuleLeaf(fib8, {
    profile: WASM32_LEAF_PROFILE,
    recursion: { measureParam: 0, maxDepth: 8, maxWork: 511 },
  });
  assert.equal(rFibOk.ok, true, `${rFibOk.code}: ${rFibOk.message}`);
  const rFibTight = verifyWasmModuleLeaf(fib8, {
    profile: WASM32_LEAF_PROFILE,
    recursion: { measureParam: 0, maxDepth: 8, maxWork: 510 },
  });
  assert.equal(rFibTight.ok, false);
  assert.equal(rFibTight.code, "recursion-work-exceeded");

  // Depth 20 alone does NOT bound fanout: W(2, 20) = 2,097,151 > 10,000 -> recursion-work-exceeded!
  const fib20 = buildFib(20);
  const rFib20 = verifyWasmModuleLeaf(fib20, {
    profile: WASM32_WASI_PROFILE,
    recursion: { measureParam: 0, maxDepth: 20, maxWork: 10_000 },
  });
  assert.equal(rFib20.ok, false);
  assert.equal(rFib20.code, "recursion-work-exceeded");

  // Positive 2: Divide-and-conquer binary tree over `hi - lo <= 16` (`divFactor = 2`, 5 steps, W(2, 5) = 63).
  const treeRange = buildWasm({
    types: [{ params: [I32, I32], results: [I32] }],
    funcs: [
      {
        typeIdx: 0,
        exportName: "sum_range",
        locals: [{ count: 1, type: I32 }],
        body: [
          0x20, 0x00, 0x20, 0x01, 0x4f, 0x04, 0x40, 0x41, 0x00, 0x0f, 0x0b, // if (lo >=u hi) return 0
          0x20, 0x01, 0x20, 0x00, 0x6b, 0x41, 0x10, 0x4b, 0x04, 0x40, 0x41, 0x00, 0x0f, 0x0b, // if (hi-lo > 16) return 0
          0x20, 0x00, 0x20, 0x01, 0x20, 0x00, 0x6b, 0x41, 0x01, 0x76, 0x6a, 0x21, 0x02, // mid = lo + ((hi-lo)>>>1)
          // return mid + sum_range(lo, mid) + sum_range(mid + 1, hi)
          0x20, 0x02,
          0x20, 0x00, 0x20, 0x02, 0x10, 0x00, 0x6a,
          0x20, 0x02, 0x41, 0x01, 0x6a, 0x20, 0x01, 0x10, 0x00, 0x6a,
        ],
      },
    ],
  });
  const rTreeOk = verifyWasmModuleLeaf(treeRange, {
    profile: WASM32_LEAF_PROFILE,
    recursion: { measureParam: 0, measureHiParam: 1, maxDepth: 6, maxMeasure: 16, maxWork: 63 },
  });
  assert.equal(rTreeOk.ok, true, `${rTreeOk.code}: ${rTreeOk.message}`);
  assert.equal(
    verifyWasmModuleLeaf(treeRange, {
      profile: WASM32_LEAF_PROFILE,
      recursion: { measureParam: 0, measureHiParam: 1, maxDepth: 6, maxMeasure: 16, maxWork: 62 },
    }).code,
    "recursion-work-exceeded",
  );

  // Negative 3: Nested tree-recursive SCC A (W=15) calling tree-recursive SCC B (W=15) -> 15 + 15 * 15 = 240!
  const nestedTree = buildWasm({
    types: [{ params: [I32], results: [I32] }],
    funcs: [
      {
        typeIdx: 0,
        exportName: "outer_tree",
        body: [
          0x20, 0x00, 0x41, 0x03, 0x4b, 0x04, 0x40, 0x41, 0x00, 0x0f, 0x0b,
          0x20, 0x00, 0x45, 0x04, 0x40, 0x41, 0x03, 0x10, 0x01, 0x0f, 0x0b, // base calls inner_tree(3)
          0x20, 0x00, 0x41, 0x01, 0x6b, 0x10, 0x00,
          0x20, 0x00, 0x41, 0x01, 0x6b, 0x10, 0x00,
          0x6a,
        ],
      },
      {
        typeIdx: 0,
        body: [
          0x20, 0x00, 0x41, 0x03, 0x4b, 0x04, 0x40, 0x41, 0x00, 0x0f, 0x0b,
          0x20, 0x00, 0x45, 0x04, 0x40, 0x41, 0x01, 0x0f, 0x0b,
          0x20, 0x00, 0x41, 0x01, 0x6b, 0x10, 0x01,
          0x20, 0x00, 0x41, 0x01, 0x6b, 0x10, 0x01,
          0x6a,
        ],
      },
    ],
  });
  assert.equal(
    verifyWasmModuleLeaf(nestedTree, {
      profile: WASM32_LEAF_PROFILE,
      recursion: { measureParam: 0, maxDepth: 3, maxWork: 239 },
    }).code,
    "recursion-work-exceeded",
  );
  assert.equal(
    verifyWasmModuleLeaf(nestedTree, {
      profile: WASM32_LEAF_PROFILE,
      recursion: { measureParam: 0, maxDepth: 3, maxWork: 240 },
    }).ok,
    true,
  );

  // Negative 4: Non-tail recursive call inside a loop MUST STILL fail closed even with maxWork!
  const loopRecWithWork = buildWasm({
    types: [{ params: [I32], results: [I32] }],
    funcs: [
      {
        typeIdx: 0,
        exportName: "loop_rec",
        body: [
          0x20, 0x00, 0x41, 0x04, 0x4b, 0x04, 0x40, 0x41, 0x00, 0x0f, 0x0b,
          0x20, 0x00, 0x45, 0x04, 0x40, 0x41, 0x00, 0x0f, 0x0b,
          0x03, 0x40,
            0x20, 0x00, 0x41, 0x01, 0x6b, 0x10, 0x00, 0x1a,
          0x0b,
          0x41, 0x00,
        ],
      },
    ],
  });
  assert.equal(
    verifyWasmModuleLeaf(loopRecWithWork, {
      profile: WASM32_LEAF_PROFILE,
      recursion: { measureParam: 0, maxDepth: 4, maxWork: 1000 },
    }).code,
    "recursive-branching-multiplicity",
  );

  // Extended CLI parsing checks (valid and invalid).
  assert.deepEqual(parseWasmRecursionFlag("0:16"), { measureParam: 0, maxDepth: 16 });
  assert.deepEqual(parseWasmRecursionFlag("0:16,hi=1,max-measure=32767,max-work=63"), {
    measureParam: 0,
    measureHiParam: 1,
    maxDepth: 16,
    maxMeasure: 32767,
    maxWork: 63,
  });
  assert.equal(parseWasmRecursionFlag("0:8,hi=0"), null);
  assert.equal(parseWasmRecursionFlag("0:8,max-work=0"), null);
  assert.equal(parseWasmRecursionFlag("0:8,max-work=10,max-work=10"), null);
  assert.equal(parseWasmRecursionFlag("0:8,unknown=1"), null);

  // End-to-end CLI check for `--recursion 0:8,max-work=511` vs `0:8,max-work=510`.
  const dir = mkdtempSync(join(tmpdir(), "zerolang-wasm-tree-"));
  try {
    const p = join(dir, "fib.wasm");
    writeFileSync(p, Buffer.from(fib8));
    const cliOk = runCli(["verify-wasm-leaf", "--wasm", p, "--target", "wasm32-core", "--recursion", "0:8,max-work=511"]);
    assert.equal(cliOk.status, 0, cliOk.stdout + cliOk.stderr);
    const cliFail = runCli(["verify-wasm-leaf", "--wasm", p, "--target", "wasm32-core", "--recursion", "0:8,max-work=510"]);
    assert.equal(cliFail.status, 1);
    assert.equal((JSON.parse(cliFail.stdout) as { code: string }).code, "recursion-work-exceeded");
    const cliBad = runCli(["verify-wasm-leaf", "--wasm", p, "--target", "wasm32-core", "--recursion", "0:8,bogus=1"]);
    assert.equal(cliBad.status, 2);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("security review regressions (PR #2074): composed cross-SCC work sums/loops, full-u64 64-bit work bound, and i64.shr_u 32 termination", () => {
  // Reusable child tree-recursive SCC (maxDepth=3, B=2 => W(2, 3) = 15 activations).
  const makeChildTree = (selfIdx: number): FnDef => ({
    typeIdx: 0,
    body: [
      0x20, 0x00, 0x41, 0x03, 0x4b, 0x04, 0x40, 0x41, 0x00, 0x0f, 0x0b,
      0x20, 0x00, 0x45, 0x04, 0x40, 0x41, 0x01, 0x0f, 0x0b,
      0x20, 0x00, 0x41, 0x01, 0x6b, 0x10, ...uleb(selfIdx),
      0x20, 0x00, 0x41, 0x01, 0x6b, 0x10, ...uleb(selfIdx),
      0x6a,
    ],
  });

  // Finding 1a: Repeated call sites to the SAME child SCC (`call inner(3); call inner(3)`).
  // Outer ownW=15, crossWork = 15 + 15 = 30 => total = 15 + 15 * 30 = 465 (previously undercounted as 225!).
  const repeatedChildCalls = buildWasm({
    types: [{ params: [I32], results: [I32] }],
    funcs: [
      {
        typeIdx: 0,
        exportName: "outer_rep",
        body: [
          0x20, 0x00, 0x41, 0x03, 0x4b, 0x04, 0x40, 0x41, 0x00, 0x0f, 0x0b,
          0x20, 0x00, 0x45, 0x04, 0x40,
            0x41, 0x03, 0x10, 0x01, // 1st call to inner (W=15)
            0x41, 0x03, 0x10, 0x01, // 2nd call to inner (W=15)
            0x6a, 0x0f,
          0x0b,
          0x20, 0x00, 0x41, 0x01, 0x6b, 0x10, 0x00,
          0x20, 0x00, 0x41, 0x01, 0x6b, 0x10, 0x00,
          0x6a,
        ],
      },
      makeChildTree(1),
    ],
  });
  assert.equal(
    verifyWasmModuleLeaf(repeatedChildCalls, {
      profile: WASM32_LEAF_PROFILE,
      recursion: { measureParam: 0, maxDepth: 3, maxWork: 464 },
    }).code,
    "recursion-work-exceeded",
  );
  assert.equal(
    verifyWasmModuleLeaf(repeatedChildCalls, {
      profile: WASM32_LEAF_PROFILE,
      recursion: { measureParam: 0, maxDepth: 3, maxWork: 465 },
    }).ok,
    true,
  );

  // Finding 1b: Sum across TWO distinct child SCCs (`call childA(3) + call childB(3)`).
  // Outer ownW=15, crossWork = 15 + 15 = 30 => total = 15 + 15 * 30 = 465 (previously took max=15!).
  const twoDistinctChildren = buildWasm({
    types: [{ params: [I32], results: [I32] }],
    funcs: [
      {
        typeIdx: 0,
        exportName: "outer_two",
        body: [
          0x20, 0x00, 0x41, 0x03, 0x4b, 0x04, 0x40, 0x41, 0x00, 0x0f, 0x0b,
          0x20, 0x00, 0x45, 0x04, 0x40,
            0x41, 0x03, 0x10, 0x01, // childA (W=15)
            0x41, 0x03, 0x10, 0x02, // childB (W=15)
            0x6a, 0x0f,
          0x0b,
          0x20, 0x00, 0x41, 0x01, 0x6b, 0x10, 0x00,
          0x20, 0x00, 0x41, 0x01, 0x6b, 0x10, 0x00,
          0x6a,
        ],
      },
      makeChildTree(1),
      makeChildTree(2),
    ],
  });
  assert.equal(
    verifyWasmModuleLeaf(twoDistinctChildren, {
      profile: WASM32_LEAF_PROFILE,
      recursion: { measureParam: 0, maxDepth: 3, maxWork: 464 },
    }).code,
    "recursion-work-exceeded",
  );
  assert.equal(
    verifyWasmModuleLeaf(twoDistinctChildren, {
      profile: WASM32_LEAF_PROFILE,
      recursion: { measureParam: 0, maxDepth: 3, maxWork: 465 },
    }).ok,
    true,
  );

  // Finding 1c: Cross-SCC call to cyclic child INSIDE a loop MUST fail closed under maxWork!
  const childCallInLoop = buildWasm({
    types: [{ params: [I32], results: [I32] }],
    funcs: [
      {
        typeIdx: 0,
        exportName: "outer_loop_child",
        locals: [{ count: 1, type: I32 }],
        body: [
          0x20, 0x00, 0x41, 0x03, 0x4b, 0x04, 0x40, 0x41, 0x00, 0x0f, 0x0b,
          0x20, 0x00, 0x45, 0x04, 0x40,
            0x03, 0x40, // loop calling inner_tree(3) repeatedly!
              0x41, 0x03, 0x10, 0x01, 0x1a,
              0x20, 0x01, 0x41, 0x01, 0x6a, 0x22, 0x01,
              0x41, 0x20, 0x49, 0x0d, 0x00,
            0x0b,
            0x41, 0x00, 0x0f,
          0x0b,
          0x20, 0x00, 0x41, 0x01, 0x6b, 0x10, 0x00,
          0x20, 0x00, 0x41, 0x01, 0x6b, 0x10, 0x00,
          0x6a,
        ],
      },
      makeChildTree(1),
    ],
  });
  assert.equal(
    verifyWasmModuleLeaf(childCallInLoop, {
      profile: WASM32_LEAF_PROFILE,
      recursion: { measureParam: 0, maxDepth: 3, maxWork: 10_000 },
    }).code,
    "recursion-work-exceeded",
  );

  // Finding 1d: Intermediate acyclic helper calling child SCC 3 times (3 * 15 = 45 -> 15 + 15 * 45 = 690).
  const helperAmplified = buildWasm({
    types: [{ params: [I32], results: [I32] }],
    funcs: [
      {
        typeIdx: 0,
        exportName: "outer_via_helper",
        body: [
          0x20, 0x00, 0x41, 0x03, 0x4b, 0x04, 0x40, 0x41, 0x00, 0x0f, 0x0b,
          0x20, 0x00, 0x45, 0x04, 0x40, 0x41, 0x03, 0x10, 0x01, 0x0f, 0x0b, // calls acyclic helper 1
          0x20, 0x00, 0x41, 0x01, 0x6b, 0x10, 0x00,
          0x20, 0x00, 0x41, 0x01, 0x6b, 0x10, 0x00,
          0x6a,
        ],
      },
      {
        typeIdx: 0,
        body: [
          0x41, 0x03, 0x10, 0x02,
          0x41, 0x03, 0x10, 0x02, 0x6a,
          0x41, 0x03, 0x10, 0x02, 0x6a,
        ],
      },
      makeChildTree(2),
    ],
  });
  assert.equal(
    verifyWasmModuleLeaf(helperAmplified, {
      profile: WASM32_LEAF_PROFILE,
      recursion: { measureParam: 0, maxDepth: 3, maxWork: 689 },
    }).code,
    "recursion-work-exceeded",
  );
  assert.equal(
    verifyWasmModuleLeaf(helperAmplified, {
      profile: WASM32_LEAF_PROFILE,
      recursion: { measureParam: 0, maxDepth: 3, maxWork: 690 },
    }).ok,
    true,
  );

  // Finding 2: Full-u64 unguarded branching recursion with `i64.shr_u 8` (`d = 256`, `B = 2`, `maxDepth = 9`).
  // Full 64-bit depth is ceil(64 / 8) = 8 steps => W(2, 8) = 511 (previously 53-bit truncation certified maxWork=255!).
  const u64WideShiftBranch = buildWasm({
    memory64: true,
    types: [{ params: [I64], results: [I64] }],
    funcs: [
      {
        typeIdx: 0,
        exportName: "u64_branch",
        body: [
          0x20, 0x00, 0x50, 0x04, 0x40, 0x42, 0x01, 0x0f, 0x0b, // if (n == 0) return 1 (NO upper guard: admits u64::MAX!)
          0x20, 0x00, 0x42, 0x08, 0x88, 0x10, 0x00,             // f(n >>> 8)
          0x20, 0x00, 0x42, 0x08, 0x88, 0x10, 0x00,             // f(n >>> 8)
          0x7c,                                                 // i64.add
        ],
      },
    ],
  });
  assert.equal(
    verifyWasmModuleLeaf(u64WideShiftBranch, {
      profile: WASM64_LEAF_PROFILE,
      recursion: { measureParam: 0, maxDepth: 9, maxWork: 255 },
    }).code,
    "recursion-work-exceeded",
  );
  assert.equal(
    verifyWasmModuleLeaf(u64WideShiftBranch, {
      profile: WASM64_LEAF_PROFILE,
      recursion: { measureParam: 0, maxDepth: 9, maxWork: 510 },
    }).code,
    "recursion-work-exceeded",
  );
  const rU64Ok = verifyWasmModuleLeaf(u64WideShiftBranch, {
    profile: WASM64_LEAF_PROFILE,
    recursion: { measureParam: 0, maxDepth: 9, maxWork: 511 },
  });
  assert.equal(rU64Ok.ok, true, `${rU64Ok.code}: ${rU64Ok.message}`);

  // Finding 3: `i64.shr_u 32` (divisor = 2^32 = 4294967296) MUST terminate immediately (previously hung forever!).
  for (const shift of [32, 33, 63]) {
    const u64Shift32 = buildWasm({
      memory64: true,
      types: [{ params: [I64], results: [I64] }],
      funcs: [
        {
          typeIdx: 0,
          exportName: `shr_${String(shift)}`,
          body: [
            0x20, 0x00, 0x50, 0x04, 0x40, 0x42, 0x00, 0x0f, 0x0b, // if (n == 0) return 0
            0x42, 0x01,
            0x20, 0x00, 0x42, ...sleb(shift), 0x88, // i64.shr_u(n, shift)
            0x10, 0x00,
            0x7c,
          ],
        },
      ],
    });
    const t0 = Date.now();
    const resOk = verifyWasmModuleLeaf(u64Shift32, {
      profile: WASM64_LEAF_PROFILE,
      recursion: { measureParam: 0, maxDepth: 3 },
    });
    const elapsedMs = Date.now() - t0;
    assert.ok(elapsedMs < 1000, `i64.shr_u ${String(shift)} took too long (${String(elapsedMs)}ms)`);
    assert.equal(resOk.ok, true, `i64.shr_u ${String(shift)}: ${resOk.code}: ${resOk.message}`);
    // maxDepth: 2 misses the 3rd activation (u64::MAX -> u32::MAX -> 0) -> recursion-entry-unbounded!
    assert.equal(
      verifyWasmModuleLeaf(u64Shift32, {
        profile: WASM64_LEAF_PROFILE,
        recursion: { measureParam: 0, maxDepth: 2 },
      }).code,
      "recursion-entry-unbounded",
    );
  }
});
