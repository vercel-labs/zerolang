import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { DEFAULT_LIMITS, decodeWasmModule, i32Val, instantiateModule, prepareCall, run } from "../src/wasm/interp/index.ts";
import { WASM32_LEAF_PROFILE, WASM32_WASI_PROFILE, WASM64_LEAF_PROFILE } from "../src/wasm/targets.ts";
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
    recursion: { measureParam: 0, maxDepth: 10 },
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
  // Finding 1a: multi-value block signature arity (200 results > profile.maxStackDepth) fails closed upfront
  // even when the function body itself is tiny (< 40 bytes, well below maxSlotBytes)!
  const manyResults: number[] = [];
  for (let i = 0; i < 200; i++) manyResults.push(I32);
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

  // Finding 1b: small module (well under WASI maxSlotBytes) with br_table repeating the same target
  // 2,500 times into a 60-result block with 60 locals charges workBudget (2500 * 121 > 250k) and fails closed fast.
  const res60: number[] = [];
  for (let i = 0; i < 60; i++) res60.push(I32);
  const repeatedTargets: number[] = [];
  for (let i = 0; i < 2500; i++) repeatedTargets.push(0x00);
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
  // 600 tiny acyclic functions (`unreachable`, 1 byte each) all sharing one 1,000-result signature
  // (`600 * 1,000 = 600,000 > MAX_MODULE_VERIFY_WORK = 250,000`) MUST fail closed in preflight
  // with `wasm-verify-budget` before per-function verification runs.
  const wideResults: number[] = [];
  for (let i = 0; i < 1000; i++) wideResults.push(I32);
  const funcs: FnDef[] = [];
  for (let i = 0; i < 600; i++) {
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
  assert.equal(res.ok, false, "600 tiny acyclic functions sharing a 1,000-result signature MUST fail closed");
  assert.equal(res.code, "wasm-verify-budget", `expected wasm-verify-budget, got ${res.code}: ${res.message}`);
  assert.ok(elapsedMs < 2000, `wide shared-signature acyclic refusal took too long (${String(elapsedMs)}ms)`);
});

test("security review regression: repeated constant-slot call_indirect with dead self-edges charges shared budget and memoizes target sets", () => {
  // Build a module with:
  //   - 200 tiny cyclic functions (each has a dead self-call `return 0; call self`), all placed in
  //     an immutable funcref table under shared signature `(i32) -> i32`.
  //   - 10 caller functions that each perform 300 repeated constant-slot `call_indirect` calls
  //     (passing `0` as measure) after a guard, totaling 3,000 indirect sites * 200 targets = 600,000
  //     target visits (> MAX_MODULE_VERIFY_WORK = 250,000).
  // Without target-set memoization + budget charging in recursion analysis, this explodes before
  // body verification runs; with the fix, it must fail closed with `wasm-verify-budget` quickly.
  const cyclicCount = 200;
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
  // Each caller invokes `call_indirect (type 0, table 0)` 300 times in a sequence (passing i32.const 0).
  const callerBody: number[] = [];
  for (let r = 0; r < 300; r++) {
    callerBody.push(
      0x41, 0x00,           // arg0 = 0 (within [0, 8])
      0x41, 0x00,           // table slot = 0
      0x11, 0x00, 0x00,     // call_indirect type=0 table=0
      0x1a,                 // drop
    );
  }
  callerBody.push(0x41, 0x00); // return 0
  for (let c = 0; c < 10; c++) {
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
  // Valid Wasm helper signature with 100 params -> 100 results (within maxStackDepth = 128 so preflight
  // passes, while chaining 400 calls across 4 cyclic functions creates 4 * 400 * 200 = 320,000 > 250,000
  // abstract-stack param/result operations in recursion analyses).
  const arity = 100;
  const wideTypes: number[] = [];
  for (let i = 0; i < arity; i++) wideTypes.push(I32);

  // Helper body (type 1: 100 x i32 -> 100 x i32): pushes its 100 params straight back as results.
  const wideHelperBody: number[] = [];
  for (let i = 0; i < arity; i++) wideHelperBody.push(0x20, ...uleb(i));

  // Direct-call case: 4 cyclic functions each push 100 zeros, chain 400 direct `call 0` instructions,
  // drop the 100 results, and end with a guarded self-call.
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
    for (let i = 0; i < arity; i++) body.push(0x1a); // drop 100 results
    body.push(0x20, 0x00, 0x41, 0x01, 0x6b, 0x10, ...uleb(selfIdx)); // call self(n - 1)
    return body;
  };

  for (const [label, indirect] of [
    ["high-arity direct calls", false],
    ["high-arity indirect calls", true],
  ] as const) {
    const funcs: FnDef[] = [{ typeIdx: 1, body: wideHelperBody }];
    for (let f = 0; f < 4; f++) {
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
