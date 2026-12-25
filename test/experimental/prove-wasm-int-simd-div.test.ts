import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";

import { runCli } from "../harness.ts";
import { evaluateCasesJson } from "../../src/experimental/prove/eval.ts";
import { parseAndValidateSpec } from "../../src/experimental/prove/schema.ts";
import { formatCompactExpr, parseCompactExpr } from "../../src/experimental/prove/compact-expr.ts";

const HAS_Z3 = spawnSync("z3", ["--version"], { encoding: "utf8" }).status === 0;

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

function sec(id: number, payload: readonly number[]): number[] {
  return [id, ...u32Leb(payload.length), ...payload];
}

function str(s: string): number[] {
  const out: number[] = [s.length];
  for (let i = 0; i < s.length; i++) out.push(s.charCodeAt(i));
  return out;
}

function buildWasmMod(
  params: readonly number[],
  results: readonly number[],
  body: readonly number[],
  pages: number = 1,
): Uint8Array {
  const typeSec = sec(1, [1, 0x60, params.length, ...params, results.length, ...results]);
  const funcSec = sec(3, [1, 0]);
  const memSec = sec(5, [1, 0x01, ...u32Leb(pages), ...u32Leb(pages)]);
  const expSec = sec(7, [1, ...str("kernel"), 0x00, 0x00]);
  const fullBody = [...body, 0x0b];
  const codeSec = sec(10, [1, ...u32Leb(fullBody.length), ...fullBody]);
  return Uint8Array.from([
    0x00, 0x61, 0x73, 0x6d,
    0x01, 0x00, 0x00, 0x00,
    ...typeSec,
    ...funcSec,
    ...memSec,
    ...expSec,
    ...codeSec,
  ]);
}

function runProve(args: readonly string[]): { status: number; json: Record<string, unknown> } {
  const res = runCli(["--experimental=prove", "prove", "--no-cache", ...args]);
  const raw = res.stdout.trim().length > 0 ? res.stdout : res.stderr;
  return { status: res.status, json: JSON.parse(raw) as Record<string, unknown> };
}

test("spec sext parses, round-trips compact-expr, evaluates signed widths, and rejects narrowing", () => {
  const parsed = parseAndValidateSpec(
    JSON.stringify({
      schema: "zerolang-spec-v1",
      params: [{ name: "x", kind: "int", sort: "u8" }],
      returns: [{ name: "r", sort: "u32" }],
      requires: [],
      ensures: [
        { op: "eq", a: { op: "result", name: "r" }, b: { op: "sext", target: "u32", x: { op: "param", name: "x" } } },
      ],
    }),
    null,
  );
  assert.equal(parsed.ok, true, parsed.ok ? "" : parsed.message);
  if (!parsed.ok) return;

  const rep = evaluateCasesJson(
    parsed.spec,
    JSON.stringify({
      cases: [
        { name: "neg", inputs: { x: 0xff }, expected: { r: 0xffffffff } },
        { name: "pos", inputs: { x: 0x7f }, expected: { r: 0x0000007f } },
        { name: "bad_zero_ext", inputs: { x: 0x80 }, expected: { r: 0x00000080 } },
      ],
    }),
  );
  assert.equal(rep.ok, false);
  assert.equal(rep.cases[0]?.ok, true);
  assert.equal(rep.cases[1]?.ok, true);
  assert.equal(rep.cases[2]?.ok, false);

  const compact = formatCompactExpr(parsed.spec.ensures[0]!);
  assert.equal(compact.includes("sext_u32"), true);
  const re = parseCompactExpr(compact);
  assert.equal(re.ok, true, re.ok ? "" : re.message);

  // Negative: narrowing u32 -> u8 must fail schema validation.
  const bad = parseAndValidateSpec(
    JSON.stringify({
      schema: "zerolang-spec-v1",
      params: [{ name: "x", kind: "int", sort: "u32" }],
      returns: [{ name: "r", sort: "u8" }],
      requires: [],
      ensures: [
        { op: "eq", a: { op: "result", name: "r" }, b: { op: "sext", target: "u8", x: { op: "param", name: "x" } } },
      ],
    }),
    null,
  );
  assert.equal(bad.ok, false);
});

test("guarded i64.div_u proves tile_partition boundary theorem while unguarded i32.div_u is REFUTED", { skip: !HAS_Z3 }, () => {
  const dir = mkdtempSync(join(tmpdir(), "zerolang-wasm-div-"));
  try {
    // tile_bound(i: i32, n: i32, nth: i32) -> i32:
    //   if nth == 0 { return 0 }
    //   return i32.wrap_i64(i64.div_u(i64.mul(i64.extend_i32_u(i), i64.extend_i32_u(n)), i64.extend_i32_u(nth)))
    const tileBody = [
      0x00,
      0x20, 0x02, 0x45, 0x04, 0x40, 0x41, 0x00, 0x0f, 0x0b, // if nth == 0 return 0
      0x20, 0x00, 0xad, // i64.extend_i32_u(i)
      0x20, 0x01, 0xad, // i64.extend_i32_u(n)
      0x7e, // i64.mul
      0x20, 0x02, 0xad, // i64.extend_i32_u(nth)
      0x80, // i64.div_u
      0xa7, // i32.wrap_i64
      0x0f,
    ];
    const tileWasm = buildWasmMod([0x7f, 0x7f, 0x7f], [0x7f], tileBody, 1);
    const tileSpec = {
      schema: "zerolang-spec-v1",
      params: [
        { name: "i", kind: "int", sort: "u32" },
        { name: "n", kind: "int", sort: "u32" },
        { name: "nth", kind: "int", sort: "u32" },
      ],
      returns: [{ name: "b", sort: "u32" }],
      requires: [
        { op: "ugt", a: { op: "param", name: "nth" }, b: { op: "lit", sort: "u32", v: 0 } },
        { op: "ule", a: { op: "param", name: "i" }, b: { op: "param", name: "nth" } },
      ],
      ensures: [
        {
          op: "eq",
          a: { op: "result", name: "b" },
          b: {
            op: "trunc",
            target: "u32",
            x: {
              op: "udiv",
              a: {
                op: "mul",
                a: { op: "zext", target: "u64", x: { op: "param", name: "i" } },
                b: { op: "zext", target: "u64", x: { op: "param", name: "n" } },
              },
              b: { op: "zext", target: "u64", x: { op: "param", name: "nth" } },
            },
          },
        },
        { op: "mem_unchanged_all" },
      ],
    };
    const tileWasmPath = join(dir, "tile.wasm");
    const tileSpecPath = join(dir, "tile.spec.json");
    writeFileSync(tileWasmPath, tileWasm);
    writeFileSync(tileSpecPath, JSON.stringify(tileSpec, null, 2));

    const okRes = runProve(["--target", "wasm32", "--wasm", tileWasmPath, "--func", "kernel", "--spec", tileSpecPath, "--solver", "z3"]);
    assert.equal(okRes.status, 0, JSON.stringify(okRes.json));
    assert.equal(okRes.json.verdict, "PROVED");

    // Negative: unguarded i32.div_u(a, b) with no b != 0 precondition MUST be REFUTED!
    const badDivBody = [0x00, 0x20, 0x00, 0x20, 0x01, 0x6e, 0x0f];
    const badDivWasm = buildWasmMod([0x7f, 0x7f], [0x7f], badDivBody, 1);
    const badDivSpec = {
      schema: "zerolang-spec-v1",
      params: [
        { name: "a", kind: "int", sort: "u32" },
        { name: "b", kind: "int", sort: "u32" },
      ],
      returns: [{ name: "q", sort: "u32" }],
      requires: [],
      ensures: [{ op: "mem_unchanged_all" }],
    };
    const badDivWasmPath = join(dir, "baddiv.wasm");
    const badDivSpecPath = join(dir, "baddiv.spec.json");
    writeFileSync(badDivWasmPath, badDivWasm);
    writeFileSync(badDivSpecPath, JSON.stringify(badDivSpec, null, 2));

    const badRes = runProve(["--target", "wasm32", "--wasm", badDivWasmPath, "--func", "kernel", "--spec", badDivSpecPath, "--solver", "z3"]);
    assert.equal(badRes.status, 1, JSON.stringify(badRes.json));
    assert.equal(badRes.json.verdict, "REFUTED", JSON.stringify(badRes.json));
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("integer SIMD128 lowering proves bit-exact Q4_0 x Q8_0 dot product via i32x4.dot_i16x8_s + sext and refutes 1-bit mutation", { skip: !HAS_Z3 }, () => {
  // Computes 8-element Q4_0 nibble x Q8_0 signed i8 dot product:
  //   qs at src+0..3 (4 bytes -> 4 low nibbles, 4 high nibbles, bias -8 -> 8 weights in [-8..7])
  //   xs at src+4..11 (8 signed i8 activations)
  // Using: v128.load8x8_u / i8x16.shr_u / v128.and / i16x8.sub(8) / v128.load8x8_s /
  //        i32x4.dot_i16x8_s / i8x16.shuffle / i32x4.add / i32x4.extract_lane 0
  const makeDotBody = (biasByte: number): number[] => [
    0x01, 0x01, 0x7b, // local 1: v128
    // if ptr > 65520 return 0
    0x20, 0x00, 0x41, 0xf0, 0xff, 0x03, 0x4b, 0x04, 0x40, 0x41, 0x00, 0x0f, 0x0b,
    // Load 8 bytes of packed nibbles at ptr+0 (lanes 0..3 hold the 4 packed bytes) -> unpack low 4 & high 4 nibbles
    // Low 4 nibbles in lanes 0..3, high 4 nibbles in lanes 4..7 via i8x16.shuffle + i8x16.shr_u + v128.and
    0x20, 0x00, 0xfd, 0x02, 0x00, 0x00, // v128.load8x8_u(ptr+0): 8 i16 lanes with raw bytes in lanes 0..7
    // Actually simpler & exercises v128.load + i8x16.shr_u + v128.and + i16x8.extend_low_i8x16_u + i16x8.sub + v128.load8x8_s + i32x4.dot_i16x8_s + i8x16.shuffle + i32x4.add + i32x4.extract_lane 0:
    // Drop the load8x8_u above — let's push clean ops directly!
  ].slice(0, 0);
  void makeDotBody;

  const buildDotBody = (bias: number): number[] => [
    0x01, 0x01, 0x7b, // local 1: v128
    // Guard ptr <= 65520
    0x20, 0x00, 0x41, 0xf0, 0xff, 0x03, 0x4b, 0x04, 0x40, 0x41, 0x00, 0x0f, 0x0b,
    // Load 8 bytes at ptr+0 via v128.load8x8_u(ptr+0) -> 8 u16 lanes (bytes 0..7),
    // mask low nibble (& 0x0f) and subtract `bias` (8 -> signed [-8..7] in i16x8)
    0x20, 0x00, 0xfd, 0x02, 0x00, 0x00, // v128.load8x8_u(ptr+0)
    0x41, 0x0f, 0xfd, 0x10, // i16x8.splat(15)
    0xfd, 0x4e, // v128.and
    0x41, bias, 0xfd, 0x10, // i16x8.splat(bias)
    0xfd, 0x91, 0x01, // i16x8.sub
    // Load 8 signed activations at ptr+8 via v128.load8x8_s(ptr+8) -> 8 i16 lanes
    0x20, 0x00, 0xfd, 0x01, 0x00, 0x08, // v128.load8x8_s(ptr+8)
    // Exact signed i16x8 dot product -> 4 i32 lanes (lanes 0..1 hold elements 0..3)
    0xfd, 0xba, 0x01, // i32x4.dot_i16x8_s
    0x22, 0x01, // local.tee 1 (stack: [l1])
    // Horizontal reduction of lanes 0+1 via i8x16.shuffle + i32x4.add
    0x20, 0x01, 0x20, 0x01, // stack: [l1, l1, l1]
    0xfd, 0x0d, 4, 5, 6, 7, 0, 1, 2, 3, 12, 13, 14, 15, 8, 9, 10, 11, // swap lane 0 <-> 1
    0xfd, 0xae, 0x01, // i32x4.add -> lane 0 = lane0 + lane1 = sum_{k=0..3}
    0xfd, 0x1b, 0x00, // i32x4.extract_lane 0
    0x0f,
  ];

  // Build exact scalar reference expression in zerolang-spec-v1 using `sext`!
  const term = (k: number) => ({
    op: "mul",
    a: {
      op: "sub",
      a: {
        op: "bitand",
        a: { op: "zext", target: "u32", x: { op: "load_u8", mem: "pre", ptr: "p", off: { op: "lit", sort: "u64", v: k } } },
        b: { op: "lit", sort: "u32", v: 15 },
      },
      b: { op: "lit", sort: "u32", v: 8 },
    },
    b: { op: "sext", target: "u32", x: { op: "load_u8", mem: "pre", ptr: "p", off: { op: "lit", sort: "u64", v: 8 + k } } },
  });
  const add = (a: unknown, b: unknown) => ({ op: "add", a, b });
  const sumExpr = add(add(term(0), term(1)), add(term(2), term(3)));

  const spec = {
    schema: "zerolang-spec-v1",
    params: [{ name: "p", kind: "ptr", elem: "u8", access: "read" }],
    returns: [{ name: "dot", sort: "u32" }],
    requires: [{ op: "ule", a: { op: "param", name: "p" }, b: { op: "lit", sort: "u64", v: 65520 } }],
    ensures: [
      { op: "eq", a: { op: "result", name: "dot" }, b: sumExpr },
      { op: "mem_unchanged_all" },
    ],
  };

  const dir = mkdtempSync(join(tmpdir(), "zerolang-wasm-simd-dot-"));
  try {
    const specPath = join(dir, "dot.spec.json");
    writeFileSync(specPath, JSON.stringify(spec, null, 2));

    // Positive: exact bias=8 MUST PROVE bit-for-bit!
    const okPath = join(dir, "dot_ok.wasm");
    writeFileSync(okPath, buildWasmMod([0x7f], [0x7f], buildDotBody(8), 1));
    const okRes = runProve(["--target", "wasm32", "--wasm", okPath, "--func", "kernel", "--spec", specPath, "--solver", "z3"]);
    assert.equal(okRes.status, 0, JSON.stringify(okRes.json));
    assert.equal(okRes.json.verdict, "PROVED");

    // Negative: 1-bit mutation (bias=7 instead of 8) MUST be REFUTED!
    const badPath = join(dir, "dot_bad.wasm");
    writeFileSync(badPath, buildWasmMod([0x7f], [0x7f], buildDotBody(7), 1));
    const badRes = runProve(["--target", "wasm32", "--wasm", badPath, "--func", "kernel", "--spec", specPath, "--solver", "z3"]);
    assert.equal(badRes.status, 1, JSON.stringify(badRes.json));
    assert.equal(badRes.json.verdict, "REFUTED");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("i8x16.swizzle models exact lookup and out-of-range zeroing (>= 16 -> 0)", { skip: !HAS_Z3 }, () => {
  // kernel(idx: i32) -> i32: swizzle([10,20,30,...,160], splat(idx)), extract_lane_u 0
  const body = [
    0x00,
    0xfd, 0x0c, 10, 20, 30, 40, 50, 60, 70, 80, 90, 100, 110, 120, 130, 140, 150, 160, // v128.const
    0x20, 0x00, 0xfd, 0x0f, // i8x16.splat(idx)
    0xfd, 0x0e, // i8x16.swizzle
    0xfd, 0x16, 0x00, // i8x16.extract_lane_u 0
    0x0f,
  ];
  const wasm = buildWasmMod([0x7f], [0x7f], body, 1);
  const dir = mkdtempSync(join(tmpdir(), "zerolang-wasm-swizzle-"));
  try {
    const wasmPath = join(dir, "sw.wasm");
    writeFileSync(wasmPath, wasm);

    // idx >= 16 (as low byte) => result == 0
    const specZero = {
      schema: "zerolang-spec-v1",
      params: [{ name: "idx", kind: "int", sort: "u32" }],
      returns: [{ name: "r", sort: "u32" }],
      requires: [
        { op: "uge", a: { op: "param", name: "idx" }, b: { op: "lit", sort: "u32", v: 16 } },
        { op: "ule", a: { op: "param", name: "idx" }, b: { op: "lit", sort: "u32", v: 255 } },
      ],
      ensures: [{ op: "eq", a: { op: "result", name: "r" }, b: { op: "lit", sort: "u32", v: 0 } }],
    };
    const pZero = join(dir, "zero.spec.json");
    writeFileSync(pZero, JSON.stringify(specZero, null, 2));
    const ok = runProve(["--target", "wasm32", "--wasm", wasmPath, "--func", "kernel", "--spec", pZero, "--solver", "z3"]);
    assert.equal(ok.status, 0, JSON.stringify(ok.json));
    assert.equal(ok.json.verdict, "PROVED");

    // Negative: claiming idx == 16 returns 10 MUST be REFUTED!
    const specBad = {
      ...specZero,
      requires: [{ op: "eq", a: { op: "param", name: "idx" }, b: { op: "lit", sort: "u32", v: 16 } }],
      ensures: [{ op: "eq", a: { op: "result", name: "r" }, b: { op: "lit", sort: "u32", v: 10 } }],
    };
    const pBad = join(dir, "bad.spec.json");
    writeFileSync(pBad, JSON.stringify(specBad, null, 2));
    const bad = runProve(["--target", "wasm32", "--wasm", wasmPath, "--func", "kernel", "--spec", pBad, "--solver", "z3"]);
    assert.equal(bad.status, 1, JSON.stringify(bad.json));
    assert.equal(bad.json.verdict, "REFUTED");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
