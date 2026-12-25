import assert from "node:assert/strict";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";

import { runCli } from "../harness.ts";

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

test("opaque-bv proves trap-freedom and frame_outside on mixed f32/f32x4 SIMD kernel, while default refuses", () => {
  // kernel(src: i32, dst: i32, len: i32) -> i32
  // Transforms 16 bytes via f32x4 SIMD + 4 bytes via scalar f32.load/f32.add/f32.store
  // strictly inside [dst, dst + 20) when src <= 65516, dst <= 65516, len >= 20.
  const body = [
    0x02, 0x01, 0x7d, 0x01, 0x7b, // locals: l3: f32, l4: v128
    // if len < 20 || src > 65516 || dst > 65516 return 1
    0x20, 0x02, 0x41, 0x14, 0x49, 0x04, 0x40, 0x41, 0x01, 0x0f, 0x0b,
    0x20, 0x00, 0x41, 0xec, 0xff, 0x03, 0x4b, 0x04, 0x40, 0x41, 0x01, 0x0f, 0x0b,
    0x20, 0x01, 0x41, 0xec, 0xff, 0x03, 0x4b, 0x04, 0x40, 0x41, 0x01, 0x0f, 0x0b,
    // SIMD f32x4 load -> mul -> floor -> trunc_sat -> convert -> store at dst+0 (16 bytes)
    0x20, 0x01, // dst
    0x20, 0x00, 0xfd, 0x00, 0x00, 0x00, // v128.load(src)
    0x43, 0x00, 0x00, 0x80, 0x3f, 0xfd, 0x13, // f32x4.splat(1.0)
    0xfd, 0xe6, 0x01, // f32x4.mul
    0xfd, 0x68, // f32x4.floor
    0xfd, 0xf8, 0x01, // i32x4.trunc_sat_f32x4_s
    0xfd, 0xfa, 0x01, // f32x4.convert_i32x4_s
    0x22, 0x04, // local.tee l4
    0xfd, 0x0b, 0x00, 0x00, // v128.store(dst+0)
    // Scalar f32 load at src+16, f32.add, f32.store at dst+16 (4 bytes -> total 20 bytes)
    0x20, 0x00, 0x2a, 0x02, 0x10, // f32.load(src+16)
    0x20, 0x04, 0xfd, 0x1f, 0x00, // f32x4.extract_lane 0
    0x92, // f32.add
    0x21, 0x03, // local.set l3
    0x20, 0x01, 0x20, 0x03, 0x38, 0x02, 0x10, // f32.store(dst+16, l3)
    0x41, 0x00, 0x0f, // return 0
  ];
  const wasm = buildWasmMod([0x7f, 0x7f, 0x7f], [0x7f], body, 1);

  const spec = {
    schema: "zerolang-spec-v1",
    params: [
      { name: "src", kind: "ptr", elem: "u8", access: "read" },
      { name: "dst", kind: "ptr", elem: "u8", access: "readwrite" },
      { name: "len", kind: "int", sort: "u32" },
    ],
    returns: [{ name: "rc", sort: "u32" }],
    requires: [
      { op: "uge", a: { op: "param", name: "len" }, b: { op: "lit", sort: "u32", v: 20 } },
      { op: "ule", a: { op: "param", name: "len" }, b: { op: "lit", sort: "u32", v: 65536 } },
      {
        op: "ule",
        a: { op: "param", name: "dst" },
        b: { op: "sub", a: { op: "lit", sort: "u64", v: 65536 }, b: { op: "zext", target: "u64", x: { op: "param", name: "len" } } },
      },
    ],
    ensures: [
      {
        op: "frame_outside",
        ptr: "dst",
        off: { op: "lit", sort: "u64", v: 0 },
        len: { op: "zext", target: "u64", x: { op: "param", name: "len" } },
      },
    ],
  };

  const dir = mkdtempSync(join(tmpdir(), "zerolang-opaque-fp-"));
  try {
    const wasmPath = join(dir, "k.wasm");
    const specPath = join(dir, "k.spec.json");
    writeFileSync(wasmPath, wasm);
    writeFileSync(specPath, JSON.stringify(spec, null, 2));

    // Default (--fp-model refuse) MUST fail closed with UNMODELED.
    const defRes = runProve(["--target", "wasm32", "--wasm", wasmPath, "--func", "kernel", "--spec", specPath, "--solver", "z3"]);
    assert.equal(defRes.status, 1, JSON.stringify(defRes.json));
    assert.equal(defRes.json.verdict, "UNMODELED", JSON.stringify(defRes.json));
    assert.equal(defRes.json.code, "prove-unmodeled-insn");

    // Opt-in --fp-model opaque-bv MUST prove trap-freedom + frame_outside with Z3!
    const okRes = runProve([
      "--target", "wasm32",
      "--wasm", wasmPath,
      "--func", "kernel",
      "--spec", specPath,
      "--fp-model", "opaque-bv",
      "--solver", "z3",
    ]);
    assert.equal(okRes.status, 0, JSON.stringify(okRes.json));
    assert.equal(okRes.json.verdict, "PROVED");

    // Negative: spec asserting a concrete float bit pattern after f32.add MUST be REFUTED!
    const badValSpec = {
      ...spec,
      requires: [
        ...spec.requires,
        { op: "ule", a: { op: "param", name: "src" }, b: { op: "lit", sort: "u64", v: 65516 } },
      ],
      ensures: [
        {
          op: "eq",
          a: { op: "load_u8", mem: "post", ptr: "dst", off: { op: "lit", sort: "u64", v: 16 } },
          b: { op: "lit", sort: "u8", v: 0x42 },
        },
      ],
    };
    const badValPath = join(dir, "badval.spec.json");
    writeFileSync(badValPath, JSON.stringify(badValSpec, null, 2));
    const badValRes = runProve([
      "--target", "wasm32",
      "--wasm", wasmPath,
      "--func", "kernel",
      "--spec", badValPath,
      "--fp-model", "opaque-bv",
      "--solver", "z3",
    ]);
    assert.equal(badValRes.status, 1, JSON.stringify(badValRes.json));
    assert.equal(badValRes.json.verdict, "REFUTED", JSON.stringify(badValRes.json));
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("opaque-bv refutes out-of-frame float writes and refuses trapping scalar i32.trunc_f32_s", () => {
  const dir = mkdtempSync(join(tmpdir(), "zerolang-opaque-fp-neg-"));
  try {
    // Out-of-frame write: writes f32 at dst+4 when frame_outside only permits [dst, dst+4).
    const oobBody = [
      0x00,
      0x20, 0x00, 0x41, 0xf8, 0xff, 0x03, 0x4b, 0x04, 0x40, 0x41, 0x01, 0x0f, 0x0b, // if dst > 65528 ret 1
      0x20, 0x00, 0x43, 0x00, 0x00, 0x80, 0x3f, 0x38, 0x02, 0x04, // f32.store(dst+4, 1.0)
      0x41, 0x00, 0x0f,
    ];
    const oobWasm = buildWasmMod([0x7f], [0x7f], oobBody, 1);
    const oobSpec = {
      schema: "zerolang-spec-v1",
      params: [{ name: "dst", kind: "ptr", elem: "u8", access: "readwrite" }],
      returns: [{ name: "rc", sort: "u32" }],
      requires: [{ op: "ule", a: { op: "param", name: "dst" }, b: { op: "lit", sort: "u64", v: 65528 } }],
      ensures: [
        { op: "frame_outside", ptr: "dst", off: { op: "lit", sort: "u64", v: 0 }, len: { op: "lit", sort: "u64", v: 4 } },
      ],
    };
    const oobWasmPath = join(dir, "oob.wasm");
    const oobSpecPath = join(dir, "oob.spec.json");
    writeFileSync(oobWasmPath, oobWasm);
    writeFileSync(oobSpecPath, JSON.stringify(oobSpec, null, 2));

    const oobRes = runProve([
      "--target", "wasm32",
      "--wasm", oobWasmPath,
      "--func", "kernel",
      "--spec", oobSpecPath,
      "--fp-model", "opaque-bv",
      "--solver", "z3",
    ]);
    assert.equal(oobRes.status, 1, JSON.stringify(oobRes.json));
    assert.equal(oobRes.json.verdict, "REFUTED", JSON.stringify(oobRes.json));

    // Trapping scalar i32.trunc_f32_s (0xa8) MUST stay refused (UNMODELED) even under opaque-bv!
    const trapBody = [0x00, 0x43, 0x00, 0x00, 0x80, 0x3f, 0xa8, 0x0f];
    const trapWasm = buildWasmMod([], [0x7f], trapBody, 1);
    const trapSpec = {
      schema: "zerolang-spec-v1",
      params: [],
      returns: [{ name: "rc", sort: "u32" }],
      requires: [],
      ensures: [{ op: "mem_unchanged_all" }],
    };
    const trapWasmPath = join(dir, "trap.wasm");
    const trapSpecPath = join(dir, "trap.spec.json");
    writeFileSync(trapWasmPath, trapWasm);
    writeFileSync(trapSpecPath, JSON.stringify(trapSpec, null, 2));

    const trapRes = runProve([
      "--target", "wasm32",
      "--wasm", trapWasmPath,
      "--func", "kernel",
      "--spec", trapSpecPath,
      "--fp-model", "opaque-bv",
      "--solver", "z3",
    ]);
    assert.equal(trapRes.status, 1, JSON.stringify(trapRes.json));
    assert.equal(trapRes.json.verdict, "UNMODELED", JSON.stringify(trapRes.json));
    assert.equal(trapRes.json.code, "prove-unmodeled-insn");

    // Usage error on non-Wasm target
    const nativeRes = runProve(["--target", "linux-x86_64", "--fp-model", "opaque-bv"]);
    assert.equal(nativeRes.status, 2);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
