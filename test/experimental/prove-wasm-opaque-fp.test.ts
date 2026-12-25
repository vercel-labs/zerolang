import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";

import { runCli } from "../harness.ts";
import { emitWasm32ProofVcs } from "../../src/experimental/prove/smt-wasm32.ts";
import { parseAndValidateSpec } from "../../src/experimental/prove/schema.ts";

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

test("opaque-bv rejects non-Wasm targets with exit 2", () => {
  const nativeRes = runProve(["--target", "linux-x86_64", "--fp-model", "opaque-bv"]);
  assert.equal(nativeRes.status, 2);
});

test("opaque-bv proves trap-freedom and frame_outside on mixed f32/f32x4 SIMD kernel, while default refuses", { skip: !HAS_Z3 }, () => {
  const body = [
    0x02, 0x01, 0x7d, 0x01, 0x7b, // locals: l3: f32, l4: v128
    0x20, 0x02, 0x41, 0x14, 0x49, 0x04, 0x40, 0x41, 0x01, 0x0f, 0x0b,
    0x20, 0x00, 0x41, 0xec, 0xff, 0x03, 0x4b, 0x04, 0x40, 0x41, 0x01, 0x0f, 0x0b,
    0x20, 0x01, 0x41, 0xec, 0xff, 0x03, 0x4b, 0x04, 0x40, 0x41, 0x01, 0x0f, 0x0b,
    0x20, 0x01,
    0x20, 0x00, 0xfd, 0x00, 0x00, 0x00,
    0x43, 0x00, 0x00, 0x80, 0x3f, 0xfd, 0x13,
    0xfd, 0xe6, 0x01, // f32x4.mul
    0xfd, 0x68, // f32x4.floor
    0xfd, 0xf8, 0x01, // i32x4.trunc_sat_f32x4_s
    0xfd, 0xfa, 0x01, // f32x4.convert_i32x4_s
    0x22, 0x04,
    0xfd, 0x0b, 0x00, 0x00,
    0x20, 0x00, 0x2a, 0x02, 0x10,
    0x20, 0x04, 0xfd, 0x1f, 0x00,
    0x92, // f32.add
    0x21, 0x03,
    0x20, 0x01, 0x20, 0x03, 0x38, 0x02, 0x10,
    0x41, 0x00, 0x0f,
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

    const defRes = runProve(["--target", "wasm32", "--wasm", wasmPath, "--func", "kernel", "--spec", specPath, "--solver", "z3"]);
    assert.equal(defRes.status, 1, JSON.stringify(defRes.json));
    assert.equal(defRes.json.verdict, "UNMODELED", JSON.stringify(defRes.json));
    assert.equal(defRes.json.code, "prove-unmodeled-insn");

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

test("opaque-bv handles loop-invariant opaque FP v128 locals across cutpoints without undeclared symbols", { skip: !HAS_Z3 }, () => {
  // Computes an opaque FP v128 vector in local 2 before a counted loop (and never mutates local 2
  // inside the loop), then writes it inside [dst, dst + count * 16).
  // Regression test: resolveClosedV128 must not copy path-local `we_fp_*` symbols into cutpoint VCs.
  const body = [
    0x02, 0x01, 0x7f, 0x01, 0x7b, // local 2: i32 (i), local 3: v128 (opaque FP constant)
    // local 3 = f32x4.mul(f32x4.splat(1.0), f32x4.splat(2.0)) -> creates we_fp_0!
    0x43, 0x00, 0x00, 0x80, 0x3f, 0xfd, 0x13,
    0x43, 0x00, 0x00, 0x00, 0x40, 0xfd, 0x13,
    0xfd, 0xe6, 0x01,
    0x21, 0x03,
    // i = 0; loop: if i >= count return 0; v128.store(dst + i*16, local 3); i += 1; br loop
    0x41, 0x00, 0x21, 0x02,
    0x03, 0x40, // insn idx 9: loop header
    0x20, 0x02, 0x20, 0x01, 0x4f, 0x04, 0x40, 0x41, 0x00, 0x0f, 0x0b, // if i >=u count ret 0
    0x20, 0x00, 0x20, 0x02, 0x41, 0x04, 0x74, 0x6a, // dst + (i << 4)
    0x20, 0x03, // loop-invariant opaque FP vector
    0xfd, 0x0b, 0x00, 0x00, // v128.store
    0x20, 0x02, 0x41, 0x01, 0x6a, 0x21, 0x02, // i += 1
    0x0c, 0x00, // br 0
    0x0b, // end loop
    0x41, 0x00, 0x0f,
  ];
  const wasm = buildWasmMod([0x7f, 0x7f], [0x7f], body, 1);
  const spec = {
    schema: "zerolang-spec-v1",
    params: [
      { name: "dst", kind: "ptr", elem: "u8", access: "readwrite" },
      { name: "count", kind: "int", sort: "u32" },
    ],
    returns: [{ name: "rc", sort: "u32" }],
    requires: [
      { op: "ule", a: { op: "param", name: "count" }, b: { op: "lit", sort: "u32", v: 64 } },
      { op: "ule", a: { op: "param", name: "dst" }, b: { op: "lit", sort: "u64", v: 60000 } },
    ],
    ensures: [
      {
        op: "frame_outside",
        ptr: "dst",
        off: { op: "lit", sort: "u64", v: 0 },
        len: { op: "mul", a: { op: "zext", target: "u64", x: { op: "param", name: "count" } }, b: { op: "lit", sort: "u64", v: 16 } },
      },
    ],
  };
  const hints = {
    schema: "zerolang-proof-hints-v1",
    target: "wasm32",
    invariants: [
      {
        offset: 9,
        expr: {
          op: "and",
          args: [
            { op: "eq", a: { op: "zext", target: "u64", x: { op: "reg", name: "local0", sort: "u32" } }, b: { op: "param", name: "dst" } },
            { op: "eq", a: { op: "reg", name: "local1", sort: "u32" }, b: { op: "param", name: "count" } },
            { op: "ule", a: { op: "reg", name: "local2", sort: "u32" }, b: { op: "param", name: "count" } },
            {
              op: "frame_outside",
              ptr: "dst",
              off: { op: "lit", sort: "u64", v: 0 },
              len: { op: "mul", a: { op: "zext", target: "u64", x: { op: "reg", name: "local2", sort: "u32" } }, b: { op: "lit", sort: "u64", v: 16 } },
            },
          ],
        },
        ranking: { op: "zext", target: "u64", x: { op: "sub", a: { op: "param", name: "count" }, b: { op: "reg", name: "local2", sort: "u32" } } },
      },
    ],
  };
  const dir = mkdtempSync(join(tmpdir(), "zerolang-opaque-fp-loop-"));
  try {
    const wasmPath = join(dir, "loop.wasm");
    const specPath = join(dir, "loop.spec.json");
    const hintsPath = join(dir, "loop.proof.json");
    writeFileSync(wasmPath, wasm);
    writeFileSync(specPath, JSON.stringify(spec, null, 2));
    writeFileSync(hintsPath, JSON.stringify(hints, null, 2));

    const res = runProve([
      "--target", "wasm32",
      "--wasm", wasmPath,
      "--func", "kernel",
      "--spec", specPath,
      "--hints", hintsPath,
      "--fp-model", "opaque-bv",
      "--solver", "z3",
    ]);
    assert.equal(res.status, 0, JSON.stringify(res.json));
    assert.equal(res.json.verdict, "PROVED");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("opaque-bv refutes out-of-frame float writes and refuses trapping scalar i32.trunc_f32_s", { skip: !HAS_Z3 }, () => {
  const dir = mkdtempSync(join(tmpdir(), "zerolang-opaque-fp-neg-"));
  try {
    const oobBody = [
      0x00,
      0x20, 0x00, 0x41, 0xf8, 0xff, 0x03, 0x4b, 0x04, 0x40, 0x41, 0x01, 0x0f, 0x0b,
      0x20, 0x00, 0x43, 0x00, 0x00, 0x80, 0x3f, 0x38, 0x02, 0x04,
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
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("security regression: opaque-bv disables entry-witness coverage so impossible FP-guarded branches earn 0 covered bytes", () => {
  // Dead impossible branch: `if (f32.lt(1.0, 0.0)) { nop; nop; return 99; } return 0;`
  // Under opaque-bv, `f32.lt` is an unconstrained fresh Bool; existential entry-witness
  // coverage MUST NOT run or credit any instruction/arm in this unreachable branch.
  const deadBranchBody = [
    0x00, // 0 locals
    0x43, 0x00, 0x00, 0x80, 0x3f, // f32.const 1.0
    0x43, 0x00, 0x00, 0x00, 0x00, // f32.const 0.0
    0x5d, // f32.lt (always false in IEEE-754)
    0x04, 0x40, // if
    0x01, 0x01, 0x01, // dead nops inside impossible branch
    0x41, 0xe3, 0x00, 0x0f, // return 99
    0x0b, // end if
    0x41, 0x00, 0x0f, // return 0
  ];
  const wasm = buildWasmMod([], [0x7f], deadBranchBody, 1);
  const specObj = {
    schema: "zerolang-spec-v1",
    params: [],
    returns: [{ name: "rc", sort: "u32" }],
    requires: [],
    ensures: [{ op: "mem_unchanged_all" }],
  };

  // Direct API check (runs unconditionally, even without Z3): pathCoveragePlan MUST be null!
  const parsedSpec = parseAndValidateSpec(JSON.stringify(specObj), null);
  assert.equal(parsedSpec.ok, true);
  if (parsedSpec.ok) {
    const emitted = emitWasm32ProofVcs(Array.from(wasm), "kernel", parsedSpec.spec, null, false, { fpModel: "opaque-bv" });
    assert.equal(emitted.ok, true, emitted.ok ? "" : emitted.message);
    if (emitted.ok) {
      assert.equal(emitted.pathCoveragePlan ?? null, null, "opaque-bv must disable entry-witness pathCoveragePlan");
    }
  }

  if (!HAS_Z3) return;
  const dir = mkdtempSync(join(tmpdir(), "zerolang-opaque-fp-cov-"));
  try {
    const wasmPath = join(dir, "dead_fp.wasm");
    const specPath = join(dir, "dead_fp.spec.json");
    writeFileSync(wasmPath, wasm);
    writeFileSync(specPath, JSON.stringify(specObj, null, 2));

    const res = runProve([
      "--target", "wasm32",
      "--wasm", wasmPath,
      "--func", "kernel",
      "--spec", specPath,
      "--fp-model", "opaque-bv",
      "--solver", "z3",
    ]);
    assert.equal(res.status, 0, JSON.stringify(res.json));
    assert.equal(res.json.verdict, "PROVED");
    const cov = res.json.path_coverage as {
      mode: string;
      feasible_insns: unknown[];
      feasible_arms: unknown[];
    };
    assert.equal(cov.mode, "routine-only");
    assert.equal(cov.feasible_insns.length, 0);
    assert.equal(cov.feasible_arms.length, 0);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
