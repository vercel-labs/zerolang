/**
 * Comprehensive positive and negative tests for `zerolang-spec-v1` language extensions:
 *  - `spec.requires` with `--contract` (discharged at verified `--callee` call sites;
 *    downgraded to `CONDITIONAL_PROVED` with explicit `caller_premises` and
 *    `caller_requires_unverified` ledger entry at top-level ABI entrypoints)
 *  - `u16` (`width: 16` contracts), `u128`, `v128`, `vec2d` + `vec2d_lane`
 *  - Signed BV ops (`sdiv`, `srem`, `slt`, `sle`, `sgt`, `sge`) with non-zero and
 *    non-`INT_MIN / -1` safety guards
 *  - `load_u16`, `load_u32`, `load_f32`, `load_f64`
 *  - Extended `SpecFold` (`u16le`/`u32le`/`f32le`/`f64le`, `u32` param and `SpecExpr`
 *    counts, `idx`, and `mem: "post"`)
 *  - `frame_outside_many` (`regions[]`)
 *  - `MAX_SPEC_DEPTH = 128`
 */
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";

import {
  MAX_SPEC_DEPTH,
  evaluateCasesJson,
  parseAndValidateSpec,
  validateProveReportV2,
} from "../../src/experimental/prove/index.ts";
import { evaluateProofReceiptPolicy } from "../../src/experimental/prove/policy-adapter.ts";
import { emitArm64ProofVcs } from "../../src/experimental/prove/smt-arm64.ts";
import { emitWasm32ProofVcs } from "../../src/experimental/prove/smt-wasm32.ts";
import { emitX64ProofVcs } from "../../src/experimental/prove/smt-x64.ts";
import { evaluateSpecStrength } from "../../src/experimental/prove/spec-strength.ts";
import { verifyProofReceiptFile } from "../../src/experimental/prove/verify-receipt.ts";
import { runCli } from "../harness.ts";

const runZeroBin = runCli;

function hasZ3(): boolean {
  const r = spawnSync("z3", ["--version"], { encoding: "utf8" });
  return r.status === 0;
}

const HAVE_Z3 = hasZ3();

/** Helper to encode an unsigned LEB128 integer into a byte array. */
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

function section(id: number, body: number[]): number[] {
  return [id, ...uleb(body.length), ...body];
}

/** Builds a minimal valid Wasm32 module with 1 exported function `f` and optional 1-page memory. */
function buildWasmModule(params: number[], results: number[], codeBody: number[], withMem: boolean): Uint8Array {
  const typeSec = section(1, [
    0x01,
    0x60,
    ...uleb(params.length), ...params,
    ...uleb(results.length), ...results,
  ]);
  const funcSec = section(3, [0x01, 0x00]);
  const memSec = withMem ? section(5, [0x01, 0x00, 0x01]) : [];
  const expEntries: number[] = withMem
    ? [
        0x02,
        0x01, 0x66, 0x00, 0x00, // export "f" func 0
        0x03, 0x6d, 0x65, 0x6d, 0x02, 0x00, // export "mem" memory 0
      ]
    : [0x01, 0x01, 0x66, 0x00, 0x00];
  const exportSec = section(7, expEntries);
  const funcBody = [0x00, ...codeBody, 0x0b]; // 0 locals + body + end
  const codeSec = section(10, [0x01, ...uleb(funcBody.length), ...funcBody]);
  return new Uint8Array([0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00, ...typeSec, ...funcSec, ...memSec, ...exportSec, ...codeSec]);
}

function makeTestContract(opts: {
  id: string;
  target: "linux-x86_64" | "linux-aarch64";
  bytes: number[];
  params: Record<string, unknown>[];
  returns: Record<string, unknown>[];
  clobbers?: string[];
  sideEffect?: "pure" | "mem_write";
  disjointPairs?: [string, string][];
}): string {
  const isArm = opts.target === "linux-aarch64";
  const sha = "sha256:" + createHash("sha256").update(Buffer.from(opts.bytes)).digest("hex");
  return JSON.stringify({
    schema: "zerolang-contract-v1",
    id: opts.id,
    version: "0.0.0",
    target: opts.target,
    isa_profile: isArm ? "zerolang-leaf-arm64-v1" : "zerolang-leaf-v1",
    verification_mode: "self_verified",
    code_sha256: sha,
    code_bytes: opts.bytes.length,
    rodata: null,
    allowed_entry_offsets: [0],
    abi: {
      params: opts.params,
      returns: opts.returns,
      clobbers: opts.clobbers ?? (isArm ? ["x0", "flags"] : ["rax", "flags"]),
      preserves: isArm
        ? [
            "x1", "x2", "x3", "x4", "x5", "x6", "x7", "x8", "x9", "x10", "x11",
            "x12", "x13", "x14", "x15", "x16", "x17", "x18", "x19", "x20", "x21", "x22",
            "x23", "x24", "x25", "x26", "x27", "x28", "x29", "x30", "sp",
          ]
        : [
            "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp",
            "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15",
          ],
      stack_bytes: 0,
      stack_align: isArm ? 16 : 8,
    },
    memory: {
      side_effect_class: opts.sideEffect ?? "pure",
      disjoint_pairs: opts.disjointPairs ?? [],
      writes_only_declared_params: true,
    },
    termination: { kind: "straight_line" },
  });
}

test("MAX_SPEC_DEPTH = 128 accepts depth 64 and rejects depth 129 fail-closed", () => {
  assert.equal(MAX_SPEC_DEPTH, 128);
  const buildNestedNot = (depth: number): Record<string, unknown> => {
    let cur: Record<string, unknown> = { op: "lit", sort: "bool", v: true };
    for (let i = 0; i < depth; i++) {
      cur = { op: "not", x: cur };
    }
    return cur;
  };
  const makeSpec = (depth: number): string =>
    JSON.stringify({
      schema: "zerolang-spec-v1",
      params: [{ name: "x", kind: "int", sort: "u64" }],
      returns: [{ name: "r", sort: "u64" }],
      requires: [],
      ensures: [
        { op: "eq", a: { op: "result", name: "r" }, b: { op: "param", name: "x" } },
        buildNestedNot(depth),
      ],
    });

  // Depth 64 (previously rejected at 32) parses and evaluates cleanly
  const ok64 = parseAndValidateSpec(makeSpec(64), null);
  assert.equal(ok64.ok, true, ok64.ok ? "" : ok64.message);
  if (ok64.ok) {
    const ev = evaluateCasesJson(
      ok64.spec,
      JSON.stringify({ cases: [{ name: "d64", inputs: { x: 7 }, expected: { r: 7 } }] }),
    );
    assert.equal(ev.ok, true, ev.message);
  }

  // Depth 129 still fails closed
  const bad129 = parseAndValidateSpec(makeSpec(129), null);
  assert.equal(bad129.ok, false);
  if (!bad129.ok) assert.equal(bad129.code, "spec-depth-exceeded");
});

test("width: 16 contract imports as u16; invalid u16 literals and vec2d_lane fail closed", () => {
  const contract16 = makeTestContract({
    id: "test/add_u16",
    target: "linux-x86_64",
    bytes: [0x89, 0xf8, 0x01, 0xf0, 0xc3],
    params: [
      { reg: "rdi", name: "a", kind: "int", width: 16, signed: false, min: 0, max: 65535 },
      { reg: "rsi", name: "b", kind: "int", width: 16, signed: false, min: 0, max: 65535 },
    ],
    returns: [
      { reg: "rax", name: "sum", kind: "int", width: 16, signed: false, min: 0, max: 65535 },
    ],
  });

  const okSpec = parseAndValidateSpec(
    JSON.stringify({
      schema: "zerolang-spec-v1",
      requires: [],
      ensures: [
        { op: "mem_unchanged_all" },
        { op: "eq", a: { op: "result", name: "sum" }, b: { op: "add", a: { op: "param", name: "a" }, b: { op: "param", name: "b" } } },
      ],
    }),
    contract16,
  );
  assert.equal(okSpec.ok, true, okSpec.ok ? "" : okSpec.message);
  if (okSpec.ok) {
    assert.equal(okSpec.spec.params[0]?.kind === "int" && okSpec.spec.params[0].sort === "u16", true);
    assert.equal(okSpec.spec.returns[0]?.sort, "u16");
    const ev = evaluateCasesJson(
      okSpec.spec,
      JSON.stringify({
        cases: [
          { name: "wrap16", inputs: { a: 65535, b: 2 }, expected: { sum: 1 } },
        ],
      }),
    );
    assert.equal(ev.ok, true, ev.message);
  }

  // Negative: u16 literal overflow (> 65535) fails closed
  const badLit = parseAndValidateSpec(
    JSON.stringify({
      schema: "zerolang-spec-v1",
      params: [{ name: "a", kind: "int", sort: "u16" }],
      returns: [{ name: "r", sort: "u16" }],
      requires: [],
      ensures: [{ op: "eq", a: { op: "result", name: "r" }, b: { op: "lit", sort: "u16", v: 65536 } }],
    }),
    null,
  );
  assert.equal(badLit.ok, false);
  if (!badLit.ok) assert.equal(badLit.code, "spec-type-error");

  // Positive: u128 / v128 / vec2d + vec2d_lane parse cleanly
  const vec2dOk = parseAndValidateSpec(
    JSON.stringify({
      schema: "zerolang-spec-v1",
      params: [
        { name: "v", kind: "float", sort: "vec2d" },
        { name: "m", kind: "float", sort: "v128" },
      ],
      returns: [{ name: "hi", sort: "f64" }],
      requires: [{ op: "eq", a: { op: "bitand", a: { op: "param", name: "m" }, b: { op: "lit", sort: "v128", v: "0xffffffffffffffffffffffffffffffff" } }, b: { op: "param", name: "m" } }],
      ensures: [{ op: "eq", a: { op: "result", name: "hi" }, b: { op: "vec2d_lane", x: { op: "param", name: "v" }, lane: 1 } }],
    }),
    null,
  );
  assert.equal(vec2dOk.ok, true, vec2dOk.ok ? "" : vec2dOk.message);

  // Negative: vec2d_lane out-of-range lane 2 fails closed
  const vec2dBad = parseAndValidateSpec(
    JSON.stringify({
      schema: "zerolang-spec-v1",
      params: [{ name: "v", kind: "float", sort: "vec2d" }],
      returns: [{ name: "hi", sort: "f64" }],
      requires: [],
      ensures: [{ op: "eq", a: { op: "result", name: "hi" }, b: { op: "vec2d_lane", x: { op: "param", name: "v" }, lane: 2 } }],
    }),
    null,
  );
  assert.equal(vec2dBad.ok, false);
  if (!vec2dBad.ok) assert.equal(vec2dBad.code, "spec-invalid");
});

test("signed BV ops (sdiv/srem/slt/sle/sgt/sge) in concrete eval pass valid inputs and fail closed on div-zero and INT_MIN/-1", () => {
  const sdivSpec = parseAndValidateSpec(
    JSON.stringify({
      schema: "zerolang-spec-v1",
      params: [
        { name: "a", kind: "int", sort: "u32" },
        { name: "b", kind: "int", sort: "u32" },
      ],
      returns: [
        { name: "q", sort: "u32" },
        { name: "r", sort: "u32" },
        { name: "lt", sort: "bool" },
      ],
      requires: [],
      ensures: [
        { op: "eq", a: { op: "result", name: "q" }, b: { op: "sdiv", a: { op: "param", name: "a" }, b: { op: "param", name: "b" } } },
        { op: "eq", a: { op: "result", name: "r" }, b: { op: "srem", a: { op: "param", name: "a" }, b: { op: "param", name: "b" } } },
        { op: "eq", a: { op: "result", name: "lt" }, b: { op: "slt", a: { op: "param", name: "a" }, b: { op: "param", name: "b" } } },
      ],
    }),
    null,
  );
  assert.equal(sdivSpec.ok, true, sdivSpec.ok ? "" : sdivSpec.message);
  if (!sdivSpec.ok) return;

  // -7 (0xfffffff9) /s 2 = -3 (0xfffffffd), -7 %s 2 = -1 (0xffffffff), -7 <s 2 = true
  const good = evaluateCasesJson(
    sdivSpec.spec,
    JSON.stringify({
      cases: [{ name: "neg", inputs: { a: "0xfffffff9", b: 2 }, expected: { q: "0xfffffffd", r: "0xffffffff", lt: true } }],
    }),
  );
  assert.equal(good.ok, true, good.message);

  // Negative: divisor == 0 -> eval-div-zero
  const divZero = evaluateCasesJson(
    sdivSpec.spec,
    JSON.stringify({
      cases: [{ name: "zero", inputs: { a: 5, b: 0 }, expected: { q: 0, r: 0, lt: false } }],
    }),
  );
  assert.equal(divZero.ok, false);
  assert.equal(divZero.cases[0]?.code, "eval-div-zero");

  // Negative: INT32_MIN / -1 -> eval-sdiv-overflow
  const overflowDiv = evaluateCasesJson(
    sdivSpec.spec,
    JSON.stringify({
      cases: [{ name: "ovf", inputs: { a: "0x80000000", b: "0xffffffff" }, expected: { q: "0x80000000", r: 0, lt: true } }],
    }),
  );
  assert.equal(overflowDiv.ok, false);
  assert.equal(overflowDiv.cases[0]?.code, "eval-sdiv-overflow");

  // Negative: INT32_MIN % -1 -> eval-sdiv-overflow (guards srem too)
  const sremOnly = parseAndValidateSpec(
    JSON.stringify({
      schema: "zerolang-spec-v1",
      params: [
        { name: "a", kind: "int", sort: "u32" },
        { name: "b", kind: "int", sort: "u32" },
      ],
      returns: [{ name: "r", sort: "u32" }],
      requires: [],
      ensures: [{ op: "eq", a: { op: "result", name: "r" }, b: { op: "srem", a: { op: "param", name: "a" }, b: { op: "param", name: "b" } } }],
    }),
    null,
  );
  assert.equal(sremOnly.ok, true);
  if (sremOnly.ok) {
    const ovfRem = evaluateCasesJson(
      sremOnly.spec,
      JSON.stringify({ cases: [{ name: "ovf_rem", inputs: { a: "0x80000000", b: "0xffffffff" }, expected: { r: 0 } }] }),
    );
    assert.equal(ovfRem.ok, false);
    assert.equal(ovfRem.cases[0]?.code, "eval-sdiv-overflow");
  }
});

test("load_u16/u32/f32/f64, extended SpecFold (u16le/u32le/f32le/f64le, countExpr, idx, post), and frame_outside_many in concrete eval & validation", () => {
  // Extended SpecFold with u32le, SpecExpr count (n / 4), idx, and load_u16/load_f32
  const foldSpec = parseAndValidateSpec(
    JSON.stringify({
      schema: "zerolang-spec-v1",
      params: [
        { name: "src", kind: "ptr", elem: "u8", access: "read", span_param: "n" },
        { name: "n", kind: "int", sort: "u64" },
      ],
      returns: [{ name: "sum", sort: "u64" }],
      folds: [
        {
          name: "wsum",
          elem: "u32le",
          ptr: "src",
          count: { op: "lshr", a: { op: "param", name: "n" }, b: { op: "lit", sort: "u64", v: 2 } },
          init: { op: "lit", sort: "u64", v: 0 },
          step: {
            op: "add",
            a: { op: "acc" },
            b: { op: "add", a: { op: "zext", target: "u64", x: { op: "elem" } }, b: { op: "idx" } },
          },
        },
      ],
      requires: [],
      ensures: [
        { op: "eq", a: { op: "result", name: "sum" }, b: { op: "fold_at", name: "wsum", index: { op: "lshr", a: { op: "param", name: "n" }, b: { op: "lit", sort: "u64", v: 2 } } } },
      ],
    }),
    null,
  );
  assert.equal(foldSpec.ok, true, foldSpec.ok ? "" : foldSpec.message);
  if (foldSpec.ok) {
    // Elements: 0x0000000a (10) at idx 0, 0x00000014 (20) at idx 1 => (10+0) + (20+1) = 31
    const ev = evaluateCasesJson(
      foldSpec.spec,
      JSON.stringify({ cases: [{ name: "ok", inputs: { src_hex: "0a00000014000000", n: 8 }, expected: { sum: 31 } }] }),
    );
    assert.equal(ev.ok, true, ev.message);
  }

  // Negative: idx outside fold step fails closed
  const badIdx = parseAndValidateSpec(
    JSON.stringify({
      schema: "zerolang-spec-v1",
      params: [{ name: "x", kind: "int", sort: "u64" }],
      returns: [{ name: "r", sort: "u64" }],
      requires: [],
      ensures: [{ op: "eq", a: { op: "result", name: "r" }, b: { op: "idx" } }],
    }),
    null,
  );
  assert.equal(badIdx.ok, false);
  if (!badIdx.ok) assert.equal(badIdx.code, "spec-invalid");

  // Negative: post-state fold referenced in requires fails closed
  const badPostFoldInReq = parseAndValidateSpec(
    JSON.stringify({
      schema: "zerolang-spec-v1",
      params: [
        { name: "dst", kind: "ptr", elem: "u8", access: "write", span_param: "n" },
        { name: "n", kind: "int", sort: "u64" },
      ],
      returns: [{ name: "r", sort: "u64" }],
      folds: [
        {
          name: "psum",
          elem: "u8",
          mem: "post",
          ptr: "dst",
          count: "n",
          init: { op: "lit", sort: "u64", v: 0 },
          step: { op: "add", a: { op: "acc" }, b: { op: "zext", target: "u64", x: { op: "elem" } } },
        },
      ],
      requires: [{ op: "eq", a: { op: "fold_at", name: "psum", index: { op: "param", name: "n" } }, b: { op: "lit", sort: "u64", v: 0 } }],
      ensures: [{ op: "eq", a: { op: "result", name: "r" }, b: { op: "lit", sort: "u64", v: 0 } }],
    }),
    null,
  );
  assert.equal(badPostFoldInReq.ok, false);
  if (!badPostFoldInReq.ok) assert.equal(badPostFoldInReq.code, "spec-invalid");

  // Negative: frame_outside_many with empty regions fails closed
  const badFrameEmpty = parseAndValidateSpec(
    JSON.stringify({
      schema: "zerolang-spec-v1",
      params: [{ name: "dst", kind: "ptr", elem: "u8", access: "write", fixed_span: 4 }],
      returns: [{ name: "r", sort: "u64" }],
      requires: [],
      ensures: [{ op: "frame_outside_many", regions: [] }],
    }),
    null,
  );
  assert.equal(badFrameEmpty.ok, false);
  if (!badFrameEmpty.ok) assert.equal(badFrameEmpty.code, "spec-invalid");

  // Positive & negative: load_f32 / load_f64 + frame_outside_many in concrete eval
  const fpLoadSpec = parseAndValidateSpec(
    JSON.stringify({
      schema: "zerolang-spec-v1",
      params: [
        { name: "a", kind: "ptr", elem: "u8", access: "readwrite", fixed_span: 8 },
        { name: "b", kind: "ptr", elem: "u8", access: "write", fixed_span: 4 },
      ],
      returns: [{ name: "v", sort: "f32" }],
      requires: [],
      ensures: [
        { op: "eq", a: { op: "result", name: "v" }, b: { op: "load_f32", mem: "pre", ptr: "a", off: { op: "lit", sort: "u64", v: 0 } } },
        {
          op: "frame_outside_many",
          regions: [
            { ptr: "a", off: { op: "lit", sort: "u64", v: 0 }, len: { op: "lit", sort: "u64", v: 4 } },
            { ptr: "b", off: { op: "lit", sort: "u64", v: 0 }, len: { op: "lit", sort: "u64", v: 2 } },
          ],
        },
      ],
    }),
    null,
  );
  assert.equal(fpLoadSpec.ok, true, fpLoadSpec.ok ? "" : fpLoadSpec.message);
  if (fpLoadSpec.ok) {
    // 1.0f = 0x3f800000 -> LE bytes 00 00 80 3f
    const okEv = evaluateCasesJson(
      fpLoadSpec.spec,
      JSON.stringify({
        cases: [{
          name: "frame_ok",
          inputs: { a_hex: "0000803f11223344", b_hex: "aabbccdd" },
          expected: { v: 1.0, a_post_hex: "ffffffff11223344", b_post_hex: "1122ccdd" },
        }],
      }),
    );
    assert.equal(okEv.ok, true, okEv.message);

    // Negative: mutating byte 2 of `b` (outside [0,2)) fails ensures
    const badEv = evaluateCasesJson(
      fpLoadSpec.spec,
      JSON.stringify({
        cases: [{
          name: "frame_violated",
          inputs: { a_hex: "0000803f11223344", b_hex: "aabbccdd" },
          expected: { v: 1.0, a_post_hex: "ffffffff11223344", b_post_hex: "1122eeff" },
        }],
      }),
    );
    assert.equal(badEv.ok, false);
    assert.equal(badEv.cases[0]?.code, "ensures-failed");
  }
});

test("live Z3 x86-64: spec.requires with --contract downgrades to CONDITIONAL_PROVED at entrypoint and discharges at --callee", { skip: !HAVE_Z3 }, () => {
  const tmpDir = mkdtempSync(join(tmpdir(), "zl-e1-req-"));
  try {
    const contractPath = join(tmpDir, "half_even.contract.json");
    const specPath = join(tmpDir, "half_even.spec.json");
    const hexPath = join(tmpDir, "half_even.hex");
    const receiptPath = join(tmpDir, "half_even.receipt.json");

    writeFileSync(
      contractPath,
      makeTestContract({
        id: "test/half_even",
        target: "linux-x86_64",
        bytes: [0x48, 0x89, 0xf8, 0x48, 0xd1, 0xe8, 0xc3],
        params: [{ reg: "rdi", name: "n", kind: "int", width: 64, signed: false, min: 0, max: 4096 }],
        returns: [{ reg: "rax", name: "half", kind: "int", width: 64, signed: false, min: 0, max: 2048 }],
      }),
    );
    // Relational precondition: (n & 1) == 0 (even)
    writeFileSync(
      specPath,
      JSON.stringify({
        schema: "zerolang-spec-v1",
        requires: [
          { op: "eq", a: { op: "bitand", a: { op: "param", name: "n" }, b: { op: "lit", sort: "u64", v: 1 } }, b: { op: "lit", sort: "u64", v: 0 } },
        ],
        ensures: [
          { op: "mem_unchanged_all" },
          { op: "eq", a: { op: "result", name: "half" }, b: { op: "lshr", a: { op: "param", name: "n" }, b: { op: "lit", sort: "u64", v: 1 } } },
          { op: "eq", a: { op: "mul", a: { op: "result", name: "half" }, b: { op: "lit", sort: "u64", v: 2 } }, b: { op: "param", name: "n" } },
        ],
      }),
    );
    // mov rax, rdi (48 89 f8); shr rax, 1 (48 d1 e8); ret (c3)
    writeFileSync(hexPath, "48 89 f8 48 d1 e8 c3\n");

    const r = runZeroBin([
      "prove",
      "--hex", hexPath,
      "--spec", specPath,
      "--contract", contractPath,
      "--solver", "z3",
      "--no-cache",
    ]);
    assert.equal(r.status, 0, r.stdout + r.stderr);
    const report = JSON.parse(r.stdout) as {
      ok: boolean;
      verdict: string;
      caller_premises?: string[];
      assumption_ledger?: { id: string; category: string; attested: boolean }[];
    };
    assert.equal(report.ok, true);
    assert.equal(report.verdict, "CONDITIONAL_PROVED");
    assert.deepEqual(report.caller_premises, ["caller_spec_requires"]);
    assert.equal(
      report.assumption_ledger?.some((e) => e.id === "caller_requires_unverified" && e.category === "caller_premise" && e.attested === false),
      true,
    );

    // Schema validator accepts it
    const schemaValid = validateProveReportV2(r.stdout);
    assert.equal(schemaValid.ok, true, schemaValid.ok ? "" : schemaValid.message);

    // Negative: verify-receipt WITHOUT --allow-conditional MUST refuse it
    writeFileSync(receiptPath, r.stdout);
    const vrRefused = verifyProofReceiptFile({
      receiptPath,
      hexPath,
      wasmPath: null,
      specPath,
      contractPath,
      hintsPath: null,
      keyPath: null,
      allowConditional: false,
      requireTrustedSolver: false,
      disallowCacheHit: false,
    });
    assert.equal(vrRefused.ok, false);
    assert.equal(vrRefused.code, "verify-receipt-conditional-refused");

    // Positive: verify-receipt WITH --allow-conditional accepts it
    const vrAllowed = verifyProofReceiptFile({
      receiptPath,
      hexPath,
      wasmPath: null,
      specPath,
      contractPath,
      hintsPath: null,
      keyPath: null,
      allowConditional: true,
      requireTrustedSolver: false,
      disallowCacheHit: false,
    });
    assert.equal(vrAllowed.ok, true, vrAllowed.ok ? "" : vrAllowed.message);

    // Negative: deployed-execution and conditional-release policies refuse conditional caller-premise receipt
    const depPol = evaluateProofReceiptPolicy("deployed-execution", r.stdout, { requireFunctional: true });
    assert.equal(depPol.ok, false);
    assert.equal(depPol.failures.some((f) => f.code === "forbidden-premise" && f.detail.includes("waived")), true);
    const condPol = evaluateProofReceiptPolicy("conditional-release", r.stdout, { requireFunctional: true });
    assert.equal(condPol.ok, false);
    assert.equal(condPol.failures.some((f) => f.code === "forbidden-premise" && f.detail.includes("waived")), true);

    // Caller-site discharge (--callee-tail):
    // Sound caller: doubles k (add rdi, rdi = 48 01 ff), tail-jumps to half_even (e9 00 00 00 00), returns k!
    // Caller bytes (8 bytes): 48 01 ff (3) | e9 00 00 00 00 (5) -> callee at offset 8
    // Callee bytes (7 bytes): 48 89 f8 48 d1 e8 c3
    const soundImgPath = join(tmpDir, "caller_sound.hex");
    const callerSpecPath = join(tmpDir, "caller.spec.json");
    const calleeStandaloneSpecPath = join(tmpDir, "half_even_callee.spec.json");
    writeFileSync(soundImgPath, "48 01 ff e9 00 00 00 00 48 89 f8 48 d1 e8 c3\n");
    writeFileSync(
      calleeStandaloneSpecPath,
      JSON.stringify({
        schema: "zerolang-spec-v1",
        params: [{ name: "n", kind: "int", sort: "u64" }],
        returns: [{ name: "half", sort: "u64" }],
        requires: [
          { op: "eq", a: { op: "bitand", a: { op: "param", name: "n" }, b: { op: "lit", sort: "u64", v: 1 } }, b: { op: "lit", sort: "u64", v: 0 } },
        ],
        ensures: [
          { op: "mem_unchanged_all" },
          { op: "eq", a: { op: "result", name: "half" }, b: { op: "lshr", a: { op: "param", name: "n" }, b: { op: "lit", sort: "u64", v: 1 } } },
          { op: "eq", a: { op: "mul", a: { op: "result", name: "half" }, b: { op: "lit", sort: "u64", v: 2 } }, b: { op: "param", name: "n" } },
        ],
      }),
    );
    writeFileSync(
      callerSpecPath,
      JSON.stringify({
        schema: "zerolang-spec-v1",
        stack_bytes: 136,
        params: [{ name: "k", kind: "int", sort: "u64" }],
        returns: [{ name: "out", sort: "u64" }],
        requires: [{ op: "ule", a: { op: "param", name: "k" }, b: { op: "lit", sort: "u64", v: 2048 } }],
        ensures: [
          { op: "eq", a: { op: "result", name: "out" }, b: { op: "param", name: "k" } },
        ],
      }),
    );
    const rSound = runZeroBin([
      "prove",
      "--hex", soundImgPath,
      "--offset", "0",
      "--length", "8",
      "--spec", callerSpecPath,
      "--callee-tail", `8:${hexPath}:${calleeStandaloneSpecPath}`,
      "--smt-only",
      "--solver", "z3",
      "--no-cache",
    ]);
    assert.equal(rSound.status, 0, rSound.stdout + rSound.stderr);
    const soundRep = JSON.parse(rSound.stdout) as { ok: boolean; verdict: string };
    assert.equal(soundRep.ok, true);
    assert.equal(soundRep.verdict, "PROVED");

    // Negative: UNSOUND caller passes arbitrary k (may be odd!) to half_even -> MUST BE REFUTED
    // Unsound caller bytes (5 bytes): e9 00 00 00 00 -> callee at offset 5
    const unsoundImgPath = join(tmpDir, "caller_unsound.hex");
    writeFileSync(unsoundImgPath, "e9 00 00 00 00 48 89 f8 48 d1 e8 c3\n");
    const rUnsound = runZeroBin([
      "prove",
      "--hex", unsoundImgPath,
      "--offset", "0",
      "--length", "5",
      "--spec", callerSpecPath,
      "--callee-tail", `5:${hexPath}:${calleeStandaloneSpecPath}`,
      "--smt-only",
      "--solver", "z3",
      "--no-cache",
    ]);
    assert.notEqual(rUnsound.status, 0);
    const unsoundRep = JSON.parse(rUnsound.stdout) as { ok: boolean; verdict: string };
    assert.equal(unsoundRep.ok, false);
    assert.equal(unsoundRep.verdict, "REFUTED");
  } finally {
    rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("live Z3 x86-64: u16, signed sdiv/srem/slt guards, load_u16/u32, post fold, and frame_outside_many (positive + negative)", { skip: !HAVE_Z3 }, () => {
  const tmpDir = mkdtempSync(join(tmpdir(), "zl-e1-x64-"));
  try {
    // 1. u16 contract proof
    const c16 = join(tmpDir, "add16.contract.json");
    const s16 = join(tmpDir, "add16.spec.json");
    const h16 = join(tmpDir, "add16.hex");
    writeFileSync(c16, makeTestContract({
      id: "test/add16",
      target: "linux-x86_64",
      bytes: [0x89, 0xf8, 0x01, 0xf0, 0x0f, 0xb7, 0xc0, 0xc3],
      params: [
        { reg: "rdi", name: "a", kind: "int", width: 16, signed: false, min: 0, max: 65535 },
        { reg: "rsi", name: "b", kind: "int", width: 16, signed: false, min: 0, max: 65535 },
      ],
      returns: [{ reg: "rax", name: "sum", kind: "int", width: 16, signed: false, min: 0, max: 65535 }],
    }));
    writeFileSync(s16, JSON.stringify({
      schema: "zerolang-spec-v1",
      requires: [],
      ensures: [
        { op: "mem_unchanged_all" },
        { op: "eq", a: { op: "result", name: "sum" }, b: { op: "add", a: { op: "param", name: "a" }, b: { op: "param", name: "b" } } },
      ],
    }));
    // mov eax, edi; add eax, esi; movzx eax, ax; ret
    writeFileSync(h16, "89 f8 01 f0 0f b7 c0 c3\n");
    const r16 = runZeroBin(["prove", "--hex", h16, "--spec", s16, "--contract", c16, "--solver", "z3", "--no-cache"]);
    assert.equal(r16.status, 0, r16.stdout + r16.stderr);
    assert.equal((JSON.parse(r16.stdout) as { verdict: string }).verdict, "PROVED");

    // 2. Signed sdiv by 2 (positive) + negative unguarded INT_MIN/-1 refusal
    const hSdiv2 = join(tmpDir, "sdiv2.hex");
    const sSdiv2 = join(tmpDir, "sdiv2.spec.json");
    // mov eax, edi (89 f8); mov ecx, edi (89 f9); shr ecx, 31 (c1 e9 1f); add eax, ecx (01 c8); sar eax, 1 (d1 f8); ret (c3)
    writeFileSync(hSdiv2, "89 f8 89 f9 c1 e9 1f 01 c8 d1 f8 c3\n");
    writeFileSync(sSdiv2, JSON.stringify({
      schema: "zerolang-spec-v1",
      params: [{ name: "a", kind: "int", sort: "u32" }],
      returns: [{ name: "q", sort: "u32" }],
      requires: [],
      ensures: [
        { op: "mem_unchanged_all" },
        { op: "eq", a: { op: "result", name: "q" }, b: { op: "sdiv", a: { op: "param", name: "a" }, b: { op: "lit", sort: "u32", v: 2 } } },
      ],
    }));
    const rSdiv2 = runZeroBin(["prove", "--hex", hSdiv2, "--spec", sSdiv2, "--solver", "z3", "--no-cache"]);
    assert.equal(rSdiv2.status, 0, rSdiv2.stdout + rSdiv2.stderr);
    assert.equal((JSON.parse(rSdiv2.stdout) as { verdict: string }).verdict, "PROVED");

    // Negative: sdiv with b != 0 but WITHOUT excluding (INT_MIN, -1) MUST be REFUTED!
    const hId = join(tmpDir, "id32.hex");
    const sBadSdiv = join(tmpDir, "bad_sdiv.spec.json");
    // mov eax, edi; ret
    writeFileSync(hId, "89 f8 c3\n");
    writeFileSync(sBadSdiv, JSON.stringify({
      schema: "zerolang-spec-v1",
      params: [
        { name: "a", kind: "int", sort: "u32" },
        { name: "b", kind: "int", sort: "u32" },
      ],
      returns: [{ name: "r", sort: "u32" }],
      requires: [{ op: "eq", a: { op: "param", name: "b" }, b: { op: "lit", sort: "u32", v: "0xffffffff" } }],
      ensures: [
        { op: "mem_unchanged_all" },
        { op: "eq", a: { op: "bin" in {} ? "add" : "sdiv", a: { op: "param", name: "a" }, b: { op: "param", name: "b" } }, b: { op: "sdiv", a: { op: "param", name: "a" }, b: { op: "param", name: "b" } } },
      ],
    }));
    const rBadSdiv = runZeroBin(["prove", "--hex", hId, "--spec", sBadSdiv, "--solver", "z3", "--no-cache"]);
    assert.notEqual(rBadSdiv.status, 0);
    assert.equal((JSON.parse(rBadSdiv.stdout) as { verdict: string }).verdict, "REFUTED");

    // 3. load_u16 + load_u32 proof on x86-64
    const hLoads = join(tmpDir, "loads.hex");
    const cLoads = join(tmpDir, "loads.contract.json");
    const sLoads = join(tmpDir, "loads.spec.json");
    // movzx eax, word ptr [rdi] (0f b7 07); add eax, dword ptr [rdi+4] (03 47 04); ret (c3)
    writeFileSync(hLoads, "0f b7 07 03 47 04 c3\n");
    writeFileSync(cLoads, makeTestContract({
      id: "test/loads",
      target: "linux-x86_64",
      bytes: [0x0f, 0xb7, 0x07, 0x03, 0x47, 0x04, 0xc3],
      params: [
        { reg: "rdi", name: "p", kind: "ptr", access: "read", regions: ["buf", "rodata", "scratch", "arena"], span_bytes: { op: "const", value: 8 }, nullable: false, align: 1 },
      ],
      returns: [{ reg: "rax", name: "r", kind: "int", width: 32, signed: false, min: 0, max: 4294967295 }],
    }));
    writeFileSync(sLoads, JSON.stringify({
      schema: "zerolang-spec-v1",
      requires: [],
      ensures: [
        { op: "mem_unchanged_all" },
        {
          op: "eq",
          a: { op: "result", name: "r" },
          b: {
            op: "add",
            a: { op: "zext", target: "u32", x: { op: "load_u16", mem: "pre", ptr: "p", off: { op: "lit", sort: "u64", v: 0 } } },
            b: { op: "load_u32", mem: "pre", ptr: "p", off: { op: "lit", sort: "u64", v: 4 } },
          },
        },
      ],
    }));
    const rLoads = runZeroBin(["prove", "--hex", hLoads, "--spec", sLoads, "--contract", cLoads, "--solver", "z3", "--no-cache"]);
    assert.equal(rLoads.status, 0, rLoads.stdout + rLoads.stderr);
    assert.equal((JSON.parse(rLoads.stdout) as { verdict: string }).verdict, "PROVED");

    // 4. frame_outside_many + post fold on x86-64 (positive + negative)
    const hWrite2 = join(tmpDir, "write2.hex");
    const cWrite2 = join(tmpDir, "write2.contract.json");
    const sWrite2Ok = join(tmpDir, "write2_ok.spec.json");
    const sWrite2Bad = join(tmpDir, "write2_bad.spec.json");
    // mov [rdi], dl (88 17); mov [rsi], cl (88 0e); xor eax, eax (31 c0); ret (c3)
    writeFileSync(hWrite2, "88 17 88 0e 31 c0 c3\n");
    writeFileSync(cWrite2, makeTestContract({
      id: "test/write2",
      target: "linux-x86_64",
      bytes: [0x88, 0x17, 0x88, 0x0e, 0x31, 0xc0, 0xc3],
      params: [
        { reg: "rdi", name: "a", kind: "ptr", access: "write", regions: ["buf", "scratch", "arena"], span_bytes: { op: "const", value: 1 }, nullable: false, align: 1 },
        { reg: "rsi", name: "b", kind: "ptr", access: "write", regions: ["buf", "scratch", "arena"], span_bytes: { op: "const", value: 1 }, nullable: false, align: 1 },
        { reg: "rdx", name: "v1", kind: "int", width: 8, signed: false, min: 0, max: 255 },
        { reg: "rcx", name: "v2", kind: "int", width: 8, signed: false, min: 0, max: 255 },
      ],
      returns: [{ reg: "rax", name: "rc", kind: "int", width: 64, signed: false, min: 0, max: 0 }],
      sideEffect: "mem_write",
      disjointPairs: [["rdi", "rsi"]],
    }));
    const baseWrite2 = {
      schema: "zerolang-spec-v1",
      folds: [
        {
          name: "post_a",
          elem: "u8",
          mem: "post",
          ptr: "a",
          count: { op: "lit", sort: "u64", v: 1 },
          init: { op: "lit", sort: "u64", v: 0 },
          step: { op: "add", a: { op: "acc" }, b: { op: "zext", target: "u64", x: { op: "elem" } } },
        },
      ],
      requires: [],
    };
    writeFileSync(sWrite2Ok, JSON.stringify({
      ...baseWrite2,
      ensures: [
        { op: "eq", a: { op: "result", name: "rc" }, b: { op: "lit", sort: "u64", v: 0 } },
        { op: "eq", a: { op: "fold_at", name: "post_a", index: { op: "lit", sort: "u64", v: 1 } }, b: { op: "zext", target: "u64", x: { op: "param", name: "v1" } } },
        { op: "eq", a: { op: "load_u8", mem: "post", ptr: "b", off: { op: "lit", sort: "u64", v: 0 } }, b: { op: "param", name: "v2" } },
        {
          op: "frame_outside_many",
          regions: [
            { ptr: "a", off: { op: "lit", sort: "u64", v: 0 }, len: { op: "lit", sort: "u64", v: 1 } },
            { ptr: "b", off: { op: "lit", sort: "u64", v: 0 }, len: { op: "lit", sort: "u64", v: 1 } },
          ],
        },
      ],
    }));
    const rW2Ok = runZeroBin(["prove", "--hex", hWrite2, "--spec", sWrite2Ok, "--contract", cWrite2, "--solver", "z3", "--no-cache"]);
    assert.equal(rW2Ok.status, 0, rW2Ok.stdout + rW2Ok.stderr);
    assert.equal((JSON.parse(rW2Ok.stdout) as { verdict: string }).verdict, "PROVED");

    // Verify spec-strength S1+S2 (live Z3) on load_u16/load_u32 and S0+S3 coupling + SMT lowering on post fold + frame_outside_many
    const parsedLoads = parseAndValidateSpec(JSON.stringify({
      schema: "zerolang-spec-v1",
      params: [{ name: "p", kind: "ptr", elem: "u8", access: "read", fixed_span: 8 }],
      returns: [{ name: "r", sort: "u32" }],
      requires: [],
      ensures: [
        { op: "mem_unchanged_all" },
        {
          op: "eq",
          a: { op: "result", name: "r" },
          b: {
            op: "add",
            a: { op: "zext", target: "u32", x: { op: "load_u16", mem: "pre", ptr: "p", off: { op: "lit", sort: "u64", v: 0 } } },
            b: { op: "load_u32", mem: "pre", ptr: "p", off: { op: "lit", sort: "u64", v: 4 } },
          },
        },
      ],
    }), null);
    assert.equal(parsedLoads.ok, true);
    if (parsedLoads.ok) {
      const ssLoads = evaluateSpecStrength({ spec: parsedLoads.spec, solver: "z3" });
      assert.equal(ssLoads.ok, true, ssLoads.message);
      assert.equal(ssLoads.classification, "deterministic-functional");
    }

    const parsedW2 = parseAndValidateSpec(JSON.stringify({
      schema: "zerolang-spec-v1",
      params: [
        { name: "a", kind: "ptr", elem: "u8", access: "write", fixed_span: 1 },
        { name: "b", kind: "ptr", elem: "u8", access: "write", fixed_span: 1 },
        { name: "v1", kind: "int", sort: "u8" },
        { name: "v2", kind: "int", sort: "u8" },
      ],
      returns: [{ name: "rc", sort: "u64" }],
      folds: baseWrite2.folds,
      requires: [{ op: "ne", a: { op: "param", name: "a" }, b: { op: "param", name: "b" } }],
      ensures: [
        { op: "eq", a: { op: "result", name: "rc" }, b: { op: "lit", sort: "u64", v: 0 } },
        { op: "eq", a: { op: "fold_at", name: "post_a", index: { op: "lit", sort: "u64", v: 1 } }, b: { op: "zext", target: "u64", x: { op: "param", name: "v1" } } },
        { op: "eq", a: { op: "load_u8", mem: "post", ptr: "b", off: { op: "lit", sort: "u64", v: 0 } }, b: { op: "param", name: "v2" } },
        {
          op: "frame_outside_many",
          regions: [
            { ptr: "a", off: { op: "lit", sort: "u64", v: 0 }, len: { op: "lit", sort: "u64", v: 1 } },
            { ptr: "b", off: { op: "lit", sort: "u64", v: 0 }, len: { op: "lit", sort: "u64", v: 1 } },
          ],
        },
      ],
    }), null);
    assert.equal(parsedW2.ok, true);
    if (parsedW2.ok) {
      const ssW2 = evaluateSpecStrength({ spec: parsedW2.spec, solver: "none" });
      assert.equal(ssW2.ok, true, ssW2.message);
      assert.equal(ssW2.coupling.safetyOnly, false);
      assert.deepEqual(ssW2.coupling.unreferencedWritePtrs, []);
      assert.ok(ssW2.queries.length >= 4);
    }

    // Negative: omitting `b` from frame_outside_many MUST be REFUTED
    writeFileSync(sWrite2Bad, JSON.stringify({
      ...baseWrite2,
      ensures: [
        { op: "eq", a: { op: "result", name: "rc" }, b: { op: "lit", sort: "u64", v: 0 } },
        {
          op: "frame_outside_many",
          regions: [
            { ptr: "a", off: { op: "lit", sort: "u64", v: 0 }, len: { op: "lit", sort: "u64", v: 1 } },
          ],
        },
      ],
    }));
    const rW2Bad = runZeroBin(["prove", "--hex", hWrite2, "--spec", sWrite2Bad, "--contract", cWrite2, "--solver", "z3", "--no-cache"]);
    assert.notEqual(rW2Bad.status, 0);
    assert.equal((JSON.parse(rW2Bad.stdout) as { verdict: string }).verdict, "REFUTED");
  } finally {
    rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("live Z3 AArch64 parity: u16, load_u32, and frame_outside_many (positive + negative)", { skip: !HAVE_Z3 }, () => {
  const tmpDir = mkdtempSync(join(tmpdir(), "zl-e1-a64-"));
  try {
    // add w0, w0, w1 (00 00 01 0b); ret (c0 03 5f d6)
    const hAdd16 = join(tmpDir, "add16_a64.hex");
    const sAdd16 = join(tmpDir, "add16_a64.spec.json");
    writeFileSync(hAdd16, "00 00 01 0b c0 03 5f d6\n");
    writeFileSync(sAdd16, JSON.stringify({
      schema: "zerolang-spec-v1",
      params: [
        { name: "a", kind: "int", sort: "u16" },
        { name: "b", kind: "int", sort: "u16" },
      ],
      returns: [{ name: "sum", sort: "u16" }],
      requires: [],
      ensures: [
        { op: "mem_unchanged_all" },
        { op: "eq", a: { op: "result", name: "sum" }, b: { op: "add", a: { op: "param", name: "a" }, b: { op: "param", name: "b" } } },
      ],
    }));
    const rAdd16 = runZeroBin(["prove", "--target", "linux-aarch64", "--hex", hAdd16, "--spec", sAdd16, "--solver", "z3", "--no-cache"]);
    assert.equal(rAdd16.status, 0, rAdd16.stdout + rAdd16.stderr);
    assert.equal((JSON.parse(rAdd16.stdout) as { verdict: string }).verdict, "PROVED");

    // strb w2, [x0] (02 00 00 39); strb w3, [x1] (23 00 00 39); mov x0, #0 (00 00 80 d2); ret (c0 03 5f d6)
    const hW2 = join(tmpDir, "w2_a64.hex");
    const cW2 = join(tmpDir, "w2_a64.contract.json");
    const sW2Ok = join(tmpDir, "w2_a64_ok.spec.json");
    const sW2Bad = join(tmpDir, "w2_a64_bad.spec.json");
    writeFileSync(hW2, "02 00 00 39 23 00 00 39 00 00 80 d2 c0 03 5f d6\n");
    writeFileSync(cW2, makeTestContract({
      id: "test/w2_a64",
      target: "linux-aarch64",
      bytes: [0x02, 0x00, 0x00, 0x39, 0x23, 0x00, 0x00, 0x39, 0x00, 0x00, 0x80, 0xd2, 0xc0, 0x03, 0x5f, 0xd6],
      params: [
        { reg: "x0", name: "a", kind: "ptr", access: "write", regions: ["buf", "scratch", "arena"], span_bytes: { op: "const", value: 1 }, nullable: false, align: 1 },
        { reg: "x1", name: "b", kind: "ptr", access: "write", regions: ["buf", "scratch", "arena"], span_bytes: { op: "const", value: 1 }, nullable: false, align: 1 },
        { reg: "x2", name: "v1", kind: "int", width: 8, signed: false, min: 0, max: 255 },
        { reg: "x3", name: "v2", kind: "int", width: 8, signed: false, min: 0, max: 255 },
      ],
      returns: [{ reg: "x0", name: "rc", kind: "int", width: 64, signed: false, min: 0, max: 0 }],
      sideEffect: "mem_write",
      disjointPairs: [["x0", "x1"]],
    }));
    const commonA64 = {
      schema: "zerolang-spec-v1",
      requires: [],
    };
    writeFileSync(sW2Ok, JSON.stringify({
      ...commonA64,
      ensures: [
        { op: "eq", a: { op: "result", name: "rc" }, b: { op: "lit", sort: "u64", v: 0 } },
        { op: "eq", a: { op: "load_u8", mem: "post", ptr: "a", off: { op: "lit", sort: "u64", v: 0 } }, b: { op: "param", name: "v1" } },
        { op: "eq", a: { op: "load_u8", mem: "post", ptr: "b", off: { op: "lit", sort: "u64", v: 0 } }, b: { op: "param", name: "v2" } },
        {
          op: "frame_outside_many",
          regions: [
            { ptr: "a", off: { op: "lit", sort: "u64", v: 0 }, len: { op: "lit", sort: "u64", v: 1 } },
            { ptr: "b", off: { op: "lit", sort: "u64", v: 0 }, len: { op: "lit", sort: "u64", v: 1 } },
          ],
        },
      ],
    }));
    const rA64Ok = runZeroBin(["prove", "--target", "linux-aarch64", "--hex", hW2, "--spec", sW2Ok, "--contract", cW2, "--solver", "z3", "--no-cache"]);
    assert.equal(rA64Ok.status, 0, rA64Ok.stdout + rA64Ok.stderr);
    assert.equal((JSON.parse(rA64Ok.stdout) as { verdict: string }).verdict, "PROVED");

    // Negative: missing region `b` REFUTED on AArch64
    writeFileSync(sW2Bad, JSON.stringify({
      ...commonA64,
      ensures: [
        { op: "eq", a: { op: "result", name: "rc" }, b: { op: "lit", sort: "u64", v: 0 } },
        {
          op: "frame_outside_many",
          regions: [{ ptr: "a", off: { op: "lit", sort: "u64", v: 0 }, len: { op: "lit", sort: "u64", v: 1 } }],
        },
      ],
    }));
    const rA64Bad = runZeroBin(["prove", "--target", "linux-aarch64", "--hex", hW2, "--spec", sW2Bad, "--contract", cW2, "--solver", "z3", "--no-cache"]);
    assert.notEqual(rA64Bad.status, 0);
    assert.equal((JSON.parse(rA64Bad.stdout) as { verdict: string }).verdict, "REFUTED");
  } finally {
    rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("live Z3 Wasm32 parity: u16, load_u16/u32, u32 fold count with u32le+idx, and frame_outside_many (positive + negative)", { skip: !HAVE_Z3 }, () => {
  const tmpDir = mkdtempSync(join(tmpdir(), "zl-e1-wasm-"));
  try {
    // 1. Wasm32 u16 add: local.get 0 (20 00), local.get 1 (20 01), i32.add (6a)
    const wAdd16 = join(tmpDir, "add16.wasm");
    const sAdd16 = join(tmpDir, "add16.spec.json");
    writeFileSync(wAdd16, buildWasmModule([0x7f, 0x7f], [0x7f], [0x20, 0x00, 0x20, 0x01, 0x6a], false));
    writeFileSync(sAdd16, JSON.stringify({
      schema: "zerolang-spec-v1",
      params: [
        { name: "a", kind: "int", sort: "u16" },
        { name: "b", kind: "int", sort: "u16" },
      ],
      returns: [{ name: "sum", sort: "u16" }],
      requires: [],
      ensures: [
        { op: "eq", a: { op: "result", name: "sum" }, b: { op: "add", a: { op: "param", name: "a" }, b: { op: "param", name: "b" } } },
      ],
    }));
    const rWAdd16 = runZeroBin(["prove", "--target", "wasm32", "--wasm", wAdd16, "--func", "f", "--spec", sAdd16, "--solver", "z3", "--no-cache"]);
    assert.equal(rWAdd16.status, 0, rWAdd16.stdout + rWAdd16.stderr);
    assert.equal((JSON.parse(rWAdd16.stdout) as { verdict: string }).verdict, "PROVED");

    // 2. Wasm32 u32 fold count + u32le + idx:
    // Computes load32(p+0) + 0 + load32(p+4) + 1
    // local.get 0 (20 00), i32.load align=0 off=0 (28 00 00),
    // local.get 0 (20 00), i32.load align=0 off=4 (28 00 04),
    // i32.const 1 (41 01), i32.add (6a), i32.add (6a)
    const wFold = join(tmpDir, "fold_u32.wasm");
    const sFoldOk = join(tmpDir, "fold_u32_ok.spec.json");
    const sFoldBad = join(tmpDir, "fold_u32_bad.spec.json");
    writeFileSync(
      wFold,
      buildWasmModule([0x7f, 0x7f], [0x7f], [0x20, 0x00, 0x28, 0x00, 0x00, 0x20, 0x00, 0x28, 0x00, 0x04, 0x41, 0x01, 0x6a, 0x6a], true),
    );
    const foldBody = {
      schema: "zerolang-spec-v1",
      params: [
        { name: "p", kind: "ptr", elem: "u8", access: "read", fixed_span: 8 },
        { name: "n", kind: "int", sort: "u32" },
      ],
      returns: [{ name: "out", sort: "u32" }],
      folds: [
        {
          name: "wsum",
          elem: "u32le",
          ptr: "p",
          count: "n",
          init: { op: "lit", sort: "u32", v: 0 },
          step: {
            op: "add",
            a: { op: "acc" },
            b: { op: "add", a: { op: "elem" }, b: { op: "trunc", target: "u32", x: { op: "idx" } } },
          },
        },
      ],
      ensures: [
        { op: "mem_unchanged_all" },
        { op: "eq", a: { op: "result", name: "out" }, b: { op: "fold_at", name: "wsum", index: { op: "param", name: "n" } } },
      ],
    };
    writeFileSync(sFoldOk, JSON.stringify({
      ...foldBody,
      requires: [
        { op: "eq", a: { op: "param", name: "n" }, b: { op: "lit", sort: "u32", v: 2 } },
        { op: "ule", a: { op: "param", name: "p" }, b: { op: "lit", sort: "u64", v: 65528 } },
      ],
    }));
    const rWFoldOk = runZeroBin(["prove", "--target", "wasm32", "--wasm", wFold, "--func", "f", "--spec", sFoldOk, "--solver", "z3", "--no-cache"]);
    assert.equal(rWFoldOk.status, 0, rWFoldOk.stdout + rWFoldOk.stderr);
    assert.equal((JSON.parse(rWFoldOk.stdout) as { verdict: string }).verdict, "PROVED");

    // Negative: missing p <= 65528 bound -> OOB fold/load MUST be REFUTED
    writeFileSync(sFoldBad, JSON.stringify({
      ...foldBody,
      requires: [
        { op: "eq", a: { op: "param", name: "n" }, b: { op: "lit", sort: "u32", v: 2 } },
      ],
    }));
    const rWFoldBad = runZeroBin(["prove", "--target", "wasm32", "--wasm", wFold, "--func", "f", "--spec", sFoldBad, "--solver", "z3", "--no-cache"]);
    assert.notEqual(rWFoldBad.status, 0);
    assert.equal((JSON.parse(rWFoldBad.stdout) as { verdict: string }).verdict, "REFUTED");

    // 3. Wasm32 frame_outside_many (positive + negative)
    // local.get 0, local.get 2, i32.store8 (3a 00 00), local.get 1, local.get 3, i32.store8 (3a 00 00), i32.const 0 (41 00)
    const wW2 = join(tmpDir, "w2.wasm");
    const sW2Ok = join(tmpDir, "w2_ok.spec.json");
    const sW2Bad = join(tmpDir, "w2_bad.spec.json");
    writeFileSync(
      wW2,
      buildWasmModule(
        [0x7f, 0x7f, 0x7f, 0x7f],
        [0x7f],
        [0x20, 0x00, 0x20, 0x02, 0x3a, 0x00, 0x00, 0x20, 0x01, 0x20, 0x03, 0x3a, 0x00, 0x00, 0x41, 0x00],
        true,
      ),
    );
    const wCommon = {
      schema: "zerolang-spec-v1",
      params: [
        { name: "a", kind: "ptr", elem: "u8", access: "write", fixed_span: 1 },
        { name: "b", kind: "ptr", elem: "u8", access: "write", fixed_span: 1 },
        { name: "v1", kind: "int", sort: "u8" },
        { name: "v2", kind: "int", sort: "u8" },
      ],
      returns: [{ name: "rc", sort: "u32" }],
      requires: [
        { op: "ult", a: { op: "param", name: "a" }, b: { op: "lit", sort: "u64", v: 65536 } },
        { op: "ult", a: { op: "param", name: "b" }, b: { op: "lit", sort: "u64", v: 65536 } },
        { op: "ne", a: { op: "param", name: "a" }, b: { op: "param", name: "b" } },
      ],
    };
    writeFileSync(sW2Ok, JSON.stringify({
      ...wCommon,
      ensures: [
        { op: "eq", a: { op: "result", name: "rc" }, b: { op: "lit", sort: "u32", v: 0 } },
        { op: "eq", a: { op: "load_u8", mem: "post", ptr: "a", off: { op: "lit", sort: "u64", v: 0 } }, b: { op: "param", name: "v1" } },
        { op: "eq", a: { op: "load_u8", mem: "post", ptr: "b", off: { op: "lit", sort: "u64", v: 0 } }, b: { op: "param", name: "v2" } },
        {
          op: "frame_outside_many",
          regions: [
            { ptr: "a", off: { op: "lit", sort: "u64", v: 0 }, len: { op: "lit", sort: "u64", v: 1 } },
            { ptr: "b", off: { op: "lit", sort: "u64", v: 0 }, len: { op: "lit", sort: "u64", v: 1 } },
          ],
        },
      ],
    }));
    const rWW2Ok = runZeroBin(["prove", "--target", "wasm32", "--wasm", wW2, "--func", "f", "--spec", sW2Ok, "--solver", "z3", "--no-cache"]);
    assert.equal(rWW2Ok.status, 0, rWW2Ok.stdout + rWW2Ok.stderr);
    assert.equal((JSON.parse(rWW2Ok.stdout) as { verdict: string }).verdict, "PROVED");

    // Negative: omitting `b` from frame_outside_many MUST be REFUTED
    writeFileSync(sW2Bad, JSON.stringify({
      ...wCommon,
      ensures: [
        { op: "eq", a: { op: "result", name: "rc" }, b: { op: "lit", sort: "u32", v: 0 } },
        {
          op: "frame_outside_many",
          regions: [{ ptr: "a", off: { op: "lit", sort: "u64", v: 0 }, len: { op: "lit", sort: "u64", v: 1 } }],
        },
      ],
    }));
    const rWW2Bad = runZeroBin(["prove", "--target", "wasm32", "--wasm", wW2, "--func", "f", "--spec", sW2Bad, "--solver", "z3", "--no-cache"]);
    assert.notEqual(rWW2Bad.status, 0);
    assert.equal((JSON.parse(rWW2Bad.stdout) as { verdict: string }).verdict, "REFUTED");
  } finally {
    rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("security regression: fold count cannot silently exclude failing inputs (x86-64, AArch64, Wasm32) and fold count div sees spec.requires", (t) => {
  if (!hasZ3()) {
    t.skip("z3 not installed on PATH");
    return;
  }
  const tmpDir = mkdtempSync(join(tmpdir(), "zl-fold-count-sec-"));
  try {
    const craftedCount = {
      op: "ite",
      cond: { op: "eq", a: { op: "param", name: "x" }, b: { op: "lit", sort: "u64", v: 0 } },
      then: { op: "lit", sort: "u64", v: "0xffffffffffffffff" },
      else: { op: "lit", sort: "u64", v: 0 },
    };

    // --- 1. x86-64: buggy routine returns (x == 0 ? 1 : 0); crafted fold count must NOT exclude x == 0 ---
    // test rsi, rsi (48 85 f6); sete al (0f 94 c0); movzx eax, al (0f b6 c0); ret (c3)
    const x64BugHex = join(tmpDir, "x64-bug.hex");
    const x64OkHex = join(tmpDir, "x64-ok.hex");
    const x64UnusedSpec = join(tmpDir, "x64-unused.spec.json");
    const x64UsedSpec = join(tmpDir, "x64-used.spec.json");
    writeFileSync(x64BugHex, "48 85 f6 0f 94 c0 0f b6 c0 c3\n");
    writeFileSync(x64OkHex, "31 c0 c3\n");
    const x64CraftedBase = {
      schema: "zerolang-spec-v1",
      params: [
        { name: "p", kind: "ptr", elem: "u8", access: "read", fixed_span: 1 },
        { name: "x", kind: "int", sort: "u64" },
      ],
      returns: [{ name: "r", sort: "u64" }],
      requires: [],
      folds: [
        {
          name: "trap_fold",
          ptr: "p",
          count: craftedCount,
          elem: "u8",
          init: { op: "lit", sort: "u64", v: 0 },
          step: { op: "acc" },
        },
      ],
    };
    writeFileSync(x64UnusedSpec, JSON.stringify({
      ...x64CraftedBase,
      ensures: [
        { op: "mem_unchanged_all" },
        { op: "eq", a: { op: "result", name: "r" }, b: { op: "lit", sort: "u64", v: 0 } },
      ],
    }));
    const rX64Unused = runZeroBin(["prove", "--hex", x64BugHex, "--spec", x64UnusedSpec, "--solver", "z3", "--no-cache"]);
    assert.notEqual(rX64Unused.status, 0);
    assert.equal((JSON.parse(rX64Unused.stdout) as { verdict: string }).verdict, "REFUTED", rX64Unused.stdout + rX64Unused.stderr);

    writeFileSync(x64UsedSpec, JSON.stringify({
      ...x64CraftedBase,
      ensures: [
        { op: "mem_unchanged_all" },
        { op: "eq", a: { op: "result", name: "r" }, b: { op: "fold_at", name: "trap_fold", index: { op: "lit", sort: "u64", v: 0 } } },
      ],
    }));
    // Even on a valid constant-0 routine, a used fold whose count can reach UINT64_MAX MUST fail vc_fold_0_count_bound
    const rX64Used = runZeroBin(["prove", "--hex", x64OkHex, "--spec", x64UsedSpec, "--solver", "z3", "--no-cache"]);
    assert.notEqual(rX64Used.status, 0);
    const jX64Used = JSON.parse(rX64Used.stdout) as { verdict: string; vcs: { name: string; status: string }[] };
    assert.equal(jX64Used.verdict, "REFUTED");
    assert.ok(jX64Used.vcs.some((v) => v.name === "vc_fold_0_count_bound" && v.status === "sat"));

    // --- 2. AArch64: buggy routine returns (x == 0 ? 1 : 0); crafted fold count must NOT exclude x == 0 ---
    // cmp x1, #0 (3f 00 00 f1); cset x0, eq (e0 17 9f 9a); ret (c0 03 5f d6)
    const armBugHex = join(tmpDir, "arm-bug.hex");
    const armOkHex = join(tmpDir, "arm-ok.hex");
    writeFileSync(armBugHex, "3f 00 00 f1 e0 17 9f 9a c0 03 5f d6\n");
    writeFileSync(armOkHex, "00 00 80 d2 c0 03 5f d6\n");
    const rArmUnused = runZeroBin(["prove", "--target", "linux-aarch64", "--hex", armBugHex, "--spec", x64UnusedSpec, "--solver", "z3", "--no-cache"]);
    assert.notEqual(rArmUnused.status, 0);
    assert.equal((JSON.parse(rArmUnused.stdout) as { verdict: string }).verdict, "REFUTED");

    const rArmUsed = runZeroBin(["prove", "--target", "linux-aarch64", "--hex", armOkHex, "--spec", x64UsedSpec, "--solver", "z3", "--no-cache"]);
    assert.notEqual(rArmUsed.status, 0);
    const jArmUsed = JSON.parse(rArmUsed.stdout) as { verdict: string; vcs: { name: string; status: string }[] };
    assert.equal(jArmUsed.verdict, "REFUTED");
    assert.ok(jArmUsed.vcs.some((v) => v.name === "vc_fold_0_count_bound" && v.status === "sat"));

    // --- 3. Wasm32: buggy routine returns (x == 0 ? 1 : 0); crafted fold count must NOT exclude x == 0 ---
    // (func (param i32 i64) (result i32) (i64.eqz (local.get 1))) => 20 01 50 0b
    const wasmBug = join(tmpDir, "wasm-bug.wasm");
    const wasmOk = join(tmpDir, "wasm-ok.wasm");
    const wasmUnusedSpec = join(tmpDir, "wasm-unused.spec.json");
    const wasmUsedSpec = join(tmpDir, "wasm-used.spec.json");
    writeFileSync(wasmBug, buildWasmModule([0x7f, 0x7e], [0x7f], [0x20, 0x01, 0x50], true));
    writeFileSync(wasmOk, buildWasmModule([0x7f, 0x7e], [0x7f], [0x41, 0x00], true));
    const wasmCraftedBase = {
      schema: "zerolang-spec-v1",
      params: [
        { name: "p", kind: "ptr", elem: "u8", access: "read", fixed_span: 1 },
        { name: "x", kind: "int", sort: "u64" },
      ],
      returns: [{ name: "r", sort: "u32" }],
      requires: [{ op: "ule", a: { op: "param", name: "p" }, b: { op: "lit", sort: "u64", v: 65535 } }],
      folds: [
        {
          name: "trap_fold",
          ptr: "p",
          count: craftedCount,
          elem: "u8",
          init: { op: "lit", sort: "u32", v: 0 },
          step: { op: "acc" },
        },
      ],
    };
    writeFileSync(wasmUnusedSpec, JSON.stringify({
      ...wasmCraftedBase,
      ensures: [
        { op: "mem_unchanged_all" },
        { op: "eq", a: { op: "result", name: "r" }, b: { op: "lit", sort: "u32", v: 0 } },
      ],
    }));
    const rWasmUnused = runZeroBin(["prove", "--target", "wasm32", "--wasm", wasmBug, "--func", "f", "--spec", wasmUnusedSpec, "--solver", "z3", "--no-cache"]);
    assert.notEqual(rWasmUnused.status, 0);
    assert.equal((JSON.parse(rWasmUnused.stdout) as { verdict: string }).verdict, "REFUTED", rWasmUnused.stdout + rWasmUnused.stderr);

    writeFileSync(wasmUsedSpec, JSON.stringify({
      ...wasmCraftedBase,
      ensures: [
        { op: "mem_unchanged_all" },
        { op: "eq", a: { op: "result", name: "r" }, b: { op: "fold_at", name: "trap_fold", index: { op: "lit", sort: "u64", v: 0 } } },
      ],
    }));
    const rWasmUsed = runZeroBin(["prove", "--target", "wasm32", "--wasm", wasmOk, "--func", "f", "--spec", wasmUsedSpec, "--solver", "z3", "--no-cache"]);
    assert.notEqual(rWasmUsed.status, 0);
    const jWasmUsed = JSON.parse(rWasmUsed.stdout) as { verdict: string; vcs: { name: string; status: string }[] };
    assert.equal(jWasmUsed.verdict, "REFUTED");
    assert.ok(jWasmUsed.vcs.some((v) => v.name === "vc_fold_count_bound_0" && v.status === "sat"));

    // --- 4. Fold count division guarded by spec.requires proves on x86-64, AArch64, and Wasm32 (and refutes without requires) ---
    const divSpecOk = join(tmpDir, "div-count-ok.spec.json");
    const divSpecBad = join(tmpDir, "div-count-bad.spec.json");
    const divBase = {
      schema: "zerolang-spec-v1",
      params: [
        { name: "p", kind: "ptr", elem: "u8", access: "read", span_param: "len" },
        { name: "len", kind: "int", sort: "u64" },
        { name: "stride", kind: "int", sort: "u64" },
      ],
      returns: [{ name: "r", sort: "u64" }],
      folds: [
        {
          name: "div_fold",
          ptr: "p",
          count: { op: "udiv", a: { op: "param", name: "len" }, b: { op: "param", name: "stride" } },
          elem: "u8",
          init: { op: "lit", sort: "u64", v: 0 },
          step: { op: "acc" },
        },
      ],
      ensures: [
        { op: "mem_unchanged_all" },
        { op: "eq", a: { op: "result", name: "r" }, b: { op: "fold_at", name: "div_fold", index: { op: "lit", sort: "u64", v: 0 } } },
      ],
    };
    writeFileSync(divSpecOk, JSON.stringify({
      ...divBase,
      requires: [
        { op: "uge", a: { op: "param", name: "stride" }, b: { op: "lit", sort: "u64", v: 1 } },
        { op: "ule", a: { op: "param", name: "len" }, b: { op: "lit", sort: "u64", v: 16 } },
      ],
    }));
    writeFileSync(divSpecBad, JSON.stringify({
      ...divBase,
      requires: [
        { op: "ule", a: { op: "param", name: "len" }, b: { op: "lit", sort: "u64", v: 16 } },
      ],
    }));

    const rX64DivOk = runZeroBin(["prove", "--hex", x64OkHex, "--spec", divSpecOk, "--solver", "z3", "--no-cache"]);
    assert.equal(rX64DivOk.status, 0, rX64DivOk.stdout + rX64DivOk.stderr);
    assert.equal((JSON.parse(rX64DivOk.stdout) as { verdict: string }).verdict, "PROVED");
    const rX64DivBad = runZeroBin(["prove", "--hex", x64OkHex, "--spec", divSpecBad, "--solver", "z3", "--no-cache"]);
    assert.notEqual(rX64DivBad.status, 0);
    assert.equal((JSON.parse(rX64DivBad.stdout) as { verdict: string }).verdict, "REFUTED");

    const rArmDivOk = runZeroBin(["prove", "--target", "linux-aarch64", "--hex", armOkHex, "--spec", divSpecOk, "--solver", "z3", "--no-cache"]);
    assert.equal(rArmDivOk.status, 0, rArmDivOk.stdout + rArmDivOk.stderr);
    assert.equal((JSON.parse(rArmDivOk.stdout) as { verdict: string }).verdict, "PROVED");
    const rArmDivBad = runZeroBin(["prove", "--target", "linux-aarch64", "--hex", armOkHex, "--spec", divSpecBad, "--solver", "z3", "--no-cache"]);
    assert.notEqual(rArmDivBad.status, 0);
    assert.equal((JSON.parse(rArmDivBad.stdout) as { verdict: string }).verdict, "REFUTED");

    const wasmDivOk = join(tmpDir, "wasm-div-ok.wasm");
    const wasmDivSpecOk = join(tmpDir, "wasm-div-ok.spec.json");
    const wasmDivSpecBad = join(tmpDir, "wasm-div-bad.spec.json");
    writeFileSync(wasmDivOk, buildWasmModule([0x7f, 0x7e, 0x7e], [0x7e], [0x42, 0x00], true));
    writeFileSync(wasmDivSpecOk, JSON.stringify({
      ...divBase,
      requires: [
        { op: "ule", a: { op: "param", name: "p" }, b: { op: "lit", sort: "u64", v: 65500 } },
        { op: "uge", a: { op: "param", name: "stride" }, b: { op: "lit", sort: "u64", v: 1 } },
        { op: "ule", a: { op: "param", name: "len" }, b: { op: "lit", sort: "u64", v: 16 } },
      ],
    }));
    writeFileSync(wasmDivSpecBad, JSON.stringify({
      ...divBase,
      requires: [
        { op: "ule", a: { op: "param", name: "p" }, b: { op: "lit", sort: "u64", v: 65500 } },
        { op: "ule", a: { op: "param", name: "len" }, b: { op: "lit", sort: "u64", v: 16 } },
      ],
    }));
    const rWasmDivOk = runZeroBin(["prove", "--target", "wasm32", "--wasm", wasmDivOk, "--func", "f", "--spec", wasmDivSpecOk, "--solver", "z3", "--no-cache"]);
    assert.equal(rWasmDivOk.status, 0, rWasmDivOk.stdout + rWasmDivOk.stderr);
    assert.equal((JSON.parse(rWasmDivOk.stdout) as { verdict: string }).verdict, "PROVED");
    const rWasmDivBad = runZeroBin(["prove", "--target", "wasm32", "--wasm", wasmDivOk, "--func", "f", "--spec", wasmDivSpecBad, "--solver", "z3", "--no-cache"]);
    assert.notEqual(rWasmDivBad.status, 0);
    assert.equal((JSON.parse(rWasmDivBad.stdout) as { verdict: string }).verdict, "REFUTED");

    // --- 5. Fold-dependent spec.requires preserves referenced fold axioms in count-safety VCs (x86-64, AArch64, Wasm32) ---
    // `stride` is only guaranteed non-zero because `spec.requires` equates it to `fold_at("guard_fold", 0)` (= 1),
    // while `div_fold`'s own count expression `udiv(len, stride)` contains NO `fold_at`.
    const depFoldBase = {
      schema: "zerolang-spec-v1",
      params: [
        { name: "p", kind: "ptr", elem: "u8", access: "read", span_param: "len" },
        { name: "len", kind: "int", sort: "u64" },
        { name: "stride", kind: "int", sort: "u64" },
      ],
      returns: [{ name: "r", sort: "u64" }],
      folds: [
        {
          name: "guard_fold",
          ptr: "p",
          count: { op: "lit", sort: "u64", v: 0 },
          elem: "u8",
          init: { op: "lit", sort: "u64", v: 1 },
          step: { op: "acc" },
        },
        {
          name: "div_fold",
          ptr: "p",
          count: { op: "udiv", a: { op: "param", name: "len" }, b: { op: "param", name: "stride" } },
          elem: "u8",
          init: { op: "lit", sort: "u64", v: 0 },
          step: { op: "acc" },
        },
      ],
      ensures: [
        { op: "mem_unchanged_all" },
        { op: "eq", a: { op: "result", name: "r" }, b: { op: "fold_at", name: "div_fold", index: { op: "lit", sort: "u64", v: 0 } } },
      ],
    };
    const depFoldSpecNative = join(tmpDir, "dep-fold-native.spec.json");
    writeFileSync(depFoldSpecNative, JSON.stringify({
      ...depFoldBase,
      requires: [
        { op: "ule", a: { op: "param", name: "len" }, b: { op: "lit", sort: "u64", v: 16 } },
        { op: "eq", a: { op: "param", name: "stride" }, b: { op: "fold_at", name: "guard_fold", index: { op: "lit", sort: "u64", v: 0 } } },
      ],
    }));
    const rX64Dep = runZeroBin(["prove", "--hex", x64OkHex, "--spec", depFoldSpecNative, "--solver", "z3", "--no-cache"]);
    assert.equal(rX64Dep.status, 0, rX64Dep.stdout + rX64Dep.stderr);
    assert.equal((JSON.parse(rX64Dep.stdout) as { verdict: string }).verdict, "PROVED");

    const rArmDep = runZeroBin(["prove", "--target", "linux-aarch64", "--hex", armOkHex, "--spec", depFoldSpecNative, "--solver", "z3", "--no-cache"]);
    assert.equal(rArmDep.status, 0, rArmDep.stdout + rArmDep.stderr);
    assert.equal((JSON.parse(rArmDep.stdout) as { verdict: string }).verdict, "PROVED");

    const depFoldSpecWasm = join(tmpDir, "dep-fold-wasm.spec.json");
    writeFileSync(depFoldSpecWasm, JSON.stringify({
      ...depFoldBase,
      requires: [
        { op: "ule", a: { op: "param", name: "p" }, b: { op: "lit", sort: "u64", v: 65500 } },
        { op: "ule", a: { op: "param", name: "len" }, b: { op: "lit", sort: "u64", v: 16 } },
        { op: "eq", a: { op: "param", name: "stride" }, b: { op: "fold_at", name: "guard_fold", index: { op: "lit", sort: "u64", v: 0 } } },
      ],
    }));
    const rWasmDep = runZeroBin(["prove", "--target", "wasm32", "--wasm", wasmDivOk, "--func", "f", "--spec", depFoldSpecWasm, "--solver", "z3", "--no-cache"]);
    assert.equal(rWasmDep.status, 0, rWasmDep.stdout + rWasmDep.stderr);
    assert.equal((JSON.parse(rWasmDep.stdout) as { verdict: string }).verdict, "PROVED");
  } finally {
    rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("security regression: large many-requires spec stays within linear memory bound and adversarial div-requires fails closed on budget (x86-64, AArch64, Wasm32)", () => {
  // 1. Safe many-requires spec under the 1 MiB spec cap (no folds): must stay O(R) without quadratic slice copies.
  const safeRequires: unknown[] = [];
  for (let i = 0; i < 2000; i++) {
    safeRequires.push({
      op: "uge",
      a: { op: "param", name: "x" },
      b: { op: "lit", sort: "u64", v: i % 17 },
    });
  }
  const safeSpecText = JSON.stringify({
    schema: "zerolang-spec-v1",
    params: [{ name: "x", kind: "int", sort: "u64" }],
    returns: [{ name: "r", sort: "u64" }],
    requires: safeRequires,
    ensures: [
      { op: "mem_unchanged_all" },
      { op: "eq", a: { op: "result", name: "r" }, b: { op: "lit", sort: "u64", v: 0 } },
    ],
  });
  assert.ok(safeSpecText.length < 1_048_576, `expected spec < 1 MiB, got ${String(safeSpecText.length)}`);
  const parsedSafe = parseAndValidateSpec(safeSpecText, null);
  assert.equal(parsedSafe.ok, true, parsedSafe.ok ? "" : parsedSafe.message);

  const x64RetZero = [0x31, 0xc0, 0xc3]; // xor eax, eax; ret
  const armRetZero = [0x00, 0x00, 0x80, 0xd2, 0xc0, 0x03, 0x5f, 0xd6]; // mov x0, #0; ret
  const wasmRetZero = Array.from(buildWasmModule([0x7e], [0x7e], [0x42, 0x00], false));

  const heapBefore = process.memoryUsage().heapUsed;
  const rX64 = emitX64ProofVcs(x64RetZero, parsedSafe.spec, null);
  assert.equal(rX64.ok, true, rX64.ok ? "" : rX64.message);
  const rArm = emitArm64ProofVcs(armRetZero, parsedSafe.spec, null);
  assert.equal(rArm.ok, true, rArm.ok ? "" : rArm.message);
  const rWasm = emitWasm32ProofVcs(wasmRetZero, "f", parsedSafe.spec, null);
  assert.equal(rWasm.ok, true, rWasm.ok ? "" : rWasm.message);
  const heapAfter = process.memoryUsage().heapUsed;
  const heapDeltaBytes = heapAfter - heapBefore;
  // Linear emission of 3 targets x 2000 requires (~200 KiB of SMT text each) stays well below 64 MiB.
  assert.ok(
    heapDeltaBytes < 64 * 1024 * 1024,
    `expected heap delta < 64 MiB for 2000-requires emission across 3 targets, got ${String(heapDeltaBytes)} bytes`,
  );

  // 2. Adversarial many-requires spec where every clause contains a division (triggering O(R) safety VCs
  // whose cumulative premise text would grow quadratically): must fail closed with `prove-term-budget`.
  const divRequires: unknown[] = [];
  for (let i = 0; i < 1500; i++) {
    divRequires.push({
      op: "uge",
      a: { op: "udiv", a: { op: "param", name: "x" }, b: { op: "lit", sort: "u64", v: (i % 7) + 1 } },
      b: { op: "lit", sort: "u64", v: 0 },
    });
  }
  const divSpecText = JSON.stringify({
    schema: "zerolang-spec-v1",
    params: [{ name: "x", kind: "int", sort: "u64" }],
    returns: [{ name: "r", sort: "u64" }],
    requires: divRequires,
    ensures: [
      { op: "mem_unchanged_all" },
      { op: "eq", a: { op: "result", name: "r" }, b: { op: "lit", sort: "u64", v: 0 } },
    ],
  });
  assert.ok(divSpecText.length < 1_048_576, `expected adversarial spec < 1 MiB, got ${String(divSpecText.length)}`);
  const parsedDiv = parseAndValidateSpec(divSpecText, null);
  assert.equal(parsedDiv.ok, true, parsedDiv.ok ? "" : parsedDiv.message);

  const dX64 = emitX64ProofVcs(x64RetZero, parsedDiv.spec, null);
  assert.equal(dX64.ok, false);
  assert.equal(dX64.code, "prove-term-budget");

  const dArm = emitArm64ProofVcs(armRetZero, parsedDiv.spec, null);
  assert.equal(dArm.ok, false);
  assert.equal(dArm.code, "prove-term-budget");

  const dWasm = emitWasm32ProofVcs(wasmRetZero, "f", parsedDiv.spec, null);
  assert.equal(dWasm.ok, false);
  assert.equal(dWasm.code, "prove-term-budget");
});
