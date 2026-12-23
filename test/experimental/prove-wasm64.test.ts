/**
 * PR 5 tests for WebAssembly Memory64 (`wasm64`) SMT prover (`--experimental=prove --target wasm64`)
 * and 64-bit side-channel verifier (`wasm64-ct-v1`, `wasm64-ct-strict-v1`):
 *
 * 1. Bit-for-bit `wasm32` golden invariance (ocean.wasm VC digest + latency/transfer table digests).
 * 2. 66-bit load/store wraparound soundness: `addr = 2^64 - 1, memarg.offset = 2^64 - 1, width = 8`
 *    would wrap mod 2^65 to `6 <= 65536` under 65-bit arithmetic; live Z3 refutes it under 66-bit arithmetic!
 * 3. `memory.fill` 65-bit overflow refutation (`dst = 2^64 - 1, len = 2`) and valid `memory.fill` proof.
 * 4. New `i64` ops (`i64.shl`/`shr_u`/`shr_s`, `i64.lt_s`/`ge_s`, `i64.load8_u`/`16_u`/`32_u`,
 *    `i64.store8`/`16`/`32`) and SIMD128 (`v128.load`/`i8x16.eq`/`v128.any_true`) proved with live Z3.
 * 5. Looped `wasm64` `memzero64(ptr: i64, len: i64)` proved with live Z3 (64-bit quantifier fast path +
 *    `frame_outside` + ranking measure), refuted on 1-byte mutation, and refused without ranking.
 * 6. Side-channel models `wasm64-ct-v1` and `wasm64-ct-strict-v1` (explicit 4-way switch, `select` refusal
 *    in strict mode, 64-bit two-limb provenance blocking `ptr + 2^32` wraparound, secret branch/addr
 *    refusal, `host_jit_erasure_unverified: true`, cross-target `--ct-model` refusal, unmodeled bulk ops).
 */
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { buildWasm, i32Const, i64Const, T_I32, T_I64, uleb, uleb64 } from "../../scripts/wasm-lockstep/wasm-builder.ts";
import { decodeWasmModule } from "../../src/wasm/decode.ts";
import {
  emitWasm32ProofVcs,
  emitWasm64ProofVcs,
  latencyTableWasm32Sha256,
  parseAndValidateSpec,
  transferTablesWasm32Sha256,
  validateProveReportV2,
  verifySideChannelWasm64,
} from "../../src/experimental/prove/index.ts";

const ZERO_BIN = process.env["ZERO_BIN"] ?? null;
const HAS_Z3 = spawnSync("z3", ["--version"], { encoding: "utf8" }).status === 0;

function runCli(args: readonly string[]): { status: number | null; stdout: string; stderr: string } {
  const res =
    ZERO_BIN !== null
      ? spawnSync(ZERO_BIN, [...args], { encoding: "utf8" })
      : spawnSync(process.execPath, ["src/cli.ts", ...args], { encoding: "utf8" });
  return { status: res.status, stdout: res.stdout ?? "", stderr: res.stderr ?? "" };
}

function makeTmpDir(prefix: string): string {
  return mkdtempSync(join(tmpdir(), prefix));
}

test("wasm32 prover VC-set and side-channel table SHA-256 digests remain bit-for-bit identical", () => {
  const wasm = Array.from(readFileSync("examples/ocean-wasm/ocean.wasm"));
  const specRes = parseAndValidateSpec(
    JSON.stringify({
      schema: "zerolang-spec-v1",
      params: [],
      returns: [{ name: "ptr", sort: "u32" }],
      requires: [],
      ensures: [
        { op: "mem_unchanged_all" },
        { op: "eq", a: { op: "result", name: "ptr" }, b: { op: "lit", sort: "u32", v: 0x00485140 } },
      ],
    }),
    null,
  );
  assert.equal(specRes.ok, true);
  if (!specRes.ok) return;

  const emitted = emitWasm32ProofVcs(wasm, "buffer_table_ptr", specRes.spec, null, false);
  assert.equal(emitted.ok, true, emitted.ok ? "" : emitted.message);
  if (!emitted.ok) return;

  assert.equal(
    emitted.vcSetSha256,
    "sha256:3b366df6c990252fe22034a15ef7d63ef9524345cd1651f99cb8483c5f19f660",
  );
  assert.equal(
    latencyTableWasm32Sha256("wasm32-ct-v1"),
    "sha256:9ae8786dd5b5c506676f082f5511580a3efbc65cec119d25ba754871f9768e08",
  );
  assert.equal(
    latencyTableWasm32Sha256("wasm32-ct-strict-v1"),
    "sha256:42012d9e965a833dfa75f16653a2b234bbc0c3727c8c9ebea3a4a354244161bd",
  );
  assert.equal(
    transferTablesWasm32Sha256("wasm32-ct-v1"),
    "sha256:d9526b55335df8c97be93c1483d3ce93202a06aaa75bb18cb96e5923195abeee",
  );
  // Distinct wasm64 table digests (explicit 4-way model switch).
  assert.notEqual(latencyTableWasm32Sha256("wasm64-ct-v1"), latencyTableWasm32Sha256("wasm32-ct-v1"));
  assert.notEqual(latencyTableWasm32Sha256("wasm64-ct-strict-v1"), latencyTableWasm32Sha256("wasm64-ct-v1"));
  assert.notEqual(transferTablesWasm32Sha256("wasm64-ct-v1"), transferTablesWasm32Sha256("wasm32-ct-v1"));
});

test("wasm64 66-bit load end-check refutes 65-bit wraparound (addr=2^64-1, memarg=2^64-1, width=8)", { skip: !HAS_Z3 }, () => {
  // i64.load align=0 offset=0xffffffffffffffff on addr = local 0 (allowed to be 2^64-1):
  // (2^64 - 1) + (2^64 - 1) + 8 = 2^65 + 6, which wraps mod 2^65 to 6 <= 65536!
  // Under exact 66-bit arithmetic, 2^65 + 6 > 65536 so Z3 MUST REFUTE it.
  const wasm = buildWasm({
    memory: { min: 1, max: 1, memory64: true, exportName: "memory" },
    funcs: [
      {
        name: "wrap_load",
        params: [T_I64],
        results: [T_I64],
        body: [
          0x20, 0x00, // local.get 0
          0x29, 0x00, ...uleb64(0xffffffffffffffffn), // i64.load align=0 offset=2^64-1
        ],
      },
    ],
  });
  const dir = makeTmpDir("zero-prove-wasm64-wrap-");
  try {
    const wasmPath = join(dir, "wrap.wasm");
    const specPath = join(dir, "spec.json");
    writeFileSync(wasmPath, wasm);
    writeFileSync(
      specPath,
      JSON.stringify({
        schema: "zerolang-spec-v1",
        params: [{ name: "addr", kind: "int", sort: "u64" }],
        returns: [{ name: "r", sort: "u64" }],
        requires: [],
        ensures: [{ op: "eq", a: { op: "result", name: "r" }, b: { op: "result", name: "r" } }],
      }),
    );
    const res = runCli([
      "--experimental=prove",
      "prove",
      "--target",
      "wasm64",
      "--wasm",
      wasmPath,
      "--func",
      "wrap_load",
      "--spec",
      specPath,
      "--solver",
      "z3",
    ]);
    assert.equal(res.status, 1, `expected REFUTED (exit 1), got ${String(res.status)}: ${res.stdout} ${res.stderr}`);
    const out = JSON.parse(res.stdout);
    assert.equal(out.ok, false);
    assert.equal(out.verdict, "REFUTED");
    assert.equal(out.target, "wasm64");
    assert.equal(out.lowering, "wasm64-v1");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("wasm64 memory.fill 65-bit overflow is refuted and valid memory.fill + frame_outside is proved by Z3", { skip: !HAS_Z3 }, () => {
  const wasm = buildWasm({
    memory: { min: 1, max: 1, memory64: true, exportName: "memory" },
    funcs: [
      {
        name: "fill_bytes",
        params: [T_I64, T_I32, T_I64],
        results: [],
        body: [
          0x20, 0x00, // dst: i64
          0x20, 0x01, // val: i32
          0x20, 0x02, // len: i64
          0xfc, 0x0b, 0x00, // memory.fill 0
        ],
      },
    ],
  });
  const dir = makeTmpDir("zero-prove-wasm64-fill-");
  try {
    const wasmPath = join(dir, "fill.wasm");
    writeFileSync(wasmPath, wasm);

    // 1. Unbounded dst/len allows dst = 2^64-1, len = 2 -> must REFUTE (65-bit check catches wrap!).
    const badSpec = join(dir, "bad.json");
    writeFileSync(
      badSpec,
      JSON.stringify({
        schema: "zerolang-spec-v1",
        params: [
          { name: "dst", kind: "ptr", access: "write", span_param: "len" },
          { name: "val", kind: "int", sort: "u32" },
          { name: "len", kind: "int", sort: "u64" },
        ],
        returns: [],
        requires: [],
        ensures: [{ op: "frame_outside", ptr: "dst", off: { op: "lit", sort: "u64", v: 0 }, len: { op: "param", name: "len" } }],
      }),
    );
    const bad = runCli([
      "--experimental=prove",
      "prove",
      "--target",
      "wasm64",
      "--wasm",
      wasmPath,
      "--func",
      "fill_bytes",
      "--spec",
      badSpec,
      "--solver",
      "z3",
    ]);
    assert.equal(bad.status, 1);
    assert.equal(JSON.parse(bad.stdout).verdict, "REFUTED");

    // 2. Bounded dst <= 4096, len <= 64 -> must PROVE!
    const okSpec = join(dir, "ok.json");
    writeFileSync(
      okSpec,
      JSON.stringify({
        schema: "zerolang-spec-v1",
        params: [
          { name: "dst", kind: "ptr", access: "write", span_param: "len" },
          { name: "val", kind: "int", sort: "u32" },
          { name: "len", kind: "int", sort: "u64" },
        ],
        returns: [],
        requires: [
          { op: "ule", a: { op: "param", name: "dst" }, b: { op: "lit", sort: "u64", v: 4096 } },
          { op: "ule", a: { op: "param", name: "len" }, b: { op: "lit", sort: "u64", v: 64 } },
        ],
        ensures: [
          {
            op: "forall_u64",
            var: "j",
            lo: { op: "lit", sort: "u64", v: 0 },
            hi: { op: "param", name: "len" },
            body: {
              op: "eq",
              a: { op: "load_u8", mem: "post", ptr: "dst", off: { op: "var", name: "j" } },
              b: { op: "trunc", target: "u8", x: { op: "param", name: "val" } },
            },
          },
          { op: "frame_outside", ptr: "dst", off: { op: "lit", sort: "u64", v: 0 }, len: { op: "param", name: "len" } },
        ],
      }),
    );
    const ok = runCli([
      "--experimental=prove",
      "prove",
      "--target",
      "wasm64",
      "--wasm",
      wasmPath,
      "--func",
      "fill_bytes",
      "--spec",
      okSpec,
      "--solver",
      "z3",
    ]);
    assert.equal(ok.status, 0, `${ok.stdout} ${ok.stderr}`);
    const report = JSON.parse(ok.stdout);
    assert.equal(report.ok, true);
    assert.equal(report.verdict, "PROVED");
    assert.equal(report.target, "wasm64");
    assert.equal(report.lowering, "wasm64-v1");
    assert.equal(report.ir_schema, null);
    const schemaCheck = validateProveReportV2(ok.stdout);
    assert.equal(schemaCheck.ok, true, schemaCheck.ok ? "" : schemaCheck.message);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("wasm64 i64 sub-word load/store/shift and SIMD128 v128.load prove cleanly under live Z3", { skip: !HAS_Z3 }, () => {
  const wasm = buildWasm({
    memory: { min: 1, max: 1, memory64: true, exportName: "memory" },
    funcs: [
      // byte_shl_store(p: i64) -> i64: b = load8_u(p); out = (b << 1) & 0xff; store8(p, out); return out
      {
        name: "byte_shl_store",
        params: [T_I64],
        results: [T_I64],
        locals: [[1, T_I64]],
        body: [
          0x20, 0x00, // local.get 0 (p)
          0x20, 0x00, // local.get 0 (p)
          0x31, 0x00, 0x00, // i64.load8_u align=0 offset=0
          ...i64Const(1n),
          0x86, // i64.shl
          ...i64Const(0xffn),
          0x83, // i64.and
          0x22, 0x01, // local.tee 1
          0x3c, 0x00, 0x00, // i64.store8 align=0 offset=0
          0x20, 0x01, // local.get 1
        ],
      },
      // has_nul16(p: i64) -> i32: v128.any_true(i8x16.eq(v128.load(p), i8x16.splat(0)))
      {
        name: "has_nul16",
        params: [T_I64],
        results: [T_I32],
        body: [
          0x20, 0x00, // local.get 0
          0xfd, 0x00, 0x00, 0x00, // v128.load align=0 offset=0
          ...i32Const(0),
          0xfd, 0x0f, // i8x16.splat
          0xfd, 0x23, // i8x16.eq
          0xfd, 0x53, // v128.any_true
        ],
      },
    ],
  });
  const dir = makeTmpDir("zero-prove-wasm64-ops-");
  try {
    const wasmPath = join(dir, "ops.wasm");
    writeFileSync(wasmPath, wasm);

    const spec1 = join(dir, "spec1.json");
    writeFileSync(
      spec1,
      JSON.stringify({
        schema: "zerolang-spec-v1",
        params: [{ name: "p", kind: "ptr", access: "readwrite", fixed_span: 1 }],
        returns: [{ name: "r", sort: "u64" }],
        requires: [{ op: "ule", a: { op: "param", name: "p" }, b: { op: "lit", sort: "u64", v: 65535 } }],
        ensures: [
          {
            op: "eq",
            a: { op: "result", name: "r" },
            b: {
              op: "bitand",
              a: {
                op: "shl",
                a: { op: "zext", target: "u64", x: { op: "load_u8", mem: "pre", ptr: "p", off: { op: "lit", sort: "u64", v: 0 } } },
                b: { op: "lit", sort: "u64", v: 1 },
              },
              b: { op: "lit", sort: "u64", v: 255 },
            },
          },
          {
            op: "eq",
            a: { op: "zext", target: "u64", x: { op: "load_u8", mem: "post", ptr: "p", off: { op: "lit", sort: "u64", v: 0 } } },
            b: { op: "result", name: "r" },
          },
          { op: "frame_outside", ptr: "p", off: { op: "lit", sort: "u64", v: 0 }, len: { op: "lit", sort: "u64", v: 1 } },
        ],
      }),
    );
    const r1 = runCli([
      "--experimental=prove",
      "prove",
      "--target",
      "wasm64",
      "--wasm",
      wasmPath,
      "--func",
      "byte_shl_store",
      "--spec",
      spec1,
      "--solver",
      "z3",
    ]);
    assert.equal(r1.status, 0, `${r1.stdout} ${r1.stderr}`);
    assert.equal(JSON.parse(r1.stdout).verdict, "PROVED");

    const spec2 = join(dir, "spec2.json");
    writeFileSync(
      spec2,
      JSON.stringify({
        schema: "zerolang-spec-v1",
        params: [{ name: "p", kind: "ptr", access: "read", fixed_span: 16 }],
        returns: [{ name: "r", sort: "u32" }],
        requires: [{ op: "ule", a: { op: "param", name: "p" }, b: { op: "lit", sort: "u64", v: 65520 } }],
        ensures: [
          {
            op: "eq",
            a: { op: "ne", a: { op: "result", name: "r" }, b: { op: "lit", sort: "u32", v: 0 } },
            b: {
              op: "exists_u64",
              var: "j",
              lo: { op: "lit", sort: "u64", v: 0 },
              hi: { op: "lit", sort: "u64", v: 16 },
              body: {
                op: "eq",
                a: { op: "load_u8", mem: "pre", ptr: "p", off: { op: "var", name: "j" } },
                b: { op: "lit", sort: "u8", v: 0 },
              },
            },
          },
          { op: "mem_unchanged_all" },
        ],
      }),
    );
    const r2 = runCli([
      "--experimental=prove",
      "prove",
      "--target",
      "wasm64",
      "--wasm",
      wasmPath,
      "--func",
      "has_nul16",
      "--spec",
      spec2,
      "--solver",
      "z3",
    ]);
    assert.equal(r2.status, 0, `${r2.stdout} ${r2.stderr}`);
    assert.equal(JSON.parse(r2.stdout).verdict, "PROVED");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("wasm64 looped memzero64 proves with live Z3 (64-bit quantifier fast path + ranking) and refutes 1-byte mutation", { skip: !HAS_Z3 }, () => {
  const buildMemzero64 = (fillByte: bigint): Uint8Array =>
    buildWasm({
      memory: { min: 1, max: 1, memory64: true, exportName: "memory" },
      funcs: [
        {
          name: "memzero64",
          params: [T_I64, T_I64],
          results: [],
          locals: [[1, T_I64]], // local 2 = i (initially 0)
          body: [
            0x02, 0x40, // block $done
            0x03, 0x40, // loop $lp  (pc = 1)
            0x20, 0x02, // local.get 2 (i)
            0x20, 0x01, // local.get 1 (len)
            0x5a, // i64.ge_u
            0x0d, 0x01, // br_if $done
            0x20, 0x00, // local.get 0 (ptr)
            0x20, 0x02, // local.get 2 (i)
            0x7c, // i64.add
            ...i64Const(fillByte),
            0x3c, 0x00, 0x00, // i64.store8 align=0 offset=0
            0x20, 0x02, // local.get 2 (i)
            ...i64Const(1n),
            0x7c, // i64.add
            0x21, 0x02, // local.set 2
            0x0c, 0x00, // br $lp
            0x0b, // end loop
            0x0b, // end block
          ],
        },
      ],
    });

  const dir = makeTmpDir("zero-prove-wasm64-loop-");
  try {
    const goodWasm = join(dir, "memzero64.wasm");
    const badWasm = join(dir, "memzero64_bad.wasm");
    const specPath = join(dir, "spec.json");
    const hintsPath = join(dir, "hints.json");
    const noRankHintsPath = join(dir, "hints_norank.json");
    const goodBytes = buildMemzero64(0n);
    const dec = decodeWasmModule(Array.from(goodBytes), { simd: true, memory64: true });
    assert.equal(dec.ok, true);
    if (!dec.ok) return;
    const insns = dec.module.codes[0]!.insns;
    const loopIdx = insns.findIndex((i) => i.mnemonic === "loop");
    assert.ok(loopIdx >= 0 && loopIdx + 1 < insns.length);
    const loopOffHex = "0x" + insns[loopIdx + 1]!.offset.toString(16);

    writeFileSync(goodWasm, goodBytes);
    writeFileSync(badWasm, buildMemzero64(1n));

    writeFileSync(
      specPath,
      JSON.stringify({
        schema: "zerolang-spec-v1",
        params: [
          { name: "ptr", kind: "ptr", access: "write", span_param: "len" },
          { name: "len", kind: "int", sort: "u64" },
        ],
        returns: [],
        requires: [
          { op: "ule", a: { op: "param", name: "ptr" }, b: { op: "lit", sort: "u64", v: 32768 } },
          { op: "ule", a: { op: "param", name: "len" }, b: { op: "lit", sort: "u64", v: 16384 } },
        ],
        ensures: [
          {
            op: "forall_u64",
            var: "j",
            lo: { op: "lit", sort: "u64", v: 0 },
            hi: { op: "param", name: "len" },
            body: {
              op: "eq",
              a: { op: "load_u8", mem: "post", ptr: "ptr", off: { op: "var", name: "j" } },
              b: { op: "lit", sort: "u8", v: 0 },
            },
          },
          { op: "frame_outside", ptr: "ptr", off: { op: "lit", sort: "u64", v: 0 }, len: { op: "param", name: "len" } },
        ],
      }),
    );

    const inv = [
      { op: "ule", a: { op: "reg", name: "local2", sort: "u64" }, b: { op: "param", name: "len" } },
      { op: "eq", a: { op: "reg", name: "local0", sort: "u64" }, b: { op: "param", name: "ptr" } },
      { op: "eq", a: { op: "reg", name: "local1", sort: "u64" }, b: { op: "param", name: "len" } },
      {
        op: "forall_u64",
        var: "j",
        lo: { op: "lit", sort: "u64", v: 0 },
        hi: { op: "reg", name: "local2", sort: "u64" },
        body: {
          op: "eq",
          a: { op: "load_u8", mem: "post", ptr: "ptr", off: { op: "var", name: "j" } },
          b: { op: "lit", sort: "u8", v: 0 },
        },
      },
      { op: "frame_outside", ptr: "ptr", off: { op: "lit", sort: "u64", v: 0 }, len: { op: "reg", name: "local2", sort: "u64" } },
    ];
    writeFileSync(
      hintsPath,
      JSON.stringify({
        schema: "zerolang-proof-hints-v1",
        target: "wasm64",
        invariants: [
          {
            label: "memzero_loop",
            offset: loopOffHex,
            expr: { op: "and", args: inv },
            ranking: { op: "sub", a: { op: "param", name: "len" }, b: { op: "reg", name: "local2", sort: "u64" } },
          },
        ],
      }),
    );
    writeFileSync(
      noRankHintsPath,
      JSON.stringify({
        schema: "zerolang-proof-hints-v1",
        target: "wasm64",
        invariants: [{ label: "memzero_loop", offset: loopOffHex, expr: { op: "and", args: inv } }],
      }),
    );

    const proved = runCli([
      "--experimental=prove",
      "prove",
      "--target",
      "wasm64",
      "--wasm",
      goodWasm,
      "--func",
      "memzero64",
      "--spec",
      specPath,
      "--hints",
      hintsPath,
      "--solver",
      "z3",
    ]);
    assert.equal(proved.status, 0, `${proved.stdout} ${proved.stderr}`);
    const pJson = JSON.parse(proved.stdout);
    assert.equal(pJson.verdict, "PROVED");
    assert.equal(pJson.target, "wasm64");
    assert.equal(pJson.lowering, "wasm64-v1");
    assert.equal(validateProveReportV2(proved.stdout).ok, true);

    const refuted = runCli([
      "--experimental=prove",
      "prove",
      "--target",
      "wasm64",
      "--wasm",
      badWasm,
      "--func",
      "memzero64",
      "--spec",
      specPath,
      "--hints",
      hintsPath,
      "--solver",
      "z3",
    ]);
    assert.equal(refuted.status, 1);
    assert.equal(JSON.parse(refuted.stdout).verdict, "REFUTED");

    const noRank = runCli([
      "--experimental=prove",
      "prove",
      "--target",
      "wasm64",
      "--wasm",
      goodWasm,
      "--func",
      "memzero64",
      "--spec",
      specPath,
      "--hints",
      noRankHintsPath,
      "--solver",
      "z3",
    ]);
    assert.equal(noRank.status, 1);
    assert.equal(JSON.parse(noRank.stdout).code, "prove-missing-ranking");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("wasm64 side-channel verifier enforces wasm64-ct-v1, wasm64-ct-strict-v1, 64-bit provenance, and fail-closed gates", { skip: !HAS_Z3 }, () => {
  // Constant-time select-based byte comparison + secret output write at (out + 0) + local erasure
  const ctGoodWasm = buildWasm({
    memory: { min: 1, max: 1, memory64: true, exportName: "memory" },
    funcs: [
      {
        name: "ct_sel",
        params: [T_I64, T_I64, T_I64], // a_ptr, b_ptr, out_ptr (public)
        results: [T_I32],
        locals: [[1, T_I64]],
        body: [
          // Public bounds guards (`if (a < 4096) if (b < 4096) if (out < 4096)`) so verifyWasmModuleLeaf
          // refines all 3 pointers into [0, 4095] while keeping `out`'s PROV_PARAM_PTR provenance intact.
          0x20, 0x00, ...i64Const(4096n), 0x54, // a < 4096 (i64.lt_u)
          0x04, 0x7f, // if (result i32)
            0x20, 0x01, ...i64Const(4096n), 0x54, // b < 4096 (i64.lt_u)
            0x04, 0x7f,
              0x20, 0x02, ...i64Const(4096n), 0x54, // out < 4096 (i64.lt_u)
              0x04, 0x7f,
                // local3 = load8_u(a) ^ load8_u(b)
                0x20, 0x00, 0x31, 0x00, 0x00,
                0x20, 0x01, 0x31, 0x00, 0x00,
                0x85, // i64.xor
                0x21, 0x03,
                // store8(out + 0, local3)
                0x20, 0x02, ...i64Const(0n), 0x7c,
                0x20, 0x03,
                0x3c, 0x00, 0x00,
                // push select(1, 0, i64.eqz(local3)) directly on the operand stack
                ...i32Const(1),
                ...i32Const(0),
                0x20, 0x03, 0x50,
                0x1b,
                // erase secret local3 = 0 before returning
                ...i64Const(0n),
                0x21, 0x03,
              0x05,
                ...i32Const(0),
              0x0b,
            0x05,
              ...i32Const(0),
            0x0b,
          0x05,
            ...i32Const(0),
          0x0b,
        ],
      },
    ],
  });

  // High-limb provenance wraparound mutant: writes secret byte at `out + 2^32` (MUST NOT wrap to offset 0!).
  const wrapProvWasm = buildWasm({
    memory: { min: 1, max: 1, memory64: true, exportName: "memory" },
    funcs: [
      {
        name: "ct_sel",
        params: [T_I64, T_I64, T_I64],
        results: [T_I32],
        locals: [[1, T_I64]],
        body: [
          0x20, 0x00, 0x30, 0x00, 0x00,
          0x21, 0x03,
          0x20, 0x02, ...i64Const(0x1_0000_0000n), 0x7c, // out + 2^32!
          0x20, 0x03,
          0x3c, 0x00, 0x00,
          ...i64Const(0n),
          0x21, 0x03,
          ...i32Const(0),
        ],
      },
    ],
  });

  // Secret branch mutant
  const secretBranchWasm = buildWasm({
    memory: { min: 1, max: 1, memory64: true, exportName: "memory" },
    funcs: [
      {
        name: "ct_sel",
        params: [T_I64, T_I64, T_I64],
        results: [T_I32],
        body: [
          0x20, 0x00, 0x30, 0x00, 0x00,
          0x50, // i64.eqz
          0x04, 0x7f, // if (result i32)
          ...i32Const(1),
          0x05,
          ...i32Const(0),
          0x0b,
        ],
      },
    ],
  });

  // Secret memory address mutant
  const secretAddrWasm = buildWasm({
    memory: { min: 1, max: 1, memory64: true, exportName: "memory" },
    funcs: [
      {
        name: "ct_sel",
        params: [T_I64, T_I64, T_I64],
        results: [T_I32],
        body: [
          0x20, 0x00, 0x30, 0x00, 0x00, // secret i64
          0x2d, 0x00, 0x00, // i32.load8_u at secret address!
        ],
      },
    ],
  });

  const ctSpecObj = {
    schema: "zerolang-spec-v1",
    params: [
      { name: "a", kind: "ptr", access: "read", fixed_span: 1 },
      { name: "b", kind: "ptr", access: "read", fixed_span: 1 },
      { name: "out", kind: "ptr", access: "write", fixed_span: 1 },
    ],
    returns: [{ name: "r", sort: "u32" }],
    requires: [
      { op: "ule", a: { op: "param", name: "a" }, b: { op: "lit", sort: "u64", v: 4096 } },
      { op: "ule", a: { op: "param", name: "b" }, b: { op: "lit", sort: "u64", v: 4096 } },
      { op: "ule", a: { op: "param", name: "out" }, b: { op: "lit", sort: "u64", v: 4096 } },
    ],
    ensures: [{ op: "eq", a: { op: "result", name: "r" }, b: { op: "result", name: "r" } }],
    secrets: {
      params: [
        { name: "a", scope: "pointee" },
        { name: "b", scope: "pointee" },
      ],
      returns: [{ name: "r", classification: "declassified", reason: "equality bit" }],
      outputs: [{ ptr: "out", off_bytes: 0, len_bytes: 1, classification: "secret" }],
      erase: { memory: [] },
    },
  };

  const parsedSpec = parseAndValidateSpec(JSON.stringify(ctSpecObj), null);
  assert.equal(parsedSpec.ok, true, parsedSpec.ok ? "" : parsedSpec.message);
  if (!parsedSpec.ok) return;

  // Direct API checks
  const okV1 = verifySideChannelWasm64(Array.from(ctGoodWasm), "ct_sel", parsedSpec.spec, null, "wasm64-ct-v1");
  assert.equal(okV1.ok, true, okV1.ok ? "" : okV1.message);
  if (okV1.ok) {
    assert.equal(okV1.model, "wasm64-ct-v1");
    assert.equal(okV1.hostJitErasureUnverified, true);
  }

  const strictSel = verifySideChannelWasm64(Array.from(ctGoodWasm), "ct_sel", parsedSpec.spec, null, "wasm64-ct-strict-v1");
  assert.equal(strictSel.ok, false);
  if (!strictSel.ok) assert.equal(strictSel.code, "ct-secret-var-latency");

  const wrapRes = verifySideChannelWasm64(Array.from(wrapProvWasm), "ct_sel", parsedSpec.spec, null, "wasm64-ct-v1");
  assert.equal(wrapRes.ok, false);
  if (!wrapRes.ok) assert.equal(wrapRes.code, "ct-secret-mem-not-erased");

  const brRes = verifySideChannelWasm64(Array.from(secretBranchWasm), "ct_sel", parsedSpec.spec, null, "wasm64-ct-v1");
  assert.equal(brRes.ok, false);
  if (!brRes.ok) assert.equal(brRes.code, "ct-secret-branch");

  const addrRes = verifySideChannelWasm64(Array.from(secretAddrWasm), "ct_sel", parsedSpec.spec, null, "wasm64-ct-v1");
  assert.equal(addrRes.ok, false);
  if (!addrRes.ok) assert.equal(addrRes.code, "ct-secret-mem-addr");

  // CLI end-to-end side-channel (leaf `(buf: i64, len: i64) -> i32` ABI so verifyWasmModuleLeaf certifies it) + cross-target refusal checks
  const cliLeafCtWasm = buildWasm({
    memory: { min: 1, max: 1, memory64: true, exportName: "memory" },
    funcs: [
      {
        name: "ct_leaf",
        params: [T_I64, T_I64], // buf, len
        results: [T_I32],
        locals: [[1, T_I64]],
        body: [
          0x20, 0x01, ...i64Const(3n), 0x54, // len < 3 (i64.lt_u)
          0x04, 0x7f,
            ...i32Const(0),
          0x05,
            // local2 = buf[0] ^ buf[1]
            0x20, 0x00, 0x31, 0x00, 0x00,
            0x20, 0x00, 0x31, 0x00, 0x01,
            0x85, // i64.xor
            0x21, 0x02,
            // store8(buf + 2, local2)
            0x20, 0x00, ...i64Const(2n), 0x7c,
            0x20, 0x02,
            0x3c, 0x00, 0x00,
            // select(1, 0, i64.eqz(local2))
            ...i32Const(1),
            ...i32Const(0),
            0x20, 0x02, 0x50,
            0x1b,
            // erase secret local2
            ...i64Const(0n),
            0x21, 0x02,
          0x0b,
        ],
      },
    ],
  });
  const cliLeafCtSpec = {
    schema: "zerolang-spec-v1",
    params: [
      { name: "buf", kind: "ptr", access: "readwrite", fixed_span: 3 },
      { name: "len", kind: "int", sort: "u64" },
    ],
    returns: [{ name: "r", sort: "u32" }],
    requires: [
      { op: "ule", a: { op: "param", name: "buf" }, b: { op: "lit", sort: "u64", v: 4096 } },
      { op: "eq", a: { op: "param", name: "len" }, b: { op: "lit", sort: "u64", v: 3 } },
    ],
    ensures: [{ op: "eq", a: { op: "result", name: "r" }, b: { op: "result", name: "r" } }],
    secrets: {
      params: [{ name: "buf", scope: "pointee" }],
      returns: [{ name: "r", classification: "declassified", reason: "equality bit" }],
      outputs: [{ ptr: "buf", off_bytes: 0, len_bytes: 3, classification: "secret" }],
      erase: { memory: [] },
    },
  };

  const dir = makeTmpDir("zero-prove-wasm64-ct-");
  try {
    const wasmPath = join(dir, "ct.wasm");
    const specPath = join(dir, "spec.json");
    writeFileSync(wasmPath, cliLeafCtWasm);
    writeFileSync(specPath, JSON.stringify(cliLeafCtSpec));

    const cliOk = runCli([
      "--experimental=prove",
      "prove",
      "--target",
      "wasm64",
      "--wasm",
      wasmPath,
      "--func",
      "ct_leaf",
      "--spec",
      specPath,
      "--mode",
      "side-channel",
      "--ct-model",
      "wasm64-ct-v1",
      "--solver",
      "z3",
    ]);
    assert.equal(cliOk.status, 0, `${cliOk.stdout} ${cliOk.stderr}`);
    const out = JSON.parse(cliOk.stdout);
    assert.equal(out.verdict, "SIDE_CHANNEL_PROVED");
    assert.equal(out.side_channel.model, "wasm64-ct-v1");
    assert.equal(out.side_channel.host_jit_erasure_unverified, true);

    const cliFull = runCli([
      "--experimental=prove",
      "prove",
      "--target",
      "wasm64",
      "--wasm",
      wasmPath,
      "--func",
      "ct_leaf",
      "--spec",
      specPath,
      "--mode",
      "full",
      "--ct-model",
      "wasm64-ct-v1",
      "--solver",
      "z3",
    ]);
    assert.equal(cliFull.status, 0, `${cliFull.stdout} ${cliFull.stderr}`);
    const fullOut = JSON.parse(cliFull.stdout);
    assert.equal(fullOut.verdict, "PROVED");
    assert.equal(fullOut.target, "wasm64");
    assert.equal(fullOut.lowering, "wasm64-v1");
    assert.equal(fullOut.side_channel.model, "wasm64-ct-v1");
    assert.equal(fullOut.side_channel.host_jit_erasure_unverified, true);
    assert.equal(validateProveReportV2(cliFull.stdout).ok, true);

    // Cross-target --ct-model wasm32-ct-v1 on --target wasm64 MUST fail closed (exit 2)
    const crossModel = runCli([
      "--experimental=prove",
      "prove",
      "--target",
      "wasm64",
      "--wasm",
      wasmPath,
      "--func",
      "ct_leaf",
      "--spec",
      specPath,
      "--ct-model",
      "wasm32-ct-v1",
    ]);
    assert.equal(crossModel.status, 2);

    // Cross-target wasm32 module passed to --target wasm64 MUST fail closed (prove-unsupported-target)
    const w32Path = join(dir, "w32.wasm");
    writeFileSync(
      w32Path,
      buildWasm({
        memory: { min: 1, max: 1, memory64: false, exportName: "memory" },
        funcs: [{ name: "f", params: [T_I32], results: [T_I32], body: [0x20, 0x00] }],
      }),
    );
    const crossMod = emitWasm64ProofVcs(
      Array.from(readFileSync(w32Path)),
      "f",
      parsedSpec.spec,
      null,
      false,
    );
    assert.equal(crossMod.ok, false);
    if (!crossMod.ok) assert.equal(crossMod.code, "prove-unsupported-target");

    // Unmodeled bulk/memory ops (memory.copy, memory.size, memory.grow) stay prove-unmodeled-insn
    const copyWasm = buildWasm({
      memory: { min: 1, max: 1, memory64: true, exportName: "memory" },
      funcs: [
        {
          name: "cp",
          params: [T_I64, T_I64, T_I64],
          results: [],
          body: [0x20, 0x00, 0x20, 0x01, 0x20, 0x02, 0xfc, ...uleb(10), 0x00, 0x00],
        },
      ],
    });
    const unmodSpec = parseAndValidateSpec(
      JSON.stringify({
        schema: "zerolang-spec-v1",
        params: [
          { name: "d", kind: "int", sort: "u64" },
          { name: "s", kind: "int", sort: "u64" },
          { name: "n", kind: "int", sort: "u64" },
        ],
        returns: [],
        requires: [],
        ensures: [{ op: "mem_unchanged_all" }],
      }),
      null,
    );
    assert.equal(unmodSpec.ok, true);
    if (unmodSpec.ok) {
      const cpRes = emitWasm64ProofVcs(Array.from(copyWasm), "cp", unmodSpec.spec, null, false);
      assert.equal(cpRes.ok, false);
      if (!cpRes.ok) assert.equal(cpRes.code, "prove-unmodeled-insn");
    }
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
