/**
 * Tests for opt-in WebAssembly Relaxed SIMD (`0xfd 0x100..0x113`), pinned to the
 * W3C Candidate Recommendation Draft of 11 December 2026 (WebAssembly Core 3.0
 * §§4.3.5.10, 4.3.6.8-4.3.6.9, post-WebAssembly/spec#2311).
 *
 * Covers:
 * - Dual-decoder lockstep (`decode.ts` vs `oracle.ts`), validation, and leaf verification
 *   across all 20 opcodes when `features.relaxedSimd === true`, plus fail-closed refusal
 *   under `EMPTY_WASM_FEATURES`, non-SIMD profiles, and out-of-range `0x114`.
 * - Parameter-enumerating interpreter oracle across all `(rSwizzle, rIdot, rIdotAdd)`
 *   hardware tuples and V8 cross-checking.
 * - Live Z3 all-parameter-independence SMT proofs (`Q4_0 x Q8_0` `PROVED`), mandatory
 *   `REFUTED` counterexample fixtures for both `Q8_0` `-128` sign-folding bugs (`w = -128`
 *   and `w = -1, a = -128`), `i8x16.relaxed_swizzle` masked vs unmasked, and FP relaxed
 *   SIMD refusal under `--fp-model refuse` vs trap-freedom under `--fp-model opaque-bv`.
 */
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";

import {
  EMPTY_WASM_FEATURES,
  WASM32_KERNEL_PROFILE,
  WASM32_LEAF_PROFILE,
  WASM32_SIMD_PROFILE,
  crossCheckWasmModule,
  decodeWasmModule,
  decodeWasmModuleWithOracle,
  validateWasmModuleBytes,
  verifyWasmModuleLeaf,
  type RelaxedSimdMode,
  type WasmFeatureSet,
} from "../src/wasm/index.ts";
import {
  callExport,
  decodeWasmModule as decodeInterpWasmModule,
  i32Val,
  instantiateModule,
} from "../src/wasm/interp/index.ts";
import { emitWasm32ProofVcs } from "../src/experimental/prove/smt-wasm32.ts";
import { parseAndValidateSpec } from "../src/experimental/prove/schema.ts";
import { runCli } from "./harness.ts";

const HAS_Z3 = spawnSync("z3", ["--version"], { encoding: "utf8" }).status === 0;
const RELAXED: WasmFeatureSet = { tailCall: false, relaxedSimd: true, wideArithmetic: false };

type WasmInstanceLike = { exports: Record<string, unknown> };
type WasmApi = {
  Module: new (bytes: Uint8Array) => unknown;
  Instance: new (mod: unknown) => WasmInstanceLike;
};
const WASM_API = (globalThis as unknown as { WebAssembly: WasmApi }).WebAssembly;

function encodeU32Leb(n: number): number[] {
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

const V128_ZERO: number[] = [0xfd, 0x0c, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];

/** Build a minimal valid wasm32 module exporting `f() -> i32` with 1 exported 64 KiB memory. */
function buildMemModule(params: number[], bodyInsns: readonly number[], locals: number[] = [0x00]): number[] {
  const typePayload = [0x01, 0x60, params.length, ...params, 0x01, 0x7f];
  const typeSec = [0x01, ...encodeU32Leb(typePayload.length), ...typePayload];
  const funcSec = [0x03, 0x02, 0x01, 0x00];
  const memSec = [0x05, 0x04, 0x01, 0x01, 0x01, 0x01];
  const exportPayload = [0x02, 0x06, 0x6d, 0x65, 0x6d, 0x6f, 0x72, 0x79, 0x02, 0x00, 0x01, 0x66, 0x00, 0x00];
  const exportSec = [0x07, ...encodeU32Leb(exportPayload.length), ...exportPayload];
  const body = [...locals, ...bodyInsns, 0x0b];
  const codePayload = [0x01, ...encodeU32Leb(body.length), ...body];
  const codeSec = [0x0a, ...encodeU32Leb(codePayload.length), ...codePayload];
  return [
    0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
    ...typeSec,
    ...funcSec,
    ...memSec,
    ...exportSec,
    ...codeSec,
  ];
}

test("all 20 W3C 11 Dec 2026 Relaxed SIMD opcodes decode in dual-decoder lockstep, validate, and verify when opted in, and fail closed otherwise", () => {
  for (let sub = 0x100; sub <= 0x113; sub++) {
    const arity =
      sub >= 0x101 && sub <= 0x104
        ? 1
        : sub === 0x100 || (sub >= 0x10d && sub <= 0x112)
          ? 2
          : 3;
    const body: number[] = [];
    for (let k = 0; k < arity; k++) body.push(...V128_ZERO);
    body.push(0xfd, ...encodeU32Leb(sub), 0xfd, 0x1b, 0x00); // i32x4.extract_lane 0
    const mod = buildMemModule([], body);

    // 1. Default EMPTY_WASM_FEATURES refuses fail-closed everywhere
    assert.equal(decodeWasmModule(mod, { simd: true }).ok, false, `0x${sub.toString(16)} default decode`);
    assert.equal(decodeWasmModuleWithOracle(mod, { simd: true }).ok, false, `0x${sub.toString(16)} default oracle`);
    assert.equal(validateWasmModuleBytes(mod, { profile: WASM32_SIMD_PROFILE }).ok, false, `0x${sub.toString(16)} default validate`);
    assert.equal(verifyWasmModuleLeaf(mod, { profile: WASM32_SIMD_PROFILE }).ok, false, `0x${sub.toString(16)} default verify`);

    // 2. Non-SIMD profile refuses even with relaxedSimd: true
    assert.equal(
      validateWasmModuleBytes(mod, { profile: WASM32_LEAF_PROFILE, features: RELAXED }).ok,
      false,
      `0x${sub.toString(16)} leaf profile must refuse`,
    );

    // 3. Opt-in features.relaxedSimd === true succeeds in lockstep
    const d = decodeWasmModule(mod, { simd: true, features: RELAXED });
    assert.equal(d.ok, true, `0x${sub.toString(16)} opt-in decode`);
    const o = decodeWasmModuleWithOracle(mod, { simd: true, features: RELAXED });
    assert.equal(o.ok, true, `0x${sub.toString(16)} opt-in oracle`);
    if (d.ok) {
      const x = crossCheckWasmModule(mod, d.module, { simd: true, features: RELAXED });
      assert.equal(x.ok, true, `0x${sub.toString(16)} dual-decoder cross-check`);
    }
    const v = validateWasmModuleBytes(mod, { profile: WASM32_SIMD_PROFILE, features: RELAXED });
    assert.equal(v.ok, true, `0x${sub.toString(16)} opt-in validate`);
    const lf = verifyWasmModuleLeaf(mod, { profile: WASM32_SIMD_PROFILE, features: RELAXED });
    assert.equal(lf.ok, true, `0x${sub.toString(16)} opt-in verify-leaf`);

    // 4. Interpreter refuses instantiation without features, accepts with features
    const id = decodeInterpWasmModule(Uint8Array.from(mod), { features: RELAXED });
    assert.equal(id.ok, true, `0x${sub.toString(16)} interp decode`);
    if (id.ok) {
      const badInst = instantiateModule(id.module);
      assert.equal(badInst.ok, false, `0x${sub.toString(16)} interp instantiate without feature must fail`);
      const okInst = instantiateModule(id.module, { limits: null, imports: null, hooks: null, features: RELAXED });
      assert.equal(okInst.ok, true, `0x${sub.toString(16)} interp instantiate with feature`);
      if (okInst.ok) {
        const callRes = callExport(okInst.instance, "f", []);
        assert.equal(callRes.status, "returned", `0x${sub.toString(16)} interp exec`);
      }
    }
  }

  // Out-of-range 0xfd 0x114 stays refused even with relaxedSimd: true
  const oobMod = buildMemModule([], [...V128_ZERO, 0xfd, ...encodeU32Leb(0x114), 0xfd, 0x1b, 0x00]);
  assert.equal(decodeWasmModule(oobMod, { simd: true, features: RELAXED }).ok, false);
  assert.equal(decodeWasmModuleWithOracle(oobMod, { simd: true, features: RELAXED }).ok, false);
  assert.equal(validateWasmModuleBytes(oobMod, { profile: WASM32_SIMD_PROFILE, features: RELAXED }).ok, false);
  // Strict kernel profile constant check (imported memory shape tested in wasm-kernel-profiles; verify profile symbol exists)
  assert.equal(WASM32_KERNEL_PROFILE.simd, true);
  assert.equal(EMPTY_WASM_FEATURES.relaxedSimd, false);
});

test("parameter-enumerating interpreter oracle agrees across all 8 (rSwizzle, rIdot, rIdotAdd) tuples on Q4_0 x Q8_0 and diverges on nondeterministic corner cases", () => {
  // Export f() -> i32: reads a[0..15] (signed i8), b[16..31] (i8), c[32..47] (i32x4),
  // computes i32x4.relaxed_dot_i8x16_i7x16_add_s(a, b, c) and returns lane 0.
  const dotMod = buildMemModule(
    [],
    [
      0x41, 0x00, 0xfd, 0x00, 0x00, 0x00, // v128.load 0
      0x41, 0x10, 0xfd, 0x00, 0x00, 0x00, // v128.load 16
      0x41, 0x20, 0xfd, 0x00, 0x00, 0x00, // v128.load 32
      0xfd, 0x93, 0x02,                   // i32x4.relaxed_dot_i8x16_i7x16_add_s
      0xfd, 0x1b, 0x00,                   // i32x4.extract_lane 0
    ],
  );
  const decoded = decodeInterpWasmModule(Uint8Array.from(dotMod), { features: RELAXED });
  assert.equal(decoded.ok, true);
  if (!decoded.ok) return;

  // 1. Deterministic Q4_0 x Q8_0 domain (b in [0..15], bit 7 = 0): ALL 8 tuples match V8 bit-for-bit
  const v8Inst = new WASM_API.Instance(new WASM_API.Module(Uint8Array.from(dotMod)));
  const v8Mem = new Uint8Array((v8Inst.exports.memory as { buffer: ArrayBuffer }).buffer);
  const v8Fn = v8Inst.exports.f as () => number;
  const aDet = [0x80, 0x7f, 0xff, 0x01]; // -128, 127, -1, 1
  const bDet = [0x0f, 0x0e, 0x0d, 0x0c]; // 15, 14, 13, 12 (all < 128)
  for (let i = 0; i < 4; i++) {
    v8Mem[i] = aDet[i]!;
    v8Mem[16 + i] = bDet[i]!;
  }
  const expectedDet = (-128 * 15 + 127 * 14 + -1 * 13 + 1 * 12) | 0;
  assert.equal(v8Fn(), expectedDet);

  for (const rSwizzle of [0, 1] as const) {
    for (const rIdot of [0, 1] as const) {
      for (const rIdotAdd of [0, 1] as const) {
        const mode: Partial<RelaxedSimdMode> = { rSwizzle, rIdot, rIdotAdd };
        const instRes = instantiateModule(decoded.module, {
          limits: null,
          imports: null,
          hooks: null,
          features: RELAXED,
          relaxedSimdMode: mode,
        });
        assert.equal(instRes.ok, true);
        if (!instRes.ok) return;
        const mem = instRes.instance.memories[0]!.bytes;
        for (let i = 0; i < 4; i++) {
          mem[i] = aDet[i]!;
          mem[16 + i] = bDet[i]!;
        }
        const r = callExport(instRes.instance, "f", []);
        assert.equal(r.status, "returned");
        assert.equal((r.values[0] as { a: number }).a | 0, expectedDet);
      }
    }
  }

  // 2. Nondeterministic W3C corner case (a=[-128,-128,0,0], b=[128,128,0,0]):
  // (rIdot=0, rIdotAdd=0) -> -32768; (rIdot=1, rIdotAdd=0) -> +32768; (rIdot=1, rIdotAdd=1) -> +32767
  const runCorner = (rIdot: 0 | 1, rIdotAdd: 0 | 1): number => {
    const instRes = instantiateModule(decoded.module, {
      limits: null,
      imports: null,
      hooks: null,
      features: RELAXED,
      relaxedSimdMode: { rIdot, rIdotAdd },
    });
    assert.equal(instRes.ok, true);
    if (!instRes.ok) return 0;
    const mem = instRes.instance.memories[0]!.bytes;
    mem[0] = 0x80; mem[1] = 0x80;
    mem[16] = 0x80; mem[17] = 0x80;
    const r = callExport(instRes.instance, "f", []);
    assert.equal(r.status, "returned");
    return (r.values[0] as { a: number }).a | 0;
  };
  assert.equal(runCorner(0, 0), -32768);
  assert.equal(runCorner(1, 0), 32768);
  assert.equal(runCorner(1, 1), 32767);

  // 3. i8x16.relaxed_swizzle divergence on index 16 (rSwizzle=0 -> 0, rSwizzle=1 -> a[0]=0x5a)
  const swizMod = buildMemModule(
    [],
    [
      0x41, 0x00, 0xfd, 0x00, 0x00, 0x00,
      0x41, 0x10, 0xfd, 0x00, 0x00, 0x00,
      0xfd, 0x80, 0x02, // i8x16.relaxed_swizzle
      0xfd, 0x16, 0x00, // i8x16.extract_lane_u 0
    ],
  );
  const decSwiz = decodeInterpWasmModule(Uint8Array.from(swizMod), { features: RELAXED });
  assert.equal(decSwiz.ok, true);
  if (!decSwiz.ok) return;
  for (const [rSwizzle, expectByte] of [[0, 0x00], [1, 0x5a]] as const) {
    const instRes = instantiateModule(decSwiz.module, {
      limits: null,
      imports: null,
      hooks: null,
      features: RELAXED,
      relaxedSimdMode: { rSwizzle },
    });
    assert.equal(instRes.ok, true);
    if (!instRes.ok) return;
    instRes.instance.memories[0]!.bytes[0] = 0x5a;
    instRes.instance.memories[0]!.bytes[16] = 16; // in [16..127] nondeterministic range
    const r = callExport(instRes.instance, "f", []);
    assert.equal(r.status, "returned");
    assert.equal((r.values[0] as { a: number }).a, expectByte);
  }
});

test("SMT prover proves parameter-independent Q4_0 x Q8_0 relaxed dot product and disables entry-witness coverage", { skip: !HAS_Z3 }, () => {
  const tmp = mkdtempSync(join(tmpdir(), "zl-prove-relaxed-q4-"));
  try {
    // f(a_ptr, q_ptr) -> i32: loads 4 signed i8 activations a[0..3] and 4 packed Q4_0 bytes q[0..3],
    // masks q with 0x0f (so bit 7 is guaranteed 0!), computes i32x4.relaxed_dot_i8x16_i7x16_add_s(a, q & 0x0f, 0),
    // returns lane 0 = sum_{k=0..3} sext_i32(a[k]) * zext_i32(q[k] & 0x0f).
    const mod = buildMemModule(
      [0x7f, 0x7f],
      [
        0x20, 0x00, 0xfd, 0x00, 0x00, 0x00,       // a = v128.load(a_ptr)
        0x20, 0x01, 0xfd, 0x00, 0x00, 0x00,       // q = v128.load(q_ptr)
        0x41, 0x0f, 0xfd, 0x0f, 0xfd, 0x4e,       // b = q & splat(0x0f) -> in [0, 15]
        ...V128_ZERO,                             // c = 0
        0xfd, 0x93, 0x02,                         // i32x4.relaxed_dot_i8x16_i7x16_add_s(a, b, c)
        0xfd, 0x1b, 0x00,                         // extract_lane 0
      ],
    );
    const wasmPath = join(tmp, "q4_relaxed.wasm");
    const specPath = join(tmp, "spec.json");
    writeFileSync(wasmPath, Buffer.from(mod));
    const term = (k: number) => ({
      op: "mul",
      a: { op: "sext", target: "u32", x: { op: "load_u8", mem: "pre", ptr: "a_ptr", off: { op: "lit", sort: "u64", v: k } } },
      b: {
        op: "bitand",
        a: { op: "zext", target: "u32", x: { op: "load_u8", mem: "pre", ptr: "q_ptr", off: { op: "lit", sort: "u64", v: k } } },
        b: { op: "lit", sort: "u32", v: 0x0f },
      },
    });
    const specObj = {
      schema: "zerolang-spec-v1",
      params: [
        { name: "a_ptr", kind: "ptr", sort: "u64" },
        { name: "q_ptr", kind: "ptr", sort: "u64" },
      ],
      returns: [{ name: "r", sort: "u32" }],
      requires: [
        { op: "ule", a: { op: "param", name: "a_ptr" }, b: { op: "lit", sort: "u64", v: 65520 } },
        { op: "ule", a: { op: "param", name: "q_ptr" }, b: { op: "lit", sort: "u64", v: 65520 } },
      ],
      ensures: [
        {
          op: "eq",
          a: { op: "result", name: "r" },
          b: { op: "add", a: { op: "add", a: term(0), b: term(1) }, b: { op: "add", a: term(2), b: term(3) } },
        },
        { op: "mem_unchanged_all" },
      ],
    };
    writeFileSync(specPath, JSON.stringify(specObj), "utf8");

    // 1. Without --wasm-feature relaxed-simd: refused fail-closed
    const refRes = runCli([
      "--experimental=prove", "prove", "--target", "wasm32",
      "--wasm", wasmPath, "--func", "f", "--spec", specPath, "--solver", "z3", "--json",
    ]);
    assert.notEqual(refRes.status, 0);

    // 2. With --wasm-feature relaxed-simd: PROVED across all 4 (R_idot, R_idot_add) choices + routine-only coverage
    const okRes = runCli([
      "--experimental=prove", "prove", "--target", "wasm32", "--wasm-features", "relaxed-simd",
      "--wasm", wasmPath, "--func", "f", "--spec", specPath, "--solver", "z3", "--json",
    ]);
    assert.equal(okRes.status, 0, okRes.stdout + okRes.stderr);
    const rep = JSON.parse(okRes.stdout) as { ok: boolean; verdict: string; path_coverage?: { mode: string } };
    assert.equal(rep.ok, true);
    assert.equal(rep.verdict, "PROVED");
    assert.equal(rep.path_coverage?.mode, "routine-only");
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test("SMT prover REFUTES both Q8_0 -128 sign-folding bugs (w = -128 and w = -1, a = -128) with concrete counterexamples", { skip: !HAS_Z3 }, () => {
  const tmp = mkdtempSync(join(tmpdir(), "zl-prove-relaxed-q8bug-"));
  try {
    // Naive sign-folding for Q8_0 x Q8_0 -> i32x4.relaxed_dot_i8x16_i7x16_add_s:
    //   w_abs = i8x16.abs(w)         <-- Bug #1: abs(-128) = 128 (bit 7 set -> R_idot observable!)
    //   a_signed = select(w <s 0, i8x16.neg(a), a) <-- Bug #2: neg(-128) = -128 in signed i8!
    //   dot_add(a_signed, w_abs, 0)
    // We test BOTH failure modes separately by constraining inputs so each test isolates its exact bug!
    const signFoldMod = buildMemModule(
      [0x7f, 0x7f],
      [
        // local 2 = a, local 3 = w
        0x20, 0x00, 0xfd, 0x00, 0x00, 0x00, 0x22, 0x02, // local2 = a
        0x20, 0x01, 0xfd, 0x00, 0x00, 0x00, 0x22, 0x03, // local3 = w
        0x1a, 0x1a,
        // a_signed = bitselect(i8x16.neg(a), a, i8x16.lt_s(w, 0))
        0x20, 0x02, 0xfd, 0x61,                         // i8x16.neg(a)
        0x20, 0x02,                                     // a
        0x20, 0x03, ...V128_ZERO, 0xfd, 0x25,           // i8x16.lt_s(w, 0)
        0xfd, 0x52,                                     // v128.bitselect
        // w_abs = i8x16.abs(w)
        0x20, 0x03, 0xfd, 0x60,                         // i8x16.abs(w)
        ...V128_ZERO,                                   // acc = 0
        0xfd, 0x93, 0x02,                               // i32x4.relaxed_dot_i8x16_i7x16_add_s
        0xfd, 0x1b, 0x00,                               // extract_lane 0
      ],
      [0x01, 0x02, 0x7b], // 2 v128 locals (2, 3)
    );
    const wasmPath = join(tmp, "q8_signfold.wasm");
    writeFileSync(wasmPath, Buffer.from(signFoldMod));

    const exactTerm = (k: number) => ({
      op: "mul",
      a: { op: "sext", target: "u32", x: { op: "load_u8", mem: "pre", ptr: "a_ptr", off: { op: "lit", sort: "u64", v: k } } },
      b: { op: "sext", target: "u32", x: { op: "load_u8", mem: "pre", ptr: "w_ptr", off: { op: "lit", sort: "u64", v: k } } },
    });
    const exactSum = { op: "add", a: { op: "add", a: exactTerm(0), b: exactTerm(1) }, b: { op: "add", a: exactTerm(2), b: exactTerm(3) } };

    // Bug #1 fixture: fix a[0..3] = [1, 0, 0, 0] (so neg(a) NEVER wraps!), w[1..3] = 0, w[0] unconstrained (allows w[0] = -128 -> abs = 128!)
    const specBug1 = join(tmp, "spec_bug1.json");
    writeFileSync(
      specBug1,
      JSON.stringify({
        schema: "zerolang-spec-v1",
        params: [
          { name: "a_ptr", kind: "ptr", sort: "u64" },
          { name: "w_ptr", kind: "ptr", sort: "u64" },
        ],
        returns: [{ name: "r", sort: "u32" }],
        requires: [
          { op: "eq", a: { op: "param", name: "a_ptr" }, b: { op: "lit", sort: "u64", v: 0 } },
          { op: "eq", a: { op: "param", name: "w_ptr" }, b: { op: "lit", sort: "u64", v: 16 } },
          { op: "eq", a: { op: "load_u8", mem: "pre", ptr: "a_ptr", off: { op: "lit", sort: "u64", v: 0 } }, b: { op: "lit", sort: "u8", v: 1 } },
          { op: "eq", a: { op: "load_u8", mem: "pre", ptr: "a_ptr", off: { op: "lit", sort: "u64", v: 1 } }, b: { op: "lit", sort: "u8", v: 0 } },
          { op: "eq", a: { op: "load_u8", mem: "pre", ptr: "a_ptr", off: { op: "lit", sort: "u64", v: 2 } }, b: { op: "lit", sort: "u8", v: 0 } },
          { op: "eq", a: { op: "load_u8", mem: "pre", ptr: "a_ptr", off: { op: "lit", sort: "u64", v: 3 } }, b: { op: "lit", sort: "u8", v: 0 } },
          { op: "eq", a: { op: "load_u8", mem: "pre", ptr: "w_ptr", off: { op: "lit", sort: "u64", v: 1 } }, b: { op: "lit", sort: "u8", v: 0 } },
          { op: "eq", a: { op: "load_u8", mem: "pre", ptr: "w_ptr", off: { op: "lit", sort: "u64", v: 2 } }, b: { op: "lit", sort: "u8", v: 0 } },
          { op: "eq", a: { op: "load_u8", mem: "pre", ptr: "w_ptr", off: { op: "lit", sort: "u64", v: 3 } }, b: { op: "lit", sort: "u8", v: 0 } },
        ],
        ensures: [{ op: "eq", a: { op: "result", name: "r" }, b: exactSum }],
      }),
      "utf8",
    );
    const res1 = runCli([
      "--experimental=prove", "prove", "--target", "wasm32", "--wasm-features", "relaxed-simd",
      "--wasm", wasmPath, "--func", "f", "--spec", specBug1, "--solver", "z3", "--json",
    ]);
    assert.equal(res1.status, 1, res1.stdout + res1.stderr);
    const rep1 = JSON.parse(res1.stdout) as { verdict: string };
    assert.equal(rep1.verdict, "REFUTED", `Bug #1 (w = -128) must be REFUTED, got ${res1.stdout}`);

    // Bug #2 fixture: fix w[0..3] = [-1, 0, 0, 0] (so abs(w) = 1 < 128, R_idot NEVER observable!), a[0] unconstrained (allows a[0] = -128!)
    const specBug2 = join(tmp, "spec_bug2.json");
    writeFileSync(
      specBug2,
      JSON.stringify({
        schema: "zerolang-spec-v1",
        params: [
          { name: "a_ptr", kind: "ptr", sort: "u64" },
          { name: "w_ptr", kind: "ptr", sort: "u64" },
        ],
        returns: [{ name: "r", sort: "u32" }],
        requires: [
          { op: "eq", a: { op: "param", name: "a_ptr" }, b: { op: "lit", sort: "u64", v: 0 } },
          { op: "eq", a: { op: "param", name: "w_ptr" }, b: { op: "lit", sort: "u64", v: 16 } },
          { op: "eq", a: { op: "load_u8", mem: "pre", ptr: "a_ptr", off: { op: "lit", sort: "u64", v: 1 } }, b: { op: "lit", sort: "u8", v: 0 } },
          { op: "eq", a: { op: "load_u8", mem: "pre", ptr: "a_ptr", off: { op: "lit", sort: "u64", v: 2 } }, b: { op: "lit", sort: "u8", v: 0 } },
          { op: "eq", a: { op: "load_u8", mem: "pre", ptr: "a_ptr", off: { op: "lit", sort: "u64", v: 3 } }, b: { op: "lit", sort: "u8", v: 0 } },
          { op: "eq", a: { op: "load_u8", mem: "pre", ptr: "w_ptr", off: { op: "lit", sort: "u64", v: 0 } }, b: { op: "lit", sort: "u8", v: 0xff } },
          { op: "eq", a: { op: "load_u8", mem: "pre", ptr: "w_ptr", off: { op: "lit", sort: "u64", v: 1 } }, b: { op: "lit", sort: "u8", v: 0 } },
          { op: "eq", a: { op: "load_u8", mem: "pre", ptr: "w_ptr", off: { op: "lit", sort: "u64", v: 2 } }, b: { op: "lit", sort: "u8", v: 0 } },
          { op: "eq", a: { op: "load_u8", mem: "pre", ptr: "w_ptr", off: { op: "lit", sort: "u64", v: 3 } }, b: { op: "lit", sort: "u8", v: 0 } },
        ],
        ensures: [{ op: "eq", a: { op: "result", name: "r" }, b: exactSum }],
      }),
      "utf8",
    );
    const res2 = runCli([
      "--experimental=prove", "prove", "--target", "wasm32", "--wasm-features", "relaxed-simd",
      "--wasm", wasmPath, "--func", "f", "--spec", specBug2, "--solver", "z3", "--json",
    ]);
    assert.equal(res2.status, 1, res2.stdout + res2.stderr);
    const rep2 = JSON.parse(res2.stdout) as { verdict: string };
    assert.equal(rep2.verdict, "REFUTED", `Bug #2 (w = -1, a = -128) must be REFUTED, got ${res2.stdout}`);

    // i8x16.relaxed_swizzle: masked idx (& 0x0f) PROVED, unmasked idx (0..127) REFUTED
    const makeSwizMod = (mask: boolean): number[] =>
      buildMemModule(
        [0x7f, 0x7f],
        [
          0x20, 0x00, 0xfd, 0x00, 0x00, 0x00, // tbl = v128.load(tbl_ptr)
          0x20, 0x01, 0xfd, 0x0f,             // i8x16.splat(idx)
          ...(mask ? [0x41, 0x0f, 0xfd, 0x0f, 0xfd, 0x4e] : []), // optional & 0x0f
          0xfd, 0x80, 0x02,                   // i8x16.relaxed_swizzle
          0xfd, 0x16, 0x00,                   // i8x16.extract_lane_u 0
        ],
      );
    const swizSpecPath = join(tmp, "swiz_spec.json");
    writeFileSync(
      swizSpecPath,
      JSON.stringify({
        schema: "zerolang-spec-v1",
        params: [
          { name: "tbl_ptr", kind: "ptr", sort: "u64" },
          { name: "idx", kind: "int", sort: "u32" },
        ],
        returns: [{ name: "r", sort: "u32" }],
        requires: [
          { op: "eq", a: { op: "param", name: "tbl_ptr" }, b: { op: "lit", sort: "u64", v: 0 } },
          { op: "eq", a: { op: "param", name: "idx" }, b: { op: "lit", sort: "u32", v: 16 } },
          { op: "eq", a: { op: "load_u8", mem: "pre", ptr: "tbl_ptr", off: { op: "lit", sort: "u64", v: 0 } }, b: { op: "lit", sort: "u8", v: 0x5a } },
        ],
        ensures: [
          { op: "eq", a: { op: "result", name: "r" }, b: { op: "lit", sort: "u32", v: 0x5a } },
        ],
      }),
      "utf8",
    );
    const maskedPath = join(tmp, "swiz_masked.wasm");
    const unmaskedPath = join(tmp, "swiz_unmasked.wasm");
    writeFileSync(maskedPath, Buffer.from(makeSwizMod(true)));
    writeFileSync(unmaskedPath, Buffer.from(makeSwizMod(false)));
    const swizOk = runCli([
      "--experimental=prove", "prove", "--target", "wasm32", "--wasm-features", "relaxed-simd",
      "--wasm", maskedPath, "--func", "f", "--spec", swizSpecPath, "--solver", "z3", "--json",
    ]);
    assert.equal(swizOk.status, 0, swizOk.stdout + swizOk.stderr);
    assert.equal((JSON.parse(swizOk.stdout) as { verdict: string }).verdict, "PROVED");
    const swizBad = runCli([
      "--experimental=prove", "prove", "--target", "wasm32", "--wasm-features", "relaxed-simd",
      "--wasm", unmaskedPath, "--func", "f", "--spec", swizSpecPath, "--solver", "z3", "--json",
    ]);
    assert.equal(swizBad.status, 1, swizBad.stdout + swizBad.stderr);
    assert.equal((JSON.parse(swizBad.stdout) as { verdict: string }).verdict, "REFUTED");
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test("SMT prover refuses FP relaxed SIMD under --fp-model refuse and admits trap-freedom under --fp-model opaque-bv", { skip: !HAS_Z3 }, () => {
  const maddMod = buildMemModule(
    [0x7f],
    [...V128_ZERO, ...V128_ZERO, ...V128_ZERO, 0xfd, 0x85, 0x02, 0x1a, 0x20, 0x00], // f32x4.relaxed_madd; drop; return x
  );
  const maddSpecJson = JSON.stringify({
    schema: "zerolang-spec-v1",
    params: [{ name: "x", kind: "int", sort: "u32" }],
    returns: [{ name: "r", sort: "u32" }],
    requires: [],
    ensures: [
      { op: "eq", a: { op: "result", name: "r" }, b: { op: "param", name: "x" } },
      { op: "mem_unchanged_all" },
    ],
  });
  const parsedSpec = parseAndValidateSpec(maddSpecJson, null);
  assert.equal(parsedSpec.ok, true, JSON.stringify(parsedSpec));
  if (!parsedSpec.ok) return;

  // Under default --fp-model refuse: UNMODELED (fail-closed)
  const refuseEmit = emitWasm32ProofVcs(maddMod, "f", parsedSpec.spec, null, false, {
    fpModel: "refuse",
    features: RELAXED,
  });
  assert.equal(refuseEmit.ok, false);
  if (!refuseEmit.ok) assert.equal(refuseEmit.code, "prove-unmodeled-insn");

  // Under --fp-model opaque-bv: emits VCs cleanly with pathCoveragePlan === null
  const opaqueEmit = emitWasm32ProofVcs(maddMod, "f", parsedSpec.spec, null, false, {
    fpModel: "opaque-bv",
    features: RELAXED,
  });
  assert.equal(opaqueEmit.ok, true);
  if (opaqueEmit.ok) assert.equal(opaqueEmit.pathCoveragePlan, null);

  // End-to-end CLI check with Z3
  const tmp = mkdtempSync(join(tmpdir(), "zl-prove-relaxed-fp-"));
  try {
    const wasmPath = join(tmp, "madd.wasm");
    const specPath = join(tmp, "spec.json");
    writeFileSync(wasmPath, Buffer.from(maddMod));
    writeFileSync(specPath, maddSpecJson, "utf8");
    const res = runCli([
      "--experimental=prove", "prove", "--target", "wasm32",
      "--wasm-features", "relaxed-simd", "--fp-model", "opaque-bv",
      "--wasm", wasmPath, "--func", "f", "--spec", specPath, "--solver", "z3", "--json",
    ]);
    assert.equal(res.status, 0, res.stdout + res.stderr);
    const rep = JSON.parse(res.stdout) as { ok: boolean; verdict: string; path_coverage?: { mode: string } };
    assert.equal(rep.ok, true);
    assert.equal(rep.verdict, "PROVED");
    assert.equal(rep.path_coverage?.mode, "routine-only");
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});
