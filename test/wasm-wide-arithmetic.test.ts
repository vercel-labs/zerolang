/**
 * Tests for opt-in WebAssembly Wide Arithmetic proposal (`--wasm-features wide-arithmetic`):
 *   - `0xfc 19` (`0x13`) `i64.add128`   : `[i64 i64 i64 i64] -> [i64 i64]`
 *   - `0xfc 20` (`0x14`) `i64.sub128`   : `[i64 i64 i64 i64] -> [i64 i64]`
 *   - `0xfc 21` (`0x15`) `i64.mul_wide_s`: `[i64 i64] -> [i64 i64]`
 *   - `0xfc 22` (`0x16`) `i64.mul_wide_u`: `[i64 i64] -> [i64 i64]`
 *
 * Covers:
 *   1. Opt-in gating & dual-decoder lockstep (including non-minimal legal LEB128 and unassigned 0xfc 18/23 refusals)
 *   2. Exact validation (stack arity, operand/result type mismatches, polymorphic unreachable, const-expr refusal)
 *   3. Static verifier (`verifyWasmLeaf` / `verifyWasmModuleLeaf` across leaf/SIMD/strict-kernel/wasm64 profiles + stack cap negative)
 *   4. Stepping interpreter exactness against 128-bit BigInt reference across edge cases and 200 PRNG vectors per op
 *   5. SMT prover semantics (`z3`) on wasm32 (`i64.add128`, `i64.sub128`, `i64.mul_wide_s`, `i64.mul_wide_u`) + refutations
 *   6. Cross-architecture equivalence proofs against the identical 4 portable specs on x86-64 (ADD/ADC, SUB/SBB, MUL/IMUL)
 *      and arm64 (ADDS/ADC, SUBS/SBC, MUL+UMULH/SMULH)
 *   7. CLI end-to-end enforcement (`validate-wasm`, `verify-wasm-leaf`, `trace`, `disassemble`, `prove`)
 */
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";

import { parseAndValidateSpec } from "../src/experimental/prove/schema.ts";
import { emitArm64ProofVcs } from "../src/experimental/prove/smt-arm64.ts";
import { emitWasm32ProofVcs } from "../src/experimental/prove/smt-wasm32.ts";
import { emitX64ProofVcs } from "../src/experimental/prove/smt-x64.ts";
import { verifyLeaf } from "../src/verify/index.ts";
import { FUNC_ARM64_V2_PROFILE } from "../src/verify/isa-arm64.ts";
import { FUNC_V3_PROFILE } from "../src/verify/isa-profile.ts";
import {
  EMPTY_WASM_FEATURES,
  WASM32_KERNEL_PROFILE,
  WASM32_LEAF_PROFILE,
  WASM32_SIMD_PROFILE,
  WASM64_LEAF_PROFILE,
  crossCheckWasmInstructions,
  crossCheckWasmModule,
  decodeWasmInstructions,
  decodeWasmInstructionsWithOracle,
  decodeWasmModule,
  decodeWasmModuleWithOracle,
  parseWasmFeaturesArg,
  validateWasmModuleBytes,
  verifyWasmLeaf,
  verifyWasmModuleLeaf,
  type WasmFeatureSet,
} from "../src/wasm/index.ts";
import {
  VAL_I64,
  callExport,
  decodeWasmModule as decodeInterpWasmModule,
  instantiateModule,
  validateWasmModule as validateInterpWasmModule,
  type WasmValue,
} from "../src/wasm/interp/index.ts";
import { runCli } from "./harness.ts";

const HAS_Z3 = spawnSync("z3", ["--version"], { encoding: "utf8" }).status === 0;
const WIDE_FEATURES: WasmFeatureSet = { tailCall: false, relaxedSimd: false, wideArithmetic: true };

const I32 = 0x7f;
const I64 = 0x7e;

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

function section(id: number, payload: readonly number[]): number[] {
  return [id, ...encodeU32Leb(payload.length), ...payload];
}

function encodeStr(s: string): number[] {
  const out = [...encodeU32Leb(s.length)];
  for (let i = 0; i < s.length; i++) out.push(s.charCodeAt(i));
  return out;
}

type FuncSpec = {
  params: readonly number[];
  results: readonly number[];
  locals?: readonly [number, number][];
  body: readonly number[];
  exportName?: string;
};

function buildModule(
  funcs: readonly FuncSpec[],
  opts?: { memory64?: boolean; globals?: readonly number[][] },
): Uint8Array {
  const typeEntries: number[] = [...encodeU32Leb(funcs.length)];
  const funcEntries: number[] = [...encodeU32Leb(funcs.length)];
  const exportsList: { name: string; idx: number }[] = [];
  const codeEntries: number[] = [...encodeU32Leb(funcs.length)];

  for (let i = 0; i < funcs.length; i++) {
    const f = funcs[i]!;
    typeEntries.push(0x60, ...encodeU32Leb(f.params.length), ...f.params, ...encodeU32Leb(f.results.length), ...f.results);
    funcEntries.push(...encodeU32Leb(i));
    if (f.exportName !== undefined) exportsList.push({ name: f.exportName, idx: i });

    const localDecls = f.locals ?? [];
    const bodyBytes: number[] = [...encodeU32Leb(localDecls.length)];
    for (const [cnt, vt] of localDecls) {
      bodyBytes.push(...encodeU32Leb(cnt), vt);
    }
    bodyBytes.push(...f.body, 0x0b);
    codeEntries.push(...encodeU32Leb(bodyBytes.length), ...bodyBytes);
  }

  const memSec = opts?.memory64 === true
    ? section(5, [0x01, 0x05, 0x01, 0x01])
    : section(5, [0x01, 0x01, 0x01, 0x01]);

  const globalSec = opts?.globals !== undefined && opts.globals.length > 0
    ? section(6, [...encodeU32Leb(opts.globals.length), ...opts.globals.flat()])
    : [];

  const exportEntries: number[] = [...encodeU32Leb(exportsList.length)];
  for (const ex of exportsList) {
    exportEntries.push(...encodeStr(ex.name), 0x00, ...encodeU32Leb(ex.idx));
  }

  return Uint8Array.from([
    0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
    ...section(1, typeEntries),
    ...section(3, funcEntries),
    ...memSec,
    ...globalSec,
    ...(exportsList.length > 0 ? section(7, exportEntries) : []),
    ...section(10, codeEntries),
  ]);
}

function u64ToWasmVal(v: bigint): WasmValue {
  const u = BigInt.asUintN(64, v);
  return {
    tag: VAL_I64,
    a: Number(u & 0xffffffffn) >>> 0,
    b: Number((u >> 32n) & 0xffffffffn) >>> 0,
    c: 0,
    d: 0,
  };
}

function wasmValToU64(v: WasmValue): bigint {
  assert.equal(v.tag, VAL_I64);
  return (BigInt(v.b >>> 0) << 32n) | BigInt(v.a >>> 0);
}

function runZ3(smt2: string): string {
  const res = spawnSync("z3", ["-in"], { input: smt2, encoding: "utf8", timeout: 30_000 });
  assert.equal(res.status, 0, `z3 failed: ${res.stderr}`);
  const lines = res.stdout.trim().split(/\r?\n/);
  return lines[0] ?? "";
}

function proveAllVcsUnsat(vcs: readonly { name: string; kind: string; smt2: string }[]): void {
  assert.ok(vcs.length > 0, "expected at least one VC");
  for (const vc of vcs) {
    const ans = runZ3(vc.smt2);
    if (vc.kind === "non_vacuity") {
      assert.equal(ans, "sat", `${vc.name} (non_vacuity) expected sat, got ${ans}`);
    } else {
      assert.equal(ans, "unsat", `${vc.name} expected unsat, got ${ans}`);
    }
  }
}

function buildWideModule(): Uint8Array {
  return buildModule([
    {
      params: [I64, I64, I64, I64],
      results: [I64, I64],
      body: [0x20, 0x00, 0x20, 0x01, 0x20, 0x02, 0x20, 0x03, 0xfc, 19],
      exportName: "add128",
    },
    {
      params: [I64, I64, I64, I64],
      results: [I64, I64],
      body: [0x20, 0x00, 0x20, 0x01, 0x20, 0x02, 0x20, 0x03, 0xfc, 20],
      exportName: "sub128",
    },
    {
      params: [I64, I64],
      results: [I64, I64],
      body: [0x20, 0x00, 0x20, 0x01, 0xfc, 21],
      exportName: "mul_wide_s",
    },
    {
      params: [I64, I64],
      results: [I64, I64],
      body: [0x20, 0x00, 0x20, 0x01, 0xfc, 22],
      exportName: "mul_wide_u",
    },
  ]);
}

function toHexLines(bytes: readonly number[]): string {
  const parts: string[] = [];
  for (let i = 0; i < bytes.length; i++) parts.push((bytes[i] as number).toString(16).padStart(2, "0"));
  return `0000: ${parts.join(" ")}\n`;
}

// ---------------------------------------------------------------------------
// Portable 128-bit specs shared identically across wasm32, x86-64, and arm64
// ---------------------------------------------------------------------------

function makeAddSub128Spec(isSub: boolean): unknown {
  // lo = a_lo +/- b_lo (mod 2^64)
  // carry/borrow = isSub ? (a_lo <u b_lo ? 1 : 0) : ((a_lo + b_lo) <u a_lo ? 1 : 0)
  // hi = isSub ? (a_hi - b_hi - borrow) : (a_hi + b_hi + carry)
  const op = isSub ? "sub" : "add";
  const aLo = { op: "param", name: "a_lo" };
  const aHi = { op: "param", name: "a_hi" };
  const bLo = { op: "param", name: "b_lo" };
  const bHi = { op: "param", name: "b_hi" };
  const loExpr = { op, a: aLo, b: bLo };
  const cfCond = isSub
    ? { op: "ult", a: aLo, b: bLo }
    : { op: "ult", a: loExpr, b: aLo };
  const cfVal = { op: "ite", cond: cfCond, then: { op: "lit", sort: "u64", v: 1 }, else: { op: "lit", sort: "u64", v: 0 } };
  const hiExpr = { op, a: { op, a: aHi, b: bHi }, b: cfVal };
  return {
    schema: "zerolang-spec-v1",
    params: [
      { name: "a_lo", kind: "int", sort: "u64" },
      { name: "a_hi", kind: "int", sort: "u64" },
      { name: "b_lo", kind: "int", sort: "u64" },
      { name: "b_hi", kind: "int", sort: "u64" },
    ],
    returns: [
      { name: "lo", sort: "u64" },
      { name: "hi", sort: "u64" },
    ],
    requires: [],
    ensures: [
      { op: "mem_unchanged_all" },
      { op: "eq", a: { op: "result", name: "lo" }, b: loExpr },
      { op: "eq", a: { op: "result", name: "hi" }, b: hiExpr },
    ],
  };
}

function makeMulWideLoSpec(): unknown {
  // Unconstrained 64x64 -> exact low 64 bits across all 2^128 pairs (a, b).
  const a = { op: "param", name: "a" };
  const b = { op: "param", name: "b" };
  return {
    schema: "zerolang-spec-v1",
    params: [
      { name: "a", kind: "int", sort: "u64" },
      { name: "b", kind: "int", sort: "u64" },
    ],
    returns: [
      { name: "lo", sort: "u64" },
      { name: "hi", sort: "u64" },
    ],
    requires: [],
    ensures: [
      { op: "mem_unchanged_all" },
      { op: "eq", a: { op: "result", name: "lo" }, b: { op: "mul", a, b } },
    ],
  };
}

function makeMulWideShiftSpec(signed: boolean, highBit: boolean = false): unknown {
  // Exact 128-bit `(lo, hi)` across all 2^64 values of `a`:
  // - `highBit = false` (`b = 2^32`): `lo = a << 32`, `hi = signed ? (a >>s 32) : (a >>> 32)`
  // - `highBit = true`  (`b = 2^63` unsigned / `-2^63` signed):
  //     unsigned: `lo = a << 63`, `hi = a >>> 1`
  //     signed  : `lo = a << 63`, `hi = 0 - ((a >>s 1) + (a & 1))` (covers INT64_MIN * INT64_MIN = +2^126)
  const a = { op: "param", name: "a" };
  const b = { op: "param", name: "b" };
  const zero = { op: "lit", sort: "u64", v: 0 };
  const one = { op: "lit", sort: "u64", v: 1 };
  const bLit = highBit
    ? { op: "lit", sort: "u64", v: "0x8000000000000000" }
    : { op: "lit", sort: "u64", v: "0x100000000" };
  const loWant = highBit
    ? { op: "shl", a, b: { op: "lit", sort: "u64", v: 63 } }
    : { op: "shl", a, b: { op: "lit", sort: "u64", v: 32 } };
  const hiWant = highBit
    ? signed
      ? { op: "sub", a: zero, b: { op: "add", a: { op: "ashr", a, b: one }, b: { op: "bitand", a, b: one } } }
      : { op: "lshr", a, b: one }
    : signed
      ? { op: "ashr", a, b: { op: "lit", sort: "u64", v: 32 } }
      : { op: "lshr", a, b: { op: "lit", sort: "u64", v: 32 } };

  return {
    schema: "zerolang-spec-v1",
    params: [
      { name: "a", kind: "int", sort: "u64" },
      { name: "b", kind: "int", sort: "u64" },
    ],
    returns: [
      { name: "lo", sort: "u64" },
      { name: "hi", sort: "u64" },
    ],
    requires: [{ op: "eq", a: b, b: bLit }],
    ensures: [
      { op: "mem_unchanged_all" },
      { op: "eq", a: { op: "result", name: "lo" }, b: loWant },
      { op: "eq", a: { op: "result", name: "hi" }, b: hiWant },
    ],
  };
}

// ---------------------------------------------------------------------------
// 1. Decode, dual-decoder lockstep, and opt-in feature gating
// ---------------------------------------------------------------------------

test("all 4 Wide Arithmetic opcodes decode in dual-decoder lockstep when opted in, and fail closed otherwise", () => {
  const parsed = parseWasmFeaturesArg("wide-arithmetic");
  assert.deepEqual(parsed, { ok: true, features: WIDE_FEATURES });

  // Stream with minimal LEB128 (19..22) plus legal non-minimal 3-byte LEB128 for 19 (0x93 0x80 0x00)
  const stream = [
    0xfc, 19,
    0xfc, 20,
    0xfc, 21,
    0xfc, 22,
    0xfc, 0x93, 0x80, 0x00,
    0x0b,
  ];

  // Default (empty features): both decoders refuse with requiredFeature = "wide-arithmetic"
  const dOff = decodeWasmInstructions(stream);
  assert.equal(dOff.ok, false);
  if (!dOff.ok) {
    assert.equal(dOff.code, "wasm-unknown-opcode");
    assert.equal(dOff.requiredFeature, "wide-arithmetic");
  }
  const oOff = decodeWasmInstructionsWithOracle(stream);
  assert.equal(oOff.ok, false);
  const xOff = crossCheckWasmInstructions(stream);
  assert.equal(xOff.ok, false);
  if (!xOff.ok) assert.notEqual(xOff.code, "decoder-disagreement");

  // Opted in: both decoders agree bit-for-bit on mnemonics, lengths, and offsets
  const dOn = decodeWasmInstructions(stream, { features: WIDE_FEATURES });
  assert.equal(dOn.ok, true, dOn.ok ? "" : dOn.message);
  if (dOn.ok) {
    assert.deepEqual(
      dOn.insns.map((i) => i.mnemonic),
      ["i64.add128", "i64.sub128", "i64.mul_wide_s", "i64.mul_wide_u", "i64.add128", "end"],
    );
    assert.equal(dOn.insns[0]!.length, 2);
    assert.equal(dOn.insns[4]!.length, 4);
    assert.equal(dOn.insns[0]!.simd, false);
    assert.equal(dOn.insns[0]!.category, "numeric");
  }
  const oOn = decodeWasmInstructionsWithOracle(stream, { features: WIDE_FEATURES });
  assert.equal(oOn.ok, true, oOn.ok ? "" : oOn.message);
  const xOn = crossCheckWasmInstructions(stream, undefined, { features: WIDE_FEATURES });
  assert.equal(xOn.ok, true, xOn.ok ? "" : xOn.code);

  // Unassigned 0xfc sub-opcodes (18 and 23) MUST remain refused even when wide-arithmetic is enabled
  for (const badSub of [18, 23, 0xff]) {
    const badStream = [0xfc, ...encodeU32Leb(badSub), 0x0b];
    const bd = decodeWasmInstructions(badStream, { features: WIDE_FEATURES });
    assert.equal(bd.ok, false, `0xfc ${badSub} must stay refused`);
    if (!bd.ok) {
      assert.equal(bd.code, "wasm-unknown-opcode");
      assert.equal(bd.requiredFeature, undefined);
    }
    const bo = decodeWasmInstructionsWithOracle(badStream, { features: WIDE_FEATURES });
    assert.equal(bo.ok, false, `oracle must refuse 0xfc ${badSub}`);
    const bx = crossCheckWasmInstructions(badStream, undefined, { features: WIDE_FEATURES });
    assert.equal(bx.ok, false);
    if (!bx.ok) assert.notEqual(bx.code, "decoder-disagreement");
  }
});

// ---------------------------------------------------------------------------
// 2. Validation & static verifier (positive + negative)
// ---------------------------------------------------------------------------

test("all validators and static verifier accept valid Wide Arithmetic modules and reject invalid arity/types/const-expr", () => {
  const mod = buildWideModule();
  const modBytes = Array.from(mod);

  // Without feature: refused everywhere
  assert.equal(decodeWasmModule(modBytes).ok, false);
  assert.equal(decodeWasmModuleWithOracle(modBytes).ok, false);
  assert.equal(crossCheckWasmModule(modBytes).ok, false);
  assert.equal(validateWasmModuleBytes(modBytes, { profile: WASM32_LEAF_PROFILE }).ok, false);
  assert.equal(verifyWasmModuleLeaf(modBytes, { profile: WASM32_LEAF_PROFILE }).ok, false);

  // With feature: valid across leaf (no SIMD!), SIMD, strict kernel, and wasm64 leaf profiles
  assert.equal(crossCheckWasmModule(modBytes, undefined, { features: WIDE_FEATURES }).ok, true);
  for (const profile of [WASM32_LEAF_PROFILE, WASM32_SIMD_PROFILE, WASM32_KERNEL_PROFILE]) {
    const v = validateWasmModuleBytes(modBytes, { profile, features: WIDE_FEATURES });
    assert.equal(v.ok, true, `${profile.id} validate failed: ${v.ok ? "" : v.message}`);
    const l = verifyWasmModuleLeaf(modBytes, { profile, features: WIDE_FEATURES });
    assert.equal(l.ok, true, `${profile.id} verify failed: ${l.ok ? "" : l.message}`);
  }

  // wasm64 module with wide arithmetic validates and verifies under WASM64_LEAF_PROFILE
  const mod64 = buildModule(
    [
      {
        params: [I64, I64],
        results: [I64, I64],
        body: [0x20, 0x00, 0x20, 0x01, 0xfc, 22],
        exportName: "mul_u",
      },
    ],
    { memory64: true },
  );
  assert.equal(validateWasmModuleBytes(Array.from(mod64), { profile: WASM64_LEAF_PROFILE, features: WIDE_FEATURES }).ok, true);
  assert.equal(verifyWasmModuleLeaf(Array.from(mod64), { profile: WASM64_LEAF_PROFILE, features: WIDE_FEATURES }).ok, true);

  // Standalone raw leaf body verification (`verifyWasmLeaf`)
  const rawLeafBody = [0x00, 0x20, 0x00, 0x20, 0x01, 0xfc, 21, 0x0b];
  assert.equal(
    verifyWasmLeaf(rawLeafBody, {
      profile: WASM32_LEAF_PROFILE,
      signature: { params: ["i64", "i64"], results: ["i64", "i64"] },
      features: WIDE_FEATURES,
    }).ok,
    true,
  );
  assert.equal(
    verifyWasmLeaf(rawLeafBody, {
      profile: WASM32_LEAF_PROFILE,
      signature: { params: ["i64", "i64"], results: ["i64", "i64"] },
      features: EMPTY_WASM_FEATURES,
    }).ok,
    false,
  );

  // Polymorphic unreachable stack validates cleanly
  const polyMod = buildModule([
    { params: [], results: [I64, I64], body: [0x00, 0xfc, 19], exportName: "poly" },
  ]);
  assert.equal(validateWasmModuleBytes(Array.from(polyMod), { profile: WASM32_LEAF_PROFILE, features: WIDE_FEATURES }).ok, true);

  // Interpreter validator refuses pre-decoded wide-arithmetic module when feature flag is omitted
  const interpDec = decodeInterpWasmModule(mod, { features: WIDE_FEATURES });
  assert.equal(interpDec.ok, true);
  if (interpDec.ok) {
    assert.equal(validateInterpWasmModule(interpDec.module, EMPTY_WASM_FEATURES).ok, false);
    assert.equal(validateInterpWasmModule(interpDec.module, WIDE_FEATURES).ok, true);
  }

  // Negative validation cases (both validators + static verifier must fail closed)
  const negativeMods: { name: string; mod: Uint8Array }[] = [
    {
      name: "add128 underflow (3 args)",
      mod: buildModule([{ params: [I64, I64, I64], results: [I64, I64], body: [0x20, 0x00, 0x20, 0x01, 0x20, 0x02, 0xfc, 19] }]),
    },
    {
      name: "sub128 wrong operand type (i32 in slot 3)",
      mod: buildModule([{ params: [I64, I64, I64, I32], results: [I64, I64], body: [0x20, 0x00, 0x20, 0x01, 0x20, 0x02, 0x20, 0x03, 0xfc, 20] }]),
    },
    {
      name: "mul_wide_s underflow (1 arg)",
      mod: buildModule([{ params: [I64], results: [I64, I64], body: [0x20, 0x00, 0xfc, 21] }]),
    },
    {
      name: "mul_wide_u wrong operand type (i32)",
      mod: buildModule([{ params: [I32, I64], results: [I64, I64], body: [0x20, 0x00, 0x20, 0x01, 0xfc, 22] }]),
    },
    {
      name: "add128 wrong result count (1 result instead of 2)",
      mod: buildModule([{ params: [I64, I64, I64, I64], results: [I64], body: [0x20, 0x00, 0x20, 0x01, 0x20, 0x02, 0x20, 0x03, 0xfc, 19] }]),
    },
    {
      name: "mul_wide_u wrong result type (i64, i32)",
      mod: buildModule([{ params: [I64, I64], results: [I64, I32], body: [0x20, 0x00, 0x20, 0x01, 0xfc, 22] }]),
    },
    {
      name: "const expression using i64.add128 must be refused",
      mod: buildModule(
        [{ params: [], results: [], body: [] }],
        {
          globals: [[I64, 0x00, 0x42, 0x00, 0x42, 0x00, 0x42, 0x00, 0x42, 0x00, 0xfc, 19, 0x1a, 0x0b]],
        },
      ),
    },
  ];
  for (const neg of negativeMods) {
    const b = Array.from(neg.mod);
    assert.equal(
      validateWasmModuleBytes(b, { profile: WASM32_LEAF_PROFILE, features: WIDE_FEATURES }).ok,
      false,
      `${neg.name}: validateWasmModuleBytes must refuse`,
    );
    const id = decodeInterpWasmModule(neg.mod, { features: WIDE_FEATURES });
    if (id.ok) {
      assert.equal(
        validateInterpWasmModule(id.module, WIDE_FEATURES).ok,
        false,
        `${neg.name}: interp validator must refuse`,
      );
    }
    assert.equal(
      verifyWasmModuleLeaf(b, { profile: WASM32_LEAF_PROFILE, features: WIDE_FEATURES }).ok,
      false,
      `${neg.name}: verifyWasmModuleLeaf must refuse`,
    );
  }
});

// ---------------------------------------------------------------------------
// 3. Interpreter exactness against 128-bit BigInt reference (edge cases + PRNG)
// ---------------------------------------------------------------------------

test("interpreter executes i64.add128, i64.sub128, i64.mul_wide_s, and i64.mul_wide_u bit-for-bit against BigInt", () => {
  const mod = buildWideModule();
  const dec = decodeInterpWasmModule(mod, { features: WIDE_FEATURES });
  assert.equal(dec.ok, true, dec.ok ? "" : dec.error);
  if (!dec.ok) return;
  const instRes = instantiateModule(dec.module, {
    limits: null,
    imports: null,
    hooks: null,
    features: WIDE_FEATURES,
  });
  assert.equal(instRes.ok, true, instRes.ok ? "" : instRes.detail);
  if (!instRes.ok) return;
  const inst = instRes.instance;

  const MASK64 = (1n << 64n) - 1n;
  const MASK128 = (1n << 128n) - 1n;
  const EDGE64: readonly bigint[] = [
    0n,
    1n,
    2n,
    0xffffffffn,
    0x1_00000000n,
    0x7fffffff_ffffffffn,
    0x80000000_00000000n,
    0xffffffff_00000000n,
    0xffffffff_fffffffen,
    0xffffffff_ffffffffn,
  ];

  // Deterministic xorshift64* PRNG for broad 64-bit / 128-bit coverage
  let seed = 0x9e3779b97f4a7c15n;
  function nextU64(): bigint {
    seed ^= (seed >> 12n) & MASK64;
    seed ^= (seed << 25n) & MASK64;
    seed ^= (seed >> 27n) & MASK64;
    return (seed * 0x2545f4914f6cdd1dn) & MASK64;
  }

  function checkAddSub(aLo: bigint, aHi: bigint, bLo: bigint, bHi: bigint): void {
    const a128 = (aHi << 64n) | aLo;
    const b128 = (bHi << 64n) | bLo;
    const args = [u64ToWasmVal(aLo), u64ToWasmVal(aHi), u64ToWasmVal(bLo), u64ToWasmVal(bHi)];

    const rAdd = callExport(inst, "add128", args);
    assert.equal(rAdd.status, "returned");
    if (rAdd.status === "returned") {
      const want = (a128 + b128) & MASK128;
      assert.equal(rAdd.values.length, 2);
      assert.equal(wasmValToU64(rAdd.values[0]!), want & MASK64);
      assert.equal(wasmValToU64(rAdd.values[1]!), want >> 64n);
    }

    const rSub = callExport(inst, "sub128", args);
    assert.equal(rSub.status, "returned");
    if (rSub.status === "returned") {
      const want = (a128 - b128) & MASK128;
      assert.equal(rSub.values.length, 2);
      assert.equal(wasmValToU64(rSub.values[0]!), want & MASK64);
      assert.equal(wasmValToU64(rSub.values[1]!), want >> 64n);
    }
  }

  function checkMul(a: bigint, b: bigint): void {
    const args = [u64ToWasmVal(a), u64ToWasmVal(b)];

    const rU = callExport(inst, "mul_wide_u", args);
    assert.equal(rU.status, "returned");
    if (rU.status === "returned") {
      const want = (a * b) & MASK128;
      assert.equal(rU.values.length, 2);
      assert.equal(wasmValToU64(rU.values[0]!), want & MASK64);
      assert.equal(wasmValToU64(rU.values[1]!), want >> 64n);
    }

    const rS = callExport(inst, "mul_wide_s", args);
    assert.equal(rS.status, "returned");
    if (rS.status === "returned") {
      const sa = BigInt.asIntN(64, a);
      const sb = BigInt.asIntN(64, b);
      const want = BigInt.asUintN(128, sa * sb);
      assert.equal(rS.values.length, 2);
      assert.equal(wasmValToU64(rS.values[0]!), want & MASK64);
      assert.equal(wasmValToU64(rS.values[1]!), want >> 64n);
    }
  }

  // All 10x10 edge pairs for mul_wide_{u,s} and targeted 128-bit carry/borrow corners
  for (const a of EDGE64) {
    for (const b of EDGE64) {
      checkMul(a, b);
      checkAddSub(a, b, b, a);
      checkAddSub(a, 0n, b, 0n);
      checkAddSub(a, MASK64, b, 0n);
      checkAddSub(0n, a, b, 0n);
    }
  }

  // 200 deterministic PRNG vectors each
  for (let i = 0; i < 200; i++) {
    checkAddSub(nextU64(), nextU64(), nextU64(), nextU64());
    checkMul(nextU64(), nextU64());
  }
});

// ---------------------------------------------------------------------------
// 4. SMT Prover semantics on wasm32 + negative refutations (Z3)
// ---------------------------------------------------------------------------

test("SMT prover proves all 4 Wide Arithmetic instructions on wasm32 and refutes buggy implementations", { skip: !HAS_Z3 }, () => {
  const mod = Array.from(buildWideModule());

  const specs: { fn: string; spec: unknown }[] = [
    { fn: "add128", spec: makeAddSub128Spec(false) },
    { fn: "sub128", spec: makeAddSub128Spec(true) },
    { fn: "mul_wide_u", spec: makeMulWideLoSpec() },
    { fn: "mul_wide_u", spec: makeMulWideShiftSpec(false, false) },
    { fn: "mul_wide_u", spec: makeMulWideShiftSpec(false, true) },
    { fn: "mul_wide_s", spec: makeMulWideLoSpec() },
    { fn: "mul_wide_s", spec: makeMulWideShiftSpec(true, false) },
    { fn: "mul_wide_s", spec: makeMulWideShiftSpec(true, true) },
  ];

  for (const entry of specs) {
    const parsed = parseAndValidateSpec(JSON.stringify(entry.spec), null);
    assert.equal(parsed.ok, true, `${entry.fn} spec invalid: ${parsed.ok ? "" : parsed.message}`);
    if (!parsed.ok) return;

    // Without feature -> fails closed
    const noFeat = emitWasm32ProofVcs(mod, entry.fn, parsed.spec, null);
    assert.equal(noFeat.ok, false, `${entry.fn}: prover must fail closed without wide-arithmetic feature`);

    // With feature -> VCs emit and Z3 proves unsat
    const emitted = emitWasm32ProofVcs(mod, entry.fn, parsed.spec, null, false, { features: WIDE_FEATURES });
    assert.equal(emitted.ok, true, `${entry.fn}: emit failed: ${emitted.ok ? "" : emitted.message}`);
    if (!emitted.ok) return;
    proveAllVcsUnsat(emitted.vcs);
  }

  // Negative 1: missing carry (plain i64.add on lo and hi separately) refuted against add128 spec
  const addNoCarry = Array.from(
    buildModule([
      {
        params: [I64, I64, I64, I64],
        results: [I64, I64],
        body: [0x20, 0x00, 0x20, 0x02, 0x7c, 0x20, 0x01, 0x20, 0x03, 0x7c],
        exportName: "bad_add",
      },
    ]),
  );
  const addSpec = parseAndValidateSpec(JSON.stringify(makeAddSub128Spec(false)), null);
  assert.equal(addSpec.ok, true);
  if (addSpec.ok) {
    const badEmitted = emitWasm32ProofVcs(addNoCarry, "bad_add", addSpec.spec, null, false, { features: WIDE_FEATURES });
    assert.equal(badEmitted.ok, true);
    if (badEmitted.ok) {
      const proofVcs = badEmitted.vcs.filter((v) => v.kind === "proof");
      assert.ok(proofVcs.some((v) => runZ3(v.smt2) === "sat"), "missing-carry add128 MUST be refuted (sat)");
    }
  }

  // Negative 2: mul_wide_u proved against mul_wide_s spec MUST be refuted
  const mulSSpec = parseAndValidateSpec(JSON.stringify(makeMulWideShiftSpec(true, false)), null);
  assert.equal(mulSSpec.ok, true);
  if (mulSSpec.ok) {
    const wrongSign = emitWasm32ProofVcs(mod, "mul_wide_u", mulSSpec.spec, null, false, { features: WIDE_FEATURES });
    assert.equal(wrongSign.ok, true);
    if (wrongSign.ok) {
      const proofVcs = wrongSign.vcs.filter((v) => v.kind === "proof");
      assert.ok(proofVcs.some((v) => runZ3(v.smt2) === "sat"), "mul_wide_u against mul_wide_s spec MUST be refuted (sat)");
    }
  }
});

// ---------------------------------------------------------------------------
// 5. Cross-arch equivalence proofs: identical specs on x86-64 and arm64
// ---------------------------------------------------------------------------

test("identical 128-bit wide-arithmetic specs prove on x86-64 (ADD/ADC, SUB/SBB, MUL/IMUL) and arm64 (ADDS/ADC, SUBS/SBC, MUL+UMULH/SMULH)", { skip: !HAS_Z3 }, () => {
  // System V AMD64: (rdi=a_lo, rsi=a_hi, rdx=b_lo, rcx=b_hi) -> (rax=lo, rdx=hi)
  const x64Cases: { name: string; bytes: number[]; spec: unknown }[] = [
    {
      name: "x64 add128 (ADD+ADC)",
      // mov rax, rdi; add rax, rdx; mov rdx, rsi; adc rdx, rcx; ret
      bytes: [0x48, 0x89, 0xf8, 0x48, 0x01, 0xd0, 0x48, 0x89, 0xf2, 0x48, 0x11, 0xca, 0xc3],
      spec: makeAddSub128Spec(false),
    },
    {
      name: "x64 sub128 (SUB+SBB)",
      // mov rax, rdi; sub rax, rdx; mov rdx, rsi; sbb rdx, rcx; ret
      bytes: [0x48, 0x89, 0xf8, 0x48, 0x29, 0xd0, 0x48, 0x89, 0xf2, 0x48, 0x19, 0xca, 0xc3],
      spec: makeAddSub128Spec(true),
    },
    {
      name: "x64 mul_wide_u (MUL 128-bit, b=2^32)",
      // mov rax, rdi; mul rsi; ret
      bytes: [0x48, 0x89, 0xf8, 0x48, 0xf7, 0xe6, 0xc3],
      spec: makeMulWideShiftSpec(false, false),
    },
    {
      name: "x64 mul_wide_u (MUL 128-bit, b=2^63)",
      bytes: [0x48, 0x89, 0xf8, 0x48, 0xf7, 0xe6, 0xc3],
      spec: makeMulWideShiftSpec(false, true),
    },
    {
      name: "x64 mul_wide_s (IMUL 128-bit, b=2^32)",
      // mov rax, rdi; imul rsi; ret
      bytes: [0x48, 0x89, 0xf8, 0x48, 0xf7, 0xee, 0xc3],
      spec: makeMulWideShiftSpec(true, false),
    },
    {
      name: "x64 mul_wide_s (IMUL 128-bit, b=-2^63)",
      bytes: [0x48, 0x89, 0xf8, 0x48, 0xf7, 0xee, 0xc3],
      spec: makeMulWideShiftSpec(true, true),
    },
  ];

  for (const c of x64Cases) {
    const v = verifyLeaf(c.bytes, FUNC_V3_PROFILE);
    assert.equal(v.ok, true, `${c.name}: verifyLeaf failed: ${v.code} ${v.message}`);
    const parsed = parseAndValidateSpec(JSON.stringify(c.spec), null);
    assert.equal(parsed.ok, true);
    if (!parsed.ok) return;
    const emitted = emitX64ProofVcs(c.bytes, parsed.spec, null);
    assert.equal(emitted.ok, true, `${c.name}: emitX64ProofVcs failed: ${emitted.ok ? "" : emitted.message}`);
    if (!emitted.ok) return;
    proveAllVcsUnsat(emitted.vcs);
  }

  // AAPCS64: (x0=a_lo, x1=a_hi, x2=b_lo, x3=b_hi) -> (x0=lo, x1=hi)
  const arm64Cases: { name: string; bytes: number[]; spec: unknown }[] = [
    {
      name: "arm64 add128 (ADDS+ADC)",
      // adds x0, x0, x2; adc x1, x1, x3; ret
      bytes: [0x00, 0x00, 0x02, 0xab, 0x21, 0x00, 0x03, 0x9a, 0xc0, 0x03, 0x5f, 0xd6],
      spec: makeAddSub128Spec(false),
    },
    {
      name: "arm64 sub128 (SUBS+SBC)",
      // subs x0, x0, x2; sbc x1, x1, x3; ret
      bytes: [0x00, 0x00, 0x02, 0xeb, 0x21, 0x00, 0x03, 0xda, 0xc0, 0x03, 0x5f, 0xd6],
      spec: makeAddSub128Spec(true),
    },
    {
      name: "arm64 mul_wide_u (UMULH+MUL, b=2^32)",
      // umulh x2, x0, x1; mul x0, x0, x1; mov x1, x2; ret
      bytes: [0x02, 0x7c, 0xc1, 0x9b, 0x00, 0x7c, 0x01, 0x9b, 0xe1, 0x03, 0x02, 0xaa, 0xc0, 0x03, 0x5f, 0xd6],
      spec: makeMulWideShiftSpec(false, false),
    },
    {
      name: "arm64 mul_wide_u (UMULH+MUL, b=2^63)",
      bytes: [0x02, 0x7c, 0xc1, 0x9b, 0x00, 0x7c, 0x01, 0x9b, 0xe1, 0x03, 0x02, 0xaa, 0xc0, 0x03, 0x5f, 0xd6],
      spec: makeMulWideShiftSpec(false, true),
    },
    {
      name: "arm64 mul_wide_s (SMULH+MUL, b=2^32)",
      // smulh x2, x0, x1; mul x0, x0, x1; mov x1, x2; ret
      bytes: [0x02, 0x7c, 0x41, 0x9b, 0x00, 0x7c, 0x01, 0x9b, 0xe1, 0x03, 0x02, 0xaa, 0xc0, 0x03, 0x5f, 0xd6],
      spec: makeMulWideShiftSpec(true, false),
    },
    {
      name: "arm64 mul_wide_s (SMULH+MUL, b=-2^63)",
      bytes: [0x02, 0x7c, 0x41, 0x9b, 0x00, 0x7c, 0x01, 0x9b, 0xe1, 0x03, 0x02, 0xaa, 0xc0, 0x03, 0x5f, 0xd6],
      spec: makeMulWideShiftSpec(true, true),
    },
  ];

  for (const c of arm64Cases) {
    const v = verifyLeaf(c.bytes, FUNC_ARM64_V2_PROFILE);
    assert.equal(v.ok, true, `${c.name}: verifyLeaf failed: ${v.code} ${v.message}`);
    const parsed = parseAndValidateSpec(JSON.stringify(c.spec), null);
    assert.equal(parsed.ok, true);
    if (!parsed.ok) return;
    const emitted = emitArm64ProofVcs(c.bytes, parsed.spec, null);
    assert.equal(emitted.ok, true, `${c.name}: emitArm64ProofVcs failed: ${emitted.ok ? "" : emitted.message}`);
    if (!emitted.ok) return;
    proveAllVcsUnsat(emitted.vcs);
  }
});

// ---------------------------------------------------------------------------
// 6. CLI end-to-end checks under active binary (Node and dist/zero)
// ---------------------------------------------------------------------------

test("CLI tools (validate-wasm, verify-wasm-leaf, trace, disassemble, prove) enforce --wasm-features wide-arithmetic", () => {
  const tmp = mkdtempSync(join(tmpdir(), "zl-wide-arith-cli-"));
  try {
    const mod = buildWideModule();
    const wasmPath = join(tmp, "wide.wasm");
    const hexPath = join(tmp, "wide.hex");
    const specPath = join(tmp, "add128.spec.json");
    writeFileSync(wasmPath, mod);
    writeFileSync(hexPath, toHexLines(Array.from(mod)));
    writeFileSync(specPath, JSON.stringify(makeAddSub128Spec(false), null, 2));

    // validate-wasm: refused without flag, accepted with flag
    const valOff = runCli(["validate-wasm", "--wasm", wasmPath, "--target", "wasm32-core"]);
    assert.equal(valOff.status, 1);
    const valOffJson = JSON.parse(valOff.stdout) as { ok: boolean; code: string };
    assert.equal(valOffJson.ok, false);
    assert.equal(valOffJson.code, "wasm-unknown-opcode");

    const valOn = runCli(["validate-wasm", "--wasm", wasmPath, "--target", "wasm32-core", "--wasm-features", "wide-arithmetic"]);
    assert.equal(valOn.status, 0, valOn.stdout + valOn.stderr);

    // verify-wasm-leaf: refused without flag, accepted with flag
    const verOff = runCli(["verify-wasm-leaf", "--wasm", wasmPath, "--target", "wasm32-core"]);
    assert.equal(verOff.status, 1);

    const verOn = runCli(["verify-wasm-leaf", "--wasm", wasmPath, "--target", "wasm32-core", "--wasm-features", "wide-arithmetic"]);
    assert.equal(verOn.status, 0, verOn.stdout + verOn.stderr);

    // disassemble: refused without flag, prints exact mnemonics with flag
    const disOff = runCli(["disassemble", "--wasm", wasmPath]);
    assert.equal(disOff.status, 1);

    const disOn = runCli(["disassemble", "--wasm", wasmPath, "--wasm-features", "wide-arithmetic"]);
    assert.equal(disOn.status, 0, disOn.stdout + disOn.stderr);
    assert.match(disOn.stdout, /i64\.add128/);
    assert.match(disOn.stdout, /i64\.sub128/);
    assert.match(disOn.stdout, /i64\.mul_wide_s/);
    assert.match(disOn.stdout, /i64\.mul_wide_u/);

    // trace: refused without flag, computes exact 128-bit sum with carry when enabled
    const trOff = runCli([
      "trace", "--wasm", wasmPath, "--invoke", "add128",
      "--arg", "i64:-1", "--arg", "i64:0", "--arg", "i64:1", "--arg", "i64:0",
    ]);
    assert.equal(trOff.status, 1);

    const trOn = runCli([
      "trace", "--wasm", wasmPath, "--wasm-features", "wide-arithmetic", "--invoke", "add128",
      "--arg", "i64:-1", "--arg", "i64:0", "--arg", "i64:1", "--arg", "i64:0",
    ]);
    assert.equal(trOn.status, 0, trOn.stdout + trOn.stderr);
    const trJson = JSON.parse(trOn.stdout) as { ok: boolean; status: string; values: { type: string; dec: string }[] };
    assert.equal(trJson.ok, true);
    assert.equal(trJson.status, "returned");
    assert.equal(trJson.values.length, 2);
    assert.equal(trJson.values[0]!.dec, "0");
    assert.equal(trJson.values[1]!.dec, "1");

    // prove CLI (when z3 is present): refused without flag, PROVED with flag
    if (HAS_Z3) {
      const prOff = runCli([
        "--experimental=prove", "prove",
        "--target", "wasm32",
        "--hex", hexPath,
        "--func", "add128",
        "--spec", specPath,
      ]);
      assert.notEqual(prOff.status, 0);

      const prOn = runCli([
        "--experimental=prove", "prove",
        "--target", "wasm32",
        "--wasm-features", "wide-arithmetic",
        "--hex", hexPath,
        "--func", "add128",
        "--spec", specPath,
      ]);
      assert.equal(prOn.status, 0, prOn.stdout + prOn.stderr);
      const prJson = JSON.parse(prOn.stdout) as { ok: boolean; verdict: string };
      assert.equal(prJson.ok, true);
      assert.equal(prJson.verdict, "PROVED");
    }
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

// ---------------------------------------------------------------------------
// 7. Security & review regressions: multi-value relaxed-SIMD ret1 divergence
//    and cooperative-thread (`--workers`) feature forwarding
// ---------------------------------------------------------------------------

test("multi-value relaxed-SIMD parameter-independence check catches divergence hidden in ret1+ and proves independent ret1", { skip: !HAS_Z3 }, () => {
  const RELAXED_FEATURES: WasmFeatureSet = { tailCall: false, relaxedSimd: true, wideArithmetic: false };
  // (param idx: i32) -> (result r0: i32, r1: i32):
  //   r0 = 0 (always identical across engines)
  //   r1 = i8x16.extract_lane_u 0 (i8x16.relaxed_swizzle(i8x16.splat(42), i8x16.splat(idx)))
  // When 16 <= (idx & 0xff) <= 127, r1 diverges between 0 (ARM64 TBL) and 42 (x86 PSHUFB-masked).
  const mod = buildModule([
    {
      params: [I32],
      results: [I32, I32],
      body: [
        0x41, 0x00,             // i32.const 0 (ret0)
        0x41, 0x2a,             // i32.const 42
        0xfd, 0x0f,             // i8x16.splat
        0x20, 0x00,             // local.get 0 (idx)
        0xfd, 0x0f,             // i8x16.splat
        0xfd, 0x80, 0x02,       // i8x16.relaxed_swizzle (0x100)
        0xfd, 0x16, 0x00,       // i8x16.extract_lane_u 0 (ret1)
      ],
      exportName: "ret1_div",
    },
  ]);

  // Spec asserts only r0 == 0 (trivially true on every engine), leaving r1 unconstrained:
  // without checking ret1 in relaxed divergence queries, this would falsely pass!
  const leakySpecObj = {
    schema: "zerolang-spec-v1",
    params: [{ name: "idx", kind: "int", sort: "u32" }],
    returns: [
      { name: "r0", sort: "u32" },
      { name: "r1", sort: "u32" },
    ],
    requires: [],
    ensures: [
      { op: "mem_unchanged_all" },
      { op: "eq", a: { op: "result", name: "r0" }, b: { op: "lit", sort: "u32", v: 0 } },
    ],
  };
  const parsedLeaky = parseAndValidateSpec(JSON.stringify(leakySpecObj), null);
  assert.equal(parsedLeaky.ok, true, parsedLeaky.ok ? "" : parsedLeaky.message);
  if (!parsedLeaky.ok) return;

  // Direct VC check: must emit a ret1 return-divergence query and Z3 must find a diverging witness (sat)
  const emittedLeaky = emitWasm32ProofVcs(Array.from(mod), "ret1_div", parsedLeaky.spec, null, false, {
    features: RELAXED_FEATURES,
  });
  assert.equal(emittedLeaky.ok, true, emittedLeaky.ok ? "" : emittedLeaky.message);
  if (!emittedLeaky.ok) return;
  const divQueries = emittedLeaky.relaxedDivergencePlan?.queries ?? [];
  const ret1Query = divQueries.find((q) => q.name.includes("_ret1"));
  assert.ok(ret1Query !== undefined, "expected relaxed divergence query covering ret1");
  assert.equal(runZ3(ret1Query.smt2), "sat", "ret1 divergence MUST be satisfiable across hardware choices");

  // End-to-end CLI check: `zero prove` fails closed on ret1-only divergence, and PROVES when idx < 16
  const tmp = mkdtempSync(join(tmpdir(), "zl-wide-ret1-div-"));
  try {
    const hexPath = join(tmp, "ret1_div.hex");
    const leakySpecPath = join(tmp, "leaky.spec.json");
    const safeSpecPath = join(tmp, "safe.spec.json");
    writeFileSync(hexPath, toHexLines(Array.from(mod)));
    writeFileSync(leakySpecPath, JSON.stringify(leakySpecObj, null, 2));
    writeFileSync(
      safeSpecPath,
      JSON.stringify(
        {
          ...leakySpecObj,
          requires: [{ op: "ult", a: { op: "param", name: "idx" }, b: { op: "lit", sort: "u32", v: 16 } }],
          ensures: [
            { op: "mem_unchanged_all" },
            { op: "eq", a: { op: "result", name: "r0" }, b: { op: "lit", sort: "u32", v: 0 } },
            { op: "eq", a: { op: "result", name: "r1" }, b: { op: "lit", sort: "u32", v: 42 } },
          ],
        },
        null,
        2,
      ),
    );

    const cliLeaky = runCli([
      "--experimental=prove", "prove",
      "--target", "wasm32",
      "--wasm-features", "relaxed-simd",
      "--hex", hexPath,
      "--func", "ret1_div",
      "--spec", leakySpecPath,
    ]);
    assert.notEqual(cliLeaky.status, 0, "prove CLI must fail closed when only ret1 diverges across engines");
    const leakyJson = JSON.parse(cliLeaky.stdout) as { ok: boolean; verdict?: string; code?: string };
    assert.equal(leakyJson.ok, false);
    assert.notEqual(leakyJson.verdict, "PROVED");

    const cliSafe = runCli([
      "--experimental=prove", "prove",
      "--target", "wasm32",
      "--wasm-features", "relaxed-simd",
      "--hex", hexPath,
      "--func", "ret1_div",
      "--spec", safeSpecPath,
    ]);
    assert.equal(cliSafe.status, 0, cliSafe.stdout + cliSafe.stderr);
    const safeJson = JSON.parse(cliSafe.stdout) as { ok: boolean; verdict: string };
    assert.equal(safeJson.ok, true);
    assert.equal(safeJson.verdict, "PROVED");
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test("cooperative-thread trace (--workers) forwards --wasm-features wide-arithmetic to worker instantiation", () => {
  // Minimal threads module importing shared env.memory (limits 0x03, min=1, max=1) with a worker
  // `(param i32) -> (result i64 i64)` computing `i64.add128(0xffffffff_ffffffff, 0, tid, 0)`.
  const importSec = section(2, [
    0x01,
    ...encodeStr("env"),
    ...encodeStr("memory"),
    0x02, // memory import
    0x03, 0x01, 0x01, // shared, min=1, max=1
  ]);
  const typeSec = section(1, [0x01, 0x60, 0x01, I32, 0x02, I64, I64]);
  const funcSec = section(3, [0x01, 0x00]);
  const exportSec = section(7, [0x01, ...encodeStr("worker"), 0x00, 0x00]);
  const body = [
    0x00,             // 0 locals
    0x42, 0x7f,       // i64.const -1 (0xffffffff_ffffffff)
    0x42, 0x00,       // i64.const 0
    0x20, 0x00,       // local.get 0 (tid: i32)
    0xad,             // i64.extend_i32_u
    0x42, 0x00,       // i64.const 0
    0xfc, 19,         // i64.add128
    0x0b,             // end
  ];
  const codeSec = section(10, [0x01, ...encodeU32Leb(body.length), ...body]);
  const threadsMod = Uint8Array.from([
    0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
    ...typeSec,
    ...importSec,
    ...funcSec,
    ...exportSec,
    ...codeSec,
  ]);

  const tmp = mkdtempSync(join(tmpdir(), "zl-wide-workers-"));
  try {
    const wasmPath = join(tmp, "wide_workers.wasm");
    writeFileSync(wasmPath, threadsMod);

    // Without --wasm-features wide-arithmetic -> must fail closed
    const off = runCli(["trace", "--wasm", wasmPath, "--workers", "2", "--invoke", "worker", "--arg", "i32:1"]);
    assert.equal(off.status, 1);

    // With --wasm-features wide-arithmetic -> workers instantiate, validate, and execute cleanly
    const on = runCli([
      "trace", "--wasm", wasmPath,
      "--workers", "2",
      "--invoke", "worker",
      "--arg", "i32:1",
      "--wasm-features", "wide-arithmetic",
    ]);
    assert.equal(on.status, 0, on.stdout + on.stderr);
    const out = JSON.parse(on.stdout) as {
      ok: boolean;
      status: string;
      workers: { tid: number; status: string; values: { dec: string }[] }[];
    };
    assert.equal(out.ok, true);
    assert.equal(out.status, "completed");
    assert.equal(out.workers.length, 2);
    // Both workers compute 0xffffffff_ffffffff + 1 = (0, 1)
    for (let w = 0; w < 2; w++) {
      assert.equal(out.workers[w]!.status, "returned");
      assert.equal(out.workers[w]!.values[0]!.dec, "0");
      assert.equal(out.workers[w]!.values[1]!.dec, "1");
    }
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});
