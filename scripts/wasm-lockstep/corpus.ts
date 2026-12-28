/**
 * Lockstep differential corpus run against:
 * 1. zerolang TS interpreter (Node)
 * 2. zerolang TS interpreter compiled with `scriptc --strict`
 * 3. Wasmtime 51.0.1
 * 4. V8 (Node 24 built-in WebAssembly)
 *
 * Covers Core wasm32, Fixed-Width 128-bit SIMD, NaN bit patterns (both exact bitwise
 * preservation and WebAssembly canonical/arithmetic NaN rules), and trap edge cases.
 */
import {
  T_F32,
  T_F64,
  T_FUNCREF,
  T_I32,
  T_I64,
  T_V128,
  T_VOID,
  buildWasm,
  f32Const,
  f64Const,
  fcOp,
  feOp,
  i32Const,
  i64Const,
  simdOp,
  uleb64,
  v128ConstBytes,
  v128ConstU32,
  type BuilderFunc,
} from "./wasm-builder.ts";

export type ArgSpec =
  | { type: "i32"; value: number }
  | { type: "i64"; value: bigint };

/**
 * Result check mode per returned value:
 * - `"exact"`: exact bit-for-bit equality across all engines.
 * - `"canon-nan-f32"`: returned i32 (reinterpreted f32) must be a canonical f32 NaN (`(bits & 0x7fffffff) === 0x7fc00000`).
 * - `"arith-nan-f32"`: returned i32 (reinterpreted f32) must be an arithmetic f32 NaN (`(bits & 0x7fc00000) === 0x7fc00000`).
 * - `"canon-nan-f64"`: returned i64 (reinterpreted f64) must be a canonical f64 NaN (`(bits & 0x7fffffff_ffffffff) === 0x7ff80000_00000000`).
 * - `"arith-nan-f64"`: returned i64 (reinterpreted f64) must be an arithmetic f64 NaN (`(bits & 0x7ff80000_00000000) === 0x7ff80000_00000000`).
 */
export type ValueCheckMode =
  | "exact"
  | "canon-nan-f32"
  | "arith-nan-f32"
  | "canon-nan-f64"
  | "arith-nan-f64";

export type CorpusCase = {
  id: string;
  category: "core" | "simd" | "nan" | "trap";
  wasm: Uint8Array;
  exportName: string;
  args: readonly ArgSpec[];
  expectTrap: boolean;
  /** True when the trap happens during module instantiation rather than export invocation. */
  instantiateTrap?: boolean;
  /** Allowed trap classes for simultaneous faults where engines differ (e.g., V8 static-offset OOB vs Wasmtime unaligned). */
  expectTrapSet?: readonly string[];
  checkModes?: readonly ValueCheckMode[];
  /** Optional opt-in WebAssembly feature names required for this case (e.g. `["tail-call"]`). */
  wasmFeatures?: readonly ("tail-call" | "relaxed-simd" | "wide-arithmetic")[];
  /** Optional linear memory dump range `(offset, length)` to compare across engines (via exported helper or runner). */
  notes?: string;
};

/** Helper: append `i64x2.extract_lane 0` and `i64x2.extract_lane 1` to return a full 128-bit v128 as `(i64, i64)`. */
function v128ToI64Pair(bodyWithV128OnStack: readonly number[]): BuilderFunc {
  return {
    params: [],
    results: [T_I64, T_I64],
    locals: [[1, T_V128]],
    body: [
      ...bodyWithV128OnStack,
      0x22, 0x00, // local.tee 0
      ...simdOp(29, 0), // i64x2.extract_lane 0
      0x20, 0x00, // local.get 0
      ...simdOp(29, 1), // i64x2.extract_lane 1
    ],
  };
}

function makeCoreNumericCases(): CorpusCase[] {
  const cases: CorpusCase[] = [];

  // Module 1: i32 arithmetic, division, shifts, rotates, bit ops, sign extensions
  const i32Mod = buildWasm({
    funcs: [
      { name: "add_wrap", params: [T_I32, T_I32], results: [T_I32], body: [0x20, 0, 0x20, 1, 0x6a] },
      { name: "sub_wrap", params: [T_I32, T_I32], results: [T_I32], body: [0x20, 0, 0x20, 1, 0x6b] },
      { name: "mul_wrap", params: [T_I32, T_I32], results: [T_I32], body: [0x20, 0, 0x20, 1, 0x6c] },
      { name: "div_s", params: [T_I32, T_I32], results: [T_I32], body: [0x20, 0, 0x20, 1, 0x6d] },
      { name: "div_u", params: [T_I32, T_I32], results: [T_I32], body: [0x20, 0, 0x20, 1, 0x6e] },
      { name: "rem_s", params: [T_I32, T_I32], results: [T_I32], body: [0x20, 0, 0x20, 1, 0x6f] },
      { name: "rem_u", params: [T_I32, T_I32], results: [T_I32], body: [0x20, 0, 0x20, 1, 0x70] },
      { name: "bits", params: [T_I32], results: [T_I32, T_I32, T_I32], body: [0x20, 0, 0x67, 0x20, 0, 0x68, 0x20, 0, 0x69] },
      { name: "shifts", params: [T_I32, T_I32], results: [T_I32, T_I32, T_I32, T_I32, T_I32], body: [
        0x20, 0, 0x20, 1, 0x74, // shl
        0x20, 0, 0x20, 1, 0x75, // shr_s
        0x20, 0, 0x20, 1, 0x76, // shr_u
        0x20, 0, 0x20, 1, 0x77, // rotl
        0x20, 0, 0x20, 1, 0x78, // rotr
      ] },
      { name: "ext", params: [T_I32], results: [T_I32, T_I32], body: [0x20, 0, 0xc0, 0x20, 0, 0xc1] },
    ],
  });

  cases.push(
    { id: "core/i32-add-overflow", category: "core", wasm: i32Mod, exportName: "add_wrap", args: [{ type: "i32", value: 0x7fffffff }, { type: "i32", value: 1 }], expectTrap: false },
    { id: "core/i32-sub-underflow", category: "core", wasm: i32Mod, exportName: "sub_wrap", args: [{ type: "i32", value: -2147483648 }, { type: "i32", value: 1 }], expectTrap: false },
    { id: "core/i32-mul-large", category: "core", wasm: i32Mod, exportName: "mul_wrap", args: [{ type: "i32", value: 0x12345678 }, { type: "i32", value: -0x1234567 }], expectTrap: false },
    { id: "core/i32-div-s-neg", category: "core", wasm: i32Mod, exportName: "div_s", args: [{ type: "i32", value: -100 }, { type: "i32", value: 7 }], expectTrap: false },
    { id: "core/i32-div-u-highbit", category: "core", wasm: i32Mod, exportName: "div_u", args: [{ type: "i32", value: -1 }, { type: "i32", value: 3 }], expectTrap: false },
    { id: "core/i32-rem-s-intmin-neg1", category: "core", wasm: i32Mod, exportName: "rem_s", args: [{ type: "i32", value: -2147483648 }, { type: "i32", value: -1 }], expectTrap: false },
    { id: "core/i32-rem-u-highbit", category: "core", wasm: i32Mod, exportName: "rem_u", args: [{ type: "i32", value: -2 }, { type: "i32", value: 10 }], expectTrap: false },
    { id: "core/i32-bits-zero", category: "core", wasm: i32Mod, exportName: "bits", args: [{ type: "i32", value: 0 }], expectTrap: false },
    { id: "core/i32-bits-mixed", category: "core", wasm: i32Mod, exportName: "bits", args: [{ type: "i32", value: 0x00f0a000 }], expectTrap: false },
    { id: "core/i32-shifts-0", category: "core", wasm: i32Mod, exportName: "shifts", args: [{ type: "i32", value: -0x76543210 }, { type: "i32", value: 0 }], expectTrap: false },
    { id: "core/i32-shifts-33", category: "core", wasm: i32Mod, exportName: "shifts", args: [{ type: "i32", value: -0x76543210 }, { type: "i32", value: 33 }], expectTrap: false },
    { id: "core/i32-shifts-31", category: "core", wasm: i32Mod, exportName: "shifts", args: [{ type: "i32", value: -0x76543210 }, { type: "i32", value: 31 }], expectTrap: false },
    { id: "core/i32-sign-ext", category: "core", wasm: i32Mod, exportName: "ext", args: [{ type: "i32", value: 0x00008080 }], expectTrap: false },
  );

  // Module 2: i64 full 64-bit arithmetic, div/rem, shifts/rotates at 0, 31, 32, 33, 63, bit ops, extensions
  const i64Mod = buildWasm({
    funcs: [
      { name: "add", params: [T_I64, T_I64], results: [T_I64], body: [0x20, 0, 0x20, 1, 0x7c] },
      { name: "sub", params: [T_I64, T_I64], results: [T_I64], body: [0x20, 0, 0x20, 1, 0x7d] },
      { name: "mul", params: [T_I64, T_I64], results: [T_I64], body: [0x20, 0, 0x20, 1, 0x7e] },
      { name: "div_s", params: [T_I64, T_I64], results: [T_I64], body: [0x20, 0, 0x20, 1, 0x7f] },
      { name: "div_u", params: [T_I64, T_I64], results: [T_I64], body: [0x20, 0, 0x20, 1, 0x80] },
      { name: "rem_s", params: [T_I64, T_I64], results: [T_I64], body: [0x20, 0, 0x20, 1, 0x81] },
      { name: "rem_u", params: [T_I64, T_I64], results: [T_I64], body: [0x20, 0, 0x20, 1, 0x82] },
      { name: "shifts", params: [T_I64, T_I64], results: [T_I64, T_I64, T_I64, T_I64, T_I64], body: [
        0x20, 0, 0x20, 1, 0x86, // shl
        0x20, 0, 0x20, 1, 0x87, // shr_s
        0x20, 0, 0x20, 1, 0x88, // shr_u
        0x20, 0, 0x20, 1, 0x89, // rotl
        0x20, 0, 0x20, 1, 0x8a, // rotr
      ] },
      { name: "bits", params: [T_I64], results: [T_I64, T_I64, T_I64], body: [0x20, 0, 0x79, 0x20, 0, 0x7a, 0x20, 0, 0x7b] },
      { name: "ext", params: [T_I64], results: [T_I64, T_I64, T_I64], body: [0x20, 0, 0xc2, 0x20, 0, 0xc3, 0x20, 0, 0xc4] },
      { name: "cmp", params: [T_I64, T_I64], results: [T_I32], body: [
        0x20, 0, 0x20, 1, 0x53, // lt_s
        0x20, 0, 0x20, 1, 0x54, 0x41, 1, 0x74, 0x72, // lt_u << 1
        0x20, 0, 0x20, 1, 0x55, 0x41, 2, 0x74, 0x72, // gt_s << 2
        0x20, 0, 0x20, 1, 0x56, 0x41, 3, 0x74, 0x72, // gt_u << 3
        0x20, 0, 0x20, 1, 0x57, 0x41, 4, 0x74, 0x72, // le_s << 4
        0x20, 0, 0x20, 1, 0x58, 0x41, 5, 0x74, 0x72, // le_u << 5
      ] },
    ],
  });

  cases.push(
    { id: "core/i64-add-carry", category: "core", wasm: i64Mod, exportName: "add", args: [{ type: "i64", value: 0x1_ffff_ffffn }, { type: "i64", value: 0x2_0000_0005n }], expectTrap: false },
    { id: "core/i64-sub-borrow", category: "core", wasm: i64Mod, exportName: "sub", args: [{ type: "i64", value: 0x10_0000_0000n }, { type: "i64", value: 1n }], expectTrap: false },
    { id: "core/i64-mul-full", category: "core", wasm: i64Mod, exportName: "mul", args: [{ type: "i64", value: 0x123456789abcdef1n }, { type: "i64", value: -0x0fedcba987654321n }], expectTrap: false },
    { id: "core/i64-div-s-large", category: "core", wasm: i64Mod, exportName: "div_s", args: [{ type: "i64", value: -0x7fedcba987654321n }, { type: "i64", value: 0x123456789n }], expectTrap: false },
    { id: "core/i64-div-u-max", category: "core", wasm: i64Mod, exportName: "div_u", args: [{ type: "i64", value: -1n }, { type: "i64", value: 0x100000003n }], expectTrap: false },
    { id: "core/i64-rem-s-intmin-neg1", category: "core", wasm: i64Mod, exportName: "rem_s", args: [{ type: "i64", value: -9223372036854775808n }, { type: "i64", value: -1n }], expectTrap: false },
    { id: "core/i64-rem-u-large", category: "core", wasm: i64Mod, exportName: "rem_u", args: [{ type: "i64", value: -7n }, { type: "i64", value: 0x100000007n }], expectTrap: false },
    { id: "core/i64-shifts-0", category: "core", wasm: i64Mod, exportName: "shifts", args: [{ type: "i64", value: -0x123456789abcdef0n }, { type: "i64", value: 0n }], expectTrap: false },
    { id: "core/i64-shifts-32", category: "core", wasm: i64Mod, exportName: "shifts", args: [{ type: "i64", value: -0x123456789abcdef0n }, { type: "i64", value: 32n }], expectTrap: false },
    { id: "core/i64-shifts-33", category: "core", wasm: i64Mod, exportName: "shifts", args: [{ type: "i64", value: -0x123456789abcdef0n }, { type: "i64", value: 33n }], expectTrap: false },
    { id: "core/i64-shifts-63", category: "core", wasm: i64Mod, exportName: "shifts", args: [{ type: "i64", value: -0x123456789abcdef0n }, { type: "i64", value: 63n }], expectTrap: false },
    { id: "core/i64-bits-zero", category: "core", wasm: i64Mod, exportName: "bits", args: [{ type: "i64", value: 0n }], expectTrap: false },
    { id: "core/i64-bits-hi-only", category: "core", wasm: i64Mod, exportName: "bits", args: [{ type: "i64", value: 0x00800000_00000000n }], expectTrap: false },
    { id: "core/i64-sign-ext", category: "core", wasm: i64Mod, exportName: "ext", args: [{ type: "i64", value: 0x80008080n }], expectTrap: false },
    { id: "core/i64-cmp-mixed-sign", category: "core", wasm: i64Mod, exportName: "cmp", args: [{ type: "i64", value: -1n }, { type: "i64", value: 1n }], expectTrap: false },
  );

  // Module 3: f32 & f64 rounding, signed zero, double-rounding conversion tests, trunc_sat
  const floatMod = buildWasm({
    funcs: [
      {
        name: "f32_nearest_ties",
        params: [],
        results: [T_I32, T_I32, T_I32, T_I32, T_I32, T_I32],
        body: [
          ...f32Const(0x3f000000), 0x90, 0xbc, // nearest(0.5) -> 0.0
          ...f32Const(0x3fc00000), 0x90, 0xbc, // nearest(1.5) -> 2.0
          ...f32Const(0x40200000), 0x90, 0xbc, // nearest(2.5) -> 2.0
          ...f32Const(0xbf000000), 0x90, 0xbc, // nearest(-0.5) -> -0.0
          ...f32Const(0xbfc00000), 0x90, 0xbc, // nearest(-1.5) -> -2.0
          ...f32Const(0xc0200000), 0x90, 0xbc, // nearest(-2.5) -> -2.0
        ],
      },
      {
        name: "f64_min_max_zeros",
        params: [],
        results: [T_I64, T_I64, T_I64, T_I64],
        body: [
          ...f64Const(0, 0x00000000), ...f64Const(0, 0x80000000), 0xa4, 0xbd, // min(+0, -0) -> -0
          ...f64Const(0, 0x80000000), ...f64Const(0, 0x00000000), 0xa4, 0xbd, // min(-0, +0) -> -0
          ...f64Const(0, 0x00000000), ...f64Const(0, 0x80000000), 0xa5, 0xbd, // max(+0, -0) -> +0
          ...f64Const(0, 0x80000000), ...f64Const(0, 0x00000000), 0xa5, 0xbd, // max(-0, +0) -> +0
        ],
      },
      {
        // Classic double-rounding edge cases for i64 -> f32 and i64 -> f64
        name: "i64_to_f32_double_round",
        params: [T_I64],
        results: [T_I32, T_I32],
        body: [
          0x20, 0, 0xb4, 0xbc, // f32.convert_i64_s -> bits
          0x20, 0, 0xb5, 0xbc, // f32.convert_i64_u -> bits
        ],
      },
      {
        name: "i64_to_f64_exact",
        params: [T_I64],
        results: [T_I64, T_I64],
        body: [
          0x20, 0, 0xb9, 0xbd, // f64.convert_i64_s -> bits
          0x20, 0, 0xba, 0xbd, // f64.convert_i64_u -> bits
        ],
      },
      {
        name: "trunc_boundaries",
        params: [],
        results: [T_I32, T_I32, T_I64, T_I64],
        body: [
          ...f32Const(0xcf000000), 0xa8, // i32.trunc_f32_s(-2^31) -> -2147483648
          ...f64Const(0xffffffff, 0xc1dfffff), 0xaa, // i32.trunc_f64_s(-2147483648.9999998) -> -2147483648
          ...f64Const(0x00000000, 0xc3e00000), 0xb0, // i64.trunc_f64_s(-2^63) -> INT64_MIN
          ...f64Const(0xffffffff, 0x43efffff), 0xb1, // i64.trunc_f64_u(2^64 - 2048)
        ],
      },
      {
        name: "trunc_sat_all",
        params: [],
        results: [T_I32, T_I32, T_I64, T_I64],
        body: [
          ...f32Const(0x7fc00000), ...fcOp(0), // i32.trunc_sat_f32_s(NaN) -> 0
          ...f32Const(0x7f800000), ...fcOp(1), // i32.trunc_sat_f32_u(+Inf) -> 0xffffffff
          ...f64Const(0x00000000, 0xfff00000), ...fcOp(6), // i64.trunc_sat_f64_s(-Inf) -> INT64_MIN
          ...f64Const(0x00000000, 0x7ff00000), ...fcOp(7), // i64.trunc_sat_f64_u(+Inf) -> UINT64_MAX
        ],
      },
    ],
  });

  cases.push(
    { id: "core/f32-nearest-ties", category: "core", wasm: floatMod, exportName: "f32_nearest_ties", args: [], expectTrap: false },
    { id: "core/f64-min-max-zeros", category: "core", wasm: floatMod, exportName: "f64_min_max_zeros", args: [], expectTrap: false },
    // 2^53 + 2^29 + 1 (0x00200000_20000001): would double-round if converted via f64 then fround!
    { id: "core/i64-to-f32-double-round-1", category: "core", wasm: floatMod, exportName: "i64_to_f32_double_round", args: [{ type: "i64", value: 0x0020000020000001n }], expectTrap: false },
    // 0x00000100_00000001 (2^40 + 1) and -1 and INT64_MIN
    { id: "core/i64-to-f32-double-round-2", category: "core", wasm: floatMod, exportName: "i64_to_f32_double_round", args: [{ type: "i64", value: 0x7fffff8000000001n }], expectTrap: false },
    { id: "core/i64-to-f32-neg-min", category: "core", wasm: floatMod, exportName: "i64_to_f32_double_round", args: [{ type: "i64", value: -9223372036854775808n }], expectTrap: false },
    { id: "core/i64-to-f64-round-ties", category: "core", wasm: floatMod, exportName: "i64_to_f64_exact", args: [{ type: "i64", value: 0x0020000000000003n }], expectTrap: false },
    { id: "core/i64-to-f64-max-u", category: "core", wasm: floatMod, exportName: "i64_to_f64_exact", args: [{ type: "i64", value: -1n }], expectTrap: false },
    { id: "core/trunc-boundaries", category: "core", wasm: floatMod, exportName: "trunc_boundaries", args: [], expectTrap: false },
    { id: "core/trunc-sat-all", category: "core", wasm: floatMod, exportName: "trunc_sat_all", args: [], expectTrap: false },
  );

  // Module 4: control flow, multi-value blocks/loops, br_table, recursion, call_indirect, bulk memory/table, start
  const controlMod = buildWasm({
    types: [
      { params: [T_I32, T_I32], results: [T_I32, T_I32] }, // type 0: multi-value block/loop
      { params: [T_I32], results: [T_I32] }, // type 1: unary i32
    ],
    memory: { min: 1, max: 2 },
    tables: [{ elemType: T_FUNCREF, min: 4, max: 8 }],
    globals: [{ valType: T_I32, mutable: true, init: i32Const(100) }],
    elems: [{ mode: "active", offsetExpr: i32Const(0), funcIndices: [0, 1] }],
    data: [
      { mode: "active", offsetExpr: i32Const(0), bytes: [1, 2, 3, 4, 5, 6, 7, 8] },
      { mode: "passive", bytes: [0xaa, 0xbb, 0xcc, 0xdd] },
    ],
    emitDataCount: true,
    startFunc: 6,
    funcs: [
      // func 0: f(x) = x + 10
      { name: "inc10", params: [T_I32], results: [T_I32], body: [0x20, 0, ...i32Const(10), 0x6a] },
      // func 1: f(x) = x * 3
      { name: "mul3", params: [T_I32], results: [T_I32], body: [0x20, 0, ...i32Const(3), 0x6c] },
      // func 2: recursive fib
      {
        name: "fib",
        params: [T_I32],
        results: [T_I32],
        body: [
          0x20, 0, ...i32Const(2), 0x48, // n < 2
          0x04, T_I32,
          0x20, 0,
          0x05,
          0x20, 0, ...i32Const(1), 0x6b, 0x10, 2,
          0x20, 0, ...i32Const(2), 0x6b, 0x10, 2,
          0x6a,
          0x0b,
        ],
      },
      // func 3: multi-value block & loop computing (sum, count)
      {
        name: "multi_loop",
        params: [T_I32],
        results: [T_I32, T_I32],
        body: [
          ...i32Const(0), // acc
          0x20, 0, // n
          0x02, 0x00, // block (type 0: i32,i32 -> i32,i32)
          0x03, 0x00, // loop (type 0: i32,i32 -> i32,i32)
          // stack: [acc, n]
          0x20, 0, 0x1a, // dummy read
          // store into locals? No, use local 1 & 2? Actually let's pop via tee or params!
          // Let's keep stack simple: use locals 1, 2
          0x21, 0x02, // n
          0x21, 0x01, // acc
          0x20, 0x02, 0x45, // n == 0
          0x04, T_VOID,
          0x20, 0x01, 0x20, 0x02, 0x0c, 0x02, // br 2 (break block with acc, n)
          0x0b,
          0x20, 0x01, 0x20, 0x02, 0x6a, // acc + n
          0x20, 0x02, ...i32Const(1), 0x6b, // n - 1
          0x0c, 0x00, // br 0 (continue loop with new acc, n-1)
          0x0b, // end loop
          0x0b, // end block
        ],
        locals: [[2, T_I32]],
      },
      // func 4: br_table + call_indirect
      {
        name: "dispatch",
        params: [T_I32, T_I32],
        results: [T_I32],
        body: [
          0x02, T_I32, // outer
          0x02, T_VOID, // c2
          0x02, T_VOID, // c1
          0x02, T_VOID, // c0
          0x20, 0,
          0x0e, 2, 0, 1, 2, // br_table [0, 1] default 2
          0x0b, // c0 -> call_indirect slot 0 (inc10)
          0x20, 1, ...i32Const(0), 0x11, 1, 0, 0x0c, 2,
          0x0b, // c1 -> call_indirect slot 1 (mul3)
          0x20, 1, ...i32Const(1), 0x11, 1, 0, 0x0c, 1,
          0x0b, // c2 -> global.get 0 + arg1
          0x23, 0, 0x20, 1, 0x6a,
          0x0b,
        ],
      },
      // func 5: bulk memory (overlapping copy, fill, init, drop, grow)
      {
        name: "bulk_mem",
        params: [],
        results: [T_I64, T_I32],
        body: [
          // overlapping forward-dst copy: copy 4 bytes from 0..4 to 2..6 ([1,2,3,4,5,6,7,8] -> [1,2,1,2,3,4,7,8])
          ...i32Const(2), ...i32Const(0), ...i32Const(4), ...fcOp(10, 0, 0),
          // memory.init seg 1 at offset 4, src 1, len 2 -> bytes 4..5 become 0xbb, 0xcc ([1,2,1,2,bb,cc,7,8])
          ...i32Const(4), ...i32Const(1), ...i32Const(2), ...fcOp(8, 1, 0),
          // data.drop seg 1
          ...fcOp(9, 1),
          // memory.fill at offset 6, val 0xee, len 1 -> [1,2,1,2,bb,cc,ee,8]
          ...i32Const(6), ...i32Const(0xee), ...i32Const(1), ...fcOp(11, 0),
          // zero-length fill right at end of memory (65536, 0, 0) must succeed!
          ...i32Const(65536), ...i32Const(0), ...i32Const(0), ...fcOp(11, 0),
          // return i64.load(0) and memory.grow(2) (exceeds max=2 so returns -1)
          ...i32Const(0), 0x29, 0, 0,
          ...i32Const(2), 0x40, 0,
        ],
      },
      // func 6: start function (mutates global 0 from 100 to 123)
      {
        params: [],
        results: [],
        body: [...i32Const(123), 0x24, 0],
      },
    ],
  });

  cases.push(
    { id: "core/fib-12", category: "core", wasm: controlMod, exportName: "fib", args: [{ type: "i32", value: 12 }], expectTrap: false },
    { id: "core/multi-value-loop", category: "core", wasm: controlMod, exportName: "multi_loop", args: [{ type: "i32", value: 10 }], expectTrap: false },
    { id: "core/br-table-indirect-0", category: "core", wasm: controlMod, exportName: "dispatch", args: [{ type: "i32", value: 0 }, { type: "i32", value: 7 }], expectTrap: false },
    { id: "core/br-table-indirect-1", category: "core", wasm: controlMod, exportName: "dispatch", args: [{ type: "i32", value: 1 }, { type: "i32", value: 7 }], expectTrap: false },
    { id: "core/br-table-default-start-global", category: "core", wasm: controlMod, exportName: "dispatch", args: [{ type: "i32", value: 99 }, { type: "i32", value: 7 }], expectTrap: false },
    { id: "core/bulk-memory-overlap-and-grow", category: "core", wasm: controlMod, exportName: "bulk_mem", args: [], expectTrap: false },
  );

  // Module 5: Reference types & bulk table ops (table.grow, table.size, table.fill, table.copy, table.init, elem.drop, ref.is_null)
  const tableMod = buildWasm({
    types: [{ params: [], results: [T_I32] }],
    tables: [{ elemType: T_FUNCREF, min: 2, max: 6 }],
    elems: [{ mode: "passive", funcIndices: [0, 1] }],
    funcs: [
      { name: "f10", params: [], results: [T_I32], body: i32Const(10) },
      { name: "f20", params: [], results: [T_I32], body: i32Const(20) },
      {
        name: "table_ops",
        params: [],
        results: [T_I32, T_I32, T_I32, T_I32],
        body: [
          // grow table by 3 with ref.null funcref -> old size 2
          0xd0, T_FUNCREF, ...i32Const(3), ...fcOp(15, 0),
          // table.init elem 0 into table 0 at dst=1, src=0, len=2 -> slots 1=f10, 2=f20
          ...i32Const(1), ...i32Const(0), ...i32Const(2), ...fcOp(12, 0, 0),
          // elem.drop 0
          ...fcOp(13, 0),
          // table.copy overlapping dst=2, src=1, len=2 -> slots 2=f10, 3=f20
          ...i32Const(2), ...i32Const(1), ...i32Const(2), ...fcOp(14, 0, 0),
          // slot 0 is null -> ref.is_null == 1
          ...i32Const(0), 0x25, 0, 0xd1,
          // call_indirect slot 2 (f10) + slot 3 (f20) == 30
          ...i32Const(2), 0x11, 0, 0,
          ...i32Const(3), 0x11, 0, 0,
          0x6a,
          // table.size == 5
          ...fcOp(16, 0),
        ],
      },
    ],
  });
  cases.push({ id: "core/table-bulk-and-refs", category: "core", wasm: tableMod, exportName: "table_ops", args: [], expectTrap: false });

  return cases;
}

function makeSimdCases(): CorpusCase[] {
  const cases: CorpusCase[] = [];

  const vecA = v128ConstBytes([0, 1, 2, 3, 4, 5, 6, 7, 0x80, 0x81, 0xfe, 0xff, 0x7f, 0x10, 0x20, 0x55]);
  const vecB = v128ConstBytes([10, 20, 30, 40, 0x7f, 0x80, 0xff, 0x01, 0x80, 0x01, 0x02, 0xff, 0x01, 0xf0, 0x10, 0xaa]);

  const simdMod = buildWasm({
    memory: { min: 1 },
    data: [
      {
        mode: "active",
        offsetExpr: i32Const(0),
        bytes: [
          0x80, 0x7f, 0xff, 0x01, 0xfe, 0x02, 0x10, 0x20,
          0x30, 0x40, 0x50, 0x60, 0x70, 0x81, 0x92, 0xa3,
        ],
      },
    ],
    funcs: [
      { name: "shuffle", ...v128ToI64Pair([...vecA, ...vecB, ...simdOp(13, 0, 16, 1, 17, 15, 31, 8, 24, 3, 19, 12, 28, 7, 23, 0, 31)]) },
      { name: "swizzle", ...v128ToI64Pair([...vecA, ...v128ConstBytes([15, 14, 0, 16, 17, 255, 8, 7, 1, 2, 3, 4, 5, 6, 12, 13]), ...simdOp(14)]) },
      { name: "bitselect", ...v128ToI64Pair([...vecA, ...vecB, ...v128ConstU32(0x0f0f0f0f, 0xf0f0f0f0, 0xaaaaaaaa, 0x55555555), ...simdOp(82)]) },
      { name: "i8x16_sat_and_ops", ...v128ToI64Pair([...vecA, ...vecB, ...simdOp(111), ...vecB, ...simdOp(114), ...simdOp(96), ...simdOp(98)]) }, // add_sat_s, sub_sat_s, abs, popcnt
      { name: "i8x16_avgr_narrow", ...v128ToI64Pair([...vecA, ...vecB, ...simdOp(123), ...vecB, ...simdOp(101)]) }, // avgr_u, narrow_i16x8_s
      { name: "i16x8_q15mulr_extmul", ...v128ToI64Pair([...vecA, ...vecB, ...simdOp(130), ...vecA, ...vecB, ...simdOp(156), ...simdOp(149)]) }, // q15mulr_sat_s, extmul_low_i8x16_s, mul
      { name: "i16x8_extadd_pairwise", ...v128ToI64Pair([...vecA, ...simdOp(124), ...vecB, ...simdOp(125), ...simdOp(143)]) },
      { name: "i32x4_dot_and_extmul", ...v128ToI64Pair([...vecA, ...vecB, ...simdOp(186), ...vecA, ...vecB, ...simdOp(188), ...simdOp(174)]) },
      { name: "i64x2_arith_and_extmul", ...v128ToI64Pair([
        ...v128ConstU32(0x80000000, 0xffffffff, 0x12345678, 0x9abcdef0),
        ...v128ConstU32(0x80000000, 0x00000002, 0xfedcba98, 0x00000003),
        ...simdOp(220), // i64x2.extmul_low_i32x4_s
        ...v128ConstU32(0x00000000, 0x80000000, 0xffffffff, 0xffffffff),
        ...simdOp(192), // i64x2.abs (INT64_MIN stays INT64_MIN!)
        ...simdOp(206), // i64x2.add
      ]) },
      { name: "i64x2_shifts_cmp", ...v128ToI64Pair([
        ...v128ConstU32(0x89abcdef, 0x80000001, 0x00000001, 0x7fffffff),
        ...i32Const(33), ...simdOp(204), // shr_s by 33
        ...v128ConstU32(0x00000000, 0xffffffff, 0x00000000, 0x00000000),
        ...simdOp(216), // i64x2.lt_s
      ]) },
      {
        name: "bitmasks_and_all_true",
        params: [],
        results: [T_I32, T_I32, T_I32, T_I32, T_I32],
        body: [
          ...vecA, ...simdOp(100), // i8x16.bitmask
          ...vecA, ...simdOp(132), // i16x8.bitmask
          ...vecA, ...simdOp(164), // i32x4.bitmask
          ...vecA, ...simdOp(196), // i64x2.bitmask
          ...vecA, ...simdOp(83),  // v128.any_true
        ],
      },
      {
        name: "mem_loads_and_lanes",
        ...v128ToI64Pair([
          ...i32Const(1), // addr for load8_lane
          ...i32Const(4), // addr for load32_lane
          ...i32Const(0), ...simdOp(1, 0, 0), // load8x8_s
          ...simdOp(86, 0, 0, 2), // load32_lane 2 (addr=4, v)
          ...simdOp(84, 0, 0, 15), // load8_lane 15 (addr=1, v)
          ...i32Const(0), ...simdOp(93, 0, 0), // load64_zero
          ...simdOp(81), // v128.xor
        ]),
      },
      {
        name: "f32x4_ops_and_convs",
        ...v128ToI64Pair([
          ...v128ConstU32(0x3fc00000, 0xbf000000, 0x40400000, 0xc1200000), // [1.5, -0.5, 3.0, -10.0]
          ...simdOp(106), // f32x4.nearest -> [2.0, -0.0, 3.0, -10.0]
          ...v128ConstU32(0x40000000, 0x00000000, 0x40800000, 0x40000000), // [2.0, +0.0, 4.0, 2.0]
          ...simdOp(234), // f32x4.pmin
          ...simdOp(248), // i32x4.trunc_sat_f32x4_s
          ...simdOp(250), // f32x4.convert_i32x4_s
        ]),
      },
      {
        name: "f64x2_promote_demote_trunc",
        ...v128ToI64Pair([
          ...v128ConstU32(0x3fc00000, 0xbfc00000, 0x40a00000, 0xc0a00000), // [1.5, -1.5, 5.0, -5.0]
          ...simdOp(95),  // f64x2.promote_low_f32x4 -> [1.5, -1.5]
          ...simdOp(148), // f64x2.nearest -> [2.0, -2.0]
          ...simdOp(252), // i32x4.trunc_sat_f64x2_s_zero -> [2, -2, 0, 0]
          ...simdOp(254), // f64x2.convert_low_i32x4_s -> [2.0, -2.0]
          ...simdOp(94),  // f32x4.demote_f64x2_zero -> [2.0f, -2.0f, 0.0f, 0.0f]
        ]),
      },
      {
        name: "simd_store_and_splats",
        ...v128ToI64Pair([
          // store v128 at 32, overwrite lanes with store8/16/32/64_lane, reload & xor with splats
          ...i32Const(32), ...vecA, ...simdOp(11, 0, 0),
          ...i32Const(32), ...vecB, ...simdOp(88, 0, 0, 0),  // store8_lane 0
          ...i32Const(34), ...vecB, ...simdOp(89, 0, 0, 1),  // store16_lane 1
          ...i32Const(36), ...vecB, ...simdOp(90, 0, 0, 2),  // store32_lane 2
          ...i32Const(40), ...vecB, ...simdOp(91, 0, 0, 1),  // store64_lane 1
          ...i32Const(32), ...simdOp(0, 0, 0),               // v128.load
          ...i32Const(0), ...simdOp(7, 0, 0),                // load8_splat
          ...simdOp(81),                                     // xor
          ...i32Const(2), ...simdOp(8, 0, 0),                // load16_splat
          ...simdOp(81),                                     // xor
          ...i32Const(4), ...simdOp(9, 0, 0),                // load32_splat
          ...simdOp(81),                                     // xor
          ...i32Const(0), ...simdOp(10, 0, 0),               // load64_splat
          ...simdOp(81),                                     // xor
        ]),
      },
      {
        name: "simd_load_extends_and_zero",
        ...v128ToI64Pair([
          ...i32Const(0), ...simdOp(3, 0, 0),  // load16x4_s
          ...i32Const(0), ...simdOp(4, 0, 0),  // load16x4_u
          ...simdOp(174),                      // i32x4.add
          ...i32Const(0), ...simdOp(5, 0, 0),  // load32x2_s
          ...simdOp(206),                      // i64x2.add
          ...i32Const(0), ...simdOp(6, 0, 0),  // load32x2_u
          ...simdOp(209),                      // i64x2.sub
          ...i32Const(4), ...simdOp(92, 0, 0), // load32_zero
          ...simdOp(81),                       // xor
        ]),
      },
      {
        name: "simd_unsigned_sat_narrow_avgr",
        ...v128ToI64Pair([
          ...vecA, ...vecB, ...simdOp(112), // i8x16.add_sat_u
          ...vecB, ...simdOp(115),          // i8x16.sub_sat_u
          ...vecA, ...vecB, ...simdOp(144), // i16x8.add_sat_u
          ...simdOp(147),                   // i16x8.sub_sat_u
          ...vecA, ...simdOp(155),          // i16x8.avgr_u
          ...vecB, ...simdOp(102),          // i8x16.narrow_i16x8_u
        ]),
      },
      {
        name: "simd_f64x2_full_arith",
        ...v128ToI64Pair([
          ...v128ConstU32(0, 0x40100000, 0, 0xc0220000), // [4.0, -9.0]
          ...simdOp(236), // f64x2.abs -> [4.0, 9.0]
          ...simdOp(239), // f64x2.sqrt -> [2.0, 3.0]
          ...v128ConstU32(0, 0x3ff80000, 0, 0x40040000), // [1.5, 2.5]
          ...simdOp(240), // f64x2.add -> [3.5, 5.5]
          ...v128ConstU32(0, 0x40000000, 0, 0x40000000), // [2.0, 2.0]
          ...simdOp(243), // f64x2.div -> [1.75, 2.75]
          ...simdOp(116), // f64x2.ceil -> [2.0, 3.0]
          ...simdOp(253), // i32x4.trunc_sat_f64x2_u_zero -> [2, 3, 0, 0]
          ...simdOp(255), // f64x2.convert_low_i32x4_u -> [2.0, 3.0]
        ]),
      },
    ],
  });

  for (const name of [
    "shuffle",
    "swizzle",
    "bitselect",
    "i8x16_sat_and_ops",
    "i8x16_avgr_narrow",
    "i16x8_q15mulr_extmul",
    "i16x8_extadd_pairwise",
    "i32x4_dot_and_extmul",
    "i64x2_arith_and_extmul",
    "i64x2_shifts_cmp",
    "bitmasks_and_all_true",
    "mem_loads_and_lanes",
    "f32x4_ops_and_convs",
    "f64x2_promote_demote_trunc",
    "simd_store_and_splats",
    "simd_load_extends_and_zero",
    "simd_unsigned_sat_narrow_avgr",
    "simd_f64x2_full_arith",
  ]) {
    cases.push({ id: `simd/${name}`, category: "simd", wasm: simdMod, exportName: name, args: [], expectTrap: false });
  }

  return cases;
}

function makeNanCases(): CorpusCase[] {
  const cases: CorpusCase[] = [];

  // Bitwise NaN preservation: signaling NaNs and custom quiet NaN payloads MUST survive bit-for-bit!
  const nanBitwiseMod = buildWasm({
    memory: { min: 1 },
    funcs: [
      {
        name: "f32_bitwise_snan",
        params: [],
        results: [T_I32, T_I32, T_I32, T_I32],
        body: [
          ...f32Const(0x7f800001), 0x8c, 0xbc, // neg(+sNaN) -> 0xff800001
          ...f32Const(0xff800001), 0x8b, 0xbc, // abs(-sNaN) -> 0x7f800001
          ...f32Const(0x7f801234), ...f32Const(0x80000000), 0x98, 0xbc, // copysign -> 0xff801234
          ...f32Const(0x7fc54321), ...f32Const(0x3f800000), ...i32Const(1), 0x1b, 0xbc, // select -> 0x7fc54321
        ],
      },
      {
        name: "f64_bitwise_snan",
        params: [],
        results: [T_I64, T_I64, T_I64],
        body: [
          ...f64Const(0x00000001, 0x7ff00000), 0x9a, 0xbd, // neg(+sNaN) -> 0xfff00000_00000001
          ...f64Const(0xdeadbeef, 0xfff00000), 0x99, 0xbd, // abs(-sNaN) -> 0x7ff00000_deadbeef
          ...f64Const(0x12345678, 0x7ff8abcd), ...f64Const(0, 0x80000000), 0xa6, 0xbd, // copysign -> 0xfff8abcd_12345678
        ],
      },
      {
        name: "f32_mem_roundtrip_snan",
        params: [],
        results: [T_I32, T_I64],
        body: [
          ...i32Const(0), ...f32Const(0x7f800007), 0x38, 0, 0, // f32.store
          ...i32Const(0), 0x2a, 0, 0, 0xbc, // f32.load -> reinterpret
          ...i32Const(8), ...f64Const(0x00000007, 0x7ff00000), 0x39, 0, 0, // f64.store
          ...i32Const(8), 0x2b, 0, 0, 0xbd, // f64.load -> reinterpret
        ],
      },
      {
        // SIMD pmin/pmax with NaN: returns exact bit pattern of first operand (`a`)!
        name: "simd_pmin_pmax_nan_exact",
        ...v128ToI64Pair([
          ...v128ConstU32(0x7fc12345, 0x3f800000, 0x7f800005, 0xbf800000),
          ...v128ConstU32(0x40000000, 0x7fc99999, 0x40000000, 0x7f800009),
          ...simdOp(234), // f32x4.pmin(a, b) = (b < a) ? b : a -> always exact `a` when either is NaN!
        ]),
      },
      {
        // Arithmetic NaN outputs: must satisfy WebAssembly spec canonical / arithmetic NaN rules
        name: "arith_canon_nans",
        params: [],
        results: [T_I32, T_I32, T_I64, T_I64],
        body: [
          ...f32Const(0x00000000), ...f32Const(0x00000000), 0x95, 0xbc, // 0.0f / 0.0f -> canonical f32 NaN
          ...f32Const(0xbf800000), 0x91, 0xbc, // sqrt(-1.0f) -> canonical f32 NaN
          ...f64Const(0, 0x7ff00000), ...f64Const(0, 0x7ff00000), 0xa1, 0xbd, // +Inf - +Inf -> canonical f64 NaN
          ...f64Const(0, 0xbff00000), 0x9f, 0xbd, // sqrt(-1.0) -> canonical f64 NaN
        ],
      },
      {
        name: "arith_prop_nans",
        params: [],
        results: [T_I32, T_I32, T_I64, T_I64],
        body: [
          ...f32Const(0x7f800005), ...f32Const(0x3f800000), 0x92, 0xbc, // sNaN + 1.0f -> arithmetic f32 NaN
          ...f32Const(0x3f800000), ...f32Const(0x7fc12345), 0x96, 0xbc, // min(1.0f, qNaN) -> arithmetic f32 NaN
          ...f64Const(0x00000005, 0x7ff00000), ...f64Const(0, 0x3ff00000), 0xa0, 0xbd, // sNaN + 1.0 -> arithmetic f64 NaN
          ...f64Const(0x12345678, 0x7ff8abcd), ...f64Const(0, 0x3ff00000), 0xa5, 0xbd, // max(qNaN, 1.0) -> arithmetic f64 NaN
        ],
      },
    ],
  });

  cases.push(
    { id: "nan/f32-bitwise-snan", category: "nan", wasm: nanBitwiseMod, exportName: "f32_bitwise_snan", args: [], expectTrap: false },
    { id: "nan/f64-bitwise-snan", category: "nan", wasm: nanBitwiseMod, exportName: "f64_bitwise_snan", args: [], expectTrap: false },
    { id: "nan/mem-roundtrip-snan", category: "nan", wasm: nanBitwiseMod, exportName: "f32_mem_roundtrip_snan", args: [], expectTrap: false },
    { id: "nan/simd-pmin-exact", category: "nan", wasm: nanBitwiseMod, exportName: "simd_pmin_pmax_nan_exact", args: [], expectTrap: false },
    {
      id: "nan/arith-canonical",
      category: "nan",
      wasm: nanBitwiseMod,
      exportName: "arith_canon_nans",
      args: [],
      expectTrap: false,
      checkModes: ["canon-nan-f32", "canon-nan-f32", "canon-nan-f64", "canon-nan-f64"],
    },
    {
      id: "nan/arith-propagated",
      category: "nan",
      wasm: nanBitwiseMod,
      exportName: "arith_prop_nans",
      args: [],
      expectTrap: false,
      checkModes: ["arith-nan-f32", "arith-nan-f32", "arith-nan-f64", "arith-nan-f64"],
    },
  );

  return cases;
}

function makeTrapCases(): CorpusCase[] {
  const cases: CorpusCase[] = [];

  const trapMod = buildWasm({
    types: [
      { params: [], results: [T_I32] }, // type 0
      { params: [T_I32], results: [T_I32] }, // type 1
    ],
    memory: { min: 1 },
    tables: [{ elemType: T_FUNCREF, min: 3 }],
    elems: [{ mode: "active", offsetExpr: i32Const(0), funcIndices: [0] }],
    data: [{ mode: "passive", bytes: [1, 2, 3, 4] }],
    emitDataCount: true,
    funcs: [
      // func 0 (type 0): dummy returns 1
      { name: "ok_fn", params: [], results: [T_I32], body: i32Const(1) },
      { name: "unreachable", params: [], results: [], body: [0x00] },
      { name: "i32_div_s_zero", params: [], results: [T_I32], body: [...i32Const(5), ...i32Const(0), 0x6d] },
      { name: "i32_div_s_overflow", params: [], results: [T_I32], body: [...i32Const(-2147483648), ...i32Const(-1), 0x6d] },
      { name: "i64_div_s_zero", params: [], results: [T_I64], body: [...i64Const(5n), ...i64Const(0n), 0x7f] },
      { name: "i64_div_s_overflow", params: [], results: [T_I64], body: [...i64Const(-9223372036854775808n), ...i64Const(-1n), 0x7f] },
      { name: "i32_trunc_f32_nan", params: [], results: [T_I32], body: [...f32Const(0x7fc00000), 0xa8] },
      { name: "i32_trunc_f32_s_oob", params: [], results: [T_I32], body: [...f32Const(0x4f000000), 0xa8] }, // +2^31
      { name: "i32_trunc_f32_u_neg", params: [], results: [T_I32], body: [...f32Const(0xbf800000), 0xa9] }, // -1.0
      { name: "i64_trunc_f64_s_oob", params: [], results: [T_I64], body: [...f64Const(0, 0x43e00000), 0xb0] }, // +2^63
      { name: "i64_trunc_f64_u_oob", params: [], results: [T_I64], body: [...f64Const(0, 0x43f00000), 0xb1] }, // +2^64
      { name: "mem_oob_tail", params: [], results: [T_I32], body: [...i32Const(65533), 0x28, 0, 0] },
      // Effective address 33-bit overflow: base = 0xffffffff + offset = 1 -> 0x100000000 (MUST trap, not wrap to 0!)
      { name: "mem_oob_ea_overflow", params: [], results: [T_I32], body: [...i32Const(-1), 0x2d, 0, 1] },
      { name: "simd_load_oob", ...v128ToI64Pair([...i32Const(65521), ...simdOp(0, 0, 0)]) },
      // Zero-length OOB memory.fill MUST trap!
      { name: "mem_fill_zero_oob", params: [], results: [], body: [...i32Const(65537), ...i32Const(0), ...i32Const(0), ...fcOp(11, 0)] },
      // memory.init after data.drop with len=1 MUST trap!
      { name: "mem_init_after_drop", params: [], results: [], body: [...fcOp(9, 0), ...i32Const(0), ...i32Const(0), ...i32Const(1), ...fcOp(8, 0, 0)] },
      // call_indirect traps: OOB, null slot, signature mismatch
      { name: "indirect_oob", params: [], results: [T_I32], body: [...i32Const(5), 0x11, 0, 0] },
      { name: "indirect_null", params: [], results: [T_I32], body: [...i32Const(1), 0x11, 0, 0] },
      { name: "indirect_sig_mismatch", params: [], results: [T_I32], body: [...i32Const(7), ...i32Const(0), 0x11, 1, 0] },
      // Infinite recursion -> call stack exhausted
      { name: "stack_overflow", params: [], results: [T_I32], body: [0x10, 19] },
      // Zero-length OOB table.fill MUST trap!
      { name: "table_fill_zero_oob", params: [], results: [], body: [...i32Const(4), 0xd0, T_FUNCREF, ...i32Const(0), ...fcOp(17, 0)] },
      // i32.trunc_f64_s(-2147483649.0) MUST trap!
      { name: "i32_trunc_f64_s_neg_oob", params: [], results: [T_I32], body: [...f64Const(0x00200000, 0xc1e00000), 0xaa] },
      // v128.store64_lane OOB at 65529 MUST trap!
      { name: "simd_store64_lane_oob", params: [], results: [], body: [...i32Const(65529), ...v128ConstU32(1, 2, 3, 4), ...simdOp(91, 0, 0, 0)] },
    ],
  });

  for (const name of [
    "unreachable",
    "i32_div_s_zero",
    "i32_div_s_overflow",
    "i64_div_s_zero",
    "i64_div_s_overflow",
    "i32_trunc_f32_nan",
    "i32_trunc_f32_s_oob",
    "i32_trunc_f32_u_neg",
    "i64_trunc_f64_s_oob",
    "i64_trunc_f64_u_oob",
    "mem_oob_tail",
    "mem_oob_ea_overflow",
    "simd_load_oob",
    "mem_fill_zero_oob",
    "mem_init_after_drop",
    "indirect_oob",
    "indirect_null",
    "indirect_sig_mismatch",
    "stack_overflow",
    "table_fill_zero_oob",
    "i32_trunc_f64_s_neg_oob",
    "simd_store64_lane_oob",
  ]) {
    cases.push({ id: `trap/${name}`, category: "trap", wasm: trapMod, exportName: name, args: [], expectTrap: true });
  }

  // Instantiation traps: active data OOB and active elem OOB
  const oobDataMod = buildWasm({
    memory: { min: 1 },
    data: [{ mode: "active", offsetExpr: i32Const(65535), bytes: [1, 2] }],
    funcs: [{ name: "noop", params: [], results: [], body: [] }],
  });
  const oobElemMod = buildWasm({
    tables: [{ elemType: T_FUNCREF, min: 1 }],
    elems: [{ mode: "active", offsetExpr: i32Const(1), funcIndices: [0] }],
    funcs: [{ name: "noop", params: [], results: [], body: [] }],
  });
  cases.push(
    { id: "trap/instantiate-active-data-oob", category: "trap", wasm: oobDataMod, exportName: "noop", args: [], expectTrap: true, instantiateTrap: true },
    { id: "trap/instantiate-active-elem-oob", category: "trap", wasm: oobElemMod, exportName: "noop", args: [], expectTrap: true, instantiateTrap: true },
  );

  return cases;
}

function makeMemory64Cases(): CorpusCase[] {
  const cases: CorpusCase[] = [];

  // 1. Core Memory64 operations: active i64 data, scalar load/store, memory.size, memory.grow,
  //    bulk memory.fill [i64, i32, i64], memory.copy [i64, i64, i64] forward & backward overlap,
  //    memory.init [i64, i32, i32], SIMD v128.load/store/load8_lane.
  const m64Mod = buildWasm({
    memory: { min: 1, max: 2, memory64: true },
    emitDataCount: true,
    data: [
      { mode: "active", offsetExpr: i64Const(16n), bytes: [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88] },
      { mode: "passive", bytes: [0xaa, 0xbb, 0xcc, 0xdd] },
    ],
    funcs: [
      {
        name: "load_active",
        params: [T_I64],
        results: [T_I64],
        body: [0x20, 0, 0x29, 0x00, 0x00], // i64.load align=0 offset=0
      },
      {
        name: "store_load",
        params: [T_I64, T_I64],
        results: [T_I64],
        body: [
          0x20, 0, 0x20, 1, 0x37, 0x00, 0x08, // i64.store offset=8
          0x20, 0, 0x29, 0x00, 0x08,          // i64.load offset=8
        ],
      },
      {
        name: "size_and_grow",
        params: [T_I64],
        results: [T_I64],
        // returns (old_size << 32) | (grow(delta) & 0xffffffff), or grow result directly when negative
        body: [
          0x20, 0, 0x40, 0x00, // memory.grow 0
        ],
      },
      {
        name: "size_after_grow",
        params: [],
        results: [T_I64],
        body: [
          ...i64Const(1n), 0x40, 0x00, 0x1a, // grow(1) -> drop
          0x3f, 0x00,                        // memory.size -> 2
        ],
      },
      {
        name: "grow_fail_hi",
        params: [],
        results: [T_I64],
        // grow(2^32) must fail and return -1 (i64)
        body: [...i64Const(0x1_0000_0000n), 0x40, 0x00],
      },
      {
        name: "bulk_fill_copy_init",
        params: [],
        results: [T_I64],
        body: [
          // memory.fill(d=64, v=0x5a, n=8)
          ...i64Const(64n), ...i32Const(0x5a), ...i64Const(8n), ...fcOp(11, 0),
          // memory.init(seg=1, d=66, s=0, n=4) -> overwrites bytes 66..69 with aa bb cc dd
          ...i64Const(66n), ...i32Const(0), ...i32Const(4), ...fcOp(8, 1, 0),
          // backward overlapping copy: dst=68, src=66, n=4 -> bytes 68..71 become aa bb cc dd
          ...i64Const(68n), ...i64Const(66n), ...i64Const(4n), ...fcOp(10, 0, 0),
          // load 8 bytes from 64 -> 5a 5a aa bb aa bb cc dd
          ...i64Const(64n), 0x29, 0x00, 0x00,
        ],
      },
      {
        name: "simd_m64",
        ...v128ToI64Pair([
          ...i64Const(128n),
          ...v128ConstU32(0x04030201, 0x08070605, 0x0c0b0a09, 0x100f0e0d),
          ...simdOp(11, 0, 0), // v128.store align=0 offset=0
          ...i64Const(16n),    // addr for v128.load8_lane
          ...i64Const(128n),
          ...simdOp(0, 0, 0),  // v128.load align=0 offset=0 -> vec
          ...simdOp(84, 0, 0, 0), // v128.load8_lane(addr=16n, vec, lane=0) from active data byte 0x11
        ]),
      },
      // Trap cases on Memory64:
      {
        name: "trap_wrap_u64",
        params: [T_I64],
        results: [T_I32],
        // addr = 2^64 - 1 (-1n), offset = 1 -> MUST trap, never wrap!
        body: [0x20, 0, 0x2d, 0x00, 0x01],
      },
      {
        name: "trap_big_offset",
        params: [T_I64],
        results: [T_I64],
        // memarg.offset = 2^32 (0x1_0000_0000)
        body: [0x20, 0, 0x29, 0x00, ...uleb64(0x1_0000_0000n)],
      },
      {
        name: "trap_hi_addr",
        params: [T_I64],
        results: [T_I32],
        // called with 0x1_0000_0000n (lo=0, hi=1) -> MUST trap, never truncate to 0!
        body: [0x20, 0, 0x2d, 0x00, 0x00],
      },
      {
        name: "trap_simd_hi_addr",
        params: [T_I64],
        results: [T_I64],
        body: [0x20, 0, ...simdOp(0, 0, 0), ...simdOp(29, 0)],
      },
      {
        name: "trap_fill_n_2p32",
        params: [],
        results: [],
        body: [...i64Const(0n), ...i32Const(0x11), ...i64Const(0x1_0000_0000n), ...fcOp(11, 0)],
      },
      {
        name: "trap_fill_d_2p32",
        params: [],
        results: [],
        body: [...i64Const(0x1_0000_0000n), ...i32Const(0x11), ...i64Const(0n), ...fcOp(11, 0)],
      },
      {
        name: "trap_fill_zero_past_end",
        params: [],
        results: [],
        body: [...i64Const(65537n), ...i32Const(0), ...i64Const(0n), ...fcOp(11, 0)],
      },
    ],
  });

  cases.push(
    { id: "m64/load-active", category: "core", wasm: m64Mod, exportName: "load_active", args: [{ type: "i64", value: 16n }], expectTrap: false },
    { id: "m64/store-load", category: "core", wasm: m64Mod, exportName: "store_load", args: [{ type: "i64", value: 256n }, { type: "i64", value: 0x0123456789abcdefn }], expectTrap: false },
    { id: "m64/grow-ok", category: "core", wasm: m64Mod, exportName: "size_and_grow", args: [{ type: "i64", value: 1n }], expectTrap: false },
    { id: "m64/grow-past-max", category: "core", wasm: m64Mod, exportName: "size_and_grow", args: [{ type: "i64", value: 2n }], expectTrap: false },
    { id: "m64/size-after-grow", category: "core", wasm: m64Mod, exportName: "size_after_grow", args: [], expectTrap: false },
    { id: "m64/grow-fail-2p32", category: "core", wasm: m64Mod, exportName: "grow_fail_hi", args: [], expectTrap: false },
    { id: "m64/bulk-fill-copy-init", category: "core", wasm: m64Mod, exportName: "bulk_fill_copy_init", args: [], expectTrap: false },
    { id: "m64/simd-load-store-lane", category: "simd", wasm: m64Mod, exportName: "simd_m64", args: [], expectTrap: false },
    { id: "trap/m64-wrap-u64", category: "trap", wasm: m64Mod, exportName: "trap_wrap_u64", args: [{ type: "i64", value: -1n }], expectTrap: true },
    { id: "trap/m64-big-offset", category: "trap", wasm: m64Mod, exportName: "trap_big_offset", args: [{ type: "i64", value: 0n }], expectTrap: true },
    { id: "trap/m64-hi-addr", category: "trap", wasm: m64Mod, exportName: "trap_hi_addr", args: [{ type: "i64", value: 0x1_0000_0000n }], expectTrap: true },
    { id: "trap/m64-simd-hi-addr", category: "trap", wasm: m64Mod, exportName: "trap_simd_hi_addr", args: [{ type: "i64", value: 0x1_0000_0000n }], expectTrap: true },
    { id: "trap/m64-fill-n-2p32", category: "trap", wasm: m64Mod, exportName: "trap_fill_n_2p32", args: [], expectTrap: true },
    { id: "trap/m64-fill-d-2p32", category: "trap", wasm: m64Mod, exportName: "trap_fill_d_2p32", args: [], expectTrap: true },
    { id: "trap/m64-fill-zero-past-end", category: "trap", wasm: m64Mod, exportName: "trap_fill_zero_past_end", args: [], expectTrap: true },
  );

  // Active data segment with i64 offset = 2^32 (hi=1, lo=0) MUST trap at instantiation!
  const oobData64 = buildWasm({
    memory: { min: 1, max: 1, memory64: true },
    data: [{ mode: "active", offsetExpr: i64Const(0x1_0000_0000n), bytes: [0x41] }],
    funcs: [{ name: "noop", params: [], results: [], body: [] }],
  });
  cases.push({
    id: "trap/m64-instantiate-data-2p32",
    category: "trap",
    wasm: oobData64,
    exportName: "noop",
    args: [],
    expectTrap: true,
    instantiateTrap: true,
  });

  return cases;
}

function makeThreadsAtomicsCases(): CorpusCase[] {
  const cases: CorpusCase[] = [];

  // 1. wasm32 shared memory module exercising loads, stores, RMWs, narrow cmpxchg, fence, wait/notify, grow, and traps.
  const t32 = buildWasm({
    memory: { min: 1, max: 2, shared: true },
    funcs: [
      {
        name: "store_load_32_64",
        params: [],
        results: [T_I64],
        body: [
          ...i32Const(0), ...i32Const(0x12345678), ...feOp(0x17, 2, 0), // i32.atomic.store [0]
          ...i32Const(8), ...i64Const(0x0123456789abcdefn), ...feOp(0x18, 3, 0), // i64.atomic.store [8]
          ...feOp(0x03, 0x00), // atomic.fence
          ...i32Const(0), ...feOp(0x10, 2, 0), 0xad, // i32.atomic.load [0] -> i64.extend_i32_u
          ...i32Const(8), ...feOp(0x11, 3, 0), // i64.atomic.load [8]
          0x85, // i64.xor
        ],
      },
      {
        name: "subword_rmw_wrap",
        params: [],
        results: [T_I64],
        body: [
          // rmw8.add_u: store 0xff, add 0x1ff -> returns 255, byte becomes 0xfe (254)
          ...i32Const(16), ...i32Const(0xff), ...feOp(0x19, 0, 0),
          ...i32Const(16), ...i32Const(0x1ff), ...feOp(0x20, 0, 0), // i32.atomic.rmw8.add_u -> 255
          ...i32Const(16), ...feOp(0x12, 0, 0), // i32.atomic.load8_u -> 254
          0x6a, // 255 + 254 = 509
          // rmw16.sub_u: store 0x0001, sub 2 -> returns 1, u16 becomes 0xffff (65535)
          ...i32Const(20), ...i32Const(1), ...feOp(0x1a, 1, 0),
          ...i32Const(20), ...i32Const(2), ...feOp(0x28, 1, 0), // i32.atomic.rmw16.sub_u -> 1
          ...i32Const(20), ...feOp(0x13, 1, 0), // i32.atomic.load16_u -> 65535
          0x6a, 0x6a, 0xad, // extend_i32_u
          // i64.atomic.rmw32.or_u + load32_u zero-extension
          ...i32Const(24), ...i64Const(0x80000001n), ...feOp(0x1d, 2, 0),
          ...i32Const(24), ...i64Const(0x00000004n), ...feOp(0x39, 2, 0), // old=0x80000001n
          ...i32Const(24), ...feOp(0x16, 2, 0), // new=0x80000005n
          0x7c, 0x7c, // i64.add twice
        ],
      },
      {
        name: "rmw_all_ops_i64",
        params: [],
        results: [T_I64],
        body: [
          ...i32Const(32), ...i64Const(0x00ff00ff00ff00ffn), ...feOp(0x18, 3, 0),
          ...i32Const(32), ...i64Const(0x0f0f0f0f0f0f0f0fn), ...feOp(0x2d, 3, 0), 0x1a, // i64.atomic.rmw.and
          ...i32Const(32), ...i64Const(0xf000000000000000n), ...feOp(0x34, 3, 0), 0x1a, // i64.atomic.rmw.or
          ...i32Const(32), ...i64Const(0x0000000011111111n), ...feOp(0x3b, 3, 0), 0x1a, // i64.atomic.rmw.xor
          ...i32Const(32), ...i64Const(0x0000000000000007n), ...feOp(0x1f, 3, 0), 0x1a, // i64.atomic.rmw.add
          ...i32Const(32), ...i64Const(0x0000000000000003n), ...feOp(0x26, 3, 0), 0x1a, // i64.atomic.rmw.sub
          ...i32Const(32), ...i64Const(0x1122334455667788n), ...feOp(0x42, 3, 0), // i64.atomic.rmw.xchg -> old
          ...i32Const(32), ...feOp(0x11, 3, 0), // load new
          0x85, // xor
        ],
      },
      {
        name: "cmpxchg_narrow_and_wide",
        params: [],
        results: [T_I32],
        body: [
          // Narrow cmpxchg: byte at [48] is 0x00; expected=0x100 truncates to 0x00 -> SUCCEEDS, writes 0x5a!
          ...i32Const(48), ...i32Const(0x100), ...i32Const(0x5a), ...feOp(0x4a, 0, 0), // old=0
          ...i32Const(48), ...feOp(0x12, 0, 0), // loaded=0x5a
          0x6a,
          // Mismatching cmpxchg on [48]: expected=0x00 != 0x5a -> returns 0x5a, leaves 0x5a
          ...i32Const(48), ...i32Const(0x00), ...i32Const(0x99), ...feOp(0x4a, 0, 0),
          0x6a,
          ...i32Const(48), ...feOp(0x12, 0, 0),
          0x6a,
          // Wide i32.atomic.rmw.cmpxchg hit then miss
          ...i32Const(52), ...i32Const(0), ...i32Const(77), ...feOp(0x48, 2, 0), // returns 0, stores 77
          0x6a,
          ...i32Const(52), ...i32Const(77), ...i32Const(88), ...feOp(0x48, 2, 0), // returns 77, stores 88
          0x6a,
        ],
      },
      {
        name: "wait_notify_shared",
        params: [],
        results: [T_I32],
        body: [
          // wait32 mismatch -> 1
          ...i32Const(64), ...i32Const(99), ...i64Const(0n), ...feOp(0x01, 2, 0),
          // wait32 match timeout=0 -> 2
          ...i32Const(64), ...i32Const(0), ...i64Const(0n), ...feOp(0x01, 2, 0),
          0x41, 0x04, 0x74, 0x6a, // + (2 << 4)
          // wait64 match timeout=0 -> 2
          ...i32Const(72), ...i64Const(0n), ...i64Const(0n), ...feOp(0x02, 3, 0),
          0x41, 0x08, 0x74, 0x6a, // + (2 << 8)
          // notify with count=-1 (u32::MAX) -> 0
          ...i32Const(64), ...i32Const(-1), ...feOp(0x00, 2, 0),
          0x6a,
        ],
      },
      {
        name: "shared_grow",
        params: [],
        results: [T_I32],
        body: [
          ...i32Const(1), 0x40, 0x00, // grow(1) -> 1
          ...i32Const(1), 0x40, 0x00, // grow(1) -> -1 (past max 2)
          0x6a, // 1 + (-1) = 0
          0x3f, 0x00, // memory.size -> 2
          0x6a, // 2
        ],
      },
      { name: "trap_unaligned", params: [], results: [T_I32], body: [...i32Const(1), ...feOp(0x10, 2, 0)] },
      { name: "trap_oob_aligned", params: [], results: [T_I32], body: [...i32Const(65536), ...feOp(0x10, 2, 0)] },
      // Simultaneous unaligned + static offset > maxBytes (1-page max=1 in t32_1p below)
    ],
  });

  const t32OnePage = buildWasm({
    memory: { min: 1, max: 1, shared: true },
    funcs: [
      { name: "trap_sim_off65533", params: [], results: [T_I32], body: [...i32Const(0), ...feOp(0x10, 2, ...uleb64(65533n))] },
    ],
  });

  // Unshared memory: atomic load works, notify returns 0, wait32/wait64 trap.
  const t32Unshared = buildWasm({
    memory: { min: 1, max: 1, shared: false },
    funcs: [
      {
        name: "unshared_load_notify",
        params: [],
        results: [T_I32],
        body: [
          ...i32Const(0), ...i32Const(42), ...feOp(0x17, 2, 0),
          ...i32Const(0), ...feOp(0x10, 2, 0),
          ...i32Const(0), ...i32Const(1), ...feOp(0x00, 2, 0),
          0x6a, // 42 + 0 = 42
        ],
      },
      { name: "trap_wait32_unshared", params: [], results: [T_I32], body: [...i32Const(0), ...i32Const(99), ...i64Const(0n), ...feOp(0x01, 2, 0)] },
      { name: "trap_notify_unshared_unaligned", params: [], results: [T_I32], body: [...i32Const(1), ...i32Const(1), ...feOp(0x00, 2, 0)] },
    ],
  });

  // wasm64 shared memory (flags 0x07)
  const t64 = buildWasm({
    memory: { min: 1, max: 1, memory64: true, shared: true },
    funcs: [
      {
        name: "m64_atomics",
        params: [],
        results: [T_I64],
        body: [
          ...i64Const(0n), ...i64Const(100n), ...feOp(0x18, 3, 0),
          ...i64Const(0n), ...i64Const(23n), ...feOp(0x1f, 3, 0), // old=100, new=123
          ...i64Const(0n), ...i64Const(123n), ...i64Const(200n), ...feOp(0x49, 3, 0), // old=123, new=200
          0x7c, // 100 + 123 = 223
          ...i64Const(0n), ...i64Const(200n), ...i64Const(0n), ...feOp(0x02, 3, 0), 0xad, // wait64 timeout=0 -> 2
          0x7c, // 225
          ...i64Const(0n), ...i32Const(-1), ...feOp(0x00, 2, 0), 0xad, // notify -> 0
          0x7c,
        ],
      },
      { name: "trap_m64_unaligned", params: [], results: [T_I32], body: [...i64Const(65537n), ...feOp(0x10, 2, 0)] },
      { name: "trap_m64_wrap_aligned", params: [], results: [T_I32], body: [...i64Const(-4n), ...feOp(0x10, 2, 8)] },
      { name: "trap_m64_wrap_unaligned", params: [], results: [T_I32], body: [...i64Const(-4n), ...feOp(0x10, 2, 5)] },
      { name: "trap_m64_sim_off65537", params: [], results: [T_I32], body: [...i64Const(0n), ...feOp(0x10, 2, ...uleb64(65537n))] },
      { name: "trap_m64_sim_max", params: [], results: [T_I32], body: [...i64Const(-1n), ...feOp(0x10, 2, ...uleb64(0xffffffffffffffffn))] },
    ],
  });

  cases.push(
    { id: "threads/store-load-32-64", category: "core", wasm: t32, exportName: "store_load_32_64", args: [], expectTrap: false },
    { id: "threads/subword-rmw-wrap", category: "core", wasm: t32, exportName: "subword_rmw_wrap", args: [], expectTrap: false },
    { id: "threads/rmw-all-ops-i64", category: "core", wasm: t32, exportName: "rmw_all_ops_i64", args: [], expectTrap: false },
    { id: "threads/cmpxchg-narrow-wide", category: "core", wasm: t32, exportName: "cmpxchg_narrow_and_wide", args: [], expectTrap: false },
    { id: "threads/wait-notify-shared", category: "core", wasm: t32, exportName: "wait_notify_shared", args: [], expectTrap: false },
    { id: "threads/shared-grow", category: "core", wasm: t32, exportName: "shared_grow", args: [], expectTrap: false },
    { id: "threads/unshared-load-notify", category: "core", wasm: t32Unshared, exportName: "unshared_load_notify", args: [], expectTrap: false },
    { id: "threads/m64-atomics", category: "core", wasm: t64, exportName: "m64_atomics", args: [], expectTrap: false },
    { id: "trap/threads-unaligned", category: "trap", wasm: t32, exportName: "trap_unaligned", args: [], expectTrap: true },
    { id: "trap/threads-oob-aligned", category: "trap", wasm: t32, exportName: "trap_oob_aligned", args: [], expectTrap: true },
    { id: "trap/threads-wait32-unshared", category: "trap", wasm: t32Unshared, exportName: "trap_wait32_unshared", args: [], expectTrap: true },
    { id: "trap/threads-notify-unshared-unaligned", category: "trap", wasm: t32Unshared, exportName: "trap_notify_unshared_unaligned", args: [], expectTrap: true },
    { id: "trap/threads-sim-off65533", category: "trap", wasm: t32OnePage, exportName: "trap_sim_off65533", args: [], expectTrap: true, expectTrapSet: ["unaligned-atomic", "oob-memory"] },
    { id: "trap/threads-m64-unaligned", category: "trap", wasm: t64, exportName: "trap_m64_unaligned", args: [], expectTrap: true },
    { id: "trap/threads-m64-wrap-aligned", category: "trap", wasm: t64, exportName: "trap_m64_wrap_aligned", args: [], expectTrap: true },
    { id: "trap/threads-m64-wrap-unaligned", category: "trap", wasm: t64, exportName: "trap_m64_wrap_unaligned", args: [], expectTrap: true },
    { id: "trap/threads-m64-sim-off65537", category: "trap", wasm: t64, exportName: "trap_m64_sim_off65537", args: [], expectTrap: true, expectTrapSet: ["unaligned-atomic", "oob-memory"] },
    { id: "trap/threads-m64-sim-max", category: "trap", wasm: t64, exportName: "trap_m64_sim_max", args: [], expectTrap: true, expectTrapSet: ["unaligned-atomic", "oob-memory"] },
  );

  return cases;
}

function makeTailCallCases(): CorpusCase[] {
  const cases: CorpusCase[] = [];

  // Module 1: direct return_call chain, stack-unwind leftovers inside nested block, and depth-2000 tail recursion.
  const directMod = buildWasm({
    funcs: [
      // func 0: helper_mul_add(a: i32, b: i32) -> i32 = a * 3 + b
      {
        params: [T_I32, T_I32],
        results: [T_I32],
        body: [0x20, 0x00, ...i32Const(3), 0x6c, 0x20, 0x01, 0x6a],
      },
      // func 1: direct_chain(x: i32) -> i32 = return_call 0(x + 1, 7)
      {
        name: "direct_chain",
        params: [T_I32],
        results: [T_I32],
        body: [0x20, 0x00, ...i32Const(1), 0x6a, ...i32Const(7), 0x12, 0x00],
      },
      // func 2: unwind_leftovers(x: i32) -> i32 = block { push garbage 99, 88; return_call 0(x, 5) }
      {
        name: "unwind_leftovers",
        params: [T_I32],
        results: [T_I32],
        body: [0x02, T_VOID, ...i32Const(99), ...i32Const(88), 0x20, 0x00, ...i32Const(5), 0x12, 0x00, 0x0b, ...i32Const(0)],
      },
      // func 3: sum_tail(n: i32, acc: i32) -> i32 (tail-recursive sum 1..n)
      {
        name: "sum_tail",
        params: [T_I32, T_I32],
        results: [T_I32],
        locals: [[2, T_I32]],
        body: [
          // if n <= 0 return acc
          0x20, 0x00, ...i32Const(0), 0x4c, // i32.le_s
          0x04, T_VOID,
          0x20, 0x01, 0x0f,
          0x0b,
          // local2 = n - 1; local3 = acc + n; return_call 3(local2, local3)
          0x20, 0x00, ...i32Const(1), 0x6b, 0x21, 0x02,
          0x20, 0x01, 0x20, 0x00, 0x6a, 0x21, 0x03,
          0x20, 0x02, 0x20, 0x03, 0x12, 0x03,
        ],
      },
    ],
  });

  // Module 2: return_call_indirect through funcref table (valid + OOB + null + sig mismatch).
  const indirectMod = buildWasm({
    tables: [{ elemType: T_FUNCREF, min: 4, max: 4 }],
    elems: [
      { mode: "active", tableIdx: 0, offsetExpr: i32Const(0), funcIndices: [0, 1] },
      { mode: "active", tableIdx: 0, offsetExpr: i32Const(3), funcIndices: [2] },
    ],
    funcs: [
      // func 0 (type 0: (i32) -> i32): x + 10
      { params: [T_I32], results: [T_I32], body: [0x20, 0x00, ...i32Const(10), 0x6a] },
      // func 1 (type 0: (i32) -> i32): x * 2
      { params: [T_I32], results: [T_I32], body: [0x20, 0x00, ...i32Const(2), 0x6c] },
      // func 2 (type 1: (i32, i32) -> i32): wrong signature for type 0
      { params: [T_I32, T_I32], results: [T_I32], body: [0x20, 0x00, 0x20, 0x01, 0x6a] },
      // func 3 (type 1: (i32, i32) -> i32): dispatch(x, slot) -> return_call_indirect (type 0, table 0)
      {
        name: "dispatch",
        params: [T_I32, T_I32],
        results: [T_I32],
        body: [0x20, 0x00, 0x20, 0x01, 0x13, 0x00, 0x00],
      },
    ],
  });

  const tf: readonly ("tail-call")[] = ["tail-call"];
  cases.push(
    { id: "tail-call/direct-chain", category: "core", wasm: directMod, exportName: "direct_chain", args: [{ type: "i32", value: 13 }], expectTrap: false, wasmFeatures: tf },
    { id: "tail-call/unwind-leftovers", category: "core", wasm: directMod, exportName: "unwind_leftovers", args: [{ type: "i32", value: 17 }], expectTrap: false, wasmFeatures: tf },
    { id: "tail-call/deep-recursion-2000", category: "core", wasm: directMod, exportName: "sum_tail", args: [{ type: "i32", value: 2000 }, { type: "i32", value: 0 }], expectTrap: false, wasmFeatures: tf },
    { id: "tail-call/indirect-slot0", category: "core", wasm: indirectMod, exportName: "dispatch", args: [{ type: "i32", value: 15 }, { type: "i32", value: 0 }], expectTrap: false, wasmFeatures: tf },
    { id: "tail-call/indirect-slot1", category: "core", wasm: indirectMod, exportName: "dispatch", args: [{ type: "i32", value: 15 }, { type: "i32", value: 1 }], expectTrap: false, wasmFeatures: tf },
    { id: "trap/tail-call-indirect-null", category: "trap", wasm: indirectMod, exportName: "dispatch", args: [{ type: "i32", value: 1 }, { type: "i32", value: 2 }], expectTrap: true, wasmFeatures: tf },
    { id: "trap/tail-call-indirect-sig", category: "trap", wasm: indirectMod, exportName: "dispatch", args: [{ type: "i32", value: 1 }, { type: "i32", value: 3 }], expectTrap: true, wasmFeatures: tf },
    { id: "trap/tail-call-indirect-oob", category: "trap", wasm: indirectMod, exportName: "dispatch", args: [{ type: "i32", value: 1 }, { type: "i32", value: 9 }], expectTrap: true, wasmFeatures: tf },
  );
  return cases;
}

export function buildLockstepCorpus(): CorpusCase[] {
  return [
    ...makeCoreNumericCases(),
    ...makeSimdCases(),
    ...makeNanCases(),
    ...makeTrapCases(),
    ...makeMemory64Cases(),
    ...makeThreadsAtomicsCases(),
    ...makeTailCallCases(),
  ];
}
