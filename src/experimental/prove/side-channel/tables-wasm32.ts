/**
 * Closed WebAssembly (`wasm32`) side-channel instruction latency tables for
 * `wasm32-ct-v1` and `wasm32-ct-strict-v1`.
 *
 * Every unknown or unclassified instruction fails closed. Canonical SHA-256 digests are
 * bound into proof receipts.
 */
import { createHash } from "node:crypto";
import type { LatencyVerdict } from "./types.ts";

export type Wasm32CtModelId = "wasm32-ct-v1" | "wasm32-ct-strict-v1";
export type Wasm64CtModelId = "wasm64-ct-v1" | "wasm64-ct-strict-v1";
export type WasmThreadsCtModelId = "wasm32-threads-ct-v1" | "wasm64-threads-ct-v1";
export type WasmCtModelId = Wasm32CtModelId | Wasm64CtModelId | WasmThreadsCtModelId;

export type Wasm32LatencyRow = {
  mnemonic: string;
  ct: LatencyVerdict;
  ctStrict: LatencyVerdict;
};

export const WASM32_LATENCY_TABLE: readonly Wasm32LatencyRow[] = [
  // Structured control, parametric, variable, constants
  { mnemonic: "nop", ct: "fixed_all", ctStrict: "fixed_all" },
  { mnemonic: "block", ct: "fixed_all", ctStrict: "fixed_all" },
  { mnemonic: "loop", ct: "fixed_all", ctStrict: "fixed_all" },
  { mnemonic: "if", ct: "fixed_all", ctStrict: "fixed_all" },
  { mnemonic: "else", ct: "fixed_all", ctStrict: "fixed_all" },
  { mnemonic: "end", ct: "fixed_all", ctStrict: "fixed_all" },
  { mnemonic: "br", ct: "fixed_all", ctStrict: "fixed_all" },
  { mnemonic: "br_if", ct: "fixed_all", ctStrict: "fixed_all" },
  { mnemonic: "br_table", ct: "fixed_all", ctStrict: "fixed_all" },
  { mnemonic: "return", ct: "fixed_all", ctStrict: "fixed_all" },
  { mnemonic: "drop", ct: "fixed_all", ctStrict: "fixed_all" },
  { mnemonic: "select", ct: "fixed_all", ctStrict: "fixed_public_ctrl" },
  { mnemonic: "select_t", ct: "fixed_all", ctStrict: "fixed_public_ctrl" },
  { mnemonic: "local.get", ct: "fixed_all", ctStrict: "fixed_all" },
  { mnemonic: "local.set", ct: "fixed_all", ctStrict: "fixed_all" },
  { mnemonic: "local.tee", ct: "fixed_all", ctStrict: "fixed_all" },
  { mnemonic: "global.get", ct: "fixed_all", ctStrict: "fixed_all" },
  { mnemonic: "global.set", ct: "fixed_all", ctStrict: "fixed_all" },
  { mnemonic: "i32.const", ct: "fixed_all", ctStrict: "fixed_all" },
  { mnemonic: "i64.const", ct: "fixed_all", ctStrict: "fixed_all" },
  { mnemonic: "v128.const", ct: "fixed_all", ctStrict: "fixed_all" },

  // Linear memory loads, stores, size, bulk (addresses checked Public separately)
  { mnemonic: "i32.load", ct: "fixed_all", ctStrict: "fixed_all" },
  { mnemonic: "i64.load", ct: "fixed_all", ctStrict: "fixed_all" },
  { mnemonic: "i32.load8_s", ct: "fixed_all", ctStrict: "fixed_all" },
  { mnemonic: "i32.load8_u", ct: "fixed_all", ctStrict: "fixed_all" },
  { mnemonic: "i32.load16_s", ct: "fixed_all", ctStrict: "fixed_all" },
  { mnemonic: "i32.load16_u", ct: "fixed_all", ctStrict: "fixed_all" },
  { mnemonic: "i64.load8_s", ct: "fixed_all", ctStrict: "fixed_all" },
  { mnemonic: "i64.load8_u", ct: "fixed_all", ctStrict: "fixed_all" },
  { mnemonic: "i64.load16_s", ct: "fixed_all", ctStrict: "fixed_all" },
  { mnemonic: "i64.load16_u", ct: "fixed_all", ctStrict: "fixed_all" },
  { mnemonic: "i64.load32_s", ct: "fixed_all", ctStrict: "fixed_all" },
  { mnemonic: "i64.load32_u", ct: "fixed_all", ctStrict: "fixed_all" },
  { mnemonic: "i32.store", ct: "fixed_all", ctStrict: "fixed_all" },
  { mnemonic: "i64.store", ct: "fixed_all", ctStrict: "fixed_all" },
  { mnemonic: "i32.store8", ct: "fixed_all", ctStrict: "fixed_all" },
  { mnemonic: "i32.store16", ct: "fixed_all", ctStrict: "fixed_all" },
  { mnemonic: "i64.store8", ct: "fixed_all", ctStrict: "fixed_all" },
  { mnemonic: "i64.store16", ct: "fixed_all", ctStrict: "fixed_all" },
  { mnemonic: "i64.store32", ct: "fixed_all", ctStrict: "fixed_all" },
  { mnemonic: "v128.load", ct: "fixed_all", ctStrict: "fixed_all" },
  { mnemonic: "v128.store", ct: "fixed_all", ctStrict: "fixed_all" },
  { mnemonic: "memory.size", ct: "fixed_all", ctStrict: "fixed_all" },
  { mnemonic: "memory.grow", ct: "variable", ctStrict: "variable" },
  { mnemonic: "memory.copy", ct: "fixed_public_ctrl", ctStrict: "fixed_public_ctrl" },
  { mnemonic: "memory.fill", ct: "fixed_public_ctrl", ctStrict: "fixed_public_ctrl" },

  // i32 integer comparisons, arithmetic, logic, shifts, div/rem, bitscan
  { mnemonic: "i32.eqz", ct: "fixed_all", ctStrict: "fixed_all" },
  { mnemonic: "i32.eq", ct: "fixed_all", ctStrict: "fixed_all" },
  { mnemonic: "i32.ne", ct: "fixed_all", ctStrict: "fixed_all" },
  { mnemonic: "i32.lt_s", ct: "fixed_all", ctStrict: "fixed_all" },
  { mnemonic: "i32.lt_u", ct: "fixed_all", ctStrict: "fixed_all" },
  { mnemonic: "i32.gt_s", ct: "fixed_all", ctStrict: "fixed_all" },
  { mnemonic: "i32.gt_u", ct: "fixed_all", ctStrict: "fixed_all" },
  { mnemonic: "i32.le_s", ct: "fixed_all", ctStrict: "fixed_all" },
  { mnemonic: "i32.le_u", ct: "fixed_all", ctStrict: "fixed_all" },
  { mnemonic: "i32.ge_s", ct: "fixed_all", ctStrict: "fixed_all" },
  { mnemonic: "i32.ge_u", ct: "fixed_all", ctStrict: "fixed_all" },
  { mnemonic: "i32.add", ct: "fixed_all", ctStrict: "fixed_all" },
  { mnemonic: "i32.sub", ct: "fixed_all", ctStrict: "fixed_all" },
  { mnemonic: "i32.mul", ct: "fixed_all", ctStrict: "fixed_all" },
  { mnemonic: "i32.and", ct: "fixed_all", ctStrict: "fixed_all" },
  { mnemonic: "i32.or", ct: "fixed_all", ctStrict: "fixed_all" },
  { mnemonic: "i32.xor", ct: "fixed_all", ctStrict: "fixed_all" },
  { mnemonic: "i32.popcnt", ct: "fixed_all", ctStrict: "fixed_all" },
  { mnemonic: "i32.shl", ct: "fixed_public_ctrl", ctStrict: "fixed_public_ctrl" },
  { mnemonic: "i32.shr_s", ct: "fixed_public_ctrl", ctStrict: "fixed_public_ctrl" },
  { mnemonic: "i32.shr_u", ct: "fixed_public_ctrl", ctStrict: "fixed_public_ctrl" },
  { mnemonic: "i32.rotl", ct: "fixed_public_ctrl", ctStrict: "fixed_public_ctrl" },
  { mnemonic: "i32.rotr", ct: "fixed_public_ctrl", ctStrict: "fixed_public_ctrl" },
  { mnemonic: "i32.div_s", ct: "variable", ctStrict: "variable" },
  { mnemonic: "i32.div_u", ct: "variable", ctStrict: "variable" },
  { mnemonic: "i32.rem_s", ct: "variable", ctStrict: "variable" },
  { mnemonic: "i32.rem_u", ct: "variable", ctStrict: "variable" },
  { mnemonic: "i32.clz", ct: "variable", ctStrict: "variable" },
  { mnemonic: "i32.ctz", ct: "variable", ctStrict: "variable" },

  // i64 integer comparisons, arithmetic, logic, shifts, div/rem, bitscan
  { mnemonic: "i64.eqz", ct: "fixed_all", ctStrict: "fixed_all" },
  { mnemonic: "i64.eq", ct: "fixed_all", ctStrict: "fixed_all" },
  { mnemonic: "i64.ne", ct: "fixed_all", ctStrict: "fixed_all" },
  { mnemonic: "i64.lt_s", ct: "fixed_all", ctStrict: "fixed_all" },
  { mnemonic: "i64.lt_u", ct: "fixed_all", ctStrict: "fixed_all" },
  { mnemonic: "i64.gt_s", ct: "fixed_all", ctStrict: "fixed_all" },
  { mnemonic: "i64.gt_u", ct: "fixed_all", ctStrict: "fixed_all" },
  { mnemonic: "i64.le_s", ct: "fixed_all", ctStrict: "fixed_all" },
  { mnemonic: "i64.le_u", ct: "fixed_all", ctStrict: "fixed_all" },
  { mnemonic: "i64.ge_s", ct: "fixed_all", ctStrict: "fixed_all" },
  { mnemonic: "i64.ge_u", ct: "fixed_all", ctStrict: "fixed_all" },
  { mnemonic: "i64.add", ct: "fixed_all", ctStrict: "fixed_all" },
  { mnemonic: "i64.sub", ct: "fixed_all", ctStrict: "fixed_all" },
  { mnemonic: "i64.mul", ct: "fixed_all", ctStrict: "fixed_all" },
  { mnemonic: "i64.and", ct: "fixed_all", ctStrict: "fixed_all" },
  { mnemonic: "i64.or", ct: "fixed_all", ctStrict: "fixed_all" },
  { mnemonic: "i64.xor", ct: "fixed_all", ctStrict: "fixed_all" },
  { mnemonic: "i64.popcnt", ct: "fixed_all", ctStrict: "fixed_all" },
  { mnemonic: "i64.shl", ct: "fixed_public_ctrl", ctStrict: "fixed_public_ctrl" },
  { mnemonic: "i64.shr_s", ct: "fixed_public_ctrl", ctStrict: "fixed_public_ctrl" },
  { mnemonic: "i64.shr_u", ct: "fixed_public_ctrl", ctStrict: "fixed_public_ctrl" },
  { mnemonic: "i64.rotl", ct: "fixed_public_ctrl", ctStrict: "fixed_public_ctrl" },
  { mnemonic: "i64.rotr", ct: "fixed_public_ctrl", ctStrict: "fixed_public_ctrl" },
  { mnemonic: "i64.div_s", ct: "variable", ctStrict: "variable" },
  { mnemonic: "i64.div_u", ct: "variable", ctStrict: "variable" },
  { mnemonic: "i64.rem_s", ct: "variable", ctStrict: "variable" },
  { mnemonic: "i64.rem_u", ct: "variable", ctStrict: "variable" },
  { mnemonic: "i64.clz", ct: "variable", ctStrict: "variable" },
  { mnemonic: "i64.ctz", ct: "variable", ctStrict: "variable" },

  // Integer wrap and sign/zero extensions
  { mnemonic: "i32.wrap_i64", ct: "fixed_all", ctStrict: "fixed_all" },
  { mnemonic: "i64.extend_i32_s", ct: "fixed_all", ctStrict: "fixed_all" },
  { mnemonic: "i64.extend_i32_u", ct: "fixed_all", ctStrict: "fixed_all" },
  { mnemonic: "i32.extend8_s", ct: "fixed_all", ctStrict: "fixed_all" },
  { mnemonic: "i32.extend16_s", ct: "fixed_all", ctStrict: "fixed_all" },
  { mnemonic: "i64.extend8_s", ct: "fixed_all", ctStrict: "fixed_all" },
  { mnemonic: "i64.extend16_s", ct: "fixed_all", ctStrict: "fixed_all" },
  { mnemonic: "i64.extend32_s", ct: "fixed_all", ctStrict: "fixed_all" },

  // Floating-point ops (variable latency on subnormals/NaN/div/sqrt)
  { mnemonic: "f32.const", ct: "fixed_all", ctStrict: "fixed_all" },
  { mnemonic: "f64.const", ct: "fixed_all", ctStrict: "fixed_all" },
  { mnemonic: "f32.load", ct: "variable", ctStrict: "variable" },
  { mnemonic: "f64.load", ct: "variable", ctStrict: "variable" },
  { mnemonic: "f32.store", ct: "variable", ctStrict: "variable" },
  { mnemonic: "f64.store", ct: "variable", ctStrict: "variable" },
  { mnemonic: "f32.add", ct: "variable", ctStrict: "variable" },
  { mnemonic: "f32.sub", ct: "variable", ctStrict: "variable" },
  { mnemonic: "f32.mul", ct: "variable", ctStrict: "variable" },
  { mnemonic: "f32.div", ct: "variable", ctStrict: "variable" },
  { mnemonic: "f32.sqrt", ct: "variable", ctStrict: "variable" },
  { mnemonic: "f32.min", ct: "variable", ctStrict: "variable" },
  { mnemonic: "f32.max", ct: "variable", ctStrict: "variable" },
  { mnemonic: "f32.eq", ct: "variable", ctStrict: "variable" },
  { mnemonic: "f32.ne", ct: "variable", ctStrict: "variable" },
  { mnemonic: "f32.lt", ct: "variable", ctStrict: "variable" },
  { mnemonic: "f32.gt", ct: "variable", ctStrict: "variable" },
  { mnemonic: "f32.le", ct: "variable", ctStrict: "variable" },
  { mnemonic: "f32.ge", ct: "variable", ctStrict: "variable" },
  { mnemonic: "f64.add", ct: "variable", ctStrict: "variable" },
  { mnemonic: "f64.sub", ct: "variable", ctStrict: "variable" },
  { mnemonic: "f64.mul", ct: "variable", ctStrict: "variable" },
  { mnemonic: "f64.div", ct: "variable", ctStrict: "variable" },
  { mnemonic: "f64.sqrt", ct: "variable", ctStrict: "variable" },
  { mnemonic: "f64.min", ct: "variable", ctStrict: "variable" },
  { mnemonic: "f64.max", ct: "variable", ctStrict: "variable" },
  { mnemonic: "f64.eq", ct: "variable", ctStrict: "variable" },
  { mnemonic: "f64.ne", ct: "variable", ctStrict: "variable" },
  { mnemonic: "f64.lt", ct: "variable", ctStrict: "variable" },
  { mnemonic: "f64.gt", ct: "variable", ctStrict: "variable" },
  { mnemonic: "f64.le", ct: "variable", ctStrict: "variable" },
  { mnemonic: "f64.ge", ct: "variable", ctStrict: "variable" },

  // Integer SIMD128 ops
  { mnemonic: "v128.not", ct: "fixed_all", ctStrict: "fixed_all" },
  { mnemonic: "v128.and", ct: "fixed_all", ctStrict: "fixed_all" },
  { mnemonic: "v128.andnot", ct: "fixed_all", ctStrict: "fixed_all" },
  { mnemonic: "v128.or", ct: "fixed_all", ctStrict: "fixed_all" },
  { mnemonic: "v128.xor", ct: "fixed_all", ctStrict: "fixed_all" },
  { mnemonic: "v128.bitselect", ct: "fixed_all", ctStrict: "fixed_all" },
  { mnemonic: "v128.any_true", ct: "fixed_all", ctStrict: "fixed_all" },
  { mnemonic: "i8x16.splat", ct: "fixed_all", ctStrict: "fixed_all" },
  { mnemonic: "i16x8.splat", ct: "fixed_all", ctStrict: "fixed_all" },
  { mnemonic: "i32x4.splat", ct: "fixed_all", ctStrict: "fixed_all" },
  { mnemonic: "i64x2.splat", ct: "fixed_all", ctStrict: "fixed_all" },
  { mnemonic: "i8x16.eq", ct: "fixed_all", ctStrict: "fixed_all" },
  { mnemonic: "i8x16.ne", ct: "fixed_all", ctStrict: "fixed_all" },
  { mnemonic: "i8x16.add", ct: "fixed_all", ctStrict: "fixed_all" },
  { mnemonic: "i8x16.sub", ct: "fixed_all", ctStrict: "fixed_all" },
  { mnemonic: "i8x16.bitmask", ct: "fixed_all", ctStrict: "fixed_all" },
  { mnemonic: "i8x16.swizzle", ct: "fixed_all", ctStrict: "fixed_all" },
  { mnemonic: "i8x16.shuffle", ct: "fixed_all", ctStrict: "fixed_all" },
  { mnemonic: "i8x16.shl", ct: "fixed_public_ctrl", ctStrict: "fixed_public_ctrl" },
  { mnemonic: "i8x16.shr_s", ct: "fixed_public_ctrl", ctStrict: "fixed_public_ctrl" },
  { mnemonic: "i8x16.shr_u", ct: "fixed_public_ctrl", ctStrict: "fixed_public_ctrl" },
  { mnemonic: "i16x8.add", ct: "fixed_all", ctStrict: "fixed_all" },
  { mnemonic: "i16x8.sub", ct: "fixed_all", ctStrict: "fixed_all" },
  { mnemonic: "i16x8.shl", ct: "fixed_public_ctrl", ctStrict: "fixed_public_ctrl" },
  { mnemonic: "i16x8.shr_s", ct: "fixed_public_ctrl", ctStrict: "fixed_public_ctrl" },
  { mnemonic: "i16x8.shr_u", ct: "fixed_public_ctrl", ctStrict: "fixed_public_ctrl" },
  { mnemonic: "i32x4.add", ct: "fixed_all", ctStrict: "fixed_all" },
  { mnemonic: "i32x4.sub", ct: "fixed_all", ctStrict: "fixed_all" },
  { mnemonic: "i32x4.mul", ct: "fixed_all", ctStrict: "fixed_all" },
  { mnemonic: "i32x4.shl", ct: "fixed_public_ctrl", ctStrict: "fixed_public_ctrl" },
  { mnemonic: "i32x4.shr_s", ct: "fixed_public_ctrl", ctStrict: "fixed_public_ctrl" },
  { mnemonic: "i32x4.shr_u", ct: "fixed_public_ctrl", ctStrict: "fixed_public_ctrl" },
  { mnemonic: "i64x2.add", ct: "fixed_all", ctStrict: "fixed_all" },
  { mnemonic: "i64x2.sub", ct: "fixed_all", ctStrict: "fixed_all" },
  { mnemonic: "i64x2.shl", ct: "fixed_public_ctrl", ctStrict: "fixed_public_ctrl" },
  { mnemonic: "i64x2.shr_s", ct: "fixed_public_ctrl", ctStrict: "fixed_public_ctrl" },
  { mnemonic: "i64x2.shr_u", ct: "fixed_public_ctrl", ctStrict: "fixed_public_ctrl" },
];

/**
 * All 67 WebAssembly Threads & Atomics (`0xfe`) opcodes, classified as `"variable"` under
 * `wasm32-threads-ct-v1` and `wasm64-threads-ct-v1` (kept strictly separate from
 * `WASM32_LATENCY_TABLE` so all four legacy CT table SHA-256 digests remain frozen).
 */
export const WASM_THREADS_ATOMIC_LATENCY_ROWS: readonly Wasm32LatencyRow[] = [
  { mnemonic: "memory.atomic.notify", ct: "variable", ctStrict: "variable" },
  { mnemonic: "memory.atomic.wait32", ct: "variable", ctStrict: "variable" },
  { mnemonic: "memory.atomic.wait64", ct: "variable", ctStrict: "variable" },
  { mnemonic: "atomic.fence", ct: "variable", ctStrict: "variable" },
  { mnemonic: "i32.atomic.load", ct: "variable", ctStrict: "variable" },
  { mnemonic: "i64.atomic.load", ct: "variable", ctStrict: "variable" },
  { mnemonic: "i32.atomic.load8_u", ct: "variable", ctStrict: "variable" },
  { mnemonic: "i32.atomic.load16_u", ct: "variable", ctStrict: "variable" },
  { mnemonic: "i64.atomic.load8_u", ct: "variable", ctStrict: "variable" },
  { mnemonic: "i64.atomic.load16_u", ct: "variable", ctStrict: "variable" },
  { mnemonic: "i64.atomic.load32_u", ct: "variable", ctStrict: "variable" },
  { mnemonic: "i32.atomic.store", ct: "variable", ctStrict: "variable" },
  { mnemonic: "i64.atomic.store", ct: "variable", ctStrict: "variable" },
  { mnemonic: "i32.atomic.store8", ct: "variable", ctStrict: "variable" },
  { mnemonic: "i32.atomic.store16", ct: "variable", ctStrict: "variable" },
  { mnemonic: "i64.atomic.store8", ct: "variable", ctStrict: "variable" },
  { mnemonic: "i64.atomic.store16", ct: "variable", ctStrict: "variable" },
  { mnemonic: "i64.atomic.store32", ct: "variable", ctStrict: "variable" },
  { mnemonic: "i32.atomic.rmw.add", ct: "variable", ctStrict: "variable" },
  { mnemonic: "i64.atomic.rmw.add", ct: "variable", ctStrict: "variable" },
  { mnemonic: "i32.atomic.rmw8.add_u", ct: "variable", ctStrict: "variable" },
  { mnemonic: "i32.atomic.rmw16.add_u", ct: "variable", ctStrict: "variable" },
  { mnemonic: "i64.atomic.rmw8.add_u", ct: "variable", ctStrict: "variable" },
  { mnemonic: "i64.atomic.rmw16.add_u", ct: "variable", ctStrict: "variable" },
  { mnemonic: "i64.atomic.rmw32.add_u", ct: "variable", ctStrict: "variable" },
  { mnemonic: "i32.atomic.rmw.sub", ct: "variable", ctStrict: "variable" },
  { mnemonic: "i64.atomic.rmw.sub", ct: "variable", ctStrict: "variable" },
  { mnemonic: "i32.atomic.rmw8.sub_u", ct: "variable", ctStrict: "variable" },
  { mnemonic: "i32.atomic.rmw16.sub_u", ct: "variable", ctStrict: "variable" },
  { mnemonic: "i64.atomic.rmw8.sub_u", ct: "variable", ctStrict: "variable" },
  { mnemonic: "i64.atomic.rmw16.sub_u", ct: "variable", ctStrict: "variable" },
  { mnemonic: "i64.atomic.rmw32.sub_u", ct: "variable", ctStrict: "variable" },
  { mnemonic: "i32.atomic.rmw.and", ct: "variable", ctStrict: "variable" },
  { mnemonic: "i64.atomic.rmw.and", ct: "variable", ctStrict: "variable" },
  { mnemonic: "i32.atomic.rmw8.and_u", ct: "variable", ctStrict: "variable" },
  { mnemonic: "i32.atomic.rmw16.and_u", ct: "variable", ctStrict: "variable" },
  { mnemonic: "i64.atomic.rmw8.and_u", ct: "variable", ctStrict: "variable" },
  { mnemonic: "i64.atomic.rmw16.and_u", ct: "variable", ctStrict: "variable" },
  { mnemonic: "i64.atomic.rmw32.and_u", ct: "variable", ctStrict: "variable" },
  { mnemonic: "i32.atomic.rmw.or", ct: "variable", ctStrict: "variable" },
  { mnemonic: "i64.atomic.rmw.or", ct: "variable", ctStrict: "variable" },
  { mnemonic: "i32.atomic.rmw8.or_u", ct: "variable", ctStrict: "variable" },
  { mnemonic: "i32.atomic.rmw16.or_u", ct: "variable", ctStrict: "variable" },
  { mnemonic: "i64.atomic.rmw8.or_u", ct: "variable", ctStrict: "variable" },
  { mnemonic: "i64.atomic.rmw16.or_u", ct: "variable", ctStrict: "variable" },
  { mnemonic: "i64.atomic.rmw32.or_u", ct: "variable", ctStrict: "variable" },
  { mnemonic: "i32.atomic.rmw.xor", ct: "variable", ctStrict: "variable" },
  { mnemonic: "i64.atomic.rmw.xor", ct: "variable", ctStrict: "variable" },
  { mnemonic: "i32.atomic.rmw8.xor_u", ct: "variable", ctStrict: "variable" },
  { mnemonic: "i32.atomic.rmw16.xor_u", ct: "variable", ctStrict: "variable" },
  { mnemonic: "i64.atomic.rmw8.xor_u", ct: "variable", ctStrict: "variable" },
  { mnemonic: "i64.atomic.rmw16.xor_u", ct: "variable", ctStrict: "variable" },
  { mnemonic: "i64.atomic.rmw32.xor_u", ct: "variable", ctStrict: "variable" },
  { mnemonic: "i32.atomic.rmw.xchg", ct: "variable", ctStrict: "variable" },
  { mnemonic: "i64.atomic.rmw.xchg", ct: "variable", ctStrict: "variable" },
  { mnemonic: "i32.atomic.rmw8.xchg_u", ct: "variable", ctStrict: "variable" },
  { mnemonic: "i32.atomic.rmw16.xchg_u", ct: "variable", ctStrict: "variable" },
  { mnemonic: "i64.atomic.rmw8.xchg_u", ct: "variable", ctStrict: "variable" },
  { mnemonic: "i64.atomic.rmw16.xchg_u", ct: "variable", ctStrict: "variable" },
  { mnemonic: "i64.atomic.rmw32.xchg_u", ct: "variable", ctStrict: "variable" },
  { mnemonic: "i32.atomic.rmw.cmpxchg", ct: "variable", ctStrict: "variable" },
  { mnemonic: "i64.atomic.rmw.cmpxchg", ct: "variable", ctStrict: "variable" },
  { mnemonic: "i32.atomic.rmw8.cmpxchg_u", ct: "variable", ctStrict: "variable" },
  { mnemonic: "i32.atomic.rmw16.cmpxchg_u", ct: "variable", ctStrict: "variable" },
  { mnemonic: "i64.atomic.rmw8.cmpxchg_u", ct: "variable", ctStrict: "variable" },
  { mnemonic: "i64.atomic.rmw16.cmpxchg_u", ct: "variable", ctStrict: "variable" },
  { mnemonic: "i64.atomic.rmw32.cmpxchg_u", ct: "variable", ctStrict: "variable" },
];

function isWasmThreadsCtModel(model: WasmCtModelId): boolean {
  return model === "wasm32-threads-ct-v1" || model === "wasm64-threads-ct-v1";
}

function verdictForWasmModel(r: Wasm32LatencyRow, model: WasmCtModelId): LatencyVerdict {
  switch (model) {
    case "wasm32-ct-v1":
    case "wasm64-ct-v1":
    case "wasm32-threads-ct-v1":
    case "wasm64-threads-ct-v1":
      return r.ct;
    case "wasm32-ct-strict-v1":
    case "wasm64-ct-strict-v1":
      return r.ctStrict;
  }
}

export function lookupWasm32Latency(mnemonic: string, model: WasmCtModelId): LatencyVerdict | null {
  for (let i = 0; i < WASM32_LATENCY_TABLE.length; i++) {
    const r = WASM32_LATENCY_TABLE[i] as Wasm32LatencyRow;
    if (r.mnemonic === mnemonic) {
      return verdictForWasmModel(r, model);
    }
  }
  if (isWasmThreadsCtModel(model)) {
    for (let i = 0; i < WASM_THREADS_ATOMIC_LATENCY_ROWS.length; i++) {
      const r = WASM_THREADS_ATOMIC_LATENCY_ROWS[i] as Wasm32LatencyRow;
      if (r.mnemonic === mnemonic) {
        return verdictForWasmModel(r, model);
      }
    }
  }
  return null;
}

export function assumedCpuFeatureForWasm32Model(model: WasmCtModelId): string {
  switch (model) {
    case "wasm32-ct-v1":
    case "wasm64-ct-v1":
      return "wasm_host_constant_time_lowering";
    case "wasm32-ct-strict-v1":
    case "wasm64-ct-strict-v1":
      return "wasm_host_constant_time_lowering_no_select";
    case "wasm32-threads-ct-v1":
    case "wasm64-threads-ct-v1":
      return "wasm_host_constant_time_lowering_threads_unshared";
  }
}

function sha256Text(s: string): string {
  return "sha256:" + createHash("sha256").update(s, "utf8").digest("hex");
}

export function latencyTableWasm32Sha256(model: WasmCtModelId): string {
  const lines: string[] = ["model:" + model];
  for (let i = 0; i < WASM32_LATENCY_TABLE.length; i++) {
    const r = WASM32_LATENCY_TABLE[i] as Wasm32LatencyRow;
    const v = verdictForWasmModel(r, model);
    lines.push(r.mnemonic + ":" + v);
  }
  if (isWasmThreadsCtModel(model)) {
    for (let i = 0; i < WASM_THREADS_ATOMIC_LATENCY_ROWS.length; i++) {
      const r = WASM_THREADS_ATOMIC_LATENCY_ROWS[i] as Wasm32LatencyRow;
      const v = verdictForWasmModel(r, model);
      lines.push(r.mnemonic + ":" + v);
    }
  }
  return sha256Text(lines.join("\n"));
}

export function transferTablesWasm32Sha256(model: WasmCtModelId = "wasm32-ct-v1"): string {
  const tag =
    model === "wasm64-threads-ct-v1"
      ? "transfer-tables-wasm64-threads-v1"
      : model === "wasm32-threads-ct-v1"
        ? "transfer-tables-wasm32-threads-v1"
        : model === "wasm64-ct-v1" || model === "wasm64-ct-strict-v1"
          ? "transfer-tables-wasm64-v1"
          : "transfer-tables-wasm32-v1";
  return sha256Text(
    [
      tag,
      "lattice:public<secret",
      "memory:single-conservative-bit",
      "erasure:locals+globals+writable-memory-coverage+tier2-smt",
      "host-jit:unverified",
    ].join("\n"),
  );
}
