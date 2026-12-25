/**
 * Complete WebAssembly 2.0 Fixed-Width SIMD128 integer, bitwise, lane, shuffle/swizzle,
 * and memory SMT-LIB2 symbolic step engine (`178 / 236` SIMD128 opcodes; `P4.2`).
 *
 * Uses exact 16×8-bit lane vectors (`(_ BitVec 8)`) so byte-level operations avoid
 * 128-bit `concat`/`extract` blowup while wider lane ops (`i16x8`, `i32x4`, `i64x2`)
 * pack/unpack exact little-endian sub-lanes. Zero `BigInt`; compiles statically under
 * `scriptc --strict`.
 */
import type { WasmInsn } from "../../wasm/decode.ts";

export type WasmSimdStackVal = {
  type: "i32" | "i64" | "f32" | "f64" | "v128";
  expr: string;
  lanes?: string[];
  lanes16?: string[];
  lanes32?: string[];
  boolLanes?: string[];
};

export type WasmSimdStepContext = {
  readonly stack: WasmSimdStackVal[];
  readonly mem: string;
  setMem(nextMem: string): void;
  pushTrapCheck(cond: string): void;
  readonly interferenceHavoc: boolean;
  havocMem(): boolean;
  boundsCheck(baseExpr: string, offset: number, offsetHi: number, width: number): string;
  loadBytes(baseExpr: string, offset: number, offsetHi: number, count: number): string[];
  storeBytes(baseExpr: string, offset: number, offsetHi: number, byteExprs: readonly string[]): string;
};

export type WasmSimdStepResult =
  | { handled: false }
  | { handled: true; ok: true }
  | { handled: true; ok: false; code: string; message: string };

/** All 178 non-FP WebAssembly 2.0 Fixed-Width SIMD128 opcodes modeled by this module. */
export const WASM_SIMD128_INTEGER_MEM_MNEMONICS: readonly string[] = [
  // Memory (22)
  "v128.load", "v128.load8x8_s", "v128.load8x8_u", "v128.load16x4_s", "v128.load16x4_u",
  "v128.load32x2_s", "v128.load32x2_u", "v128.load8_splat", "v128.load16_splat",
  "v128.load32_splat", "v128.load64_splat", "v128.store", "v128.load32_zero", "v128.load64_zero",
  "v128.load8_lane", "v128.load16_lane", "v128.load32_lane", "v128.load64_lane",
  "v128.store8_lane", "v128.store16_lane", "v128.store32_lane", "v128.store64_lane",
  // Const, shuffle, swizzle, integer splats, integer extract/replace lane (17)
  "v128.const", "i8x16.shuffle", "i8x16.swizzle",
  "i8x16.splat", "i16x8.splat", "i32x4.splat", "i64x2.splat",
  "i8x16.extract_lane_s", "i8x16.extract_lane_u", "i8x16.replace_lane",
  "i16x8.extract_lane_s", "i16x8.extract_lane_u", "i16x8.replace_lane",
  "i32x4.extract_lane", "i32x4.replace_lane", "i64x2.extract_lane", "i64x2.replace_lane",
  // Bitwise (7)
  "v128.not", "v128.and", "v128.andnot", "v128.or", "v128.xor", "v128.bitselect", "v128.any_true",
  // Integer comparisons (36)
  "i8x16.eq", "i8x16.ne", "i8x16.lt_s", "i8x16.lt_u", "i8x16.gt_s", "i8x16.gt_u", "i8x16.le_s", "i8x16.le_u", "i8x16.ge_s", "i8x16.ge_u",
  "i16x8.eq", "i16x8.ne", "i16x8.lt_s", "i16x8.lt_u", "i16x8.gt_s", "i16x8.gt_u", "i16x8.le_s", "i16x8.le_u", "i16x8.ge_s", "i16x8.ge_u",
  "i32x4.eq", "i32x4.ne", "i32x4.lt_s", "i32x4.lt_u", "i32x4.gt_s", "i32x4.gt_u", "i32x4.le_s", "i32x4.le_u", "i32x4.ge_s", "i32x4.ge_u",
  "i64x2.eq", "i64x2.ne", "i64x2.lt_s", "i64x2.gt_s", "i64x2.le_s", "i64x2.ge_s",
  // Unary, shifts, all_true, bitmask, popcnt (29)
  "i8x16.abs", "i8x16.neg", "i8x16.popcnt", "i8x16.all_true", "i8x16.bitmask", "i8x16.shl", "i8x16.shr_s", "i8x16.shr_u",
  "i16x8.abs", "i16x8.neg", "i16x8.all_true", "i16x8.bitmask", "i16x8.shl", "i16x8.shr_s", "i16x8.shr_u",
  "i32x4.abs", "i32x4.neg", "i32x4.all_true", "i32x4.bitmask", "i32x4.shl", "i32x4.shr_s", "i32x4.shr_u",
  "i64x2.abs", "i64x2.neg", "i64x2.all_true", "i64x2.bitmask", "i64x2.shl", "i64x2.shr_s", "i64x2.shr_u",
  // Arithmetic, sat, min/max, avgr, narrow, extend, extadd, extmul, dot, q15mulr (67)
  "i8x16.narrow_i16x8_s", "i8x16.narrow_i16x8_u",
  "i8x16.add", "i8x16.add_sat_s", "i8x16.add_sat_u", "i8x16.sub", "i8x16.sub_sat_s", "i8x16.sub_sat_u",
  "i8x16.min_s", "i8x16.min_u", "i8x16.max_s", "i8x16.max_u", "i8x16.avgr_u",
  "i16x8.extadd_pairwise_i8x16_s", "i16x8.extadd_pairwise_i8x16_u",
  "i32x4.extadd_pairwise_i16x8_s", "i32x4.extadd_pairwise_i16x8_u",
  "i16x8.q15mulr_sat_s", "i16x8.narrow_i32x4_s", "i16x8.narrow_i32x4_u",
  "i16x8.extend_low_i8x16_s", "i16x8.extend_high_i8x16_s", "i16x8.extend_low_i8x16_u", "i16x8.extend_high_i8x16_u",
  "i16x8.add", "i16x8.add_sat_s", "i16x8.add_sat_u", "i16x8.sub", "i16x8.sub_sat_s", "i16x8.sub_sat_u",
  "i16x8.mul", "i16x8.min_s", "i16x8.min_u", "i16x8.max_s", "i16x8.max_u", "i16x8.avgr_u",
  "i16x8.extmul_low_i8x16_s", "i16x8.extmul_high_i8x16_s", "i16x8.extmul_low_i8x16_u", "i16x8.extmul_high_i8x16_u",
  "i32x4.extend_low_i16x8_s", "i32x4.extend_high_i16x8_s", "i32x4.extend_low_i16x8_u", "i32x4.extend_high_i16x8_u",
  "i32x4.add", "i32x4.sub", "i32x4.mul", "i32x4.min_s", "i32x4.min_u", "i32x4.max_s", "i32x4.max_u",
  "i32x4.dot_i16x8_s",
  "i32x4.extmul_low_i16x8_s", "i32x4.extmul_high_i16x8_s", "i32x4.extmul_low_i16x8_u", "i32x4.extmul_high_i16x8_u",
  "i64x2.extend_low_i32x4_s", "i64x2.extend_high_i32x4_s", "i64x2.extend_low_i32x4_u", "i64x2.extend_high_i32x4_u",
  "i64x2.add", "i64x2.sub", "i64x2.mul",
  "i64x2.extmul_low_i32x4_s", "i64x2.extmul_high_i32x4_s", "i64x2.extmul_low_i32x4_u", "i64x2.extmul_high_i32x4_u",
];

function bvHexByte(n: number): string {
  const b = n & 0xff;
  return "#x" + (b < 16 ? "0" : "") + b.toString(16);
}

function makeV128(lanes: string[], boolLanes?: string[]): WasmSimdStackVal {
  return boolLanes !== undefined ? { type: "v128", expr: "", lanes, boolLanes } : { type: "v128", expr: "", lanes };
}

function lanesOf(v: WasmSimdStackVal): string[] {
  if (v.lanes !== undefined) return v.lanes;
  if (v.lanes16 !== undefined) return unpackLanes(v.lanes16, 2);
  if (v.lanes32 !== undefined) return unpackLanes(v.lanes32, 4);
  const out: string[] = [];
  for (let i = 0; i < 16; i++) {
    out.push("((_ extract " + String(i * 8 + 7) + " " + String(i * 8) + ") " + v.expr + ")");
  }
  return out;
}

/** Packs 16 byte terms into `16 / widthBytes` little-endian `(_ BitVec widthBits)` lane terms. */
function packLanes(bytes: readonly string[], widthBytes: 1 | 2 | 4 | 8): string[] {
  if (widthBytes === 1) return bytes.slice();
  const count = 16 / widthBytes;
  const out: string[] = [];
  for (let lane = 0; lane < count; lane++) {
    const base = lane * widthBytes;
    let acc = bytes[base + widthBytes - 1] as string;
    for (let k = widthBytes - 2; k >= 0; k--) {
      acc = "(concat " + acc + " " + (bytes[base + k] as string) + ")";
    }
    out.push(acc);
  }
  return out;
}

/** Unpacks `16 / widthBytes` little-endian `(_ BitVec widthBits)` lane terms into 16 byte terms. */
function unpackLanes(lanes: readonly string[], widthBytes: 1 | 2 | 4 | 8): string[] {
  if (widthBytes === 1) return lanes.slice();
  const out: string[] = [];
  for (let lane = 0; lane < lanes.length; lane++) {
    const term = lanes[lane] as string;
    for (let k = 0; k < widthBytes; k++) {
      out.push("((_ extract " + String(k * 8 + 7) + " " + String(k * 8) + ") " + term + ")");
    }
  }
  return out;
}

function unpackSingleWord(term: string, widthBytes: 1 | 2 | 4 | 8): string[] {
  if (widthBytes === 1) return [term];
  const out: string[] = [];
  for (let k = 0; k < widthBytes; k++) {
    out.push("((_ extract " + String(k * 8 + 7) + " " + String(k * 8) + ") " + term + ")");
  }
  return out;
}

function zeroBv(widthBits: 8 | 16 | 32 | 64): string {
  if (widthBits === 8) return "#x00";
  if (widthBits === 16) return "#x0000";
  if (widthBits === 32) return "#x00000000";
  return "#x0000000000000000";
}

function onesBv(widthBits: 8 | 16 | 32 | 64): string {
  if (widthBits === 8) return "#xff";
  if (widthBits === 16) return "#xffff";
  if (widthBits === 32) return "#xffffffff";
  return "#xffffffffffffffff";
}

/** Saturating clamp of a widened bit-vector to signed or unsigned target width (`8` or `16`). */
function saturateBv(wideTerm: string, wideBits: 9 | 16 | 17 | 32, targetBits: 8 | 16, signedInput: boolean, signedTarget: boolean): string {
  const hiBit = targetBits - 1;
  const trunc = `((_ extract ${String(hiBit)} 0) ${wideTerm})`;
  if (signedTarget) {
    // Signed clamp: [-(2^(targetBits-1)), 2^(targetBits-1)-1]
    const minVal = targetBits === 8
      ? (wideBits === 9 ? "#b110000000" : "#xff80")
      : (wideBits === 17 ? "#b11000000000000000" : "#xffff8000");
    const maxVal = targetBits === 8
      ? (wideBits === 9 ? "#b001111111" : "#x007f")
      : (wideBits === 17 ? "#b00111111111111111" : "#x00007fff");
    const minTarget = targetBits === 8 ? "#x80" : "#x8000";
    const maxTarget = targetBits === 8 ? "#x7f" : "#x7fff";
    return `(ite (bvslt ${wideTerm} ${minVal}) ${minTarget} (ite (bvsgt ${wideTerm} ${maxVal}) ${maxTarget} ${trunc}))`;
  }
  // Unsigned target: [0, 2^targetBits - 1]
  const maxTarget = targetBits === 8 ? "#xff" : "#xffff";
  const minTarget = targetBits === 8 ? "#x00" : "#x0000";
  if (signedInput) {
    const zeroWide = wideBits === 9 ? "#b000000000" : wideBits === 16 ? "#x0000" : wideBits === 17 ? "#b00000000000000000" : "#x00000000";
    const maxWide = targetBits === 8
      ? (wideBits === 9 ? "#b011111111" : "#x00ff")
      : (wideBits === 17 ? "#b01111111111111111" : "#x0000ffff");
    return `(ite (bvslt ${wideTerm} ${zeroWide}) ${minTarget} (ite (bvsgt ${wideTerm} ${maxWide}) ${maxTarget} ${trunc}))`;
  }
  const maxWideU = targetBits === 8
    ? (wideBits === 9 ? "#b011111111" : "#x00ff")
    : (wideBits === 17 ? "#b01111111111111111" : "#x0000ffff");
  return `(ite (bvugt ${wideTerm} ${maxWideU}) ${maxTarget} ${trunc})`;
}

function underflow(m: string): WasmSimdStepResult {
  return { handled: true, ok: false, code: "prove-decode-failed", message: `${m} underflow` };
}

/**
 * Steps one WebAssembly 2.0 Fixed-Width SIMD128 integer/bitwise/lane/shuffle/memory instruction.
 * Returns `{ handled: false }` for non-SIMD or FP-SIMD opcodes so caller dispatch handles them.
 */
export function stepWasmSimd128IntegerInsn(ins: WasmInsn, ctx: WasmSimdStepContext): WasmSimdStepResult {
  const m = ins.mnemonic;
  if (ins.opcode !== 0xfd) return { handled: false };

  // ============================================================================
  // 1. Constants, Shuffle, Swizzle, Splats, Extract/Replace Lane
  // ============================================================================
  if (m === "v128.const" && ins.imm.kind === "v128") {
    const out: string[] = [];
    for (let i = 0; i < 16; i++) out.push(bvHexByte(ins.imm.bytes[i] as number));
    ctx.stack.push(makeV128(out));
    return { handled: true, ok: true };
  }

  if (m === "i8x16.shuffle" && ins.imm.kind === "shuffle") {
    const b = ctx.stack.pop(); const a = ctx.stack.pop();
    if (!a || !b) return underflow(m);
    const la = lanesOf(a); const lb = lanesOf(b);
    const out: string[] = [];
    for (let i = 0; i < 16; i++) {
      const idx = ins.imm.lanes[i] as number;
      out.push(idx < 16 ? (la[idx] as string) : (lb[idx - 16] as string));
    }
    ctx.stack.push(makeV128(out));
    return { handled: true, ok: true };
  }

  if (m === "i8x16.swizzle") {
    const b = ctx.stack.pop(); const a = ctx.stack.pop();
    if (!a || !b) return underflow(m);
    const la = lanesOf(a); const lb = lanesOf(b);
    const out: string[] = [];
    for (let i = 0; i < 16; i++) {
      const idxTerm = lb[i] as string;
      let acc = "#x00";
      for (let k = 15; k >= 0; k--) {
        acc = `(ite (= ${idxTerm} ${bvHexByte(k)}) ${la[k] as string} ${acc})`;
      }
      out.push(acc);
    }
    ctx.stack.push(makeV128(out));
    return { handled: true, ok: true };
  }

  if (m === "i8x16.splat" || m === "i16x8.splat" || m === "i32x4.splat" || m === "i64x2.splat") {
    const a = ctx.stack.pop();
    if (!a) return underflow(m);
    if (m === "i8x16.splat") {
      const b = a.expr === "#x00000000" ? "#x00" : `((_ extract 7 0) ${a.expr})`;
      const lanes: string[] = [];
      for (let i = 0; i < 16; i++) lanes.push(b);
      ctx.stack.push(makeV128(lanes));
      return { handled: true, ok: true };
    }
    const wb: 2 | 4 | 8 = m === "i16x8.splat" ? 2 : m === "i32x4.splat" ? 4 : 8;
    const bs = unpackSingleWord(wb === 2 ? `((_ extract 15 0) ${a.expr})` : a.expr, wb);
    const out: string[] = [];
    const reps = 16 / wb;
    for (let r = 0; r < reps; r++) {
      for (let k = 0; k < wb; k++) out.push(bs[k] as string);
    }
    ctx.stack.push(makeV128(out));
    return { handled: true, ok: true };
  }

  if (
    (m === "i8x16.extract_lane_s" || m === "i8x16.extract_lane_u" ||
      m === "i16x8.extract_lane_s" || m === "i16x8.extract_lane_u" ||
      m === "i32x4.extract_lane" || m === "i64x2.extract_lane") &&
    ins.imm.kind === "lane"
  ) {
    const a = ctx.stack.pop();
    if (!a) return underflow(m);
    const la = lanesOf(a);
    const idx = ins.imm.lane;
    if (m === "i8x16.extract_lane_s" || m === "i8x16.extract_lane_u") {
      const ext = m === "i8x16.extract_lane_s" ? "sign_extend" : "zero_extend";
      ctx.stack.push({ type: "i32", expr: `((_ ${ext} 24) ${la[idx] as string})` });
      return { handled: true, ok: true };
    }
    if (m === "i16x8.extract_lane_s" || m === "i16x8.extract_lane_u") {
      const w = packLanes(la, 2)[idx] as string;
      const ext = m === "i16x8.extract_lane_s" ? "sign_extend" : "zero_extend";
      ctx.stack.push({ type: "i32", expr: `((_ ${ext} 16) ${w})` });
      return { handled: true, ok: true };
    }
    if (m === "i32x4.extract_lane") {
      ctx.stack.push({ type: "i32", expr: packLanes(la, 4)[idx] as string });
      return { handled: true, ok: true };
    }
    ctx.stack.push({ type: "i64", expr: packLanes(la, 8)[idx] as string });
    return { handled: true, ok: true };
  }

  if (
    (m === "i8x16.replace_lane" || m === "i16x8.replace_lane" ||
      m === "i32x4.replace_lane" || m === "i64x2.replace_lane") &&
    ins.imm.kind === "lane"
  ) {
    const val = ctx.stack.pop(); const a = ctx.stack.pop();
    if (!val || !a) return underflow(m);
    const la = lanesOf(a).slice();
    const wb: 1 | 2 | 4 | 8 =
      m === "i8x16.replace_lane" ? 1 : m === "i16x8.replace_lane" ? 2 : m === "i32x4.replace_lane" ? 4 : 8;
    const base = ins.imm.lane * wb;
    for (let k = 0; k < wb; k++) {
      la[base + k] = `((_ extract ${String(k * 8 + 7)} ${String(k * 8)}) ${val.expr})`;
    }
    ctx.stack.push(makeV128(la));
    return { handled: true, ok: true };
  }

  // ============================================================================
  // 2. Memory Operations (all 22 SIMD128 load / store / lane / splat / extend / zero)
  // ============================================================================
  if (
    (m === "v128.load" || m === "v128.load8x8_s" || m === "v128.load8x8_u" ||
      m === "v128.load16x4_s" || m === "v128.load16x4_u" || m === "v128.load32x2_s" || m === "v128.load32x2_u" ||
      m === "v128.load8_splat" || m === "v128.load16_splat" || m === "v128.load32_splat" || m === "v128.load64_splat" ||
      m === "v128.load32_zero" || m === "v128.load64_zero") &&
    ins.imm.kind === "memarg"
  ) {
    const base = ctx.stack.pop();
    if (!base) return underflow(m);
    const readBytes =
      m === "v128.load" ? 16 :
      m === "v128.load8_splat" ? 1 :
      m === "v128.load16_splat" ? 2 :
      m === "v128.load32_splat" || m === "v128.load32_zero" ? 4 :
      8;
    ctx.pushTrapCheck(ctx.boundsCheck(base.expr, ins.imm.offset, ins.imm.offsetHi, readBytes));
    if (ctx.interferenceHavoc && !ctx.havocMem()) {
      return { handled: true, ok: false, code: "prove-term-budget", message: "wasm havoc term size budget exceeded" };
    }
    const raw = ctx.loadBytes(base.expr, ins.imm.offset, ins.imm.offsetHi, readBytes);
    if (m === "v128.load") {
      ctx.stack.push(makeV128(raw));
      return { handled: true, ok: true };
    }
    if (m === "v128.load8_splat" || m === "v128.load16_splat" || m === "v128.load32_splat" || m === "v128.load64_splat") {
      const out: string[] = [];
      for (let i = 0; i < 16; i++) out.push(raw[i % readBytes] as string);
      ctx.stack.push(makeV128(out));
      return { handled: true, ok: true };
    }
    if (m === "v128.load32_zero" || m === "v128.load64_zero") {
      const out: string[] = raw.slice();
      while (out.length < 16) out.push("#x00");
      ctx.stack.push(makeV128(out));
      return { handled: true, ok: true };
    }
    // Load-extend: 8x8 -> i16x8, 16x4 -> i32x4, 32x2 -> i64x2
    const isSigned = m.endsWith("_s");
    const ext = isSigned ? "sign_extend" : "zero_extend";
    if (m === "v128.load8x8_s" || m === "v128.load8x8_u") {
      const widened: string[] = [];
      for (let i = 0; i < 8; i++) widened.push(`((_ ${ext} 8) ${raw[i] as string})`);
      ctx.stack.push(makeV128(unpackLanes(widened, 2)));
      return { handled: true, ok: true };
    }
    if (m === "v128.load16x4_s" || m === "v128.load16x4_u") {
      const widened: string[] = [];
      for (let i = 0; i < 4; i++) {
        const w16 = `(concat ${raw[i * 2 + 1] as string} ${raw[i * 2] as string})`;
        widened.push(`((_ ${ext} 16) ${w16})`);
      }
      ctx.stack.push(makeV128(unpackLanes(widened, 4)));
      return { handled: true, ok: true };
    }
    const widened: string[] = [];
    for (let i = 0; i < 2; i++) {
      let w32 = raw[i * 4 + 3] as string;
      for (let k = 2; k >= 0; k--) w32 = `(concat ${w32} ${raw[i * 4 + k] as string})`;
      widened.push(`((_ ${ext} 32) ${w32})`);
    }
    ctx.stack.push(makeV128(unpackLanes(widened, 8)));
    return { handled: true, ok: true };
  }

  if (m === "v128.store" && ins.imm.kind === "memarg") {
    const val = ctx.stack.pop(); const base = ctx.stack.pop();
    if (!val || !base) return underflow(m);
    ctx.pushTrapCheck(ctx.boundsCheck(base.expr, ins.imm.offset, ins.imm.offsetHi, 16));
    ctx.setMem(ctx.storeBytes(base.expr, ins.imm.offset, ins.imm.offsetHi, lanesOf(val)));
    return { handled: true, ok: true };
  }

  if (
    (m === "v128.load8_lane" || m === "v128.load16_lane" || m === "v128.load32_lane" || m === "v128.load64_lane") &&
    ins.imm.kind === "memarg_lane"
  ) {
    const vec = ctx.stack.pop(); const base = ctx.stack.pop();
    if (!vec || !base) return underflow(m);
    const wb: 1 | 2 | 4 | 8 =
      m === "v128.load8_lane" ? 1 : m === "v128.load16_lane" ? 2 : m === "v128.load32_lane" ? 4 : 8;
    ctx.pushTrapCheck(ctx.boundsCheck(base.expr, ins.imm.offset, ins.imm.offsetHi, wb));
    if (ctx.interferenceHavoc && !ctx.havocMem()) {
      return { handled: true, ok: false, code: "prove-term-budget", message: "wasm havoc term size budget exceeded" };
    }
    const raw = ctx.loadBytes(base.expr, ins.imm.offset, ins.imm.offsetHi, wb);
    const la = lanesOf(vec).slice();
    const startByte = ins.imm.lane * wb;
    for (let k = 0; k < wb; k++) la[startByte + k] = raw[k] as string;
    ctx.stack.push(makeV128(la));
    return { handled: true, ok: true };
  }

  if (
    (m === "v128.store8_lane" || m === "v128.store16_lane" || m === "v128.store32_lane" || m === "v128.store64_lane") &&
    ins.imm.kind === "memarg_lane"
  ) {
    const vec = ctx.stack.pop(); const base = ctx.stack.pop();
    if (!vec || !base) return underflow(m);
    const wb: 1 | 2 | 4 | 8 =
      m === "v128.store8_lane" ? 1 : m === "v128.store16_lane" ? 2 : m === "v128.store32_lane" ? 4 : 8;
    ctx.pushTrapCheck(ctx.boundsCheck(base.expr, ins.imm.offset, ins.imm.offsetHi, wb));
    const la = lanesOf(vec);
    const startByte = ins.imm.lane * wb;
    const slice = la.slice(startByte, startByte + wb);
    ctx.setMem(ctx.storeBytes(base.expr, ins.imm.offset, ins.imm.offsetHi, slice));
    return { handled: true, ok: true };
  }

  // ============================================================================
  // 3. Bitwise (7 opcodes, preserving boolLanes fast-path)
  // ============================================================================
  if (m === "v128.and" || m === "v128.or" || m === "v128.xor") {
    const b = ctx.stack.pop(); const a = ctx.stack.pop();
    if (!a || !b) return underflow(m);
    const la = lanesOf(a); const lb = lanesOf(b);
    const bvOp = m === "v128.and" ? "bvand" : m === "v128.or" ? "bvor" : "bvxor";
    const out: string[] = [];
    let bls: string[] | undefined = undefined;
    if (a.boolLanes !== undefined && b.boolLanes !== undefined && (m === "v128.or" || m === "v128.and")) {
      bls = [];
      const bop = m === "v128.or" ? "or" : "and";
      for (let i = 0; i < 16; i++) {
        const c = `(${bop} ${a.boolLanes[i] as string} ${b.boolLanes[i] as string})`;
        bls.push(c);
        out.push(`(ite ${c} #xff #x00)`);
      }
    } else {
      for (let i = 0; i < 16; i++) out.push(`(${bvOp} ${la[i] as string} ${lb[i] as string})`);
    }
    ctx.stack.push(makeV128(out, bls));
    return { handled: true, ok: true };
  }

  if (m === "v128.andnot") {
    const b = ctx.stack.pop(); const a = ctx.stack.pop();
    if (!a || !b) return underflow(m);
    const la = lanesOf(a); const lb = lanesOf(b);
    const out: string[] = [];
    let bls: string[] | undefined = undefined;
    if (a.boolLanes !== undefined && b.boolLanes !== undefined) {
      bls = [];
      for (let i = 0; i < 16; i++) {
        const c = `(and ${a.boolLanes[i] as string} (not ${b.boolLanes[i] as string}))`;
        bls.push(c);
        out.push(`(ite ${c} #xff #x00)`);
      }
    } else {
      for (let i = 0; i < 16; i++) out.push(`(bvand ${la[i] as string} (bvnot ${lb[i] as string}))`);
    }
    ctx.stack.push(makeV128(out, bls));
    return { handled: true, ok: true };
  }

  if (m === "v128.not") {
    const a = ctx.stack.pop();
    if (!a) return underflow(m);
    const la = lanesOf(a);
    const out: string[] = [];
    const bls = a.boolLanes !== undefined ? a.boolLanes.map((c) => `(not ${c})`) : undefined;
    for (let i = 0; i < 16; i++) out.push(`(bvnot ${la[i] as string})`);
    ctx.stack.push(makeV128(out, bls));
    return { handled: true, ok: true };
  }

  if (m === "v128.bitselect") {
    const c = ctx.stack.pop(); const b = ctx.stack.pop(); const a = ctx.stack.pop();
    if (!a || !b || !c) return underflow(m);
    const la = lanesOf(a); const lb = lanesOf(b); const lc = lanesOf(c);
    const out: string[] = [];
    for (let i = 0; i < 16; i++) {
      out.push(`(bvor (bvand ${la[i] as string} ${lc[i] as string}) (bvand ${lb[i] as string} (bvnot ${lc[i] as string})))`);
    }
    ctx.stack.push(makeV128(out));
    return { handled: true, ok: true };
  }

  if (m === "v128.any_true") {
    const a = ctx.stack.pop();
    if (!a) return underflow(m);
    if (a.boolLanes !== undefined) {
      ctx.stack.push({ type: "i32", expr: `(ite (or ${a.boolLanes.join(" ")}) #x00000001 #x00000000)` });
      return { handled: true, ok: true };
    }
    const la = lanesOf(a);
    const disj: string[] = [];
    for (let i = 0; i < 16; i++) disj.push(`(not (= ${la[i] as string} #x00))`);
    ctx.stack.push({ type: "i32", expr: `(ite (or ${disj.join(" ")}) #x00000001 #x00000000)` });
    return { handled: true, ok: true };
  }

  // ============================================================================
  // 4. Lane-Parameterized Integer Ops (i8x16, i16x8, i32x4, i64x2)
  // ============================================================================
  const dot = m.indexOf(".");
  if (dot < 0) return { handled: false };
  const prefix = m.slice(0, dot);
  const op = m.slice(dot + 1);
  if (prefix !== "i8x16" && prefix !== "i16x8" && prefix !== "i32x4" && prefix !== "i64x2") {
    return { handled: false };
  }
  const wb: 1 | 2 | 4 | 8 = prefix === "i8x16" ? 1 : prefix === "i16x8" ? 2 : prefix === "i32x4" ? 4 : 8;
  const bits: 8 | 16 | 32 | 64 = (wb * 8) as 8 | 16 | 32 | 64;
  const nLanes = 16 / wb;

  // 4a. Integer Comparisons (36 opcodes)
  if (
    op === "eq" || op === "ne" || op === "lt_s" || op === "gt_s" || op === "le_s" || op === "ge_s" ||
    (wb !== 8 && (op === "lt_u" || op === "gt_u" || op === "le_u" || op === "ge_u"))
  ) {
    const b = ctx.stack.pop(); const a = ctx.stack.pop();
    if (!a || !b) return underflow(m);
    const la = packLanes(lanesOf(a), wb);
    const lb = packLanes(lanesOf(b), wb);
    const outLanes: string[] = [];
    const bls: string[] | undefined = wb === 1 ? [] : undefined;
    const ones = onesBv(bits);
    const z = zeroBv(bits);
    for (let i = 0; i < nLanes; i++) {
      const xa = la[i] as string;
      const xb = lb[i] as string;
      const cond =
        op === "eq" ? `(= ${xa} ${xb})` :
        op === "ne" ? `(not (= ${xa} ${xb}))` :
        op === "lt_s" ? `(bvslt ${xa} ${xb})` :
        op === "lt_u" ? `(bvult ${xa} ${xb})` :
        op === "gt_s" ? `(bvsgt ${xa} ${xb})` :
        op === "gt_u" ? `(bvugt ${xa} ${xb})` :
        op === "le_s" ? `(bvsle ${xa} ${xb})` :
        op === "le_u" ? `(bvule ${xa} ${xb})` :
        op === "ge_s" ? `(bvsge ${xa} ${xb})` :
        `(bvuge ${xa} ${xb})`;
      if (bls !== undefined) bls.push(cond);
      outLanes.push(`(ite ${cond} ${ones} ${z})`);
    }
    ctx.stack.push(makeV128(unpackLanes(outLanes, wb), bls));
    return { handled: true, ok: true };
  }

  // 4b. Unary: abs, neg, popcnt (i8x16), all_true, bitmask
  if (op === "abs") {
    const a = ctx.stack.pop();
    if (!a) return underflow(m);
    const la = packLanes(lanesOf(a), wb);
    const z = zeroBv(bits);
    const out: string[] = [];
    for (let i = 0; i < nLanes; i++) {
      const x = la[i] as string;
      out.push(`(ite (bvslt ${x} ${z}) (bvneg ${x}) ${x})`);
    }
    ctx.stack.push(makeV128(unpackLanes(out, wb)));
    return { handled: true, ok: true };
  }

  if (op === "neg") {
    const a = ctx.stack.pop();
    if (!a) return underflow(m);
    const la = packLanes(lanesOf(a), wb);
    const out: string[] = [];
    for (let i = 0; i < nLanes; i++) out.push(`(bvneg ${la[i] as string})`);
    ctx.stack.push(makeV128(unpackLanes(out, wb)));
    return { handled: true, ok: true };
  }

  if (m === "i8x16.popcnt") {
    const a = ctx.stack.pop();
    if (!a) return underflow(m);
    const la = lanesOf(a);
    const out: string[] = [];
    for (let i = 0; i < 16; i++) {
      const x = la[i] as string;
      let sum = `((_ zero_extend 7) ((_ extract 0 0) ${x}))`;
      for (let b = 1; b < 8; b++) {
        sum = `(bvadd ${sum} ((_ zero_extend 7) ((_ extract ${String(b)} ${String(b)}) ${x})))`;
      }
      out.push(sum);
    }
    ctx.stack.push(makeV128(out));
    return { handled: true, ok: true };
  }

  if (op === "all_true") {
    const a = ctx.stack.pop();
    if (!a) return underflow(m);
    if (wb === 1 && a.boolLanes !== undefined) {
      ctx.stack.push({ type: "i32", expr: `(ite (and ${a.boolLanes.join(" ")}) #x00000001 #x00000000)` });
      return { handled: true, ok: true };
    }
    const la = packLanes(lanesOf(a), wb);
    const z = zeroBv(bits);
    const parts: string[] = [];
    for (let i = 0; i < nLanes; i++) parts.push(`(not (= ${la[i] as string} ${z}))`);
    ctx.stack.push({ type: "i32", expr: `(ite (and ${parts.join(" ")}) #x00000001 #x00000000)` });
    return { handled: true, ok: true };
  }

  if (op === "bitmask") {
    const a = ctx.stack.pop();
    if (!a) return underflow(m);
    const la = lanesOf(a);
    // Sign bit of lane `i` is bit 7 of byte `i * wb + (wb - 1)`!
    let acc = `((_ extract 7 7) ${la[(nLanes - 1) * wb + wb - 1] as string})`;
    for (let i = nLanes - 2; i >= 0; i--) {
      acc = `(concat ${acc} ((_ extract 7 7) ${la[i * wb + wb - 1] as string}))`;
    }
    const pad = 32 - nLanes;
    ctx.stack.push({ type: "i32", expr: `((_ zero_extend ${String(pad)}) ${acc})` });
    return { handled: true, ok: true };
  }

  // 4c. Shifts (shl, shr_s, shr_u) — shift count masked mod `bits`!
  if (op === "shl" || op === "shr_s" || op === "shr_u") {
    const cnt = ctx.stack.pop(); const a = ctx.stack.pop();
    if (!cnt || !a) return underflow(m);
    const la = packLanes(lanesOf(a), wb);
    const mask = bits === 8 ? "#x07" : bits === 16 ? "#x000f" : bits === 32 ? "#x0000001f" : "#x000000000000003f";
    const cntSized =
      bits === 8 ? `(bvand ((_ extract 7 0) ${cnt.expr}) ${mask})` :
      bits === 16 ? `(bvand ((_ extract 15 0) ${cnt.expr}) ${mask})` :
      bits === 32 ? `(bvand ${cnt.expr} ${mask})` :
      `(bvand ((_ zero_extend 32) ${cnt.expr}) ${mask})`;
    const smtOp = op === "shl" ? "bvshl" : op === "shr_s" ? "bvashr" : "bvlshr";
    const out: string[] = [];
    for (let i = 0; i < nLanes; i++) out.push(`(${smtOp} ${la[i] as string} ${cntSized})`);
    ctx.stack.push(makeV128(unpackLanes(out, wb)));
    return { handled: true, ok: true };
  }

  // 4d. Binary wrapping add/sub/mul
  if (op === "add" || op === "sub" || (op === "mul" && wb !== 1)) {
    const b = ctx.stack.pop(); const a = ctx.stack.pop();
    if (!a || !b) return underflow(m);
    const la = packLanes(lanesOf(a), wb);
    const lb = packLanes(lanesOf(b), wb);
    const smtOp = op === "add" ? "bvadd" : op === "sub" ? "bvsub" : "bvmul";
    const out: string[] = [];
    for (let i = 0; i < nLanes; i++) out.push(`(${smtOp} ${la[i] as string} ${lb[i] as string})`);
    ctx.stack.push(makeV128(unpackLanes(out, wb)));
    return { handled: true, ok: true };
  }

  // 4e. Saturating add/sub (i8x16, i16x8)
  if ((wb === 1 || wb === 2) && (op === "add_sat_s" || op === "add_sat_u" || op === "sub_sat_s" || op === "sub_sat_u")) {
    const b = ctx.stack.pop(); const a = ctx.stack.pop();
    if (!a || !b) return underflow(m);
    const la = packLanes(lanesOf(a), wb);
    const lb = packLanes(lanesOf(b), wb);
    const isSigned = op.endsWith("_s");
    const isSub = op.startsWith("sub");
    const ext = isSigned ? "sign_extend" : "zero_extend";
    const wideBits: 9 | 17 = wb === 1 ? 9 : 17;
    const out: string[] = [];
    for (let i = 0; i < nLanes; i++) {
      const xa = `((_ ${ext} 1) ${la[i] as string})`;
      const xb = `((_ ${ext} 1) ${lb[i] as string})`;
      if (!isSigned && isSub) {
        // Unsigned saturating subtraction: a < b ? 0 : a - b
        out.push(`(ite (bvult ${la[i] as string} ${lb[i] as string}) ${zeroBv(bits)} (bvsub ${la[i] as string} ${lb[i] as string}))`);
      } else {
        const wide = `(${isSub ? "bvsub" : "bvadd"} ${xa} ${xb})`;
        out.push(saturateBv(wide, wideBits, wb === 1 ? 8 : 16, isSigned, isSigned));
      }
    }
    ctx.stack.push(makeV128(unpackLanes(out, wb)));
    return { handled: true, ok: true };
  }

  // 4f. Min / Max (i8x16, i16x8, i32x4)
  if (wb !== 8 && (op === "min_s" || op === "min_u" || op === "max_s" || op === "max_u")) {
    const b = ctx.stack.pop(); const a = ctx.stack.pop();
    if (!a || !b) return underflow(m);
    const la = packLanes(lanesOf(a), wb);
    const lb = packLanes(lanesOf(b), wb);
    const cmpOp =
      op === "min_s" ? "bvslt" :
      op === "min_u" ? "bvult" :
      op === "max_s" ? "bvsgt" :
      "bvugt";
    const out: string[] = [];
    for (let i = 0; i < nLanes; i++) {
      const xa = la[i] as string;
      const xb = lb[i] as string;
      out.push(`(ite (${cmpOp} ${xa} ${xb}) ${xa} ${xb})`);
    }
    ctx.stack.push(makeV128(unpackLanes(out, wb)));
    return { handled: true, ok: true };
  }

  // 4g. Unsigned rounding average avgr_u (i8x16, i16x8): (a + b + 1) >>> 1
  if ((wb === 1 || wb === 2) && op === "avgr_u") {
    const b = ctx.stack.pop(); const a = ctx.stack.pop();
    if (!a || !b) return underflow(m);
    const la = packLanes(lanesOf(a), wb);
    const lb = packLanes(lanesOf(b), wb);
    const oneW = wb === 1 ? "#b000000001" : "#b00000000000000001";
    const hiBit = bits;
    const out: string[] = [];
    for (let i = 0; i < nLanes; i++) {
      const sum = `(bvadd (bvadd ((_ zero_extend 1) ${la[i] as string}) ((_ zero_extend 1) ${lb[i] as string})) ${oneW})`;
      out.push(`((_ extract ${String(hiBit)} 1) ${sum})`);
    }
    ctx.stack.push(makeV128(unpackLanes(out, wb)));
    return { handled: true, ok: true };
  }

  // 4h. Narrowing (i8x16.narrow_i16x8_{s,u}, i16x8.narrow_i32x4_{s,u})
  if (
    m === "i8x16.narrow_i16x8_s" || m === "i8x16.narrow_i16x8_u" ||
    m === "i16x8.narrow_i32x4_s" || m === "i16x8.narrow_i32x4_u"
  ) {
    const b = ctx.stack.pop(); const a = ctx.stack.pop();
    if (!a || !b) return underflow(m);
    const srcWb: 2 | 4 = wb === 1 ? 2 : 4;
    const la = packLanes(lanesOf(a), srcWb);
    const lb = packLanes(lanesOf(b), srcWb);
    const signedTarget = op.endsWith("_s");
    const targetBits: 8 | 16 = wb === 1 ? 8 : 16;
    const wideBits: 16 | 32 = wb === 1 ? 16 : 32;
    const out: string[] = [];
    for (let i = 0; i < la.length; i++) out.push(saturateBv(la[i] as string, wideBits, targetBits, true, signedTarget));
    for (let i = 0; i < lb.length; i++) out.push(saturateBv(lb[i] as string, wideBits, targetBits, true, signedTarget));
    ctx.stack.push(makeV128(unpackLanes(out, wb)));
    return { handled: true, ok: true };
  }

  // 4i. Extend low / high (12 opcodes: i16x8<-i8x16, i32x4<-i16x8, i64x2<-i32x4)
  if (
    m === "i16x8.extend_low_i8x16_s" || m === "i16x8.extend_high_i8x16_s" ||
    m === "i16x8.extend_low_i8x16_u" || m === "i16x8.extend_high_i8x16_u" ||
    m === "i32x4.extend_low_i16x8_s" || m === "i32x4.extend_high_i16x8_s" ||
    m === "i32x4.extend_low_i16x8_u" || m === "i32x4.extend_high_i16x8_u" ||
    m === "i64x2.extend_low_i32x4_s" || m === "i64x2.extend_high_i32x4_s" ||
    m === "i64x2.extend_low_i32x4_u" || m === "i64x2.extend_high_i32x4_u"
  ) {
    const a = ctx.stack.pop();
    if (!a) return underflow(m);
    const srcWb = (wb / 2) as 1 | 2 | 4;
    const la = packLanes(lanesOf(a), srcWb);
    const start = op.startsWith("extend_high") ? nLanes : 0;
    const ext = op.endsWith("_s") ? "sign_extend" : "zero_extend";
    const extBits = bits / 2;
    const out: string[] = [];
    for (let i = 0; i < nLanes; i++) {
      out.push(`((_ ${ext} ${String(extBits)}) ${la[start + i] as string})`);
    }
    ctx.stack.push(makeV128(unpackLanes(out, wb)));
    return { handled: true, ok: true };
  }

  // 4j. Pairwise extended add (4 opcodes: i16x8<-i8x16, i32x4<-i16x8)
  if (
    m === "i16x8.extadd_pairwise_i8x16_s" || m === "i16x8.extadd_pairwise_i8x16_u" ||
    m === "i32x4.extadd_pairwise_i16x8_s" || m === "i32x4.extadd_pairwise_i16x8_u"
  ) {
    const a = ctx.stack.pop();
    if (!a) return underflow(m);
    const srcWb = (wb / 2) as 1 | 2;
    const la = packLanes(lanesOf(a), srcWb);
    const ext = op.endsWith("_s") ? "sign_extend" : "zero_extend";
    const extBits = bits / 2;
    const out: string[] = [];
    for (let i = 0; i < nLanes; i++) {
      const e0 = `((_ ${ext} ${String(extBits)}) ${la[i * 2] as string})`;
      const e1 = `((_ ${ext} ${String(extBits)}) ${la[i * 2 + 1] as string})`;
      out.push(`(bvadd ${e0} ${e1})`);
    }
    ctx.stack.push(makeV128(unpackLanes(out, wb)));
    return { handled: true, ok: true };
  }

  // 4k. Extended multiply low / high (12 opcodes: i16x8<-i8x16, i32x4<-i16x8, i64x2<-i32x4)
  if (
    m === "i16x8.extmul_low_i8x16_s" || m === "i16x8.extmul_high_i8x16_s" ||
    m === "i16x8.extmul_low_i8x16_u" || m === "i16x8.extmul_high_i8x16_u" ||
    m === "i32x4.extmul_low_i16x8_s" || m === "i32x4.extmul_high_i16x8_s" ||
    m === "i32x4.extmul_low_i16x8_u" || m === "i32x4.extmul_high_i16x8_u" ||
    m === "i64x2.extmul_low_i32x4_s" || m === "i64x2.extmul_high_i32x4_s" ||
    m === "i64x2.extmul_low_i32x4_u" || m === "i64x2.extmul_high_i32x4_u"
  ) {
    const b = ctx.stack.pop(); const a = ctx.stack.pop();
    if (!a || !b) return underflow(m);
    const srcWb = (wb / 2) as 1 | 2 | 4;
    const la = packLanes(lanesOf(a), srcWb);
    const lb = packLanes(lanesOf(b), srcWb);
    const start = op.startsWith("extmul_high") ? nLanes : 0;
    const ext = op.endsWith("_s") ? "sign_extend" : "zero_extend";
    const extBits = bits / 2;
    const out: string[] = [];
    for (let i = 0; i < nLanes; i++) {
      const xa = `((_ ${ext} ${String(extBits)}) ${la[start + i] as string})`;
      const xb = `((_ ${ext} ${String(extBits)}) ${lb[start + i] as string})`;
      out.push(`(bvmul ${xa} ${xb})`);
    }
    ctx.stack.push(makeV128(unpackLanes(out, wb)));
    return { handled: true, ok: true };
  }

  // 4l. Dot product: i32x4.dot_i16x8_s
  if (m === "i32x4.dot_i16x8_s") {
    const b = ctx.stack.pop(); const a = ctx.stack.pop();
    if (!a || !b) return underflow(m);
    const la = packLanes(lanesOf(a), 2);
    const lb = packLanes(lanesOf(b), 2);
    const out: string[] = [];
    for (let i = 0; i < 4; i++) {
      const p0 = `(bvmul ((_ sign_extend 16) ${la[i * 2] as string}) ((_ sign_extend 16) ${lb[i * 2] as string}))`;
      const p1 = `(bvmul ((_ sign_extend 16) ${la[i * 2 + 1] as string}) ((_ sign_extend 16) ${lb[i * 2 + 1] as string}))`;
      out.push(`(bvadd ${p0} ${p1})`);
    }
    ctx.stack.push(makeV128(unpackLanes(out, 4)));
    return { handled: true, ok: true };
  }

  // 4m. Saturating Q15 rounding multiply: i16x8.q15mulr_sat_s
  // Exact spec: sat_s16((sext16->32(a) * sext16->32(b) + 0x4000) >>_s 15)
  if (m === "i16x8.q15mulr_sat_s") {
    const b = ctx.stack.pop(); const a = ctx.stack.pop();
    if (!a || !b) return underflow(m);
    const la = packLanes(lanesOf(a), 2);
    const lb = packLanes(lanesOf(b), 2);
    const out: string[] = [];
    for (let i = 0; i < 8; i++) {
      const prod = `(bvmul ((_ sign_extend 16) ${la[i] as string}) ((_ sign_extend 16) ${lb[i] as string}))`;
      const shifted = `(bvashr (bvadd ${prod} #x00004000) #x0000000f)`;
      out.push(saturateBv(shifted, 32, 16, true, true));
    }
    ctx.stack.push(makeV128(unpackLanes(out, 2)));
    return { handled: true, ok: true };
  }

  return { handled: false };
}
