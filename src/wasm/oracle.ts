/**
 * Second, independent pure-TypeScript WebAssembly (`wasm32`) binary decoder.
 *
 * `decode.ts` uses a mutable cursor with category-switched AST emission. This module
 * reads the same byte arrays a different way: stateless offset-returning primitives, a
 * byte-range RFC 3629 UTF-8 state machine, flat declarative opcode tables (`CORE_SPEC`,
 * `FC_SPEC`, `FD_SPEC`) driven by operand format tags, and canonical textual rendering
 * (`WasmOracleInsn` and `WasmOracleModule`).
 *
 * It shares no decode functions, no LEB128 helpers, no UTF-8 helpers, and no opcode
 * tables with `decode.ts`. Anything it does not recognize fails closed.
 */
import { sliceHex } from "../verify/bytes.ts";
import {
  unsupportedWasmFeatureMessage,
  type WasmFeatureSet,
} from "./types.ts";

export const WASM_ORACLE_NAME = "builtin-wasm32";

export type WasmOracleInsn = {
  offset: number;
  length: number;
  bytesHex: string;
  mnemonic: string;
  operands: string;
};

export type WasmOracleFailure = {
  ok: false;
  code: string;
  offset: number;
  bytesHex: string;
  message: string;
};

export type WasmOracleInsnResult =
  | { ok: true; insns: WasmOracleInsn[]; endOffset: number }
  | WasmOracleFailure;

export type WasmOracleSection = {
  id: number;
  name: string;
  offset: number;
  sizeOffset: number;
  sizeLength: number;
  payloadOffset: number;
  payloadSize: number;
};

export type WasmOracleCodeBody = {
  funcIndex: number;
  sizeOffset: number;
  sizeLength: number;
  bodySize: number;
  bodyOffset: number;
  localsSummary: string;
  instructionsOffset: number;
  insns: WasmOracleInsn[];
};

export type WasmOracleModule = {
  version: number;
  byteLength: number;
  sections: WasmOracleSection[];
  customSummaries: string[];
  typeSummaries: string[];
  importSummaries: string[];
  functionTypeIndices: number[];
  tableSummaries: string[];
  memorySummaries: string[];
  globalSummaries: string[];
  exportSummaries: string[];
  start: number | null;
  elementSummaries: string[];
  dataCount: number | null;
  codes: WasmOracleCodeBody[];
  dataSummaries: string[];
};

export type WasmOracleModuleResult =
  | { ok: true; module: WasmOracleModule }
  | WasmOracleFailure;

export type WasmOracleOptions = {
  simd?: boolean;
  memory64?: boolean;
  threads?: boolean;
  features?: WasmFeatureSet;
  startOffset?: number;
  endOffset?: number;
  requireEnd?: boolean;
};

type Step<T> = { ok: true; value: T; next: number } | WasmOracleFailure;

type ImmTag =
  | "none"
  | "z0"
  | "bt"
  | "u32"
  | "brt"
  | "ci"
  | "sel"
  | "ma"
  | "mz"
  | "mc"
  | "mi"
  | "u2"
  | "i32"
  | "i64"
  | "f32"
  | "f64"
  | "rt"
  | "v128"
  | "shuf"
  | "l16"
  | "l8"
  | "l4"
  | "l2"
  | "mal16"
  | "mal8"
  | "mal4"
  | "mal2";

type OpSpec = {
  name: string;
  imm: ImmTag;
};

function err(
  bytes: readonly number[],
  code: string,
  offset: number,
  message: string,
  len: number = 1,
): WasmOracleFailure {
  const pos = offset < 0 ? 0 : offset;
  const end = pos + len > bytes.length ? bytes.length : pos + len;
  return { ok: false, code, offset: pos, bytesHex: sliceHex(bytes, pos, end), message };
}

function hex32(n: number): string {
  return (n >>> 0).toString(16).padStart(8, "0");
}

function hex64(lo: number, hi: number): string {
  return hex32(hi) + hex32(lo);
}

function hexByte(b: number): string {
  return (b & 0xff).toString(16).padStart(2, "0");
}

function secNameById(id: number): string | null {
  const names: readonly string[] = [
    "custom",
    "type",
    "import",
    "function",
    "table",
    "memory",
    "global",
    "export",
    "start",
    "element",
    "code",
    "data",
    "data_count",
  ];
  return id >= 0 && id < names.length ? (names[id] as string) : null;
}

/** Order index of non-custom sections: 1..9, 12, 10, 11. */
const SECTION_RANK: readonly number[] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 11, 12, 10];

function valTypeLabel(code: number): string | null {
  if (code === 0x7f) return "i32";
  if (code === 0x7e) return "i64";
  if (code === 0x7d) return "f32";
  if (code === 0x7c) return "f64";
  if (code === 0x7b) return "v128";
  if (code === 0x70) return "funcref";
  if (code === 0x6f) return "externref";
  return null;
}

function refTypeLabel(code: number): string | null {
  if (code === 0x70) return "funcref";
  if (code === 0x6f) return "externref";
  return null;
}

function buildCoreTable(): (OpSpec | null)[] {
  const t: (OpSpec | null)[] = new Array<OpSpec | null>(256).fill(null);
  const put = (op: number, name: string, imm: ImmTag = "none"): void => {
    t[op] = { name, imm };
  };
  put(0x00, "unreachable");
  put(0x01, "nop");
  put(0x02, "block", "bt");
  put(0x03, "loop", "bt");
  put(0x04, "if", "bt");
  put(0x05, "else");
  put(0x0b, "end");
  put(0x0c, "br", "u32");
  put(0x0d, "br_if", "u32");
  put(0x0e, "br_table", "brt");
  put(0x0f, "return");
  put(0x10, "call", "u32");
  put(0x11, "call_indirect", "ci");
  put(0x1a, "drop");
  put(0x1b, "select");
  put(0x1c, "select", "sel");
  put(0x20, "local.get", "u32");
  put(0x21, "local.set", "u32");
  put(0x22, "local.tee", "u32");
  put(0x23, "global.get", "u32");
  put(0x24, "global.set", "u32");
  put(0x25, "table.get", "u32");
  put(0x26, "table.set", "u32");

  const memOps: readonly string[] = [
    "i32.load", "i64.load", "f32.load", "f64.load",
    "i32.load8_s", "i32.load8_u", "i32.load16_s", "i32.load16_u",
    "i64.load8_s", "i64.load8_u", "i64.load16_s", "i64.load16_u",
    "i64.load32_s", "i64.load32_u",
    "i32.store", "i64.store", "f32.store", "f64.store",
    "i32.store8", "i32.store16", "i64.store8", "i64.store16", "i64.store32",
  ];
  for (let i = 0; i < memOps.length; i++) {
    put(0x28 + i, memOps[i] as string, "ma");
  }
  put(0x3f, "memory.size", "mz");
  put(0x40, "memory.grow", "mz");
  put(0x41, "i32.const", "i32");
  put(0x42, "i64.const", "i64");
  put(0x43, "f32.const", "f32");
  put(0x44, "f64.const", "f64");

  const numOps: readonly string[] = [
    "i32.eqz", "i32.eq", "i32.ne", "i32.lt_s", "i32.lt_u", "i32.gt_s", "i32.gt_u", "i32.le_s", "i32.le_u", "i32.ge_s", "i32.ge_u",
    "i64.eqz", "i64.eq", "i64.ne", "i64.lt_s", "i64.lt_u", "i64.gt_s", "i64.gt_u", "i64.le_s", "i64.le_u", "i64.ge_s", "i64.ge_u",
    "f32.eq", "f32.ne", "f32.lt", "f32.gt", "f32.le", "f32.ge",
    "f64.eq", "f64.ne", "f64.lt", "f64.gt", "f64.le", "f64.ge",
    "i32.clz", "i32.ctz", "i32.popcnt", "i32.add", "i32.sub", "i32.mul", "i32.div_s", "i32.div_u", "i32.rem_s", "i32.rem_u", "i32.and", "i32.or", "i32.xor", "i32.shl", "i32.shr_s", "i32.shr_u", "i32.rotl", "i32.rotr",
    "i64.clz", "i64.ctz", "i64.popcnt", "i64.add", "i64.sub", "i64.mul", "i64.div_s", "i64.div_u", "i64.rem_s", "i64.rem_u", "i64.and", "i64.or", "i64.xor", "i64.shl", "i64.shr_s", "i64.shr_u", "i64.rotl", "i64.rotr",
    "f32.abs", "f32.neg", "f32.ceil", "f32.floor", "f32.trunc", "f32.nearest", "f32.sqrt", "f32.add", "f32.sub", "f32.mul", "f32.div", "f32.min", "f32.max", "f32.copysign",
    "f64.abs", "f64.neg", "f64.ceil", "f64.floor", "f64.trunc", "f64.nearest", "f64.sqrt", "f64.add", "f64.sub", "f64.mul", "f64.div", "f64.min", "f64.max", "f64.copysign",
    "i32.wrap_i64", "i32.trunc_f32_s", "i32.trunc_f32_u", "i32.trunc_f64_s", "i32.trunc_f64_u",
    "i64.extend_i32_s", "i64.extend_i32_u", "i64.trunc_f32_s", "i64.trunc_f32_u", "i64.trunc_f64_s", "i64.trunc_f64_u",
    "f32.convert_i32_s", "f32.convert_i32_u", "f32.convert_i64_s", "f32.convert_i64_u", "f32.demote_f64",
    "f64.convert_i32_s", "f64.convert_i32_u", "f64.convert_i64_s", "f64.convert_i64_u", "f64.promote_f32",
    "i32.reinterpret_f32", "i64.reinterpret_f64", "f32.reinterpret_i32", "f64.reinterpret_i64",
    "i32.extend8_s", "i32.extend16_s", "i64.extend8_s", "i64.extend16_s", "i64.extend32_s",
  ];
  for (let i = 0; i < numOps.length; i++) {
    put(0x45 + i, numOps[i] as string);
  }
  put(0xd0, "ref.null", "rt");
  put(0xd1, "ref.is_null");
  put(0xd2, "ref.func", "u32");
  return t;
}

function buildFcTable(): (OpSpec | null)[] {
  return [
    { name: "i32.trunc_sat_f32_s", imm: "none" },
    { name: "i32.trunc_sat_f32_u", imm: "none" },
    { name: "i32.trunc_sat_f64_s", imm: "none" },
    { name: "i32.trunc_sat_f64_u", imm: "none" },
    { name: "i64.trunc_sat_f32_s", imm: "none" },
    { name: "i64.trunc_sat_f32_u", imm: "none" },
    { name: "i64.trunc_sat_f64_s", imm: "none" },
    { name: "i64.trunc_sat_f64_u", imm: "none" },
    { name: "memory.init", imm: "mi" },
    { name: "data.drop", imm: "u32" },
    { name: "memory.copy", imm: "mc" },
    { name: "memory.fill", imm: "mz" },
    { name: "table.init", imm: "u2" },
    { name: "elem.drop", imm: "u32" },
    { name: "table.copy", imm: "u2" },
    { name: "table.grow", imm: "u32" },
    { name: "table.size", imm: "u32" },
    { name: "table.fill", imm: "u32" },
  ];
}

function buildFdTable(): (OpSpec | null)[] {
  const t: (OpSpec | null)[] = new Array<OpSpec | null>(256).fill(null);
  const put = (op: number, name: string, imm: ImmTag = "none"): void => {
    t[op] = { name, imm };
  };
  const loadStore: readonly string[] = [
    "v128.load", "v128.load8x8_s", "v128.load8x8_u", "v128.load16x4_s", "v128.load16x4_u",
    "v128.load32x2_s", "v128.load32x2_u", "v128.load8_splat", "v128.load16_splat",
    "v128.load32_splat", "v128.load64_splat", "v128.store",
  ];
  for (let i = 0; i < loadStore.length; i++) put(i, loadStore[i] as string, "ma");
  put(0x0c, "v128.const", "v128");
  put(0x0d, "i8x16.shuffle", "shuf");
  put(0x0e, "i8x16.swizzle");
  put(0x0f, "i8x16.splat");
  put(0x10, "i16x8.splat");
  put(0x11, "i32x4.splat");
  put(0x12, "i64x2.splat");
  put(0x13, "f32x4.splat");
  put(0x14, "f64x2.splat");
  put(0x15, "i8x16.extract_lane_s", "l16");
  put(0x16, "i8x16.extract_lane_u", "l16");
  put(0x17, "i8x16.replace_lane", "l16");
  put(0x18, "i16x8.extract_lane_s", "l8");
  put(0x19, "i16x8.extract_lane_u", "l8");
  put(0x1a, "i16x8.replace_lane", "l8");
  put(0x1b, "i32x4.extract_lane", "l4");
  put(0x1c, "i32x4.replace_lane", "l4");
  put(0x1d, "i64x2.extract_lane", "l2");
  put(0x1e, "i64x2.replace_lane", "l2");
  put(0x1f, "f32x4.extract_lane", "l4");
  put(0x20, "f32x4.replace_lane", "l4");
  put(0x21, "f64x2.extract_lane", "l2");
  put(0x22, "f64x2.replace_lane", "l2");

  const cmpBit: readonly string[] = [
    "i8x16.eq", "i8x16.ne", "i8x16.lt_s", "i8x16.lt_u", "i8x16.gt_s", "i8x16.gt_u", "i8x16.le_s", "i8x16.le_u", "i8x16.ge_s", "i8x16.ge_u",
    "i16x8.eq", "i16x8.ne", "i16x8.lt_s", "i16x8.lt_u", "i16x8.gt_s", "i16x8.gt_u", "i16x8.le_s", "i16x8.le_u", "i16x8.ge_s", "i16x8.ge_u",
    "i32x4.eq", "i32x4.ne", "i32x4.lt_s", "i32x4.lt_u", "i32x4.gt_s", "i32x4.gt_u", "i32x4.le_s", "i32x4.le_u", "i32x4.ge_s", "i32x4.ge_u",
    "f32x4.eq", "f32x4.ne", "f32x4.lt", "f32x4.gt", "f32x4.le", "f32x4.ge",
    "f64x2.eq", "f64x2.ne", "f64x2.lt", "f64x2.gt", "f64x2.le", "f64x2.ge",
    "v128.not", "v128.and", "v128.andnot", "v128.or", "v128.xor", "v128.bitselect", "v128.any_true",
  ];
  for (let i = 0; i < cmpBit.length; i++) put(0x23 + i, cmpBit[i] as string);

  put(0x54, "v128.load8_lane", "mal16");
  put(0x55, "v128.load16_lane", "mal8");
  put(0x56, "v128.load32_lane", "mal4");
  put(0x57, "v128.load64_lane", "mal2");
  put(0x58, "v128.store8_lane", "mal16");
  put(0x59, "v128.store16_lane", "mal8");
  put(0x5a, "v128.store32_lane", "mal4");
  put(0x5b, "v128.store64_lane", "mal2");
  put(0x5c, "v128.load32_zero", "ma");
  put(0x5d, "v128.load64_zero", "ma");

  const rest: readonly (string | null)[] = [
    /* 5e */ "f32x4.demote_f64x2_zero", "f64x2.promote_low_f32x4",
    /* 60 */ "i8x16.abs", "i8x16.neg", "i8x16.popcnt", "i8x16.all_true", "i8x16.bitmask",
    /* 65 */ "i8x16.narrow_i16x8_s", "i8x16.narrow_i16x8_u", "f32x4.ceil", "f32x4.floor", "f32x4.trunc", "f32x4.nearest",
    /* 6b */ "i8x16.shl", "i8x16.shr_s", "i8x16.shr_u", "i8x16.add", "i8x16.add_sat_s", "i8x16.add_sat_u",
    /* 71 */ "i8x16.sub", "i8x16.sub_sat_s", "i8x16.sub_sat_u", "f64x2.ceil", "f64x2.floor",
    /* 76 */ "i8x16.min_s", "i8x16.min_u", "i8x16.max_s", "i8x16.max_u", "f64x2.trunc", "i8x16.avgr_u",
    /* 7c */ "i16x8.extadd_pairwise_i8x16_s", "i16x8.extadd_pairwise_i8x16_u",
    /* 7e */ "i32x4.extadd_pairwise_i16x8_s", "i32x4.extadd_pairwise_i16x8_u",
    /* 80 */ "i16x8.abs", "i16x8.neg", "i16x8.q15mulr_sat_s", "i16x8.all_true", "i16x8.bitmask",
    /* 85 */ "i16x8.narrow_i32x4_s", "i16x8.narrow_i32x4_u",
    /* 87 */ "i16x8.extend_low_i8x16_s", "i16x8.extend_high_i8x16_s", "i16x8.extend_low_i8x16_u", "i16x8.extend_high_i8x16_u",
    /* 8b */ "i16x8.shl", "i16x8.shr_s", "i16x8.shr_u", "i16x8.add", "i16x8.add_sat_s", "i16x8.add_sat_u",
    /* 91 */ "i16x8.sub", "i16x8.sub_sat_s", "i16x8.sub_sat_u", "f64x2.nearest", "i16x8.mul",
    /* 96 */ "i16x8.min_s", "i16x8.min_u", "i16x8.max_s", "i16x8.max_u", null, "i16x8.avgr_u",
    /* 9c */ "i16x8.extmul_low_i8x16_s", "i16x8.extmul_high_i8x16_s", "i16x8.extmul_low_i8x16_u", "i16x8.extmul_high_i8x16_u",
    /* a0 */ "i32x4.abs", "i32x4.neg", null, "i32x4.all_true", "i32x4.bitmask", null, null,
    /* a7 */ "i32x4.extend_low_i16x8_s", "i32x4.extend_high_i16x8_s", "i32x4.extend_low_i16x8_u", "i32x4.extend_high_i16x8_u",
    /* ab */ "i32x4.shl", "i32x4.shr_s", "i32x4.shr_u", "i32x4.add", null, null,
    /* b1 */ "i32x4.sub", null, null, null, "i32x4.mul",
    /* b6 */ "i32x4.min_s", "i32x4.min_u", "i32x4.max_s", "i32x4.max_u", "i32x4.dot_i16x8_s", null,
    /* bc */ "i32x4.extmul_low_i16x8_s", "i32x4.extmul_high_i16x8_s", "i32x4.extmul_low_i16x8_u", "i32x4.extmul_high_i16x8_u",
    /* c0 */ "i64x2.abs", "i64x2.neg", null, "i64x2.all_true", "i64x2.bitmask", null, null,
    /* c7 */ "i64x2.extend_low_i32x4_s", "i64x2.extend_high_i32x4_s", "i64x2.extend_low_i32x4_u", "i64x2.extend_high_i32x4_u",
    /* cb */ "i64x2.shl", "i64x2.shr_s", "i64x2.shr_u", "i64x2.add", null, null,
    /* d1 */ "i64x2.sub", null, null, null, "i64x2.mul",
    /* d6 */ "i64x2.eq", "i64x2.ne", "i64x2.lt_s", "i64x2.gt_s", "i64x2.le_s", "i64x2.ge_s",
    /* dc */ "i64x2.extmul_low_i32x4_s", "i64x2.extmul_high_i32x4_s", "i64x2.extmul_low_i32x4_u", "i64x2.extmul_high_i32x4_u",
    /* e0 */ "f32x4.abs", "f32x4.neg", null, "f32x4.sqrt", "f32x4.add", "f32x4.sub", "f32x4.mul", "f32x4.div", "f32x4.min", "f32x4.max", "f32x4.pmin", "f32x4.pmax",
    /* ec */ "f64x2.abs", "f64x2.neg", null, "f64x2.sqrt", "f64x2.add", "f64x2.sub", "f64x2.mul", "f64x2.div", "f64x2.min", "f64x2.max", "f64x2.pmin", "f64x2.pmax",
    /* f8 */ "i32x4.trunc_sat_f32x4_s", "i32x4.trunc_sat_f32x4_u", "f32x4.convert_i32x4_s", "f32x4.convert_i32x4_u",
    /* fc */ "i32x4.trunc_sat_f64x2_s_zero", "i32x4.trunc_sat_f64x2_u_zero", "f64x2.convert_low_i32x4_s", "f64x2.convert_low_i32x4_u",
  ];
  for (let i = 0; i < rest.length; i++) {
    const name = rest[i];
    if (name !== null && name !== undefined) {
      put(0x5e + i, name);
    }
  }
  return t;
}

const CORE_SPEC: readonly (OpSpec | null)[] = buildCoreTable();
const FC_SPEC: readonly (OpSpec | null)[] = buildFcTable();
function buildFeTable(): (OpSpec | null)[] {
  const t: (OpSpec | null)[] = new Array<OpSpec | null>(0x4f).fill(null);
  t[0x00] = { name: "memory.atomic.notify", imm: "ma" };
  t[0x01] = { name: "memory.atomic.wait32", imm: "ma" };
  t[0x02] = { name: "memory.atomic.wait64", imm: "ma" };
  t[0x03] = { name: "atomic.fence", imm: "z0" };
  const loadNames: readonly string[] = [
    "i32.atomic.load", "i64.atomic.load", "i32.atomic.load8_u", "i32.atomic.load16_u",
    "i64.atomic.load8_u", "i64.atomic.load16_u", "i64.atomic.load32_u",
  ];
  for (let i = 0; i < loadNames.length; i++) t[0x10 + i] = { name: loadNames[i] as string, imm: "ma" };
  const storeNames: readonly string[] = [
    "i32.atomic.store", "i64.atomic.store", "i32.atomic.store8", "i32.atomic.store16",
    "i64.atomic.store8", "i64.atomic.store16", "i64.atomic.store32",
  ];
  for (let i = 0; i < storeNames.length; i++) t[0x17 + i] = { name: storeNames[i] as string, imm: "ma" };
  const rmwOps: readonly string[] = ["add", "sub", "and", "or", "xor", "xchg", "cmpxchg"];
  const rmwPrefixes: readonly string[] = [
    "i32.atomic.rmw", "i64.atomic.rmw",
    "i32.atomic.rmw8", "i32.atomic.rmw16",
    "i64.atomic.rmw8", "i64.atomic.rmw16", "i64.atomic.rmw32",
  ];
  for (let g = 0; g < rmwOps.length; g++) {
    const opName = rmwOps[g] as string;
    const base = 0x1e + g * 7;
    for (let s = 0; s < rmwPrefixes.length; s++) {
      const suffix = s < 2 ? "" : "_u";
      t[base + s] = { name: `${rmwPrefixes[s] as string}.${opName}${suffix}`, imm: "ma" };
    }
  }
  return t;
}

/**
 * Independent oracle table for the WebAssembly Wide Arithmetic proposal (Phase 4:
 * `0xfc 19..22`, `0x13..0x16`). Enabled only when `features.wideArithmetic === true`.
 */
const FC_WIDE_ARITH_SPEC: readonly OpSpec[] = [
  { name: "i64.add128", imm: "none" },
  { name: "i64.sub128", imm: "none" },
  { name: "i64.mul_wide_s", imm: "none" },
  { name: "i64.mul_wide_u", imm: "none" },
];

/**
 * Independent oracle table for W3C WebAssembly Core 3.0 (11 Dec 2026 CRD) Relaxed SIMD
 * (`0xfd 0x100..0x113`). Enabled only when `features.relaxedSimd === true`.
 */
const FD_RELAXED_SPEC: readonly OpSpec[] = [
  { name: "i8x16.relaxed_swizzle", imm: "none" },
  { name: "i32x4.relaxed_trunc_f32x4_s", imm: "none" },
  { name: "i32x4.relaxed_trunc_f32x4_u", imm: "none" },
  { name: "i32x4.relaxed_trunc_f64x2_s_zero", imm: "none" },
  { name: "i32x4.relaxed_trunc_f64x2_u_zero", imm: "none" },
  { name: "f32x4.relaxed_madd", imm: "none" },
  { name: "f32x4.relaxed_nmadd", imm: "none" },
  { name: "f64x2.relaxed_madd", imm: "none" },
  { name: "f64x2.relaxed_nmadd", imm: "none" },
  { name: "i8x16.relaxed_laneselect", imm: "none" },
  { name: "i16x8.relaxed_laneselect", imm: "none" },
  { name: "i32x4.relaxed_laneselect", imm: "none" },
  { name: "i64x2.relaxed_laneselect", imm: "none" },
  { name: "f32x4.relaxed_min", imm: "none" },
  { name: "f32x4.relaxed_max", imm: "none" },
  { name: "f64x2.relaxed_min", imm: "none" },
  { name: "f64x2.relaxed_max", imm: "none" },
  { name: "i16x8.relaxed_q15mulr_s", imm: "none" },
  { name: "i16x8.relaxed_dot_i8x16_i7x16_s", imm: "none" },
  { name: "i32x4.relaxed_dot_i8x16_i7x16_add_s", imm: "none" },
];

const FD_SPEC: readonly (OpSpec | null)[] = buildFdTable();
const FE_SPEC: readonly (OpSpec | null)[] = buildFeTable();

function stepU8(bytes: readonly number[], pos: number, end: number): Step<number> {
  if (pos >= end) return err(bytes, "oracle-truncated", pos, `unexpected EOF at ${String(pos)}`, 0);
  const b = bytes[pos] as number;
  if (Number.isInteger(b) === false || b < 0 || b > 255) {
    return err(bytes, "oracle-bad-byte", pos, `non-byte value at ${String(pos)}`);
  }
  return { ok: true, value: b, next: pos + 1 };
}

function stepVarU32(bytes: readonly number[], pos: number, end: number): Step<number> {
  let value = 0;
  let shift = 0;
  let idx = pos;
  while (shift < 35) {
    if (idx >= end) return err(bytes, "oracle-leb-truncated", idx, `truncated u32 LEB at ${String(pos)}`, idx - pos);
    const b = bytes[idx] as number;
    idx += 1;
    if (shift === 28) {
      if (b > 0x0f) {
        return err(bytes, "oracle-leb-overflow", pos, `u32 LEB overflow at ${String(pos)}`, idx - pos);
      }
      value = (value + (b * 0x10000000)) >>> 0;
      return { ok: true, value, next: idx };
    }
    value = (value | ((b & 0x7f) << shift)) >>> 0;
    if ((b & 0x80) === 0) {
      return { ok: true, value, next: idx };
    }
    shift += 7;
  }
  return err(bytes, "oracle-leb-overflow", pos, `u32 LEB too long at ${String(pos)}`, 5);
}

function stepVarS32(bytes: readonly number[], pos: number, end: number): Step<number> {
  let value = 0;
  let shift = 0;
  let idx = pos;
  while (shift < 35) {
    if (idx >= end) return err(bytes, "oracle-leb-truncated", idx, `truncated s32 LEB at ${String(pos)}`, idx - pos);
    const b = bytes[idx] as number;
    idx += 1;
    if (shift === 28) {
      const validPos = b <= 0x07;
      const validNeg = b >= 0x78 && b <= 0x7f;
      if (!validPos && !validNeg) {
        return err(bytes, "oracle-leb-overflow", pos, `s32 LEB overflow at ${String(pos)}`, idx - pos);
      }
      value = (value | ((b & 0x0f) << 28)) | 0;
      return { ok: true, value, next: idx };
    }
    value |= (b & 0x7f) << shift;
    shift += 7;
    if ((b & 0x80) === 0) {
      if ((b & 0x40) !== 0) {
        value |= (~0) << shift;
      }
      return { ok: true, value: value | 0, next: idx };
    }
  }
  return err(bytes, "oracle-leb-overflow", pos, `s32 LEB too long at ${String(pos)}`, 5);
}

function stepVarS64Hex(bytes: readonly number[], pos: number, end: number): Step<string> {
  const chunks: number[] = [];
  let idx = pos;
  while (chunks.length < 10) {
    if (idx >= end) return err(bytes, "oracle-leb-truncated", idx, `truncated s64 LEB at ${String(pos)}`, idx - pos);
    const b = bytes[idx] as number;
    idx += 1;
    chunks.push(b);
    if ((b & 0x80) === 0) break;
    if (chunks.length === 10) {
      return err(bytes, "oracle-leb-overflow", pos, `s64 LEB exceeds 10 bytes at ${String(pos)}`, 10);
    }
  }
  const count = chunks.length;
  const last = chunks[count - 1] as number;
  if (count === 10 && last !== 0x00 && last !== 0x7f) {
    return err(bytes, "oracle-leb-overflow", pos, `s64 LEB 10th byte invalid at ${String(pos)}`, 10);
  }
  const negative = count === 10 ? (last & 0x01) !== 0 : (last & 0x40) !== 0;
  // Assemble exact 64 bits independently into 8 little-endian bytes, then render hex.
  const out: number[] = [0, 0, 0, 0, 0, 0, 0, 0];
  let bitPos = 0;
  for (let c = 0; c < count; c++) {
    const chunk = (chunks[c] as number) & 0x7f;
    const width = c === 9 ? 1 : 7;
    for (let k = 0; k < width; k++) {
      if (((chunk >>> k) & 1) !== 0) {
        const byteIdx = bitPos >>> 3;
        out[byteIdx] = (out[byteIdx] as number) | (1 << (bitPos & 7));
      }
      bitPos += 1;
    }
  }
  if (negative) {
    for (let bp = bitPos; bp < 64; bp++) {
      const byteIdx = bp >>> 3;
      out[byteIdx] = (out[byteIdx] as number) | (1 << (bp & 7));
    }
  }
  let hex = "";
  for (let i = 7; i >= 0; i--) {
    hex += hexByte(out[i] as number);
  }
  return { ok: true, value: hex, next: idx };
}

/** Independent byte-range RFC 3629 UTF-8 state machine for Wasm names. */
function stepUtf8Name(bytes: readonly number[], pos: number, end: number): Step<string> {
  const lenStep = stepVarU32(bytes, pos, end);
  if (lenStep.ok === false) return lenStep;
  const start = lenStep.next;
  const stop = start + lenStep.value;
  if (stop > end) {
    return err(bytes, "oracle-truncated", pos, `name length ${String(lenStep.value)} overflows at ${String(pos)}`, end - pos);
  }
  let text = "";
  let i = start;
  while (i < stop) {
    const b0 = bytes[i] as number;
    if (b0 <= 0x7f) {
      text += String.fromCharCode(b0);
      i += 1;
    } else if (b0 >= 0xc2 && b0 <= 0xdf) {
      if (i + 2 > stop) return err(bytes, "oracle-utf8", i, `truncated utf8 at ${String(i)}`);
      const b1 = bytes[i + 1] as number;
      if (b1 < 0x80 || b1 > 0xbf) return err(bytes, "oracle-utf8", i + 1, `bad utf8 cont at ${String(i + 1)}`);
      text += String.fromCharCode(((b0 & 0x1f) << 6) | (b1 & 0x3f));
      i += 2;
    } else if (b0 >= 0xe0 && b0 <= 0xef) {
      if (i + 3 > stop) return err(bytes, "oracle-utf8", i, `truncated utf8 at ${String(i)}`);
      const b1 = bytes[i + 1] as number;
      const b2 = bytes[i + 2] as number;
      const lo1 = b0 === 0xe0 ? 0xa0 : 0x80;
      const hi1 = b0 === 0xed ? 0x9f : 0xbf;
      if (b1 < lo1 || b1 > hi1 || b2 < 0x80 || b2 > 0xbf) {
        return err(bytes, "oracle-utf8", i, `invalid 3-byte utf8 at ${String(i)}`);
      }
      text += String.fromCharCode(((b0 & 0x0f) << 12) | ((b1 & 0x3f) << 6) | (b2 & 0x3f));
      i += 3;
    } else if (b0 >= 0xf0 && b0 <= 0xf4) {
      if (i + 4 > stop) return err(bytes, "oracle-utf8", i, `truncated utf8 at ${String(i)}`);
      const b1 = bytes[i + 1] as number;
      const b2 = bytes[i + 2] as number;
      const b3 = bytes[i + 3] as number;
      const lo1 = b0 === 0xf0 ? 0x90 : 0x80;
      const hi1 = b0 === 0xf4 ? 0x8f : 0xbf;
      if (b1 < lo1 || b1 > hi1 || b2 < 0x80 || b2 > 0xbf || b3 < 0x80 || b3 > 0xbf) {
        return err(bytes, "oracle-utf8", i, `invalid 4-byte utf8 at ${String(i)}`);
      }
      const cp = (((b0 & 0x07) << 18) | ((b1 & 0x3f) << 12) | ((b2 & 0x3f) << 6) | (b3 & 0x3f)) - 0x10000;
      text += String.fromCharCode(0xd800 | (cp >>> 10), 0xdc00 | (cp & 0x3ff));
      i += 4;
    } else {
      return err(bytes, "oracle-utf8", i, `invalid utf8 lead byte at ${String(i)}`);
    }
  }
  return { ok: true, value: text, next: stop };
}

function stepVarU64Text(bytes: readonly number[], pos: number, end: number): Step<string> {
  const chunks: number[] = [];
  let idx = pos;
  while (chunks.length < 10) {
    if (idx >= end) return err(bytes, "oracle-leb-truncated", idx, `truncated u64 LEB at ${String(pos)}`, idx - pos);
    const b = bytes[idx] as number;
    idx += 1;
    chunks.push(b);
    if ((b & 0x80) === 0) break;
    if (chunks.length === 10) {
      return err(bytes, "oracle-leb-overflow", pos, `u64 LEB exceeds 10 bytes at ${String(pos)}`, 10);
    }
  }
  const count = chunks.length;
  const last = chunks[count - 1] as number;
  if (count === 10 && last > 0x01) {
    return err(bytes, "oracle-leb-overflow", pos, `u64 LEB 10th byte invalid at ${String(pos)}`, 10);
  }
  const out: number[] = [0, 0, 0, 0, 0, 0, 0, 0];
  let bitPos = 0;
  for (let c = 0; c < count; c++) {
    const chunk = (chunks[c] as number) & 0x7f;
    const width = c === 9 ? 1 : 7;
    for (let k = 0; k < width; k++) {
      if ((chunk & (1 << k)) !== 0) {
        const byteIdx = bitPos >>> 3;
        const bitIdx = bitPos & 7;
        out[byteIdx] = (out[byteIdx] as number) | (1 << bitIdx);
      }
      bitPos += 1;
    }
  }
  if ((out[4] as number) === 0 && (out[5] as number) === 0 && (out[6] as number) === 0 && (out[7] as number) === 0) {
    const lo =
      ((out[0] as number) |
        ((out[1] as number) << 8) |
        ((out[2] as number) << 16) |
        ((out[3] as number) << 24)) >>>
      0;
    return { ok: true, value: String(lo), next: idx };
  }
  let hex = "0x";
  for (let i = 7; i >= 0; i--) {
    hex += hexByte(out[i] as number);
  }
  return { ok: true, value: hex, next: idx };
}

function stepTableLimitsText(bytes: readonly number[], pos: number, end: number): Step<string> {
  const fl = stepU8(bytes, pos, end);
  if (fl.ok === false) return fl;
  if (fl.value !== 0x00 && fl.value !== 0x01) {
    return err(bytes, "oracle-bad-limits", pos, `bad limits flag 0x${hexByte(fl.value)} at ${String(pos)}`);
  }
  const min = stepVarU32(bytes, fl.next, end);
  if (min.ok === false) return min;
  if (fl.value === 0x00) {
    return { ok: true, value: `${String(min.value)}..unbounded`, next: min.next };
  }
  const max = stepVarU32(bytes, min.next, end);
  if (max.ok === false) return max;
  return { ok: true, value: `${String(min.value)}..${String(max.value)}`, next: max.next };
}

function stepMemoryLimitsText(
  bytes: readonly number[],
  pos: number,
  end: number,
  allowMemory64: boolean,
  allowThreads: boolean = false,
): Step<{ text: string; memory64: boolean }> {
  const fl = stepU8(bytes, pos, end);
  if (fl.ok === false) return fl;
  if (fl.value === 0x00 || fl.value === 0x01) {
    const min = stepVarU32(bytes, fl.next, end);
    if (min.ok === false) return min;
    if (fl.value === 0x00) {
      return { ok: true, value: { text: `i32:${String(min.value)}..unbounded`, memory64: false }, next: min.next };
    }
    const max = stepVarU32(bytes, min.next, end);
    if (max.ok === false) return max;
    return {
      ok: true,
      value: { text: `i32:${String(min.value)}..${String(max.value)}`, memory64: false },
      next: max.next,
    };
  }
  if (allowThreads && fl.value === 0x03) {
    const min = stepVarU32(bytes, fl.next, end);
    if (min.ok === false) return min;
    const max = stepVarU32(bytes, min.next, end);
    if (max.ok === false) return max;
    return {
      ok: true,
      value: { text: `i32:shared:${String(min.value)}..${String(max.value)}`, memory64: false },
      next: max.next,
    };
  }
  if (allowMemory64 && (fl.value === 0x04 || fl.value === 0x05)) {
    const min = stepVarU64Text(bytes, fl.next, end);
    if (min.ok === false) return min;
    if (fl.value === 0x04) {
      return { ok: true, value: { text: `i64:${min.value}..unbounded`, memory64: true }, next: min.next };
    }
    const max = stepVarU64Text(bytes, min.next, end);
    if (max.ok === false) return max;
    return {
      ok: true,
      value: { text: `i64:${min.value}..${max.value}`, memory64: true },
      next: max.next,
    };
  }
  if (allowMemory64 && allowThreads && fl.value === 0x07) {
    const min = stepVarU64Text(bytes, fl.next, end);
    if (min.ok === false) return min;
    const max = stepVarU64Text(bytes, min.next, end);
    if (max.ok === false) return max;
    return {
      ok: true,
      value: { text: `i64:shared:${min.value}..${max.value}`, memory64: true },
      next: max.next,
    };
  }
  return err(bytes, "oracle-bad-limits", pos, `bad limits flag 0x${hexByte(fl.value)} at ${String(pos)}`);
}

function stepMemArgText(
  bytes: readonly number[],
  pos: number,
  end: number,
  isMemory64: boolean,
  memoryIs64: readonly boolean[] | null = null,
): Step<string> {
  const al = stepVarU32(bytes, pos, end);
  if (al.ok === false) return al;
  // W3C WebAssembly Core 3.0 §5.4.7 (Multi-Memory):
  //   0 <= n < 64   => align = n, memIdx = 0
  //   64 <= n < 128 => align = n - 64, followed by memIdx:u32
  //   n >= 128      => invalid (fail closed)
  if (al.value >= 128) {
    return err(bytes, "oracle-bad-memarg", pos, `memarg align ${String(al.value)} invalid at ${String(pos)}`, al.next - pos);
  }
  let realAlign = al.value;
  let memIdx = 0;
  let offPos = al.next;
  if ((al.value & 0x40) !== 0) {
    realAlign = al.value & 0x3f;
    const mi = stepVarU32(bytes, al.next, end);
    if (mi.ok === false) return mi;
    memIdx = mi.value;
    offPos = mi.next;
  }
  const useMem64 =
    memoryIs64 !== null && memIdx < memoryIs64.length
      ? (memoryIs64[memIdx] === true)
      : isMemory64;
  const prefix = memIdx === 0 ? "" : `mem=${String(memIdx)} `;
  if (useMem64) {
    const off = stepVarU64Text(bytes, offPos, end);
    if (off.ok === false) return off;
    return { ok: true, value: `${prefix}align=${String(realAlign)} offset=${off.value}`, next: off.next };
  }
  const off = stepVarU32(bytes, offPos, end);
  if (off.ok === false) return off;
  return { ok: true, value: `${prefix}align=${String(realAlign)} offset=${String(off.value)}`, next: off.next };
}

function stepBlockTypeText(bytes: readonly number[], pos: number, end: number): Step<string> {
  const b0 = stepU8(bytes, pos, end);
  if (b0.ok === false) return b0;
  if (b0.value === 0x40) return { ok: true, value: "empty", next: b0.next };
  const vt = valTypeLabel(b0.value);
  if (vt !== null) return { ok: true, value: vt, next: b0.next };
  // Non-negative s33 LEB128 type index.
  let acc = 0;
  let idx = pos;
  for (let i = 0; i < 5; i++) {
    if (idx >= end) return err(bytes, "oracle-leb-truncated", idx, `truncated s33 at ${String(pos)}`, idx - pos);
    const b = bytes[idx] as number;
    idx += 1;
    if (i === 4) {
      if (b > 0x0f) return err(bytes, "oracle-bad-blocktype", pos, `bad s33 blocktype at ${String(pos)}`, idx - pos);
      acc = (acc + (b * 0x10000000)) >>> 0;
      return { ok: true, value: `type=${String(acc)}`, next: idx };
    }
    acc = (acc | ((b & 0x7f) << (i * 7))) >>> 0;
    if ((b & 0x80) === 0) {
      if ((b & 0x40) !== 0) return err(bytes, "oracle-bad-blocktype", pos, `negative s33 blocktype at ${String(pos)}`, idx - pos);
      return { ok: true, value: `type=${String(acc)}`, next: idx };
    }
  }
  return err(bytes, "oracle-bad-blocktype", pos, `bad blocktype at ${String(pos)}`, 5);
}

function stepImm(
  bytes: readonly number[],
  pos: number,
  end: number,
  tag: ImmTag,
  isMemory64: boolean,
  memoryIs64: readonly boolean[] | null = null,
): Step<string> {
  if (tag === "none") return { ok: true, value: "", next: pos };
  if (tag === "z0") {
    const b = stepU8(bytes, pos, end);
    if (b.ok === false) return b;
    if (b.value !== 0x00) return err(bytes, "oracle-bad-reserved", pos, `expected 0x00 at ${String(pos)}`);
    return { ok: true, value: "", next: b.next };
  }
  if (tag === "bt") return stepBlockTypeText(bytes, pos, end);
  if (tag === "u32") {
    const v = stepVarU32(bytes, pos, end);
    return v.ok === false ? v : { ok: true, value: String(v.value), next: v.next };
  }
  if (tag === "brt") {
    const cnt = stepVarU32(bytes, pos, end);
    if (cnt.ok === false) return cnt;
    if (cnt.value > end - cnt.next) {
      return err(bytes, "oracle-truncated", pos, `br_table count overflows at ${String(pos)}`, end - pos);
    }
    const items: string[] = [];
    let cur = cnt.next;
    for (let i = 0; i < cnt.value; i++) {
      const t = stepVarU32(bytes, cur, end);
      if (t.ok === false) return t;
      items.push(String(t.value));
      cur = t.next;
    }
    const def = stepVarU32(bytes, cur, end);
    if (def.ok === false) return def;
    return { ok: true, value: `targets=[${items.join(",")}] default=${String(def.value)}`, next: def.next };
  }
  if (tag === "ci") {
    const ti = stepVarU32(bytes, pos, end);
    if (ti.ok === false) return ti;
    const tbl = stepVarU32(bytes, ti.next, end);
    if (tbl.ok === false) return tbl;
    return { ok: true, value: `type=${String(ti.value)} table=${String(tbl.value)}`, next: tbl.next };
  }
  if (tag === "sel") {
    const cnt = stepVarU32(bytes, pos, end);
    if (cnt.ok === false) return cnt;
    if (cnt.value > end - cnt.next) {
      return err(bytes, "oracle-truncated", pos, `typed select count overflows at ${String(pos)}`, end - pos);
    }
    const types: string[] = [];
    let cur = cnt.next;
    for (let i = 0; i < cnt.value; i++) {
      const b = stepU8(bytes, cur, end);
      if (b.ok === false) return b;
      const lbl = valTypeLabel(b.value);
      if (lbl === null) return err(bytes, "oracle-bad-valtype", cur, `bad valtype 0x${hexByte(b.value)} at ${String(cur)}`);
      types.push(lbl);
      cur = b.next;
    }
    return { ok: true, value: `types=[${types.join(",")}]`, next: cur };
  }
  if (tag === "ma") return stepMemArgText(bytes, pos, end, isMemory64, memoryIs64);
  if (tag === "mz") {
    const m = stepVarU32(bytes, pos, end);
    if (m.ok === false) return m;
    return { ok: true, value: `mem=${String(m.value)}`, next: m.next };
  }
  if (tag === "mc") {
    const dst = stepVarU32(bytes, pos, end);
    if (dst.ok === false) return dst;
    const src = stepVarU32(bytes, dst.next, end);
    if (src.ok === false) return src;
    return { ok: true, value: `dst=${String(dst.value)} src=${String(src.value)}`, next: src.next };
  }
  if (tag === "mi") {
    const d = stepVarU32(bytes, pos, end);
    if (d.ok === false) return d;
    const m = stepVarU32(bytes, d.next, end);
    if (m.ok === false) return m;
    return { ok: true, value: `data=${String(d.value)} mem=${String(m.value)}`, next: m.next };
  }
  if (tag === "u2") {
    const a = stepVarU32(bytes, pos, end);
    if (a.ok === false) return a;
    const b = stepVarU32(bytes, a.next, end);
    if (b.ok === false) return b;
    return { ok: true, value: `${String(a.value)},${String(b.value)}`, next: b.next };
  }
  if (tag === "i32") {
    const v = stepVarS32(bytes, pos, end);
    return v.ok === false ? v : { ok: true, value: String(v.value), next: v.next };
  }
  if (tag === "i64") {
    const v = stepVarS64Hex(bytes, pos, end);
    return v.ok === false ? v : { ok: true, value: "0x" + v.value, next: v.next };
  }
  if (tag === "f32") {
    if (pos + 4 > end) return err(bytes, "oracle-truncated", pos, `truncated f32 at ${String(pos)}`, end - pos);
    const bits =
      ((bytes[pos] as number) |
        ((bytes[pos + 1] as number) << 8) |
        ((bytes[pos + 2] as number) << 16) |
        ((bytes[pos + 3] as number) << 24)) >>>
      0;
    return { ok: true, value: "f32:0x" + hex32(bits), next: pos + 4 };
  }
  if (tag === "f64") {
    if (pos + 8 > end) return err(bytes, "oracle-truncated", pos, `truncated f64 at ${String(pos)}`, end - pos);
    const lo =
      ((bytes[pos] as number) |
        ((bytes[pos + 1] as number) << 8) |
        ((bytes[pos + 2] as number) << 16) |
        ((bytes[pos + 3] as number) << 24)) >>>
      0;
    const hi =
      ((bytes[pos + 4] as number) |
        ((bytes[pos + 5] as number) << 8) |
        ((bytes[pos + 6] as number) << 16) |
        ((bytes[pos + 7] as number) << 24)) >>>
      0;
    return { ok: true, value: "f64:0x" + hex64(lo, hi), next: pos + 8 };
  }
  if (tag === "rt") {
    const b = stepU8(bytes, pos, end);
    if (b.ok === false) return b;
    const rt = refTypeLabel(b.value);
    if (rt === null) return err(bytes, "oracle-bad-reftype", pos, `bad reftype 0x${hexByte(b.value)} at ${String(pos)}`);
    return { ok: true, value: rt, next: b.next };
  }
  if (tag === "v128") {
    if (pos + 16 > end) return err(bytes, "oracle-truncated", pos, `truncated v128.const at ${String(pos)}`, end - pos);
    const parts: string[] = [];
    for (let i = 0; i < 16; i++) parts.push(hexByte(bytes[pos + i] as number));
    return { ok: true, value: "v128:" + parts.join(""), next: pos + 16 };
  }
  if (tag === "shuf") {
    if (pos + 16 > end) return err(bytes, "oracle-truncated", pos, `truncated shuffle at ${String(pos)}`, end - pos);
    const parts: string[] = [];
    for (let i = 0; i < 16; i++) {
      const lane = bytes[pos + i] as number;
      if (lane >= 32) return err(bytes, "oracle-bad-lane", pos + i, `shuffle lane ${String(lane)} >= 32 at ${String(pos + i)}`);
      parts.push(String(lane));
    }
    return { ok: true, value: "lanes=" + parts.join(","), next: pos + 16 };
  }
  if (tag === "l16" || tag === "l8" || tag === "l4" || tag === "l2") {
    const max = tag === "l16" ? 16 : tag === "l8" ? 8 : tag === "l4" ? 4 : 2;
    const b = stepU8(bytes, pos, end);
    if (b.ok === false) return b;
    if (b.value >= max) return err(bytes, "oracle-bad-lane", pos, `lane ${String(b.value)} >= ${String(max)} at ${String(pos)}`);
    return { ok: true, value: "lane=" + String(b.value), next: b.next };
  }
  // mal16 / mal8 / mal4 / mal2
  const max = tag === "mal16" ? 16 : tag === "mal8" ? 8 : tag === "mal4" ? 4 : 2;
  const ma = stepMemArgText(bytes, pos, end, isMemory64, memoryIs64);
  if (ma.ok === false) return ma;
  const lane = stepU8(bytes, ma.next, end);
  if (lane.ok === false) return lane;
  if (lane.value >= max) {
    return err(bytes, "oracle-bad-lane", ma.next, `memarg lane ${String(lane.value)} >= ${String(max)} at ${String(ma.next)}`);
  }
  return { ok: true, value: ma.value + " lane=" + String(lane.value), next: lane.next };
}

function stepOneInsn(
  bytes: readonly number[],
  pos: number,
  end: number,
  allowSimd: boolean,
  isMemory64: boolean = false,
  allowThreads: boolean = false,
  allowTailCall: boolean = false,
  allowRelaxedSimd: boolean = false,
  allowWideArithmetic: boolean = false,
  memoryIs64: readonly boolean[] | null = null,
): Step<WasmOracleInsn> {
  const opStep = stepU8(bytes, pos, end);
  if (opStep.ok === false) return opStep;
  const op = opStep.value;

  let spec: OpSpec | null = null;
  let immStart = opStep.next;

  if (op === 0x12 && allowTailCall) {
    spec = { name: "return_call", imm: "u32" };
  } else if (op === 0x13 && allowTailCall) {
    spec = { name: "return_call_indirect", imm: "ci" };
  } else if (op === 0xfc) {
    const sub = stepVarU32(bytes, opStep.next, end);
    if (sub.ok === false) return sub;
    spec = sub.value < FC_SPEC.length
      ? (FC_SPEC[sub.value] as OpSpec | null)
      : (allowWideArithmetic && sub.value >= 19 && sub.value <= 22
        ? (FC_WIDE_ARITH_SPEC[sub.value - 19] as OpSpec)
        : null);
    immStart = sub.next;
    if (spec === null) {
      return err(bytes, "oracle-unknown-op", pos, `unknown 0xfc sub-opcode ${String(sub.value)} at ${String(pos)}`, sub.next - pos);
    }
  } else if (op === 0xfd) {
    if (allowSimd === false) {
      return err(bytes, "oracle-simd-disallowed", pos, `SIMD 0xfd disallowed at ${String(pos)}`);
    }
    const sub = stepVarU32(bytes, opStep.next, end);
    if (sub.ok === false) return sub;
    spec = sub.value < FD_SPEC.length
      ? (FD_SPEC[sub.value] as OpSpec | null)
      : (allowRelaxedSimd && sub.value >= 0x100 && sub.value <= 0x113
        ? (FD_RELAXED_SPEC[sub.value - 0x100] as OpSpec)
        : null);
    immStart = sub.next;
    if (spec === null) {
      return err(bytes, "oracle-unknown-op", pos, `unknown 0xfd sub-opcode ${String(sub.value)} at ${String(pos)}`, sub.next - pos);
    }
  } else if (op === 0xfe) {
    if (allowThreads === false) {
      return err(bytes, "oracle-unknown-op", pos, `unknown opcode 0xfe at ${String(pos)}`);
    }
    const sub = stepVarU32(bytes, opStep.next, end);
    if (sub.ok === false) return sub;
    spec = sub.value < FE_SPEC.length ? (FE_SPEC[sub.value] as OpSpec | null) : null;
    immStart = sub.next;
    if (spec === null) {
      return err(bytes, "oracle-unknown-op", pos, `unknown 0xfe sub-opcode ${String(sub.value)} at ${String(pos)}`, sub.next - pos);
    }
  } else {
    spec = CORE_SPEC[op] as OpSpec | null;
    if (spec === null) {
      return err(bytes, "oracle-unknown-op", pos, `unknown opcode 0x${hexByte(op)} at ${String(pos)}`);
    }
  }

  const imm = stepImm(bytes, immStart, end, spec.imm, isMemory64, memoryIs64);
  if (imm.ok === false) return imm;

  return {
    ok: true,
    value: {
      offset: pos,
      length: imm.next - pos,
      bytesHex: sliceHex(bytes, pos, imm.next),
      mnemonic: spec.name,
      operands: imm.value,
    },
    next: imm.next,
  };
}

function stepExpr(
  bytes: readonly number[],
  pos: number,
  end: number,
  allowSimd: boolean,
  isMemory64: boolean = false,
  allowThreads: boolean = false,
  allowTailCall: boolean = false,
  allowRelaxedSimd: boolean = false,
  allowWideArithmetic: boolean = false,
  memoryIs64: readonly boolean[] | null = null,
): Step<WasmOracleInsn[]> {
  const insns: WasmOracleInsn[] = [];
  const stack: string[] = [];
  let cur = pos;
  while (cur < end) {
    const one = stepOneInsn(bytes, cur, end, allowSimd, isMemory64, allowThreads, allowTailCall, allowRelaxedSimd, allowWideArithmetic, memoryIs64);
    if (one.ok === false) return one;
    const insn = one.value;
    insns.push(insn);
    cur = one.next;
    if (insn.mnemonic === "block" || insn.mnemonic === "loop") {
      stack.push("blk");
    } else if (insn.mnemonic === "if") {
      stack.push("if");
    } else if (insn.mnemonic === "else") {
      if (stack.length === 0 || stack[stack.length - 1] !== "if") {
        return err(bytes, "oracle-unmatched-else", insn.offset, `unmatched else at ${String(insn.offset)}`);
      }
      stack[stack.length - 1] = "else";
    } else if (insn.mnemonic === "end") {
      if (stack.length === 0) {
        return { ok: true, value: insns, next: cur };
      }
      stack.pop();
    }
  }
  return err(bytes, "oracle-missing-end", cur, `missing closing end at ${String(cur)}`, 0);
}

function summarizeExpr(insns: readonly WasmOracleInsn[]): string {
  const parts: string[] = [];
  for (let i = 0; i < insns.length; i++) {
    const insn = insns[i] as WasmOracleInsn;
    parts.push(insn.operands.length > 0 ? `${insn.mnemonic}(${insn.operands})` : insn.mnemonic);
  }
  return parts.join(";");
}

/** Independently decodes a WebAssembly Core + SIMD instruction stream. */
export function decodeWasmInstructionsWithOracle(
  bytes: readonly number[],
  options: WasmOracleOptions = {},
): WasmOracleInsnResult {
  const featErr = unsupportedWasmFeatureMessage(options.features);
  if (featErr !== null) {
    return err(bytes, "wasm-feature-unsupported", 0, featErr, 0);
  }
  const allowSimd = options.simd ?? true;
  const isMemory64 = options.memory64 ?? false;
  const allowThreads = options.threads ?? false;
  const allowTailCall = options.features?.tailCall === true;
  const allowRelaxedSimd = options.features?.relaxedSimd === true;
  const allowWideArithmetic = options.features?.wideArithmetic === true;
  const start = options.startOffset ?? 0;
  const end = options.endOffset ?? bytes.length;
  const requireEnd = options.requireEnd ?? false;
  if (
    Number.isInteger(start) === false ||
    Number.isInteger(end) === false ||
    start < 0 ||
    end < start ||
    end > bytes.length
  ) {
    return err(bytes, "oracle-bad-range", 0, `bad slice [${String(start)}, ${String(end)})`, 0);
  }
  if (requireEnd) {
    const expr = stepExpr(bytes, start, end, allowSimd, isMemory64, allowThreads, allowTailCall, allowRelaxedSimd, allowWideArithmetic);
    if (expr.ok === false) return expr;
    if (expr.next !== end) {
      return err(bytes, "oracle-trailing", expr.next, `trailing bytes after end at ${String(expr.next)}`);
    }
    return { ok: true, insns: expr.value, endOffset: expr.next };
  }
  const insns: WasmOracleInsn[] = [];
  let cur = start;
  while (cur < end) {
    const one = stepOneInsn(bytes, cur, end, allowSimd, isMemory64, allowThreads, allowTailCall, allowRelaxedSimd, allowWideArithmetic);
    if (one.ok === false) return one;
    insns.push(one.value);
    cur = one.next;
  }
  return { ok: true, insns, endOffset: cur };
}

/** Independently decodes a complete `.wasm` binary module. */
export function decodeWasmModuleWithOracle(
  bytes: readonly number[],
  options: { simd?: boolean; memory64?: boolean; threads?: boolean; features?: WasmFeatureSet } = {},
): WasmOracleModuleResult {
  const featErr = unsupportedWasmFeatureMessage(options.features);
  if (featErr !== null) {
    return err(bytes, "wasm-feature-unsupported", 0, featErr, 0);
  }
  const allowSimd = options.simd ?? true;
  const allowMemory64 = options.memory64 ?? false;
  const allowThreads = options.threads ?? false;
  const allowTailCall = options.features?.tailCall === true;
  const allowRelaxedSimd = options.features?.relaxedSimd === true;
  const allowWideArithmetic = options.features?.wideArithmetic === true;
  if (bytes.length < 8) {
    return err(bytes, "oracle-truncated", 0, `module shorter than 8 bytes`, bytes.length);
  }
  if (bytes[0] !== 0x00 || bytes[1] !== 0x61 || bytes[2] !== 0x73 || bytes[3] !== 0x6d) {
    return err(bytes, "oracle-bad-magic", 0, "bad magic", 4);
  }
  if (bytes[4] !== 0x01 || bytes[5] !== 0x00 || bytes[6] !== 0x00 || bytes[7] !== 0x00) {
    return err(bytes, "oracle-bad-version", 4, "bad version", 4);
  }

  const sections: WasmOracleSection[] = [];
  const customSummaries: string[] = [];
  const typeSummaries: string[] = [];
  const importSummaries: string[] = [];
  const functionTypeIndices: number[] = [];
  const tableSummaries: string[] = [];
  const memorySummaries: string[] = [];
  const globalSummaries: string[] = [];
  const exportSummaries: string[] = [];
  let start: number | null = null;
  const elementSummaries: string[] = [];
  let dataCount: number | null = null;
  const codes: WasmOracleCodeBody[] = [];
  const dataSummaries: string[] = [];

  let pos = 8;
  let prevRank = 0;
  let mem0Resolved = false;
  let mem0Is64 = false;
  const memoryIs64: boolean[] = [];

  while (pos < bytes.length) {
    const secStart = pos;
    const idStep = stepU8(bytes, pos, bytes.length);
    if (idStep.ok === false) return idStep;
    const id = idStep.value;
    const name = secNameById(id);
    if (name === null) {
      return err(bytes, "oracle-unknown-section", secStart, `unknown section ${String(id)}`);
    }
    if (id !== 0) {
      const rank = SECTION_RANK[id] as number;
      if (rank <= prevRank) {
        return err(bytes, "oracle-section-order", secStart, `out-of-order section ${name}`);
      }
      prevRank = rank;
    }
    const sizeOffset = idStep.next;
    const sizeStep = stepVarU32(bytes, sizeOffset, bytes.length);
    if (sizeStep.ok === false) return sizeStep;
    const sizeLength = sizeStep.next - sizeOffset;
    const payloadOffset = sizeStep.next;
    const payloadSize = sizeStep.value;
    const payloadEnd = payloadOffset + payloadSize;
    if (payloadEnd > bytes.length) {
      return err(bytes, "oracle-truncated", sizeOffset, `section ${name} overflows module`, bytes.length - sizeOffset);
    }

    let s = payloadOffset;
    if (id === 0) {
      const cname = stepUtf8Name(bytes, s, payloadEnd);
      if (cname.ok === false) return cname;
      customSummaries.push(`${cname.value}@${String(cname.next)}:${String(payloadEnd - cname.next)}`);
      s = payloadEnd;
    } else if (id === 1) {
      const cnt = stepVarU32(bytes, s, payloadEnd);
      if (cnt.ok === false) return cnt;
      s = cnt.next;
      for (let i = 0; i < cnt.value; i++) {
        const tag = stepU8(bytes, s, payloadEnd);
        if (tag.ok === false) return tag;
        if (tag.value !== 0x60) return err(bytes, "oracle-bad-functype", s, `expected 0x60 at ${String(s)}`);
        s = tag.next;
        const pc = stepVarU32(bytes, s, payloadEnd);
        if (pc.ok === false) return pc;
        s = pc.next;
        const ps: string[] = [];
        for (let j = 0; j < pc.value; j++) {
          const b = stepU8(bytes, s, payloadEnd);
          if (b.ok === false) return b;
          const lbl = valTypeLabel(b.value);
          if (lbl === null) return err(bytes, "oracle-bad-valtype", s, `bad valtype at ${String(s)}`);
          ps.push(lbl);
          s = b.next;
        }
        const rc = stepVarU32(bytes, s, payloadEnd);
        if (rc.ok === false) return rc;
        s = rc.next;
        const rs: string[] = [];
        for (let j = 0; j < rc.value; j++) {
          const b = stepU8(bytes, s, payloadEnd);
          if (b.ok === false) return b;
          const lbl = valTypeLabel(b.value);
          if (lbl === null) return err(bytes, "oracle-bad-valtype", s, `bad valtype at ${String(s)}`);
          rs.push(lbl);
          s = b.next;
        }
        typeSummaries.push(`(${ps.join(",")})->(${rs.join(",")})`);
      }
    } else if (id === 2) {
      const cnt = stepVarU32(bytes, s, payloadEnd);
      if (cnt.ok === false) return cnt;
      s = cnt.next;
      for (let i = 0; i < cnt.value; i++) {
        const mod = stepUtf8Name(bytes, s, payloadEnd);
        if (mod.ok === false) return mod;
        const fld = stepUtf8Name(bytes, mod.next, payloadEnd);
        if (fld.ok === false) return fld;
        const kind = stepU8(bytes, fld.next, payloadEnd);
        if (kind.ok === false) return kind;
        s = kind.next;
        if (kind.value === 0x00) {
          const ti = stepVarU32(bytes, s, payloadEnd);
          if (ti.ok === false) return ti;
          s = ti.next;
          importSummaries.push(`func:${mod.value}.${fld.value}:type=${String(ti.value)}`);
        } else if (kind.value === 0x01) {
          const rtB = stepU8(bytes, s, payloadEnd);
          if (rtB.ok === false) return rtB;
          const rt = refTypeLabel(rtB.value);
          if (rt === null) return err(bytes, "oracle-bad-reftype", s, `bad table reftype at ${String(s)}`);
          const lim = stepTableLimitsText(bytes, rtB.next, payloadEnd);
          if (lim.ok === false) return lim;
          s = lim.next;
          importSummaries.push(`table:${mod.value}.${fld.value}:${rt}:${lim.value}`);
        } else if (kind.value === 0x02) {
          const lim = stepMemoryLimitsText(bytes, s, payloadEnd, allowMemory64, allowThreads);
          if (lim.ok === false) return lim;
          s = lim.next;
          memoryIs64.push(lim.value.memory64);
          if (!mem0Resolved) {
            mem0Resolved = true;
            mem0Is64 = lim.value.memory64;
          }
          importSummaries.push(`memory:${mod.value}.${fld.value}:${lim.value.text}`);
        } else if (kind.value === 0x03) {
          const vtB = stepU8(bytes, s, payloadEnd);
          if (vtB.ok === false) return vtB;
          const vt = valTypeLabel(vtB.value);
          if (vt === null) return err(bytes, "oracle-bad-valtype", s, `bad global valtype at ${String(s)}`);
          const mut = stepU8(bytes, vtB.next, payloadEnd);
          if (mut.ok === false) return mut;
          if (mut.value !== 0 && mut.value !== 1) return err(bytes, "oracle-bad-mut", vtB.next, `bad mut at ${String(vtB.next)}`);
          s = mut.next;
          importSummaries.push(`global:${mod.value}.${fld.value}:${mut.value === 1 ? "mut" : "const"}:${vt}`);
        } else {
          return err(bytes, "oracle-bad-import", fld.next, `bad import kind ${String(kind.value)}`);
        }
      }
    } else if (id === 3) {
      const cnt = stepVarU32(bytes, s, payloadEnd);
      if (cnt.ok === false) return cnt;
      s = cnt.next;
      for (let i = 0; i < cnt.value; i++) {
        const ti = stepVarU32(bytes, s, payloadEnd);
        if (ti.ok === false) return ti;
        functionTypeIndices.push(ti.value);
        s = ti.next;
      }
    } else if (id === 4) {
      const cnt = stepVarU32(bytes, s, payloadEnd);
      if (cnt.ok === false) return cnt;
      s = cnt.next;
      for (let i = 0; i < cnt.value; i++) {
        const rtB = stepU8(bytes, s, payloadEnd);
        if (rtB.ok === false) return rtB;
        const rt = refTypeLabel(rtB.value);
        if (rt === null) return err(bytes, "oracle-bad-reftype", s, `bad table reftype at ${String(s)}`);
        const lim = stepTableLimitsText(bytes, rtB.next, payloadEnd);
        if (lim.ok === false) return lim;
        tableSummaries.push(`${rt}:${lim.value}`);
        s = lim.next;
      }
    } else if (id === 5) {
      const cnt = stepVarU32(bytes, s, payloadEnd);
      if (cnt.ok === false) return cnt;
      s = cnt.next;
      for (let i = 0; i < cnt.value; i++) {
        const lim = stepMemoryLimitsText(bytes, s, payloadEnd, allowMemory64, allowThreads);
        if (lim.ok === false) return lim;
        memoryIs64.push(lim.value.memory64);
        if (!mem0Resolved) {
          mem0Resolved = true;
          mem0Is64 = lim.value.memory64;
        }
        memorySummaries.push(lim.value.text);
        s = lim.next;
      }
    } else if (id === 6) {
      const cnt = stepVarU32(bytes, s, payloadEnd);
      if (cnt.ok === false) return cnt;
      s = cnt.next;
      for (let i = 0; i < cnt.value; i++) {
        const vtB = stepU8(bytes, s, payloadEnd);
        if (vtB.ok === false) return vtB;
        const vt = valTypeLabel(vtB.value);
        if (vt === null) return err(bytes, "oracle-bad-valtype", s, `bad global valtype at ${String(s)}`);
        const mut = stepU8(bytes, vtB.next, payloadEnd);
        if (mut.ok === false) return mut;
        if (mut.value !== 0 && mut.value !== 1) return err(bytes, "oracle-bad-mut", vtB.next, `bad mut at ${String(vtB.next)}`);
        const expr = stepExpr(bytes, mut.next, payloadEnd, allowSimd, mem0Is64, allowThreads, allowTailCall);
        if (expr.ok === false) return expr;
        globalSummaries.push(`${mut.value === 1 ? "mut" : "const"}:${vt}=${summarizeExpr(expr.value)}`);
        s = expr.next;
      }
    } else if (id === 7) {
      const cnt = stepVarU32(bytes, s, payloadEnd);
      if (cnt.ok === false) return cnt;
      s = cnt.next;
      for (let i = 0; i < cnt.value; i++) {
        const ename = stepUtf8Name(bytes, s, payloadEnd);
        if (ename.ok === false) return ename;
        const kind = stepU8(bytes, ename.next, payloadEnd);
        if (kind.ok === false) return kind;
        const kName =
          kind.value === 0 ? "func"
          : kind.value === 1 ? "table"
          : kind.value === 2 ? "memory"
          : kind.value === 3 ? "global"
          : null;
        if (kName === null) return err(bytes, "oracle-bad-export", ename.next, `bad export kind ${String(kind.value)}`);
        const idx = stepVarU32(bytes, kind.next, payloadEnd);
        if (idx.ok === false) return idx;
        exportSummaries.push(`${kName}:${ename.value}=${String(idx.value)}`);
        s = idx.next;
      }
    } else if (id === 8) {
      const fn = stepVarU32(bytes, s, payloadEnd);
      if (fn.ok === false) return fn;
      start = fn.value;
      s = fn.next;
    } else if (id === 9) {
      const cnt = stepVarU32(bytes, s, payloadEnd);
      if (cnt.ok === false) return cnt;
      s = cnt.next;
      for (let i = 0; i < cnt.value; i++) {
        const fl = stepVarU32(bytes, s, payloadEnd);
        if (fl.ok === false) return fl;
        if (fl.value > 7) return err(bytes, "oracle-bad-elem", s, `bad elem flags ${String(fl.value)}`);
        s = fl.next;
        const f = fl.value;
        let head = `f=${String(f)}`;
        if ((f & 1) === 0) {
          let ti = 0;
          if ((f & 2) !== 0) {
            const tStep = stepVarU32(bytes, s, payloadEnd);
            if (tStep.ok === false) return tStep;
            ti = tStep.value;
            s = tStep.next;
          }
          const off = stepExpr(bytes, s, payloadEnd, allowSimd, mem0Is64, allowThreads, allowTailCall);
          if (off.ok === false) return off;
          s = off.next;
          head += `:active:t=${String(ti)}:off=${summarizeExpr(off.value)}`;
        } else {
          head += (f & 2) !== 0 ? ":declarative" : ":passive";
        }
        let rt = "funcref";
        if ((f & 3) !== 0) {
          const b = stepU8(bytes, s, payloadEnd);
          if (b.ok === false) return b;
          if ((f & 4) !== 0) {
            const lbl = refTypeLabel(b.value);
            if (lbl === null) return err(bytes, "oracle-bad-reftype", s, `bad elem reftype at ${String(s)}`);
            rt = lbl;
          } else if (b.value !== 0x00) {
            return err(bytes, "oracle-bad-elem", s, `expected elemkind 0x00 at ${String(s)}`);
          }
          s = b.next;
        }
        head += `:${rt}`;
        const n = stepVarU32(bytes, s, payloadEnd);
        if (n.ok === false) return n;
        s = n.next;
        const items: string[] = [];
        if ((f & 4) !== 0) {
          for (let j = 0; j < n.value; j++) {
            const ex = stepExpr(bytes, s, payloadEnd, allowSimd, mem0Is64, allowThreads, allowTailCall);
            if (ex.ok === false) return ex;
            items.push(summarizeExpr(ex.value));
            s = ex.next;
          }
        } else {
          for (let j = 0; j < n.value; j++) {
            const fi = stepVarU32(bytes, s, payloadEnd);
            if (fi.ok === false) return fi;
            items.push(String(fi.value));
            s = fi.next;
          }
        }
        elementSummaries.push(`${head}:[${items.join(",")}]`);
      }
    } else if (id === 12) {
      const dc = stepVarU32(bytes, s, payloadEnd);
      if (dc.ok === false) return dc;
      dataCount = dc.value;
      s = dc.next;
    } else if (id === 10) {
      const cnt = stepVarU32(bytes, s, payloadEnd);
      if (cnt.ok === false) return cnt;
      s = cnt.next;
      for (let i = 0; i < cnt.value; i++) {
        const bSizeOffset = s;
        const bSize = stepVarU32(bytes, s, payloadEnd);
        if (bSize.ok === false) return bSize;
        const bSizeLen = bSize.next - bSizeOffset;
        const bodyStart = bSize.next;
        const bodyEnd = bodyStart + bSize.value;
        if (bodyEnd > payloadEnd) {
          return err(bytes, "oracle-truncated", bSizeOffset, `code body ${String(i)} overflows`, payloadEnd - bSizeOffset);
        }
        const locCnt = stepVarU32(bytes, bodyStart, bodyEnd);
        if (locCnt.ok === false) return locCnt;
        let bCur = locCnt.next;
        let totalLoc = 0;
        const locParts: string[] = [];
        for (let j = 0; j < locCnt.value; j++) {
          const n = stepVarU32(bytes, bCur, bodyEnd);
          if (n.ok === false) return n;
          totalLoc += n.value;
          if (totalLoc > 0xffffffff) return err(bytes, "oracle-locals-overflow", bCur, `locals overflow in func ${String(i)}`);
          const vtB = stepU8(bytes, n.next, bodyEnd);
          if (vtB.ok === false) return vtB;
          const vt = valTypeLabel(vtB.value);
          if (vt === null) return err(bytes, "oracle-bad-valtype", n.next, `bad local valtype at ${String(n.next)}`);
          if (n.value > 0) {
            locParts.push(`${String(n.value)}x${vt}`);
          }
          bCur = vtB.next;
        }
        const insnsStart = bCur;
        const expr = stepExpr(bytes, insnsStart, bodyEnd, allowSimd, mem0Is64, allowThreads, allowTailCall, allowRelaxedSimd, allowWideArithmetic, memoryIs64);
        if (expr.ok === false) return expr;
        if (expr.next !== bodyEnd) {
          return err(bytes, "oracle-trailing", expr.next, `trailing bytes in func ${String(i)}`);
        }
        codes.push({
          funcIndex: i,
          sizeOffset: bSizeOffset,
          sizeLength: bSizeLen,
          bodySize: bSize.value,
          bodyOffset: bodyStart,
          localsSummary: locParts.join(","),
          instructionsOffset: insnsStart,
          insns: expr.value,
        });
        s = bodyEnd;
      }
    } else if (id === 11) {
      const cnt = stepVarU32(bytes, s, payloadEnd);
      if (cnt.ok === false) return cnt;
      s = cnt.next;
      for (let i = 0; i < cnt.value; i++) {
        const fl = stepVarU32(bytes, s, payloadEnd);
        if (fl.ok === false) return fl;
        if (fl.value > 2) return err(bytes, "oracle-bad-data", s, `bad data flags ${String(fl.value)}`);
        s = fl.next;
        let head = `f=${String(fl.value)}`;
        if (fl.value === 1) {
          head += ":passive";
        } else {
          let mi = 0;
          if (fl.value === 2) {
            const mStep = stepVarU32(bytes, s, payloadEnd);
            if (mStep.ok === false) return mStep;
            mi = mStep.value;
            s = mStep.next;
          }
          const off = stepExpr(bytes, s, payloadEnd, allowSimd, mem0Is64, allowThreads, allowTailCall);
          if (off.ok === false) return off;
          s = off.next;
          head += `:active:m=${String(mi)}:off=${summarizeExpr(off.value)}`;
        }
        const len = stepVarU32(bytes, s, payloadEnd);
        if (len.ok === false) return len;
        if (len.next + len.value > payloadEnd) {
          return err(bytes, "oracle-truncated", s, `data segment ${String(i)} overflows`, payloadEnd - s);
        }
        dataSummaries.push(`${head}@${String(len.next)}:${String(len.value)}`);
        s = len.next + len.value;
      }
    }

    if (s !== payloadEnd) {
      return err(bytes, "oracle-section-trailing", s, `trailing bytes in section ${name}`);
    }
    sections.push({
      id,
      name,
      offset: secStart,
      sizeOffset,
      sizeLength,
      payloadOffset,
      payloadSize,
    });
    pos = payloadEnd;
  }

  if (functionTypeIndices.length !== codes.length) {
    return err(bytes, "oracle-func-code-mismatch", 0, "function and code counts differ", 8);
  }
  if (dataCount !== null && dataCount !== dataSummaries.length) {
    return err(bytes, "oracle-datacount-mismatch", 0, "data_count and data section counts differ", 8);
  }

  return {
    ok: true,
    module: {
      version: 1,
      byteLength: bytes.length,
      sections,
      customSummaries,
      typeSummaries,
      importSummaries,
      functionTypeIndices,
      tableSummaries,
      memorySummaries,
      globalSummaries,
      exportSummaries,
      start,
      elementSummaries,
      dataCount,
      codes,
      dataSummaries,
    },
  };
}

