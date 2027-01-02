/**
 * Tests for the two independent pure-TypeScript WebAssembly (`wasm32`) binary decoders
 * (`src/wasm/decode.ts` and `src/wasm/oracle.ts`) and their cross-checker
 * (`src/wasm/cross-check.ts`) across Core and Fixed-Width SIMD.
 */
import assert from "node:assert/strict";
import { test } from "node:test";

import {
  WASM_END_BYTE,
  WASM_MAGIC,
  WASM_ORACLE_NAME,
  WASM_TRAP_BYTE,
  WASM_VERSION,
  compareWasmInsns,
  compareWasmModules,
  crossCheckWasmInstructions,
  crossCheckWasmModule,
  decodeWasmInstructions,
  decodeWasmInstructionsWithOracle,
  decodeWasmModule,
  decodeWasmModuleWithOracle,
  encodePaddedU32Leb,
  formatWasmImmediate,
  type WasmDecodedModule,
  type WasmInsn,
  type WasmOracleInsn,
  type WasmOracleModule,
} from "../src/wasm/index.ts";

function padded(v: number): number[] {
  const enc = encodePaddedU32Leb(v);
  if (enc.ok === false) assert.fail(enc.message);
  return enc.bytes;
}

function uleb(v: number): number[] {
  const out: number[] = [];
  let n = v >>> 0;
  do {
    let b = n & 0x7f;
    n = n >>> 7;
    if (n !== 0) b |= 0x80;
    out.push(b);
  } while (n !== 0);
  return out;
}

function utf8Bytes(s: string): number[] {
  const buf = Buffer.from(s, "utf8");
  const out: number[] = [buf.length];
  for (let i = 0; i < buf.length; i++) out.push(buf[i] as number);
  return out;
}

function section(id: number, payload: readonly number[], usePadded: boolean = true): number[] {
  const sizeBytes = usePadded ? padded(payload.length) : uleb(payload.length);
  return [id, ...sizeBytes, ...payload];
}

function buildMinimalModule(body: readonly number[]): number[] {
  const typeP = [0x01, 0x60, 0x00, 0x00];
  const funcP = [0x01, 0x00];
  const codeP = [0x01, ...padded(body.length), ...body];
  return [
    ...WASM_MAGIC,
    ...WASM_VERSION,
    ...section(1, typeP),
    ...section(3, funcP),
    ...section(10, codeP),
  ];
}

const RESERVED_FD_OPCODES = new Set<number>([
  0x9a, 0xa2, 0xa5, 0xa6, 0xaf, 0xb0, 0xb2, 0xb3, 0xb4, 0xbb,
  0xc2, 0xc5, 0xc6, 0xcf, 0xd0, 0xd2, 0xd3, 0xd4, 0xe2, 0xee,
]);

function sampleFdBytes(op: number): number[] {
  const prefix = [0xfd, ...uleb(op)];
  if ((op >= 0x00 && op <= 0x0b) || op === 0x5c || op === 0x5d) {
    return [...prefix, 0x02, 0x10]; // align=2, offset=16
  }
  if (op === 0x0c) {
    return [...prefix, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15];
  }
  if (op === 0x0d) {
    return [...prefix, 0, 1, 2, 3, 4, 5, 6, 7, 16, 17, 18, 19, 20, 21, 22, 31];
  }
  if (op >= 0x15 && op <= 0x22) {
    return [...prefix, 0x01]; // valid lane for all widths (max >= 2)
  }
  if (op >= 0x54 && op <= 0x5b) {
    return [...prefix, 0x00, 0x08, 0x01]; // align=0, offset=8, lane=1
  }
  return prefix;
}

test("both decoders accept and agree on every Core, 0xfc, and Fixed-Width SIMD opcode", () => {
  // Core control, parametric, variable, memory, const, numeric, sign-ext, reference, and 0xfc 0..17.
  const coreStream: number[] = [
    0x00, // unreachable
    0x01, // nop
    0x02, 0x40, // block empty
    0x03, 0x7f, // loop i32
    0x04, 0x00, // if typeidx=0
    0x0c, 0x01, // br 1
    0x05, // else
    0x0d, 0x00, // br_if 0
    0x0e, 0x02, 0x00, 0x01, 0x02, // br_table [0,1] default=2
    0x0b, // end if
    0x0b, // end loop
    0x0b, // end block
    0x0f, // return
    0x10, 0x03, // call 3
    0x11, 0x02, 0x01, // call_indirect type=2 table=1
    0x1a, // drop
    0x1b, // select
    0x1c, 0x01, 0x7e, // select (result i64)
    0x20, 0x00, // local.get 0
    0x21, 0x01, // local.set 1
    0x22, 0x02, // local.tee 2
    0x23, 0x00, // global.get 0
    0x24, 0x01, // global.set 1
    0x25, 0x00, // table.get 0
    0x26, 0x01, // table.set 1
    0x3f, 0x00, // memory.size 0
    0x40, 0x00, // memory.grow 0
    0x41, 0x2a, // i32.const 42
    0x41, 0x7f, // i32.const -1
    0x42, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x7f, // i64.const -2^63
    0x43, 0x00, 0x00, 0x80, 0xbf, // f32.const -1.0
    0x44, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xf8, 0x7f, // f64.const canonical NaN
    0xd0, 0x70, // ref.null funcref
    0xd0, 0x6f, // ref.null externref
    0xd1, // ref.is_null
    0xd2, 0x04, // ref.func 4
  ];
  // All 23 memory load/store opcodes 0x28..0x3e.
  for (let op = 0x28; op <= 0x3e; op++) {
    coreStream.push(op, 0x02, 0x04);
  }
  // All 128 numeric & sign-extension opcodes 0x45..0xc4.
  for (let op = 0x45; op <= 0xc4; op++) {
    coreStream.push(op);
  }
  // All 18 0xfc opcodes (0..17).
  for (let sub = 0; sub <= 7; sub++) coreStream.push(0xfc, sub);
  coreStream.push(0xfc, 8, 0x01, 0x00); // memory.init data=1 mem=0
  coreStream.push(0xfc, 9, 0x01); // data.drop 1
  coreStream.push(0xfc, 10, 0x00, 0x00); // memory.copy
  coreStream.push(0xfc, 11, 0x00); // memory.fill
  coreStream.push(0xfc, 12, 0x02, 0x00); // table.init elem=2 table=0
  coreStream.push(0xfc, 13, 0x02); // elem.drop 2
  coreStream.push(0xfc, 14, 0x01, 0x00); // table.copy dst=1 src=0
  coreStream.push(0xfc, 15, 0x00); // table.grow 0
  coreStream.push(0xfc, 16, 0x00); // table.size 0
  coreStream.push(0xfc, 17, 0x00); // table.fill 0

  const primaryCore = decodeWasmInstructions(coreStream, { simd: false });
  if (primaryCore.ok === false) assert.fail(primaryCore.message);
  const checkCore = crossCheckWasmInstructions(coreStream, primaryCore.insns, { simd: false });
  if (checkCore.ok === false) assert.fail(checkCore.message);
  assert.equal(checkCore.oracle, WASM_ORACLE_NAME);
  assert.equal(checkCore.checkedInstructions, primaryCore.insns.length);
  assert.equal(primaryCore.insns.length > 200, true);

  // Every valid 0xfd SIMD opcode 0..255 must be accepted and agreed upon; every reserved hole refused by both.
  let validSimdCount = 0;
  let reservedSimdCount = 0;
  for (let op = 0; op <= 255; op++) {
    const sample = sampleFdBytes(op);
    if (RESERVED_FD_OPCODES.has(op)) {
      reservedSimdCount += 1;
      const p = decodeWasmInstructions(sample);
      const o = decodeWasmInstructionsWithOracle(sample);
      assert.equal(p.ok, false, `primary should refuse reserved 0xfd 0x${op.toString(16)}`);
      assert.equal(o.ok, false, `oracle should refuse reserved 0xfd 0x${op.toString(16)}`);
      const c = crossCheckWasmInstructions(sample);
      assert.equal(c.ok, false);
      if (c.ok === false) assert.equal(c.disagreements.length, 0);
    } else {
      validSimdCount += 1;
      const p = decodeWasmInstructions(sample);
      if (p.ok === false) assert.fail(`primary refused valid 0xfd 0x${op.toString(16)}: ${p.message}`);
      assert.equal(p.insns.length, 1);
      assert.equal(p.insns[0]?.simd, true);
      const c = crossCheckWasmInstructions(sample, p.insns);
      if (c.ok === false) assert.fail(`cross-check failed on 0xfd 0x${op.toString(16)}: ${c.message}`);

      // Both refuse 0xfd when simd: false.
      const pNoSimd = decodeWasmInstructions(sample, { simd: false });
      const oNoSimd = decodeWasmInstructionsWithOracle(sample, { simd: false });
      assert.equal(pNoSimd.ok, false);
      assert.equal(oNoSimd.ok, false);
    }
  }
  assert.equal(validSimdCount, 236);
  assert.equal(reservedSimdCount, 20);
});

test("s32, s64, f32, and f64 immediates decode bit-exactly across edge cases", () => {
  const cases: { bytes: number[]; mnemonic: string; expectedOperand: string }[] = [
    { bytes: [0x41, 0x00], mnemonic: "i32.const", expectedOperand: "0" },
    { bytes: [0x41, 0x7f], mnemonic: "i32.const", expectedOperand: "-1" },
    { bytes: [0x41, 0xff, 0xff, 0xff, 0xff, 0x07], mnemonic: "i32.const", expectedOperand: "2147483647" },
    { bytes: [0x41, 0x80, 0x80, 0x80, 0x80, 0x78], mnemonic: "i32.const", expectedOperand: "-2147483648" },
    { bytes: [0x41, 0x80, 0x80, 0x80, 0x80, 0x00], mnemonic: "i32.const", expectedOperand: "0" },
    { bytes: [0x42, 0x00], mnemonic: "i64.const", expectedOperand: "0x0000000000000000" },
    { bytes: [0x42, 0x7f], mnemonic: "i64.const", expectedOperand: "0xffffffffffffffff" },
    { bytes: [0x42, 0x80, 0x7f], mnemonic: "i64.const", expectedOperand: "0xffffffffffffff80" },
    { bytes: [0x42, 0x80, 0x80, 0x80, 0x80, 0x10], mnemonic: "i64.const", expectedOperand: "0x0000000100000000" },
    { bytes: [0x42, 0x80, 0x80, 0x80, 0x80, 0x70], mnemonic: "i64.const", expectedOperand: "0xffffffff00000000" },
    {
      bytes: [0x42, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x00],
      mnemonic: "i64.const",
      expectedOperand: "0x7fffffffffffffff",
    },
    {
      bytes: [0x42, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x7f],
      mnemonic: "i64.const",
      expectedOperand: "0x8000000000000000",
    },
    { bytes: [0x43, 0x00, 0x00, 0x00, 0x80], mnemonic: "f32.const", expectedOperand: "f32:0x80000000" },
    { bytes: [0x43, 0x01, 0x00, 0xc0, 0x7f], mnemonic: "f32.const", expectedOperand: "f32:0x7fc00001" },
    {
      bytes: [0x44, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x80],
      mnemonic: "f64.const",
      expectedOperand: "f64:0x8000000000000000",
    },
    {
      bytes: [0x44, 0xef, 0xbe, 0xad, 0xde, 0x00, 0x00, 0xf8, 0x7f],
      mnemonic: "f64.const",
      expectedOperand: "f64:0x7ff80000deadbeef",
    },
  ];
  for (const tc of cases) {
    const p = decodeWasmInstructions(tc.bytes);
    if (p.ok === false) assert.fail(p.message);
    assert.equal(p.insns.length, 1);
    const insn = p.insns[0] as WasmInsn;
    assert.equal(insn.mnemonic, tc.mnemonic);
    assert.equal(formatWasmImmediate(insn.imm), tc.expectedOperand);
    const c = crossCheckWasmInstructions(tc.bytes, p.insns);
    if (c.ok === false) assert.fail(c.message);
  }
});

test("both decoders decode and agree on a complete .wasm module with all 13 sections and padded slots", () => {
  // Build a valid module exercising custom, type, import, function, table, memory,
  // global, export, start, element (active + passive), data_count, code (padded LEB128 + 0x00 slack), and data.
  const customP = [...utf8Bytes("producers"), 0x00];
  const typeP = [
    0x02,
    0x60, 0x00, 0x00, // type 0: () -> ()
    0x60, 0x02, 0x7f, 0x7f, 0x01, 0x7f, // type 1: (i32, i32) -> i32
  ];
  const importP = [
    0x01,
    ...utf8Bytes("env"), ...utf8Bytes("cb"), 0x00, 0x00, // func import, type 0
  ];
  const funcP = [0x01, 0x01]; // defined func 0 (funcidx 1): type 1
  const tableP = [0x01, 0x70, 0x01, 0x01, 0x04]; // funcref 1..4
  const memP = [0x01, 0x01, 0x01, 0x10]; // memory 1..16
  const globalP = [
    0x01,
    0x7f, 0x01, // mut i32
    0x41, 0x07, 0x0b, // i32.const 7; end
  ];
  const exportP = [
    0x02,
    ...utf8Bytes("memory"), 0x02, 0x00,
    ...utf8Bytes("add"), 0x00, 0x01,
  ];
  const startP = [0x00]; // start func 0 (the import)
  const elemP = [
    0x02,
    0x00, 0x41, 0x00, 0x0b, 0x01, 0x01, // active table 0, offset 0, [func 1]
    0x01, 0x00, 0x01, 0x00, // passive funcref [func 0]
  ];
  const dataCountP = [0x02];

  // Fixed-size 64-byte slot with padded 5-byte LEB128 size, 1 local decl, SIMD + scalar, 0x00 slack, closing 0x0b.
  const capacity = 64;
  const used = [
    0x01, 0x01, 0x7f, // 1 local of i32
    0x20, 0x00, // local.get 0
    0x20, 0x01, // local.get 1
    0x6a, // i32.add
    0x22, 0x02, // local.tee 2
    0x0f, // return
  ];
  const body = new Array<number>(capacity).fill(WASM_TRAP_BYTE);
  for (let i = 0; i < used.length; i++) body[i] = used[i] as number;
  body[capacity - 1] = WASM_END_BYTE;
  const codeP = [0x01, ...padded(capacity), ...body];

  const dataP = [
    0x02,
    0x00, 0x41, 0x00, 0x0b, 0x02, 0x68, 0x69, // active mem 0 offset 0 "hi"
    0x01, 0x02, 0x34, 0x32, // passive "42"
  ];

  const modBytes = [
    ...WASM_MAGIC,
    ...WASM_VERSION,
    ...section(0, customP),
    ...section(1, typeP),
    ...section(2, importP),
    ...section(3, funcP),
    ...section(4, tableP),
    ...section(5, memP),
    ...section(6, globalP),
    ...section(7, exportP),
    ...section(8, startP),
    ...section(9, elemP),
    ...section(12, dataCountP),
    ...section(10, codeP),
    ...section(11, dataP),
  ];

  const wasmApi = (globalThis as unknown as { WebAssembly: { validate(bytes: Uint8Array): boolean } }).WebAssembly;
  assert.equal(wasmApi.validate(Uint8Array.from(modBytes)), true);

  const primary = decodeWasmModule(modBytes);
  if (primary.ok === false) assert.fail(primary.message);
  assert.equal(primary.module.sections.length, 13);
  assert.equal(primary.module.customSections[0]?.name, "producers");
  assert.equal(primary.module.types.length, 2);
  assert.equal(primary.module.imports.length, 1);
  assert.equal(primary.module.functions.length, 1);
  assert.equal(primary.module.tables.length, 1);
  assert.equal(primary.module.memories.length, 1);
  assert.equal(primary.module.globals.length, 1);
  assert.equal(primary.module.exports.length, 2);
  assert.equal(primary.module.start, 0);
  assert.equal(primary.module.elements.length, 2);
  assert.equal(primary.module.dataCount, 2);
  assert.equal(primary.module.codes.length, 1);
  assert.equal(primary.module.codes[0]?.isPaddedSize, true);
  assert.equal(primary.module.codes[0]?.bodySize, capacity);
  assert.equal(primary.module.data.length, 2);

  const checked = crossCheckWasmModule(modBytes, primary.module);
  if (checked.ok === false) assert.fail(checked.message);
  assert.equal(checked.checkedSections, 13);
  assert.equal(checked.checkedFunctions, 1);
  assert.equal(checked.checkedInstructions > 50, true);
});

test("both decoders fail closed on every malformed instruction and module fixture", () => {
  const badInsnCases: { name: string; bytes: number[]; requireEnd?: boolean }[] = [
    { name: "unknown core opcode 0x06", bytes: [0x06] },
    { name: "unknown core opcode 0xc5", bytes: [0xc5] },
    { name: "unknown core opcode 0xfe", bytes: [0xfe, 0x00] },
    { name: "unknown core opcode 0xff", bytes: [0xff] },
    { name: "unknown 0xfc sub-opcode 18", bytes: [0xfc, 18, 0x00] },
    { name: "unknown 0xfd sub-opcode 256", bytes: [0xfd, 0x80, 0x02] },
    { name: "truncated u32 LEB128", bytes: [0x20, 0x80] },
    { name: "overflowing u32 LEB128 5th byte", bytes: [0x20, 0x80, 0x80, 0x80, 0x80, 0x10] },
    { name: "overflowing s32 LEB128 positive", bytes: [0x41, 0x80, 0x80, 0x80, 0x80, 0x08] },
    { name: "overflowing s32 LEB128 negative", bytes: [0x41, 0x80, 0x80, 0x80, 0x80, 0x70] },
    { name: "overflowing s64 LEB128 10th byte 0x01", bytes: [0x42, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x01] },
    { name: "overflowing s64 LEB128 11 bytes", bytes: [0x42, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x00] },
    { name: "truncated f32.const", bytes: [0x43, 0x00, 0x00] },
    { name: "truncated f64.const", bytes: [0x44, 0x00, 0x00, 0x00, 0x00] },
    { name: "negative s33 blocktype", bytes: [0x02, 0x7a] },
    { name: "truncated multi-memory memarg missing offset", bytes: [0x28, 0x40, 0x00] },
    { name: "invalid memarg align >= 128", bytes: [0x28, 0x80, 0x01, 0x00, 0x00] },
    { name: "truncated memory.size memidx LEB128", bytes: [0x3f, 0x80] },
    { name: "truncated memory.grow memidx LEB128", bytes: [0x40, 0x80] },
    { name: "truncated memory.copy missing src memidx", bytes: [0xfc, 0x0a, 0x01] },
    { name: "truncated memory.fill memidx LEB128", bytes: [0xfc, 0x0b, 0x80] },
    { name: "bad ref.null reftype", bytes: [0xd0, 0x7f] },
    { name: "i8x16.shuffle lane >= 32", bytes: [0xfd, 0x0d, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 32] },
    { name: "i8x16.extract_lane_s lane >= 16", bytes: [0xfd, 0x15, 16] },
    { name: "i16x8.extract_lane_s lane >= 8", bytes: [0xfd, 0x18, 8] },
    { name: "i32x4.extract_lane lane >= 4", bytes: [0xfd, 0x1b, 4] },
    { name: "i64x2.extract_lane lane >= 2", bytes: [0xfd, 0x1d, 2] },
    { name: "v128.load32_lane lane >= 4", bytes: [0xfd, 0x56, 0x02, 0x00, 4] },
    { name: "truncated v128.const", bytes: [0xfd, 0x0c, 0, 1, 2] },
    { name: "unmatched else in expr", bytes: [0x05, 0x0b], requireEnd: true },
    { name: "double else in if", bytes: [0x04, 0x40, 0x05, 0x05, 0x0b, 0x0b], requireEnd: true },
    { name: "missing closing end", bytes: [0x01, 0x01], requireEnd: true },
    { name: "trailing byte after end", bytes: [0x01, 0x0b, 0x01], requireEnd: true },
  ];

  for (const tc of badInsnCases) {
    const opts = { requireEnd: tc.requireEnd ?? false };
    const p = decodeWasmInstructions(tc.bytes, opts);
    const o = decodeWasmInstructionsWithOracle(tc.bytes, opts);
    assert.equal(p.ok, false, `primary should refuse: ${tc.name}`);
    assert.equal(o.ok, false, `oracle should refuse: ${tc.name}`);
    const c = crossCheckWasmInstructions(tc.bytes, undefined, opts);
    assert.equal(c.ok, false, `cross-check should refuse: ${tc.name}`);
    if (c.ok === false) assert.equal(c.disagreements.length, 0, `disagreement on refusal: ${tc.name}`);
  }

  const badModules: { name: string; bytes: number[] }[] = [
    { name: "truncated header", bytes: [0x00, 0x61, 0x73] },
    { name: "bad magic", bytes: [0x7f, 0x45, 0x4c, 0x46, 0x01, 0x00, 0x00, 0x00] },
    { name: "bad version", bytes: [0x00, 0x61, 0x73, 0x6d, 0x02, 0x00, 0x00, 0x00] },
    { name: "unknown section id 13", bytes: [...WASM_MAGIC, ...WASM_VERSION, 13, 0x00] },
    {
      name: "out-of-order sections (code before function)",
      bytes: [...WASM_MAGIC, ...WASM_VERSION, ...section(10, [0x00]), ...section(3, [0x00])],
    },
    {
      name: "data_count after code",
      bytes: [...WASM_MAGIC, ...WASM_VERSION, ...section(10, [0x00]), ...section(12, [0x00])],
    },
    {
      name: "duplicate type section",
      bytes: [...WASM_MAGIC, ...WASM_VERSION, ...section(1, [0x00]), ...section(1, [0x00])],
    },
    {
      name: "section length overflows module",
      bytes: [...WASM_MAGIC, ...WASM_VERSION, 0x01, 0x10, 0x00],
    },
    {
      name: "trailing byte inside type section",
      bytes: [...WASM_MAGIC, ...WASM_VERSION, ...section(1, [0x00, 0x99])],
    },
    {
      name: "function/code count mismatch",
      bytes: [...WASM_MAGIC, ...WASM_VERSION, ...section(1, [0x01, 0x60, 0x00, 0x00]), ...section(3, [0x01, 0x00])],
    },
    {
      name: "data_count/data mismatch",
      bytes: [...WASM_MAGIC, ...WASM_VERSION, ...section(12, [0x01])],
    },
    {
      name: "invalid UTF-8 overlong in export name",
      bytes: [...WASM_MAGIC, ...WASM_VERSION, ...section(7, [0x01, 0x02, 0xc0, 0xaf, 0x00, 0x00])],
    },
    {
      name: "invalid UTF-8 surrogate in custom section name",
      bytes: [...WASM_MAGIC, ...WASM_VERSION, ...section(0, [0x03, 0xed, 0xa0, 0x80])],
    },
    {
      name: "unsupported shared memory limits flag 0x03",
      bytes: [...WASM_MAGIC, ...WASM_VERSION, ...section(5, [0x01, 0x03, 0x01, 0x02])],
    },
    {
      name: "trailing byte inside function body",
      bytes: buildMinimalModule([0x00, 0x0b, 0x01]),
    },
  ];

  for (const tc of badModules) {
    const p = decodeWasmModule(tc.bytes);
    const o = decodeWasmModuleWithOracle(tc.bytes);
    assert.equal(p.ok, false, `primary should refuse module: ${tc.name}`);
    assert.equal(o.ok, false, `oracle should refuse module: ${tc.name}`);
    const c = crossCheckWasmModule(tc.bytes);
    assert.equal(c.ok, false, `cross-check should refuse module: ${tc.name}`);
    if (c.ok === false) assert.equal(c.disagreements.length, 0, `disagreement on module refusal: ${tc.name}`);
  }
});

test("cross-check reports disagreements in every instruction and module field", () => {
  const insnBytes = [0x41, 0x2a, 0x0f];
  const primary = decodeWasmInstructions(insnBytes);
  const oracle = decodeWasmInstructionsWithOracle(insnBytes);
  if (primary.ok === false || oracle.ok === false) assert.fail("expected valid insns");

  assert.equal(compareWasmInsns(primary.insns, oracle.insns).length, 0);

  // Count mismatch.
  assert.equal(compareWasmInsns(primary.insns, oracle.insns.slice(0, 1))[0]?.field, "count");

  // Offset mismatch.
  const badOffset: WasmOracleInsn[] = [
    { ...(oracle.insns[0] as WasmOracleInsn), offset: 1 },
    oracle.insns[1] as WasmOracleInsn,
  ];
  assert.equal(compareWasmInsns(primary.insns, badOffset)[0]?.field, "offset");

  // Length mismatch.
  const badLen: WasmOracleInsn[] = [
    { ...(oracle.insns[0] as WasmOracleInsn), length: 3 },
    oracle.insns[1] as WasmOracleInsn,
  ];
  assert.equal(compareWasmInsns(primary.insns, badLen)[0]?.field, "length");

  // Mnemonic mismatch.
  const badMnemonic: WasmOracleInsn[] = [
    { ...(oracle.insns[0] as WasmOracleInsn), mnemonic: "i64.const" },
    oracle.insns[1] as WasmOracleInsn,
  ];
  assert.equal(compareWasmInsns(primary.insns, badMnemonic)[0]?.field, "mnemonic");

  // Operands mismatch.
  const badOps: WasmOracleInsn[] = [
    { ...(oracle.insns[0] as WasmOracleInsn), operands: "99" },
    oracle.insns[1] as WasmOracleInsn,
  ];
  assert.equal(compareWasmInsns(primary.insns, badOps)[0]?.field, "operands");

  // Module-level field mismatches.
  const modBytes = buildMinimalModule([0x00, 0x01, 0x0b]);
  const pm = decodeWasmModule(modBytes);
  const om = decodeWasmModuleWithOracle(modBytes);
  if (pm.ok === false || om.ok === false) assert.fail("expected valid module");
  const baseMod: WasmDecodedModule = pm.module;
  const baseOracle: WasmOracleModule = om.module;

  assert.equal(compareWasmModules(baseMod, baseOracle).length, 0);
  assert.equal(compareWasmModules(baseMod, { ...baseOracle, typeSummaries: [] })[0]?.field, "type");
  assert.equal(compareWasmModules(baseMod, { ...baseOracle, exportSummaries: ["func:x=0"] })[0]?.field, "export");
  assert.equal(compareWasmModules(baseMod, { ...baseOracle, start: 0 })[0]?.field, "start");
  assert.equal(compareWasmModules(baseMod, { ...baseOracle, dataCount: 1 })[0]?.field, "data_count");
  assert.equal(
    compareWasmModules(baseMod, {
      ...baseOracle,
      codes: [{ ...(baseOracle.codes[0] as WasmOracleModule["codes"][number]), localsSummary: "1xi32" }],
    })[0]?.field,
    "locals",
  );
});

test("seeded fuzzing across 5,000 random and structured byte sequences finds zero decoder disagreements", () => {
  let state = 0x5eed1234;
  const nextByte = (): number => {
    state = (Math.imul(state, 1664525) + 1013904223) >>> 0;
    return (state >>> 24) & 0xff;
  };

  let accepted = 0;
  let refused = 0;
  for (let i = 0; i < 5000; i++) {
    const len = 1 + (nextByte() % 12);
    const bytes: number[] = [];
    // Bias half the cases toward 0xfc / 0xfd prefixes and core opcodes.
    if ((i & 1) === 0) {
      const pick = nextByte() % 4;
      if (pick === 0) {
        bytes.push(0xfd, nextByte());
      } else if (pick === 1) {
        bytes.push(0xfc, nextByte() % 24);
      } else {
        bytes.push(nextByte());
      }
      while (bytes.length < len) bytes.push(nextByte());
    } else {
      for (let j = 0; j < len; j++) bytes.push(nextByte());
    }

    const checked = crossCheckWasmInstructions(bytes);
    if (checked.ok) {
      accepted += 1;
    } else {
      assert.equal(
        checked.disagreements.length,
        0,
        `case ${String(i)} (${bytes.map((b) => b.toString(16).padStart(2, "0")).join(" ")}): ${checked.message}`,
      );
      refused += 1;
    }
  }
  assert.equal(accepted > 300, true, `expected >300 accepted fuzz cases, got ${String(accepted)}`);
  assert.equal(refused > 300, true, `expected >300 refused fuzz cases, got ${String(refused)}`);
});
