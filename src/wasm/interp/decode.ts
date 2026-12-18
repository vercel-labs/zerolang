/**
 * Minimal internal WebAssembly binary module decoder (wasm32 Core + SIMD).
 *
 * Uses the shared wave-0 WebAssembly structure types from `../types.ts`. Once the
 * parallel wave-1 shared decoder lands, the interpreter can accept its decoded module
 * type or swap this front end cleanly.
 */
import {
  WASM_END_BYTE,
  WASM_MAGIC,
  WASM_VERSION,
  valTypeCode,
  valTypeFromCode,
  type WasmExport,
  type WasmExportKind,
  type WasmFuncType,
  type WasmGlobalType,
  type WasmImport,
  type WasmImportDesc,
  type WasmLimits,
  type WasmMemoryType,
  type WasmRefType,
  type WasmTableType,
  type WasmValType,
} from "../types.ts";

export type ConstInsn = {
  opcode: number;
  subOpcode: number;
  a: number;
  b: number;
  bytes16: Uint8Array | null;
};

export type WasmGlobalDef = {
  type: WasmGlobalType;
  init: ConstInsn[];
};

export type ElemMode = "active" | "passive" | "declarative";

export type WasmElemSegment = {
  mode: ElemMode;
  tableIdx: number;
  elemType: WasmRefType;
  offsetExpr: ConstInsn[] | null;
  funcIndices: Uint32Array | null;
  initExprs: ConstInsn[][] | null;
};

export type DataMode = "active" | "passive";

export type WasmDataSegment = {
  mode: DataMode;
  memIdx: number;
  offsetExpr: ConstInsn[] | null;
  bytes: Uint8Array;
};

export type WasmInsn = {
  /** Module-absolute byte offset of this instruction's first byte. */
  byteOffset: number;
  /** Encoded byte length of this instruction. */
  length: number;
  opcode: number;
  subOpcode: number;
  /** Primary immediate (index, i32, i64 lo, f32 bits, f64 lo, memarg offset). */
  immA: number;
  /** Secondary immediate (i64 hi, f64 hi, memarg align, tableIdx, laneIdx, dstMem/Table). */
  immB: number;
  /** Matching `end` instruction pc for `block`/`loop`/`if`/`else`. */
  endPc: number;
  /** Matching `else` instruction pc for `if` (-1 when none). */
  elsePc: number;
  /** Block/loop/if parameter arity. */
  paramArity: number;
  /** Block/loop/if result arity. */
  resultArity: number;
  /** Target label depths for `br_table` (`[...cases, default]`). */
  brTable: Uint32Array | null;
  /** 16 raw immediate bytes for `v128.const` or `i8x16.shuffle`. */
  bytes16: Uint8Array | null;
};

export type WasmLocalRun = {
  count: number;
  valType: number;
};

export type WasmFuncBody = {
  /** Function-space index (including imported functions). */
  funcIndex: number;
  typeIdx: number;
  /** Module byte offset of the function body's first instruction. */
  codeOffset: number;
  /** Compact declared non-parameter local runs (never eagerly expanded during decode). */
  localRuns: WasmLocalRun[];
  /** Total non-parameter local slots declared by `localRuns`. */
  localCount: number;
  insns: WasmInsn[];
};

export type WasmModule = {
  types: WasmFuncType[];
  imports: WasmImport[];
  importedFuncCount: number;
  importedTableCount: number;
  importedMemCount: number;
  importedGlobalCount: number;
  /** Type indices for locally defined functions (indexed by `funcIndex - importedFuncCount`). */
  funcTypeIndices: number[];
  tables: WasmTableType[];
  memories: WasmMemoryType[];
  globals: WasmGlobalDef[];
  exports: WasmExport[];
  startFunc: number | null;
  elements: WasmElemSegment[];
  dataCount: number | null;
  codes: WasmFuncBody[];
  data: WasmDataSegment[];
};

export type DecodeResult =
  | { ok: true; module: WasmModule }
  | { ok: false; error: string; offset: number };

export const MAX_DECODE_MODULE_BYTES: number = 16 * 1024 * 1024;
export const MAX_FUNC_LOCALS: number = 50_000;
export const MAX_MODULE_LOCALS: number = 262_144;
export const MAX_MODULE_INSNS: number = 1_000_000;
export const MAX_BLOCK_DEPTH: number = 4096;
const MAX_SECTION_ITEMS: number = 1_000_000;

type Reader = {
  bytes: Uint8Array;
  pos: number;
  end: number;
  error: string;
  errorOffset: number;
};

function makeReader(bytes: Uint8Array, start: number, end: number): Reader {
  return { bytes, pos: start, end, error: "", errorOffset: 0 };
}

function fail(r: Reader, msg: string, offset: number = r.pos): void {
  if (r.error === "") {
    r.error = msg;
    r.errorOffset = offset;
  }
}

function readU8(r: Reader): number {
  if (r.pos >= r.end) {
    fail(r, "unexpected end of binary");
    return 0;
  }
  const b = r.bytes[r.pos] as number;
  r.pos += 1;
  return b;
}

function readBytes(r: Reader, len: number): Uint8Array {
  if (len < 0 || r.pos + len > r.end) {
    fail(r, "unexpected end of binary");
    return new Uint8Array(0);
  }
  const out = r.bytes.slice(r.pos, r.pos + len);
  r.pos += len;
  return out;
}

function readU32Leb(r: Reader): number {
  const start = r.pos;
  let result = 0;
  let shift = 0;
  for (let i = 0; i < 5; i++) {
    const b = readU8(r);
    if (r.error !== "") return 0;
    if (i === 4 && (b & 0xf0) !== 0) {
      fail(r, "integer representation too long (u32)", start);
      return 0;
    }
    result = (result | ((b & 0x7f) << shift)) >>> 0;
    if ((b & 0x80) === 0) return result;
    shift += 7;
  }
  fail(r, "integer representation too long (u32)", start);
  return 0;
}

function readS32Leb(r: Reader): number {
  const start = r.pos;
  let result = 0;
  let shift = 0;
  for (let i = 0; i < 5; i++) {
    const b = readU8(r);
    if (r.error !== "") return 0;
    if (i === 4) {
      const sign = b & 0x08;
      const upper = b & 0xf0;
      if ((sign === 0 && upper !== 0) || (sign !== 0 && upper !== 0x70)) {
        fail(r, "integer too large (s32)", start);
        return 0;
      }
    }
    result |= (b & 0x7f) << shift;
    shift += 7;
    if ((b & 0x80) === 0) {
      if (shift < 32 && (b & 0x40) !== 0) {
        result |= (~0 << shift);
      }
      return result | 0;
    }
  }
  fail(r, "integer representation too long (s32)", start);
  return 0;
}

/** Read signed 33-bit LEB128 (for block type indices). */
function readS33Leb(r: Reader): number {
  const start = r.pos;
  let result = 0;
  let mult = 1;
  for (let i = 0; i < 5; i++) {
    const b = readU8(r);
    if (r.error !== "") return 0;
    if (i === 4) {
      const sign = b & 0x10;
      const upper = b & 0xe0;
      if ((sign === 0 && upper !== 0) || (sign !== 0 && upper !== 0x60)) {
        fail(r, "integer too large (s33)", start);
        return 0;
      }
    }
    result += (b & 0x7f) * mult;
    mult *= 128;
    if ((b & 0x80) === 0) {
      if ((b & 0x40) !== 0) {
        result -= mult;
      }
      return result;
    }
  }
  fail(r, "integer representation too long (s33)", start);
  return 0;
}

const LEB64_OUT: Uint32Array = new Uint32Array(2);

/** Read signed 64-bit LEB128 into `LEB64_OUT[0]` (lo) and `LEB64_OUT[1]` (hi). */
function readS64Leb(r: Reader): void {
  const start = r.pos;
  let lo = 0;
  let hi = 0;
  let bitPos = 0;
  for (let i = 0; i < 10; i++) {
    const b = readU8(r);
    if (r.error !== "") return;
    if (i === 9) {
      // Only bit 0 is valid; bits 1..6 must match bit 0 (sign extension) and bit 7 must be 0.
      if (b !== 0x00 && b !== 0x7f) {
        fail(r, "integer too large (s64)", start);
        return;
      }
    }
    const low7 = b & 0x7f;
    if (bitPos < 32) {
      lo = (lo | (low7 << bitPos)) >>> 0;
      if (bitPos + 7 > 32) {
        hi = (hi | (low7 >>> (32 - bitPos))) >>> 0;
      }
    } else {
      hi = (hi | (low7 << (bitPos - 32))) >>> 0;
    }
    bitPos += 7;
    if ((b & 0x80) === 0) {
      if ((b & 0x40) !== 0 && bitPos < 64) {
        if (bitPos < 32) {
          lo = (lo | (~0 << bitPos)) >>> 0;
          hi = 0xffffffff;
        } else {
          hi = (hi | (~0 << (bitPos - 32))) >>> 0;
        }
      }
      LEB64_OUT[0] = lo >>> 0;
      LEB64_OUT[1] = hi >>> 0;
      return;
    }
  }
  fail(r, "integer representation too long (s64)", start);
}

function readU32Fixed(r: Reader): number {
  const b0 = readU8(r);
  const b1 = readU8(r);
  const b2 = readU8(r);
  const b3 = readU8(r);
  return (b0 | (b1 << 8) | (b2 << 16) | (b3 << 24)) >>> 0;
}

function readUtf8Name(r: Reader): string {
  const start = r.pos;
  const len = readU32Leb(r);
  if (r.error !== "") return "";
  if (r.pos + len > r.end) {
    fail(r, "unexpected end of string", start);
    return "";
  }
  let out = "";
  const end = r.pos + len;
  while (r.pos < end) {
    const b0 = r.bytes[r.pos] as number;
    r.pos += 1;
    if (b0 < 0x80) {
      out += String.fromCharCode(b0);
    } else if ((b0 & 0xe0) === 0xc0) {
      if (r.pos >= end) {
        fail(r, "invalid UTF-8 encoding", r.pos);
        return "";
      }
      const b1 = r.bytes[r.pos] as number;
      r.pos += 1;
      if ((b1 & 0xc0) !== 0x80) {
        fail(r, "invalid UTF-8 encoding", r.pos);
        return "";
      }
      const cp = ((b0 & 0x1f) << 6) | (b1 & 0x3f);
      if (cp < 0x80) {
        fail(r, "overlong UTF-8 encoding", r.pos);
        return "";
      }
      out += String.fromCharCode(cp);
    } else if ((b0 & 0xf0) === 0xe0) {
      if (r.pos + 1 >= end) {
        fail(r, "invalid UTF-8 encoding", r.pos);
        return "";
      }
      const b1 = r.bytes[r.pos] as number;
      const b2 = r.bytes[r.pos + 1] as number;
      r.pos += 2;
      if ((b1 & 0xc0) !== 0x80 || (b2 & 0xc0) !== 0x80) {
        fail(r, "invalid UTF-8 encoding", r.pos);
        return "";
      }
      const cp = ((b0 & 0x0f) << 12) | ((b1 & 0x3f) << 6) | (b2 & 0x3f);
      if (cp < 0x800 || (cp >= 0xd800 && cp <= 0xdfff)) {
        fail(r, "invalid UTF-8 code point", r.pos);
        return "";
      }
      out += String.fromCharCode(cp);
    } else if ((b0 & 0xf8) === 0xf0) {
      if (r.pos + 2 >= end) {
        fail(r, "invalid UTF-8 encoding", r.pos);
        return "";
      }
      const b1 = r.bytes[r.pos] as number;
      const b2 = r.bytes[r.pos + 1] as number;
      const b3 = r.bytes[r.pos + 2] as number;
      r.pos += 3;
      if ((b1 & 0xc0) !== 0x80 || (b2 & 0xc0) !== 0x80 || (b3 & 0xc0) !== 0x80) {
        fail(r, "invalid UTF-8 encoding", r.pos);
        return "";
      }
      const cp = ((b0 & 0x07) << 18) | ((b1 & 0x3f) << 12) | ((b2 & 0x3f) << 6) | (b3 & 0x3f);
      if (cp < 0x10000 || cp > 0x10ffff) {
        fail(r, "invalid UTF-8 code point", r.pos);
        return "";
      }
      const u = cp - 0x10000;
      out += String.fromCharCode(0xd800 + (u >>> 10), 0xdc00 + (u & 0x3ff));
    } else {
      fail(r, "invalid UTF-8 leading byte", r.pos - 1);
      return "";
    }
  }
  return out;
}

function isValType(b: number): boolean {
  return valTypeFromCode(b) !== null;
}

function readValType(r: Reader): WasmValType {
  const b = readU8(r);
  if (r.error !== "") return "i32";
  const vt = valTypeFromCode(b);
  if (vt === null) {
    fail(r, `invalid value type 0x${b.toString(16)}`, r.pos - 1);
    return "i32";
  }
  return vt;
}

function readValTypeCode(r: Reader): number {
  return valTypeCode(readValType(r));
}

function readRefType(r: Reader): WasmRefType {
  const b = readU8(r);
  if (r.error !== "") return "funcref";
  if (b === 0x70) return "funcref";
  if (b === 0x6f) return "externref";
  fail(r, `invalid reference type 0x${b.toString(16)}`, r.pos - 1);
  return "funcref";
}

function readRefTypeCode(r: Reader): number {
  return valTypeCode(readRefType(r));
}

function readLimits(r: Reader, maxAllowed: number): WasmLimits {
  const flags = readU8(r);
  if (r.error !== "") return { min: 0, max: null };
  if (flags !== 0 && flags !== 1) {
    fail(r, `invalid limits flags 0x${flags.toString(16)}`, r.pos - 1);
    return { min: 0, max: null };
  }
  const min = readU32Leb(r);
  if (r.error !== "") return { min: 0, max: null };
  if (min > maxAllowed) {
    fail(r, `limits min ${min} exceeds maximum ${maxAllowed}`, r.pos);
    return { min: 0, max: null };
  }
  if (flags === 1) {
    const max = readU32Leb(r);
    if (r.error !== "") return { min: 0, max: null };
    if (max > maxAllowed || max < min) {
      fail(r, `invalid limits range [${min}, ${max}]`, r.pos);
      return { min: 0, max: null };
    }
    return { min, max };
  }
  return { min, max: null };
}

function readTableType(r: Reader): WasmTableType {
  const elemType = readRefType(r);
  const limits = readLimits(r, 0xffffffff);
  return { elemType, limits };
}

function readGlobalType(r: Reader): WasmGlobalType {
  const valType = readValType(r);
  const mut = readU8(r);
  if (r.error !== "") return { valType: "i32", mutable: false };
  if (mut !== 0 && mut !== 1) {
    fail(r, `invalid global mutability byte 0x${mut.toString(16)}`, r.pos - 1);
  }
  return { valType, mutable: mut === 1 };
}

function readConstExpr(r: Reader): ConstInsn[] {
  const expr: ConstInsn[] = [];
  while (r.error === "") {
    const op = readU8(r);
    if (r.error !== "") break;
    if (op === WASM_END_BYTE) break; // end
    if (op === 0x41) {
      const v = readS32Leb(r);
      expr.push({ opcode: op, subOpcode: 0, a: v >>> 0, b: 0, bytes16: null });
    } else if (op === 0x42) {
      readS64Leb(r);
      expr.push({ opcode: op, subOpcode: 0, a: LEB64_OUT[0] as number, b: LEB64_OUT[1] as number, bytes16: null });
    } else if (op === 0x43) {
      const bits = readU32Fixed(r);
      expr.push({ opcode: op, subOpcode: 0, a: bits, b: 0, bytes16: null });
    } else if (op === 0x44) {
      const lo = readU32Fixed(r);
      const hi = readU32Fixed(r);
      expr.push({ opcode: op, subOpcode: 0, a: lo, b: hi, bytes16: null });
    } else if (op === 0xd0) {
      const refType = readRefTypeCode(r);
      expr.push({ opcode: op, subOpcode: 0, a: refType, b: 0, bytes16: null });
    } else if (op === 0xd2 || op === 0x23) {
      const idx = readU32Leb(r);
      expr.push({ opcode: op, subOpcode: 0, a: idx, b: 0, bytes16: null });
    } else if (op === 0xfd) {
      const sub = readU32Leb(r);
      if (sub !== 12) {
        fail(r, `unsupported SIMD opcode ${sub} in constant expression`, r.pos);
        break;
      }
      const b16 = readBytes(r, 16);
      expr.push({ opcode: op, subOpcode: sub, a: 0, b: 0, bytes16: b16 });
    } else if (op === 0x6a || op === 0x6b || op === 0x6c || op === 0x7c || op === 0x7d || op === 0x7e) {
      // Extended const expressions: i32/i64 add, sub, mul.
      expr.push({ opcode: op, subOpcode: 0, a: 0, b: 0, bytes16: null });
    } else {
      fail(r, `unsupported opcode 0x${op.toString(16)} in constant expression`, r.pos - 1);
      break;
    }
  }
  return expr;
}

function isKnownSimdSubOp(sub: number): boolean {
  if (sub <= 153) return true;
  if (sub >= 155 && sub <= 161) return true;
  if (sub === 163 || sub === 164) return true;
  if (sub >= 167 && sub <= 174) return true;
  if (sub === 177) return true;
  if (sub >= 181 && sub <= 186) return true;
  if (sub >= 188 && sub <= 193) return true;
  if (sub === 195 || sub === 196) return true;
  if (sub >= 199 && sub <= 206) return true;
  if (sub === 209) return true;
  if (sub >= 213 && sub <= 225) return true;
  if (sub >= 227 && sub <= 237) return true;
  if (sub >= 239 && sub <= 255) return true;
  return false;
}

function laneCountForSimdLaneOp(sub: number): number {
  if (sub === 21 || sub === 22 || sub === 23 || sub === 84 || sub === 88) return 16;
  if (sub === 24 || sub === 25 || sub === 26 || sub === 85 || sub === 89) return 8;
  if (sub === 27 || sub === 28 || sub === 31 || sub === 32 || sub === 86 || sub === 90) return 4;
  if (sub === 29 || sub === 30 || sub === 33 || sub === 34 || sub === 87 || sub === 91) return 2;
  return 0;
}

function isSimdMemOp(sub: number): boolean {
  return (sub >= 0 && sub <= 11) || (sub >= 84 && sub <= 93);
}

type BlockOpen = {
  kind: "func" | "block" | "loop" | "if";
  openPc: number;
  elsePc: number;
};

function makeInsn(byteOffset: number, opcode: number): WasmInsn {
  return {
    byteOffset,
    length: 0,
    opcode,
    subOpcode: 0,
    immA: 0,
    immB: 0,
    endPc: -1,
    elsePc: -1,
    paramArity: 0,
    resultArity: 0,
    brTable: null,
    bytes16: null,
  };
}

function decodeFuncBody(
  r: Reader,
  funcIndex: number,
  typeIdx: number,
  types: WasmFuncType[],
  dataCount: number | null,
  budget: { remainingLocals: number; remainingInsns: number },
): WasmFuncBody {
  const bodySize = readU32Leb(r);
  const bodyStart = r.pos;
  const bodyEnd = bodyStart + bodySize;
  if (r.error !== "" || bodyEnd > r.end) {
    fail(r, "function body extends past code section", bodyStart);
    return { funcIndex, typeIdx, codeOffset: bodyStart, localRuns: [], localCount: 0, insns: [] };
  }
  const br = makeReader(r.bytes, bodyStart, bodyEnd);
  r.pos = bodyEnd;

  const fnType = types[typeIdx];
  if (fnType === undefined) {
    fail(r, `invalid function type index ${typeIdx}`, bodyStart);
    return { funcIndex, typeIdx, codeOffset: bodyStart, localRuns: [], localCount: 0, insns: [] };
  }
  const paramCount = fnType.params.length;

  // Decode compact local runs with per-function and module-wide aggregate budgets checked
  // before storing anything (never expanded eagerly during decode).
  const localDeclCount = readU32Leb(br);
  if (br.error === "" && localDeclCount > br.end - br.pos) {
    fail(br, "local declaration count exceeds function body size", br.pos);
  }
  const localRuns: WasmLocalRun[] = [];
  let localCount = 0;
  for (let i = 0; i < localDeclCount && br.error === ""; i++) {
    const count = readU32Leb(br);
    const valType = readValTypeCode(br);
    if (br.error !== "") break;
    if (count > MAX_FUNC_LOCALS || paramCount + localCount + count > MAX_FUNC_LOCALS) {
      fail(br, "too many locals in function", br.pos);
      break;
    }
    if (count > budget.remainingLocals) {
      fail(br, "module aggregate locals budget exceeded", br.pos);
      break;
    }
    budget.remainingLocals -= count;
    localCount += count;
    if (count > 0) {
      localRuns.push({ count, valType });
    }
  }

  const codeOffset = br.pos;
  const insns: WasmInsn[] = [];
  const blockStack: BlockOpen[] = [{ kind: "func", openPc: -1, elsePc: -1 }];

  while (br.error === "" && blockStack.length > 0) {
    if (br.pos >= br.end) {
      fail(br, "unexpected end of function body before matching end", br.pos);
      break;
    }
    const insnOffset = br.pos;
    const op = readU8(br);
    const insn = makeInsn(insnOffset, op);
    const pc = insns.length;

    if (op === 0x00 || op === 0x01 || op === 0x0f || op === 0x1a || op === 0x1b) {
      // unreachable, nop, return, drop, select (untyped)
    } else if (op === 0x02 || op === 0x03 || op === 0x04) {
      // block, loop, if: record exact block type in immA (-1 empty, -valType single, >=0 typeIdx).
      const btByte = br.pos < br.end ? (br.bytes[br.pos] as number) : 0;
      if (btByte === 0x40) {
        br.pos += 1;
        insn.immA = -1;
        insn.paramArity = 0;
        insn.resultArity = 0;
      } else if (isValType(btByte)) {
        br.pos += 1;
        insn.immA = -btByte;
        insn.paramArity = 0;
        insn.resultArity = 1;
      } else {
        const btIdx = readS33Leb(br);
        if (btIdx < 0 || btIdx >= types.length) {
          fail(br, `invalid block type index ${btIdx}`, insnOffset);
          break;
        }
        const bt = types[btIdx] as WasmFuncType;
        insn.immA = btIdx;
        insn.paramArity = bt.params.length;
        insn.resultArity = bt.results.length;
      }
      if (blockStack.length >= MAX_BLOCK_DEPTH) {
        fail(br, "control block nesting depth limit exceeded", insnOffset);
        break;
      }
      blockStack.push({
        kind: op === 0x02 ? "block" : op === 0x03 ? "loop" : "if",
        openPc: pc,
        elsePc: -1,
      });
    } else if (op === 0x05) {
      // else
      const top = blockStack[blockStack.length - 1];
      if (top === undefined || top.kind !== "if" || top.elsePc !== -1) {
        fail(br, "unexpected else instruction", insnOffset);
        break;
      }
      top.elsePc = pc;
      (insns[top.openPc] as WasmInsn).elsePc = pc;
    } else if (op === 0x0b) {
      // end
      const top = blockStack.pop();
      if (top === undefined) {
        fail(br, "unexpected end instruction", insnOffset);
        break;
      }
      if (top.kind !== "func") {
        (insns[top.openPc] as WasmInsn).endPc = pc;
        if (top.elsePc !== -1) {
          (insns[top.elsePc] as WasmInsn).endPc = pc;
        }
      }
    } else if (op === 0x0c || op === 0x0d) {
      // br, br_if
      const depth = readU32Leb(br);
      if (br.error === "" && depth >= blockStack.length) {
        fail(br, `branch label depth ${depth} out of range (max ${blockStack.length - 1})`, insnOffset);
        break;
      }
      insn.immA = depth;
    } else if (op === 0x0e) {
      // br_table
      const count = readU32Leb(br);
      if (count > MAX_SECTION_ITEMS || count > br.end - br.pos) {
        fail(br, "br_table too large", insnOffset);
        break;
      }
      const tbl = new Uint32Array(count + 1);
      for (let i = 0; i <= count && br.error === ""; i++) {
        const depth = readU32Leb(br);
        if (br.error === "" && depth >= blockStack.length) {
          fail(br, `br_table label depth ${depth} out of range (max ${blockStack.length - 1})`, insnOffset);
          break;
        }
        tbl[i] = depth;
      }
      insn.brTable = tbl;
    } else if (op === 0x10) {
      // call
      insn.immA = readU32Leb(br);
    } else if (op === 0x11) {
      // call_indirect
      insn.immA = readU32Leb(br); // typeIdx
      insn.immB = readU32Leb(br); // tableIdx
    } else if (op === 0x1c) {
      // select t*
      const n = readU32Leb(br);
      if (n !== 1) {
        fail(br, `invalid select arity ${n}`, insnOffset);
        break;
      }
      insn.immA = readValTypeCode(br);
    } else if (op >= 0x20 && op <= 0x26) {
      // local.get/set/tee, global.get/set, table.get/set
      insn.immA = readU32Leb(br);
    } else if (op >= 0x28 && op <= 0x3e) {
      // scalar memory load / store
      insn.immB = readU32Leb(br); // align
      insn.immA = readU32Leb(br); // offset
    } else if (op === 0x3f || op === 0x40) {
      // memory.size, memory.grow
      const memIdx = readU8(br);
      if (memIdx !== 0) {
        fail(br, `invalid memory index ${memIdx} (expected 0)`, br.pos - 1);
        break;
      }
      insn.immA = memIdx;
    } else if (op === 0x41) {
      // i32.const
      insn.immA = readS32Leb(br) >>> 0;
    } else if (op === 0x42) {
      // i64.const
      readS64Leb(br);
      insn.immA = LEB64_OUT[0] as number;
      insn.immB = LEB64_OUT[1] as number;
    } else if (op === 0x43) {
      // f32.const
      insn.immA = readU32Fixed(br);
    } else if (op === 0x44) {
      // f64.const
      insn.immA = readU32Fixed(br);
      insn.immB = readU32Fixed(br);
    } else if (op >= 0x45 && op <= 0xc4) {
      // All core numeric, comparison, conversion, and sign-extension instructions (no immediates).
    } else if (op === 0xd0) {
      // ref.null
      insn.immA = readRefTypeCode(br);
    } else if (op === 0xd1) {
      // ref.is_null
    } else if (op === 0xd2) {
      // ref.func
      insn.immA = readU32Leb(br);
    } else if (op === 0xfc) {
      const sub = readU32Leb(br);
      insn.subOpcode = sub;
      if (sub <= 7) {
        // i32/i64 trunc_sat_f32/f64_s/u (no immediates)
      } else if (sub === 8) {
        // memory.init
        if (dataCount === null) {
          fail(br, "data count section required for memory.init", insnOffset);
          break;
        }
        insn.immA = readU32Leb(br); // dataIdx
        const memIdx = readU8(br);
        if (memIdx !== 0) {
          fail(br, "expected 0x00 memory index in memory.init", br.pos - 1);
          break;
        }
        insn.immB = memIdx;
      } else if (sub === 9) {
        // data.drop
        if (dataCount === null) {
          fail(br, "data count section required for data.drop", insnOffset);
          break;
        }
        insn.immA = readU32Leb(br); // dataIdx
      } else if (sub === 10) {
        // memory.copy
        const dstMem = readU8(br);
        const srcMem = readU8(br);
        if (dstMem !== 0 || srcMem !== 0) {
          fail(br, "expected 0x00 0x00 in memory.copy", insnOffset);
          break;
        }
        insn.immA = dstMem;
        insn.immB = srcMem;
      } else if (sub === 11) {
        // memory.fill
        const memIdx = readU8(br);
        if (memIdx !== 0) {
          fail(br, "expected 0x00 in memory.fill", br.pos - 1);
          break;
        }
        insn.immA = memIdx;
      } else if (sub === 12) {
        // table.init
        insn.immA = readU32Leb(br); // elemIdx
        insn.immB = readU32Leb(br); // tableIdx
      } else if (sub === 13) {
        // elem.drop
        insn.immA = readU32Leb(br); // elemIdx
      } else if (sub === 14) {
        // table.copy
        insn.immA = readU32Leb(br); // dstTable
        insn.immB = readU32Leb(br); // srcTable
      } else if (sub === 15 || sub === 16 || sub === 17) {
        // table.grow, table.size, table.fill
        insn.immA = readU32Leb(br); // tableIdx
      } else {
        fail(br, `unknown 0xFC sub-opcode ${sub}`, insnOffset);
        break;
      }
    } else if (op === 0xfd) {
      const sub = readU32Leb(br);
      insn.subOpcode = sub;
      if (!isKnownSimdSubOp(sub)) {
        fail(br, `unknown SIMD sub-opcode ${sub}`, insnOffset);
        break;
      }
      if (isSimdMemOp(sub)) {
        const align = readU32Leb(br);
        const offset = readU32Leb(br);
        insn.immA = offset;
        insn.immB = align;
        if (sub >= 84 && sub <= 91) {
          const lane = readU8(br);
          const maxLane = laneCountForSimdLaneOp(sub);
          if (lane >= maxLane) {
            fail(br, `SIMD lane index ${lane} out of range (max ${maxLane - 1})`, br.pos - 1);
            break;
          }
          // Store lane index in paramArity (unused on memory ops).
          insn.paramArity = lane;
        }
      } else if (sub === 12) {
        // v128.const
        insn.bytes16 = readBytes(br, 16);
      } else if (sub === 13) {
        // i8x16.shuffle
        const lanes = readBytes(br, 16);
        for (let i = 0; i < 16; i++) {
          if ((lanes[i] as number) >= 32) {
            fail(br, `i8x16.shuffle lane index ${lanes[i]} >= 32`, insnOffset);
            break;
          }
        }
        insn.bytes16 = lanes;
      } else if (sub >= 21 && sub <= 34) {
        // extract_lane / replace_lane
        const lane = readU8(br);
        const maxLane = laneCountForSimdLaneOp(sub);
        if (lane >= maxLane) {
          fail(br, `SIMD lane index ${lane} out of range (max ${maxLane - 1})`, br.pos - 1);
          break;
        }
        insn.immA = lane;
      }
    } else {
      fail(br, `unknown opcode 0x${op.toString(16)}`, insnOffset);
      break;
    }

    if (budget.remainingInsns <= 0) {
      fail(br, "module instruction count budget exceeded", insnOffset);
      break;
    }
    budget.remainingInsns -= 1;
    insn.length = br.pos - insnOffset;
    insns.push(insn);
  }

  if (br.error !== "") {
    fail(r, br.error, br.errorOffset);
  } else if (br.pos !== br.end) {
    fail(r, "trailing bytes after function body end", br.pos);
  }

  return { funcIndex, typeIdx, codeOffset, localRuns, localCount, insns };
}

function sectionOrderRank(id: number): number {
  switch (id) {
    case 1: return 1; // Type
    case 2: return 2; // Import
    case 3: return 3; // Function
    case 4: return 4; // Table
    case 5: return 5; // Memory
    case 6: return 6; // Global
    case 7: return 7; // Export
    case 8: return 8; // Start
    case 9: return 9; // Element
    case 12: return 10; // DataCount
    case 10: return 11; // Code
    case 11: return 12; // Data
    default: return -1;
  }
}

/** Decode a WebAssembly binary module (Core + Fixed-Width SIMD). Fails closed on any malformed input. */
export function decodeWasmModule(bytes: Uint8Array): DecodeResult {
  if (bytes.length > MAX_DECODE_MODULE_BYTES) {
    return {
      ok: false,
      error: `WebAssembly module (${bytes.length} bytes) exceeds decode byte limit (${MAX_DECODE_MODULE_BYTES} bytes)`,
      offset: 0,
    };
  }
  if (bytes.length < 8) {
    return { ok: false, error: "binary too short for WebAssembly header", offset: 0 };
  }
  if (
    bytes[0] !== WASM_MAGIC[0] ||
    bytes[1] !== WASM_MAGIC[1] ||
    bytes[2] !== WASM_MAGIC[2] ||
    bytes[3] !== WASM_MAGIC[3]
  ) {
    return { ok: false, error: "invalid WebAssembly magic header", offset: 0 };
  }
  if (
    bytes[4] !== WASM_VERSION[0] ||
    bytes[5] !== WASM_VERSION[1] ||
    bytes[6] !== WASM_VERSION[2] ||
    bytes[7] !== WASM_VERSION[3]
  ) {
    return { ok: false, error: "unsupported WebAssembly binary version", offset: 4 };
  }

  const mod: WasmModule = {
    types: [],
    imports: [],
    importedFuncCount: 0,
    importedTableCount: 0,
    importedMemCount: 0,
    importedGlobalCount: 0,
    funcTypeIndices: [],
    tables: [],
    memories: [],
    globals: [],
    exports: [],
    startFunc: null,
    elements: [],
    dataCount: null,
    codes: [],
    data: [],
  };

  const r = makeReader(bytes, 8, bytes.length);
  let lastRank = 0;

  while (r.pos < r.end && r.error === "") {
    const secStart = r.pos;
    const secId = readU8(r);
    const secSize = readU32Leb(r);
    if (r.error !== "") break;
    const payloadStart = r.pos;
    const payloadEnd = payloadStart + secSize;
    if (payloadEnd > r.end) {
      fail(r, `section ${secId} extends past end of binary`, secStart);
      break;
    }

    if (secId === 0) {
      // Custom section: validate its name is valid UTF-8, skip body.
      const sr = makeReader(bytes, payloadStart, payloadEnd);
      readUtf8Name(sr);
      if (sr.error !== "") {
        fail(r, sr.error, sr.errorOffset);
        break;
      }
      r.pos = payloadEnd;
      continue;
    }

    const rank = sectionOrderRank(secId);
    if (rank < 0) {
      fail(r, `invalid section id ${secId}`, secStart);
      break;
    }
    if (rank <= lastRank) {
      fail(r, `out-of-order or duplicate section id ${secId}`, secStart);
      break;
    }
    lastRank = rank;

    const sr = makeReader(bytes, payloadStart, payloadEnd);

    if (secId === 1) {
      // Type section
      const count = readU32Leb(sr);
      if (count > MAX_SECTION_ITEMS) {
        fail(sr, "type section too large", payloadStart);
      }
      for (let i = 0; i < count && sr.error === ""; i++) {
        const form = readU8(sr);
        if (form !== 0x60) {
          fail(sr, `expected functype 0x60, got 0x${form.toString(16)}`, sr.pos - 1);
          break;
        }
        const pCount = readU32Leb(sr);
        if (sr.error === "" && pCount > MAX_FUNC_LOCALS) {
          fail(sr, "too many function parameters", sr.pos);
          break;
        }
        const params: WasmValType[] = [];
        for (let j = 0; j < pCount && sr.error === ""; j++) params.push(readValType(sr));
        const rCount = readU32Leb(sr);
        if (sr.error === "" && rCount > MAX_FUNC_LOCALS) {
          fail(sr, "too many function results", sr.pos);
          break;
        }
        const results: WasmValType[] = [];
        for (let j = 0; j < rCount && sr.error === ""; j++) results.push(readValType(sr));
        mod.types.push({ params, results });
      }
    } else if (secId === 2) {
      // Import section
      const count = readU32Leb(sr);
      for (let i = 0; i < count && sr.error === ""; i++) {
        const moduleName = readUtf8Name(sr);
        const fieldName = readUtf8Name(sr);
        const kind = readU8(sr);
        if (sr.error !== "") break;
        if (kind === 0x00) {
          const typeIndex = readU32Leb(sr);
          if (typeIndex >= mod.types.length) {
            fail(sr, `import func type index ${typeIndex} out of range`, sr.pos);
            break;
          }
          const desc: WasmImportDesc = { kind: "func", typeIndex };
          mod.imports.push({ module: moduleName, name: fieldName, desc });
          mod.importedFuncCount += 1;
        } else if (kind === 0x01) {
          const tableType = readTableType(sr);
          const desc: WasmImportDesc = { kind: "table", tableType };
          mod.imports.push({ module: moduleName, name: fieldName, desc });
          mod.importedTableCount += 1;
        } else if (kind === 0x02) {
          if (mod.importedMemCount >= 1) {
            fail(sr, "multiple memories are not supported in wasm32 core", sr.pos);
            break;
          }
          const limits = readLimits(sr, 65536);
          const desc: WasmImportDesc = { kind: "memory", memoryType: { limits } };
          mod.imports.push({ module: moduleName, name: fieldName, desc });
          mod.importedMemCount += 1;
        } else if (kind === 0x03) {
          const globalType = readGlobalType(sr);
          const desc: WasmImportDesc = { kind: "global", globalType };
          mod.imports.push({ module: moduleName, name: fieldName, desc });
          mod.importedGlobalCount += 1;
        } else {
          fail(sr, `invalid import kind 0x${kind.toString(16)}`, sr.pos - 1);
          break;
        }
      }
    } else if (secId === 3) {
      // Function section
      const count = readU32Leb(sr);
      for (let i = 0; i < count && sr.error === ""; i++) {
        const typeIdx = readU32Leb(sr);
        if (typeIdx >= mod.types.length) {
          fail(sr, `function type index ${typeIdx} out of range`, sr.pos);
          break;
        }
        mod.funcTypeIndices.push(typeIdx);
      }
    } else if (secId === 4) {
      // Table section
      const count = readU32Leb(sr);
      for (let i = 0; i < count && sr.error === ""; i++) {
        mod.tables.push(readTableType(sr));
      }
    } else if (secId === 5) {
      // Memory section
      const count = readU32Leb(sr);
      if (mod.importedMemCount + count > 1) {
        fail(sr, "multiple memories are not supported in wasm32 core", payloadStart);
      }
      for (let i = 0; i < count && sr.error === ""; i++) {
        mod.memories.push({ limits: readLimits(sr, 65536) });
      }
    } else if (secId === 6) {
      // Global section
      const count = readU32Leb(sr);
      for (let i = 0; i < count && sr.error === ""; i++) {
        const type = readGlobalType(sr);
        const init = readConstExpr(sr);
        mod.globals.push({ type, init });
      }
    } else if (secId === 7) {
      // Export section
      const count = readU32Leb(sr);
      for (let i = 0; i < count && sr.error === ""; i++) {
        const name = readUtf8Name(sr);
        const kindByte = readU8(sr);
        const index = readU32Leb(sr);
        if (sr.error !== "") break;
        let kind: WasmExportKind = "func";
        if (kindByte === 0x00) kind = "func";
        else if (kindByte === 0x01) kind = "table";
        else if (kindByte === 0x02) kind = "memory";
        else if (kindByte === 0x03) kind = "global";
        else {
          fail(sr, `invalid export kind 0x${kindByte.toString(16)}`, sr.pos - 1);
          break;
        }
        mod.exports.push({ name, kind, index });
      }
    } else if (secId === 8) {
      // Start section
      mod.startFunc = readU32Leb(sr);
    } else if (secId === 9) {
      // Element section (all 8 segment encodings 0..7) with aggregate decode limits and
      // compact Uint32Array representation for function-index element vectors.
      const MAX_ELEM_SEGMENTS = 10_000;
      const MAX_ELEM_ITEMS = 1_000_000;
      const MAX_ELEM_EXPR_INSNS = 262_144;
      const count = readU32Leb(sr);
      if (count > MAX_ELEM_SEGMENTS) {
        fail(sr, `element segment count (${count}) exceeds limit (${MAX_ELEM_SEGMENTS})`, sr.pos);
        break;
      }
      let totalElemItems = 0;
      let totalElemExprInsns = 0;
      for (let i = 0; i < count && sr.error === ""; i++) {
        const flags = readU32Leb(sr);
        if (flags > 7) {
          fail(sr, `invalid element segment flags ${flags}`, sr.pos);
          break;
        }
        const isPassiveOrDecl = (flags & 1) !== 0;
        const hasExplicitTableOrDecl = (flags & 2) !== 0;
        const usesExprs = (flags & 4) !== 0;

        let mode: ElemMode = "active";
        let tableIdx = 0;
        let offsetExpr: ConstInsn[] | null = null;
        if (!isPassiveOrDecl) {
          mode = "active";
          if (hasExplicitTableOrDecl) tableIdx = readU32Leb(sr);
          offsetExpr = readConstExpr(sr);
        } else {
          mode = hasExplicitTableOrDecl ? "declarative" : "passive";
        }

        let elemType: WasmRefType = "funcref";
        if (isPassiveOrDecl || hasExplicitTableOrDecl) {
          if (usesExprs) {
            elemType = readRefType(sr);
          } else {
            const elemKind = readU8(sr);
            if (elemKind !== 0x00) {
              fail(sr, `invalid elemkind 0x${elemKind.toString(16)}`, sr.pos - 1);
              break;
            }
          }
        }

        const vecLen = readU32Leb(sr);
        if (sr.error !== "") break;
        if (vecLen > sr.end - sr.pos) {
          fail(sr, `element item count (${vecLen}) exceeds remaining section bytes`, sr.pos);
          break;
        }
        totalElemItems += vecLen;
        if (totalElemItems > MAX_ELEM_ITEMS) {
          fail(sr, `total element items (${totalElemItems}) exceed limit (${MAX_ELEM_ITEMS})`, sr.pos);
          break;
        }
        if (usesExprs) {
          const initExprs: ConstInsn[][] = [];
          for (let j = 0; j < vecLen && sr.error === ""; j++) {
            const expr = readConstExpr(sr);
            totalElemExprInsns += expr.length + 1;
            if (totalElemExprInsns > MAX_ELEM_EXPR_INSNS) {
              fail(sr, `total element expression instructions (${totalElemExprInsns}) exceed limit (${MAX_ELEM_EXPR_INSNS})`, sr.pos);
              break;
            }
            initExprs.push(expr);
          }
          mod.elements.push({ mode, tableIdx, elemType, offsetExpr, funcIndices: null, initExprs });
        } else {
          const funcIndices = new Uint32Array(vecLen);
          for (let j = 0; j < vecLen && sr.error === ""; j++) {
            funcIndices[j] = readU32Leb(sr);
          }
          mod.elements.push({ mode, tableIdx, elemType, offsetExpr, funcIndices, initExprs: null });
        }
      }
    } else if (secId === 12) {
      // DataCount section
      mod.dataCount = readU32Leb(sr);
    } else if (secId === 10) {
      // Code section
      const count = readU32Leb(sr);
      if (count !== mod.funcTypeIndices.length) {
        fail(sr, `function count (${mod.funcTypeIndices.length}) and code count (${count}) differ`, payloadStart);
      }
      const budget = { remainingLocals: MAX_MODULE_LOCALS, remainingInsns: MAX_MODULE_INSNS };
      for (let i = 0; i < count && sr.error === ""; i++) {
        const funcIndex = mod.importedFuncCount + i;
        const typeIdx = mod.funcTypeIndices[i] as number;
        const body = decodeFuncBody(sr, funcIndex, typeIdx, mod.types, mod.dataCount, budget);
        mod.codes.push(body);
      }
    } else if (secId === 11) {
      // Data section
      const count = readU32Leb(sr);
      if (mod.dataCount !== null && count !== mod.dataCount) {
        fail(sr, `data count (${count}) does not match DataCount section (${mod.dataCount})`, payloadStart);
      }
      for (let i = 0; i < count && sr.error === ""; i++) {
        const flags = readU32Leb(sr);
        if (flags === 0) {
          const offsetExpr = readConstExpr(sr);
          const len = readU32Leb(sr);
          const segBytes = readBytes(sr, len);
          mod.data.push({ mode: "active", memIdx: 0, offsetExpr, bytes: segBytes });
        } else if (flags === 1) {
          const len = readU32Leb(sr);
          const segBytes = readBytes(sr, len);
          mod.data.push({ mode: "passive", memIdx: 0, offsetExpr: null, bytes: segBytes });
        } else if (flags === 2) {
          const memIdx = readU32Leb(sr);
          const offsetExpr = readConstExpr(sr);
          const len = readU32Leb(sr);
          const segBytes = readBytes(sr, len);
          mod.data.push({ mode: "active", memIdx, offsetExpr, bytes: segBytes });
        } else {
          fail(sr, `invalid data segment flags ${flags}`, sr.pos);
          break;
        }
      }
    }

    if (sr.error !== "") {
      fail(r, sr.error, sr.errorOffset);
      break;
    }
    if (sr.pos !== sr.end) {
      fail(r, `trailing bytes at end of section ${secId}`, sr.pos);
      break;
    }
    r.pos = payloadEnd;
  }

  if (r.error !== "") {
    return { ok: false, error: r.error, offset: r.errorOffset };
  }

  if (mod.funcTypeIndices.length !== mod.codes.length) {
    return {
      ok: false,
      error: `function section count (${mod.funcTypeIndices.length}) does not match code section count (${mod.codes.length})`,
      offset: bytes.length,
    };
  }
  if (mod.dataCount !== null && mod.dataCount !== mod.data.length) {
    return {
      ok: false,
      error: `data count (${mod.data.length}) does not match DataCount section (${mod.dataCount})`,
      offset: bytes.length,
    };
  }

  return { ok: true, module: mod };
}
