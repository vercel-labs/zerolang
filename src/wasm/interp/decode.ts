/**
 * Interpreter IR lowering over the single primary WebAssembly binary decoder (`../decode.ts`).
 *
 * Performs no binary/LEB128/UTF-8/section/opcode-byte parsing of its own: it invokes
 * `decodePrimaryWasmModule` from `../decode.ts` and lowers the resulting `WasmDecodedModule`
 * into the stepping interpreter's compact control-flow-linked `WasmModule`.
 */
import {
  MAX_BLOCK_DEPTH,
  MAX_DECODE_MODULE_BYTES,
  MAX_FUNC_LOCALS,
  MAX_MODULE_INSNS,
  MAX_MODULE_LOCALS,
  decodeWasmModule as decodePrimaryWasmModule,
  type WasmDecodedCodeBody,
  type WasmDecodedModule,
  type WasmInsn as SharedWasmInsn,
} from "../decode.ts";
import {
  WASM_END_BYTE,
  valTypeCode,
  type WasmExport,
  type WasmFuncType,
  type WasmGlobalType,
  type WasmImport,
  type WasmLimits,
  type WasmMemoryType,
  type WasmRefType,
  type WasmTableType,
} from "../types.ts";

export {
  MAX_BLOCK_DEPTH,
  MAX_DECODE_MODULE_BYTES,
  MAX_FUNC_LOCALS,
  MAX_MODULE_INSNS,
  MAX_MODULE_LOCALS,
};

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
  /** Block/loop/if parameter arity (or SIMD memory lane index on `v128.load/store*_lane`). */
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

type LowerFail = { ok: false; error: string; offset: number };

function checkLimits(limits: WasmLimits, maxAllowed: number): LowerFail | null {
  if (limits.min > maxAllowed) {
    return { ok: false, error: `limits min ${String(limits.min)} exceeds maximum ${String(maxAllowed)}`, offset: 0 };
  }
  if (limits.max !== null && (limits.max > maxAllowed || limits.max < limits.min)) {
    return { ok: false, error: `invalid limits range [${String(limits.min)}, ${String(limits.max)}]`, offset: 0 };
  }
  return null;
}

function toBytes16(arr: readonly number[]): Uint8Array {
  const out = new Uint8Array(16);
  for (let i = 0; i < 16; i++) {
    out[i] = arr[i] as number;
  }
  return out;
}

function lowerConstExpr(insns: readonly SharedWasmInsn[]): { ok: true; expr: ConstInsn[] } | LowerFail {
  if (insns.length === 0 || (insns[insns.length - 1] as SharedWasmInsn).opcode !== WASM_END_BYTE) {
    return { ok: false, error: "constant expression missing closing end", offset: 0 };
  }
  const expr: ConstInsn[] = [];
  for (let i = 0; i < insns.length - 1; i++) {
    const src = insns[i] as SharedWasmInsn;
    const op = src.opcode;
    const imm = src.imm;
    if (op === 0x41 && imm.kind === "i32") {
      expr.push({ opcode: op, subOpcode: 0, a: imm.value >>> 0, b: 0, bytes16: null });
    } else if (op === 0x42 && imm.kind === "i64") {
      expr.push({ opcode: op, subOpcode: 0, a: imm.lo >>> 0, b: imm.hi >>> 0, bytes16: null });
    } else if (op === 0x43 && imm.kind === "f32") {
      expr.push({ opcode: op, subOpcode: 0, a: imm.bits >>> 0, b: 0, bytes16: null });
    } else if (op === 0x44 && imm.kind === "f64") {
      expr.push({ opcode: op, subOpcode: 0, a: imm.lo >>> 0, b: imm.hi >>> 0, bytes16: null });
    } else if (op === 0xd0 && imm.kind === "reftype") {
      expr.push({ opcode: op, subOpcode: 0, a: valTypeCode(imm.refType), b: 0, bytes16: null });
    } else if ((op === 0xd2 || op === 0x23) && imm.kind === "u32") {
      expr.push({ opcode: op, subOpcode: 0, a: imm.value >>> 0, b: 0, bytes16: null });
    } else if (op === 0xfd && src.subOpcode === 12 && imm.kind === "v128") {
      expr.push({ opcode: op, subOpcode: 12, a: 0, b: 0, bytes16: toBytes16(imm.bytes) });
    } else if (op === 0x6a || op === 0x6b || op === 0x6c || op === 0x7c || op === 0x7d || op === 0x7e) {
      // Extended const expressions: i32/i64 add, sub, mul.
      expr.push({ opcode: op, subOpcode: 0, a: 0, b: 0, bytes16: null });
    } else if (op === 0xfd) {
      return {
        ok: false,
        error: `unsupported SIMD opcode ${String(src.subOpcode)} in constant expression`,
        offset: src.offset,
      };
    } else {
      return {
        ok: false,
        error: `unsupported opcode 0x${op.toString(16)} in constant expression`,
        offset: src.offset,
      };
    }
  }
  return { ok: true, expr };
}

type BlockOpen = {
  kind: "func" | "block" | "loop" | "if";
  openPc: number;
  elsePc: number;
};

function makeInsn(byteOffset: number, length: number, opcode: number, subOpcode: number): WasmInsn {
  return {
    byteOffset,
    length,
    opcode,
    subOpcode,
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

function lowerFuncBody(
  body: WasmDecodedCodeBody,
  funcIndex: number,
  typeIdx: number,
  types: readonly WasmFuncType[],
  dataCount: number | null,
): { ok: true; body: WasmFuncBody } | LowerFail {
  const fnType = types[typeIdx];
  if (fnType === undefined) {
    return { ok: false, error: `invalid function type index ${String(typeIdx)}`, offset: body.bodyOffset };
  }

  const localRuns: WasmLocalRun[] = [];
  let localCount = 0;
  for (let i = 0; i < body.locals.length; i++) {
    const decl = body.locals[i]!;
    localCount += decl.count;
    if (decl.count > 0) {
      localRuns.push({ count: decl.count, valType: valTypeCode(decl.valType) });
    }
  }

  const insns: WasmInsn[] = [];
  const blockStack: BlockOpen[] = [{ kind: "func", openPc: -1, elsePc: -1 }];

  for (let pc = 0; pc < body.insns.length; pc++) {
    const src = body.insns[pc] as SharedWasmInsn;
    const op = src.opcode;
    const sub = src.subOpcode ?? 0;
    const insn = makeInsn(src.offset, src.length, op, sub);
    const imm = src.imm;

    if (op === 0x02 || op === 0x03 || op === 0x04) {
      if (imm.kind !== "blocktype") {
        return { ok: false, error: "expected blocktype immediate", offset: src.offset };
      }
      const bt = imm.blockType;
      if (bt.kind === "empty") {
        insn.immA = -1;
        insn.paramArity = 0;
        insn.resultArity = 0;
      } else if (bt.kind === "valtype") {
        insn.immA = -valTypeCode(bt.valType);
        insn.paramArity = 0;
        insn.resultArity = 1;
      } else {
        if (bt.typeIndex < 0 || bt.typeIndex >= types.length) {
          return { ok: false, error: `invalid block type index ${String(bt.typeIndex)}`, offset: src.offset };
        }
        const ft = types[bt.typeIndex] as WasmFuncType;
        insn.immA = bt.typeIndex;
        insn.paramArity = ft.params.length;
        insn.resultArity = ft.results.length;
      }
      if (blockStack.length >= MAX_BLOCK_DEPTH) {
        return { ok: false, error: "control block nesting depth limit exceeded", offset: src.offset };
      }
      blockStack.push({
        kind: op === 0x02 ? "block" : op === 0x03 ? "loop" : "if",
        openPc: pc,
        elsePc: -1,
      });
    } else if (op === 0x05) {
      const top = blockStack[blockStack.length - 1];
      if (top === undefined || top.kind !== "if" || top.elsePc !== -1) {
        return { ok: false, error: "unexpected else instruction", offset: src.offset };
      }
      top.elsePc = pc;
      (insns[top.openPc] as WasmInsn).elsePc = pc;
    } else if (op === WASM_END_BYTE) {
      const top = blockStack.pop();
      if (top === undefined) {
        return { ok: false, error: "unexpected end instruction", offset: src.offset };
      }
      if (top.kind !== "func") {
        (insns[top.openPc] as WasmInsn).endPc = pc;
        if (top.elsePc !== -1) {
          (insns[top.elsePc] as WasmInsn).endPc = pc;
        }
      }
    } else if ((op === 0x0c || op === 0x0d) && imm.kind === "u32") {
      if (imm.value >= blockStack.length) {
        return {
          ok: false,
          error: `branch label depth ${String(imm.value)} out of range (max ${String(blockStack.length - 1)})`,
          offset: src.offset,
        };
      }
      insn.immA = imm.value;
    } else if (op === 0x0e && imm.kind === "br_table") {
      const tbl = new Uint32Array(imm.targets.length + 1);
      for (let j = 0; j < imm.targets.length; j++) {
        const depth = imm.targets[j] as number;
        if (depth >= blockStack.length) {
          return {
            ok: false,
            error: `br_table label depth ${String(depth)} out of range (max ${String(blockStack.length - 1)})`,
            offset: src.offset,
          };
        }
        tbl[j] = depth;
      }
      if (imm.defaultTarget >= blockStack.length) {
        return {
          ok: false,
          error: `br_table label depth ${String(imm.defaultTarget)} out of range (max ${String(blockStack.length - 1)})`,
          offset: src.offset,
        };
      }
      tbl[imm.targets.length] = imm.defaultTarget;
      insn.brTable = tbl;
    } else if (op === 0x10 && imm.kind === "u32") {
      insn.immA = imm.value;
    } else if (op === 0x11 && imm.kind === "call_indirect") {
      insn.immA = imm.typeIndex;
      insn.immB = imm.tableIndex;
    } else if (op === 0x1c && imm.kind === "select_typed") {
      if (imm.valTypes.length !== 1) {
        return { ok: false, error: `invalid select arity ${String(imm.valTypes.length)}`, offset: src.offset };
      }
      insn.immA = valTypeCode(imm.valTypes[0]!);
    } else if (op >= 0x20 && op <= 0x26 && imm.kind === "u32") {
      insn.immA = imm.value;
    } else if (op >= 0x28 && op <= 0x3e && imm.kind === "memarg") {
      insn.immA = imm.offset;
      insn.immB = imm.align;
    } else if ((op === 0x3f || op === 0x40) && imm.kind === "mem_zero") {
      insn.immA = 0;
    } else if (op === 0x41 && imm.kind === "i32") {
      insn.immA = imm.value >>> 0;
    } else if (op === 0x42 && imm.kind === "i64") {
      insn.immA = imm.lo >>> 0;
      insn.immB = imm.hi >>> 0;
    } else if (op === 0x43 && imm.kind === "f32") {
      insn.immA = imm.bits >>> 0;
    } else if (op === 0x44 && imm.kind === "f64") {
      insn.immA = imm.lo >>> 0;
      insn.immB = imm.hi >>> 0;
    } else if (op === 0xd0 && imm.kind === "reftype") {
      insn.immA = valTypeCode(imm.refType);
    } else if (op === 0xd2 && imm.kind === "u32") {
      insn.immA = imm.value;
    } else if (op === 0xfc) {
      if (sub === 8) {
        if (dataCount === null) {
          return { ok: false, error: "data count section required for memory.init", offset: src.offset };
        }
        if (imm.kind === "mem_init") {
          insn.immA = imm.dataIndex;
          insn.immB = 0;
        }
      } else if (sub === 9) {
        if (dataCount === null) {
          return { ok: false, error: "data count section required for data.drop", offset: src.offset };
        }
        if (imm.kind === "u32") insn.immA = imm.value;
      } else if (sub === 10 || sub === 11) {
        insn.immA = 0;
        insn.immB = 0;
      } else if ((sub === 12 || sub === 14) && imm.kind === "u32_pair") {
        insn.immA = imm.first;
        insn.immB = imm.second;
      } else if ((sub === 13 || sub === 15 || sub === 16 || sub === 17) && imm.kind === "u32") {
        insn.immA = imm.value;
      }
    } else if (op === 0xfd) {
      if (imm.kind === "memarg") {
        insn.immA = imm.offset;
        insn.immB = imm.align;
      } else if (imm.kind === "memarg_lane") {
        insn.immA = imm.offset;
        insn.immB = imm.align;
        insn.paramArity = imm.lane;
      } else if (imm.kind === "v128") {
        insn.bytes16 = toBytes16(imm.bytes);
      } else if (imm.kind === "shuffle") {
        insn.bytes16 = toBytes16(imm.lanes);
      } else if (imm.kind === "lane") {
        insn.immA = imm.lane;
      }
    }

    insns.push(insn);
  }

  if (blockStack.length !== 0) {
    return { ok: false, error: "unexpected end of function body before matching end", offset: body.bodyOffset + body.bodySize };
  }

  return {
    ok: true,
    body: {
      funcIndex,
      typeIdx,
      codeOffset: body.instructionsOffset,
      localRuns,
      localCount,
      insns,
    },
  };
}

/**
 * Lowers a `WasmDecodedModule` produced by `src/wasm/decode.ts` into the stepping
 * interpreter's `WasmModule`, linking block/loop/if `endPc`/`elsePc` targets and
 * checking structural invariants expected by the interpreter.
 */
export function lowerDecodedWasmModule(decoded: WasmDecodedModule, bytes: Uint8Array): DecodeResult {
  let importedFuncCount = 0;
  let importedTableCount = 0;
  let importedMemCount = 0;
  let importedGlobalCount = 0;

  for (let i = 0; i < decoded.imports.length; i++) {
    const imp = decoded.imports[i]!;
    if (imp.desc.kind === "func") {
      if (imp.desc.typeIndex >= decoded.types.length) {
        return { ok: false, error: `import func type index ${String(imp.desc.typeIndex)} out of range`, offset: 0 };
      }
      importedFuncCount += 1;
    } else if (imp.desc.kind === "table") {
      const bad = checkLimits(imp.desc.tableType.limits, 0xffffffff);
      if (bad !== null) return bad;
      importedTableCount += 1;
    } else if (imp.desc.kind === "memory") {
      if (importedMemCount >= 1) {
        return { ok: false, error: "multiple memories are not supported in wasm32 core", offset: 0 };
      }
      const bad = checkLimits(imp.desc.memoryType.limits, 65536);
      if (bad !== null) return bad;
      importedMemCount += 1;
    } else {
      importedGlobalCount += 1;
    }
  }

  for (let i = 0; i < decoded.functions.length; i++) {
    const typeIdx = decoded.functions[i] as number;
    if (typeIdx >= decoded.types.length) {
      return { ok: false, error: `function type index ${String(typeIdx)} out of range`, offset: 0 };
    }
  }

  for (let i = 0; i < decoded.tables.length; i++) {
    const bad = checkLimits(decoded.tables[i]!.limits, 0xffffffff);
    if (bad !== null) return bad;
  }

  if (importedMemCount + decoded.memories.length > 1) {
    return { ok: false, error: "multiple memories are not supported in wasm32 core", offset: 0 };
  }
  for (let i = 0; i < decoded.memories.length; i++) {
    const bad = checkLimits(decoded.memories[i]!.limits, 65536);
    if (bad !== null) return bad;
  }

  const globals: WasmGlobalDef[] = [];
  for (let i = 0; i < decoded.globals.length; i++) {
    const g = decoded.globals[i]!;
    const init = lowerConstExpr(g.init);
    if (init.ok === false) return init;
    globals.push({ type: g.globalType, init: init.expr });
  }

  const elements: WasmElemSegment[] = [];
  for (let i = 0; i < decoded.elements.length; i++) {
    const el = decoded.elements[i]!;
    let offsetExpr: ConstInsn[] | null = null;
    if (el.offsetExpr !== null) {
      const off = lowerConstExpr(el.offsetExpr);
      if (off.ok === false) return off;
      offsetExpr = off.expr;
    }
    let funcIndices: Uint32Array | null = null;
    if (el.funcIndices !== null) {
      funcIndices = new Uint32Array(el.funcIndices.length);
      for (let j = 0; j < el.funcIndices.length; j++) {
        funcIndices[j] = el.funcIndices[j] as number;
      }
    }
    let initExprs: ConstInsn[][] | null = null;
    if (el.initExprs !== null) {
      initExprs = [];
      for (let j = 0; j < el.initExprs.length; j++) {
        const ex = lowerConstExpr(el.initExprs[j]!);
        if (ex.ok === false) return ex;
        initExprs.push(ex.expr);
      }
    }
    elements.push({
      mode: el.mode,
      tableIdx: el.tableIndex ?? 0,
      elemType: el.refType,
      offsetExpr,
      funcIndices,
      initExprs,
    });
  }

  const codes: WasmFuncBody[] = [];
  for (let i = 0; i < decoded.codes.length; i++) {
    const funcIndex = importedFuncCount + i;
    const typeIdx = decoded.functions[i] as number;
    const lowered = lowerFuncBody(decoded.codes[i]!, funcIndex, typeIdx, decoded.types, decoded.dataCount);
    if (lowered.ok === false) return lowered;
    codes.push(lowered.body);
  }

  const data: WasmDataSegment[] = [];
  for (let i = 0; i < decoded.data.length; i++) {
    const seg = decoded.data[i]!;
    let offsetExpr: ConstInsn[] | null = null;
    if (seg.offsetExpr !== null) {
      const off = lowerConstExpr(seg.offsetExpr);
      if (off.ok === false) return off;
      offsetExpr = off.expr;
    }
    data.push({
      mode: seg.mode,
      memIdx: seg.memoryIndex ?? 0,
      offsetExpr,
      bytes: bytes.slice(seg.dataOffset, seg.dataOffset + seg.dataLength),
    });
  }

  return {
    ok: true,
    module: {
      types: decoded.types,
      imports: decoded.imports,
      importedFuncCount,
      importedTableCount,
      importedMemCount,
      importedGlobalCount,
      funcTypeIndices: decoded.functions,
      tables: decoded.tables,
      memories: decoded.memories,
      globals,
      exports: decoded.exports,
      startFunc: decoded.start,
      elements,
      dataCount: decoded.dataCount,
      codes,
      data,
    },
  };
}

/** Decode a WebAssembly binary module (Core + Fixed-Width SIMD) via the unified decoder. */
export function decodeWasmModule(bytes: Uint8Array): DecodeResult {
  const decoded = decodePrimaryWasmModule(bytes, {
    simd: true,
    skipBytesHex: true,
    enforceResourceLimits: true,
  });
  if (decoded.ok === false) {
    return { ok: false, error: decoded.message, offset: decoded.offset };
  }
  return lowerDecodedWasmModule(decoded.module, bytes);
}
