/**
 * Minimal WebAssembly binary emitter used only by the test suite and the CI-only
 * lockstep corpus (`scripts/wasm-lockstep/`). Not imported by `src/`.
 */

export const T_I32 = 0x7f;
export const T_I64 = 0x7e;
export const T_F32 = 0x7d;
export const T_F64 = 0x7c;
export const T_V128 = 0x7b;
export const T_FUNCREF = 0x70;
export const T_EXTERNREF = 0x6f;
export const T_VOID = 0x40;

export function uleb(n: number): number[] {
  let v = n >>> 0;
  const out: number[] = [];
  do {
    let b = v & 0x7f;
    v >>>= 7;
    if (v !== 0) b |= 0x80;
    out.push(b);
  } while (v !== 0);
  return out;
}

export function uleb64(n: bigint): number[] {
  let v = BigInt.asUintN(64, n);
  const out: number[] = [];
  do {
    let b = Number(v & 0x7fn);
    v >>= 7n;
    if (v !== 0n) b |= 0x80;
    out.push(b);
  } while (v !== 0n);
  return out;
}

export function sleb32(n: number): number[] {
  let v = n | 0;
  const out: number[] = [];
  while (true) {
    const b = v & 0x7f;
    v >>= 7;
    if ((v === 0 && (b & 0x40) === 0) || (v === -1 && (b & 0x40) !== 0)) {
      out.push(b);
      break;
    }
    out.push(b | 0x80);
  }
  return out;
}

export function sleb64(n: bigint): number[] {
  let v = BigInt.asIntN(64, n);
  const out: number[] = [];
  while (true) {
    const b = Number(v & 0x7fn);
    v >>= 7n;
    if ((v === 0n && (b & 0x40) === 0) || (v === -1n && (b & 0x40) !== 0)) {
      out.push(b);
      break;
    }
    out.push(b | 0x80);
  }
  return out;
}

export function u32Bytes(n: number): number[] {
  const v = n >>> 0;
  return [v & 0xff, (v >>> 8) & 0xff, (v >>> 16) & 0xff, (v >>> 24) & 0xff];
}

export function u64Bytes(lo: number, hi: number): number[] {
  return [...u32Bytes(lo), ...u32Bytes(hi)];
}

export function f32Const(bits: number): number[] {
  return [0x43, ...u32Bytes(bits)];
}

export function f64Const(lo: number, hi: number): number[] {
  return [0x44, ...u32Bytes(lo), ...u32Bytes(hi)];
}

export function i32Const(n: number): number[] {
  return [0x41, ...sleb32(n)];
}

export function i64Const(n: bigint): number[] {
  return [0x42, ...sleb64(n)];
}

export function v128ConstBytes(bytes16: readonly number[]): number[] {
  if (bytes16.length !== 16) throw new Error("v128ConstBytes requires 16 bytes");
  return [0xfd, 12, ...bytes16];
}

export function v128ConstU32(w0: number, w1: number, w2: number, w3: number): number[] {
  return [0xfd, 12, ...u32Bytes(w0), ...u32Bytes(w1), ...u32Bytes(w2), ...u32Bytes(w3)];
}

export function simdOp(sub: number, ...imm: number[]): number[] {
  return [0xfd, ...uleb(sub), ...imm];
}

export function fcOp(sub: number, ...imm: number[]): number[] {
  return [0xfc, ...uleb(sub), ...imm];
}

export function feOp(sub: number, ...imm: number[]): number[] {
  return [0xfe, ...uleb(sub), ...imm];
}

export function str(text: string): number[] {
  const enc = Buffer.from(text, "utf8");
  return [...uleb(enc.length), ...enc];
}

export function vec(items: readonly (readonly number[])[]): number[] {
  const out: number[] = [...uleb(items.length)];
  for (const item of items) {
    for (const b of item) out.push(b);
  }
  return out;
}

export function section(id: number, payload: readonly number[]): number[] {
  return [id, ...uleb(payload.length), ...payload];
}

export type BuilderFunc = {
  name?: string;
  params: readonly number[];
  results: readonly number[];
  locals?: readonly [number, number][];
  body: readonly number[];
};

export type BuilderTable = {
  elemType?: number;
  min: number;
  max?: number;
  exportName?: string;
};

export type BuilderGlobal = {
  valType: number;
  mutable: boolean;
  init: readonly number[];
  exportName?: string;
};

export type BuilderElem =
  | { mode: "active"; tableIdx?: number; offsetExpr: readonly number[]; funcIndices: readonly number[] }
  | { mode: "passive"; funcIndices: readonly number[] };

export type BuilderData =
  | { mode: "active"; offsetExpr: readonly number[]; bytes: readonly number[] }
  | { mode: "passive"; bytes: readonly number[] };

export type ModuleSpec = {
  types?: readonly { params: readonly number[]; results: readonly number[] }[];
  funcs: readonly BuilderFunc[];
  memory?: { min: number; max?: number; memory64?: boolean; shared?: boolean; exportName?: string };
  tables?: readonly BuilderTable[];
  globals?: readonly BuilderGlobal[];
  elems?: readonly BuilderElem[];
  data?: readonly BuilderData[];
  startFunc?: number;
  emitDataCount?: boolean;
};

export function buildWasm(spec: ModuleSpec): Uint8Array {
  const types: { params: readonly number[]; results: readonly number[] }[] = [];
  if (spec.types !== undefined) {
    for (const t of spec.types) types.push(t);
  }

  function internType(params: readonly number[], results: readonly number[]): number {
    for (let i = 0; i < types.length; i++) {
      const t = types[i] as { params: readonly number[]; results: readonly number[] };
      if (t.params.length === params.length && t.results.length === results.length) {
        let same = true;
        for (let j = 0; j < params.length; j++) if (t.params[j] !== params[j]) same = false;
        for (let j = 0; j < results.length; j++) if (t.results[j] !== results[j]) same = false;
        if (same) return i;
      }
    }
    types.push({ params, results });
    return types.length - 1;
  }

  const funcTypeIds: number[] = [];
  for (const fn of spec.funcs) {
    funcTypeIds.push(internType(fn.params, fn.results));
  }

  const out: number[] = [0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00];

  // Section 1: Type
  if (types.length > 0) {
    const items = types.map((t) => [
      0x60,
      ...uleb(t.params.length),
      ...t.params,
      ...uleb(t.results.length),
      ...t.results,
    ]);
    out.push(...section(1, vec(items)));
  }

  // Section 3: Function
  if (funcTypeIds.length > 0) {
    out.push(...section(3, vec(funcTypeIds.map((id) => uleb(id)))));
  }

  // Section 4: Table
  if (spec.tables !== undefined && spec.tables.length > 0) {
    const items = spec.tables.map((t) => {
      const et = t.elemType ?? T_FUNCREF;
      return t.max !== undefined
        ? [et, 0x01, ...uleb(t.min), ...uleb(t.max)]
        : [et, 0x00, ...uleb(t.min)];
    });
    out.push(...section(4, vec(items)));
  }

  // Section 5: Memory
  if (spec.memory !== undefined) {
    let lim: number[];
    const isShared = spec.memory.shared === true;
    if (spec.memory.memory64 === true) {
      lim =
        spec.memory.max !== undefined
          ? [isShared ? 0x07 : 0x05, ...uleb64(BigInt(spec.memory.min)), ...uleb64(BigInt(spec.memory.max))]
          : [0x04, ...uleb64(BigInt(spec.memory.min))];
    } else {
      lim =
        spec.memory.max !== undefined
          ? [isShared ? 0x03 : 0x01, ...uleb(spec.memory.min), ...uleb(spec.memory.max)]
          : [0x00, ...uleb(spec.memory.min)];
    }
    out.push(...section(5, vec([lim])));
  }

  // Section 6: Global
  if (spec.globals !== undefined && spec.globals.length > 0) {
    const items = spec.globals.map((g) => [
      g.valType,
      g.mutable ? 1 : 0,
      ...g.init,
      0x0b,
    ]);
    out.push(...section(6, vec(items)));
  }

  // Section 7: Export
  const exports: number[][] = [];
  for (let i = 0; i < spec.funcs.length; i++) {
    const fn = spec.funcs[i] as BuilderFunc;
    if (fn.name !== undefined) {
      exports.push([...str(fn.name), 0x00, ...uleb(i)]);
    }
  }
  if (spec.tables !== undefined) {
    for (let i = 0; i < spec.tables.length; i++) {
      const t = spec.tables[i] as BuilderTable;
      if (t.exportName !== undefined) exports.push([...str(t.exportName), 0x01, ...uleb(i)]);
    }
  }
  if (spec.memory !== undefined && spec.memory.exportName !== undefined) {
    exports.push([...str(spec.memory.exportName), 0x02, 0x00]);
  }
  if (spec.globals !== undefined) {
    for (let i = 0; i < spec.globals.length; i++) {
      const g = spec.globals[i] as BuilderGlobal;
      if (g.exportName !== undefined) exports.push([...str(g.exportName), 0x03, ...uleb(i)]);
    }
  }
  if (exports.length > 0) {
    out.push(...section(7, vec(exports)));
  }

  // Section 8: Start
  if (spec.startFunc !== undefined) {
    out.push(...section(8, uleb(spec.startFunc)));
  }

  // Section 9: Element
  if (spec.elems !== undefined && spec.elems.length > 0) {
    const items = spec.elems.map((el) => {
      if (el.mode === "passive") {
        return [0x01, 0x00, ...vec(el.funcIndices.map((idx) => uleb(idx)))];
      }
      if (el.tableIdx !== undefined && el.tableIdx !== 0) {
        return [
          0x02,
          ...uleb(el.tableIdx),
          ...el.offsetExpr,
          0x0b,
          0x00,
          ...vec(el.funcIndices.map((idx) => uleb(idx))),
        ];
      }
      return [0x00, ...el.offsetExpr, 0x0b, ...vec(el.funcIndices.map((idx) => uleb(idx)))];
    });
    out.push(...section(9, vec(items)));
  }

  // Section 12: DataCount
  if (spec.emitDataCount === true && spec.data !== undefined) {
    out.push(...section(12, uleb(spec.data.length)));
  }

  // Section 10: Code
  if (spec.funcs.length > 0) {
    const bodies = spec.funcs.map((fn) => {
      const locs = fn.locals ?? [];
      const locEnc = vec(locs.map(([count, type]) => [...uleb(count), type]));
      const bodyBytes = [...locEnc, ...fn.body, 0x0b];
      return [...uleb(bodyBytes.length), ...bodyBytes];
    });
    out.push(...section(10, vec(bodies)));
  }

  // Section 11: Data
  if (spec.data !== undefined && spec.data.length > 0) {
    const items = spec.data.map((d) => {
      if (d.mode === "passive") {
        return [0x01, ...uleb(d.bytes.length), ...d.bytes];
      }
      return [0x00, ...d.offsetExpr, 0x0b, ...uleb(d.bytes.length), ...d.bytes];
    });
    out.push(...section(11, vec(items)));
  }

  return new Uint8Array(out);
}
