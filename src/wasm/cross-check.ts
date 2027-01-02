/**
 * WebAssembly (`wasm32`) decoder cross-check: two independent pure-TS decoders, one verdict.
 *
 * `decode.ts` emits structured AST facts (`WasmInsn`, `WasmDecodedModule`). `oracle.ts`
 * independently scans the same bytes through flat declarative tables and renders canonical
 * mnemonics and textual summaries (`WasmOracleInsn`, `WasmOracleModule`).
 *
 * This module compares every section header, every module definition, every function body
 * header and local declaration, and every instruction's offset, length, mnemonic, and
 * immediate operands. Any disagreement, or any case where one decoder accepts and the other
 * refuses, fails closed.
 */
import {
  decodeWasmInstructions,
  decodeWasmModule,
  type WasmDecodedCodeBody,
  type WasmDecodedDataSegment,
  type WasmDecodedElement,
  type WasmDecodedGlobal,
  type WasmDecodedModule,
  type WasmDecodedSection,
  type WasmImmediate,
  type WasmInsn,
  type WasmInsnDecodeOptions,
  type WasmModuleDecodeOptions,
} from "./decode.ts";
import {
  WASM_ORACLE_NAME,
  decodeWasmInstructionsWithOracle,
  decodeWasmModuleWithOracle,
  type WasmOracleCodeBody,
  type WasmOracleInsn,
  type WasmOracleModule,
  type WasmOracleSection,
} from "./oracle.ts";
import type { WasmExport, WasmFuncType, WasmImport, WasmLimits, WasmTableType } from "./types.ts";

export type WasmDisagreementField =
  | "verdict"
  | "count"
  | "offset"
  | "length"
  | "mnemonic"
  | "operands"
  | "section"
  | "type"
  | "import"
  | "function"
  | "table"
  | "memory"
  | "global"
  | "export"
  | "start"
  | "element"
  | "data_count"
  | "code"
  | "locals"
  | "data"
  | "custom";

export type WasmDisagreement = {
  offset: number;
  field: WasmDisagreementField;
  ours: string | number;
  oracle: string | number;
};

export type WasmCrossCheckResult =
  | {
      ok: true;
      oracle: string;
      checkedInstructions: number;
      checkedSections: number;
      checkedFunctions: number;
    }
  | {
      ok: false;
      code: string;
      message: string;
      disagreements: WasmDisagreement[];
    };

function hex32(n: number): string {
  return (n >>> 0).toString(16).padStart(8, "0");
}

function hexByte(b: number): string {
  return (b & 0xff).toString(16).padStart(2, "0");
}

function formatU64(lo: number, hi: number): string {
  if ((hi >>> 0) === 0) {
    return String(lo >>> 0);
  }
  return "0x" + hex32(hi) + hex32(lo);
}

/** Formats a structured `WasmImmediate` into the canonical operand string `oracle.ts` renders. */
export function formatWasmImmediate(imm: WasmImmediate): string {
  switch (imm.kind) {
    case "none":
      return "";
    case "blocktype": {
      const bt = imm.blockType;
      if (bt.kind === "empty") return "empty";
      if (bt.kind === "valtype") return bt.valType;
      return `type=${String(bt.typeIndex)}`;
    }
    case "u32":
      return String(imm.value);
    case "br_table":
      return `targets=[${imm.targets.map((t) => String(t)).join(",")}] default=${String(imm.defaultTarget)}`;
    case "call_indirect":
      return `type=${String(imm.typeIndex)} table=${String(imm.tableIndex)}`;
    case "select_typed":
      return `types=[${imm.valTypes.join(",")}]`;
    case "memarg":
      return (imm.memIdx === 0 ? "" : `mem=${String(imm.memIdx)} `) + `align=${String(imm.align)} offset=${formatU64(imm.offset, imm.offsetHi)}`;
    case "memarg_lane":
      return (imm.memIdx === 0 ? "" : `mem=${String(imm.memIdx)} `) + `align=${String(imm.align)} offset=${formatU64(imm.offset, imm.offsetHi)} lane=${String(imm.lane)}`;
    case "mem_zero":
      return `mem=${String(imm.memIdx)}`;
    case "mem_copy":
      return `dst=${String(imm.dstMemIdx)} src=${String(imm.srcMemIdx)}`;
    case "mem_init":
      return `data=${String(imm.dataIndex)} mem=${String(imm.memIdx)}`;
    case "u32_pair":
      return `${String(imm.first)},${String(imm.second)}`;
    case "i32":
      return String(imm.value);
    case "i64":
      return "0x" + hex32(imm.hi) + hex32(imm.lo);
    case "f32":
      return "f32:0x" + hex32(imm.bits);
    case "f64":
      return "f64:0x" + hex32(imm.hi) + hex32(imm.lo);
    case "reftype":
      return imm.refType;
    case "v128":
      return "v128:" + imm.bytes.map((b) => hexByte(b)).join("");
    case "shuffle":
      return "lanes=" + imm.lanes.map((l) => String(l)).join(",");
    case "lane":
      return "lane=" + String(imm.lane);
  }
}

function formatExpr(insns: readonly WasmInsn[]): string {
  const parts: string[] = [];
  for (let i = 0; i < insns.length; i++) {
    const insn = insns[i] as WasmInsn;
    const ops = formatWasmImmediate(insn.imm);
    parts.push(ops.length > 0 ? `${insn.mnemonic}(${ops})` : insn.mnemonic);
  }
  return parts.join(";");
}

function formatTableLimits(lim: WasmLimits): string {
  return lim.max === null ? `${String(lim.min)}..unbounded` : `${String(lim.min)}..${String(lim.max)}`;
}

function formatMemoryLimits(lim: WasmLimits): string {
  const addrPrefix = lim.memory64 === true ? "i64:" : "i32:";
  const prefix = lim.shared === true ? `${addrPrefix}shared:` : addrPrefix;
  const minText = formatU64(lim.min, lim.minHi ?? 0);
  if (lim.max === null) {
    return `${prefix}${minText}..unbounded`;
  }
  const maxText = formatU64(lim.max, lim.maxHi ?? 0);
  return `${prefix}${minText}..${maxText}`;
}

function formatFuncType(ft: WasmFuncType): string {
  return `(${ft.params.join(",")})->(${ft.results.join(",")})`;
}

function formatImport(imp: WasmImport): string {
  const d = imp.desc;
  if (d.kind === "func") return `func:${imp.module}.${imp.name}:type=${String(d.typeIndex)}`;
  if (d.kind === "table") return `table:${imp.module}.${imp.name}:${d.tableType.elemType}:${formatTableLimits(d.tableType.limits)}`;
  if (d.kind === "memory") return `memory:${imp.module}.${imp.name}:${formatMemoryLimits(d.memoryType.limits)}`;
  return `global:${imp.module}.${imp.name}:${d.globalType.mutable ? "mut" : "const"}:${d.globalType.valType}`;
}

function formatTable(t: WasmTableType): string {
  return `${t.elemType}:${formatTableLimits(t.limits)}`;
}

function formatGlobal(g: WasmDecodedGlobal): string {
  return `${g.globalType.mutable ? "mut" : "const"}:${g.globalType.valType}=${formatExpr(g.init)}`;
}

function formatExport(ex: WasmExport): string {
  return `${ex.kind}:${ex.name}=${String(ex.index)}`;
}

function formatElement(el: WasmDecodedElement): string {
  let head = `f=${String(el.flags)}`;
  if (el.mode === "active") {
    head += `:active:t=${String(el.tableIndex ?? 0)}:off=${formatExpr(el.offsetExpr ?? [])}`;
  } else {
    head += `:${el.mode}`;
  }
  head += `:${el.refType}`;
  if (el.initExprs !== null) {
    const items: string[] = [];
    for (let i = 0; i < el.initExprs.length; i++) {
      items.push(formatExpr(el.initExprs[i] as WasmInsn[]));
    }
    return `${head}:[${items.join(",")}]`;
  }
  const indices = el.funcIndices ?? [];
  return `${head}:[${indices.map((n) => String(n)).join(",")}]`;
}

function formatData(seg: WasmDecodedDataSegment): string {
  let head = `f=${String(seg.flags)}`;
  if (seg.mode === "passive") {
    head += ":passive";
  } else {
    head += `:active:m=${String(seg.memoryIndex ?? 0)}:off=${formatExpr(seg.offsetExpr ?? [])}`;
  }
  return `${head}@${String(seg.dataOffset)}:${String(seg.dataLength)}`;
}

function compareStringLists(
  out: WasmDisagreement[],
  field: WasmDisagreementField,
  ours: readonly string[],
  oracle: readonly string[],
): void {
  if (ours.length !== oracle.length) {
    out.push({ offset: 0, field, ours: ours.length, oracle: oracle.length });
    return;
  }
  for (let i = 0; i < ours.length; i++) {
    const a = ours[i] as string;
    const b = oracle[i] as string;
    if (a !== b) {
      out.push({ offset: i, field, ours: a, oracle: b });
    }
  }
}

/** Compares instruction streams produced by `decode.ts` and `oracle.ts`. */
export function compareWasmInsns(
  ours: readonly WasmInsn[],
  oracle: readonly WasmOracleInsn[],
): WasmDisagreement[] {
  const out: WasmDisagreement[] = [];
  if (ours.length !== oracle.length) {
    out.push({ offset: 0, field: "count", ours: ours.length, oracle: oracle.length });
    return out;
  }
  for (let i = 0; i < ours.length; i++) {
    const a = ours[i] as WasmInsn;
    const b = oracle[i] as WasmOracleInsn;
    if (a.offset !== b.offset) {
      out.push({ offset: a.offset, field: "offset", ours: a.offset, oracle: b.offset });
      continue;
    }
    if (a.length !== b.length) {
      out.push({ offset: a.offset, field: "length", ours: a.length, oracle: b.length });
      continue;
    }
    if (a.mnemonic !== b.mnemonic) {
      out.push({ offset: a.offset, field: "mnemonic", ours: a.mnemonic, oracle: b.mnemonic });
      continue;
    }
    const ourOps = formatWasmImmediate(a.imm);
    if (ourOps !== b.operands) {
      out.push({ offset: a.offset, field: "operands", ours: ourOps, oracle: b.operands });
    }
  }
  return out;
}

/** Compares full decoded `.wasm` modules produced by `decode.ts` and `oracle.ts`. */
export function compareWasmModules(
  ours: WasmDecodedModule,
  oracle: WasmOracleModule,
): WasmDisagreement[] {
  const out: WasmDisagreement[] = [];

  if (ours.sections.length !== oracle.sections.length) {
    out.push({ offset: 0, field: "section", ours: ours.sections.length, oracle: oracle.sections.length });
  } else {
    for (let i = 0; i < ours.sections.length; i++) {
      const a = ours.sections[i] as WasmDecodedSection;
      const b = oracle.sections[i] as WasmOracleSection;
      const aDesc = `${String(a.id)}:${a.name}@${String(a.offset)}:${String(a.sizeOffset)}+${String(a.sizeLength)}->${String(a.payloadOffset)}+${String(a.payloadSize)}`;
      const bDesc = `${String(b.id)}:${b.name}@${String(b.offset)}:${String(b.sizeOffset)}+${String(b.sizeLength)}->${String(b.payloadOffset)}+${String(b.payloadSize)}`;
      if (aDesc !== bDesc) {
        out.push({ offset: a.offset, field: "section", ours: aDesc, oracle: bDesc });
      }
    }
  }

  compareStringLists(
    out,
    "custom",
    ours.customSections.map((c) => `${c.name}@${String(c.payloadOffset)}:${String(c.payloadSize)}`),
    oracle.customSummaries,
  );
  compareStringLists(out, "type", ours.types.map(formatFuncType), oracle.typeSummaries);
  compareStringLists(out, "import", ours.imports.map(formatImport), oracle.importSummaries);
  compareStringLists(
    out,
    "function",
    ours.functions.map((f) => String(f)),
    oracle.functionTypeIndices.map((f) => String(f)),
  );
  compareStringLists(out, "table", ours.tables.map(formatTable), oracle.tableSummaries);
  compareStringLists(out, "memory", ours.memories.map((m) => formatMemoryLimits(m.limits)), oracle.memorySummaries);
  compareStringLists(out, "global", ours.globals.map(formatGlobal), oracle.globalSummaries);
  compareStringLists(out, "export", ours.exports.map(formatExport), oracle.exportSummaries);

  if (ours.start !== oracle.start) {
    out.push({
      offset: 0,
      field: "start",
      ours: ours.start === null ? "none" : String(ours.start),
      oracle: oracle.start === null ? "none" : String(oracle.start),
    });
  }

  compareStringLists(out, "element", ours.elements.map(formatElement), oracle.elementSummaries);

  if (ours.dataCount !== oracle.dataCount) {
    out.push({
      offset: 0,
      field: "data_count",
      ours: ours.dataCount === null ? "none" : String(ours.dataCount),
      oracle: oracle.dataCount === null ? "none" : String(oracle.dataCount),
    });
  }

  if (ours.codes.length !== oracle.codes.length) {
    out.push({ offset: 0, field: "code", ours: ours.codes.length, oracle: oracle.codes.length });
  } else {
    for (let i = 0; i < ours.codes.length; i++) {
      const a = ours.codes[i] as WasmDecodedCodeBody;
      const b = oracle.codes[i] as WasmOracleCodeBody;
      const aHdr = `f${String(a.funcIndex)}:${String(a.sizeOffset)}+${String(a.sizeLength)}=${String(a.bodySize)}@${String(a.bodyOffset)}:${String(a.instructionsOffset)}`;
      const bHdr = `f${String(b.funcIndex)}:${String(b.sizeOffset)}+${String(b.sizeLength)}=${String(b.bodySize)}@${String(b.bodyOffset)}:${String(b.instructionsOffset)}`;
      if (aHdr !== bHdr) {
        out.push({ offset: a.sizeOffset, field: "code", ours: aHdr, oracle: bHdr });
        continue;
      }
      const ourLocals = a.locals.map((l) => `${String(l.count)}x${l.valType}`).join(",");
      if (ourLocals !== b.localsSummary) {
        out.push({ offset: a.bodyOffset, field: "locals", ours: ourLocals, oracle: b.localsSummary });
        continue;
      }
      const insnDiffs = compareWasmInsns(a.insns, b.insns);
      for (let j = 0; j < insnDiffs.length; j++) {
        out.push(insnDiffs[j] as WasmDisagreement);
      }
    }
  }

  compareStringLists(out, "data", ours.data.map(formatData), oracle.dataSummaries);
  return out;
}

/**
 * Runs both independent pure-TS decoders on an instruction stream and verifies exact
 * agreement on every instruction offset, length, mnemonic, and immediate operand.
 */
export function crossCheckWasmInstructions(
  bytes: readonly number[],
  ours?: readonly WasmInsn[],
  options: WasmInsnDecodeOptions = {},
): WasmCrossCheckResult {
  let primaryInsns: readonly WasmInsn[];
  if (ours !== undefined) {
    primaryInsns = ours;
  } else {
    const primary = decodeWasmInstructions(bytes, options);
    const secondary = decodeWasmInstructionsWithOracle(bytes, options);
    if (primary.ok === false) {
      if (secondary.ok) {
        const diff: WasmDisagreement = {
          offset: primary.offset,
          field: "verdict",
          ours: `refused (${primary.code})`,
          oracle: `accepted (${String(secondary.insns.length)} insns)`,
        };
        return {
          ok: false,
          code: "decoder-disagreement",
          message: `decoders disagree on acceptance at offset ${String(primary.offset)}: primary refused (${primary.code}), oracle accepted`,
          disagreements: [diff],
        };
      }
      return {
        ok: false,
        code: primary.code,
        message: primary.message,
        disagreements: [],
      };
    }
    if (secondary.ok === false) {
      return {
        ok: false,
        code: "oracle-failed",
        message: `the second wasm decoder refused bytes at offset ${String(secondary.offset)}: ${secondary.message}`,
        disagreements: [
          {
            offset: secondary.offset,
            field: "verdict",
            ours: `accepted (${String(primary.insns.length)} insns)`,
            oracle: `refused (${secondary.code})`,
          },
        ],
      };
    }
    const diffs = compareWasmInsns(primary.insns, secondary.insns);
    if (diffs.length > 0) {
      const first = diffs[0] as WasmDisagreement;
      return {
        ok: false,
        code: "decoder-disagreement",
        message: `wasm decoders disagree at offset ${String(first.offset)} on ${first.field}: ours ${String(first.ours)}, oracle ${String(first.oracle)}`,
        disagreements: diffs,
      };
    }
    return {
      ok: true,
      oracle: WASM_ORACLE_NAME,
      checkedInstructions: primary.insns.length,
      checkedSections: 0,
      checkedFunctions: 0,
    };
  }

  const secondary = decodeWasmInstructionsWithOracle(bytes, options);
  if (secondary.ok === false) {
    return {
      ok: false,
      code: "oracle-failed",
      message: `the second wasm decoder refused bytes at offset ${String(secondary.offset)}: ${secondary.message}`,
      disagreements: [],
    };
  }
  const diffs = compareWasmInsns(primaryInsns, secondary.insns);
  if (diffs.length > 0) {
    const first = diffs[0] as WasmDisagreement;
    return {
      ok: false,
      code: "decoder-disagreement",
      message: `wasm decoders disagree at offset ${String(first.offset)} on ${first.field}: ours ${String(first.ours)}, oracle ${String(first.oracle)}`,
      disagreements: diffs,
    };
  }
  return {
    ok: true,
    oracle: WASM_ORACLE_NAME,
    checkedInstructions: primaryInsns.length,
    checkedSections: 0,
    checkedFunctions: 0,
  };
}

/**
 * Runs both independent pure-TS decoders on a complete `.wasm` module and verifies exact
 * agreement on every section, metadata entry, function slot header, local declaration, and
 * instruction.
 */
export function crossCheckWasmModule(
  bytes: readonly number[],
  ours?: WasmDecodedModule,
  options: WasmModuleDecodeOptions = {},
): WasmCrossCheckResult {
  let primaryMod: WasmDecodedModule;
  if (ours !== undefined) {
    primaryMod = ours;
  } else {
    const primary = decodeWasmModule(bytes, options);
    const secondary = decodeWasmModuleWithOracle(bytes, options);
    if (primary.ok === false) {
      if (secondary.ok) {
        const diff: WasmDisagreement = {
          offset: primary.offset,
          field: "verdict",
          ours: `refused (${primary.code})`,
          oracle: `accepted (${String(secondary.module.sections.length)} sections)`,
        };
        return {
          ok: false,
          code: "decoder-disagreement",
          message: `wasm module decoders disagree on acceptance at offset ${String(primary.offset)}: primary refused (${primary.code}), oracle accepted`,
          disagreements: [diff],
        };
      }
      return {
        ok: false,
        code: primary.code,
        message: primary.message,
        disagreements: [],
      };
    }
    if (secondary.ok === false) {
      return {
        ok: false,
        code: "oracle-failed",
        message: `the second wasm decoder refused module at offset ${String(secondary.offset)}: ${secondary.message}`,
        disagreements: [
          {
            offset: secondary.offset,
            field: "verdict",
            ours: `accepted (${String(primary.module.sections.length)} sections)`,
            oracle: `refused (${secondary.code})`,
          },
        ],
      };
    }
    const diffs = compareWasmModules(primary.module, secondary.module);
    if (diffs.length > 0) {
      const first = diffs[0] as WasmDisagreement;
      return {
        ok: false,
        code: "decoder-disagreement",
        message: `wasm module decoders disagree at offset ${String(first.offset)} on ${first.field}: ours ${String(first.ours)}, oracle ${String(first.oracle)}`,
        disagreements: diffs,
      };
    }
    let totalInsns = 0;
    for (let i = 0; i < primary.module.codes.length; i++) {
      totalInsns += (primary.module.codes[i] as WasmDecodedCodeBody).insns.length;
    }
    return {
      ok: true,
      oracle: WASM_ORACLE_NAME,
      checkedInstructions: totalInsns,
      checkedSections: primary.module.sections.length,
      checkedFunctions: primary.module.codes.length,
    };
  }

  const secondary = decodeWasmModuleWithOracle(bytes, options);
  if (secondary.ok === false) {
    return {
      ok: false,
      code: "oracle-failed",
      message: `the second wasm decoder refused module at offset ${String(secondary.offset)}: ${secondary.message}`,
      disagreements: [],
    };
  }
  const diffs = compareWasmModules(primaryMod, secondary.module);
  if (diffs.length > 0) {
    const first = diffs[0] as WasmDisagreement;
    return {
      ok: false,
      code: "decoder-disagreement",
      message: `wasm module decoders disagree at offset ${String(first.offset)} on ${first.field}: ours ${String(first.ours)}, oracle ${String(first.oracle)}`,
      disagreements: diffs,
    };
  }
  let totalInsns = 0;
  for (let i = 0; i < primaryMod.codes.length; i++) {
    totalInsns += (primaryMod.codes[i] as WasmDecodedCodeBody).insns.length;
  }
  return {
    ok: true,
    oracle: WASM_ORACLE_NAME,
    checkedInstructions: totalInsns,
    checkedSections: primaryMod.sections.length,
    checkedFunctions: primaryMod.codes.length,
  };
}
