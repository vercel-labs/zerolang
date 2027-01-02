/**
 * Compares our primary WebAssembly decoder (`src/wasm/decode.ts`) against `wasm-tools 1.264.0 dump`
 * on instruction count, byte offsets, lengths, canonical mnemonics, immediate operands,
 * and module section layout.
 */
import type { WasmDecodedCodeBody, WasmDecodedModule, WasmDecodedSection, WasmImmediate, WasmInsn } from "../../src/wasm/decode.ts";
import { formatWasmImmediate } from "../../src/wasm/cross-check.ts";
import type { WasmToolsDumpResult, WasmToolsFunction, WasmToolsInsn, WasmToolsSection } from "./oracle.ts";

export type WasmThirdDisagreement = {
  source: string;
  offset: number;
  field: "section-count" | "section" | "func-count" | "insn-count" | "offset" | "length" | "mnemonic" | "operands" | "outside-rejects";
  ours: string | number;
  outside: string | number;
  message: string;
};

/** Maps our canonical Wasm spec mnemonic + immediate kind to `wasm-tools 1.264.0 dump` opName. */
function expectedWasmToolsOpName(insn: WasmInsn): string {
  if (insn.imm.kind === "select_typed") {
    return insn.imm.valTypes.length === 1 ? "typed_select" : "typed_select_multi";
  }
  return insn.mnemonic.replaceAll(".", "_");
}

function hex32(n: number): string {
  return (n >>> 0).toString(16).padStart(8, "0");
}

function signedI64DecimalToHex(text: string): string | null {
  if (/^-?[0-9]+$/.test(text) === false) return null;
  let v = BigInt(text);
  if (v < 0n) {
    v = (1n << 64n) + v;
  }
  return "0x" + v.toString(16).padStart(16, "0");
}

function unsignedU64DecimalToHex(text: string): string | null {
  if (/^[0-9]+$/.test(text) === false) return null;
  return "0x" + BigInt(text).toString(16).padStart(16, "0");
}

function normalizeValTypeToken(tok: string): string {
  const lower = tok.trim().toLowerCase();
  if (lower === "i32" || lower === "i64" || lower === "f32" || lower === "f64" || lower === "v128") {
    return lower;
  }
  if (lower === "funcref" || lower === "func") return "funcref";
  if (lower === "externref" || lower === "extern") return "externref";
  return lower;
}

/**
 * Parses `wasm-tools 1.264.0 dump` operand text into the exact canonical operand string
 * produced by `formatWasmImmediate(insn.imm)`, returning `null` when unrecognized.
 */
export function normalizeWasmToolsOperands(imm: WasmImmediate, rest: string): string | null {
  switch (imm.kind) {
    case "none":
      if (rest === "" || rest === "ordering:SeqCst") return "";
      return rest;
    case "blocktype": {
      if (rest === "blockty:Empty") return "empty";
      const tyMatch = /^blockty:Type\(([^)]+)\)$/.exec(rest);
      if (tyMatch !== null) return normalizeValTypeToken(tyMatch[1] as string);
      const fnMatch = /^blockty:FuncType\(([0-9]+)\)$/.exec(rest);
      if (fnMatch !== null) return `type=${fnMatch[1] as string}`;
      return null;
    }
    case "u32": {
      const m = /^[a-z_]+:([0-9]+)$/.exec(rest);
      return m === null ? null : (m[1] as string);
    }
    case "br_table": {
      const m = /^targets:BrTable\s*\{\s*count:\s*[0-9]+,\s*default:\s*([0-9]+),\s*targets:\s*\[([^\]]*)\]\s*\}$/.exec(rest);
      if (m === null) return null;
      const items = (m[2] as string).trim();
      const joined = items.length === 0 ? "" : items.split(/\s*,\s*/).join(",");
      return `targets=[${joined}] default=${m[1] as string}`;
    }
    case "call_indirect": {
      const m = /^type_index:([0-9]+)\s+table_index:([0-9]+)$/.exec(rest);
      return m === null ? null : `type=${m[1] as string} table=${m[2] as string}`;
    }
    case "select_typed": {
      const single = /^ty:(.+)$/.exec(rest);
      if (single !== null) {
        return `types=[${normalizeValTypeToken(single[1] as string)}]`;
      }
      const multi = /^tys:\[([^\]]*)\]$/.exec(rest);
      if (multi !== null) {
        const raw = (multi[1] as string).trim();
        const list = raw.length === 0 ? [] : raw.split(/\s*,\s*/).map(normalizeValTypeToken);
        return `types=[${list.join(",")}]`;
      }
      return null;
    }
    case "memarg": {
      const m = /^memarg:MemArg\s*\{\s*align:\s*([0-9]+),[^}]*offset:\s*([0-9]+),[^}]*\}/.exec(rest);
      if (m === null) return null;
      const memMatch = /\b(?:target:\s*Memory\(([0-9]+)\)|memory:\s*([0-9]+))/.exec(rest);
      const memNum = memMatch !== null ? (memMatch[1] ?? memMatch[2] ?? "0") : "0";
      const memPrefix = memNum !== "0" ? `mem=${memNum} ` : "";
      const offDec = m[2] as string;
      const offNorm = BigInt(offDec) > 0xffffffffn ? (unsignedU64DecimalToHex(offDec) ?? offDec) : offDec;
      return `${memPrefix}align=${m[1] as string} offset=${offNorm}`;
    }
    case "memarg_lane": {
      const m = /^memarg:MemArg\s*\{\s*align:\s*([0-9]+),[^}]*offset:\s*([0-9]+),[^}]*\}\s+lane:([0-9]+)$/.exec(rest);
      if (m === null) return null;
      const memMatch = /\b(?:target:\s*Memory\(([0-9]+)\)|memory:\s*([0-9]+))/.exec(rest);
      const memNum = memMatch !== null ? (memMatch[1] ?? memMatch[2] ?? "0") : "0";
      const memPrefix = memNum !== "0" ? `mem=${memNum} ` : "";
      const offDec = m[2] as string;
      const offNorm = BigInt(offDec) > 0xffffffffn ? (unsignedU64DecimalToHex(offDec) ?? offDec) : offDec;
      return `${memPrefix}align=${m[1] as string} offset=${offNorm} lane=${m[3] as string}`;
    }
    case "mem_zero": {
      const m = /^mem:([0-9]+)$/.exec(rest);
      return m === null ? null : `mem=${m[1] as string}`;
    }
    case "mem_copy": {
      const m = /^dst_mem:([0-9]+)\s+src_mem:([0-9]+)$/.exec(rest);
      return m === null ? null : `dst=${m[1] as string} src=${m[2] as string}`;
    }
    case "mem_init": {
      const m = /^data_index:([0-9]+)\s+mem:([0-9]+)$/.exec(rest);
      return m === null ? null : `data=${m[1] as string} mem=${m[2] as string}`;
    }
    case "u32_pair": {
      const m = /^[a-z_]+:([0-9]+)\s+[a-z_]+:([0-9]+)$/.exec(rest);
      return m === null ? null : `${m[1] as string},${m[2] as string}`;
    }
    case "i32": {
      const m = /^value:(-?[0-9]+)$/.exec(rest);
      return m === null ? null : (m[1] as string);
    }
    case "i64": {
      const m = /^value:(-?[0-9]+)$/.exec(rest);
      return m === null ? null : signedI64DecimalToHex(m[1] as string);
    }
    case "f32": {
      const m = /^value:Ieee32\(([0-9]+)\)$/.exec(rest);
      if (m === null) return null;
      return "f32:0x" + hex32(Number(m[1] as string));
    }
    case "f64": {
      const m = /^value:Ieee64\(([0-9]+)\)$/.exec(rest);
      if (m === null) return null;
      const hex = unsignedU64DecimalToHex(m[1] as string);
      return hex === null ? null : "f64:" + hex;
    }
    case "reftype": {
      const m = /ty:\s*(Func|Extern)/.exec(rest);
      if (m === null) return null;
      return (m[1] as string) === "Func" ? "funcref" : "externref";
    }
    case "v128": {
      const m = /^value:V128\(\[([^\]]+)\]\)$/.exec(rest);
      if (m === null) return null;
      const parts = (m[1] as string).split(/\s*,\s*/).map((s) => Number(s).toString(16).padStart(2, "0"));
      return "v128:" + parts.join("");
    }
    case "shuffle": {
      const m = /^lanes:\[([^\]]+)\]$/.exec(rest);
      if (m === null) return null;
      return "lanes=" + (m[1] as string).split(/\s*,\s*/).join(",");
    }
    case "lane": {
      const m = /^lane:([0-9]+)$/.exec(rest);
      return m === null ? null : "lane=" + (m[1] as string);
    }
  }
}

export function compareInsnsAgainstWasmTools(
  source: string,
  ours: readonly WasmInsn[],
  outside: readonly WasmToolsInsn[],
): WasmThirdDisagreement[] {
  const diffs: WasmThirdDisagreement[] = [];
  if (ours.length !== outside.length) {
    diffs.push({
      source,
      offset: 0,
      field: "insn-count",
      ours: ours.length,
      outside: outside.length,
      message: `${source}: instruction count differs (ours ${String(ours.length)}, wasm-tools ${String(outside.length)})`,
    });
    return diffs;
  }
  for (let i = 0; i < ours.length; i++) {
    const a = ours[i] as WasmInsn;
    const b = outside[i] as WasmToolsInsn;
    if (a.offset !== b.offset) {
      diffs.push({
        source,
        offset: a.offset,
        field: "offset",
        ours: a.offset,
        outside: b.offset,
        message: `${source} at offset ${String(a.offset)}: offset differs (ours ${String(a.offset)}, wasm-tools ${String(b.offset)})`,
      });
      continue;
    }
    if (a.length !== b.length) {
      diffs.push({
        source,
        offset: a.offset,
        field: "length",
        ours: a.length,
        outside: b.length,
        message: `${source} at offset ${String(a.offset)} (${a.bytesHex}): length differs (ours ${String(a.length)}, wasm-tools ${String(b.length)})`,
      });
      continue;
    }
    const expOp = expectedWasmToolsOpName(a);
    if (expOp !== b.opName) {
      diffs.push({
        source,
        offset: a.offset,
        field: "mnemonic",
        ours: expOp,
        outside: b.opName,
        message: `${source} at offset ${String(a.offset)} (${a.bytesHex}): mnemonic differs (ours ${expOp}, wasm-tools ${b.opName})`,
      });
      continue;
    }
    const ourOps = formatWasmImmediate(a.imm);
    const theirOps = normalizeWasmToolsOperands(a.imm, b.rest);
    if (theirOps === null || ourOps !== theirOps) {
      diffs.push({
        source,
        offset: a.offset,
        field: "operands",
        ours: ourOps,
        outside: theirOps ?? `unparsed(${b.rest})`,
        message: `${source} at offset ${String(a.offset)} (${a.mnemonic}): operands differ (ours "${ourOps}", wasm-tools "${theirOps ?? b.rest}")`,
      });
    }
  }
  return diffs;
}

export function compareModuleAgainstWasmTools(
  source: string,
  ours: WasmDecodedModule,
  outside: Extract<WasmToolsDumpResult, { ok: true }>,
): WasmThirdDisagreement[] {
  const diffs: WasmThirdDisagreement[] = [];

  if (ours.sections.length !== outside.sections.length) {
    diffs.push({
      source,
      offset: 0,
      field: "section-count",
      ours: ours.sections.length,
      outside: outside.sections.length,
      message: `${source}: section count differs (ours ${String(ours.sections.length)}, wasm-tools ${String(outside.sections.length)})`,
    });
  } else {
    for (let i = 0; i < ours.sections.length; i++) {
      const a = ours.sections[i] as WasmDecodedSection;
      const b = outside.sections[i] as WasmToolsSection;
      if (a.offset !== b.offset || a.name !== b.name) {
        diffs.push({
          source,
          offset: a.offset,
          field: "section",
          ours: `${a.name}@${String(a.offset)}`,
          outside: `${b.name}@${String(b.offset)}`,
          message: `${source}: section ${String(i)} differs (ours ${a.name}@${String(a.offset)}, wasm-tools ${b.name}@${String(b.offset)})`,
        });
      }
    }
  }

  if (ours.codes.length !== outside.functions.length) {
    diffs.push({
      source,
      offset: 0,
      field: "func-count",
      ours: ours.codes.length,
      outside: outside.functions.length,
      message: `${source}: function body count differs (ours ${String(ours.codes.length)}, wasm-tools ${String(outside.functions.length)})`,
    });
    return diffs;
  }

  for (let i = 0; i < ours.codes.length; i++) {
    const a = ours.codes[i] as WasmDecodedCodeBody;
    const b = outside.functions[i] as WasmToolsFunction;
    const fnDiffs = compareInsnsAgainstWasmTools(`${source}#func${String(i)}`, a.insns, b.insns);
    for (let j = 0; j < fnDiffs.length; j++) {
      diffs.push(fnDiffs[j] as WasmThirdDisagreement);
    }
  }

  return diffs;
}
