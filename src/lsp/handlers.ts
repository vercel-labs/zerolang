/**
 * What `zero lsp` answers, from the bytes a document holds and the annotations it
 * writes. Every read goes through the same analyses the command line uses:
 * `parseHexWithMap` frames the lines, `checkOffsets` compares the rulers and branch
 * comments with the bytes, `verifyLeaf` decides whether each code region is a verifiable
 * leaf, `decodeWithOracle` renders an instruction's mnemonic, `leafFlow` reads the state
 * the verifier proved before it, and `previewLengthChanges` names the displacement bytes a
 * length change would need. Nothing here writes a file, changes a byte, or keeps state
 * beyond the open documents.
 *
 * Positions follow the LSP: a line and a character, both zero-based, with the character
 * counted in the line as written. Hex sources are ASCII, and the ruler and comment
 * syntax the byte view defines is ASCII too, so a character index is a byte index of the
 * source text.
 *
 * A hover describes bytes, never the author's intent: it names the decoded instruction,
 * the byte offset it starts at, its length, the line it sits on, the state the verifier
 * proved there, and the displacements a length change of it would move. A code action and
 * a `zero.offsetPreview` request answer with the same field table, and neither carries an
 * edit: the bytes belong to the author.
 */
import { archById, DEFAULT_ARCH, type ArchDescriptor } from "../arch/descriptor.ts";
import { WASM_ARCHS } from "../arch/targets.ts";
import {
  decodeOracleForArch,
  defaultProfileForArch,
  rebaseOperandsForArch,
} from "../arch/dispatch.ts";
import type { OracleInsn } from "../arch/insn.ts";
import { checkOffsets, type OffsetProblem } from "../lint/offsets.ts";
import {
  PREVIEW_DELTAS,
  previewLengthChanges,
  relocatedReport,
  type RelocatedReport,
} from "../offset/preview.ts";
import { proposeOffsets } from "../offset/propose.ts";
import { leafFlow, flowLines, type FlowReport } from "../verify/flow.ts";
import { verifyLeaf } from "../verify/index.ts";
import { commentIndex, parseHexInput, type ParseError } from "../verify/parse-hex.ts";
import { parseHexWithMap, type ByteSourceMap, type SourceLine } from "../verify/source-map.ts";
import { decodeWasmModule, type WasmDecodedSection, type WasmInsn } from "../wasm/decode.ts";
import {
  isWasm64Target,
  isWasmTarget,
  isWasmThreadsTarget,
  WASM32_LEAF_PROFILE,
  wasmProfilesForTarget,
} from "../wasm/targets.ts";
import type { WasmTargetId } from "../wasm/types.ts";
import { verifyWasmModuleLeaf } from "../wasm/verify-leaf.ts";

export type Position = { line: number; character: number };
export type Range = { start: Position; end: Position };
export type Location = { uri: string; range: Range };

/** An LSP diagnostic. `severity` 1 is an error and 2 is a warning. */
export type Diagnostic = {
  range: Range;
  severity: number;
  source: string;
  code: string;
  message: string;
};

export type Hover = {
  contents: { kind: "markdown"; value: string };
  range: Range;
};

/** One open document, as `didOpen` and `didChange` last wrote it. */
export type Document = {
  uri: string;
  text: string;
  version: number;
  /** Cached byte map for `text`: `undefined` until parsed, `null` when hex does not parse. */
  map?: ByteSourceMap | null;
};

/** Everything this module says about one document. */
export type Analysis = {
  map: ByteSourceMap | null;
  parseError: ParseError | null;
  problems: OffsetProblem[];
};

const SOURCE = "zero";

/** The command a code action runs, and the one `workspace/executeCommand` answers. */
export const PREVIEW_COMMAND = "zero.offsetPreview";

/**
 * The length changes a hover previews. Any length change moves the same set of fields,
 * because a field moves when the ends of its transfer fall on different sides of the
 * span, which does not depend on the size of the change. One byte either way is therefore
 * enough to show what a change costs, and the code actions and the command cover the rest.
 */
const HOVER_DELTAS: readonly number[] = [-1, 1];
const HOVER_DELTAS_ARM64: readonly number[] = [-4, 4];
const PREVIEW_DELTAS_ARM64: readonly number[] = [-8, -4, 4, 8];

export type UnsupportedDocumentTarget = {
  target: string;
  line: number;
  lineLength: number;
};

/**
 * Returns the declared target and 0-based header line when a document declares a WebAssembly
 * `; target: <id>` or `# target: <id>` header (which `zero lsp` does not support), or null.
 */
export function unsupportedWasmTargetForDocument(text: string): UnsupportedDocumentTarget | null {
  let start = 0;
  let lineIdx = 0;
  while (start <= text.length) {
    const nl = text.indexOf("\n", start);
    const end = nl < 0 ? text.length : nl;
    const rawLine = text.slice(start, end).replace(/\r$/, "");
    const trimmed = rawLine.trim();
    if (trimmed !== "") {
      if (trimmed.startsWith(";") || trimmed.startsWith("#")) {
        const body = trimmed.slice(1).trim();
        const lower = body.toLowerCase();
        if (lower.startsWith("target:")) {
          const value = body.slice("target:".length).trim();
          const isWasmArch = (WASM_ARCHS as readonly string[]).indexOf(value) >= 0;
          if (isWasmArch || isWasmTarget(value)) {
            return { target: value, line: lineIdx, lineLength: rawLine.length };
          }
          return null;
        }
      } else {
        break;
      }
    }
    if (nl < 0) {
      break;
    }
    start = nl + 1;
    lineIdx += 1;
  }
  return null;
}

/**
 * Resolves a WebAssembly target name (canonical `wasm32-*` / `wasm64-*` or short `wasm32` / `wasm64`
 * alias) to its canonical `WasmTargetId`, or `null` if not a WebAssembly target.
 */
export function resolveLspWasmTarget(value: string): WasmTargetId | null {
  const trimmed = value.trim();
  if (trimmed === "wasm32") return "wasm32-core";
  if (trimmed === "wasm64") return "wasm64-core";
  if (trimmed === "wasm32-threads") return "wasm32-core-threads";
  if (trimmed === "wasm64-threads") return "wasm64-core-threads";
  return isWasmTarget(trimmed) ? trimmed : null;
}

/**
 * Resolves a document's WebAssembly target from a leading `; target: <id>` / `# target: <id>`
 * header, falling back to `fallbackWasmTarget`, or auto-detecting raw WebAssembly binary magic
 * (`00 61 73 6d`) when no explicit native target header is present.
 */
export function wasmTargetForDocument(
  text: string,
  fallbackWasmTarget: WasmTargetId | null = null,
): WasmTargetId | null {
  let start = 0;
  while (start <= text.length) {
    const nl = text.indexOf("\n", start);
    const end = nl < 0 ? text.length : nl;
    const trimmed = text.slice(start, end).trim();
    if (trimmed !== "") {
      if (trimmed.startsWith(";") || trimmed.startsWith("#")) {
        const body = trimmed.slice(1).trim();
        const lower = body.toLowerCase();
        if (lower.startsWith("target:")) {
          const value = body.slice("target:".length).trim();
          const wasm = resolveLspWasmTarget(value);
          if (wasm !== null) return wasm;
          if (archById(value) !== null) return null;
        }
      } else {
        break;
      }
    }
    if (nl < 0) break;
    start = nl + 1;
  }
  if (fallbackWasmTarget !== null) return fallbackWasmTarget;
  // Auto-detect raw WASM magic (`00 61 73 6d`) when no explicit native target header was written.
  const parsed = parseHexInput(text);
  if (
    parsed.ok &&
    parsed.bytes.length >= 4 &&
    parsed.bytes[0] === 0x00 &&
    parsed.bytes[1] === 0x61 &&
    parsed.bytes[2] === 0x73 &&
    parsed.bytes[3] === 0x6d
  ) {
    return "wasm32-core";
  }
  return null;
}

function formatWasmInsnHover(insn: WasmInsn): string {
  const imm = insn.imm;
  switch (imm.kind) {
    case "none":
      return insn.mnemonic;
    case "u32":
      return insn.mnemonic + " " + String(imm.value);
    case "i32":
      return insn.mnemonic + " " + String(imm.value);
    case "i64":
      return insn.mnemonic + " 0x" + ((imm.hi >>> 0).toString(16).padStart(8, "0")) + ((imm.lo >>> 0).toString(16).padStart(8, "0"));
    case "f32":
      return insn.mnemonic + " 0x" + (imm.bits >>> 0).toString(16).padStart(8, "0");
    case "f64":
      return insn.mnemonic + " 0x" + (imm.hi >>> 0).toString(16).padStart(8, "0") + (imm.lo >>> 0).toString(16).padStart(8, "0");
    case "blocktype":
      return insn.mnemonic;
    case "call_indirect":
      return insn.mnemonic + " type=" + String(imm.typeIndex) + " table=" + String(imm.tableIndex);
    case "memarg":
      return (
        insn.mnemonic +
        (imm.memIdx === 0 ? "" : " mem=" + String(imm.memIdx)) +
        " align=" +
        String(imm.align) +
        " offset=" +
        String(imm.offset)
      );
    case "br_table":
      return insn.mnemonic + " [" + imm.targets.join(", ") + "] default=" + String(imm.defaultTarget);
    case "lane":
      return insn.mnemonic + " " + String(imm.lane);
    case "mem_zero":
      return imm.memIdx === 0 ? insn.mnemonic : insn.mnemonic + " " + String(imm.memIdx);
    case "mem_copy":
      return imm.dstMemIdx === 0 && imm.srcMemIdx === 0
        ? insn.mnemonic
        : insn.mnemonic + " " + String(imm.dstMemIdx) + " " + String(imm.srcMemIdx);
    case "mem_init":
      return imm.memIdx === 0
        ? insn.mnemonic + " " + String(imm.dataIndex)
        : insn.mnemonic + " " + String(imm.dataIndex) + " " + String(imm.memIdx);
    default:
      return insn.mnemonic;
  }
}

function parseLineRulerOffset(rawText: string): number | null {
  const comment = commentIndex(rawText);
  const body = (comment < 0 ? rawText : rawText.slice(0, comment)).trim();
  const colon = body.indexOf(":");
  if (colon <= 0 || colon > 8) return null;
  const head = body.slice(0, colon).trim();
  const digits = head.startsWith("0x") || head.startsWith("0X") ? head.slice(2) : head;
  if (digits.length === 0 || !/^[0-9a-fA-F]+$/.test(digits)) return null;
  const val = parseInt(digits, 16);
  return Number.isSafeInteger(val) && val >= 0 ? val : null;
}

/**
 * Diagnostics for a WebAssembly `.hex` document: hex parse errors, ruler offset drift,
 * WebAssembly binary decode errors, and `verifyWasmModuleLeaf` refusal diagnostics.
 */
export function wasmDiagnosticsFromMap(
  text: string,
  map: ByteSourceMap | null,
  parseError: ParseError | null,
  wasmTarget: WasmTargetId,
): Diagnostic[] {
  const out: Diagnostic[] = [];
  if (parseError !== null) {
    const line = parseError.line > 0 ? parseError.line - 1 : 0;
    out.push({
      range: rangeOfLine(text, line),
      severity: 1,
      source: SOURCE,
      code: parseError.code,
      message: parseError.message,
    });
    return out;
  }
  if (map === null) return out;

  // Check rulers without decoding native branch comments.
  const sourceLines = map.sourceLines;
  let origin: number | null = null;
  for (let i = 0; i < map.lines.length; i++) {
    const rec = map.lines[i] as SourceLine;
    const ruler = parseLineRulerOffset(rec.rawText);
    if (ruler === null) continue;
    if (origin === null) {
      origin = ruler - rec.startByte;
    }
    const expected = origin + rec.startByte;
    if (ruler !== expected) {
      out.push({
        range: rangeOfLineFromLines(sourceLines, rec.line - 1),
        severity: 1,
        source: SOURCE,
        code: "ruler-mismatch",
        message: "ruler says 0x" + ruler.toString(16) + ", bytes are at 0x" + expected.toString(16),
      });
    }
  }

  if (map.bytes.length === 0) return out;
  const u8 = new Uint8Array(map.bytes.length);
  for (let i = 0; i < map.bytes.length; i++) u8[i] = map.bytes[i] as number;

  const decoded = decodeWasmModule(u8, {
    memory64: isWasm64Target(wasmTarget),
    threads: isWasmThreadsTarget(wasmTarget),
  });
  if (decoded.ok === false) {
    const off = decoded.offset >= 0 && decoded.offset < map.bytes.length ? decoded.offset : 0;
    out.push({
      range: rangeOfBytes(map, off, 1),
      severity: 1,
      source: SOURCE,
      code: "wasm-decode",
      message: decoded.message,
    });
    return out;
  }

  const profiles = wasmProfilesForTarget(wasmTarget);
  const profile = profiles.length > 0 ? profiles[0]! : WASM32_LEAF_PROFILE;
  const verdict = verifyWasmModuleLeaf(map.bytes, { profile });
  if (verdict.ok === false) {
    const rawOff = verdict.offset === null ? 0 : verdict.offset;
    const off = rawOff >= 0 && rawOff < map.bytes.length ? rawOff : 0;
    out.push({
      range: rangeOfBytes(map, off, 1),
      severity: 1,
      source: SOURCE,
      code: verdict.code,
      message: verdict.message,
    });
  }
  return out;
}

/**
 * Hover for a WebAssembly `.hex` document at `position`: shows the decoded WebAssembly
 * instruction (with immediates, function index, offset, length, and line), or module
 * header / section metadata when hovering outside a code body.
 */
export function wasmHoverAtMap(
  map: ByteSourceMap | null,
  position: Position,
  wasmTarget: WasmTargetId,
): Hover | null {
  if (map === null || map.bytes.length === 0) return null;
  const offset = offsetAt(map, position);
  if (offset === null) return null;

  const u8 = new Uint8Array(map.bytes.length);
  for (let i = 0; i < map.bytes.length; i++) u8[i] = map.bytes[i] as number;
  const decoded = decodeWasmModule(u8, {
    memory64: isWasm64Target(wasmTarget),
    threads: isWasmThreadsTarget(wasmTarget),
  });
  if (decoded.ok === false) return null;

  const record = lineOfOffset(map, offset);
  const line = record === null ? 0 : record.line;

  if (offset < 8) {
    const kind = offset < 4 ? "WebAssembly module magic (`\\0asm`)" : "WebAssembly binary version (`1`)";
    const start = offset < 4 ? 0 : 4;
    const len = 4;
    return {
      contents: {
        kind: "markdown",
        value: "`" + kind + "`\n\ntarget `" + wasmTarget + "`, offset " + String(start) + " (4 bytes), line " + String(line),
      },
      range: rangeOfBytes(map, start, len),
    };
  }

  for (let c = 0; c < decoded.module.codes.length; c++) {
    const body = decoded.module.codes[c]!;
    for (let j = 0; j < body.insns.length; j++) {
      const insn = body.insns[j] as WasmInsn;
      if (offset >= insn.offset && offset < insn.offset + insn.length) {
        const bytesHexParts: string[] = [];
        for (let b = 0; b < insn.length && insn.offset + b < map.bytes.length; b++) {
          bytesHexParts.push((map.bytes[insn.offset + b] as number).toString(16).padStart(2, "0"));
        }
        const disasm = formatWasmInsnHover(insn);
        const insnRec = lineOfOffset(map, insn.offset);
        const insnLine = insnRec === null ? line : insnRec.line;
        const md =
          "`" + disasm + "`\n\n" +
          "bytes " + bytesHexParts.join(" ") +
          " at offset " + String(insn.offset) +
          " (" + String(insn.length) + (insn.length === 1 ? " byte" : " bytes") + "), " +
          "func " + String(body.funcIndex) + ", target `" + wasmTarget + "`, line " + String(insnLine);
        return {
          contents: { kind: "markdown", value: md },
          range: rangeOfBytes(map, insn.offset, insn.length),
        };
      }
    }
  }

  for (let s = 0; s < decoded.module.sections.length; s++) {
    const sec = decoded.module.sections[s] as WasmDecodedSection;
    const secEnd = sec.payloadOffset + sec.payloadSize;
    if (offset >= sec.offset && offset < secEnd) {
      const md =
        "`wasm section " + sec.name + " (id " + String(sec.id) + ")`\n\n" +
        "payload offset " + String(sec.payloadOffset) + " (" + String(sec.payloadSize) + " bytes), " +
        "target `" + wasmTarget + "`, line " + String(line);
      return {
        contents: { kind: "markdown", value: md },
        range: rangeOfBytes(map, offset, 1),
      };
    }
  }

  return null;
}

/**
 * Resolves the target architecture for a document from a leading `; target: <id>` or
 * `# target: <id>` comment header, falling back to `fallback` when none is declared.
 */
export function archForDocument(text: string, fallback: ArchDescriptor = DEFAULT_ARCH): ArchDescriptor {
  let start = 0;
  while (start <= text.length) {
    const nl = text.indexOf("\n", start);
    const end = nl < 0 ? text.length : nl;
    const trimmed = text.slice(start, end).trim();
    if (trimmed !== "") {
      if (trimmed.startsWith(";") || trimmed.startsWith("#")) {
        const body = trimmed.slice(1).trim();
        const lower = body.toLowerCase();
        if (lower.startsWith("target:")) {
          const value = body.slice("target:".length).trim();
          const found = archById(value);
          if (found !== null) {
            return found;
          }
        }
      } else {
        break;
      }
    }
    if (nl < 0) {
      break;
    }
    start = nl + 1;
  }
  return fallback;
}

/** The characters a label name is written with, from `source-map.ts`. */
const WORD_CHARACTER = /[A-Za-z0-9_.]/;

/** Where the hex digits of a line end, and where each byte pair starts. */
type HexRegion = {
  /** Index in the raw line just past the region's last hex digit. */
  end: number;
  /** Index in the raw line of the first character of each byte. */
  bytes: number[];
};

/**
 * The hex region of one raw line, read with the same rules `parseHexInput` uses: the
 * comment starts at the first `;`, and a short prefix ending in `:` is a byte ruler.
 * This reads characters, not bytes, so a position in the written line can be turned into
 * a byte offset and back.
 */
function hexRegion(raw: string): HexRegion {
  const comment = commentIndex(raw);
  const body = comment < 0 ? raw : raw.slice(0, comment);
  const leading = body.length - body.trimStart().length;
  const trimmed = body.trim();
  let regionStart = leading;
  let text = trimmed;
  const colon = trimmed.indexOf(":");
  if (colon >= 0 && colon <= 18) {
    const head = trimmed.slice(0, colon).trim();
    const digits = head.startsWith("0x") ? head.slice(2) : head;
    if (digits.length > 0 && digits.length <= 16 && /^[0-9a-fA-F]+$/.test(digits)) {
      const val = parseInt(digits, 16);
      if (Number.isSafeInteger(val)) {
        regionStart = leading + colon + 1;
        text = trimmed.slice(colon + 1);
      }
    }
  }
  const inner = text.length - text.trimStart().length;
  const regionEnd = regionStart + text.trimEnd().length;
  const start = regionStart + inner;
  const bytes: number[] = [];
  let runStart = -1;
  let run = 0;
  for (let i = 0; i < text.length; i++) {
    const ch = text.charAt(i);
    if (ch === " " || ch === "\t" || ch === "\r") {
      runStart = -1;
      run = 0;
      continue;
    }
    if (run === 0) {
      runStart = i;
    }
    run += 1;
    if (run === 2) {
      bytes.push(regionStart + runStart);
      run = 0;
      runStart = -1;
    }
  }
  return { end: Math.max(start, regionEnd), bytes };
}

/** The character index a byte starts at, clamped to the end of the hex region. */
function characterOfByte(region: HexRegion, index: number): number {
  const character = region.bytes[index];
  return character === undefined ? region.end : character;
}

/**
 * The index of the byte whose two digits hold a character. A cursor on the second digit
 * of a byte is on that byte, not on the one after it. A character that sits past the
 * last byte, such as one in the comment, names the last byte of the line.
 */
function byteAtCharacter(region: HexRegion, character: number): number {
  let index = 0;
  for (let i = 0; i < region.bytes.length; i++) {
    const at = region.bytes[i] as number;
    if (at > character) {
      break;
    }
    index = i;
  }
  return index;
}

/** The line record for a zero-based LSP line, or null when the line carries nothing. */
function lineRecord(map: ByteSourceMap, line: number): SourceLine | null {
  const target = line + 1;
  const lines = map.lines;
  let lo = 0;
  let hi = lines.length - 1;
  while (lo <= hi) {
    const mid = (lo + hi) >>> 1;
    const record = lines[mid] as SourceLine;
    if (record.line === target) {
      return record;
    }
    if (record.line < target) {
      lo = mid + 1;
    } else {
      hi = mid - 1;
    }
  }
  return null;
}

/** The line that holds a byte offset, or the last line that starts before it. */
function lineOfOffset(map: ByteSourceMap, offset: number): SourceLine | null {
  const lines = map.lines;
  let lo = 0;
  let hi = lines.length - 1;
  let found = -1;
  while (lo <= hi) {
    const mid = (lo + hi) >>> 1;
    const record = lines[mid] as SourceLine;
    if (record.startByte <= offset) {
      found = mid;
      lo = mid + 1;
    } else {
      hi = mid - 1;
    }
  }
  return found >= 0 ? (lines[found] as SourceLine) : null;
}

/** The position of a byte offset: its line, and the character its first digit sits at. */
function positionOfOffset(map: ByteSourceMap, offset: number): Position {
  const record = lineOfOffset(map, offset);
  if (record === null) {
    return { line: 0, character: 0 };
  }
  const region = hexRegion(record.rawText);
  const inside = offset > record.startByte ? offset - record.startByte : 0;
  return { line: record.line - 1, character: characterOfByte(region, inside) };
}

/**
 * The range a run of bytes covers in the written source: from the first byte's first
 * digit to the last byte's second digit. A run that crosses a line boundary ends on the
 * line its last byte is written on.
 */
function rangeOfBytes(map: ByteSourceMap, offset: number, length: number): Range {
  const start = positionOfOffset(map, offset);
  const last = offset + (length > 0 ? length : 1) - 1;
  const end = positionOfOffset(map, last);
  return { start, end: { line: end.line, character: end.character + 2 } };
}

/** The range of a whole line as written, for a problem that has no byte offset. */
function rangeOfLineFromLines(lines: readonly string[], line: number): Range {
  const raw = lines[line] ?? "";
  const width = raw.endsWith("\r") ? raw.length - 1 : raw.length;
  return {
    start: { line, character: 0 },
    end: { line, character: width },
  };
}

function rangeOfLine(text: string, line: number): Range {
  return rangeOfLineFromLines(text.split("\n"), line);
}

/** The byte offset a position names, or null when no line holds the position. */
export function offsetAt(map: ByteSourceMap, position: Position): number | null {
  if (Number.isInteger(position.line) === false || Number.isInteger(position.character) === false) {
    return null;
  }
  if (position.line < 0 || position.character < 0) {
    return null;
  }
  const record = lineRecord(map, position.line);
  if (record === null || record.endByte === record.startByte) {
    return null;
  }
  const region = hexRegion(record.rawText);
  const last = record.endByte - record.startByte - 1;
  const index = byteAtCharacter(region, position.character);
  return record.startByte + (index > last ? last : index);
}

/**
 * How many of a line's bytes start before a character. A selection that ends between two
 * bytes covers the bytes before it, so `74 13` selected to the character just past `13`
 * covers both, and a selection that ends on `13`'s first digit covers only `74`.
 */
function bytesBefore(region: HexRegion, limit: number, count: number): number {
  let index = 0;
  while (index < region.bytes.length && index < count && (region.bytes[index] as number) < limit) {
    index += 1;
  }
  return index;
}

/**
 * The bytes a range covers, as a half-open span of document offsets. A line carries the
 * bytes its ruler accounts for, so a selection past the last of them stops at the last
 * byte the line holds. An empty selection names no bytes, and a span that runs backwards
 * is read as empty at its start.
 */
export function byteSpanOf(map: ByteSourceMap, range: Range): { from: number; to: number } | null {
  const first = lineRecord(map, range.start.line);
  const last = lineRecord(map, range.end.line);
  if (first === null || last === null) {
    return null;
  }
  const firstRegion = hexRegion(first.rawText);
  const lastRegion = hexRegion(last.rawText);
  const firstCount = first.endByte - first.startByte;
  const lastCount = last.endByte - last.startByte;
  const from = first.startByte + bytesBefore(firstRegion, range.start.character, firstCount);
  let to = last.startByte + bytesBefore(lastRegion, range.end.character, lastCount);
  if (to < from) {
    to = from;
  }
  return { from, to };
}

/** Frames a document into its byte map without running offset checks, or null on parse error. */
export function byteMapFor(text: string, uri: string): ByteSourceMap | null {
  const framed = parseHexWithMap(text, uri);
  return framed.ok ? framed.map : null;
}

/** Frames a document, and reads it the way the command line does. */
export function analyze(
  text: string,
  uri: string,
  arch: ArchDescriptor = DEFAULT_ARCH,
): Analysis {
  const framed = parseHexWithMap(text, uri);
  if (framed.ok === false) {
    return { map: null, parseError: framed.error, problems: [] };
  }
  const report = checkOffsets(framed.map, null, arch);
  return { map: framed.map, parseError: null, problems: report.problems };
}

/** The byte spans of a document that are marked `code`, each one a candidate leaf. */
function codeSpans(map: ByteSourceMap): { startByte: number; endByte: number }[] {
  const spans: { startByte: number; endByte: number }[] = [];
  let open: { startByte: number; endByte: number } | null = null;
  for (const record of map.lines) {
    const carriesBytes = record.endByte > record.startByte;
    if (record.spanKind === "code" && carriesBytes) {
      if (open !== null && open.endByte === record.startByte) {
        open.endByte = record.endByte;
      } else {
        if (open !== null) {
          spans.push(open);
        }
        open = { startByte: record.startByte, endByte: record.endByte };
      }
      continue;
    }
    if (record.spanKind === "data" && open !== null) {
      spans.push(open);
      open = null;
    }
  }
  if (open !== null) {
    spans.push(open);
  }
  return spans;
}

/**
 * Diagnostics for a document, built from an existing `Analysis` so the server can keep the
 * parsed byte map for subsequent lookups.
 */
export function diagnosticsFromAnalysis(
  text: string,
  analysis: Analysis,
  arch: ArchDescriptor = DEFAULT_ARCH,
): Diagnostic[] {
  const out: Diagnostic[] = [];

  if (analysis.parseError !== null) {
    const error = analysis.parseError;
    const line = error.line > 0 ? error.line - 1 : 0;
    out.push({
      range: rangeOfLine(text, line),
      severity: 1,
      source: SOURCE,
      code: error.code,
      message: error.message,
    });
    return out;
  }

  const map = analysis.map;
  if (map === null) {
    return out;
  }

  const sourceLines = map.sourceLines;
  for (const problem of analysis.problems) {
    out.push({
      range: rangeOfLineFromLines(sourceLines, problem.line - 1),
      severity: 1,
      source: SOURCE,
      code: problem.code,
      message: problem.message,
    });
  }

  const profile = defaultProfileForArch(arch);
  for (const span of codeSpans(map)) {
    const bytes = map.bytes.slice(span.startByte, span.endByte);
    const result = verifyLeaf(bytes, profile, null, null, null, map.wordOrder);
    if (result.ok) {
      continue;
    }
    const offset = span.startByte + (result.offset === null ? 0 : result.offset);
    out.push({
      range: rangeOfBytes(map, offset, 1),
      severity: 1,
      source: SOURCE,
      code: result.code,
      message: result.message,
    });
  }

  return out;
}

/**
 * Diagnostics for a document: a parse error first, then the ruler and branch problems,
 * then the verdict the verifier reaches on each code span. The verifier reads one span
 * at a time, so a document with `; data:` tables still gets its code checked.
 */
export function diagnosticsFor(
  text: string,
  uri: string,
  arch: ArchDescriptor = DEFAULT_ARCH,
): Diagnostic[] {
  return diagnosticsFromAnalysis(text, analyze(text, uri, arch), arch);
}

/** The code span that holds a byte offset, or null when the offset is not in code. */
function spanAt(map: ByteSourceMap, offset: number): { startByte: number; endByte: number } | null {
  for (const span of codeSpans(map)) {
    if (offset >= span.startByte && offset < span.endByte) {
      return span;
    }
  }
  return null;
}

/** One decoded instruction, with its offset in the document rather than in the span. */
type DecodedAt = {
  offset: number;
  length: number;
  bytesHex: string;
  mnemonic: string;
  operands: string;
};

function instructionHolding(
  insns: readonly OracleInsn[],
  base: number,
  offset: number,
  arch: ArchDescriptor,
): DecodedAt | null {
  for (const insn of insns) {
    const start = base + insn.offset;
    if (start > offset || start + insn.length <= offset) {
      continue;
    }
    return {
      offset: start,
      length: insn.length,
      bytesHex: insn.bytesHex,
      mnemonic: insn.mnemonic,
      operands: rebaseOperandsForArch(arch, insn.mnemonic, insn.operands, base),
    };
  }
  return null;
}

/**
 * The instruction that holds a byte offset, decoded from the bytes of one code span.
 * When the decoder refuses the span, the instructions before the refused byte are still
 * read, so one unreadable instruction does not take away the hovers above it. A byte at
 * or after the refusal has no instruction, and nothing is guessed for it.
 */
function instructionAt(
  bytes: readonly number[],
  base: number,
  offset: number,
  arch: ArchDescriptor,
): DecodedAt | null {
  const decoded = decodeOracleForArch(arch, bytes);
  if (decoded.ok) {
    return instructionHolding(decoded.insns, base, offset, arch);
  }
  if (decoded.offset === 0 || offset >= base + decoded.offset) {
    return null;
  }
  const prefix = decodeOracleForArch(arch, bytes.slice(0, decoded.offset));
  if (prefix.ok === false) {
    return null;
  }
  return instructionHolding(prefix.insns, base, offset, arch);
}

/**
 * The instruction a position sits in, decoded from an existing byte map.
 */
export function hoverAtMap(
  map: ByteSourceMap | null,
  position: Position,
  arch: ArchDescriptor = DEFAULT_ARCH,
): Hover | null {
  if (map === null) {
    return null;
  }
  const offset = offsetAt(map, position);
  if (offset === null) {
    return null;
  }
  const span = spanAt(map, offset);
  if (span === null) {
    return null;
  }
  const spanBytes = map.bytes.slice(span.startByte, span.endByte);
  const insn = instructionAt(spanBytes, span.startByte, offset, arch);
  if (insn === null) {
    return null;
  }
  const record = lineOfOffset(map, insn.offset);
  const line = record === null ? 0 : record.line;
  const instruction = insn.operands.length > 0 ? insn.mnemonic + " " + insn.operands : insn.mnemonic;
  const summary = "`" + instruction + "`\n\nbytes " + insn.bytesHex + " at offset " + String(insn.offset) +
    " (" + String(insn.length) + (insn.length === 1 ? " byte" : " bytes") + "), line " +
    String(line);

  // The state the verifier proved at this instruction, and what a length change of this
  // instruction would cost the displacements around it. Both are read from the span's
  // bytes and neither writes anything: a hover is a lens on the proof the verifier ran.
  const sections: string[] = [summary];
  const flow = leafFlow(spanBytes, defaultProfileForArch(arch));
  const state = flowStep(flow, insn.offset - span.startByte);
  if (state !== null) {
    sections.push("verifier state before this instruction:\n\n```\n" + state.join("\n") + "\n```");
  }
  const hoverDeltas = arch.id === "linux-aarch64" ? HOVER_DELTAS_ARM64 : HOVER_DELTAS;
  const previews = previewLines(span.startByte, spanBytes, insn.offset - span.startByte, insn.length, hoverDeltas, arch);
  if (previews.length > 0) {
    sections.push("length change preview, proposals only:\n\n" + previews.join("\n"));
  }
  return {
    contents: { kind: "markdown", value: sections.join("\n\n") },
    range: rangeOfBytes(map, insn.offset, insn.length),
  };
}

/**
 * The instruction a position sits in, decoded by the in-process decoder, together with
 * the offset it starts at, its length, and its line. Null when the position is not in a
 * code span, when no instruction reaches it, or when the decoder refuses the bytes at it.
 *
 * Only the code span under the position is decoded. A `; data:` table is not code, so its
 * bytes are never read as instructions, and bytes there the decoder cannot read cannot
 * take a hover away from the code above them.
 */
export function hoverAt(
  text: string,
  uri: string,
  position: Position,
  arch: ArchDescriptor = DEFAULT_ARCH,
): Hover | null {
  return hoverAtMap(byteMapFor(text, uri), position, arch);
}

/**
 * The verifier's state lines for the instruction at a span offset, or null when the span
 * has no proof or that instruction is not in the solved list. Nothing is guessed for a
 * span the verifier refused, so a hover there shows the decoded instruction alone.
 */
function flowStep(report: FlowReport, offset: number): string[] | null {
  if (report.ok === false) {
    return null;
  }
  for (const step of report.steps) {
    if (step.offset === offset) {
      return flowLines(step.state);
    }
  }
  return null;
}

/** The phrase a delta reads as: `1 byte shorter`, `2 bytes longer`. */
function deltaPhrase(delta: number): string {
  const size = Math.abs(delta);
  return String(size) + (size === 1 ? " byte" : " bytes") + (delta < 0 ? " shorter" : " longer");
}

/** A number the way the decoder writes one, so a rebased target reads the same. */
function hexNum(value: number): string {
  return value < 0 ? "-0x" + (-value).toString(16) : "0x" + value.toString(16);
}

/** One moved displacement, in the caller's offset notation, as a list item. */
function fieldLine(field: RelocatedReport): string {
  return "`" + field.kind + "` at " + hexNum(field.insn_offset) + " becomes " +
    hexNum(field.insn_offset_after) + " with displacement `" + field.new_hex + "` (was `" +
    field.old_hex + "`), reaching " + hexNum(field.target_after);
}

/**
 * The displacement bytes each length change would need, as markdown list items, or an
 * empty list when no change moves a field. `base` moves the window's offsets into the
 * document's notation, and every offset in the answer is a document offset.
 */
function previewLines(
  base: number,
  bytes: readonly number[],
  at: number,
  oldLength: number,
  deltas: readonly number[],
  arch: ArchDescriptor = DEFAULT_ARCH,
): string[] {
  const preview = previewLengthChanges({ bytes, at, old_length: oldLength, deltas, outside_shifts: true }, arch);
  if (preview.ok === false) {
    return [];
  }
  const lines: string[] = [];
  for (const entry of preview.previews) {
    if (entry.ok === false || entry.relocated.length === 0) {
      continue;
    }
    for (const field of entry.relocated) {
      lines.push("- " + deltaPhrase(entry.delta) + ", " + fieldLine(relocatedReport(base, field)));
    }
  }
  return lines;
}

/** Every label a document defines, in source order, one name per first definition. */
function definedLabels(map: ByteSourceMap): Map<string, SourceLine> {
  const labels = new Map<string, SourceLine>();
  for (const record of map.lines) {
    if (record.label !== null && labels.has(record.label) === false) {
      labels.set(record.label, record);
    }
  }
  return labels;
}

/** The word around a character in a written line, or null when there is none. */
function wordAt(raw: string, character: number): string | null {
  const inside = character >= 0 && character < raw.length ? raw.charAt(character) : "";
  const onWordChar = inside.length > 0 && WORD_CHARACTER.test(inside);
  let start = character;
  let end = character;
  if (onWordChar) {
    end = character + 1;
  } else {
    if (start > 0 && WORD_CHARACTER.test(raw.charAt(start - 1))) {
      start -= 1;
      end = character;
    } else {
      return null;
    }
  }
  while (start > 0 && WORD_CHARACTER.test(raw.charAt(start - 1))) {
    start -= 1;
  }
  while (end < raw.length && WORD_CHARACTER.test(raw.charAt(end))) {
    end += 1;
  }
  const word = raw.slice(start, end);
  return word.length > 0 ? word : null;
}

/** Whether a word appears in a line's annotation as a whole name. */
function mentions(record: SourceLine, name: string): boolean {
  const comment = commentIndex(record.rawText);
  if (comment < 0) {
    return false;
  }
  const annotation = record.rawText.slice(comment + 1);
  let at = annotation.indexOf(name);
  while (at >= 0) {
    const before = at > 0 ? annotation.charAt(at - 1) : "";
    const after = at + name.length < annotation.length ? annotation.charAt(at + name.length) : "";
    const beforeIsWord = before.length > 0 && WORD_CHARACTER.test(before);
    const afterIsWord = after.length > 0 && WORD_CHARACTER.test(after);
    if (beforeIsWord === false && afterIsWord === false) {
      return true;
    }
    at = annotation.indexOf(name, at + 1);
  }
  return false;
}

/**
 * The label a position names. The word under the cursor wins when the document defines
 * it. Otherwise the line is read as a statement about its labels: the branch comment on
 * the cursor's line often names one, and so does the definition line itself.
 */
function labelAt(
  map: ByteSourceMap,
  position: Position,
  labels: Map<string, SourceLine> = definedLabels(map),
): string | null {
  const record = lineRecord(map, position.line);
  if (record === null) {
    return null;
  }
  const word = wordAt(record.rawText, position.character);
  if (word !== null && labels.has(word)) {
    return word;
  }
  if (record.label !== null) {
    return record.label;
  }
  let found: string | null = null;
  for (const name of labels.keys()) {
    if (mentions(record, name) === false) {
      continue;
    }
    if (found !== null && found !== name) {
      return null;
    }
    found = name;
  }
  return found;
}

/** The range of a label's name in the line that defines it. */
function rangeOfLabel(record: SourceLine, name: string): Range {
  const comment = commentIndex(record.rawText);
  const at = comment < 0 ? -1 : record.rawText.indexOf(name, comment);
  const character = at < 0 ? 0 : at;
  return {
    start: { line: record.line - 1, character },
    end: { line: record.line - 1, character: character + name.length },
  };
}

/** Where a label is defined, using an existing byte map. */
export function definitionAtMap(
  map: ByteSourceMap | null,
  uri: string,
  position: Position,
): Location | null {
  if (map === null) {
    return null;
  }
  const labels = definedLabels(map);
  const name = labelAt(map, position, labels);
  if (name === null) {
    return null;
  }
  const record = labels.get(name);
  if (record === undefined) {
    return null;
  }
  return { uri, range: rangeOfLabel(record, name) };
}

/** Where a label is defined, for a `textDocument/definition` request. */
export function definitionAt(
  text: string,
  uri: string,
  position: Position,
  _arch: ArchDescriptor = DEFAULT_ARCH,
): Location | null {
  return definitionAtMap(byteMapFor(text, uri), uri, position);
}

/** Every line that defines or names a label, using an existing byte map. */
export function referencesAtMap(
  map: ByteSourceMap | null,
  uri: string,
  position: Position,
  includeDeclaration: boolean,
): Location[] {
  if (map === null) {
    return [];
  }
  const name = labelAt(map, position);
  if (name === null) {
    return [];
  }
  const out: Location[] = [];
  for (const record of map.lines) {
    if (record.label === name) {
      if (includeDeclaration) {
        out.push({ uri, range: rangeOfLabel(record, name) });
      }
      continue;
    }
    if (mentions(record, name) === false) {
      continue;
    }
    const comment = commentIndex(record.rawText);
    const at = comment < 0 ? -1 : record.rawText.indexOf(name, comment);
    if (at < 0) {
      continue;
    }
    out.push({
      uri,
      range: {
        start: { line: record.line - 1, character: at },
        end: { line: record.line - 1, character: at + name.length },
      },
    });
  }
  return out;
}

/** Every line that defines or names a label, for a `textDocument/references` request. */
export function referencesAt(
  text: string,
  uri: string,
  position: Position,
  includeDeclaration: boolean,
  _arch: ArchDescriptor = DEFAULT_ARCH,
): Location[] {
  return referencesAtMap(byteMapFor(text, uri), uri, position, includeDeclaration);
}

/** The character index a position names in a whole document text. */
function indexAt(text: string, position: Position): number | null {
  if (position.line < 0 || position.character < 0) {
    return null;
  }
  const lines = text.split("\n");
  if (position.line >= lines.length) {
    return null;
  }
  let index = 0;
  for (let i = 0; i < position.line; i++) {
    index += (lines[i] ?? "").length + 1;
  }
  const raw = lines[position.line] ?? "";
  const width = raw.endsWith("\r") ? raw.length - 1 : raw.length;
  const character = position.character > width ? width : position.character;
  return index + character;
}

/**
 * A document after one `didChange`: a full replacement when the change names no range,
 * and an edit between two positions when it does.
 */
export function applyChange(
  text: string,
  range: Range | null,
  replacement: string,
): string {
  if (range === null) {
    return replacement;
  }
  const start = indexAt(text, range.start);
  const end = indexAt(text, range.end);
  if (start === null || end === null || end < start) {
    return replacement;
  }
  return text.slice(0, start) + replacement + text.slice(end);
}

/** One code action this server offers: a command, and never an edit. */
export type CodeAction = {
  title: string;
  kind: string;
  command: { title: string; command: string; arguments: OffsetPreviewRequest[] };
};

/**
 * A preview request: the span it replaces, in document byte offsets, and the change. A
 * `delta` asks about a length change alone. `new_hex` asks about the bytes the author
 * intends to supply, and answers with the proposal `zero offset propose` reports.
 */
export type OffsetPreviewRequest = {
  uri: string;
  at: number;
  old_length: number;
  delta?: number;
  new_hex?: string;
};

/** The JSON answer to one preview, and the lines a reader sees. */
export type OffsetPreviewAnswer = {
  report: {
    ok: boolean;
    command: string;
    reads_only: boolean;
    uri: string | null;
    at: number | null;
    old_length: number | null;
    new_length: number | null;
    delta: number | null;
    relocated: RelocatedReport[];
    replacement_hex: string | null;
    proposed_hex: string | null;
    code: string | null;
    message: string | null;
    offset: number | null;
  };
  text: string[];
};

/** The code span that holds a span of bytes, or null when no single span holds it all. */
function windowAt(map: ByteSourceMap, at: number, length: number): { startByte: number; endByte: number } | null {
  for (const span of codeSpans(map)) {
    if (span.startByte <= at && at + length <= span.endByte) {
      return span;
    }
  }
  if (length === 0) {
    for (const span of codeSpans(map)) {
      if (span.endByte === at) {
        return span;
      }
    }
  }
  return null;
}

/** The previews a selection offers, using an existing byte map. */
export function codeActionsAtMap(
  map: ByteSourceMap | null,
  uri: string,
  range: Range,
  arch: ArchDescriptor = DEFAULT_ARCH,
): CodeAction[] {
  if (map === null) {
    return [];
  }
  const selected = byteSpanOf(map, range);
  if (selected === null || selected.to <= selected.from) {
    return [];
  }
  if (windowAt(map, selected.from, selected.to - selected.from) === null) {
    return [];
  }
  const oldLength = selected.to - selected.from;
  const deltas = arch.id === "linux-aarch64" ? PREVIEW_DELTAS_ARM64 : PREVIEW_DELTAS;
  const out: CodeAction[] = [];
  for (const delta of deltas) {
    const newLength = oldLength + delta;
    if (newLength < 0) {
      continue;
    }
    const title = "Preview displacements if these " + String(oldLength) +
      (oldLength === 1 ? " byte become" : " bytes become") + " " + String(newLength);
    out.push({
      title,
      kind: "refactor",
      command: {
        title,
        command: PREVIEW_COMMAND,
        arguments: [{ uri, at: selected.from, old_length: oldLength, delta }],
      },
    });
  }
  return out;
}

/**
 * The previews a selection offers: one action per length change the preview set covers,
 * each running `zero.offsetPreview` when chosen. An action carries no `edit`, so no
 * document is ever changed: the answer is text an author reads and bytes an author writes.
 */
export function codeActionsAt(
  text: string,
  uri: string,
  range: Range,
  arch: ArchDescriptor = DEFAULT_ARCH,
): CodeAction[] {
  return codeActionsAtMap(byteMapFor(text, uri), uri, range, arch);
}

function previewRefusal(uri: string | null, code: string, message: string, offset: number | null): OffsetPreviewAnswer {
  return {
    report: {
      ok: false,
      command: "offsetPreview",
      reads_only: true,
      uri,
      at: null,
      old_length: null,
      new_length: null,
      delta: null,
      relocated: [],
      replacement_hex: null,
      proposed_hex: null,
      code,
      message,
      offset,
    },
    text: ["offset preview refused, " + code + ": " + message],
  };
}

/** A non-negative integer from a request, or null. */
function previewCount(value: number | undefined): number | null {
  if (value === undefined || Number.isInteger(value) === false || value < 0) {
    return null;
  }
  return value;
}

/** One preview for an explicit request, using an existing byte map. */
export function offsetPreviewAtMap(
  map: ByteSourceMap | null,
  request: OffsetPreviewRequest,
  arch: ArchDescriptor = DEFAULT_ARCH,
): OffsetPreviewAnswer {
  const uri = request.uri;
  if (map === null) {
    return previewRefusal(uri, "parse", "the document does not parse as hex", null);
  }
  const at = previewCount(request.at);
  const oldLength = previewCount(request.old_length);
  if (at === null || oldLength === null) {
    return previewRefusal(uri, "bad-params", "at and old_length must be non-negative integers", null);
  }
  if (at + oldLength > map.bytes.length) {
    return previewRefusal(
      uri,
      "offset-out-of-range",
      "offset " + String(at + oldLength) + " runs past the " + String(map.bytes.length) + "-byte document",
      at,
    );
  }
  const span = windowAt(map, at, oldLength);
  if (span === null) {
    return previewRefusal(
      uri,
      "outside-code-span",
      "the span at " + String(at) + " is not inside one code span",
      at,
    );
  }
  const bytes = map.bytes.slice(span.startByte, span.endByte);
  const local = at - span.startByte;

  if (request.new_hex !== undefined) {
    // No bytes is a deletion of the span, which `zero offset propose` accepts, so an empty
    // or blank `new_hex` means zero replacement bytes rather than a hex parse failure.
    const replacementBytes: number[] = [];
    if (request.new_hex.trim() !== "") {
      const parsed = parseHexInput(request.new_hex);
      if (parsed.ok === false) {
        return previewRefusal(uri, "bad-hex", "new_hex is not hex", at);
      }
      for (const byte of parsed.bytes) {
        replacementBytes.push(byte);
      }
    }
    const expected = bytes.slice(local, local + oldLength);
    const proposed = proposeOffsets({
      bytes,
      at: local,
      expected,
      replacement: replacementBytes,
      outside_shifts: true,
    }, arch);
    if (proposed.ok === false) {
      return previewRefusal(uri, proposed.code, proposed.message, proposed.offset === null ? null : proposed.offset + span.startByte);
    }
    const proposal = proposed.proposal;
    const relocated: RelocatedReport[] = [];
    for (const field of proposal.relocated) {
      relocated.push(relocatedReport(span.startByte, field));
    }
    const text = previewBody(at, oldLength, proposal.new_length, relocated);
    text.push("proposed window: " + proposal.proposed_hex);
    return {
      report: {
        ok: true,
        command: "offsetPreview",
        reads_only: true,
        uri,
        at,
        old_length: oldLength,
        new_length: proposal.new_length,
        delta: proposal.delta,
        relocated,
        replacement_hex: proposal.replacement_hex,
        proposed_hex: proposal.proposed_hex,
        code: null,
        message: null,
        offset: null,
      },
      text,
    };
  }

  const delta = request.delta;
  if (delta === undefined || Number.isInteger(delta) === false || delta === 0) {
    return previewRefusal(uri, "bad-params", "a preview needs a non-zero delta or new_hex", at);
  }
  const preview = previewLengthChanges({
    bytes,
    at: local,
    old_length: oldLength,
    deltas: [delta],
    outside_shifts: true,
  }, arch);
  if (preview.ok === false) {
    return previewRefusal(uri, preview.code, preview.message, preview.offset === null ? null : preview.offset + span.startByte);
  }
  const entry = preview.previews[0];
  if (entry === undefined) {
    return previewRefusal(uri, "bad-params", "a preview needs a non-zero delta or new_hex", at);
  }
  if (entry.ok === false) {
    return previewRefusal(uri, entry.code, entry.message, entry.offset === null ? null : entry.offset + span.startByte);
  }
  const relocated: RelocatedReport[] = [];
  for (const field of entry.relocated) {
    relocated.push(relocatedReport(span.startByte, field));
  }
  return {
    report: {
      ok: true,
      command: "offsetPreview",
      reads_only: true,
      uri,
      at,
      old_length: oldLength,
      new_length: oldLength + delta,
      delta,
      relocated,
      replacement_hex: null,
      proposed_hex: null,
      code: null,
      message: null,
      offset: null,
    },
    text: previewBody(at, oldLength, oldLength + delta, relocated),
  };
}

/**
 * One preview for an explicit request, from the document's bytes.
 *
 * The span must sit inside one code span, because a field table is computed over the
 * instructions of a code span and a replacement cannot cross a `; data:` section. A
 * request that names `new_hex` runs the same check `zero offset propose` runs and reports
 * the bytes the window would hold, still writing nothing.
 */
export function offsetPreviewAt(
  text: string | null,
  request: OffsetPreviewRequest,
  arch: ArchDescriptor = DEFAULT_ARCH,
): OffsetPreviewAnswer {
  const uri = request.uri;
  if (text === null) {
    return previewRefusal(uri, "document-not-open", "no document is open for " + uri, null);
  }
  return offsetPreviewAtMap(byteMapFor(text, uri), request, arch);
}

/** The heading and field lines a preview reads as, in document offsets. */
function previewBody(at: number, oldLength: number, newLength: number, relocated: readonly RelocatedReport[]): string[] {
  const lines: string[] = [
    "offset preview: bytes " + hexNum(at) + " to " + hexNum(at + oldLength) + ", " +
      String(oldLength) + (oldLength === 1 ? " byte becomes " : " bytes become ") + String(newLength),
  ];
  if (relocated.length === 0) {
    lines.push("no displacement moves, so every field keeps the bytes it has");
    return lines;
  }
  lines.push(String(relocated.length) + (relocated.length === 1 ? " displacement moves" : " displacements move"));
  for (const field of relocated) {
    lines.push("- " + fieldLine(field));
  }
  return lines;
}
