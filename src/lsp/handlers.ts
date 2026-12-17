/**
 * What `zero lsp` answers, from the bytes a document holds and the annotations it
 * writes. Every read goes through the same save analyses the command line uses:
 * `parseHexWithMap` frames the lines, `checkOffsets` compares the rulers and branch
 * comments with the bytes, `verifyLeaf` decides whether each code region is a verifiable
 * leaf, and `decodeWithOracle` renders an instruction's mnemonic for a hover. Nothing
 * here writes a file, changes a byte, or keeps state beyond the open documents.
 *
 * Positions follow the LSP: a line and a character, both zero-based, with the character
 * counted in the line as written. Hex sources are ASCII, and the ruler and comment
 * syntax the byte view defines is ASCII too, so a character index is a byte index of the
 * source text.
 *
 * A hover describes bytes, never the author's intent: it names the decoded instruction,
 * the byte offset it starts at, its length, and the line it sits on.
 */
import { checkOffsets, type OffsetProblem } from "../lint/offsets.ts";
import { decodeWithOracle, type OracleInsn } from "../verify/oracle-x64.ts";
import { verifyLeaf } from "../verify/index.ts";
import type { ParseError } from "../verify/parse-hex.ts";
import { parseHexWithMap, type ByteSourceMap, type SourceLine } from "../verify/source-map.ts";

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
};

/** Everything this module says about one document. */
export type Analysis = {
  map: ByteSourceMap | null;
  parseError: ParseError | null;
  problems: OffsetProblem[];
};

const SOURCE = "zero";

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
  const semicolon = raw.indexOf(";");
  const body = semicolon < 0 ? raw : raw.slice(0, semicolon);
  const leading = body.length - body.trimStart().length;
  const trimmed = body.trim();
  let regionStart = leading;
  let text = trimmed;
  const colon = trimmed.indexOf(":");
  if (colon >= 0 && colon <= 8) {
    const head = trimmed.slice(0, colon).trim();
    const digits = head.startsWith("0x") ? head.slice(2) : head;
    if (digits.length > 0 && /^[0-9a-fA-F]+$/.test(digits)) {
      regionStart = leading + colon + 1;
      text = trimmed.slice(colon + 1);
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
  for (const record of map.lines) {
    if (record.line === line + 1) {
      return record;
    }
  }
  return null;
}

/** The line that holds a byte offset, or the last line that starts before it. */
function lineOfOffset(map: ByteSourceMap, offset: number): SourceLine | null {
  let found: SourceLine | null = null;
  for (const record of map.lines) {
    if (record.startByte > offset) {
      break;
    }
    found = record;
  }
  return found;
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
function rangeOfLine(text: string, line: number): Range {
  const lines = text.split("\n");
  const raw = lines[line] ?? "";
  const width = raw.endsWith("\r") ? raw.length - 1 : raw.length;
  return {
    start: { line, character: 0 },
    end: { line, character: width },
  };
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

/** Frames a document, and reads it the way the command line does. */
export function analyze(text: string, uri: string): Analysis {
  const framed = parseHexWithMap(text, uri);
  if (framed.ok === false) {
    return { map: null, parseError: framed.error, problems: [] };
  }
  const report = checkOffsets(framed.map, null);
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
 * Diagnostics for a document: a parse error first, then the ruler and branch problems,
 * then the verdict the verifier reaches on each code span. The verifier reads one span
 * at a time, so a document with `; data:` tables still gets its code checked.
 */
export function diagnosticsFor(text: string, uri: string): Diagnostic[] {
  const analysis = analyze(text, uri);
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

  for (const problem of analysis.problems) {
    out.push({
      range: rangeOfLine(text, problem.line - 1),
      severity: 1,
      source: SOURCE,
      code: problem.code,
      message: problem.message,
    });
  }

  for (const span of codeSpans(map)) {
    const bytes = map.bytes.slice(span.startByte, span.endByte);
    const result = verifyLeaf(bytes);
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

/**
 * The mnemonics whose single operand is a target offset inside the bytes the decoder was
 * given: `jmp`, `call`, and the sixteen `jcc` names `oracle-x64.ts` builds from its
 * condition codes. Every other mnemonic either names no offset or names a displacement,
 * which does not move when the bytes start further down the document.
 */
const DIRECT_TRANSFERS: readonly string[] = [
  "jmp", "call",
  "jo", "jno", "jb", "jae", "je", "jne", "jbe", "ja",
  "js", "jns", "jp", "jnp", "jl", "jge", "jle", "jg",
];

/** A number the way `oracle-x64.ts` writes one, so a rebased target reads the same. */
function hexNum(value: number): string {
  return value < 0 ? "-0x" + (-value).toString(16) : "0x" + value.toString(16);
}

/**
 * The target a rendered operand names, or null when the operand is not one number. A
 * backward branch inside a span renders as a negative offset, such as `-0x1`, because
 * its target sits before the first byte the decoder was given.
 */
function targetOf(operands: string): number | null {
  const negative = operands.startsWith("-");
  const text = negative ? operands.slice(1) : operands;
  if (/^0x[0-9a-f]+$/.test(text) === false) {
    return null;
  }
  const value = parseInt(text.slice(2), 16);
  return negative ? -value : value;
}

/**
 * A direct transfer's target, moved from the decoded span to the document. The decoder
 * renders a branch target as an offset inside the bytes it was given, and a code span
 * that follows a data section starts above zero, so the rendered target is short by the
 * span's first offset. That holds for a forward branch, whose rendered target is a
 * positive offset, and for a backward branch, whose rendered target is negative. A
 * displacement, an immediate, and every other operand is left as the decoder wrote it.
 */
function operandsInDocument(mnemonic: string, operands: string, base: number): string {
  if (base === 0 || DIRECT_TRANSFERS.indexOf(mnemonic) < 0) {
    return operands;
  }
  const target = targetOf(operands);
  if (target === null) {
    return operands;
  }
  return hexNum(target + base);
}

function instructionHolding(insns: readonly OracleInsn[], base: number, offset: number): DecodedAt | null {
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
      operands: operandsInDocument(insn.mnemonic, insn.operands, base),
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
): DecodedAt | null {
  const decoded = decodeWithOracle(bytes);
  if (decoded.ok) {
    return instructionHolding(decoded.insns, base, offset);
  }
  if (decoded.offset === 0 || offset >= base + decoded.offset) {
    return null;
  }
  const prefix = decodeWithOracle(bytes.slice(0, decoded.offset));
  if (prefix.ok === false) {
    return null;
  }
  return instructionHolding(prefix.insns, base, offset);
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
export function hoverAt(text: string, uri: string, position: Position): Hover | null {
  const analysis = analyze(text, uri);
  const map = analysis.map;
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
  const insn = instructionAt(map.bytes.slice(span.startByte, span.endByte), span.startByte, offset);
  if (insn === null) {
    return null;
  }
  const record = lineOfOffset(map, insn.offset);
  const line = record === null ? 0 : record.line;
  const instruction = insn.operands.length > 0 ? insn.mnemonic + " " + insn.operands : insn.mnemonic;
  const summary = "`" + instruction + "`\n\nbytes " + insn.bytesHex + " at offset " + String(insn.offset) +
    " (" + String(insn.length) + (insn.length === 1 ? " byte" : " bytes") + "), line " +
    String(line);
  return {
    contents: { kind: "markdown", value: summary },
    range: rangeOfBytes(map, insn.offset, insn.length),
  };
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
  const semicolon = record.rawText.indexOf(";");
  if (semicolon < 0) {
    return false;
  }
  const annotation = record.rawText.slice(semicolon + 1);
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
function labelAt(map: ByteSourceMap, position: Position): string | null {
  const record = lineRecord(map, position.line);
  if (record === null) {
    return null;
  }
  const labels = definedLabels(map);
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
  const semicolon = record.rawText.indexOf(";");
  const at = semicolon < 0 ? -1 : record.rawText.indexOf(name, semicolon);
  const character = at < 0 ? 0 : at;
  return {
    start: { line: record.line - 1, character },
    end: { line: record.line - 1, character: character + name.length },
  };
}

/** Where a label is defined, for a `textDocument/definition` request. */
export function definitionAt(text: string, uri: string, position: Position): Location | null {
  const map = analyze(text, uri).map;
  if (map === null) {
    return null;
  }
  const name = labelAt(map, position);
  if (name === null) {
    return null;
  }
  const record = definedLabels(map).get(name);
  if (record === undefined) {
    return null;
  }
  return { uri, range: rangeOfLabel(record, name) };
}

/** Every line that defines or names a label, for a `textDocument/references` request. */
export function referencesAt(
  text: string,
  uri: string,
  position: Position,
  includeDeclaration: boolean,
): Location[] {
  const map = analyze(text, uri).map;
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
    const semicolon = record.rawText.indexOf(";");
    const at = semicolon < 0 ? -1 : record.rawText.indexOf(name, semicolon);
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
