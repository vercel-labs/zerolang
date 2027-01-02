/**
 * `zero fmt`: the canonical text form of an instruction-framed hex source.
 *
 * Formatting is a text operation on a source that already holds its bytes. The bytes are
 * never assembled, rewritten, relocated, or repaired: the module slices them out of the
 * parsed source, writes them back as lowercase hex pairs, and then proves the result
 * carries exactly the same byte array it started with. A source whose bytes would change
 * is refused, not written.
 *
 * Three things are canonicalised, and nothing else:
 *
 *   The ruler is recomputed from the line's byte offset, in the notation `src/lint/offsets.ts`
 *   reads (lowercase hex, at least four digits). The origin is the offset the source's first
 *   ruler writes, measured back over the lines before it, so a source that starts at `1000`
 *   keeps starting at `1000`.
 *
 *   The byte field is lowercase two-digit pairs separated by single spaces.
 *
 *   The comment column is the column the source already uses when every annotated line
 *   agrees on one, and otherwise one space past the widest byte field in the file, so a
 *   file written in one column keeps it and a file with mixed spacing ends up in one
 *   column. The comment text itself is the author's and is carried over exactly,
 *   including a `; name:` label and a `; data:` or `; code:` marker. A comment written
 *   after `#` is carried over after `;`, because `;` is the one canonical marker.
 *
 * A `; data:` span is left untouched: a constant table is not instructions, and nothing
 * here reads it.
 *
 * The gates: every code span must decode under `decodeLeaf` and agree with the second
 * decoder in `crossCheck`, the reparsed output must hold the input's bytes, and a second
 * pass must leave the output alone. A failure is a refusal carrying the decoder's or the
 * gate's own code and message, and the caller writes nothing.
 */
import { DEFAULT_ARCH, type ArchDescriptor } from "../arch/descriptor.ts";
import { crossCheckForArch, decodeForArch } from "../arch/dispatch.ts";
import type { DecodedInsn } from "../arch/insn.ts";
import { toHex } from "../verify/bytes.ts";
import { commentIndex, splitComment, type WordOrder } from "../verify/parse-hex.ts";
import {
  parseHexWithMap,
  withElfHeaderData,
  wordOrderOfLine,
  type ByteSourceMap,
  type SourceLine,
} from "../verify/source-map.ts";

/** Options for `formatSource`. */
export type FormatOptions = {
  /** Skip instruction decoding while retaining mandatory byte-identity and idempotency gates. */
  noDecode?: boolean;
};

/** Formats one line's byte slice in the active `wordOrder` (`bytes`, `le16`, `le32`, `le64`). */
export function formatWordField(bytes: readonly number[], wordOrder: WordOrder): string {
  if (wordOrder === "bytes") {
    return toHex(bytes);
  }
  const width = wordOrder === "le16" ? 2 : wordOrder === "le32" ? 4 : 8;
  const fields: string[] = [];
  let index = 0;
  while (index + width <= bytes.length) {
    let word = "";
    for (let k = width - 1; k >= 0; k--) {
      word += (bytes[index + k] as number).toString(16).padStart(2, "0");
    }
    fields.push(word);
    index += width;
  }
  if (index < bytes.length) {
    fields.push(toHex(bytes.slice(index)));
  }
  return fields.join(" ");
}

/** A maximal run of consecutive code lines, decoded as one stream. */
export type CodeSpan = {
  /** Byte offset of the span's first byte. */
  startByte: number;
  /** Byte offset just past the span's last byte. */
  endByte: number;
  /** The lines the span covers, in source order. */
  lines: SourceLine[];
};

/** A code span and the instructions its bytes decode to, with span-relative offsets. */
export type SpanInsns = { span: CodeSpan; insns: DecodedInsn[] };

export type SpanDecode =
  | { ok: true; spans: SpanInsns[] }
  | { ok: false; code: string; message: string; line: number | null };

export type FormatReport = {
  file: string;
  /** Bytes in the source. */
  bytes: number;
  /** Lines the map framed: those that carry bytes or an annotation. */
  lines: number;
  /** Lines in a code span. */
  code_lines: number;
  /** Lines in a `; data:` span. */
  data_lines: number;
  /** Instructions the code spans decode to. */
  instructions: number;
  /** The offset the rulers are measured from. */
  ruler_base: number;
};

export type FormatResult =
  | { ok: true; text: string; changed: boolean; report: FormatReport }
  | { ok: false; code: string; message: string; line: number | null };

/** The ruler's notation: at least four hex digits, growing as the offset does. */
function at(offset: number): string {
  return offset < 0
    ? "-" + Math.abs(offset).toString(16).padStart(4, "0")
    : offset.toString(16).padStart(4, "0");
}

/**
 * The offset of the source's first byte. The first ruler the source writes names the
 * offset of its own line's first byte, so the lines before it are measured back from
 * there. A source with no ruler is measured from zero. `src/lint/offsets.ts` checks
 * rulers against the same origin.
 */
function rulerOrigin(map: ByteSourceMap): number {
  for (const record of map.lines) {
    if (record.rulerOffset !== null) {
      return record.rulerOffset - record.startByte;
    }
  }
  return 0;
}

/** The annotation a line writes, without its comment character, or the empty string. */
function annotationOf(record: SourceLine): string {
  return splitComment(record.rawText).comment;
}

/** Every maximal run of consecutive code lines, in source order. */
export function codeSpans(map: ByteSourceMap): CodeSpan[] {
  const spans: CodeSpan[] = [];
  let current: CodeSpan | null = null;
  for (const record of map.lines) {
    if (record.spanKind === "data") {
      if (current !== null && current.endByte > current.startByte) {
        spans.push(current);
      }
      current = null;
      continue;
    }
    if (current === null) {
      current = { startByte: record.startByte, endByte: record.endByte, lines: [] };
    }
    current.endByte = record.endByte;
    current.lines.push(record);
  }
  if (current !== null && current.endByte > current.startByte) {
    spans.push(current);
  }
  return spans;
}

/** The source line that holds an absolute byte offset inside a span. */
function lineOfOffset(span: CodeSpan, offset: number): number | null {
  const absolute = span.startByte + offset;
  for (const record of span.lines) {
    if (record.startByte <= absolute && absolute < record.endByte) {
      return record.line;
    }
  }
  return null;
}

/** Decodes every code span with both decoders, refusing the first one that fails. */
export function decodeSpans(rawMap: ByteSourceMap, arch: ArchDescriptor = DEFAULT_ARCH): SpanDecode {
  const map = withElfHeaderData(rawMap);
  const spans: SpanInsns[] = [];
  for (const span of codeSpans(map)) {
    const bytes = map.bytes.slice(span.startByte, span.endByte);
    const decoded = decodeForArch(arch, bytes);
    if (decoded.ok === false) {
      return {
        ok: false,
        code: decoded.code,
        message: decoded.message,
        line: lineOfOffset(span, decoded.offset),
      };
    }
    const checked = crossCheckForArch(arch, bytes, decoded.insns);
    if (checked.ok === false) {
      const first = checked.disagreements.length > 0 ? (checked.disagreements[0] as { offset: number }) : null;
      return {
        ok: false,
        code: checked.code,
        message: checked.message,
        line: lineOfOffset(span, first === null ? 0 : first.offset),
      };
    }
    spans.push({ span, insns: decoded.insns });
  }
  return { ok: true, spans };
}

/** Maximum comment alignment column so one wide line or huge indent cannot inflate every other line. */
const MAX_COMMENT_COLUMN = 120;

/**
 * The canonical text of a parsed source. Pure: it reads the map and the decoded spans
 * and builds a string. `formatSource` is the only caller, so a caller cannot get
 * canonical text without the gates.
 */
function render(spans: readonly SpanInsns[], map: ByteSourceMap): { text: string; report: FormatReport } {
  const origin = rulerOrigin(map);
  const fields = new Map<number, string>();
  let codeLines = 0;
  let dataLines = 0;
  let instructions = 0;
  let widest = 0;
  let agreed = -1;
  let mixed = false;

  for (const { span, insns } of spans) {
    instructions += insns.length;
    for (const record of span.lines) {
      if (record.endByte <= record.startByte) {
        continue;
      }
      const field = formatWordField(
        map.bytes.slice(record.startByte, record.endByte),
        wordOrderOfLine(map, record.line),
      );
      fields.set(record.line, field);
      if (annotationOf(record).length > 0) {
        const width = at(origin + record.startByte).length + 2 + field.length;
        // Bound the aligned column independently of a packed outlier line so one wide line
        // cannot inflate every short line in the file.
        if (width <= MAX_COMMENT_COLUMN && width > widest) {
          widest = width;
        }
        // The column the source already writes its comment character in, which every
        // annotated line agrees on or none does.
        const here = commentIndex(record.rawText);
        if (here <= MAX_COMMENT_COLUMN) {
          if (agreed === -1) {
            agreed = here;
          } else if (agreed !== here) {
            mixed = true;
          }
        } else {
          mixed = true;
        }
      }
    }
  }
  // Characters before `;` on an annotated line: one space past the widest byte field,
  // unless the source already agrees on a wider column, capped at `MAX_COMMENT_COLUMN`.
  const rawColumn = mixed || agreed < 0 ? widest + 1 : Math.max(widest + 1, agreed);
  const column = rawColumn > MAX_COMMENT_COLUMN ? MAX_COMMENT_COLUMN : rawColumn;

  const framed = new Map<number, SourceLine>();
  for (const record of map.lines) {
    framed.set(record.line, record);
  }

  const rendered: string[] = [];
  for (let i = 0; i < map.sourceLines.length; i++) {
    const raw = map.sourceLines[i] as string;
    const record = framed.get(i + 1);
    if (record === undefined) {
      rendered.push(raw);
      continue;
    }
    if (record.spanKind === "data") {
      dataLines += 1;
      rendered.push(record.rawText);
      continue;
    }
    codeLines += 1;
    const field = fields.get(record.line);
    const annotation = annotationOf(record);
    if (field === undefined) {
      rendered.push(annotation.length > 0 ? "; " + annotation : raw.trim());
      continue;
    }
    const ruler = at(origin + record.startByte) + ": ";
    if (annotation.length === 0) {
      rendered.push(ruler + field);
      continue;
    }
    const prefixLen = ruler.length + field.length;
    const pad = column > prefixLen ? column - prefixLen : 1;
    rendered.push(ruler + field + " ".repeat(pad) + "; " + annotation);
  }

  return {
    text: rendered.join("\n"),
    report: {
      file: map.file,
      bytes: map.bytes.length,
      lines: map.lines.length,
      code_lines: codeLines,
      data_lines: dataLines,
      instructions,
      ruler_base: origin,
    },
  };
}

function sameBytes(left: readonly number[], right: readonly number[]): boolean {
  if (left.length !== right.length) {
    return false;
  }
  for (let i = 0; i < left.length; i++) {
    if (left[i] !== right[i]) {
      return false;
    }
  }
  return true;
}

/** The 1-based line where two texts first differ, or 0 when they are the same. */
function firstDifference(left: string, right: string): number {
  const a = left.split("\n");
  const b = right.split("\n");
  const count = Math.min(a.length, b.length);
  for (let i = 0; i < count; i++) {
    if (a[i] !== b[i]) {
      return i + 1;
    }
  }
  return a.length === b.length ? 0 : count + 1;
}

/**
 * Formats a parsed source. By default, the bytes must be decodable by both decoders in every
 * code span (`options.noDecode` skips decoding for raw/unmodeled sources), the output must
 * hold exactly the input's bytes (`format-byte-change`), and a second pass must leave the
 * output alone (`format-not-idempotent`). A source that fails any gate is refused with a code
 * and the line the problem is on, and the caller writes nothing.
 */
export function formatSource(
  rawMap: ByteSourceMap,
  source: string,
  arch: ArchDescriptor = DEFAULT_ARCH,
  options?: FormatOptions,
): FormatResult {
  const noDecode = options?.noDecode === true;
  const map = withElfHeaderData(rawMap);
  let spans: SpanInsns[];
  if (noDecode) {
    spans = codeSpans(map).map((span) => ({ span, insns: [] }));
  } else {
    const decoded = decodeSpans(map, arch);
    if (decoded.ok === false) {
      return { ok: false, code: decoded.code, message: decoded.message, line: decoded.line };
    }
    spans = decoded.spans;
  }

  const first = render(spans, map);
  const text = first.text;

  const reparsed = parseHexWithMap(text, map.file);
  if (reparsed.ok === false) {
    return {
      ok: false,
      code: "format-byte-change",
      message: "the formatted source no longer parses: " + reparsed.error.message,
      line: reparsed.error.line,
    };
  }
  const reparsedMap = withElfHeaderData(reparsed.map);
  if (sameBytes(reparsedMap.bytes, map.bytes) === false) {
    return {
      ok: false,
      code: "format-byte-change",
      message:
        "the formatted source would hold " + String(reparsedMap.bytes.length) + " bytes, not " +
        String(map.bytes.length),
      line: null,
    };
  }

  let second = "";
  if (noDecode) {
    const reSpans = codeSpans(reparsedMap).map((span) => ({ span, insns: [] }));
    second = render(reSpans, reparsedMap).text;
  } else {
    const redecoded = decodeSpans(reparsedMap, arch);
    second = redecoded.ok ? render(redecoded.spans, reparsedMap).text : "";
  }
  if (second !== text) {
    return {
      ok: false,
      code: "format-not-idempotent",
      message: "a second pass changed the source again",
      line: firstDifference(text, second),
    };
  }

  return { ok: true, text, changed: text !== source, report: first.report };
}
