/**
 * The line-framed byte map: which source line holds each byte, and what the line says
 * about itself.
 *
 * `parseHexInput` keeps only the bytes. A diagnostic that reports an offset, a faulting
 * IP, or a profile sample also has to name the line, its author annotation, its label,
 * and whether the line is code or data. This module adds that framing without decoding
 * anything: the bytes come from `parseHexInput` unchanged, and every other field comes
 * from the source text alone. Mapping an offset to a line is a binary search over
 * `[startByte, endByte)`.
 *
 * Three annotations are read, all of them strictly read-only. A comment starts at the first
 * `;` or `#` on a line, and both characters are read the same way:
 *
 *   `; data:` and `; code:` set the span kind of the line they appear on and of every
 *   following line, until the next marker. They are reserved names and never labels.
 *
 *   `; name: rest` defines the label `name` at that line's first byte, with `rest` as
 *   the author comment. `; name:` on a line of its own defines the label at the next
 *   byte, which is also how a label at the end of the file is written. A label name
 *   starts with a letter, `.` or `_`, and continues with those and digits.
 *
 *   Anything else after `;` is only an author comment.
 *
 * A comment never changes a byte, and no field here is a decoded mnemonic. A diagnostic
 * prints the annotation as `authorComment`, separate from anything a decoder says.
 */
import { parseHexInput, splitComment, type ParseError, type WordOrder } from "./parse-hex.ts";

/** Whether a line holds instructions or data. The default is `code`. */
export type SpanKind = "code" | "data";

/** One source line that carries bytes, an annotation, or both. */
export type SourceLine = {
  /** The source name given to `parseHexWithMap`, such as a hex file path. */
  file: string;
  /** 1-based line number in the source. */
  line: number;
  /** Byte offset of the line's first byte. Equal to `endByte` when the line has none. */
  startByte: number;
  /** Byte offset just past the line's last byte. */
  endByte: number;
  /** Span kind in effect on this line, from the nearest `; data:` or `; code:` marker. */
  spanKind: SpanKind;
  /** The written ruler prefix, as a byte offset; null when the line has no ruler. */
  rulerOffset: number | null;
  /** A label this line defines; null when it defines none. */
  label: string | null;
  /** The author comment, without the `;`, the label, or a span marker. */
  comment: string;
  /** The source line as written, without its line terminator. */
  rawText: string;
};

/** The bytes of a hex source together with its line framing. */
export type ByteSourceMap = {
  file: string;
  bytes: number[];
  /** The word order the source declares, `bytes` when it declares none. */
  wordOrder: WordOrder;
  /** The 1-based line that declares the word order; 0 when it declares none. */
  wordOrderLine: number;
  lines: SourceLine[];
  /**
   * Every line of the source as written, without its line terminator, indexed by
   * `line - 1`. A lens that quotes surrounding lines reads them here, including the lines
   * that carry no bytes and no annotation.
   */
  sourceLines: string[];
};

export type ParseMapResult = { ok: true; map: ByteSourceMap } | { ok: false; error: ParseError };

type GappedMapResult = { ok: true; map: ByteSourceMap; gapBytes: number } | { ok: false; error: ParseError };

export type GapMeasureResult = { ok: true; totalBytes: number } | { ok: false; error: ParseError };

/** The largest cumulative gap or image size a gapped source may describe, in bytes. */
export const MAX_GAP_FILL: number = 64 * 1024 * 1024;

/** The offset notation the byte ruler uses: hex digits, optionally `0x`-prefixed. */
function readRuler(text: string): { rulerOffset: number | null; rest: string } {
  const colon = text.indexOf(":");
  if (colon < 0 || colon > 8) {
    return { rulerOffset: null, rest: text };
  }
  const head = text.slice(0, colon).trim();
  const digits = head.startsWith("0x") ? head.slice(2) : head;
  return { rulerOffset: parseInt(digits, 16), rest: text.slice(colon + 1).trim() };
}

function countBytes(text: string): number {
  let count = 0;
  for (const token of text.split(/\s+/)) {
    if (token.length > 0) {
      count += token.length / 2;
    }
  }
  return count;
}

/** A label name: a letter, `.` or `_` first, then the same plus digits. */
function isLabelName(text: string): boolean {
  return /^[A-Za-z_.][A-Za-z0-9_.]*$/.test(text);
}

type Annotation = { label: string | null; comment: string; marker: SpanKind | null };

/**
 * Reads one annotation. A span marker is recognised before a label, so `data` and
 * `code` cannot name labels. A colon anywhere else stays part of the author comment.
 */
function readAnnotation(annotation: string): Annotation {
  if (annotation.length === 0) {
    return { label: null, comment: "", marker: null };
  }
  const colon = annotation.indexOf(":");
  if (colon > 0) {
    const head = annotation.slice(0, colon).trim();
    const rest = annotation.slice(colon + 1).trim();
    if (head === "data" || head === "code") {
      return { label: null, comment: rest, marker: head };
    }
    // A word-order declaration belongs to the whole source, not to a label or a comment.
    if (head === "word-order") {
      return { label: null, comment: rest, marker: null };
    }
    if (isLabelName(head)) {
      return { label: head, comment: rest, marker: null };
    }
  }
  return { label: null, comment: annotation, marker: null };
}

function withoutCarriageReturn(text: string): string {
  return text.endsWith("\r") ? text.slice(0, text.length - 1) : text;
}

/**
 * Parses a hex source and frames it by line. The bytes are `parseHexInput`'s bytes; a
 * source it refuses is refused here with the same error.
 */
export function parseHexWithMap(text: string, file: string): ParseMapResult {
  const parsed = parseHexInput(text);
  if (parsed.ok === false) {
    return { ok: false, error: parsed.error };
  }

  const sourceLines = text.split("\n");
  const lines: SourceLine[] = [];
  const written: string[] = [];
  let cursor = 0;
  let spanKind: SpanKind = "code";

  for (let i = 0; i < sourceLines.length; i++) {
    const raw = sourceLines[i] as string;
    written.push(withoutCarriageReturn(raw));
    const split = splitComment(raw);
    const body = split.body;
    const annotation = split.comment;
    const ruler = readRuler(body.trim());
    const read = readAnnotation(annotation);
    if (read.marker !== null) {
      spanKind = read.marker;
    }

    const startByte = cursor;
    const endByte = cursor + countBytes(ruler.rest);
    if (endByte > startByte || annotation.length > 0) {
      lines.push({
        file,
        line: i + 1,
        startByte,
        endByte,
        spanKind,
        rulerOffset: ruler.rulerOffset,
        label: read.label,
        comment: read.comment,
        rawText: withoutCarriageReturn(raw),
      });
    }
    cursor = endByte;
  }

  return {
    ok: true,
    map: {
      file,
      bytes: parsed.bytes,
      wordOrder: parsed.wordOrder,
      wordOrderLine: parsed.wordOrderLine,
      lines,
      sourceLines: written,
    },
  };
}

/**
 * Measures the cumulative byte length of a gapped hex source without allocating gap bytes.
 * Refuses backwards rulers and cumulative sizes past `maxTotalBytes` before any allocation.
 */
export function measureHexWithGaps(
  text: string,
  maxTotalBytes: number = MAX_GAP_FILL,
): GapMeasureResult {
  const parsed = parseHexInput(text);
  if (parsed.ok === false) {
    return { ok: false, error: parsed.error };
  }

  return measureValidatedLines(text.split("\n"), maxTotalBytes);
}

/** Check the rulers only after parseHexInput has validated the entire source. */
function measureValidatedLines(sourceLines: readonly string[], maxTotalBytes: number): GapMeasureResult {
  let cursor = 0;
  let totalGap = 0;
  for (let i = 0; i < sourceLines.length; i++) {
    const raw = sourceLines[i] as string;
    const body = splitComment(raw).body;
    const ruler = readRuler(body.trim());

    if (ruler.rulerOffset !== null && ruler.rulerOffset !== cursor) {
      if (ruler.rulerOffset < cursor) {
        return {
          ok: false,
          error: {
            code: "ruler-backwards",
            line: i + 1,
            text: String(ruler.rulerOffset),
            message: "ruler-backwards on line " + String(i + 1) + ": " + String(ruler.rulerOffset) +
              " is before the " + String(cursor) + " bytes already written",
          },
        };
      }
      const gap: number = ruler.rulerOffset - cursor;
      totalGap += gap;
      if (gap > MAX_GAP_FILL || totalGap > MAX_GAP_FILL || ruler.rulerOffset > maxTotalBytes) {
        return {
          ok: false,
          error: {
            code: "ruler-gap",
            line: i + 1,
            text: String(ruler.rulerOffset),
            message: "ruler-gap on line " + String(i + 1) + ": cumulative size " + String(ruler.rulerOffset) +
              " bytes is above the " + String(maxTotalBytes) + " byte limit",
          },
        };
      }
      cursor = ruler.rulerOffset;
    }

    const width = countBytes(ruler.rest);
    cursor += width;
    if (cursor > maxTotalBytes) {
      return {
        ok: false,
        error: {
          code: "ruler-gap",
          line: i + 1,
          text: String(cursor),
          message: "ruler-gap on line " + String(i + 1) + ": cumulative size " + String(cursor) +
            " bytes is above the " + String(maxTotalBytes) + " byte limit",
        },
      };
    }
  }

  return { ok: true, totalBytes: cursor };
}

/**
 * Parses a hex source whose rulers are absolute byte offsets, the way `xxd -r` writes the
 * file it describes: a ruler past the current offset moves the writing position forward,
 * and the bytes it skips are zeros. An author reserves space that way for a segment, an
 * alignment hole, or a data pack appended after the program, and the image carries zeros
 * there. A ruler that moves backwards is refused, because two lines would claim the same
 * bytes. A source without rulers is contiguous, the same as `parseHexWithMap`.
 *
 * The bytes are the image's bytes, not `parseHexInput`'s: the gaps are part of them. The
 * line framing is the same in every other respect, and an offset resolves to its line the
 * same way. The cumulative size is checked before any zero bytes are allocated.
 */
export function parseHexWithGaps(
  text: string,
  file: string,
  maxTotalBytes: number = MAX_GAP_FILL,
): GappedMapResult {
  const parsed = parseHexInput(text);
  if (parsed.ok === false) {
    return { ok: false, error: parsed.error };
  }

  const sourceLines = text.split("\n");
  const measured = measureValidatedLines(sourceLines, maxTotalBytes);
  if (measured.ok === false) {
    return { ok: false, error: measured.error };
  }

  const lines: SourceLine[] = [];
  const written: string[] = [];
  const bytes: number[] = [];
  let flat = 0;
  let spanKind: SpanKind = "code";

  for (let i = 0; i < sourceLines.length; i++) {
    const raw = sourceLines[i] as string;
    written.push(withoutCarriageReturn(raw));
    const split = splitComment(raw);
    const body = split.body;
    const annotation = split.comment;
    const ruler = readRuler(body.trim());
    const read = readAnnotation(annotation);
    if (read.marker !== null) {
      spanKind = read.marker;
    }

    if (ruler.rulerOffset !== null && ruler.rulerOffset > bytes.length) {
      const gap: number = ruler.rulerOffset - bytes.length;
      for (let g = 0; g < gap; g++) bytes.push(0);
    }

    const startByte = bytes.length;
    const width = countBytes(ruler.rest);
    for (let b = 0; b < width; b++) {
      bytes.push(parsed.bytes[flat + b] as number);
    }
    flat += width;
    const endByte = bytes.length;
    if (endByte > startByte || annotation.length > 0) {
      lines.push({
        file,
        line: i + 1,
        startByte,
        endByte,
        spanKind,
        rulerOffset: ruler.rulerOffset,
        label: read.label,
        comment: read.comment,
        rawText: withoutCarriageReturn(raw),
      });
    }
  }

  return {
    ok: true,
    gapBytes: bytes.length - parsed.bytes.length,
    map: {
      file,
      bytes,
      wordOrder: parsed.wordOrder,
      wordOrderLine: parsed.wordOrderLine,
      lines,
      sourceLines: written,
    },
  };
}

/**
 * The line that holds a byte offset, or null when no line does. Only lines that carry
 * bytes can hold one, so a line that only defines a label or a span maps nothing.
 */
export function lineAtOffset(map: ByteSourceMap, offset: number): SourceLine | null {
  if (Number.isInteger(offset) === false || offset < 0) {
    return null;
  }
  const lines = map.lines;
  let low = 0;
  let high = lines.length;
  while (low < high) {
    const mid = Math.floor((low + high) / 2);
    const record = lines[mid] as SourceLine;
    if (record.endByte > offset) {
      high = mid;
    } else {
      low = mid + 1;
    }
  }
  if (low >= lines.length) {
    return null;
  }
  const found = lines[low] as SourceLine;
  if (found.startByte <= offset && offset < found.endByte) {
    return found;
  }
  return null;
}

/**
 * The offset a label is defined at, or null when the source defines none. When a label
 * is defined more than once, the first definition in source order is returned; the
 * branch-annotation lens refuses the duplicated name.
 */
export function labelOffset(map: ByteSourceMap, label: string): number | null {
  for (const record of map.lines) {
    if (record.label === label) {
      return record.startByte;
    }
  }
  return null;
}
