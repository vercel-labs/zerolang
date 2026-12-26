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
import {
  commentIndex,
  parseHexSource,
  type ParseError,
  type ParsedHexLine,
  type ParsedHexSource,
  type WordOrder,
} from "./parse-hex.ts";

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

export type GapMeasureResult = { ok: true; totalBytes: number } | { ok: false; error: ParseError };

export type PackHexResult =
  | { ok: true; buffer: Buffer; gaps: number }
  | { ok: false; error: ParseError };

type MeasuredGaps =
  | { ok: true; totalBytes: number; totalGap: number }
  | { ok: false; error: ParseError };

/** The largest cumulative gap or image size a gapped source may describe, in bytes. */
export const MAX_GAP_FILL: number = 64 * 1024 * 1024;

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
 * Returns the byte end offset of a leading ELF64 little-endian header + program-header
 * table (`max(64, e_phoff + e_phentsize * e_phnum)`), or `0` when `bytes` does not start
 * with a valid ELF64 LE header.
 *
 * Used by `lint`, `lint-offsets`, and `fmt` so whole-image ELF `.hex` files do not have
 * their ELF header and program headers decoded as machine instructions when the author did
 * not wrap them in an explicit `; data:` / `; code:` pair.
 */
type ElfHeaderSpan = { readonly start: number; readonly end: number };

/**
 * Returns the exact byte ranges of a leading ELF64 little-endian file header (`[0, 64)`) and,
 * if valid and within `bytes.length`, its program-header table (`[e_phoff, e_phoff + e_phentsize * e_phnum)`).
 * Unlike a single `[0, phdrEnd)` prefix, executable code placed between byte 64 and a later
 * program-header table is NEVER swallowed.
 */
export function elfHeaderDataRanges(bytes: readonly number[]): ElfHeaderSpan[] {
  if (bytes.length < 64) return [];
  if (
    (bytes[0] as number) !== 0x7f ||
    (bytes[1] as number) !== 0x45 ||
    (bytes[2] as number) !== 0x4c ||
    (bytes[3] as number) !== 0x46
  ) {
    return [];
  }
  // ELFCLASS64 (2), ELFDATA2LSB (1), EV_CURRENT (1)
  if ((bytes[4] as number) !== 2 || (bytes[5] as number) !== 1 || (bytes[6] as number) !== 1) {
    return [];
  }
  const spans: ElfHeaderSpan[] = [{ start: 0, end: 64 }];
  const phOffLo =
    ((bytes[32] as number) |
      ((bytes[33] as number) << 8) |
      ((bytes[34] as number) << 16) |
      ((bytes[35] as number) << 24)) >>>
    0;
  const phOffHi =
    ((bytes[36] as number) |
      ((bytes[37] as number) << 8) |
      ((bytes[38] as number) << 16) |
      ((bytes[39] as number) << 24)) >>>
    0;
  const phEntSize = (bytes[54] as number) | ((bytes[55] as number) << 8);
  const phNum = (bytes[56] as number) | ((bytes[57] as number) << 8);
  if (phOffHi === 0 && phOffLo >= 64 && phEntSize === 56 && phNum >= 1 && phNum <= 64) {
    const end = phOffLo + phEntSize * phNum;
    if (end <= bytes.length) {
      if (phOffLo === 64) {
        // Coalesce contiguous ELF header [0, 64) + program-header table [64, end) into one span
        // so source lines crossing byte 64 are still classified as ELF header data.
        spans[0] = { start: 0, end };
      } else {
        spans.push({ start: phOffLo, end });
      }
    }
  }
  return spans;
}

/**
 * Returns the end offset of a contiguous leading ELF64 little-endian header + immediately
 * following program-header table (`e_phoff === 64`), or `64` for a valid ELF64 header whose
 * program headers sit later, or `0` for non-ELF files.
 */
export function elfHeaderPrefixEnd(bytes: readonly number[]): number {
  const spans = elfHeaderDataRanges(bytes);
  if (spans.length === 0) return 0;
  return (spans[0] as ElfHeaderSpan).end;
}

function lineInsideElfHeaderRanges(startByte: number, endByte: number, spans: readonly ElfHeaderSpan[]): boolean {
  for (let i = 0; i < spans.length; i++) {
    const sp = spans[i] as ElfHeaderSpan;
    if (startByte >= sp.start && endByte <= sp.end) return true;
  }
  return false;
}

/**
 * Computes for each 1-based source line whether the author has placed an explicit `; code:`
 * marker currently in effect (not superseded by a subsequent `; data:` marker).
 */
function explicitCodeLinesOf(sourceLines: readonly string[]): boolean[] {
  const out: boolean[] = new Array<boolean>(sourceLines.length + 1);
  let explicitCode = false;
  for (let i = 0; i < sourceLines.length; i++) {
    const raw = sourceLines[i] as string;
    const ci = commentIndex(raw);
    const comment = ci >= 0 ? raw.slice(ci + 1).trim() : "";
    if (comment.length > 0) {
      const ann = readAnnotation(comment);
      if (ann.marker === "code") explicitCode = true;
      else if (ann.marker === "data") explicitCode = false;
    }
    out[i + 1] = explicitCode;
  }
  return out;
}

/**
 * Returns a view of `map` in which lines lying wholly inside an ELF64 LE file header (`[0, 64)`)
 * or program-header table (`[e_phoff, e_phoff + e_phentsize * e_phnum)`) have `spanKind: "data"`,
 * unless the author explicitly marked them with `; code:`.
 * Lines outside those exact structures (including code placed before a trailing program-header
 * table, and non-ELF files) are returned completely unchanged.
 */
export function withElfHeaderData(map: ByteSourceMap): ByteSourceMap {
  const spans = elfHeaderDataRanges(map.bytes);
  if (spans.length === 0) return map;
  const explicitCode = explicitCodeLinesOf(map.sourceLines);
  let changed = false;
  for (let i = 0; i < map.lines.length; i++) {
    const rec = map.lines[i] as SourceLine;
    if (
      rec.spanKind !== "data" &&
      explicitCode[rec.line] !== true &&
      lineInsideElfHeaderRanges(rec.startByte, rec.endByte, spans)
    ) {
      changed = true;
      break;
    }
  }
  if (!changed) return map;
  const lines: SourceLine[] = [];
  for (let i = 0; i < map.lines.length; i++) {
    const rec = map.lines[i] as SourceLine;
    if (
      rec.spanKind !== "data" &&
      explicitCode[rec.line] !== true &&
      lineInsideElfHeaderRanges(rec.startByte, rec.endByte, spans)
    ) {
      lines.push({
        file: rec.file,
        line: rec.line,
        startByte: rec.startByte,
        endByte: rec.endByte,
        spanKind: "data",
        rulerOffset: rec.rulerOffset,
        label: rec.label,
        comment: rec.comment,
        rawText: rec.rawText,
      });
    } else {
      lines.push(rec);
    }
  }
  return {
    file: map.file,
    bytes: map.bytes,
    wordOrder: map.wordOrder,
    wordOrderLine: map.wordOrderLine,
    lines,
    sourceLines: map.sourceLines,
  };
}

/**
 * Parses a hex source and frames it by line. The bytes are `parseHexInput`'s bytes; a
 * source it refuses is refused here with the same error.
 */
export function parseHexWithMap(text: string, file: string): ParseMapResult {
  const parsed = parseHexSource(text);
  if (parsed.ok === false) {
    return { ok: false, error: parsed.error };
  }
  const src = parsed.source;

  const lines: SourceLine[] = [];
  const written: string[] = [];
  let cursor = 0;
  let spanKind: SpanKind = "code";

  for (let i = 0; i < src.sourceLines.length; i++) {
    const cleanRaw = withoutCarriageReturn(src.sourceLines[i] as string);
    written.push(cleanRaw);
    const entry = src.parsedLines[i] as ParsedHexLine;
    const read = readAnnotation(entry.annotation);
    if (read.marker !== null) {
      spanKind = read.marker;
    }

    const startByte = cursor;
    const endByte = cursor + entry.byteCount;
    if (endByte > startByte || entry.annotation.length > 0) {
      lines.push({
        file,
        line: entry.line,
        startByte,
        endByte,
        spanKind,
        rulerOffset: entry.rulerOffset,
        label: read.label,
        comment: read.comment,
        rawText: cleanRaw,
      });
    }
    cursor = endByte;
  }

  return {
    ok: true,
    map: {
      file,
      bytes: src.bytes,
      wordOrder: src.wordOrder,
      wordOrderLine: src.wordOrderLine,
      lines,
      sourceLines: written,
    },
  };
}

function measureParsedGaps(
  parsedLines: readonly ParsedHexLine[],
  maxTotalBytes: number,
): MeasuredGaps {
  let cursor = 0;
  let totalGap = 0;
  for (let i = 0; i < parsedLines.length; i++) {
    const entry = parsedLines[i] as ParsedHexLine;
    if (entry.rulerOffset !== null && entry.rulerOffset !== cursor) {
      if (entry.rulerOffset < cursor) {
        return {
          ok: false,
          error: {
            code: "ruler-backwards",
            line: entry.line,
            text: String(entry.rulerOffset),
            message: "ruler-backwards on line " + String(entry.line) + ": " + String(entry.rulerOffset) +
              " is before the " + String(cursor) + " bytes already written",
          },
        };
      }
      const gap: number = entry.rulerOffset - cursor;
      totalGap += gap;
      if (gap > MAX_GAP_FILL || totalGap > MAX_GAP_FILL || entry.rulerOffset > maxTotalBytes) {
        return {
          ok: false,
          error: {
            code: "ruler-gap",
            line: entry.line,
            text: String(entry.rulerOffset),
            message: "ruler-gap on line " + String(entry.line) + ": cumulative size " + String(entry.rulerOffset) +
              " bytes is above the " + String(maxTotalBytes) + " byte limit",
          },
        };
      }
      cursor = entry.rulerOffset;
    }

    cursor += entry.byteCount;
    if (cursor > maxTotalBytes) {
      return {
        ok: false,
        error: {
          code: "ruler-gap",
          line: entry.line,
          text: String(cursor),
          message: "ruler-gap on line " + String(entry.line) + ": cumulative size " + String(cursor) +
            " bytes is above the " + String(maxTotalBytes) + " byte limit",
        },
      };
    }
  }

  return { ok: true, totalBytes: cursor, totalGap };
}

/**
 * Measures the cumulative byte length of an already-parsed hex source without allocating
 * gap bytes.
 */
export function measureParsedHexWithGaps(
  source: ParsedHexSource,
  maxTotalBytes: number = MAX_GAP_FILL,
): GapMeasureResult {
  const measured = measureParsedGaps(source.parsedLines, maxTotalBytes);
  if (measured.ok === false) {
    return { ok: false, error: measured.error };
  }
  return { ok: true, totalBytes: measured.totalBytes };
}

/**
 * Measures the cumulative byte length of a gapped hex source without allocating gap bytes.
 * Refuses backwards rulers and cumulative sizes past `maxTotalBytes` before any allocation.
 */
export function measureHexWithGaps(
  text: string,
  maxTotalBytes: number = MAX_GAP_FILL,
): GapMeasureResult {
  const parsed = parseHexSource(text);
  if (parsed.ok === false) {
    return { ok: false, error: parsed.error };
  }
  return measureParsedHexWithGaps(parsed.source, maxTotalBytes);
}

/**
 * Builds a gapped `ByteSourceMap` from an already-parsed hex source without re-parsing text.
 */
export function parseHexWithGapsFromSource(
  src: ParsedHexSource,
  file: string,
  maxTotalBytes: number = MAX_GAP_FILL,
): ParseMapResult {
  const measured = measureParsedGaps(src.parsedLines, maxTotalBytes);
  if (measured.ok === false) {
    return { ok: false, error: measured.error };
  }

  const lines: SourceLine[] = [];
  const written: string[] = [];
  const hasGaps = measured.totalGap > 0;
  const bytes: number[] = hasGaps ? [] : src.bytes;
  let cursor = 0;
  let flat = 0;
  let spanKind: SpanKind = "code";

  for (let i = 0; i < src.sourceLines.length; i++) {
    const cleanRaw = withoutCarriageReturn(src.sourceLines[i] as string);
    written.push(cleanRaw);
    const entry = src.parsedLines[i] as ParsedHexLine;
    const read = readAnnotation(entry.annotation);
    if (read.marker !== null) {
      spanKind = read.marker;
    }

    if (hasGaps && entry.rulerOffset !== null && entry.rulerOffset > cursor) {
      const gap: number = entry.rulerOffset - cursor;
      for (let g = 0; g < gap; g++) bytes.push(0);
      cursor = entry.rulerOffset;
    }

    const startByte = cursor;
    const width = entry.byteCount;
    if (hasGaps) {
      for (let b = 0; b < width; b++) {
        bytes.push(src.bytes[flat + b] as number);
      }
      flat += width;
    }
    cursor += width;
    const endByte = cursor;
    if (endByte > startByte || entry.annotation.length > 0) {
      lines.push({
        file,
        line: entry.line,
        startByte,
        endByte,
        spanKind,
        rulerOffset: entry.rulerOffset,
        label: read.label,
        comment: read.comment,
        rawText: cleanRaw,
      });
    }
  }

  return {
    ok: true,
    map: {
      file,
      bytes,
      wordOrder: src.wordOrder,
      wordOrderLine: src.wordOrderLine,
      lines,
      sourceLines: written,
    },
  };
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
): ParseMapResult {
  const parsed = parseHexSource(text);
  if (parsed.ok === false) {
    return { ok: false, error: parsed.error };
  }
  return parseHexWithGapsFromSource(parsed.source, file, maxTotalBytes);
}

/**
 * Parses a hex source once, validates its rulers and cumulative gap bound, and writes the
 * exact image bytes (with skipped ruler offsets filled with `0x00`) into a `Buffer`.
 */
export function packHexWithGaps(
  text: string,
  maxTotalBytes: number = MAX_GAP_FILL,
): PackHexResult {
  const parsed = parseHexSource(text);
  if (parsed.ok === false) {
    return { ok: false, error: parsed.error };
  }
  const src = parsed.source;
  const measured = measureParsedGaps(src.parsedLines, maxTotalBytes);
  if (measured.ok === false) {
    return { ok: false, error: measured.error };
  }

  const buffer = Buffer.alloc(measured.totalBytes);
  const srcBytes = src.bytes;
  if (measured.totalGap === 0) {
    for (let i = 0; i < srcBytes.length; i++) {
      buffer[i] = srcBytes[i] as number;
    }
    return { ok: true, buffer, gaps: 0 };
  }

  let cursor = 0;
  let flat = 0;
  for (let i = 0; i < src.parsedLines.length; i++) {
    const entry = src.parsedLines[i] as ParsedHexLine;
    if (entry.rulerOffset !== null && entry.rulerOffset > cursor) {
      cursor = entry.rulerOffset;
    }
    const width = entry.byteCount;
    for (let b = 0; b < width; b++) {
      buffer[cursor + b] = srcBytes[flat + b] as number;
    }
    cursor += width;
    flat += width;
  }

  return { ok: true, buffer, gaps: measured.totalGap };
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
