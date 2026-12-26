/**
 * Parses the byte views an author supplies.
 *
 * The strict rule: only hex bytes carry information. Everything from `;` or `#` to the end
 * of a line is discarded before parsing, so an assembly comment is a read-only lens and
 * can never influence the bytes that are verified.
 *
 * Accepted forms, per line:
 *   `31 c0`                     spaced hex pairs
 *   `0000: 31 c0          ; …`  instruction-framed hex with a byte-offset ruler
 *   `31c0`                      pairs run together
 *
 * A source may declare that it writes 32-bit words instead of bytes:
 *
 *   `# word-order: le32`        an 8-hex-digit token is a 32-bit word stored little-endian
 *   `# word-order: bytes`       the default: every token is a run of byte pairs
 *
 * Without a declaration, tokens are bytes, exactly as before. `le32` sources may mix
 * 8-digit words with 2-digit bytes; the declaration says how a word is laid out in memory,
 * and a 2-digit token is always one byte.
 *
 * Each line is reported with the byte offset it starts at and the annotation it carries,
 * so a caller that holds the source can compare what the annotation claims with what the
 * bytes decode to. The bytes themselves never depend on the annotation.
 */
export type ParseErrorCode =
  | "empty-input"
  | "bad-hex"
  | "odd-digit"
  | "bad-offset"
  /* A source whose declared word order is unknown, missing, or declared twice. */
  | "bad-word-order"
  /* A token in a `le32` source that is neither a byte pair nor a 32-bit word. */
  | "bad-word"
  /* A source whose rulers cannot name the offsets of one image. `parseHexInput` never
   * reaches these two; `parseHexWithGaps` does, because it places bytes at their rulers. */
  | "ruler-backwards"
  | "ruler-gap";

export type ParseError = {
  code: ParseErrorCode;
  line: number;
  text: string;
  message: string;
};

/** How the hex digits of a source map onto the bytes of the image. */
export type WordOrder = "bytes" | "le32";

/** One source line: where its bytes start and what it annotates. */
export type HexLine = {
  /** 1-based line number in the source. */
  line: number;
  /** Byte offset of the line's first byte; the next byte when the line carries none. */
  offset: number;
  /** Text after the comment character, trimmed; empty when the line has no annotation. */
  annotation: string;
};

/** One parsed source line with its ruler offset, authored byte count, and comment annotation. */
export type ParsedHexLine = {
  /** 1-based line number in the source. */
  line: number;
  /** The written ruler prefix as a byte offset, or null when the line has no ruler. */
  rulerOffset: number | null;
  /** Number of authored bytes on this line. */
  byteCount: number;
  /** Text after the comment character, trimmed; empty when the line has no annotation. */
  annotation: string;
};

/** One full parse of a hex source: bytes, line metadata, raw lines, and word order. */
export type ParsedHexSource = {
  /** Every authored byte in source order, without ruler gaps. */
  bytes: number[];
  /** Per-line metadata, one entry per line in `sourceLines` (index `i` is line `i + 1`). */
  parsedLines: ParsedHexLine[];
  /** Every raw line from `text.split("\n")`. */
  sourceLines: string[];
  /** The word order in effect, `bytes` when the source declares none. */
  wordOrder: WordOrder;
  /** The 1-based line that declares the word order; 0 when it declares none. */
  wordOrderLine: number;
};

export type ParseSourceResult =
  | { ok: true; source: ParsedHexSource }
  | { ok: false; error: ParseError };

export type ParseResult =
  | {
      ok: true;
      bytes: number[];
      lines: HexLine[];
      /** The word order in effect, `bytes` when the source declares none. */
      wordOrder: WordOrder;
      /** The 1-based line that declares the word order; 0 when it declares none. */
      wordOrderLine: number;
    }
  | { ok: false; error: ParseError };

/** Lookup table mapping ASCII code units to 0..15 for hex digits and -1 otherwise. */
const HEX_NIBBLE: Int8Array = buildHexNibbleTable();

function buildHexNibbleTable(): Int8Array {
  const table = new Int8Array(128);
  for (let i = 0; i < 128; i++) {
    table[i] = -1;
  }
  for (let i = 0; i <= 9; i++) {
    table[0x30 + i] = i;
  }
  for (let i = 0; i < 6; i++) {
    table[0x41 + i] = 10 + i;
    table[0x61 + i] = 10 + i;
  }
  return table;
}

/** Matches ECMAScript `/\s/` and `String.prototype.trim()` for every UTF-16 code unit. */
function isWhitespace(cc: number): boolean {
  if (cc === 0x20 || cc === 0x09 || cc === 0x0d || cc === 0x0a || cc === 0x0b || cc === 0x0c) {
    return true;
  }
  if (cc < 0x80) {
    return false;
  }
  return (
    cc === 0xa0 ||
    cc === 0xfeff ||
    cc === 0x1680 ||
    (cc >= 0x2000 && cc <= 0x200a) ||
    cc === 0x2028 ||
    cc === 0x2029 ||
    cc === 0x202f ||
    cc === 0x205f ||
    cc === 0x3000
  );
}

function makeLineError(code: ParseErrorCode, line: number, text: string, detail: string): ParseError {
  return { code, line, text, message: code + " on line " + String(line) + ": " + detail };
}

/**
 * The index where a line's comment starts: the first `;` or `#`, whichever comes first, or
 * -1 when the line has none. `#` is a comment introducer like `;` and carries no bytes.
 */
export function commentIndex(line: string): number {
  const len = line.length;
  for (let i = 0; i < len; i++) {
    const cc = line.charCodeAt(i);
    if (cc === 0x3b || cc === 0x23) {
      return i;
    }
  }
  return -1;
}

/** A line split at its first comment character. `comment` is trimmed and has no marker. */
export function splitComment(line: string): { body: string; comment: string } {
  const at = commentIndex(line);
  if (at < 0) {
    return { body: line, comment: "" };
  }
  return { body: line.slice(0, at), comment: line.slice(at + 1).trim() };
}

function isWordOrder(value: string): value is WordOrder {
  return value === "bytes" || value === "le32";
}

type WordOrderRead = { kind: "none" } | { kind: "set"; value: WordOrder } | { kind: "bad"; value: string };

/** Reads one annotation as a `word-order:` declaration, or reports that it is not one. */
function readWordOrder(comment: string): WordOrderRead {
  if (comment.length < 10) {
    return { kind: "none" };
  }
  const first = comment.charCodeAt(0);
  if (first !== 0x77 && first !== 0x57) {
    return { kind: "none" };
  }
  const colon = comment.indexOf(":");
  const head = (colon < 0 ? comment : comment.slice(0, colon)).trim().toLowerCase();
  if (head !== "word-order") {
    return { kind: "none" };
  }
  const value = colon < 0 ? "" : comment.slice(colon + 1).trim().toLowerCase();
  if (isWordOrder(value)) {
    return { kind: "set", value };
  }
  return { kind: "bad", value };
}

function parseTokensSlice(
  line: string,
  start: number,
  end: number,
  lineNumber: number,
  wordOrder: WordOrder,
  out: number[],
  columnsOut: number[] | null = null,
): ParseError | null {
  let pos = start;
  while (pos < end) {
    while (pos < end && isWhitespace(line.charCodeAt(pos))) {
      pos += 1;
    }
    if (pos >= end) {
      break;
    }
    const tokStart = pos;
    let validHex = true;
    while (pos < end) {
      const cc = line.charCodeAt(pos);
      if (isWhitespace(cc)) {
        break;
      }
      if (cc >= 128 || (HEX_NIBBLE[cc] as number) < 0) {
        validHex = false;
      }
      pos += 1;
    }
    const tokLen = pos - tokStart;
    if (!validHex) {
      const token = line.slice(tokStart, pos);
      return makeLineError("bad-hex", lineNumber, token, token);
    }
    if (wordOrder === "le32") {
      if (tokLen === 2) {
        const b =
          ((HEX_NIBBLE[line.charCodeAt(tokStart)] as number) << 4) |
          (HEX_NIBBLE[line.charCodeAt(tokStart + 1)] as number);
        out.push(b);
        if (columnsOut !== null) columnsOut.push(tokStart);
        continue;
      }
      if (tokLen === 8) {
        const b0 =
          ((HEX_NIBBLE[line.charCodeAt(tokStart + 6)] as number) << 4) |
          (HEX_NIBBLE[line.charCodeAt(tokStart + 7)] as number);
        const b1 =
          ((HEX_NIBBLE[line.charCodeAt(tokStart + 4)] as number) << 4) |
          (HEX_NIBBLE[line.charCodeAt(tokStart + 5)] as number);
        const b2 =
          ((HEX_NIBBLE[line.charCodeAt(tokStart + 2)] as number) << 4) |
          (HEX_NIBBLE[line.charCodeAt(tokStart + 3)] as number);
        const b3 =
          ((HEX_NIBBLE[line.charCodeAt(tokStart)] as number) << 4) |
          (HEX_NIBBLE[line.charCodeAt(tokStart + 1)] as number);
        out.push(b0);
        out.push(b1);
        out.push(b2);
        out.push(b3);
        if (columnsOut !== null) {
          columnsOut.push(tokStart + 6);
          columnsOut.push(tokStart + 4);
          columnsOut.push(tokStart + 2);
          columnsOut.push(tokStart);
        }
        continue;
      }
      const token = line.slice(tokStart, pos);
      return makeLineError(
        "bad-word",
        lineNumber,
        token,
        '"' + token + '" is neither a 2-digit byte nor an 8-digit 32-bit word; this source ' +
          'declares "# word-order: le32", so write 8 hex digits per word or 2 per byte',
      );
    }
    if ((tokLen & 1) !== 0) {
      const token = line.slice(tokStart, pos);
      return makeLineError("odd-digit", lineNumber, token, token);
    }
    let idx = tokStart;
    while (idx < pos) {
      const byte =
        ((HEX_NIBBLE[line.charCodeAt(idx)] as number) << 4) |
        (HEX_NIBBLE[line.charCodeAt(idx + 1)] as number);
      out.push(byte);
      if (columnsOut !== null) columnsOut.push(idx);
      idx += 2;
    }
  }
  return null;
}

/**
 * Returns the exact 0-based UTF-16 start column of every emitted byte on `raw`, using the exact
 * comment stripping, Unicode whitespace rules, ruler parsing, and `wordOrder` (`bytes` or `le32`)
 * of `parseHexSource`. Returns `null` if the line does not parse cleanly.
 */
export function parseLineByteColumns(raw: string, wordOrder: WordOrder): number[] | null {
  const commentAt = commentIndex(raw);
  let end = commentAt < 0 ? raw.length : commentAt;
  let start = 0;
  while (start < end && isWhitespace(raw.charCodeAt(start))) {
    start += 1;
  }
  while (end > start && isWhitespace(raw.charCodeAt(end - 1))) {
    end -= 1;
  }
  if (start >= end) {
    return [];
  }
  const colonLimit = start + 9 < end ? start + 9 : end;
  let colon = -1;
  for (let k = start; k < colonLimit; k++) {
    if (raw.charCodeAt(k) === 0x3a) {
      colon = k;
      break;
    }
  }
  if (colon >= 0) {
    let headEnd = colon;
    while (headEnd > start && isWhitespace(raw.charCodeAt(headEnd - 1))) {
      headEnd -= 1;
    }
    let dStart = start;
    if (
      headEnd - dStart >= 2 &&
      raw.charCodeAt(dStart) === 0x30 &&
      raw.charCodeAt(dStart + 1) === 0x78
    ) {
      dStart += 2;
    }
    if (dStart >= headEnd) return null;
    for (let k = dStart; k < headEnd; k++) {
      const cc = raw.charCodeAt(k);
      const nib = cc < 128 ? (HEX_NIBBLE[cc] as number) : -1;
      if (nib < 0) return null;
    }
    start = colon + 1;
    while (start < end && isWhitespace(raw.charCodeAt(start))) {
      start += 1;
    }
  }
  if (start >= end) {
    return [];
  }
  const dummyBytes: number[] = [];
  const columns: number[] = [];
  const err = parseTokensSlice(raw, start, end, 1, wordOrder, dummyBytes, columns);
  if (err !== null) return null;
  return columns;
}

/**
 * Parses a hex source once, keeping each line's ruler offset, byte count, and comment
 * annotation so callers that measure gaps or frame source maps never re-parse the text.
 */
export function parseHexSource(text: string): ParseSourceResult {
  const sourceLines = text.split("\n");
  const lineCount = sourceLines.length;
  const commentPositions = new Int32Array(lineCount);
  const annotations: string[] = new Array<string>(lineCount);
  let wordOrder: WordOrder = "bytes";
  let wordOrderLine = 0;

  for (let i = 0; i < lineCount; i++) {
    const raw = sourceLines[i] as string;
    const at = commentIndex(raw);
    commentPositions[i] = at;
    if (at < 0) {
      annotations[i] = "";
      continue;
    }
    const comment = raw.slice(at + 1).trim();
    annotations[i] = comment;
    const read = readWordOrder(comment);
    if (read.kind === "none") {
      continue;
    }
    if (read.kind === "bad") {
      const written = read.value.length === 0 ? "nothing" : `"${read.value}"`;
      return {
        ok: false,
        error: {
          code: "bad-word-order",
          line: i + 1,
          text: read.value,
          message:
            "bad-word-order on line " + String(i + 1) + ": word order " + written +
            " is not known; write \"# word-order: bytes\" for hex byte pairs or " +
            "\"# word-order: le32\" for 32-bit words stored little-endian",
        },
      };
    }
    if (wordOrderLine !== 0 && wordOrder !== read.value) {
      return {
        ok: false,
        error: {
          code: "bad-word-order",
          line: i + 1,
          text: read.value,
          message:
            "bad-word-order on line " + String(i + 1) + ": the source declares " + read.value +
            ", but line " + String(wordOrderLine) + " already declares " + wordOrder +
            "; keep one declaration",
        },
      };
    }
    wordOrder = read.value;
    if (wordOrderLine === 0) {
      wordOrderLine = i + 1;
    }
  }

  const bytes: number[] = [];
  const parsedLines: ParsedHexLine[] = new Array<ParsedHexLine>(lineCount);
  for (let i = 0; i < lineCount; i++) {
    const lineNumber = i + 1;
    const raw = sourceLines[i] as string;
    const annotation = annotations[i] as string;
    const commentAt = commentPositions[i] as number;
    let end = commentAt < 0 ? raw.length : commentAt;
    let start = 0;
    while (start < end && isWhitespace(raw.charCodeAt(start))) {
      start += 1;
    }
    while (end > start && isWhitespace(raw.charCodeAt(end - 1))) {
      end -= 1;
    }
    if (start >= end) {
      parsedLines[i] = { line: lineNumber, rulerOffset: null, byteCount: 0, annotation };
      continue;
    }

    // Strip a byte-offset ruler such as `0000:` or `0x10:` at the start of a line.
    let rulerOffset: number | null = null;
    const colonLimit = start + 9 < end ? start + 9 : end;
    let colon = -1;
    for (let k = start; k < colonLimit; k++) {
      if (raw.charCodeAt(k) === 0x3a) {
        colon = k;
        break;
      }
    }
    if (colon >= 0) {
      let headEnd = colon;
      while (headEnd > start && isWhitespace(raw.charCodeAt(headEnd - 1))) {
        headEnd -= 1;
      }
      let dStart = start;
      if (
        headEnd - dStart >= 2 &&
        raw.charCodeAt(dStart) === 0x30 &&
        raw.charCodeAt(dStart + 1) === 0x78
      ) {
        dStart += 2;
      }
      if (dStart >= headEnd) {
        const head = raw.slice(start, headEnd);
        return { ok: false, error: makeLineError("bad-offset", lineNumber, head, head) };
      }
      let offsetVal = 0;
      for (let k = dStart; k < headEnd; k++) {
        const cc = raw.charCodeAt(k);
        const nib = cc < 128 ? (HEX_NIBBLE[cc] as number) : -1;
        if (nib < 0) {
          const head = raw.slice(start, headEnd);
          return { ok: false, error: makeLineError("bad-offset", lineNumber, head, head) };
        }
        offsetVal = offsetVal * 16 + nib;
      }
      rulerOffset = offsetVal;
      start = colon + 1;
      while (start < end && isWhitespace(raw.charCodeAt(start))) {
        start += 1;
      }
    }

    if (start >= end) {
      parsedLines[i] = { line: lineNumber, rulerOffset, byteCount: 0, annotation };
      continue;
    }

    const before = bytes.length;
    const error = parseTokensSlice(raw, start, end, lineNumber, wordOrder, bytes);
    if (error !== null) {
      return { ok: false, error };
    }
    parsedLines[i] = {
      line: lineNumber,
      rulerOffset,
      byteCount: bytes.length - before,
      annotation,
    };
  }

  if (bytes.length === 0) {
    return {
      ok: false,
      error: { code: "empty-input", line: 0, text: "", message: "no hex bytes given" },
    };
  }
  return {
    ok: true,
    source: {
      bytes,
      parsedLines,
      sourceLines,
      wordOrder,
      wordOrderLine,
    },
  };
}

export function parseHexInput(text: string): ParseResult {
  const parsed = parseHexSource(text);
  if (parsed.ok === false) {
    return { ok: false, error: parsed.error };
  }
  const src = parsed.source;
  const lines: HexLine[] = [];
  let offset = 0;
  for (let i = 0; i < src.parsedLines.length; i++) {
    const entry = src.parsedLines[i] as ParsedHexLine;
    if (entry.byteCount > 0 || entry.annotation.length > 0) {
      lines.push({ line: entry.line, offset, annotation: entry.annotation });
    }
    offset += entry.byteCount;
  }
  return {
    ok: true,
    bytes: src.bytes,
    lines,
    wordOrder: src.wordOrder,
    wordOrderLine: src.wordOrderLine,
  };
}
