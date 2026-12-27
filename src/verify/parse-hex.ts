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

export type PackHexFastResult =
  | { ok: true; buffer: Buffer; gaps: number }
  | { ok: false; error: ParseError };

function commentAtInRange(text: string, start: number, end: number): number {
  for (let i = start; i < end; i++) {
    const cc = text.charCodeAt(i);
    if (cc === 0x3b || cc === 0x23) {
      return i;
    }
  }
  return -1;
}

/**
 * Zero-allocation check for a `word-order:` directive inside `text[commentStart..lineEnd)`.
 * Slices only when the trimmed comment begins with `word-order` (case-insensitive).
 */
function readWordOrderInRange(text: string, commentStart: number, lineEnd: number): WordOrderRead {
  let s = commentStart;
  while (s < lineEnd && isWhitespace(text.charCodeAt(s))) {
    s += 1;
  }
  let e = lineEnd;
  while (e > s && isWhitespace(text.charCodeAt(e - 1))) {
    e -= 1;
  }
  if (e - s < 10) {
    return { kind: "none" };
  }
  if (
    (text.charCodeAt(s) | 0x20) !== 0x77 ||
    (text.charCodeAt(s + 1) | 0x20) !== 0x6f ||
    (text.charCodeAt(s + 2) | 0x20) !== 0x72 ||
    (text.charCodeAt(s + 3) | 0x20) !== 0x64 ||
    text.charCodeAt(s + 4) !== 0x2d ||
    (text.charCodeAt(s + 5) | 0x20) !== 0x6f ||
    (text.charCodeAt(s + 6) | 0x20) !== 0x72 ||
    (text.charCodeAt(s + 7) | 0x20) !== 0x64 ||
    (text.charCodeAt(s + 8) | 0x20) !== 0x65 ||
    (text.charCodeAt(s + 9) | 0x20) !== 0x72
  ) {
    return { kind: "none" };
  }
  if (s + 10 < e) {
    const next = text.charCodeAt(s + 10);
    if (next !== 0x3a && !isWhitespace(next)) {
      return { kind: "none" };
    }
  }
  return readWordOrder(text.slice(s, e));
}

function makeBadWordOrderError(lineNumber: number, value: string): ParseError {
  const written = value.length === 0 ? "nothing" : `"${value}"`;
  return {
    code: "bad-word-order",
    line: lineNumber,
    text: value,
    message:
      "bad-word-order on line " + String(lineNumber) + ": word order " + written +
      " is not known; write \"# word-order: bytes\" for hex byte pairs or " +
      "\"# word-order: le32\" for 32-bit words stored little-endian",
  };
}

function makeDuplicateWordOrderError(
  lineNumber: number,
  declared: WordOrder,
  prevLine: number,
  prevOrder: WordOrder,
): ParseError {
  return {
    code: "bad-word-order",
    line: lineNumber,
    text: declared,
    message:
      "bad-word-order on line " + String(lineNumber) + ": the source declares " + declared +
      ", but line " + String(prevLine) + " already declares " + prevOrder +
      "; keep one declaration",
  };
}

type RemainingWordOrderScan =
  | { ok: true; wordOrder: WordOrder }
  | { ok: false; error: ParseError };

function scanRemainingWordOrders(
  text: string,
  fromPos: number,
  fromLine: number,
  currentOrder: WordOrder,
  currentOrderLine: number,
): RemainingWordOrderScan {
  const len = text.length;
  let wordOrder = currentOrder;
  let wordOrderLine = currentOrderLine;
  let lineStart = fromPos;
  let lineNumber = fromLine;
  while (lineStart <= len) {
    const nl = text.indexOf("\n", lineStart);
    const lineEnd = nl < 0 ? len : nl;
    const commentAt = commentAtInRange(text, lineStart, lineEnd);
    if (commentAt >= 0) {
      const read = readWordOrderInRange(text, commentAt + 1, lineEnd);
      if (read.kind === "bad") {
        return { ok: false, error: makeBadWordOrderError(lineNumber, read.value) };
      }
      if (read.kind === "set") {
        if (wordOrderLine !== 0 && wordOrder !== read.value) {
          return {
            ok: false,
            error: makeDuplicateWordOrderError(lineNumber, read.value, wordOrderLine, wordOrder),
          };
        }
        wordOrder = read.value;
        if (wordOrderLine === 0) {
          wordOrderLine = lineNumber;
        }
      }
    }
    if (nl < 0) {
      break;
    }
    lineStart = nl + 1;
    lineNumber += 1;
  }
  return { ok: true, wordOrder };
}

function growPackBuffer(
  outBuf: Buffer,
  needed: number,
  maxTotalBytes: number,
  copyEnd: number,
): Buffer {
  let nextCap = outBuf.length > 0 ? outBuf.length * 2 : 256;
  while (nextCap < needed) {
    nextCap *= 2;
  }
  if (nextCap > maxTotalBytes) {
    nextCap = maxTotalBytes;
  }
  const next = Buffer.alloc(nextCap);
  const limit = copyEnd < outBuf.length ? copyEnd : outBuf.length;
  if (limit > 0) {
    outBuf.copy(next, 0, 0, limit);
  }
  return next;
}

function packHexPass(
  text: string,
  maxTotalBytes: number,
  maxGapFill: number,
  initialWordOrder: WordOrder,
  wordOrderKnown: boolean,
): PackHexFastResult {
  const len = text.length;
  let wordOrder: WordOrder = initialWordOrder;
  let wordOrderLine = 0;

  // Estimate initial capacity from input text length (~3-4 chars per byte on typical .hex files),
  // capped by `maxTotalBytes` so small limits never over-allocate.
  const estCap = len > 1024 ? (len >>> 2) : 256;
  const clampedCap = maxTotalBytes > 0 && estCap > maxTotalBytes ? maxTotalBytes : estCap;
  let outBuf: Buffer = Buffer.alloc(clampedCap > 0 ? clampedCap : 1);
  let writtenEnd = 0;
  let cursor = 0;
  let totalGap = 0;
  let authoredBytes = 0;
  let firstGapError: ParseError | null = null;

  let lineStart = 0;
  let lineNumber = 1;

  while (true) {
    const nl = text.indexOf("\n", lineStart);
    const lineEnd = nl < 0 ? len : nl;
    const commentAt = commentAtInRange(text, lineStart, lineEnd);

    if (!wordOrderKnown && commentAt >= 0) {
      const read = readWordOrderInRange(text, commentAt + 1, lineEnd);
      if (read.kind === "bad") {
        return { ok: false, error: makeBadWordOrderError(lineNumber, read.value) };
      }
      if (read.kind === "set") {
        if (wordOrderLine !== 0 && wordOrder !== read.value) {
          return {
            ok: false,
            error: makeDuplicateWordOrderError(lineNumber, read.value, wordOrderLine, wordOrder),
          };
        }
        const prevOrder = wordOrder;
        wordOrder = read.value;
        if (wordOrderLine === 0) {
          wordOrderLine = lineNumber;
        }
        if (wordOrder !== prevOrder && authoredBytes > 0) {
          // A late `word-order: le32` directive appeared after bytes were already decoded as `bytes`:
          // validate remaining directives first, then replay from line 1 with `le32`.
          if (nl >= 0) {
            const rem = scanRemainingWordOrders(text, nl + 1, lineNumber + 1, wordOrder, wordOrderLine);
            if (rem.ok === false) {
              return { ok: false, error: rem.error };
            }
          }
          return packHexPass(text, maxTotalBytes, maxGapFill, wordOrder, true);
        }
      }
    }

    let end = commentAt < 0 ? lineEnd : commentAt;
    let start = lineStart;
    while (start < end && isWhitespace(text.charCodeAt(start))) {
      start += 1;
    }
    while (end > start && isWhitespace(text.charCodeAt(end - 1))) {
      end -= 1;
    }

    if (start < end) {
      // Optional byte-offset ruler such as `0000:` or `0x10:` at the start of the line.
      let rulerOffset = -1;
      const colonLimit = start + 9 < end ? start + 9 : end;
      let colon = -1;
      for (let k = start; k < colonLimit; k++) {
        if (text.charCodeAt(k) === 0x3a) {
          colon = k;
          break;
        }
      }
      if (colon >= 0) {
        let headEnd = colon;
        while (headEnd > start && isWhitespace(text.charCodeAt(headEnd - 1))) {
          headEnd -= 1;
        }
        let dStart = start;
        if (
          headEnd - dStart >= 2 &&
          text.charCodeAt(dStart) === 0x30 &&
          text.charCodeAt(dStart + 1) === 0x78
        ) {
          dStart += 2;
        }
        let badOffset = dStart >= headEnd;
        let offsetVal = 0;
        if (!badOffset) {
          for (let k = dStart; k < headEnd; k++) {
            const cc = text.charCodeAt(k);
            const nib = cc < 128 ? (HEX_NIBBLE[cc] as number) : -1;
            if (nib < 0) {
              badOffset = true;
              break;
            }
            offsetVal = offsetVal * 16 + nib;
          }
        }
        if (badOffset) {
          if (!wordOrderKnown && nl >= 0) {
            const rem = scanRemainingWordOrders(text, nl + 1, lineNumber + 1, wordOrder, wordOrderLine);
            if (rem.ok === false) {
              return { ok: false, error: rem.error };
            }
            if (rem.wordOrder !== wordOrder && authoredBytes > 0) {
              return packHexPass(text, maxTotalBytes, maxGapFill, rem.wordOrder, true);
            }
          }
          const head = text.slice(start, headEnd);
          return { ok: false, error: makeLineError("bad-offset", lineNumber, head, head) };
        }
        rulerOffset = offsetVal;
        start = colon + 1;
        while (start < end && isWhitespace(text.charCodeAt(start))) {
          start += 1;
        }
      }

      if (firstGapError === null && rulerOffset >= 0 && rulerOffset !== cursor) {
        if (rulerOffset < cursor) {
          firstGapError = {
            code: "ruler-backwards",
            line: lineNumber,
            text: String(rulerOffset),
            message:
              "ruler-backwards on line " + String(lineNumber) + ": " + String(rulerOffset) +
              " is before the " + String(cursor) + " bytes already written",
          };
        } else {
          const gap = rulerOffset - cursor;
          totalGap += gap;
          if (gap > maxGapFill || totalGap > maxGapFill || rulerOffset > maxTotalBytes) {
            firstGapError = {
              code: "ruler-gap",
              line: lineNumber,
              text: String(rulerOffset),
              message:
                "ruler-gap on line " + String(lineNumber) + ": cumulative size " + String(rulerOffset) +
                " bytes is above the " + String(maxTotalBytes) + " byte limit",
            };
          } else {
            cursor = rulerOffset;
          }
        }
      }

      if (start < end) {
        const maxLineBytes = (end - start) >>> 1;
        let canFastWrite = false;
        if (firstGapError === null && cursor + maxLineBytes <= maxTotalBytes) {
          const needed = cursor + maxLineBytes;
          if (needed > outBuf.length) {
            outBuf = growPackBuffer(outBuf, needed, maxTotalBytes, writtenEnd);
          }
          canFastWrite = true;
        }

        let pos = start;
        let lineBytes = 0;
        let tokenErr: ParseError | null = null;

        if (wordOrder === "bytes") {
          while (pos < end) {
            let cc = text.charCodeAt(pos);
            while (cc === 0x20 || cc === 0x09 || cc === 0x0d || (cc >= 0x80 && isWhitespace(cc)) || (cc < 0x20 && isWhitespace(cc))) {
              pos += 1;
              if (pos >= end) break;
              cc = text.charCodeAt(pos);
            }
            if (pos >= end) break;

            // Fast path for the most common form: spaced 2-hex-digit byte pair.
            if (canFastWrite && pos + 2 <= end) {
              const c1 = text.charCodeAt(pos + 1);
              const atEndOrWs =
                pos + 2 === end ||
                text.charCodeAt(pos + 2) === 0x20 ||
                text.charCodeAt(pos + 2) === 0x09 ||
                text.charCodeAt(pos + 2) === 0x0d;
              if (atEndOrWs) {
                const h0 = cc < 128 ? (HEX_NIBBLE[cc] as number) : -1;
                const h1 = c1 < 128 ? (HEX_NIBBLE[c1] as number) : -1;
                if (h0 >= 0 && h1 >= 0) {
                  outBuf[cursor + lineBytes] = (h0 << 4) | h1;
                  lineBytes += 1;
                  pos += 2;
                  continue;
                }
              }
            }

            const tokStart = pos;
            let validHex = true;
            while (pos < end) {
              const tcc = text.charCodeAt(pos);
              if (tcc === 0x20 || tcc === 0x09 || tcc === 0x0d || (tcc >= 0x80 && isWhitespace(tcc)) || (tcc < 0x20 && isWhitespace(tcc))) {
                break;
              }
              if (tcc >= 128 || (HEX_NIBBLE[tcc] as number) < 0) {
                validHex = false;
              }
              pos += 1;
            }
            const tokLen = pos - tokStart;
            if (!validHex) {
              const token = text.slice(tokStart, pos);
              tokenErr = makeLineError("bad-hex", lineNumber, token, token);
              break;
            }
            if ((tokLen & 1) !== 0) {
              const token = text.slice(tokStart, pos);
              tokenErr = makeLineError("odd-digit", lineNumber, token, token);
              break;
            }
            const tokBytes = tokLen >>> 1;
            if (canFastWrite) {
              let idx = tokStart;
              let dst = cursor + lineBytes;
              while (idx < pos) {
                outBuf[dst] =
                  ((HEX_NIBBLE[text.charCodeAt(idx)] as number) << 4) |
                  (HEX_NIBBLE[text.charCodeAt(idx + 1)] as number);
                dst += 1;
                idx += 2;
              }
            } else if (firstGapError === null && cursor + lineBytes + tokBytes <= maxTotalBytes) {
              const needed = cursor + lineBytes + tokBytes;
              if (needed > outBuf.length) {
                const copyEnd = cursor + lineBytes > writtenEnd ? cursor + lineBytes : writtenEnd;
                outBuf = growPackBuffer(outBuf, needed, maxTotalBytes, copyEnd);
              }
              let idx = tokStart;
              let dst = cursor + lineBytes;
              while (idx < pos) {
                outBuf[dst] =
                  ((HEX_NIBBLE[text.charCodeAt(idx)] as number) << 4) |
                  (HEX_NIBBLE[text.charCodeAt(idx + 1)] as number);
                dst += 1;
                idx += 2;
              }
            }
            lineBytes += tokBytes;
          }
        } else {
          // `wordOrder === "le32"`
          while (pos < end) {
            while (pos < end && isWhitespace(text.charCodeAt(pos))) {
              pos += 1;
            }
            if (pos >= end) break;
            const tokStart = pos;
            let validHex = true;
            while (pos < end) {
              const tcc = text.charCodeAt(pos);
              if (isWhitespace(tcc)) {
                break;
              }
              if (tcc >= 128 || (HEX_NIBBLE[tcc] as number) < 0) {
                validHex = false;
              }
              pos += 1;
            }
            const tokLen = pos - tokStart;
            if (!validHex) {
              const token = text.slice(tokStart, pos);
              tokenErr = makeLineError("bad-hex", lineNumber, token, token);
              break;
            }
            if (tokLen === 2) {
              if (firstGapError === null && cursor + lineBytes + 1 <= maxTotalBytes) {
                const needed = cursor + lineBytes + 1;
                if (needed > outBuf.length) {
                  const copyEnd = cursor + lineBytes > writtenEnd ? cursor + lineBytes : writtenEnd;
                  outBuf = growPackBuffer(outBuf, needed, maxTotalBytes, copyEnd);
                }
                outBuf[cursor + lineBytes] =
                  ((HEX_NIBBLE[text.charCodeAt(tokStart)] as number) << 4) |
                  (HEX_NIBBLE[text.charCodeAt(tokStart + 1)] as number);
              }
              lineBytes += 1;
              continue;
            }
            if (tokLen === 8) {
              if (firstGapError === null && cursor + lineBytes + 4 <= maxTotalBytes) {
                const needed = cursor + lineBytes + 4;
                if (needed > outBuf.length) {
                  const copyEnd = cursor + lineBytes > writtenEnd ? cursor + lineBytes : writtenEnd;
                  outBuf = growPackBuffer(outBuf, needed, maxTotalBytes, copyEnd);
                }
                const dst = cursor + lineBytes;
                outBuf[dst] =
                  ((HEX_NIBBLE[text.charCodeAt(tokStart + 6)] as number) << 4) |
                  (HEX_NIBBLE[text.charCodeAt(tokStart + 7)] as number);
                outBuf[dst + 1] =
                  ((HEX_NIBBLE[text.charCodeAt(tokStart + 4)] as number) << 4) |
                  (HEX_NIBBLE[text.charCodeAt(tokStart + 5)] as number);
                outBuf[dst + 2] =
                  ((HEX_NIBBLE[text.charCodeAt(tokStart + 2)] as number) << 4) |
                  (HEX_NIBBLE[text.charCodeAt(tokStart + 3)] as number);
                outBuf[dst + 3] =
                  ((HEX_NIBBLE[text.charCodeAt(tokStart)] as number) << 4) |
                  (HEX_NIBBLE[text.charCodeAt(tokStart + 1)] as number);
              }
              lineBytes += 4;
              continue;
            }
            const token = text.slice(tokStart, pos);
            tokenErr = makeLineError(
              "bad-word",
              lineNumber,
              token,
              '"' + token + '" is neither a 2-digit byte nor an 8-digit 32-bit word; this source ' +
                'declares "# word-order: le32", so write 8 hex digits per word or 2 per byte',
            );
            break;
          }
        }

        if (tokenErr !== null) {
          if (!wordOrderKnown && nl >= 0) {
            const rem = scanRemainingWordOrders(text, nl + 1, lineNumber + 1, wordOrder, wordOrderLine);
            if (rem.ok === false) {
              return { ok: false, error: rem.error };
            }
            if (rem.wordOrder !== wordOrder) {
              return packHexPass(text, maxTotalBytes, maxGapFill, rem.wordOrder, true);
            }
          }
          return { ok: false, error: tokenErr };
        }

        authoredBytes += lineBytes;
        if (firstGapError === null) {
          cursor += lineBytes;
          if (cursor > maxTotalBytes) {
            firstGapError = {
              code: "ruler-gap",
              line: lineNumber,
              text: String(cursor),
              message:
                "ruler-gap on line " + String(lineNumber) + ": cumulative size " + String(cursor) +
                " bytes is above the " + String(maxTotalBytes) + " byte limit",
            };
          } else if (cursor > writtenEnd) {
            writtenEnd = cursor;
          }
        }
      }
    }

    if (nl < 0) {
      break;
    }
    lineStart = nl + 1;
    lineNumber += 1;
  }

  if (authoredBytes === 0) {
    return {
      ok: false,
      error: { code: "empty-input", line: 0, text: "", message: "no hex bytes given" },
    };
  }
  if (firstGapError !== null) {
    return { ok: false, error: firstGapError };
  }

  // Handle a trailing ruler-only line that advanced `cursor` past `outBuf.length` with zero-fill.
  if (cursor > outBuf.length) {
    const next = Buffer.alloc(cursor);
    if (writtenEnd > 0) {
      outBuf.copy(next, 0, 0, writtenEnd);
    }
    return { ok: true, buffer: next, gaps: totalGap };
  }
  if (outBuf.length > 65536 && cursor * 2 < outBuf.length) {
    const trimmed = Buffer.allocUnsafe(cursor);
    outBuf.copy(trimmed, 0, 0, cursor);
    return { ok: true, buffer: trimmed, gaps: totalGap };
  }
  return { ok: true, buffer: outBuf.subarray(0, cursor), gaps: totalGap };
}

/**
 * Single-pass zero-allocation packer that writes exact image bytes (with skipped ruler offsets
 * filled with `0x00`) directly into a `Buffer` without allocating line arrays, annotation strings,
 * or intermediate `number[]` arrays. Matches `parseHexSource` + `measureParsedGaps` byte-for-byte
 * on both packed output and error precedence.
 */
export function packHexFast(
  text: string,
  maxTotalBytes: number,
  maxGapFill: number,
): PackHexFastResult {
  return packHexPass(text, maxTotalBytes, maxGapFill, "bytes", false);
}
