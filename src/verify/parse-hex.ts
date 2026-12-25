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

function makeLineError(code: ParseErrorCode, line: number, text: string, detail: string): ParseError {
  return { code, line, text, message: code + " on line " + String(line) + ": " + detail };
}

/**
 * The index where a line's comment starts: the first `;` or `#`, whichever comes first, or
 * -1 when the line has none. `#` is a comment introducer like `;` and carries no bytes.
 */
export function commentIndex(line: string): number {
  const semicolon = line.indexOf(";");
  const hash = line.indexOf("#");
  if (semicolon < 0) {
    return hash;
  }
  if (hash < 0) {
    return semicolon;
  }
  return semicolon < hash ? semicolon : hash;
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

function appendWord(out: number[], token: string): void {
  let index = token.length - 2;
  while (index >= 0) {
    out.push(parseInt(token.slice(index, index + 2), 16));
    index -= 2;
  }
}

function parseTokens(
  text: string,
  lineNumber: number,
  wordOrder: WordOrder,
  out: number[],
): ParseError | null {
  const tokens = text.split(/\s+/);
  for (let t = 0; t < tokens.length; t++) {
    const token = tokens[t] as string;
    if (token.length === 0) {
      continue;
    }
    if (/^[0-9a-fA-F]+$/.test(token) === false) {
      return makeLineError("bad-hex", lineNumber, token, token);
    }
    if (wordOrder === "le32") {
      if (token.length === 2) {
        out.push(parseInt(token, 16));
        continue;
      }
      if (token.length === 8) {
        appendWord(out, token);
        continue;
      }
      return makeLineError(
        "bad-word",
        lineNumber,
        token,
        '"' + token + '" is neither a 2-digit byte nor an 8-digit 32-bit word; this source ' +
          'declares "# word-order: le32", so write 8 hex digits per word or 2 per byte',
      );
    }
    if (token.length % 2 !== 0) {
      return makeLineError("odd-digit", lineNumber, token, token);
    }
    let index = 0;
    while (index < token.length) {
      out.push(parseInt(token.slice(index, index + 2), 16));
      index += 2;
    }
  }
  return null;
}

/**
 * Parses a hex source once, keeping each line's ruler offset, byte count, and comment
 * annotation so callers that measure gaps or frame source maps never re-parse the text.
 */
export function parseHexSource(text: string): ParseSourceResult {
  const sourceLines = text.split("\n");
  const bodies: string[] = [];
  const annotations: string[] = [];
  let wordOrder: WordOrder = "bytes";
  let wordOrderLine = 0;

  for (let i = 0; i < sourceLines.length; i++) {
    const split = splitComment(sourceLines[i] as string);
    bodies.push(split.body);
    annotations.push(split.comment);
    const read = readWordOrder(split.comment);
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
  const parsedLines: ParsedHexLine[] = [];
  for (let i = 0; i < sourceLines.length; i++) {
    const lineNumber = i + 1;
    const annotation = annotations[i] as string;
    let body = (bodies[i] as string).trim();
    if (body.length === 0) {
      parsedLines.push({ line: lineNumber, rulerOffset: null, byteCount: 0, annotation });
      continue;
    }

    // Strip a byte-offset ruler such as `0000:` or `0x10:` at the start of a line.
    let rulerOffset: number | null = null;
    const colon = body.indexOf(":");
    if (colon >= 0 && colon <= 8) {
      const head = body.slice(0, colon).trim();
      const digits = head.startsWith("0x") ? head.slice(2) : head;
      if (digits.length === 0 || /^[0-9a-fA-F]+$/.test(digits) === false) {
        return { ok: false, error: makeLineError("bad-offset", lineNumber, head, head) };
      }
      rulerOffset = parseInt(digits, 16);
      body = body.slice(colon + 1).trim();
    }

    if (body.length === 0) {
      parsedLines.push({ line: lineNumber, rulerOffset, byteCount: 0, annotation });
      continue;
    }

    const before = bytes.length;
    const error = parseTokens(body, lineNumber, wordOrder, bytes);
    if (error !== null) {
      return { ok: false, error };
    }
    parsedLines.push({
      line: lineNumber,
      rulerOffset,
      byteCount: bytes.length - before,
      annotation,
    });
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
