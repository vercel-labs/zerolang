/**
 * Parses the byte views an author supplies.
 *
 * The strict rule: only hex bytes carry information. Everything from `;` to the end
 * of a line is discarded before parsing, so an assembly comment is a read-only lens
 * and can never influence the bytes that are verified.
 *
 * Accepted forms, per line:
 *   `31 c0`                     spaced hex pairs
 *   `0000: 31 c0          ; …`  instruction-framed hex with a byte-offset ruler
 *   `31c0`                      pairs run together
 *
 * Each line is reported with the byte offset it starts at and the annotation it
 * carries, so a caller that holds the source can compare what the annotation claims
 * with what the bytes decode to. The bytes themselves never depend on the annotation.
 */
export type ParseErrorCode =
  | "empty-input"
  | "bad-hex"
  | "odd-digit"
  | "bad-offset"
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

/** One source line: where its bytes start and what it annotates. */
export type HexLine = {
  /** 1-based line number in the source. */
  line: number;
  /** Byte offset of the line's first byte; the next byte when the line carries none. */
  offset: number;
  /** Text after `;`, trimmed, without the `;`; empty when the line has no annotation. */
  annotation: string;
};

export type ParseResult = { ok: true; bytes: number[]; lines: HexLine[] } | { ok: false; error: ParseError };

type LineResult = { bytes: number[]; annotation: string } | { error: string };

function parseLine(line: string): LineResult {
  const semicolon = line.indexOf(";");
  const body = semicolon < 0 ? line : line.slice(0, semicolon);
  const annotation = semicolon < 0 ? "" : line.slice(semicolon + 1).trim();
  let text = body.trim();
  if (text.length === 0) {
    return { bytes: [], annotation };
  }

  // Strip a byte-offset ruler such as `0000:` or `0x10:` at the start of a line.
  const colon = text.indexOf(":");
  if (colon >= 0 && colon <= 8) {
    const head = text.slice(0, colon).trim();
    const digits = head.startsWith("0x") ? head.slice(2) : head;
    if (digits.length === 0 || /^[0-9a-fA-F]+$/.test(digits) === false) {
      return { error: `bad-offset:${head}` };
    }
    text = text.slice(colon + 1).trim();
  }

  if (text.length === 0) {
    return { bytes: [], annotation };
  }

  const out: number[] = [];
  for (const token of text.split(/\s+/)) {
    if (token.length === 0) {
      continue;
    }
    if (/^[0-9a-fA-F]+$/.test(token) === false) {
      return { error: `bad-hex:${token}` };
    }
    if (token.length % 2 !== 0) {
      return { error: `odd-digit:${token}` };
    }
    let index = 0;
    while (index < token.length) {
      out.push(parseInt(token.slice(index, index + 2), 16));
      index += 2;
    }
  }
  return { bytes: out, annotation };
}

function splitOnce(text: string, separator: string): [string, string] {
  const at = text.indexOf(separator);
  if (at < 0) {
    return [text, ""];
  }
  return [text.slice(0, at), text.slice(at + 1)];
}

export function parseHexInput(text: string): ParseResult {
  const bytes: number[] = [];
  const lines: HexLine[] = [];
  const sourceLines = text.split("\n");
  for (let i = 0; i < sourceLines.length; i++) {
    const parsed = parseLine(sourceLines[i] as string);
    if ("error" in parsed) {
      const parts = splitOnce(parsed.error, ":");
      return {
        ok: false,
        error: {
          code: parts[0] as ParseErrorCode,
          line: i + 1,
          text: parts[1],
          message: `${parts[0]} on line ${i + 1}: ${parts[1]}`,
        },
      };
    }
    if (parsed.bytes.length > 0 || parsed.annotation.length > 0) {
      lines.push({ line: i + 1, offset: bytes.length, annotation: parsed.annotation });
    }
    for (const byte of parsed.bytes) {
      bytes.push(byte);
    }
  }

  if (bytes.length === 0) {
    return {
      ok: false,
      error: { code: "empty-input", line: 0, text: "", message: "no hex bytes given" },
    };
  }
  return { ok: true, bytes, lines };
}
