import assert from "node:assert/strict";
import { existsSync, readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { test } from "node:test";

import {
  parseHexSource,
  type ParseError,
  type ParseErrorCode,
  type ParseSourceResult,
  type ParsedHexLine,
  type WordOrder,
} from "../src/verify/parse-hex.ts";
import { MAX_GAP_FILL, packHexWithGaps, type PackHexResult } from "../src/verify/source-map.ts";
import { ROOT } from "./harness.ts";

// ============================================================================
// Frozen reference implementation of pre-PR-1 `parseHexSource` and `packHexWithGaps`
// ============================================================================

function refMakeLineError(code: ParseErrorCode, line: number, text: string, detail: string): ParseError {
  return { code, line, text, message: code + " on line " + String(line) + ": " + detail };
}

function refCommentIndex(line: string): number {
  const semicolon = line.indexOf(";");
  const hash = line.indexOf("#");
  if (semicolon < 0) return hash;
  if (hash < 0) return semicolon;
  return semicolon < hash ? semicolon : hash;
}

function refSplitComment(line: string): { body: string; comment: string } {
  const at = refCommentIndex(line);
  if (at < 0) return { body: line, comment: "" };
  return { body: line.slice(0, at), comment: line.slice(at + 1).trim() };
}

function refReadWordOrder(comment: string): { kind: "none" } | { kind: "set"; value: WordOrder } | { kind: "bad"; value: string } {
  const colon = comment.indexOf(":");
  const head = (colon < 0 ? comment : comment.slice(0, colon)).trim().toLowerCase();
  if (head !== "word-order") return { kind: "none" };
  const value = colon < 0 ? "" : comment.slice(colon + 1).trim().toLowerCase();
  if (value === "bytes" || value === "le16" || value === "le32" || value === "le64") return { kind: "set", value };
  return { kind: "bad", value };
}

function refParseTokens(
  text: string,
  lineNumber: number,
  wordOrder: WordOrder,
  out: number[],
): ParseError | null {
  const tokens = text.split(/\s+/);
  for (let t = 0; t < tokens.length; t++) {
    const token = tokens[t] as string;
    if (token.length === 0) continue;
    if (/^[0-9a-fA-F]+$/.test(token) === false) {
      return refMakeLineError("bad-hex", lineNumber, token, token);
    }
    if (wordOrder !== "bytes") {
      if (token.length === 2) {
        out.push(parseInt(token, 16));
        continue;
      }
      const digits = wordOrder === "le16" ? 4 : wordOrder === "le32" ? 8 : 16;
      const bits = digits * 4;
      if (token.length === digits) {
        let index = token.length - 2;
        while (index >= 0) {
          out.push(parseInt(token.slice(index, index + 2), 16));
          index -= 2;
        }
        continue;
      }
      const article = digits === 8 ? "an" : "a";
      return refMakeLineError(
        "bad-word",
        lineNumber,
        token,
        '"' + token + '" is neither a 2-digit byte nor ' + article + " " + String(digits) +
          "-digit " + String(bits) + '-bit word; this source declares "# word-order: ' +
          wordOrder + '", so write ' + String(digits) + " hex digits per word or 2 per byte",
      );
    }
    if (token.length % 2 !== 0) {
      return refMakeLineError("odd-digit", lineNumber, token, token);
    }
    let index = 0;
    while (index < token.length) {
      out.push(parseInt(token.slice(index, index + 2), 16));
      index += 2;
    }
  }
  return null;
}

function frozenParseHexSource(text: string): ParseSourceResult {
  const sourceLines = text.split("\n");
  const bodies: string[] = [];
  const annotations: string[] = [];
  const lineWordOrders: WordOrder[] = [];
  let activeWordOrder: WordOrder = "bytes";
  let firstWordOrder: WordOrder = "bytes";
  let wordOrderLine = 0;

  for (let i = 0; i < sourceLines.length; i++) {
    const split = refSplitComment(sourceLines[i] as string);
    bodies.push(split.body);
    annotations.push(split.comment);
    const read = refReadWordOrder(split.comment);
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
            " is not known; write \"# word-order: bytes\", \"# word-order: le16\", " +
            "\"# word-order: le32\", or \"# word-order: le64\"",
        },
      };
    }
    if (read.kind === "set") {
      activeWordOrder = read.value;
      if (wordOrderLine === 0) {
        firstWordOrder = read.value;
        wordOrderLine = i + 1;
      }
    }
    lineWordOrders.push(activeWordOrder);
  }

  const bytes: number[] = [];
  const parsedLines: ParsedHexLine[] = [];
  for (let i = 0; i < sourceLines.length; i++) {
    const lineNumber = i + 1;
    const annotation = annotations[i] as string;
    const lineWordOrder = lineWordOrders[i] as WordOrder;
    let body = (bodies[i] as string).trim();
    if (body.length === 0) {
      parsedLines.push({ line: lineNumber, rulerOffset: null, byteCount: 0, annotation, wordOrder: lineWordOrder });
      continue;
    }

    let rulerOffset: number | null = null;
    const colon = body.indexOf(":");
    if (colon >= 0 && colon <= 18) {
      const head = body.slice(0, colon).trim();
      const digits = head.startsWith("0x") ? head.slice(2) : head;
      if (digits.length === 0 || digits.length > 16 || /^[0-9a-fA-F]+$/.test(digits) === false) {
        return { ok: false, error: refMakeLineError("bad-offset", lineNumber, head, head) };
      }
      const val = parseInt(digits, 16);
      if (!Number.isSafeInteger(val)) {
        return { ok: false, error: refMakeLineError("bad-offset", lineNumber, head, head) };
      }
      rulerOffset = val;
      body = body.slice(colon + 1).trim();
    }

    if (body.length === 0) {
      parsedLines.push({ line: lineNumber, rulerOffset, byteCount: 0, annotation, wordOrder: lineWordOrder });
      continue;
    }

    const before = bytes.length;
    const error = refParseTokens(body, lineNumber, lineWordOrder, bytes);
    if (error !== null) return { ok: false, error };
    parsedLines.push({
      line: lineNumber,
      rulerOffset,
      byteCount: bytes.length - before,
      annotation,
      wordOrder: lineWordOrder,
    });
  }

  if (bytes.length === 0) {
    return {
      ok: false,
      error: { code: "empty-input", line: 0, text: "", message: "no hex bytes given" },
    };
  }
  return { ok: true, source: { bytes, parsedLines, sourceLines, wordOrder: firstWordOrder, wordOrderLine } };
}

function frozenPackHexWithGaps(text: string, maxTotalBytes: number = MAX_GAP_FILL): PackHexResult {
  const parsed = frozenParseHexSource(text);
  if (parsed.ok === false) return { ok: false, error: parsed.error };
  const src = parsed.source;

  let cursor = 0;
  let totalGap = 0;
  for (let i = 0; i < src.parsedLines.length; i++) {
    const entry = src.parsedLines[i] as ParsedHexLine;
    if (entry.rulerOffset !== null && entry.rulerOffset !== cursor) {
      if (entry.rulerOffset < cursor) {
        return {
          ok: false,
          error: {
            code: "ruler-backwards",
            line: entry.line,
            text: String(entry.rulerOffset),
            message:
              "ruler-backwards on line " + String(entry.line) + ": " + String(entry.rulerOffset) +
              " is before the " + String(cursor) + " bytes already written",
          },
        };
      }
      const gap = entry.rulerOffset - cursor;
      totalGap += gap;
      if (gap > MAX_GAP_FILL || totalGap > MAX_GAP_FILL || entry.rulerOffset > maxTotalBytes) {
        return {
          ok: false,
          error: {
            code: "ruler-gap",
            line: entry.line,
            text: String(entry.rulerOffset),
            message:
              "ruler-gap on line " + String(entry.line) + ": cumulative size " + String(entry.rulerOffset) +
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
          message:
            "ruler-gap on line " + String(entry.line) + ": cumulative size " + String(cursor) +
            " bytes is above the " + String(maxTotalBytes) + " byte limit",
        },
      };
    }
  }

  const buffer = Buffer.alloc(cursor);
  let outPos = 0;
  let flat = 0;
  for (let i = 0; i < src.parsedLines.length; i++) {
    const entry = src.parsedLines[i] as ParsedHexLine;
    if (entry.rulerOffset !== null && entry.rulerOffset > outPos) {
      outPos = entry.rulerOffset;
    }
    for (let b = 0; b < entry.byteCount; b++) {
      buffer[outPos + b] = src.bytes[flat + b] as number;
    }
    outPos += entry.byteCount;
    flat += entry.byteCount;
  }
  return { ok: true, buffer, gaps: totalGap };
}

function makeRng(seed: number): () => number {
  let s = seed >>> 0;
  return () => {
    s = (Math.imul(s, 1664525) + 1013904223) >>> 0;
    return s;
  };
}

const HEX_CHARS = "0123456789abcdefABCDEF";
const WS_SAMPLES = [" ", "  ", "\t", " \t ", "\u00a0", "\u2003", "\u3000", "\ufeff", "\v", "\f"];

function generateFuzzDoc(next: () => number): string {
  const lines: string[] = [];
  const lineCount = 1 + (next() % 14);
  const modeRoll = next() % 10;
  let cursor = 0;
  if (modeRoll === 0) lines.push("# word-order: le32");
  else if (modeRoll === 1) lines.push("; WORD-ORDER : BYTES");
  else if (modeRoll === 2) lines.push("# word-order: bogus");
  else if (modeRoll === 3) {
    lines.push("# word-order: bytes");
    lines.push("# word-order: le32");
  }

  for (let l = 0; l < lineCount; l++) {
    const kind = next() % 16;
    const ws = WS_SAMPLES[next() % WS_SAMPLES.length]!;
    const cr = (next() & 3) === 0 ? "\r" : "";
    let line = "";
    if (kind === 0) {
      // Blank or comment-only
      line = (next() & 1) ? "" : `${ws}; comment ${l}`;
    } else if (kind === 1) {
      // Ruler-only line
      const gap = next() % 8;
      cursor += gap;
      const prefix = (next() & 1) ? "0x" : "";
      line = `${prefix}${cursor.toString(16)}:${ws}# label`;
    } else if (kind === 2) {
      // Malformed ruler or colon edge cases (colon at <= 8 vs > 8, uppercase 0X, empty before colon)
      const badKind = next() % 5;
      if (badKind === 0) line = `: 31 c0`;
      else if (badKind === 1) line = `0X10: 31 c0`;
      else if (badKind === 2) line = `0x: 31 c0`;
      else if (badKind === 3) line = `012345678: 31 c0`; // colon at index 9 (> 8)
      else line = `00g0: 31 c0`;
    } else if (kind === 3) {
      // Odd digit or bad hex token
      const badTok = (next() & 1) ? "abc" : "zz";
      line = `${cursor.toString(16)}: 31 ${badTok} c3`;
    } else if (kind === 4) {
      // Backwards ruler
      const back = cursor > 0 ? cursor - 1 : 0;
      line = `${back.toString(16)}: 90`;
      cursor = Math.max(cursor, back + 1);
    } else if (kind === 5 && modeRoll === 0) {
      // le32 mix of 8-digit words, 2-digit bytes, or invalid 4-digit word
      const toks: string[] = [];
      const n = 1 + (next() % 4);
      for (let t = 0; t < n; t++) {
        const wlen = (next() % 5 === 0) ? 4 : (next() & 1) ? 8 : 2;
        let tok = "";
        for (let c = 0; c < wlen; c++) tok += HEX_CHARS[next() % HEX_CHARS.length];
        toks.push(tok);
      }
      line = `${cursor.toString(16)}:${ws}${toks.join(ws)}`;
      cursor += n * 4;
    } else {
      // Valid byte pairs / compact runs, optional ruler and comment
      const hasRuler = (next() & 1) === 1;
      let prefix = "";
      if (hasRuler) {
        const gap = next() % 6;
        cursor += gap;
        const p0x = (next() % 3 === 0) ? "0x" : "";
        const padR = (next() & 1) ? " " : "";
        prefix = `${p0x}${cursor.toString(16).padStart(4, "0")}${padR}:${ws}`;
      }
      const nToks = 1 + (next() % 6);
      const toks: string[] = [];
      let addedBytes = 0;
      for (let t = 0; t < nToks; t++) {
        const pairs = 1 + (next() % 4);
        let tok = "";
        for (let c = 0; c < pairs * 2; c++) tok += HEX_CHARS[next() % HEX_CHARS.length];
        toks.push(tok);
        addedBytes += pairs;
      }
      cursor += addedBytes;
      const comment = (next() & 1) ? ` ; note ${l}` : (next() & 1) ? ` # note ${l}` : "";
      line = `${(next() & 1) ? ws : ""}${prefix}${toks.join(ws)}${comment}`;
    }
    lines.push(line + cr);
  }
  // Occasionally place word-order directive at the very end of the file.
  if (next() % 20 === 0) {
    lines.push("# word-order: le32");
  }
  return lines.join("\n");
}

test("fuzz gate: parseHexSource and packHexWithGaps match frozen reference across 10,000 generated documents", () => {
  const next = makeRng(0x5eed1234);
  const edgeCases: readonly string[] = [
    "",
    "   \n\t; only comments\n# hash\n",
    "0000: 31 c0 c3",
    "0x0010 : 90 90 ; spaced ruler colon",
    "00000000: 31 c0 ; colon at index 8",
    "000000000: 31 c0 ; colon at index 9 (valid 64-bit ruler)",
    "0000000100004000: 31 c0 ; 16-digit 64-bit ruler",
    "0x100004000: 31 c0 ; 0x-prefixed 64-bit ruler",
    "0x0000000100004000: 31 c0 ; 0x + 16-digit 64-bit ruler",
    "00000000000000000: 31 c0 ; 17-digit ruler fails closed",
    "0020000000000000: 31 c0 ; > MAX_SAFE_INTEGER fails closed",
    "ffffffffffffffff: 31 c0 ; > MAX_SAFE_INTEGER fails closed",
    "# word-order: le16\n0000: 2211 33 4433\n",
    "# word-order: le32\n0000: 11223344 55 66778899\n",
    "# word-order: le64\n0000: 0102030405060708 aa\n",
    "# word-order: le32\n0000: 11223344\n# word-order: le16\n0004: 5566\n# word-order: le64\n0006: 0102030405060708\n# word-order: bytes\n000e: 31 c0\n",
    "0000: 11223344\n# word-order: le32\n",
    "# word-order: \n0000: 31 c0",
    "0000: 31\u00a0c0\u2003c3\u300090",
    "0000: 90\n0008: c3 ; 7-byte gap",
    "0008: 90\n0004: c3 ; backwards ruler",
  ];

  const allDocs: string[] = [...edgeCases];
  for (let i = 0; i < 10_000; i++) {
    allDocs.push(generateFuzzDoc(next));
  }

  for (let i = 0; i < allDocs.length; i++) {
    const doc = allDocs[i]!;
    const gotSrc = parseHexSource(doc);
    const refSrc = frozenParseHexSource(doc);
    assert.deepEqual(gotSrc, refSrc, `parseHexSource mismatch on case ${String(i)}: ${JSON.stringify(doc)}`);

    const gotPack = packHexWithGaps(doc, 4096);
    const refPack = frozenPackHexWithGaps(doc, 4096);
    assert.deepEqual(gotPack, refPack, `packHexWithGaps mismatch on case ${String(i)}: ${JSON.stringify(doc)}`);
  }
});

test("corpus gate: parseHexSource and packHexWithGaps match frozen reference across all checked-in .hex files", () => {
  const files: string[] = [];
  const walk = (dir: string): void => {
    if (!existsSync(dir)) return;
    for (const ent of readdirSync(dir, { withFileTypes: true })) {
      const full = join(dir, ent.name);
      if (ent.isDirectory()) walk(full);
      else if (ent.name.endsWith(".hex")) files.push(full);
    }
  };
  walk(join(ROOT, "catalog"));
  walk(join(ROOT, "examples"));
  files.push(join(ROOT, "test", "experimental", "fixtures", "prove", "0grep-wasm.hex"));
  assert.ok(files.length >= 150, `expected >=150 .hex files, got ${String(files.length)}`);

  for (const file of files) {
    const text = readFileSync(file, "utf8");
    assert.deepEqual(parseHexSource(text), frozenParseHexSource(text), `parseHexSource mismatch on ${file}`);
    assert.deepEqual(packHexWithGaps(text), frozenPackHexWithGaps(text), `packHexWithGaps mismatch on ${file}`);
  }
});

test("packHexWithGaps fast-path edge cases and error precedence match frozen reference byte-for-byte", () => {
  const cases: readonly { readonly doc: string; readonly maxBytes: number }[] = [
    // Late le32 after bytes-valid lines (both valid and bad-word under le32)
    { doc: "0000: 112233\n# word-order: le32\n", maxBytes: 4096 },
    { doc: "0000: 123\n# word-order: le32\n", maxBytes: 4096 },
    { doc: "0000: 11223344 55\n0008: 66778899\n# word-order: le32\n", maxBytes: 4096 },
    // Late bad-word-order overrides earlier syntax, ruler, and gap errors
    { doc: "0000: zz\n# word-order: bogus\n", maxBytes: 4096 },
    { doc: "0xzz: 90\n# word-order: bogus\n", maxBytes: 4096 },
    { doc: "0000: 123\n# word-order: bogus\n", maxBytes: 4096 },
    { doc: "0008: 90\n0004: c3\n# word-order: bogus\n", maxBytes: 4096 },
    { doc: "# word-order: bytes\n0000: 123\n# word-order: le32\n", maxBytes: 4096 },
    { doc: "; word-order-extra: ignored\n0000: 31 c0 c3\n", maxBytes: 4096 },
    { doc: ";   WORD-ORDER  :  LE32  \n0000: 01020304\n", maxBytes: 4096 },
    // Syntax errors after ruler-backwards / ruler-gap take precedence over gap errors
    { doc: "0008: 90\n0004: c3\n0010: zz\n", maxBytes: 4096 },
    { doc: "0008: 90\n0004: c3\n0010: 123\n", maxBytes: 4096 },
    { doc: "0000: 90\n2000: c3\n2004: zz\n", maxBytes: 128 },
    // Multi-token line crossing maxTotalBytes reports full-line cumulative size
    { doc: "0000: 01 02 03 04 05\n", maxBytes: 3 },
    { doc: "0000: 010203 0405\n", maxBytes: 4 },
    { doc: "# word-order: le32\n0000: 11223344 55 66778899\n", maxBytes: 6 },
    // Trailing ruler-only line advances length with zero-fill
    { doc: "0000: 90\n0010:\n", maxBytes: 4096 },
    { doc: "0000: 90\n0200:\n", maxBytes: 4096 },
    { doc: "0010:\n", maxBytes: 4096 },
    // Huge comment with tiny binary output (exercises over-allocation trim path)
    { doc: "0000: 31 c0 c3 ; " + "x".repeat(300_000) + "\n", maxBytes: 4096 },
    // Tight maxTotalBytes forcing mid-line token-by-token buffer growth (must preserve earlier bytes on the same line)
    {
      doc: Array.from({ length: 260 }, (_, i) => ((i % 255) + 1).toString(16).padStart(2, "0")).join(" ") + "\n",
      maxBytes: 300,
    },
    {
      doc:
        "0000: " +
        Array.from({ length: 250 }, (_, i) => ((i % 255) + 1).toString(16).padStart(2, "0")).join(" ") +
        "\n" +
        Array.from({ length: 15 }, (_, i) => ((i + 0xa0) & 0xff).toString(16).padStart(2, "0")).join("  ") +
        "\n",
      maxBytes: 270,
    },
    {
      doc:
        "# word-order: le32\n" +
        Array.from({ length: 70 }, (_, i) => (0x01020304 + i).toString(16).padStart(8, "0")).join(" ") +
        "\n",
      maxBytes: 300,
    },
    {
      doc:
        "# word-order: le32\n" +
        Array.from({ length: 64 }, (_, i) => (0x11223344 + i).toString(16).padStart(8, "0")).join(" ") +
        " aa bb cc dd\n",
      maxBytes: 300,
    },
    // Late word-order: le32 after a 4-digit token and a malformed ruler must report earlier bad-word, not bad-offset
    { doc: "0000: 1122\n00g0: 90\n# word-order: le32\n", maxBytes: 4096 },
    { doc: "0000: 112233\nzz: 90\n# word-order: le32\n", maxBytes: 4096 },
    // Large multi-doubling buffer growth (> 64 KiB output with gaps)
    {
      doc: Array.from({ length: 5000 }, (_, i) => {
        const off = i * 16 + (i >= 2500 ? 64 : 0);
        return `${off.toString(16).padStart(6, "0")}: 00 11 22 33 44 55 66 77 88 99 aa bb cc dd ee ff ; ln ${String(i)}`;
      }).join("\n") + "\n",
      maxBytes: MAX_GAP_FILL,
    },
  ];

  for (let i = 0; i < cases.length; i++) {
    const tc = cases[i]!;
    const got = packHexWithGaps(tc.doc, tc.maxBytes);
    const ref = frozenPackHexWithGaps(tc.doc, tc.maxBytes);
    assert.deepEqual(got, ref, `packHexWithGaps edge case ${String(i)} mismatch`);
  }

  // Tight-bound fuzz sweep across 5,000 generated documents with varying maxTotalBytes bounds
  const next = makeRng(0x9e3779b9);
  const bounds: readonly number[] = [0, 1, 4, 16, 64, 256, 4096];
  for (let i = 0; i < 5_000; i++) {
    const doc = generateFuzzDoc(next);
    const bound = bounds[i % bounds.length]!;
    const got = packHexWithGaps(doc, bound);
    const ref = frozenPackHexWithGaps(doc, bound);
    assert.deepEqual(got, ref, `tight-bound fuzz mismatch case ${String(i)} (bound=${String(bound)})`);
  }
});
