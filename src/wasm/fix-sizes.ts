/**
 * One-pass WebAssembly `.hex` size and offset-ruler recomputation (`zero fmt --fix-sizes`).
 *
 * Recomputes WebAssembly section payload sizes, function `body_size` fields (preserving
 * 5-byte padded LEB128 width when the field, file, or `--require-padded` calls for it),
 * and canonical `xxxx:` offset rulers. Accepts `??` placeholder byte pairs (1 to 5 bytes)
 * and stale/zero numeric LEB128 values exclusively in section size and function body size
 * positions, then runs full `validateWasmModuleBytes` verification on the result and
 * refuses to return formatted output if verification fails.
 *
 * Does not assemble, synthesize, or modify instruction bytes.
 */
import type { FormatReport } from "../fmt/format.ts";
import { toHex } from "../verify/bytes.ts";
import { commentIndex, splitComment, type ParseError } from "../verify/parse-hex.ts";
import { parseHexWithMap, type SpanKind } from "../verify/source-map.ts";
import { scanWasmModuleSizes } from "./decode.ts";
import { formatWasmSource, MAX_WASM_FMT_OUTPUT_CHARS } from "./hex-tools.ts";
import { encodeMinimalU32Leb, encodePaddedU32Leb } from "./slot.ts";
import {
  WASM_MAX_MODULE_BYTES,
  WASM_PADDED_U32_LEB_BYTES,
  normalizeWasmFeatures,
  type WasmFeatureSet,
  type WasmProfile,
} from "./types.ts";
import { validateWasmModuleBytes } from "./validate.ts";

export type FixWasmSizesOptions = {
  profile?: WasmProfile | null;
  simd?: boolean;
  memory64?: boolean;
  threads?: boolean;
  features?: WasmFeatureSet;
  requirePadded?: boolean;
  maxModuleBytes?: number;
  maxOutputChars?: number;
};

export type FixWasmSizesReport = FormatReport & {
  fix_sizes: true;
  sizes_fixed: number;
  sections_fixed: number;
  bodies_fixed: number;
  placeholders_filled: number;
  all_padded_sizes: boolean;
  verified: true;
};

export type FixWasmSizesResult =
  | { ok: true; text: string; changed: boolean; report: FixWasmSizesReport }
  | {
      ok: false;
      code: string;
      message: string;
      line: number | null;
      section?: string | null;
      funcIndex?: number | null;
      offset?: number | null;
      bytesHex?: string | null;
    };

type PlaceholderHexLine = {
  line: number;
  rawText: string;
  startByte: number;
  endByte: number;
  spanKind: SpanKind;
  hasRuler: boolean;
  rulerOffset: number | null;
  hasPlaceholderRuler: boolean;
  annotation: string;
};

type PlaceholderHexSource = {
  bytes: number[];
  placeholderMask: boolean[] | null;
  lines: PlaceholderHexLine[];
};

type PlaceholderParseResult =
  | { ok: true; source: PlaceholderHexSource }
  | { ok: false; error: ParseError };

type SizePatch = {
  start: number;
  end: number;
  newBytes: number[];
};

function withoutCarriageReturn(text: string): string {
  return text.endsWith("\r") ? text.slice(0, text.length - 1) : text;
}

function makeLineError(code: ParseError["code"], line: number, text: string, detail: string): ParseError {
  return { code, line, text, message: code + " on line " + String(line) + ": " + detail };
}

function readSpanMarker(annotation: string): SpanKind | null {
  if (annotation.length === 0) return null;
  const colon = annotation.indexOf(":");
  if (colon <= 0) return null;
  const head = annotation.slice(0, colon).trim();
  if (head === "data") return "data";
  if (head === "code") return "code";
  return null;
}

function readWordOrderHeader(annotation: string): { kind: "none" } | { kind: "set"; value: string } | { kind: "bad"; value: string } {
  const colon = annotation.indexOf(":");
  const head = (colon < 0 ? annotation : annotation.slice(0, colon)).trim().toLowerCase();
  if (head !== "word-order") {
    return { kind: "none" };
  }
  const value = colon < 0 ? "" : annotation.slice(colon + 1).trim().toLowerCase();
  if (value === "bytes" || value === "le32") {
    return { kind: "set", value };
  }
  return { kind: "bad", value };
}

function parseWasmHexWithPlaceholders(text: string): PlaceholderParseResult {
  const rawLines = text.split("\n");
  const bodies: string[] = [];
  const annotations: string[] = [];
  const cleanLines: string[] = [];
  let wordOrder: string = "bytes";
  let wordOrderLine = 0;

  for (let i = 0; i < rawLines.length; i++) {
    const clean = withoutCarriageReturn(rawLines[i] as string);
    cleanLines.push(clean);
    const split = splitComment(clean);
    bodies.push(split.body);
    annotations.push(split.comment);
    const wo = readWordOrderHeader(split.comment);
    if (wo.kind === "none") continue;
    if (wo.kind === "bad") {
      const written = wo.value.length === 0 ? "nothing" : `"${wo.value}"`;
      return {
        ok: false,
        error: makeLineError(
          "bad-word-order",
          i + 1,
          wo.value,
          `word order ${written} is not known`,
        ),
      };
    }
    if (wordOrderLine !== 0 && wordOrder !== wo.value) {
      return {
        ok: false,
        error: makeLineError(
          "bad-word-order",
          i + 1,
          wo.value,
          `the source declares ${wo.value}, but line ${String(wordOrderLine)} already declares ${wordOrder}`,
        ),
      };
    }
    wordOrder = wo.value;
    if (wordOrderLine === 0) wordOrderLine = i + 1;
  }

  if (wordOrder !== "bytes") {
    return {
      ok: false,
      error: makeLineError(
        "bad-word-order",
        wordOrderLine,
        wordOrder,
        `wasm --fix-sizes requires byte word-order, got "${wordOrder}"`,
      ),
    };
  }

  const bytes: number[] = [];
  const mask: boolean[] = [];
  let sawPlaceholder = false;
  const lines: PlaceholderHexLine[] = [];
  let spanKind: SpanKind = "code";

  for (let i = 0; i < cleanLines.length; i++) {
    const lineNumber = i + 1;
    const rawText = cleanLines[i] as string;
    const annotation = annotations[i] as string;
    const marker = readSpanMarker(annotation);
    if (marker !== null) {
      spanKind = marker;
    }

    let body = (bodies[i] as string).trim();
    const startByte = bytes.length;
    if (body.length === 0) {
      lines.push({
        line: lineNumber,
        rawText,
        startByte,
        endByte: startByte,
        spanKind,
        hasRuler: false,
        rulerOffset: null,
        hasPlaceholderRuler: false,
        annotation,
      });
      continue;
    }

    let hasRuler = false;
    let rulerOffset: number | null = null;
    let hasPlaceholderRuler = false;
    const colon = body.indexOf(":");
    if (colon >= 0 && colon <= 8) {
      const head = body.slice(0, colon).trim();
      if (head.length > 0 && /^\?+$/.test(head)) {
        hasRuler = true;
        hasPlaceholderRuler = true;
        body = body.slice(colon + 1).trim();
      } else {
        const digits = head.startsWith("0x") ? head.slice(2) : head;
        if (digits.length === 0 || /^[0-9a-fA-F]+$/.test(digits) === false) {
          return { ok: false, error: makeLineError("bad-offset", lineNumber, head, head) };
        }
        hasRuler = true;
        rulerOffset = parseInt(digits, 16);
        body = body.slice(colon + 1).trim();
      }
    }

    if (body.length > 0) {
      const tokens = body.split(/\s+/);
      for (let t = 0; t < tokens.length; t++) {
        const token = tokens[t] as string;
        if (token.length === 0) continue;
        if (/^\?+$/.test(token)) {
          if (token.length % 2 !== 0) {
            return { ok: false, error: makeLineError("odd-digit", lineNumber, token, token) };
          }
          const count = token.length / 2;
          for (let k = 0; k < count; k++) {
            bytes.push(0);
            mask.push(true);
          }
          sawPlaceholder = true;
          continue;
        }
        if (/^[0-9a-fA-F]+$/.test(token) === false) {
          return { ok: false, error: makeLineError("bad-hex", lineNumber, token, token) };
        }
        if (token.length % 2 !== 0) {
          return { ok: false, error: makeLineError("odd-digit", lineNumber, token, token) };
        }
        let idx = 0;
        while (idx < token.length) {
          bytes.push(parseInt(token.slice(idx, idx + 2), 16));
          mask.push(false);
          idx += 2;
        }
      }
    }

    lines.push({
      line: lineNumber,
      rawText,
      startByte,
      endByte: bytes.length,
      spanKind,
      hasRuler,
      rulerOffset,
      hasPlaceholderRuler,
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
      placeholderMask: sawPlaceholder ? mask : null,
      lines,
    },
  };
}

function lineForPlaceholderOffset(lines: readonly PlaceholderHexLine[], offset: number | null): number | null {
  if (offset === null || offset < 0) return null;
  for (let i = 0; i < lines.length; i++) {
    const rec = lines[i]!;
    if (rec.startByte <= offset && offset < rec.endByte) {
      return rec.line;
    }
  }
  return null;
}

function lineForOffset(lines: readonly { line: number; startByte: number; endByte: number }[], offset: number | null): number | null {
  if (offset === null || offset < 0) return null;
  for (let i = 0; i < lines.length; i++) {
    const rec = lines[i]!;
    if (rec.startByte <= offset && offset < rec.endByte) {
      return rec.line;
    }
  }
  return null;
}

function encodeSize(value: number, padded: boolean): number[] | null {
  const res = padded ? encodePaddedU32Leb(value) : encodeMinimalU32Leb(value);
  return res.ok ? res.bytes : null;
}

function bytesDiffer(oldBytes: readonly number[], offset: number, oldLen: number, newBytes: readonly number[]): boolean {
  if (oldLen !== newBytes.length) return true;
  for (let i = 0; i < oldLen; i++) {
    if ((oldBytes[offset + i] as number) !== (newBytes[i] as number)) {
      return true;
    }
  }
  return false;
}

function formatOffsetRuler(offset: number): string {
  return offset.toString(16).padStart(4, "0");
}

function sameBytes(left: readonly number[], right: readonly number[]): boolean {
  if (left.length !== right.length) return false;
  for (let i = 0; i < left.length; i++) {
    if ((left[i] as number) !== (right[i] as number)) return false;
  }
  return true;
}

function spliceLines(
  source: PlaceholderHexSource,
  patches: readonly SizePatch[],
): { text: string; newLineRanges: { line: number; startByte: number; endByte: number }[] } {
  const rendered: string[] = [];
  const newLineRanges: { line: number; startByte: number; endByte: number }[] = [];
  let patchIdx = 0;
  let newCursor = 0;

  for (let i = 0; i < source.lines.length; i++) {
    const rec = source.lines[i]!;
    const hadBytes = rec.endByte > rec.startByte;
    if (!hadBytes) {
      newLineRanges.push({ line: rec.line, startByte: newCursor, endByte: newCursor });
      if (rec.hasPlaceholderRuler) {
        rendered.push(rec.annotation.length > 0 ? "; " + rec.annotation : "");
      } else {
        rendered.push(rec.rawText);
      }
      continue;
    }

    const lineNewStart = newCursor;
    const lineBytes: number[] = [];
    let touchedByPatch = false;
    let pos = rec.startByte;

    while (pos < rec.endByte) {
      while (patchIdx < patches.length && (patches[patchIdx]!.end <= pos)) {
        patchIdx += 1;
      }
      if (patchIdx < patches.length) {
        const p = patches[patchIdx]!;
        if (pos === p.start) {
          touchedByPatch = true;
          for (let k = 0; k < p.newBytes.length; k++) {
            lineBytes.push(p.newBytes[k] as number);
          }
          pos = p.end < rec.endByte ? p.end : rec.endByte;
          continue;
        }
        if (pos > p.start && pos < p.end) {
          touchedByPatch = true;
          pos = p.end < rec.endByte ? p.end : rec.endByte;
          continue;
        }
      }
      lineBytes.push(source.bytes[pos] as number);
      pos += 1;
    }

    newCursor += lineBytes.length;
    newLineRanges.push({ line: rec.line, startByte: lineNewStart, endByte: newCursor });

    if (lineBytes.length === 0) {
      // Orphaned continuation line whose bytes were all consumed by an earlier line's size patch.
      if (rec.annotation.length > 0) {
        rendered.push("; " + rec.annotation);
      }
      continue;
    }

    const dataRulerStale =
      rec.spanKind === "data" &&
      rec.hasRuler &&
      (rec.rulerOffset === null || rec.rulerOffset !== lineNewStart);
    if (!touchedByPatch && !rec.hasPlaceholderRuler && !dataRulerStale) {
      rendered.push(rec.rawText);
      continue;
    }

    const field = toHex(lineBytes);
    const ruler = formatOffsetRuler(lineNewStart) + ": ";
    if (rec.annotation.length === 0) {
      rendered.push(ruler + field);
      continue;
    }
    const origCol = commentIndex(rec.rawText);
    const prefixLen = ruler.length + field.length;
    const pad = origCol > prefixLen ? origCol - prefixLen : 1;
    rendered.push(ruler + field + " ".repeat(pad) + "; " + rec.annotation);
  }

  return { text: rendered.join("\n"), newLineRanges };
}

/**
 * Recomputes WebAssembly section sizes, function body sizes, and offset rulers in one pass,
 * verifies the resulting module with `validateWasmModuleBytes`, and formats it canonically.
 */
export function fixWasmSourceSizes(
  sourceText: string,
  file: string,
  options: FixWasmSizesOptions = {},
): FixWasmSizesResult {
  const profile = options.profile ?? null;
  const allowSimd = options.simd ?? (profile !== null ? profile.simd : true);
  const allowMemory64 = options.memory64 ?? (profile !== null ? profile.memory.addressType === "i64" : false);
  const allowThreads = options.threads ?? (profile !== null ? profile.threads === true : false);
  const features = normalizeWasmFeatures(options.features);
  const requirePadded = options.requirePadded ?? false;
  const maxModuleBytes =
    options.maxModuleBytes ?? (profile !== null ? profile.maxModuleBytes : WASM_MAX_MODULE_BYTES);
  const maxOutputChars = options.maxOutputChars ?? MAX_WASM_FMT_OUTPUT_CHARS;

  const parsed = parseWasmHexWithPlaceholders(sourceText);
  if (parsed.ok === false) {
    return {
      ok: false,
      code: parsed.error.code,
      message: parsed.error.message,
      line: parsed.error.line,
    };
  }
  const src = parsed.source;

  const scanned = scanWasmModuleSizes(src.bytes, src.placeholderMask, {
    simd: allowSimd,
    memory64: allowMemory64,
    threads: allowThreads,
    features,
  });
  if (scanned.ok === false) {
    return {
      ok: false,
      code: scanned.code,
      message: scanned.message,
      line: lineForPlaceholderOffset(src.lines, scanned.offset),
      section: null,
      funcIndex: null,
      offset: scanned.offset,
      bytesHex: scanned.bytesHex,
    };
  }

  // Decide whether the file itself already uses 5-byte padded sizes on every non-placeholder field.
  let nonPlaceholderCount = 0;
  let allNonPlaceholderPadded = true;
  for (let i = 0; i < scanned.sections.length; i++) {
    const sec = scanned.sections[i]!;
    if (!sec.wasPlaceholder) {
      nonPlaceholderCount += 1;
      if (sec.oldSizeLength !== WASM_PADDED_U32_LEB_BYTES) {
        allNonPlaceholderPadded = false;
      }
    }
    for (let j = 0; j < sec.bodies.length; j++) {
      const body = sec.bodies[j]!;
      if (!body.wasPlaceholder) {
        nonPlaceholderCount += 1;
        if (body.oldSizeLength !== WASM_PADDED_U32_LEB_BYTES) {
          allNonPlaceholderPadded = false;
        }
      }
    }
  }
  const fileUsesPadded = nonPlaceholderCount > 0 && allNonPlaceholderPadded;

  const patches: SizePatch[] = [];
  let sectionsFixed = 0;
  let bodiesFixed = 0;
  let placeholdersFilled = 0;

  for (let i = 0; i < scanned.sections.length; i++) {
    const sec = scanned.sections[i]!;
    const secPadded =
      requirePadded ||
      sec.oldSizeLength === WASM_PADDED_U32_LEB_BYTES ||
      (sec.wasPlaceholder && fileUsesPadded);

    if (sec.id === 10) {
      // Compute new body_size encodings first so the code section payload length includes them.
      const bodyPatches: SizePatch[] = [];
      let newCodePayloadSize = sec.codeCountLength;
      for (let j = 0; j < sec.bodies.length; j++) {
        const body = sec.bodies[j]!;
        const bodyPadded =
          requirePadded ||
          body.oldSizeLength === WASM_PADDED_U32_LEB_BYTES ||
          (body.wasPlaceholder && fileUsesPadded);
        const encodedBody = encodeSize(body.actualBodySize, bodyPadded);
        if (encodedBody === null) {
          return {
            ok: false,
            code: "leb128-range",
            message: `function ${String(body.funcIndex)} body size ${String(body.actualBodySize)} overflows u32 LEB128`,
            line: lineForPlaceholderOffset(src.lines, body.sizeOffset),
          };
        }
        newCodePayloadSize += encodedBody.length + body.actualBodySize;
        if (body.wasPlaceholder) placeholdersFilled += 1;
        if (body.wasPlaceholder || bytesDiffer(src.bytes, body.sizeOffset, body.oldSizeLength, encodedBody)) {
          bodiesFixed += 1;
          bodyPatches.push({
            start: body.sizeOffset,
            end: body.sizeOffset + body.oldSizeLength,
            newBytes: encodedBody,
          });
        }
      }

      const encodedSec = encodeSize(newCodePayloadSize, secPadded);
      if (encodedSec === null) {
        return {
          ok: false,
          code: "leb128-range",
          message: `section code size ${String(newCodePayloadSize)} overflows u32 LEB128`,
          line: lineForPlaceholderOffset(src.lines, sec.sizeOffset),
        };
      }
      if (sec.wasPlaceholder) placeholdersFilled += 1;
      if (sec.wasPlaceholder || bytesDiffer(src.bytes, sec.sizeOffset, sec.oldSizeLength, encodedSec)) {
        sectionsFixed += 1;
        patches.push({
          start: sec.sizeOffset,
          end: sec.sizeOffset + sec.oldSizeLength,
          newBytes: encodedSec,
        });
      }
      for (let j = 0; j < bodyPatches.length; j++) {
        patches.push(bodyPatches[j]!);
      }
      continue;
    }

    const encodedSec = encodeSize(sec.rawPayloadSize, secPadded);
    if (encodedSec === null) {
      return {
        ok: false,
        code: "leb128-range",
        message: `section ${sec.name} size ${String(sec.rawPayloadSize)} overflows u32 LEB128`,
        line: lineForPlaceholderOffset(src.lines, sec.sizeOffset),
      };
    }
    if (sec.wasPlaceholder) placeholdersFilled += 1;
    if (sec.wasPlaceholder || bytesDiffer(src.bytes, sec.sizeOffset, sec.oldSizeLength, encodedSec)) {
      sectionsFixed += 1;
      patches.push({
        start: sec.sizeOffset,
        end: sec.sizeOffset + sec.oldSizeLength,
        newBytes: encodedSec,
      });
    }
  }

  // Assemble the recomputed raw module bytes in one linear pass.
  const newBytes: number[] = [];
  let cursor = 0;
  for (let i = 0; i < patches.length; i++) {
    const p = patches[i]!;
    for (let k = cursor; k < p.start; k++) {
      newBytes.push(src.bytes[k] as number);
    }
    for (let k = 0; k < p.newBytes.length; k++) {
      newBytes.push(p.newBytes[k] as number);
    }
    cursor = p.end;
  }
  for (let k = cursor; k < src.bytes.length; k++) {
    newBytes.push(src.bytes[k] as number);
  }

  // Splice patched size bytes into the original source lines to build line mapping + candidate text.
  const spliced = spliceLines(src, patches);

  // Full WebAssembly verification gate before any formatting or writing.
  const verified = validateWasmModuleBytes(newBytes, {
    profile,
    simd: allowSimd,
    memory64: allowMemory64,
    threads: allowThreads,
    features,
    requirePadded,
    maxModuleBytes,
  });
  if (verified.ok === false) {
    return {
      ok: false,
      code: verified.code,
      message: verified.message,
      line: lineForOffset(spliced.newLineRanges, verified.offset),
      section: verified.section,
      funcIndex: verified.funcIndex,
      offset: verified.offset,
      bytesHex: verified.bytesHex,
    };
  }

  // Re-parse with the strict standard hex parser to prove zero placeholders remain.
  const reparsed = parseHexWithMap(spliced.text, file);
  if (reparsed.ok === false) {
    return {
      ok: false,
      code: "format-byte-change",
      message: "recomputed source failed to parse: " + reparsed.error.message,
      line: reparsed.error.line,
    };
  }
  if (!sameBytes(reparsed.map.bytes, newBytes)) {
    return {
      ok: false,
      code: "format-byte-change",
      message:
        "recomputed source holds " +
        String(reparsed.map.bytes.length) +
        " bytes, expected " +
        String(newBytes.length),
      line: null,
    };
  }

  // Canonicalize rulers (anchored at 0000:), lowercase hex pairs, and comment alignment.
  const formatted = formatWasmSource(
    reparsed.map,
    sourceText,
    allowSimd,
    maxOutputChars,
    allowMemory64,
    allowThreads,
    0,
    features,
  );
  if (formatted.ok === false) {
    return {
      ok: false,
      code: formatted.code,
      message: formatted.message,
      line: formatted.line,
    };
  }

  return {
    ok: true,
    text: formatted.text,
    changed: formatted.text !== sourceText,
    report: {
      file: formatted.report.file,
      bytes: formatted.report.bytes,
      lines: formatted.report.lines,
      code_lines: formatted.report.code_lines,
      data_lines: formatted.report.data_lines,
      instructions: formatted.report.instructions,
      ruler_base: formatted.report.ruler_base,
      fix_sizes: true,
      sizes_fixed: sectionsFixed + bodiesFixed,
      sections_fixed: sectionsFixed,
      bodies_fixed: bodiesFixed,
      placeholders_filled: placeholdersFilled,
      all_padded_sizes: verified.facts !== null ? verified.facts.allPaddedSizes : false,
      verified: true,
    },
  };
}
