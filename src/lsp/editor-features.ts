/**
 * Read-only LSP editor features for `zero lsp` (`P5.2`):
 *  - `textDocument/formatting`: canonical formatting via `formatSource` (byte-identical guarantee).
 *  - `textDocument/codeAction`: `#864` `--fix-sizes` quick-fix for WebAssembly `.hex` sources.
 *  - `textDocument/documentSymbol`: labels, `; data:` / `; code:` spans, and decoded WASM sections.
 *  - `textDocument/completion`: strictly read-only completions for directives, document labels,
 *    and target register names (never synthesizes instruction bytes).
 */
import type { ArchDescriptor } from "../arch/descriptor.ts";
import { formatSource } from "../fmt/format.ts";
import { buildByteLineIndex, lineForByteOffset } from "../hex-index/parse.ts";
import type { ByteSourceMap, SourceLine } from "../verify/source-map.ts";
import { decodeWasmModule, type WasmDecodedSection } from "../wasm/decode.ts";
import { fixWasmSourceSizes } from "../wasm/fix-sizes.ts";
import type { Position, Range } from "./handlers.ts";
import type { JsonObject, JsonValue } from "./protocol.ts";

export type LspTextEdit = {
  readonly range: Range;
  readonly newText: string;
};

export type LspQuickFixAction = {
  readonly title: string;
  readonly kind: "quickfix";
  readonly uri: string;
  readonly edits: readonly LspTextEdit[];
};

export type LspDocumentSymbol = {
  readonly name: string;
  readonly detail: string;
  readonly kind: number;
  readonly range: Range;
  readonly selectionRange: Range;
};

export type LspCompletionItem = {
  readonly label: string;
  readonly kind: number;
  readonly detail: string;
  readonly insertText: string;
};

// Standard LSP SymbolKind / CompletionItemKind numeric constants.
const SYMBOL_KIND_MODULE = 2;
const SYMBOL_KIND_NAMESPACE = 3;
const SYMBOL_KIND_FUNCTION = 12;

const COMPLETION_KIND_VARIABLE = 6;
const COMPLETION_KIND_KEYWORD = 14;
const COMPLETION_KIND_REFERENCE = 18;

const ZERO_DIRECTIVES: readonly { readonly label: string; readonly detail: string }[] = [
  { label: "target: linux-x86_64", detail: "declare x86-64 target architecture" },
  { label: "target: linux-aarch64", detail: "declare AArch64 target architecture" },
  { label: "target: wasm32", detail: "declare WebAssembly wasm32 target" },
  { label: "target: wasm64", detail: "declare WebAssembly wasm64 target" },
  { label: "code:", detail: "begin executable instruction span" },
  { label: "data:", detail: "begin non-executable data span" },
  { label: "origin: 0x0000", detail: "declare base offset for offset ruler" },
];

function fullDocumentRange(text: string): Range {
  const lines = text.split("\n");
  const lastIdx = lines.length > 0 ? lines.length - 1 : 0;
  const lastLine = lines[lastIdx] ?? "";
  return {
    start: { line: 0, character: 0 },
    end: { line: lastIdx, character: lastLine.length },
  };
}

function lineRange(lines: readonly string[], zeroBasedLine: number): Range {
  const clamped = zeroBasedLine < 0 ? 0 : zeroBasedLine >= lines.length ? Math.max(0, lines.length - 1) : zeroBasedLine;
  const text = lines[clamped] ?? "";
  return {
    start: { line: clamped, character: 0 },
    end: { line: clamped, character: text.length },
  };
}

function isWasmMagic(bytes: readonly number[]): boolean {
  return bytes.length >= 4 && bytes[0] === 0x00 && bytes[1] === 0x61 && bytes[2] === 0x73 && bytes[3] === 0x6d;
}

type WasmTargetDirectives = {
  readonly isWasm: boolean;
  readonly memory64: boolean;
  readonly threads: boolean;
};

function parseWasmTargetDirectives(text: string): WasmTargetDirectives {
  const lines = text.split("\n");
  const limit = lines.length < 16 ? lines.length : 16;
  for (let i = 0; i < limit; i++) {
    const trimmed = (lines[i] as string).trim();
    const m = /^[;#]\s*target:\s*(wasm(?:32|64)(?:-[a-z0-9-]+)?)/i.exec(trimmed);
    if (m !== null) {
      const target = (m[1] as string).toLowerCase();
      return {
        isWasm: true,
        memory64: target.startsWith("wasm64"),
        threads: target.endsWith("-threads"),
      };
    }
  }
  return { isWasm: false, memory64: false, threads: false };
}

function hasWasmTargetDirective(text: string): boolean {
  return parseWasmTargetDirectives(text).isWasm;
}

function formatHex4(offset: number): string {
  return "0x" + offset.toString(16).padStart(4, "0");
}

function isCompletionTokenChar(ch: number): boolean {
  return (
    (ch >= 65 && ch <= 90) || // A-Z
    (ch >= 97 && ch <= 122) || // a-z
    (ch >= 48 && ch <= 57) || // 0-9
    ch === 95 || // _
    ch === 46 || // .
    ch === 58 || // :
    ch === 45 // -
  );
}

function trailingCompletionToken(text: string): string {
  let start = text.length;
  while (start > 0 && isCompletionTokenChar(text.charCodeAt(start - 1))) {
    start -= 1;
  }
  return text.slice(start);
}

/**
 * Computes canonical `textDocument/formatting` edits using `formatSource`.
 * Returns `[]` when already formatted or when any gate (decode, byte-identity, idempotence) refuses.
 */
export function formatDocumentEdits(
  text: string,
  map: ByteSourceMap | null,
  arch: ArchDescriptor,
): LspTextEdit[] {
  if (map === null) return [];
  if (isWasmMagic(map.bytes) || hasWasmTargetDirective(text)) {
    return [];
  }
  const res = formatSource(map, text, arch);
  if (res.ok === false) return [];
  if (res.text === text) return [];
  return [{ range: fullDocumentRange(text), newText: res.text }];
}

/**
 * Computes a `#864` `--fix-sizes` quick-fix code action when a WebAssembly `.hex` document
 * has stale section/body LEB128 sizes or offset rulers that `fixWasmSourceSizes` can repair
 * into a validated WebAssembly module. Never offered for native ELF/hex documents.
 */
export function fixWasmSizesCodeAction(
  uri: string,
  text: string,
  map: ByteSourceMap | null,
): LspQuickFixAction | null {
  const directives = parseWasmTargetDirectives(text);
  const isWasm = (map !== null && isWasmMagic(map.bytes)) || directives.isWasm;
  if (!isWasm) return null;
  const res = fixWasmSourceSizes(text, uri, {
    memory64: directives.memory64,
    threads: directives.threads,
  });
  if (res.ok === false || !res.changed || res.text === text) return null;
  return {
    title: "Fix WebAssembly section/body sizes (--fix-sizes)",
    kind: "quickfix",
    uri,
    edits: [{ range: fullDocumentRange(text), newText: res.text }],
  };
}

/**
 * Computes `textDocument/documentSymbol` entries from a parsed hex source map:
 * labels (`; name:`), `; data:` / `; code:` spans, and (for WASM documents) decoded sections.
 */
export function documentSymbolsForMap(
  text: string,
  map: ByteSourceMap | null,
): LspDocumentSymbol[] {
  if (map === null) return [];
  const rawLines = text.split("\n");
  const symbols: LspDocumentSymbol[] = [];
  let prevSpanKind: "code" | "data" | null = null;

  for (let i = 0; i < map.lines.length; i++) {
    const rec = map.lines[i] as SourceLine;
    const zeroLine = rec.line > 0 ? rec.line - 1 : 0;
    const rng = lineRange(rawLines, zeroLine);
    if (rec.spanKind !== prevSpanKind) {
      prevSpanKind = rec.spanKind;
      if (rec.spanKind === "data" || (symbols.length > 0 && rec.spanKind === "code")) {
        symbols.push({
          name: rec.spanKind === "data" ? "data" : "code",
          detail: formatHex4(rec.startByte),
          kind: SYMBOL_KIND_NAMESPACE,
          range: rng,
          selectionRange: rng,
        });
      }
    }
    if (rec.label !== null && rec.label.length > 0) {
      symbols.push({
        name: rec.label,
        detail: formatHex4(rec.startByte),
        kind: SYMBOL_KIND_FUNCTION,
        range: rng,
        selectionRange: rng,
      });
    }
  }

  if (isWasmMagic(map.bytes)) {
    const u8 = new Uint8Array(map.bytes.length);
    for (let i = 0; i < map.bytes.length; i++) u8[i] = (map.bytes[i] as number) & 0xff;
    const directives = parseWasmTargetDirectives(text);
    const decoded = decodeWasmModule(u8, { memory64: directives.memory64, threads: directives.threads });
    if (decoded.ok) {
      const lineIdx = buildByteLineIndex(map);
      for (let s = 0; s < decoded.module.sections.length; s++) {
        const sec = decoded.module.sections[s] as WasmDecodedSection;
        const secLen = (sec.payloadOffset + sec.payloadSize) - sec.offset;
        const startLine = Math.max(0, lineForByteOffset(lineIdx, sec.offset) - 1);
        const endByte = secLen > 0 ? sec.offset + secLen - 1 : sec.offset;
        const endLine = Math.max(startLine, lineForByteOffset(lineIdx, endByte) - 1);
        const startRng = lineRange(rawLines, startLine);
        const endRng = lineRange(rawLines, endLine);
        symbols.push({
          name: "section." + sec.name,
          detail: `${formatHex4(sec.offset)} (${String(secLen)} B)`,
          kind: SYMBOL_KIND_MODULE,
          range: { start: startRng.start, end: endRng.end },
          selectionRange: startRng,
        });
      }
    }
  }

  return symbols;
}

/**
 * Computes strictly read-only `textDocument/completion` items at `position`:
 *  - directives (`; target: ...`, `; data:`, `; code:`, `; origin: ...`)
 *  - labels defined in the current document
 *  - architectural register names for the document's target (inside comments only)
 * Never synthesizes or inserts instruction hex bytes.
 */
export function completionsAtPosition(
  text: string,
  map: ByteSourceMap | null,
  position: Position,
  arch: ArchDescriptor,
): LspCompletionItem[] {
  const lines = text.split("\n");
  if (position.line < 0 || position.line >= lines.length) return [];
  const line = lines[position.line] as string;
  const col = position.character < 0 ? 0 : position.character > line.length ? line.length : position.character;
  const before = line.slice(0, col);
  const semiIdx = before.indexOf(";");
  if (semiIdx < 0) {
    // Outside comments: only offer comment/directive starter when the entire line is blank/whitespace,
    // never in leading whitespace before existing bytes (which would comment out those bytes).
    if (line.trim().length === 0) {
      return ZERO_DIRECTIVES.map((d) => ({
        label: "; " + d.label,
        kind: COMPLETION_KIND_KEYWORD,
        detail: d.detail,
        insertText: "; " + d.label,
      }));
    }
    return [];
  }

  const afterSemi = before.slice(semiIdx + 1);
  const prefix = trailingCompletionToken(afterSemi).toLowerCase();
  const isDirectiveLine = line.slice(0, semiIdx).trim().length === 0;

  const out: LspCompletionItem[] = [];
  const seen = new Set<string>();

  if (isDirectiveLine) {
    for (let i = 0; i < ZERO_DIRECTIVES.length; i++) {
      const d = ZERO_DIRECTIVES[i]!;
      if (prefix.length === 0 || d.label.toLowerCase().startsWith(prefix)) {
        if (!seen.has(d.label)) {
          seen.add(d.label);
          out.push({
            label: d.label,
            kind: COMPLETION_KIND_KEYWORD,
            detail: d.detail,
            insertText: d.label,
          });
        }
      }
    }
  }

  if (map !== null) {
    for (let i = 0; i < map.lines.length; i++) {
      const rec = map.lines[i] as SourceLine;
      if (rec.label !== null && rec.label.length > 0) {
        if (prefix.length === 0 || rec.label.toLowerCase().startsWith(prefix)) {
          if (!seen.has(rec.label)) {
            seen.add(rec.label);
            out.push({
              label: rec.label,
              kind: COMPLETION_KIND_REFERENCE,
              detail: "label @ " + formatHex4(rec.startByte),
              insertText: rec.label,
            });
          }
        }
      }
    }
  }

  const isWasm = (map !== null && isWasmMagic(map.bytes)) || hasWasmTargetDirective(text);
  if (!isWasm) {
    for (let i = 0; i < arch.gpr64.length; i++) {
      const r = arch.gpr64[i] as string;
      if (prefix.length === 0 || r.toLowerCase().startsWith(prefix)) {
        if (!seen.has(r)) {
          seen.add(r);
          out.push({
            label: r,
            kind: COMPLETION_KIND_VARIABLE,
            detail: arch.id + " GPR",
            insertText: r,
          });
        }
      }
    }
  }

  return out;
}

function positionJson(pos: Position): JsonObject {
  return { line: pos.line, character: pos.character };
}

function rangeJson(r: Range): JsonObject {
  return { start: positionJson(r.start), end: positionJson(r.end) };
}

export function textEditJson(edit: LspTextEdit): JsonObject {
  return { range: rangeJson(edit.range), newText: edit.newText };
}

export function quickFixActionJson(action: LspQuickFixAction): JsonObject {
  const editsJson: JsonValue[] = [];
  for (let i = 0; i < action.edits.length; i++) {
    editsJson.push(textEditJson(action.edits[i]!));
  }
  const changes: JsonObject = {};
  changes[action.uri] = editsJson;
  return {
    title: action.title,
    kind: action.kind,
    edit: { changes },
  };
}

export function documentSymbolJson(sym: LspDocumentSymbol): JsonObject {
  return {
    name: sym.name,
    detail: sym.detail,
    kind: sym.kind,
    range: rangeJson(sym.range),
    selectionRange: rangeJson(sym.selectionRange),
  };
}

export function completionItemJson(item: LspCompletionItem): JsonObject {
  return {
    label: item.label,
    kind: item.kind,
    detail: item.detail,
    insertText: item.insertText,
  };
}
