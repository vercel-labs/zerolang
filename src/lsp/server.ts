/**
 * `zero lsp`: one JSON-RPC 2.0 server on stdio, statically compiled into `dist/zero`.
 *
 * The stream is read with `readFrame` and answered in the order the frames arrive, so a
 * `didChange` always publishes its diagnostics before the next request is read. The
 * server holds open documents in memory and nothing else: no file is read, no file is
 * written, and a document that closes leaves no trace.
 *
 * Requests: `initialize`, `shutdown`, `textDocument/hover`, `textDocument/definition`,
 * `textDocument/references`. Notifications: `initialized`, `exit`,
 * `textDocument/didOpen`, `textDocument/didChange`, `textDocument/didClose`, and the
 * `$/` notifications, which this server ignores.
 *
 * `exit` ends the process with status 0 when a `shutdown` came first and 1 when it did
 * not, as the protocol defines. End of input ends it the same way.
 *
 * Anything the stream cannot hold together is answered with an error and the stream is
 * resynchronised at the next header block: a body that is not JSON is -32700, a message
 * that is not a JSON-RPC 2.0 object is -32600, an unknown method is -32601, and a
 * request whose params this server cannot read is -32602.
 */
import { readSync, writeSync } from "node:fs";
import { archById, DEFAULT_ARCH, type ArchDescriptor } from "../arch/descriptor.ts";
import type { ByteSourceMap } from "../verify/source-map.ts";
import type { WasmTargetId } from "../wasm/types.ts";
import {
  analyze,
  applyChange,
  archForDocument,
  byteMapFor,
  codeActionsAtMap,
  definitionAtMap,
  diagnosticsFromAnalysis,
  hoverAtMap,
  offsetPreviewAt,
  offsetPreviewAtMap,
  PREVIEW_COMMAND,
  referencesAtMap,
  resolveLspWasmTarget,
  wasmDiagnosticsFromMap,
  wasmHoverAtMap,
  wasmTargetForDocument,
  type Diagnostic,
  type Document,
  type Hover,
  type CodeAction,
  type Location,
  type OffsetPreviewAnswer,
  type OffsetPreviewRequest,
  type Position,
  type Range,
} from "./handlers.ts";
import { parseHexWithMap } from "../verify/source-map.ts";
import {
  completionItemJson,
  completionsAtPosition,
  documentSymbolJson,
  documentSymbolsForMap,
  fixWasmSizesCodeAction,
  formatDocumentEdits,
  quickFixActionJson,
  textEditJson,
} from "./editor-features.ts";
import {
  encodeFrame,
  errorResponse,
  INVALID_PARAMS,
  INVALID_REQUEST,
  METHOD_NOT_FOUND,
  notification,
  PARSE_ERROR,
  readFrame,
  resultResponse,
  type JsonObject,
  type JsonRpcId,
  type JsonValue,
} from "./protocol.ts";

export const PROVE_RANGE_COMMAND = "zero.proveRange";

/**
 * Optional read-only proof integration hook injected exclusively by `src/cli.ts` when
 * `--experimental=prove` is opted in. `src/lsp/` never imports `src/experimental/`.
 */
export type LspProofHook = {
  diagnosticsForDocument(
    uri: string,
    text: string,
    map: ByteSourceMap | null,
    arch: ArchDescriptor,
    wasmTarget?: WasmTargetId | null,
  ): Diagnostic[];
  hoverSummaryForPosition(
    uri: string,
    text: string,
    map: ByteSourceMap | null,
    position: Position,
    arch: ArchDescriptor,
    wasmTarget?: WasmTargetId | null,
  ): string | null;
  onDidSave(
    uri: string,
    text: string,
    map: ByteSourceMap | null,
    arch: ArchDescriptor,
    wasmTarget?: WasmTargetId | null,
  ): Diagnostic[];
  onDidClose(uri: string): void;
  proveRange(
    uri: string,
    text: string | null,
    line: number | null,
    arch: ArchDescriptor,
    wasmTarget?: WasmTargetId | null,
  ): JsonObject;
};

export type ServerState = {
  documents: Map<string, Document>;
  shutdownRequested: boolean;
  arch?: ArchDescriptor;
  wasmTarget?: WasmTargetId | null;
  proofHook?: LspProofHook;
};

function serverArch(state: ServerState): ArchDescriptor {
  return state.arch ?? DEFAULT_ARCH;
}

export type Writer = (payload: string) => void;

const SERVER_NAME = "zero-lsp";

/** A position on the wire. */
function positionJson(position: Position): JsonValue {
  return { line: position.line, character: position.character };
}

/** A range on the wire. */
function rangeJson(range: Range): JsonValue {
  return { start: positionJson(range.start), end: positionJson(range.end) };
}

/** A location on the wire. */
function locationJson(location: Location): JsonValue {
  return { uri: location.uri, range: rangeJson(location.range) };
}

/** A diagnostic on the wire. */
function diagnosticJson(diagnostic: Diagnostic): JsonValue {
  return {
    range: rangeJson(diagnostic.range),
    severity: diagnostic.severity,
    source: diagnostic.source,
    code: diagnostic.code,
    message: diagnostic.message,
  };
}

/** A hover on the wire. */
function hoverJson(hover: Hover): JsonValue {
  return {
    contents: { kind: hover.contents.kind, value: hover.contents.value },
    range: rangeJson(hover.range),
  };
}

/** A code action on the wire. It carries a command and never an edit. */
function codeActionJson(action: CodeAction): JsonValue {
  const argumentsJson: JsonValue[] = [];
  for (const argument of action.command.arguments) {
    argumentsJson.push({
      uri: argument.uri,
      at: argument.at,
      old_length: argument.old_length,
      delta: argument.delta === undefined ? null : argument.delta,
    });
  }
  return {
    title: action.title,
    kind: action.kind,
    command: {
      title: action.command.title,
      command: action.command.command,
      arguments: argumentsJson,
    },
  };
}

/** A preview answer on the wire, with every offset in the document's notation. */
function previewJson(answer: OffsetPreviewAnswer): JsonValue {
  const report = answer.report;
  const relocated: JsonValue[] = [];
  for (const field of report.relocated) {
    relocated.push({
      insn_offset: field.insn_offset,
      insn_offset_after: field.insn_offset_after,
      kind: field.kind,
      offset: field.offset,
      length: field.length,
      old_disp: field.old_disp,
      new_disp: field.new_disp,
      target: field.target,
      old_hex: field.old_hex,
      new_hex: field.new_hex,
    });
  }
  return {
    ok: report.ok,
    command: report.command,
    reads_only: report.reads_only,
    uri: report.uri,
    at: report.at,
    old_length: report.old_length,
    new_length: report.new_length,
    delta: report.delta,
    relocated: relocated,
    replacement_hex: report.replacement_hex,
    proposed_hex: report.proposed_hex,
    code: report.code,
    message: report.message,
    offset: report.offset,
  };
}

/** A preview request from a `workspace/executeCommand` argument, or null. */
function readPreviewRequest(value: JsonValue | undefined): OffsetPreviewRequest | null {
  const uri = stringField(value, "uri");
  const at = integerField(value, "at");
  const oldLength = integerField(value, "old_length");
  if (uri === null || at === null || oldLength === null || at < 0 || oldLength < 0) {
    return null;
  }
  const delta = integerField(value, "delta");
  const newHex = stringField(value, "new_hex");
  if (delta === null && newHex === null) {
    return null;
  }
  const request: OffsetPreviewRequest = { uri, at, old_length: oldLength };
  if (delta !== null) {
    request.delta = delta;
  }
  if (newHex !== null) {
    request.new_hex = newHex;
  }
  return request;
}

/** An object and not an array or null. */
function isObject(value: JsonValue | undefined): value is JsonObject {
  return typeof value === "object" && value !== null && Array.isArray(value) === false;
}

function field(value: JsonValue | undefined, key: string): JsonValue | undefined {
  if (isObject(value) === false) {
    return undefined;
  }
  return value[key];
}

function stringField(value: JsonValue | undefined, key: string): string | null {
  const found = field(value, key);
  return typeof found === "string" ? found : null;
}

function integerField(value: JsonValue | undefined, key: string): number | null {
  const found = field(value, key);
  return typeof found === "number" && Number.isInteger(found) ? found : null;
}

/** A position this server can use, or null when the message does not carry one. */
function readPosition(value: JsonValue | undefined): Position | null {
  const line = integerField(value, "line");
  const character = integerField(value, "character");
  if (line === null || character === null || line < 0 || character < 0) {
    return null;
  }
  return { line, character };
}

/** A range this server can use, or null when the message does not carry one. */
function readRange(value: JsonValue | undefined): Range | null {
  const start = readPosition(field(value, "start"));
  const end = readPosition(field(value, "end"));
  if (start === null || end === null) {
    return null;
  }
  return { start, end };
}

function readUri(params: JsonValue | undefined): string | null {
  return stringField(field(params, "textDocument"), "uri");
}

/** Returns the cached byte map for an open document, parsing once if not yet populated. */
function documentMap(document: Document): ByteSourceMap | null {
  if (document.map !== undefined) {
    return document.map;
  }
  const map = byteMapFor(document.text, document.uri);
  document.map = map;
  return map;
}

/** Sends the diagnostics for one open document, if the document is open. */
function publishFor(state: ServerState, uri: string, write: Writer, saved = false): void {
  const document = state.documents.get(uri);
  if (document === undefined) {
    write(JSON.stringify(notification("textDocument/publishDiagnostics", {
      uri,
      version: null,
      diagnostics: [],
    })));
    return;
  }
  const docWasmTarget = wasmTargetForDocument(document.text, state.wasmTarget ?? null);
  const docArch = archForDocument(document.text, serverArch(state));
  let docMap: ByteSourceMap | null;
  let allDiags: Diagnostic[];
  if (docWasmTarget !== null) {
    const framed = parseHexWithMap(document.text, uri);
    docMap = framed.ok ? framed.map : null;
    document.map = docMap;
    allDiags = wasmDiagnosticsFromMap(document.text, docMap, framed.ok ? null : framed.error, docWasmTarget);
  } else {
    const analysis = analyze(document.text, uri, docArch);
    docMap = analysis.map;
    document.map = docMap;
    allDiags = diagnosticsFromAnalysis(document.text, analysis, docArch);
  }
  if (state.proofHook !== undefined) {
    const proofDiags = saved
      ? state.proofHook.onDidSave(uri, document.text, docMap, docArch, docWasmTarget)
      : state.proofHook.diagnosticsForDocument(uri, document.text, docMap, docArch, docWasmTarget);
    for (let i = 0; i < proofDiags.length; i++) {
      allDiags.push(proofDiags[i] as Diagnostic);
    }
  }
  const diagnostics = allDiags.map(diagnosticJson);
  write(JSON.stringify(notification("textDocument/publishDiagnostics", {
    uri,
    version: document.version,
    diagnostics,
  })));
}

function initializeResult(version: string, hasProofHook = false): JsonObject {
  if (hasProofHook) {
    return {
      capabilities: {
        textDocumentSync: {
          openClose: true,
          change: 2,
          save: { includeText: true },
        },
        hoverProvider: true,
        definitionProvider: true,
        referencesProvider: true,
        codeActionProvider: true,
        documentFormattingProvider: true,
        documentSymbolProvider: true,
        completionProvider: { triggerCharacters: [";", ":", " "] },
        executeCommandProvider: { commands: [PREVIEW_COMMAND, PROVE_RANGE_COMMAND] },
      },
      serverInfo: { name: SERVER_NAME, version },
    };
  }
  return {
    capabilities: {
      textDocumentSync: 2,
      hoverProvider: true,
      definitionProvider: true,
      referencesProvider: true,
      codeActionProvider: true,
      documentFormattingProvider: true,
      documentSymbolProvider: true,
      completionProvider: { triggerCharacters: [";", ":", " "] },
      executeCommandProvider: { commands: [PREVIEW_COMMAND] },
    },
    serverInfo: { name: SERVER_NAME, version },
  };
}

/** One message, answered through `write`. Returns the exit code the server should use. */
export function handleMessage(
  state: ServerState,
  message: JsonObject,
  version: string,
  write: Writer,
): number | null {
  const hasId = Object.prototype.hasOwnProperty.call(message, "id");
  const rawId = message["id"];
  const id: JsonRpcId = typeof rawId === "number" || typeof rawId === "string" ? rawId : null;

  const fail = (code: number, text: string): number | null => {
    if (hasId) {
      write(JSON.stringify(errorResponse(id, code, text)));
    }
    return null;
  };

  if (message["jsonrpc"] !== "2.0") {
    return fail(INVALID_REQUEST, "a JSON-RPC 2.0 message needs jsonrpc: \"2.0\"");
  }
  const method = message["method"];
  if (typeof method !== "string") {
    return fail(INVALID_REQUEST, "a JSON-RPC message names no method");
  }
  const params = message["params"];

  if (hasId) {
    if (method === "initialize") {
      const initOpts = field(params, "initializationOptions");
      const targetName = stringField(initOpts, "target");
      if (targetName !== null) {
        const resolvedWasm = resolveLspWasmTarget(targetName);
        if (resolvedWasm !== null) {
          state.wasmTarget = resolvedWasm;
          state.arch = DEFAULT_ARCH;
        } else {
          const resolved = archById(targetName);
          if (resolved === null) {
            return fail(INVALID_PARAMS, "unknown target: " + targetName);
          }
          state.arch = resolved;
          state.wasmTarget = null;
        }
      }
      write(JSON.stringify(resultResponse(id, initializeResult(version, state.proofHook !== undefined))));
      return null;
    }
    if (method === "shutdown") {
      state.shutdownRequested = true;
      write(JSON.stringify(resultResponse(id, null)));
      return null;
    }
    if (method === "textDocument/hover") {
      const uri = readUri(params);
      const position = readPosition(field(params, "position"));
      if (uri === null || position === null) {
        return fail(INVALID_PARAMS, "hover needs a textDocument uri and a position");
      }
      const document = state.documents.get(uri);
      let hover: Hover | null = null;
      if (document !== undefined) {
        const docWasmTarget = wasmTargetForDocument(document.text, state.wasmTarget ?? null);
        const docArch = archForDocument(document.text, serverArch(state));
        const map = documentMap(document);
        hover = docWasmTarget !== null ? wasmHoverAtMap(map, position, docWasmTarget) : hoverAtMap(map, position, docArch);
        if (state.proofHook !== undefined) {
          const proofSummary = state.proofHook.hoverSummaryForPosition(uri, document.text, map, position, docArch, docWasmTarget);
          if (proofSummary !== null && proofSummary.length > 0) {
            if (hover !== null) {
              hover = {
                contents: { kind: "markdown", value: hover.contents.value + "\n\n---\n\n" + proofSummary },
                range: hover.range,
              };
            } else {
              hover = {
                contents: { kind: "markdown", value: proofSummary },
                range: { start: { line: position.line, character: 0 }, end: { line: position.line, character: 1 } },
              };
            }
          }
        }
      }
      write(JSON.stringify(resultResponse(id, hover === null ? null : hoverJson(hover))));
      return null;
    }
    if (method === "textDocument/definition") {
      const uri = readUri(params);
      const position = readPosition(field(params, "position"));
      if (uri === null || position === null) {
        return fail(INVALID_PARAMS, "definition needs a textDocument uri and a position");
      }
      const document = state.documents.get(uri);
      const location = document === undefined
        ? null
        : definitionAtMap(documentMap(document), uri, position);
      write(JSON.stringify(resultResponse(id, location === null ? null : locationJson(location))));
      return null;
    }
    if (method === "textDocument/references") {
      const uri = readUri(params);
      const position = readPosition(field(params, "position"));
      if (uri === null || position === null) {
        return fail(INVALID_PARAMS, "references needs a textDocument uri and a position");
      }
      const document = state.documents.get(uri);
      const include = field(params, "context");
      const declared = field(include, "includeDeclaration");
      const includeDeclaration = typeof declared === "boolean" ? declared : true;
      const locations = document === undefined
        ? []
        : referencesAtMap(documentMap(document), uri, position, includeDeclaration).map(locationJson);
      write(JSON.stringify(resultResponse(id, locations)));
      return null;
    }
    if (method === "textDocument/codeAction") {
      const uri = readUri(params);
      const range = readRange(field(params, "range"));
      if (uri === null || range === null) {
        return fail(INVALID_PARAMS, "codeAction needs a textDocument uri and a range");
      }
      const document = state.documents.get(uri);
      const actions: JsonValue[] = [];
      if (document !== undefined) {
        const map = documentMap(document);
        const docWasmTarget = wasmTargetForDocument(document.text, state.wasmTarget ?? null);
        if (docWasmTarget === null) {
          const docArch = archForDocument(document.text, serverArch(state));
          for (const action of codeActionsAtMap(map, uri, range, docArch)) {
            actions.push(codeActionJson(action));
          }
        }
        const fixSizes = fixWasmSizesCodeAction(uri, document.text, map);
        if (fixSizes !== null) {
          actions.push(quickFixActionJson(fixSizes));
        }
      }
      write(JSON.stringify(resultResponse(id, actions)));
      return null;
    }
    if (method === "textDocument/formatting") {
      const uri = readUri(params);
      if (uri === null) {
        return fail(INVALID_PARAMS, "formatting needs a textDocument uri");
      }
      const document = state.documents.get(uri);
      const edits: JsonValue[] = [];
      if (document !== undefined) {
        const docArch = archForDocument(document.text, serverArch(state));
        for (const edit of formatDocumentEdits(document.text, documentMap(document), docArch)) {
          edits.push(textEditJson(edit));
        }
      }
      write(JSON.stringify(resultResponse(id, edits)));
      return null;
    }
    if (method === "textDocument/documentSymbol") {
      const uri = readUri(params);
      if (uri === null) {
        return fail(INVALID_PARAMS, "documentSymbol needs a textDocument uri");
      }
      const document = state.documents.get(uri);
      const symbols: JsonValue[] = [];
      if (document !== undefined) {
        for (const sym of documentSymbolsForMap(document.text, documentMap(document))) {
          symbols.push(documentSymbolJson(sym));
        }
      }
      write(JSON.stringify(resultResponse(id, symbols)));
      return null;
    }
    if (method === "textDocument/completion") {
      const uri = readUri(params);
      const position = readPosition(field(params, "position"));
      if (uri === null || position === null) {
        return fail(INVALID_PARAMS, "completion needs a textDocument uri and a position");
      }
      const document = state.documents.get(uri);
      const items: JsonValue[] = [];
      if (document !== undefined) {
        const docArch = archForDocument(document.text, serverArch(state));
        for (const item of completionsAtPosition(document.text, documentMap(document), position, docArch)) {
          items.push(completionItemJson(item));
        }
      }
      write(JSON.stringify(resultResponse(id, items)));
      return null;
    }
    if (method === "workspace/executeCommand") {
      const command = stringField(params, "command");
      if (command === PROVE_RANGE_COMMAND && state.proofHook !== undefined) {
        const list = field(params, "arguments");
        const first = Array.isArray(list) && list.length > 0 ? (list[0] as JsonValue) : undefined;
        const reqUri = stringField(first, "uri");
        if (reqUri === null || reqUri.length === 0) {
          return fail(INVALID_PARAMS, "proveRange takes {uri, line?}");
        }
        const line = integerField(first, "line");
        const document = state.documents.get(reqUri);
        const docText = document !== undefined ? document.text : null;
        const docWasmTarget = document !== undefined ? wasmTargetForDocument(document.text, state.wasmTarget ?? null) : (state.wasmTarget ?? null);
        const docArch = document !== undefined ? archForDocument(document.text, serverArch(state)) : serverArch(state);
        const payload = state.proofHook.proveRange(reqUri, docText, line, docArch, docWasmTarget);
        write(JSON.stringify(resultResponse(id, payload)));
        return null;
      }
      if (command !== PREVIEW_COMMAND) {
        return fail(INVALID_PARAMS, "unknown command: " + (command === null ? "(none)" : command));
      }
      const list = field(params, "arguments");
      const first = Array.isArray(list) && list.length > 0 ? (list[0] as JsonValue) : undefined;
      const request = readPreviewRequest(first);
      if (request === null) {
        return fail(INVALID_PARAMS, "offsetPreview takes {uri, at, old_length} and a delta or new_hex");
      }
      const document = state.documents.get(request.uri);
      const answer = document === undefined
        ? offsetPreviewAt(null, request, serverArch(state))
        : offsetPreviewAtMap(
            documentMap(document),
            request,
            archForDocument(document.text, serverArch(state)),
          );
      write(JSON.stringify(resultResponse(id, previewJson(answer))));
      write(JSON.stringify(notification("window/showMessage", {
        type: 3,
        message: answer.text.join("\n"),
      })));
      return null;
    }
    if (method === "textDocument/didOpen" || method === "textDocument/didChange" ||
      method === "textDocument/didSave" || method === "textDocument/didClose") {
      return fail(INVALID_REQUEST, method + " is a notification");
    }
    if (method === "exit" || method === "initialized") {
      return fail(INVALID_REQUEST, method + " is a notification");
    }
    return fail(METHOD_NOT_FOUND, "unknown method: " + method);
  }

  if (method === "exit") {
    return state.shutdownRequested ? 0 : 1;
  }
  if (method === "initialized") {
    return null;
  }
  if (method === "textDocument/didOpen") {
    const item = field(params, "textDocument");
    const uri = stringField(item, "uri");
    const text = stringField(item, "text");
    const version = integerField(item, "version");
    if (uri === null || text === null) {
      return null;
    }
    state.documents.set(uri, { uri, text, version: version === null ? 0 : version });
    publishFor(state, uri, write);
    return null;
  }
  if (method === "textDocument/didChange") {
    const uri = readUri(params);
    if (uri === null) {
      return null;
    }
    const current = state.documents.get(uri);
    if (current === undefined) {
      return null;
    }
    const version = integerField(field(params, "textDocument"), "version");
    const changes = field(params, "contentChanges");
    let text = current.text;
    if (Array.isArray(changes)) {
      for (const change of changes) {
        const replacement = stringField(change, "text");
        if (replacement === null) {
          continue;
        }
        const mode = field(change, "range") === undefined ? null : readRange(field(change, "range"));
        text = applyChange(text, mode, replacement);
      }
    }
    state.documents.set(uri, { uri, text, version: version === null ? current.version : version });
    publishFor(state, uri, write);
    return null;
  }
  if (method === "textDocument/didSave") {
    const uri = readUri(params);
    if (uri === null) {
      return null;
    }
    const current = state.documents.get(uri);
    const savedText = stringField(params, "text");
    if (current !== undefined) {
      if (savedText !== null && savedText !== current.text) {
        state.documents.set(uri, { uri, text: savedText, version: current.version });
      }
      publishFor(state, uri, write, true);
    } else if (savedText !== null) {
      state.documents.set(uri, { uri, text: savedText, version: 0 });
      publishFor(state, uri, write, true);
    }
    return null;
  }
  if (method === "textDocument/didClose") {
    const uri = readUri(params);
    if (uri === null) {
      return null;
    }
    state.documents.delete(uri);
    if (state.proofHook !== undefined) {
      state.proofHook.onDidClose(uri);
    }
    publishFor(state, uri, write);
    return null;
  }
  return null;
}

/** The message a body holds, or null when the body is not a JSON object. */
function parseBody(body: string): JsonObject | null {
  let parsed: JsonValue;
  try {
    parsed = JSON.parse(body) as JsonValue;
  } catch {
    return null;
  }
  return isObject(parsed) ? parsed : null;
}

/**
 * Serves the process's stdin and stdout until an `exit` notification or the end of input.
 * One process-wide server, started once by the `lsp` command.
 */
export function runLspServer(
  version: string,
  arch: ArchDescriptor = DEFAULT_ARCH,
  proofHook?: LspProofHook,
  wasmTarget: WasmTargetId | null = null,
): number {
  const state: ServerState = {
    documents: new Map<string, Document>(),
    shutdownRequested: false,
    arch,
    wasmTarget,
    ...(proofHook !== undefined ? { proofHook } : {}),
  };
  let buffer: Buffer = Buffer.alloc(0);

  const write: Writer = (payload: string) => {
    const encoded: Buffer = encodeFrame(payload);
    let written = 0;
    while (written < encoded.length) {
      written += writeSync(1, encoded, written, encoded.length - written);
    }
  };

  /* Read descriptor 0 directly instead of attaching process.stdin event listeners, which
   * pull scr_events.o into scriptc Windows builds where scr_warning_new is missing. */
  const chunk: Buffer = Buffer.allocUnsafe(65536);
  for (;;) {
    let n = 0;
    try {
      n = readSync(0, chunk, 0, chunk.length, null);
    } catch {
      return state.shutdownRequested ? 0 : 1;
    }
    if (n <= 0) {
      return state.shutdownRequested ? 0 : 1;
    }
    const piece: Buffer = Buffer.from(chunk.subarray(0, n));
    buffer = buffer.length === 0 ? piece : Buffer.concat([buffer, piece]);
    for (;;) {
      const frame = readFrame(buffer);
      if (frame.kind === "incomplete") {
        break;
      }
      buffer = frame.rest;
      if (frame.kind === "invalid") {
        write(JSON.stringify(errorResponse(null, PARSE_ERROR, frame.reason)));
        continue;
      }
      const message = parseBody(frame.body);
      if (message === null) {
        write(JSON.stringify(errorResponse(null, PARSE_ERROR, "the body is not a JSON object")));
        continue;
      }
      const code = handleMessage(state, message, version, write);
      if (code !== null) {
        return code;
      }
    }
  }
}
