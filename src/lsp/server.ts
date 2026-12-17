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
import {
  diagnosticsFor,
  applyChange,
  definitionAt,
  hoverAt,
  referencesAt,
  type Diagnostic,
  type Document,
  type Hover,
  type Location,
  type Position,
  type Range,
} from "./handlers.ts";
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

export type ServerState = {
  documents: Map<string, Document>;
  shutdownRequested: boolean;
};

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

/** Sends the diagnostics for one open document, if the document is open. */
function publishFor(state: ServerState, uri: string, write: Writer): void {
  const document = state.documents.get(uri);
  if (document === undefined) {
    write(JSON.stringify(notification("textDocument/publishDiagnostics", {
      uri,
      version: null,
      diagnostics: [],
    })));
    return;
  }
  const diagnostics = diagnosticsFor(document.text, uri).map(diagnosticJson);
  write(JSON.stringify(notification("textDocument/publishDiagnostics", {
    uri,
    version: document.version,
    diagnostics,
  })));
}

function initializeResult(version: string): JsonObject {
  return {
    capabilities: {
      textDocumentSync: 2,
      hoverProvider: true,
      definitionProvider: true,
      referencesProvider: true,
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
      write(JSON.stringify(resultResponse(id, initializeResult(version))));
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
      const hover = document === undefined ? null : hoverAt(document.text, uri, position);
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
      const location = document === undefined ? null : definitionAt(document.text, uri, position);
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
        : referencesAt(document.text, uri, position, includeDeclaration).map(locationJson);
      write(JSON.stringify(resultResponse(id, locations)));
      return null;
    }
    if (method === "textDocument/didOpen" || method === "textDocument/didChange" ||
      method === "textDocument/didClose") {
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
  if (method === "textDocument/didClose") {
    const uri = readUri(params);
    if (uri === null) {
      return null;
    }
    state.documents.delete(uri);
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
export function runLspServer(version: string): number {
  const state: ServerState = { documents: new Map<string, Document>(), shutdownRequested: false };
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
