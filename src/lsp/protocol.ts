/**
 * JSON-RPC 2.0 framing over stdio, as the Language Server Protocol writes it.
 *
 * A message is a header block and a body. The header names the body length:
 *
 *   Content-Length: 57\r\n
 *   \r\n
 *   {"jsonrpc":"2.0","id":1,"method":"initialize",...}
 *
 * `readFrame` takes whatever has been read so far and either reports that the frame is
 * incomplete, hands back one complete frame body with the bytes that follow it, or
 * refuses a header block that names no usable length. `encodeFrame` is the other
 * direction. Neither function parses JSON or knows a method name: `handlers.ts` reads
 * the body, and `server.ts` owns the stream.
 *
 * A frame that cannot be measured is refused without guessing. The bytes up to and
 * including the header terminator are dropped, the rest of the buffer is kept, and the
 * caller answers with a parse error, so one bad frame never desynchronises the stream.
 */

/** Every value a JSON-RPC message can hold. */
export type JsonValue = null | boolean | number | string | JsonValue[] | JsonObject;

/** A JSON object with JSON-RPC values. */
export type JsonObject = { [key: string]: JsonValue };

/** A request id: a number, a string, or null when the id could not be read. */
export type JsonRpcId = number | string | null;

export const PARSE_ERROR = -32700;
export const INVALID_REQUEST = -32600;
export const METHOD_NOT_FOUND = -32601;
export const INVALID_PARAMS = -32602;
export const INTERNAL_ERROR = -32603;

/** The header terminator LSP writes. A header block ending in bare `\n\n` is accepted. */
const CRLF_TERMINATOR = "\r\n\r\n";
const LF_TERMINATOR = "\n\n";

export type Frame =
  | { kind: "incomplete" }
  | { kind: "message"; body: string; rest: string }
  | { kind: "invalid"; reason: string; rest: string };

/** The length a header block names, or null when it names none this server can read. */
function readLength(header: string): { length: number } | { reason: string } {
  const lines = header.split(/\r?\n/);
  let found: number | null = null;
  for (const line of lines) {
    const colon = line.indexOf(":");
    if (colon <= 0) {
      continue;
    }
    const name = line.slice(0, colon).trim().toLowerCase();
    if (name !== "content-length") {
      continue;
    }
    const value = line.slice(colon + 1).trim();
    if (/^[0-9]+$/.test(value) === false) {
      return { reason: "Content-Length is not a non-negative integer: " + value };
    }
    const parsed = Number(value);
    if (Number.isSafeInteger(parsed) === false) {
      return { reason: "Content-Length is too large: " + value };
    }
    if (found !== null) {
      return { reason: "the header block names Content-Length twice" };
    }
    found = parsed;
  }
  if (found === null) {
    return { reason: "the header block names no Content-Length" };
  }
  return { length: found };
}

/**
 * One frame from the front of `buffer`. `rest` is what the caller keeps for the next
 * call: the bytes after a complete frame, or the bytes after a refused header block.
 */
export function readFrame(buffer: string): Frame {
  let terminator = buffer.indexOf(CRLF_TERMINATOR);
  let terminatorLength = CRLF_TERMINATOR.length;
  const bare = buffer.indexOf(LF_TERMINATOR);
  if (bare >= 0 && (terminator < 0 || bare < terminator)) {
    terminator = bare;
    terminatorLength = LF_TERMINATOR.length;
  }
  if (terminator < 0) {
    return { kind: "incomplete" };
  }

  const header = buffer.slice(0, terminator);
  const afterHeader = terminator + terminatorLength;
  const measured = readLength(header);
  if ("reason" in measured) {
    return { kind: "invalid", reason: measured.reason, rest: buffer.slice(afterHeader) };
  }

  const end = afterHeader + measured.length;
  if (buffer.length < end) {
    return { kind: "incomplete" };
  }
  return { kind: "message", body: buffer.slice(afterHeader, end), rest: buffer.slice(end) };
}

/** A frame holding one JSON-RPC payload, ready to write to the output stream. */
export function encodeFrame(payload: string): string {
  return "Content-Length: " + String(Buffer.byteLength(payload, "utf8")) + CRLF_TERMINATOR + payload;
}

/** The body of a result response. */
export function resultResponse(id: JsonRpcId, result: JsonValue): JsonObject {
  return { jsonrpc: "2.0", id, result };
}

/** The body of an error response. */
export function errorResponse(id: JsonRpcId, code: number, message: string): JsonObject {
  return { jsonrpc: "2.0", id, error: { code, message } };
}

/** The body of a notification the server sends on its own. */
export function notification(method: string, params: JsonValue): JsonObject {
  return { jsonrpc: "2.0", method, params };
}
