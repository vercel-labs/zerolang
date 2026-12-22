/**
 * JSON-RPC 2.0 and Model Context Protocol (MCP) wire framing, version checks,
 * and message envelopes for `zero mcp`.
 *
 * Follows `scriptc mcp`'s stdio protocol: newline-delimited JSON-RPC 2.0 objects,
 * bounded incoming line buffering (`MAX_MESSAGE_CHARS`), protocol version
 * negotiation across modern and legacy MCP versions, and `serverInfo` metadata.
 */

/** Every value a JSON-RPC message can hold. */
export type JsonValue = null | boolean | number | string | JsonValue[] | JsonObject;

/** A JSON object holding JSON-RPC values. */
export type JsonObject = { [key: string]: JsonValue };

/** A valid JSON-RPC request identifier. */
export type RequestId = number | string;

/** A JSON-RPC response identifier, or null when the request id could not be read. */
export type JsonRpcId = RequestId | null;

/** Server name and version carried in `initialize` and response `_meta`. */
export type ServerInfo = {
  readonly name: string;
  readonly version: string;
};

export const MODERN_VERSION = "2026-07-28";
export const LEGACY_VERSIONS: readonly string[] = [
  "2025-11-25",
  "2025-06-18",
  "2025-03-26",
  "2024-11-05",
];
export const SUPPORTED_VERSIONS: readonly string[] = [
  MODERN_VERSION,
  "2025-11-25",
  "2025-06-18",
  "2025-03-26",
  "2024-11-05",
];

export const PROTOCOL_VERSION_META = "io.modelcontextprotocol/protocolVersion";
export const SERVER_INFO_META = "io.modelcontextprotocol/serverInfo";
export const TOOLS_TTL_MS = 86_400_000;
export const MAX_MESSAGE_CHARS = 4 * 1024 * 1024;

export const PARSE_ERROR = -32700;
export const INVALID_REQUEST = -32600;
export const METHOD_NOT_FOUND = -32601;
export const INVALID_PARAMS = -32602;
export const INTERNAL_ERROR = -32603;
export const UNSUPPORTED_PROTOCOL_VERSION = -32022;

/** A protocol-level JSON-RPC error. */
export class RpcError extends Error {
  readonly code: number;
  readonly data: JsonValue | undefined;

  constructor(code: number, message: string, data?: JsonValue) {
    super(message);
    this.name = "RpcError";
    this.code = code;
    this.data = data;
  }
}

/** Returns `value` as a plain JSON object, or null for primitives, null, undefined, and arrays. */
export function asObject(value: JsonValue | undefined): JsonObject | null {
  if (typeof value === "object" && value !== null && Array.isArray(value) === false) {
    return value as JsonObject;
  }
  return null;
}

/** True when `value` is a JSON-RPC request id (string or number, never null). */
export function isValidRequestId(value: JsonValue | undefined): value is RequestId {
  return typeof value === "string" || typeof value === "number";
}

/** Negotiates the `initialize` protocol version against `LEGACY_VERSIONS`. */
export function negotiateLegacyVersion(requested: JsonValue | undefined): string {
  if (typeof requested === "string") {
    for (let i = 0; i < LEGACY_VERSIONS.length; i += 1) {
      if (LEGACY_VERSIONS[i] === requested) {
        return requested;
      }
    }
  }
  return LEGACY_VERSIONS[0] as string;
}

/**
 * Checks `_meta["io.modelcontextprotocol/protocolVersion"]` on non-`initialize` requests.
 * Throws `RpcError(-32022)` when a client asks for a modern version other than `MODERN_VERSION`.
 */
export function checkProtocolVersion(method: string, params: JsonObject): void {
  if (method === "initialize") {
    return;
  }
  const meta = asObject(params["_meta"]);
  if (meta === null) {
    return;
  }
  const requested = meta[PROTOCOL_VERSION_META];
  if (requested === undefined) {
    return;
  }
  if (requested !== MODERN_VERSION) {
    const supported: JsonValue[] = [];
    for (let i = 0; i < SUPPORTED_VERSIONS.length; i += 1) {
      supported.push(SUPPORTED_VERSIONS[i] as string);
    }
    throw new RpcError(UNSUPPORTED_PROTOCOL_VERSION, "Unsupported protocol version", {
      supported,
      requested,
    });
  }
}

/** Wraps a request result with `resultType: "complete"` and `_meta.serverInfo`. */
export function resultEnvelope(
  id: RequestId,
  result: JsonObject,
  info: ServerInfo,
): JsonObject {
  const wrapped: JsonObject = {};
  const keys = Object.keys(result);
  for (let i = 0; i < keys.length; i += 1) {
    const key = keys[i] as string;
    const val = result[key];
    if (val !== undefined) {
      wrapped[key] = val;
    }
  }
  wrapped["resultType"] = "complete";
  const serverInfoObj: JsonObject = { name: info.name, version: info.version };
  const metaObj: JsonObject = {};
  metaObj[SERVER_INFO_META] = serverInfoObj;
  wrapped["_meta"] = metaObj;
  return {
    jsonrpc: "2.0",
    id,
    result: wrapped,
  };
}

/** Wraps a protocol-level `RpcError` into a JSON-RPC 2.0 error response. */
export function errorEnvelope(id: JsonRpcId, error: RpcError): JsonObject {
  const body: JsonObject = {
    code: error.code,
    message: error.message,
  };
  if (error.data !== undefined) {
    body["data"] = error.data;
  }
  return {
    jsonrpc: "2.0",
    id,
    error: body,
  };
}

/** Error envelope for malformed JSON on stdin. */
export function parseErrorEnvelope(detail: string): JsonObject {
  return errorEnvelope(null, new RpcError(PARSE_ERROR, "Parse error: " + detail));
}

/** Error envelope for an incoming line exceeding `maxChars`. */
export function oversizedErrorEnvelope(maxChars: number = MAX_MESSAGE_CHARS): JsonObject {
  return errorEnvelope(
    null,
    new RpcError(
      INVALID_REQUEST,
      "Invalid Request: message exceeds " + String(maxChars) + " characters",
    ),
  );
}

/**
 * Splits newline-delimited JSON-RPC messages while refusing any message longer than
 * `maxChars` without buffering the rest of that oversized line.
 */
export class MessageReader {
  private buffer = "";
  private discarding = false;
  private readonly onMessage: (line: string) => void;
  private readonly onOversized: () => void;
  private readonly maxChars: number;

  constructor(
    onMessage: (line: string) => void,
    onOversized: () => void,
    maxChars: number = MAX_MESSAGE_CHARS,
  ) {
    this.onMessage = onMessage;
    this.onOversized = onOversized;
    this.maxChars = maxChars;
  }

  push(chunk: string): void {
    let rest = chunk;
    for (;;) {
      const newline = rest.indexOf("\n");
      if (newline === -1) {
        break;
      }
      this.finish(rest.slice(0, newline));
      rest = rest.slice(newline + 1);
    }
    this.take(rest);
  }

  end(): void {
    this.finish("");
  }

  private take(text: string): void {
    if (this.discarding) {
      return;
    }
    if (this.buffer.length + text.length > this.maxChars) {
      this.buffer = "";
      this.discarding = true;
      this.onOversized();
      return;
    }
    this.buffer = this.buffer + text;
  }

  private finish(text: string): void {
    const wasDiscarding = this.discarding;
    this.take(text);
    const line = this.buffer;
    this.buffer = "";
    if (wasDiscarding || this.discarding) {
      this.discarding = false;
      return;
    }
    if (line.trim() !== "") {
      this.onMessage(line);
    }
  }
}
