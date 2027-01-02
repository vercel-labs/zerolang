/**
 * Statically typed RFC 8259 JSON parser producing a closed `JsonValue` discriminated union.
 *
 * Parsing directly into a closed union avoids `unknown`/`any` values so the schema
 * validators compile 100% statically under `scriptc --strict`, and also fails closed on
 * duplicate object keys and excessive nesting depth.
 */

export type JsonValue =
  | { kind: "null" }
  | { kind: "bool"; value: boolean }
  | { kind: "num"; value: number }
  | { kind: "str"; value: string }
  | { kind: "arr"; items: JsonValue[] }
  | { kind: "obj"; keys: string[]; values: JsonValue[] };

export type JsonObject = { kind: "obj"; keys: string[]; values: JsonValue[] };

export type JsonParseResult =
  | { ok: true; value: JsonValue }
  | { ok: false; message: string; offset: number };

const MAX_JSON_DEPTH = 32;
/** The most keys one object may hold. Past this the refusal is cheaper than the parse. */
const MAX_OBJECT_KEYS = 4096;
/** The largest JSON text the evaluator parses, in characters. */
export const MAX_JSON_CHARS = 1_048_576;

type Cursor = { text: string; pos: number };

function skipWs(cur: Cursor): void {
  while (cur.pos < cur.text.length) {
    const c = cur.text.charCodeAt(cur.pos);
    if (c === 0x20 || c === 0x09 || c === 0x0a || c === 0x0d) {
      cur.pos += 1;
    } else {
      break;
    }
  }
}

function parseHex4(cur: Cursor): number {
  if (cur.pos + 4 > cur.text.length) {
    return -1;
  }
  let value = 0;
  for (let i = 0; i < 4; i++) {
    const c = cur.text.charCodeAt(cur.pos + i);
    let digit = -1;
    if (c >= 0x30 && c <= 0x39) digit = c - 0x30;
    else if (c >= 0x41 && c <= 0x46) digit = c - 0x41 + 10;
    else if (c >= 0x61 && c <= 0x66) digit = c - 0x61 + 10;
    if (digit < 0) {
      return -1;
    }
    value = value * 16 + digit;
  }
  cur.pos += 4;
  return value;
}

function parseString(cur: Cursor): { ok: true; value: string } | { ok: false; message: string; offset: number } {
  const start = cur.pos;
  if (cur.pos >= cur.text.length || cur.text.charCodeAt(cur.pos) !== 0x22) {
    return { ok: false, message: "expected '\"'", offset: cur.pos };
  }
  cur.pos += 1;
  let out = "";
  let chunkStart = cur.pos;
  while (cur.pos < cur.text.length) {
    const c = cur.text.charCodeAt(cur.pos);
    if (c === 0x22) {
      if (cur.pos > chunkStart) {
        out += cur.text.slice(chunkStart, cur.pos);
      }
      cur.pos += 1;
      return { ok: true, value: out };
    }
    if (c < 0x20) {
      return { ok: false, message: "unescaped control character in string", offset: cur.pos };
    }
    if (c === 0x5c) {
      if (cur.pos > chunkStart) {
        out += cur.text.slice(chunkStart, cur.pos);
      }
      cur.pos += 1;
      if (cur.pos >= cur.text.length) {
        return { ok: false, message: "unterminated escape sequence", offset: cur.pos };
      }
      const esc = cur.text.charCodeAt(cur.pos);
      cur.pos += 1;
      if (esc === 0x22) out += "\"";
      else if (esc === 0x5c) out += "\\";
      else if (esc === 0x2f) out += "/";
      else if (esc === 0x62) out += "\b";
      else if (esc === 0x66) out += "\f";
      else if (esc === 0x6e) out += "\n";
      else if (esc === 0x72) out += "\r";
      else if (esc === 0x74) out += "\t";
      else if (esc === 0x75) {
        const code = parseHex4(cur);
        if (code < 0) {
          return { ok: false, message: "invalid \\uXXXX escape", offset: cur.pos };
        }
        out += String.fromCharCode(code);
      } else {
        return { ok: false, message: "invalid string escape", offset: cur.pos - 1 };
      }
      chunkStart = cur.pos;
      continue;
    }
    cur.pos += 1;
  }
  return { ok: false, message: "unterminated string", offset: start };
}

function isDigit(c: number): boolean {
  return c >= 0x30 && c <= 0x39;
}

function parseNumber(cur: Cursor): JsonParseResult {
  const start = cur.pos;
  if (cur.pos < cur.text.length && cur.text.charCodeAt(cur.pos) === 0x2d) {
    cur.pos += 1;
  }
  if (cur.pos >= cur.text.length || !isDigit(cur.text.charCodeAt(cur.pos))) {
    return { ok: false, message: "invalid number", offset: start };
  }
  if (cur.text.charCodeAt(cur.pos) === 0x30) {
    cur.pos += 1;
  } else {
    while (cur.pos < cur.text.length && isDigit(cur.text.charCodeAt(cur.pos))) {
      cur.pos += 1;
    }
  }
  if (cur.pos < cur.text.length && cur.text.charCodeAt(cur.pos) === 0x2e) {
    cur.pos += 1;
    if (cur.pos >= cur.text.length || !isDigit(cur.text.charCodeAt(cur.pos))) {
      return { ok: false, message: "invalid fractional number", offset: cur.pos };
    }
    while (cur.pos < cur.text.length && isDigit(cur.text.charCodeAt(cur.pos))) {
      cur.pos += 1;
    }
  }
  if (cur.pos < cur.text.length) {
    const e = cur.text.charCodeAt(cur.pos);
    if (e === 0x65 || e === 0x45) {
      cur.pos += 1;
      if (cur.pos < cur.text.length) {
        const sign = cur.text.charCodeAt(cur.pos);
        if (sign === 0x2b || sign === 0x2d) {
          cur.pos += 1;
        }
      }
      if (cur.pos >= cur.text.length || !isDigit(cur.text.charCodeAt(cur.pos))) {
        return { ok: false, message: "invalid exponent", offset: cur.pos };
      }
      while (cur.pos < cur.text.length && isDigit(cur.text.charCodeAt(cur.pos))) {
        cur.pos += 1;
      }
    }
  }
  const raw = cur.text.slice(start, cur.pos);
  const value = Number(raw);
  if (!Number.isFinite(value)) {
    return { ok: false, message: "number out of range", offset: start };
  }
  return { ok: true, value: { kind: "num", value } };
}

function parseValue(cur: Cursor, depth: number, maxDepth: number): JsonParseResult {
  if (depth > maxDepth) {
    return { ok: false, message: "JSON nesting depth exceeded", offset: cur.pos };
  }
  skipWs(cur);
  if (cur.pos >= cur.text.length) {
    return { ok: false, message: "unexpected end of JSON input", offset: cur.pos };
  }
  const c = cur.text.charCodeAt(cur.pos);

  if (c === 0x22) {
    const s = parseString(cur);
    if (s.ok === false) return s;
    return { ok: true, value: { kind: "str", value: s.value } };
  }
  if (c === 0x2d || isDigit(c)) {
    return parseNumber(cur);
  }
  if (c === 0x74 && cur.text.slice(cur.pos, cur.pos + 4) === "true") {
    cur.pos += 4;
    return { ok: true, value: { kind: "bool", value: true } };
  }
  if (c === 0x66 && cur.text.slice(cur.pos, cur.pos + 5) === "false") {
    cur.pos += 5;
    return { ok: true, value: { kind: "bool", value: false } };
  }
  if (c === 0x6e && cur.text.slice(cur.pos, cur.pos + 4) === "null") {
    cur.pos += 4;
    return { ok: true, value: { kind: "null" } };
  }
  if (c === 0x5b) {
    cur.pos += 1;
    const items: JsonValue[] = [];
    skipWs(cur);
    if (cur.pos < cur.text.length && cur.text.charCodeAt(cur.pos) === 0x5d) {
      cur.pos += 1;
      return { ok: true, value: { kind: "arr", items } };
    }
    while (true) {
      const elem = parseValue(cur, depth + 1, maxDepth);
      if (elem.ok === false) return elem;
      items.push(elem.value);
      skipWs(cur);
      if (cur.pos >= cur.text.length) {
        return { ok: false, message: "unterminated array", offset: cur.pos };
      }
      const sep = cur.text.charCodeAt(cur.pos);
      if (sep === 0x5d) {
        cur.pos += 1;
        return { ok: true, value: { kind: "arr", items } };
      }
      if (sep !== 0x2c) {
        return { ok: false, message: "expected ',' or ']' in array", offset: cur.pos };
      }
      cur.pos += 1;
    }
  }
  if (c === 0x7b) {
    cur.pos += 1;
    const keys: string[] = [];
    const values: JsonValue[] = [];
    /* One set per object, so the duplicate check costs one lookup per key: a manifest
     * with many unique keys must not pay for a scan of the keys already read. */
    const seen = new Set<string>();
    skipWs(cur);
    if (cur.pos < cur.text.length && cur.text.charCodeAt(cur.pos) === 0x7d) {
      cur.pos += 1;
      return { ok: true, value: { kind: "obj", keys, values } };
    }
    while (true) {
      skipWs(cur);
      const keyRes = parseString(cur);
      if (keyRes.ok === false) return keyRes;
      if (seen.size >= MAX_OBJECT_KEYS) {
        return { ok: false, message: `JSON object has more than ${String(MAX_OBJECT_KEYS)} keys`, offset: cur.pos };
      }
      if (seen.has(keyRes.value)) {
        return { ok: false, message: `duplicate JSON key "${keyRes.value}"`, offset: cur.pos };
      }
      seen.add(keyRes.value);
      skipWs(cur);
      if (cur.pos >= cur.text.length || cur.text.charCodeAt(cur.pos) !== 0x3a) {
        return { ok: false, message: "expected ':' after object key", offset: cur.pos };
      }
      cur.pos += 1;
      const valRes = parseValue(cur, depth + 1, maxDepth);
      if (valRes.ok === false) return valRes;
      keys.push(keyRes.value);
      values.push(valRes.value);
      skipWs(cur);
      if (cur.pos >= cur.text.length) {
        return { ok: false, message: "unterminated object", offset: cur.pos };
      }
      const sep = cur.text.charCodeAt(cur.pos);
      if (sep === 0x7d) {
        cur.pos += 1;
        return { ok: true, value: { kind: "obj", keys, values } };
      }
      if (sep !== 0x2c) {
        return { ok: false, message: "expected ',' or '}' in object", offset: cur.pos };
      }
      cur.pos += 1;
    }
  }
  return { ok: false, message: "unexpected token in JSON", offset: cur.pos };
}

export function parseJson(
  text: string,
  maxChars: number = MAX_JSON_CHARS,
  maxDepth: number = MAX_JSON_DEPTH,
): JsonParseResult {
  if (!Number.isSafeInteger(maxChars) || maxChars <= 0) {
    return { ok: false, message: `invalid JSON maxChars limit: ${String(maxChars)}`, offset: 0 };
  }
  if (!Number.isSafeInteger(maxDepth) || maxDepth <= 0) {
    return { ok: false, message: `invalid JSON maxDepth limit: ${String(maxDepth)}`, offset: 0 };
  }
  if (text.length > maxChars) {
    return { ok: false, message: `JSON input exceeds ${String(maxChars)} characters`, offset: 0 };
  }
  const cur: Cursor = { text, pos: 0 };
  const result = parseValue(cur, 0, maxDepth);
  if (result.ok === false) {
    return result;
  }
  skipWs(cur);
  if (cur.pos !== cur.text.length) {
    return { ok: false, message: "trailing characters after JSON value", offset: cur.pos };
  }
  return result;
}

export function objGet(obj: JsonObject, key: string): JsonValue | null {
  const idx = obj.keys.indexOf(key);
  if (idx < 0) {
    return null;
  }
  return obj.values[idx] as JsonValue;
}

export function asString(val: JsonValue | null): string | null {
  return val !== null && val.kind === "str" ? val.value : null;
}

export function asSafeInt(val: JsonValue | null): number | null {
  if (val === null || val.kind !== "num") {
    return null;
  }
  return Number.isInteger(val.value) && Number.isSafeInteger(val.value) ? val.value : null;
}

export function asBool(val: JsonValue | null): boolean | null {
  return val !== null && val.kind === "bool" ? val.value : null;
}

export function asObj(val: JsonValue | null): JsonObject | null {
  return val !== null && val.kind === "obj" ? val : null;
}

export function asArr(val: JsonValue | null): JsonValue[] | null {
  return val !== null && val.kind === "arr" ? val.items : null;
}

/** Deterministic RFC 8259 canonical JSON serialization with lexicographically sorted object keys. */
export function canonicalJsonValue(val: JsonValue): string {
  if (val.kind === "null") return "null";
  if (val.kind === "bool") return val.value ? "true" : "false";
  if (val.kind === "num") return String(val.value);
  if (val.kind === "str") return JSON.stringify(val.value);
  if (val.kind === "arr") {
    const parts: string[] = [];
    for (let i = 0; i < val.items.length; i++) {
      parts.push(canonicalJsonValue(val.items[i] as JsonValue));
    }
    return "[" + parts.join(",") + "]";
  }
  const order: number[] = [];
  for (let i = 0; i < val.keys.length; i++) order.push(i);
  order.sort((a, b) => {
    const ka = val.keys[a] as string;
    const kb = val.keys[b] as string;
    return ka < kb ? -1 : ka > kb ? 1 : 0;
  });
  const parts: string[] = [];
  for (let i = 0; i < order.length; i++) {
    const idx = order[i] as number;
    parts.push(JSON.stringify(val.keys[idx] as string) + ":" + canonicalJsonValue(val.values[idx] as JsonValue));
  }
  return "{" + parts.join(",") + "}";
}
