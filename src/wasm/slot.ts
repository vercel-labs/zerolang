/**
 * Fixed-size WebAssembly function slot layout and padded 5-byte unsigned LEB128 helpers.
 *
 * Every section byte length and function `body_size` in a zerolang `.wasm` container uses
 * a fixed 5-byte padded unsigned 32-bit LEB128 encoding (`ceil(32 / 7) = 5` bytes).
 * Standard WebAssembly 1.0 validators accept non-minimal LEB128 up to 5 bytes for `u32`
 * whenever the fifth byte has its upper four bits clear (`<= 0x0f`).
 *
 * Because each function's `body_size` equals its fixed slot capacity, editing a function
 * in place never changes the size header and never shifts offsets for following functions
 * or sections. Unused slack inside a slot holds `unreachable` (`0x00`) bytes before the
 * slot's closing `end` (`0x0b`) byte.
 */
import { toHex } from "../verify/bytes.ts";
import {
  WASM_END_BYTE,
  WASM_PADDED_U32_LEB_BYTES,
  WASM_TRAP_BYTE,
  type WasmSlotSpec,
} from "./types.ts";

export const MAX_U32 = 0xffffffff;

export type LebEncodeResult =
  | { ok: true; bytes: number[] }
  | { ok: false; code: string; message: string };

export type LebDecodeResult =
  | { ok: true; value: number; length: number }
  | { ok: false; code: string; message: string; offset: number };

export type SlotSlackProblem = {
  code: string;
  message: string;
  offset: number;
  bytesHex: string | null;
  violatedInvariant: string;
};

export type SlotValidationResult =
  | { ok: true }
  | { ok: false; code: string; message: string; offset: number; bytesHex: string | null; violatedInvariant: string };

/**
 * Encodes an unsigned 32-bit integer as an exact 5-byte padded LEB128 sequence.
 * Bytes 0..3 have bit 7 set (`0x80`), and byte 4 holds bits 28..31 (`0x00..0x0f`).
 */
export function encodePaddedU32Leb(value: number): LebEncodeResult {
  if (Number.isInteger(value) === false || value < 0 || value > MAX_U32) {
    return {
      ok: false,
      code: "leb128-range",
      message: `padded u32 LEB128 value must be an integer in 0..${String(MAX_U32)}, got ${String(value)}`,
    };
  }
  const u = value >>> 0;
  return {
    ok: true,
    bytes: [
      (u & 0x7f) | 0x80,
      ((u >>> 7) & 0x7f) | 0x80,
      ((u >>> 14) & 0x7f) | 0x80,
      ((u >>> 21) & 0x7f) | 0x80,
      (u >>> 28) & 0x0f,
    ],
  };
}

/**
 * Encodes an unsigned 32-bit integer as a minimal (1 to 5 byte) LEB128 sequence.
 */
export function encodeMinimalU32Leb(value: number): LebEncodeResult {
  if (Number.isInteger(value) === false || value < 0 || value > MAX_U32) {
    return {
      ok: false,
      code: "leb128-range",
      message: `u32 LEB128 value must be an integer in 0..${String(MAX_U32)}, got ${String(value)}`,
    };
  }
  const bytes: number[] = [];
  let u = value >>> 0;
  while (true) {
    const low = u & 0x7f;
    u = u >>> 7;
    if (u === 0) {
      bytes.push(low);
      break;
    }
    bytes.push(low | 0x80);
  }
  return { ok: true, bytes };
}

/**
 * Decodes an exact 5-byte padded unsigned 32-bit LEB128 size at `offset`.
 * Refuses truncated input, minimal/short LEB128 encodings (< 5 bytes), continuation bits
 * on byte 4, and out-of-range top bits (`byte4 > 0x0f`).
 */
export function decodePaddedU32Leb(bytes: readonly number[], offset: number): LebDecodeResult {
  if (Number.isInteger(offset) === false || offset < 0) {
    return { ok: false, code: "leb128-invalid", message: "negative LEB128 offset", offset: 0 };
  }
  if (offset + WASM_PADDED_U32_LEB_BYTES > bytes.length) {
    return {
      ok: false,
      code: "leb128-truncated",
      message: `expected ${String(WASM_PADDED_U32_LEB_BYTES)} padded u32 LEB128 bytes at offset ${String(offset)}`,
      offset,
    };
  }
  const b0 = bytes[offset] as number;
  const b1 = bytes[offset + 1] as number;
  const b2 = bytes[offset + 2] as number;
  const b3 = bytes[offset + 3] as number;
  const b4 = bytes[offset + 4] as number;

  if ((b0 & 0x80) === 0 || (b1 & 0x80) === 0 || (b2 & 0x80) === 0 || (b3 & 0x80) === 0) {
    return {
      ok: false,
      code: "leb128-unpadded",
      message: `size at offset ${String(offset)} must be a 5-byte padded u32 LEB128`,
      offset,
    };
  }
  if ((b4 & 0x80) !== 0 || b4 > 0x0f) {
    return {
      ok: false,
      code: "leb128-overflow",
      message: `5th byte of padded u32 LEB128 at offset ${String(offset + 4)} exceeds 0x0f`,
      offset: offset + 4,
    };
  }
  const low = (b0 & 0x7f) | ((b1 & 0x7f) << 7) | ((b2 & 0x7f) << 14) | ((b3 & 0x7f) << 21);
  const value = (low | (b4 << 28)) >>> 0;
  return { ok: true, value, length: WASM_PADDED_U32_LEB_BYTES };
}

/**
 * Decodes a standard WebAssembly unsigned 32-bit LEB128 integer (1 to 5 bytes).
 * Refuses truncated input, encodings longer than 5 bytes, and 5th bytes above `0x0f`.
 */
export function decodeU32Leb(bytes: readonly number[], offset: number): LebDecodeResult {
  if (Number.isInteger(offset) === false || offset < 0) {
    return { ok: false, code: "leb128-invalid", message: "negative LEB128 offset", offset: 0 };
  }
  let result = 0;
  for (let i = 0; i < WASM_PADDED_U32_LEB_BYTES; i++) {
    const pos = offset + i;
    if (pos >= bytes.length) {
      return {
        ok: false,
        code: "leb128-truncated",
        message: `unexpected end of input in u32 LEB128 at offset ${String(pos)}`,
        offset: pos,
      };
    }
    const byte = bytes[pos] as number;
    if (i === 4) {
      if ((byte & 0x80) !== 0 || byte > 0x0f) {
        return {
          ok: false,
          code: "leb128-overflow",
          message: `u32 LEB128 at offset ${String(offset)} overflows 32 bits`,
          offset: pos,
        };
      }
      result = (result | (byte << 28)) >>> 0;
      return { ok: true, value: result, length: 5 };
    }
    result = (result | ((byte & 0x7f) << (i * 7))) >>> 0;
    if ((byte & 0x80) === 0) {
      return { ok: true, value: result, length: i + 1 };
    }
  }
  return {
    ok: false,
    code: "leb128-overflow",
    message: `u32 LEB128 at offset ${String(offset)} exceeds 5 bytes`,
    offset,
  };
}

/**
 * Checks slack padding inside a wasm32 range or function slot.
 *
 * When `expectTrailingEnd` is false (standalone leaf range), every byte in
 * `[usedLength .. capacity)` must be `0x00` (`unreachable`).
 *
 * When `expectTrailingEnd` is true (`.wasm` Code section function slot), `capacity` must
 * be at least 2, byte `capacity - 1` must be `0x0b` (`end`), and every slack byte in
 * `[usedLength .. capacity - 1)` must be `0x00` (`unreachable`).
 */
export function wasmSlotSlackProblem(
  app: readonly number[],
  rangeId: string,
  fileOffset: number,
  usedLength: number,
  capacity: number,
  expectTrailingEnd: boolean,
): SlotSlackProblem | null {
  if (expectTrailingEnd && capacity < 2) {
    return {
      code: "slot-invalid",
      message: `wasm slot ${rangeId} needs capacity of at least 2 bytes, got ${String(capacity)}`,
      offset: 0,
      bytesHex: null,
      violatedInvariant: "slot layout",
    };
  }
  const end = fileOffset + capacity;
  const slackEnd = expectTrailingEnd ? end - 1 : end;
  for (let i = fileOffset + usedLength; i < slackEnd; i++) {
    if (i < app.length && (app[i] as number) === WASM_TRAP_BYTE) {
      continue;
    }
    const offset = i - fileOffset;
    const shown = i < app.length ? toHex([app[i] as number]) : "no byte";
    return {
      code: "outside-span-changed",
      message:
        `range ${rangeId} has ${shown} at offset ${String(offset)}, past its used length ` +
        `${String(usedLength)}, every slack byte must be 00 (unreachable)`,
      offset,
      bytesHex: i < app.length ? toHex([app[i] as number]) : null,
      violatedInvariant: "trap padding",
    };
  }
  if (expectTrailingEnd) {
    const endIndex = end - 1;
    if (endIndex >= app.length || (app[endIndex] as number) !== WASM_END_BYTE) {
      const offset = capacity - 1;
      const shown = endIndex < app.length ? toHex([app[endIndex] as number]) : "no byte";
      return {
        code: "slot-missing-end",
        message:
          `wasm slot ${rangeId} has ${shown} at final offset ${String(offset)}, ` +
          "every fixed function slot must close with 0b (end)",
        offset,
        bytesHex: endIndex < app.length ? toHex([app[endIndex] as number]) : null,
        violatedInvariant: "slot layout",
      };
    }
  }
  return null;
}

/**
 * Validates one fixed-size `.wasm` Code section function slot in place:
 *   1. `bodyOffset === sizeOffset + 5`,
 *   2. the 5 bytes at `sizeOffset` decode as a padded u32 LEB128 equal to `capacity`,
 *   3. `usedLength` is within `0..capacity`,
 *   4. all slack bytes before the final byte are `0x00` (`unreachable`), and
 *   5. the final byte of the slot is `0x0b` (`end`).
 */
export function validateWasmSlotHeader(image: readonly number[], slot: WasmSlotSpec): SlotValidationResult {
  if (slot.bodyOffset !== slot.sizeOffset + WASM_PADDED_U32_LEB_BYTES) {
    return {
      ok: false,
      code: "slot-invalid",
      message:
        `wasm slot func ${String(slot.funcIndex)} bodyOffset (${String(slot.bodyOffset)}) ` +
        `must equal sizeOffset + ${String(WASM_PADDED_U32_LEB_BYTES)}`,
      offset: slot.sizeOffset,
      bytesHex: null,
      violatedInvariant: "slot layout",
    };
  }
  if (
    Number.isInteger(slot.capacity) === false ||
    slot.capacity < 2 ||
    Number.isInteger(slot.usedLength) === false ||
    slot.usedLength < 0 ||
    slot.usedLength > slot.capacity
  ) {
    return {
      ok: false,
      code: "slot-invalid",
      message: `wasm slot func ${String(slot.funcIndex)} has invalid capacity or usedLength`,
      offset: slot.bodyOffset,
      bytesHex: null,
      violatedInvariant: "slot layout",
    };
  }
  const sizeDecoded = decodePaddedU32Leb(image, slot.sizeOffset);
  if (sizeDecoded.ok === false) {
    return {
      ok: false,
      code: sizeDecoded.code,
      message: sizeDecoded.message,
      offset: sizeDecoded.offset,
      bytesHex: sizeDecoded.offset < image.length ? toHex([image[sizeDecoded.offset] as number]) : null,
      violatedInvariant: "padded LEB128",
    };
  }
  if (sizeDecoded.value !== slot.capacity) {
    return {
      ok: false,
      code: "slot-size-mismatch",
      message:
        `wasm slot func ${String(slot.funcIndex)} header encodes ${String(sizeDecoded.value)} bytes, ` +
        `expected slot capacity ${String(slot.capacity)}`,
      offset: slot.sizeOffset,
      bytesHex: toHex(image.slice(slot.sizeOffset, slot.sizeOffset + WASM_PADDED_U32_LEB_BYTES)),
      violatedInvariant: "padded LEB128",
    };
  }
  if (slot.bodyOffset + slot.capacity > image.length) {
    return {
      ok: false,
      code: "slot-truncated",
      message:
        `wasm slot func ${String(slot.funcIndex)} ends at ${String(slot.bodyOffset + slot.capacity)}, ` +
        `past image length ${String(image.length)}`,
      offset: slot.bodyOffset,
      bytesHex: null,
      violatedInvariant: "slot layout",
    };
  }
  const slack = wasmSlotSlackProblem(
    image,
    `func_${String(slot.funcIndex)}`,
    slot.bodyOffset,
    slot.usedLength,
    slot.capacity,
    true,
  );
  if (slack !== null) {
    return {
      ok: false,
      code: slack.code,
      message: slack.message,
      offset: slot.bodyOffset + slack.offset,
      bytesHex: slack.bytesHex,
      violatedInvariant: slack.violatedInvariant,
    };
  }
  return { ok: true };
}
