/**
 * Byte helpers shared by the verifier. Hex is the only serialization here: nothing
 * in this file assembles or synthesizes instructions.
 */

export function toHexByte(value: number): string {
  const text = value.toString(16);
  return text.length === 1 ? "0" + text : text;
}

export function toHex(bytes: readonly number[]): string {
  const parts: string[] = [];
  for (const byte of bytes) {
    parts.push(toHexByte(byte));
  }
  return parts.join(" ");
}

export function sliceHex(bytes: readonly number[], from: number, to: number): string {
  const parts: string[] = [];
  for (let i = from; i < to && i < bytes.length; i++) {
    parts.push(toHexByte(bytes[i] as number));
  }
  return parts.join(" ");
}

/** Reads a little-endian signed value of `width` bytes at `offset`. */
export function readIntLE(bytes: readonly number[], offset: number, width: number): number {
  let value = 0;
  for (let i = width - 1; i >= 0; i--) {
    value = value * 256 + (bytes[offset + i] as number);
  }
  const limit = Math.pow(2, width * 8 - 1);
  if (value >= limit) {
    value -= 2 * limit;
  }
  return value;
}

/** Reads a little-endian unsigned value of `width` bytes at `offset`. */
export function readUIntLE(bytes: readonly number[], offset: number, width: number): number {
  let value = 0;
  for (let i = width - 1; i >= 0; i--) {
    value = value * 256 + (bytes[offset + i] as number);
  }
  return value;
}
