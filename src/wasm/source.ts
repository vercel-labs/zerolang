/**
 * The agreement between a hex source and the module bytes it names.
 *
 * Every wasm tool that reports a source line reads its map the same way: offset N of the
 * source is offset N of the module. A line is only evidence about a fault when the line
 * and the module hold the same byte at that offset. A source left over from an older
 * module holds a different instruction at the faulting offset, so the line it names is
 * the line of a byte the module does not have there.
 *
 * This module compares the two before a tool runs anything. It decodes nothing, builds
 * no table, and keeps no cache: the map is the one the caller read from the named file,
 * and every call compares it with the bytes in hand. A tool that maps an offset to a
 * line calls this first, so no mapping can be produced from a source that disagrees.
 *
 * A source may stop before the end of the module, the way a hand-authored source that
 * covers only the code does. It may not run past the end: a line there would name bytes
 * the module does not have. The first differing byte is refused with the offset, both
 * bytes, and the line that carries the source's byte.
 */
import { toHex } from "../verify/bytes.ts";
import { lineAtOffset, type ByteSourceMap } from "../verify/source-map.ts";

/** The two ways a source can disagree with the module it is read against. */
export type WasmSourceProblemCode = "source-image-mismatch" | "source-length-mismatch";

export type WasmSourceProblem = {
  code: WasmSourceProblemCode;
  /** A one-line reason naming the offset, both bytes, and the source line. */
  detail: string;
  /** The first differing offset, or -1 when the source is longer than the module. */
  offset: number;
  /** The 1-based source line that carries the differing byte, or 0 when it carries none. */
  line: number;
};

/**
 * Compares a source map's bytes with the module's. Returns the first disagreement, or
 * null when the source describes the module's bytes for the whole stretch it covers.
 */
export function checkWasmSourceImage(moduleBytes: Uint8Array, map: ByteSourceMap): WasmSourceProblem | null {
  const limit = map.bytes.length < moduleBytes.length ? map.bytes.length : moduleBytes.length;
  for (let i = 0; i < limit; i++) {
    const sourceByte = map.bytes[i] as number;
    const moduleByte = moduleBytes[i] as number;
    if (sourceByte === moduleByte) continue;
    const line = lineAtOffset(map, i);
    const lineText = line === null ? "" : " (line " + String(line.line) + ")";
    return {
      code: "source-image-mismatch",
      detail:
        "offset " + String(i) + ": the source holds " + toHex([sourceByte]) + ", the module holds " +
        toHex([moduleByte]) + lineText,
      offset: i,
      line: line === null ? 0 : line.line,
    };
  }
  if (map.bytes.length > moduleBytes.length) {
    return {
      code: "source-length-mismatch",
      detail:
        "the source holds " + String(map.bytes.length) + " bytes, and the module holds " +
        String(moduleBytes.length),
      offset: -1,
      line: 0,
    };
  }
  return null;
}
