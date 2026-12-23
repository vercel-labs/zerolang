/**
 * Target resolution, bounded file reading, ELF64 header boundary inspection,
 * and O(log N) source-map lookup helpers for `hex-index`.
 */
import { closeSync, constants, fstatSync, lstatSync, openSync, readSync } from "node:fs";

import { isWasm32Target, isWasm64Target, isWasmThreadsTarget } from "../../wasm/targets.ts";
import { parseHexWithMap, type ByteSourceMap, type SourceLine } from "../../verify/source-map.ts";
import type { HexIndexArchId } from "./types.ts";

/** 32 MiB cap for reading `.hex` source files (easily accommodates 0grep-size files). */
export const MAX_HEX_INDEX_FILE_BYTES: number = 32 * 1024 * 1024;

const O_NONBLOCK_FLAG: number = process.platform === "win32" ? 0 : constants.O_NONBLOCK;
const O_NOFOLLOW_FLAG: number = process.platform === "win32" ? 0 : constants.O_NOFOLLOW;
const REGULAR_READ_FLAGS: number = constants.O_RDONLY | O_NONBLOCK_FLAG | O_NOFOLLOW_FLAG;

export type BoundedReadResult =
  | { ok: true; text: string }
  | { ok: false; kind: "unreadable" | "too-large"; message: string };

/**
 * Reads a regular text file up to `maxBytes`, refusing symlinks and non-regular files.
 */
export function readHexFileBounded(
  path: string,
  maxBytes: number = MAX_HEX_INDEX_FILE_BYTES,
): BoundedReadResult {
  if (process.platform === "win32") {
    try {
      if (lstatSync(path).isSymbolicLink()) {
        return { ok: false, kind: "unreadable", message: `cannot read ${path}: symbolic link refused` };
      }
    } catch {
      return { ok: false, kind: "unreadable", message: `cannot read ${path}` };
    }
  }
  let fd = -1;
  try {
    fd = openSync(path, REGULAR_READ_FLAGS);
  } catch (error) {
    const msg = error instanceof Error ? error.message : String(error);
    let isSym = msg.indexOf("ELOOP") >= 0 || msg.toLowerCase().indexOf("symbolic link") >= 0;
    if (isSym === false) {
      try {
        isSym = lstatSync(path).isSymbolicLink();
      } catch {
        isSym = false;
      }
    }
    if (isSym) {
      return { ok: false, kind: "unreadable", message: `cannot read ${path}: symbolic link refused` };
    }
    return { ok: false, kind: "unreadable", message: `cannot read ${path}: ${msg}` };
  }
  try {
    const stat = fstatSync(fd);
    if (stat.isFile() === false) {
      return { ok: false, kind: "unreadable", message: `cannot read ${path}: not a regular file` };
    }
    if (stat.size > maxBytes) {
      return {
        ok: false,
        kind: "too-large",
        message: `${path} (${String(stat.size)} bytes) exceeds ${String(maxBytes)}-byte limit`,
      };
    }
    const limit = maxBytes + 1;
    const chunks: Buffer[] = [];
    let total = 0;
    while (total < limit) {
      const remaining = limit - total;
      const want = remaining < 65536 ? remaining : 65536;
      const chunk = Buffer.alloc(want);
      const n = readSync(fd, chunk, 0, want, null);
      if (n <= 0) break;
      chunks.push(n === want ? chunk : chunk.subarray(0, n));
      total += n;
    }
    if (total > maxBytes) {
      return {
        ok: false,
        kind: "too-large",
        message: `${path} exceeds ${String(maxBytes)}-byte limit`,
      };
    }
    return { ok: true, text: Buffer.concat(chunks, total).toString("utf8") };
  } catch {
    return { ok: false, kind: "unreadable", message: `cannot read ${path}` };
  } finally {
    closeSync(fd);
  }
}

export function resolveHexIndexTarget(targetArg: string | null): HexIndexArchId | null {
  if (targetArg === null) {
    return "linux-x86_64";
  }
  if (targetArg === "linux-x86_64" || targetArg === "x86-64" || targetArg === "x86_64") {
    return "linux-x86_64";
  }
  if (targetArg === "linux-aarch64" || targetArg === "arm64" || targetArg === "aarch64") {
    return "linux-aarch64";
  }
  if (targetArg === "wasm32-threads" || (isWasmThreadsTarget(targetArg) && isWasm32Target(targetArg))) {
    return "wasm32-threads";
  }
  if (targetArg === "wasm64-threads" || (isWasmThreadsTarget(targetArg) && isWasm64Target(targetArg))) {
    return "wasm64-threads";
  }
  if (targetArg === "wasm32" || isWasm32Target(targetArg)) {
    return "wasm32";
  }
  if (targetArg === "wasm64" || isWasm64Target(targetArg)) {
    return "wasm64";
  }
  return null;
}

export function parseNonNegativeOffset(text: string): number | null {
  if (/^0x[0-9a-fA-F]+$/.test(text)) {
    const val = parseInt(text.slice(2), 16);
    return Number.isSafeInteger(val) && val >= 0 ? val : null;
  }
  if (/^[0-9]+$/.test(text)) {
    const val = parseInt(text, 10);
    return Number.isSafeInteger(val) && val >= 0 ? val : null;
  }
  return null;
}

export function formatOffsetHex(offset: number): string {
  if (offset < 0) {
    return "-" + Math.abs(offset).toString(16).padStart(4, "0");
  }
  return offset.toString(16).padStart(4, "0");
}

export function resolveOrigin(map: ByteSourceMap, base: number | null): number {
  if (base !== null) {
    return base;
  }
  for (let i = 0; i < map.lines.length; i++) {
    const rec = map.lines[i] as SourceLine;
    if (rec.rulerOffset !== null) {
      return rec.rulerOffset - rec.startByte;
    }
  }
  return 0;
}

export type ElfHeaderInfo = {
  isElf64: boolean;
  machine: number;
  headerEndOffset: number;
  entryFileOffset: number | null;
};

function readU16LE(bytes: readonly number[], off: number): number {
  return (bytes[off] as number) | ((bytes[off + 1] as number) << 8);
}

function readU32LE(bytes: readonly number[], off: number): number {
  return (
    ((bytes[off] as number) |
      ((bytes[off + 1] as number) << 8) |
      ((bytes[off + 2] as number) << 16) |
      ((bytes[off + 3] as number) << 24)) >>>
    0
  );
}

function readU64LE(bytes: readonly number[], off: number): number {
  const lo = readU32LE(bytes, off);
  const hi = readU32LE(bytes, off + 4);
  return hi * 4294967296 + lo;
}

/**
 * Inspects an ELF64 little-endian header at byte 0 if present.
 * Never guesses when headers are truncated or out of bounds.
 */
export function inspectElf64Prefix(bytes: readonly number[]): ElfHeaderInfo | null {
  if (bytes.length < 64) {
    return null;
  }
  if (
    bytes[0] !== 0x7f ||
    bytes[1] !== 0x45 ||
    bytes[2] !== 0x4c ||
    bytes[3] !== 0x46 ||
    bytes[4] !== 2 ||
    bytes[5] !== 1
  ) {
    return null;
  }
  const machine = readU16LE(bytes, 18);
  const eEntry = readU64LE(bytes, 24);
  const ePhoff = readU64LE(bytes, 32);
  const eEhsize = readU16LE(bytes, 52);
  const ePhentsize = readU16LE(bytes, 54);
  const ePhnum = readU16LE(bytes, 56);

  let headerEnd = eEhsize >= 64 ? eEhsize : 64;
  if (ePhoff > 0 && ePhnum > 0 && ePhentsize >= 56) {
    const phTableEnd = ePhoff + ePhnum * ePhentsize;
    if (phTableEnd <= bytes.length && phTableEnd > headerEnd) {
      headerEnd = phTableEnd;
    }
  }

  let entryFileOffset: number | null = null;
  if (ePhoff > 0 && ePhnum > 0 && ePhentsize >= 56 && ePhoff + ePhnum * ePhentsize <= bytes.length) {
    for (let i = 0; i < ePhnum; i++) {
      const ph = ePhoff + i * ePhentsize;
      const pType = readU32LE(bytes, ph);
      const pFlags = readU32LE(bytes, ph + 4);
      const pOffset = readU64LE(bytes, ph + 8);
      const pVaddr = readU64LE(bytes, ph + 16);
      const pFilesz = readU64LE(bytes, ph + 32);
      if (pType === 1 && (pFlags & 1) !== 0) {
        if (eEntry >= pVaddr && eEntry < pVaddr + pFilesz) {
          const candidate = pOffset + (eEntry - pVaddr);
          if (candidate >= 0 && candidate < bytes.length) {
            entryFileOffset = candidate;
            break;
          }
        }
      }
    }
  }
  if (entryFileOffset === null && eEntry >= headerEnd && eEntry < bytes.length) {
    entryFileOffset = eEntry;
  }

  return {
    isElf64: true,
    machine,
    headerEndOffset: headerEnd,
    entryFileOffset,
  };
}

export type CodeSpanSlice = {
  startByte: number;
  endByte: number;
};

/**
 * Extracts consecutive `"code"` spans from a `ByteSourceMap`.
 * If the source starts with an ELF64 header not wrapped in `; data:`, the ELF64 header and
 * program-header table prefix `[0, headerEnd)` are excluded from code decoding.
 */
export function extractCodeSpans(
  map: ByteSourceMap,
  elfPrefix: ElfHeaderInfo | null,
): CodeSpanSlice[] {
  let skipUntil = 0;
  if (elfPrefix !== null && map.lines.length > 0) {
    const first = map.lines[0] as SourceLine;
    if (first.startByte === 0 && first.spanKind === "code") {
      skipUntil = elfPrefix.headerEndOffset;
      if (elfPrefix.entryFileOffset !== null && elfPrefix.entryFileOffset > skipUntil) {
        skipUntil = elfPrefix.entryFileOffset;
      }
    }
  }

  const spans: CodeSpanSlice[] = [];
  let curStart = -1;
  let curEnd = -1;
  for (let i = 0; i < map.lines.length; i++) {
    const rec = map.lines[i] as SourceLine;
    if (rec.spanKind === "data" || rec.endByte <= skipUntil) {
      if (curStart >= 0 && curEnd > curStart) {
        spans.push({ startByte: curStart, endByte: curEnd });
      }
      curStart = -1;
      curEnd = -1;
      continue;
    }
    const lineStart = rec.startByte < skipUntil ? skipUntil : rec.startByte;
    if (rec.endByte <= lineStart) {
      continue;
    }
    if (curStart < 0) {
      curStart = lineStart;
      curEnd = rec.endByte;
    } else if (lineStart === curEnd) {
      curEnd = rec.endByte;
    } else {
      spans.push({ startByte: curStart, endByte: curEnd });
      curStart = lineStart;
      curEnd = rec.endByte;
    }
  }
  if (curStart >= 0 && curEnd > curStart) {
    spans.push({ startByte: curStart, endByte: curEnd });
  }
  return spans;
}

/**
 * Compact sorted parallel arrays for O(log N) lookup of source lines by file byte offset.
 */
export type ByteLineIndex = {
  starts: number[];
  ends: number[];
  lineNumbers: number[];
  labels: (string | null)[];
  comments: string[];
  spanKinds: ("code" | "data")[];
  /** Maps a byte offset to all labels defined at that exact offset (in source order). */
  labelsAtOffset: Map<number, { label: string; line: number }[]>;
  /** Maps a label name to its first definition `{ offset, line }`. */
  labelToDef: Map<string, { offset: number; line: number }>;
};

export function buildByteLineIndex(map: ByteSourceMap): ByteLineIndex {
  const starts: number[] = [];
  const ends: number[] = [];
  const lineNumbers: number[] = [];
  const labels: (string | null)[] = [];
  const comments: string[] = [];
  const spanKinds: ("code" | "data")[] = [];
  const labelsAtOffset = new Map<number, { label: string; line: number }[]>();
  const labelToDef = new Map<string, { offset: number; line: number }>();

  for (let i = 0; i < map.lines.length; i++) {
    const rec = map.lines[i] as SourceLine;
    if (rec.label !== null) {
      const existing = labelsAtOffset.get(rec.startByte);
      if (existing === undefined) {
        labelsAtOffset.set(rec.startByte, [{ label: rec.label, line: rec.line }]);
      } else {
        existing.push({ label: rec.label, line: rec.line });
      }
      if (!labelToDef.has(rec.label)) {
        labelToDef.set(rec.label, { offset: rec.startByte, line: rec.line });
      }
    }
    if (rec.endByte > rec.startByte) {
      starts.push(rec.startByte);
      ends.push(rec.endByte);
      lineNumbers.push(rec.line);
      labels.push(rec.label);
      comments.push(rec.comment);
      spanKinds.push(rec.spanKind);
    }
  }

  return {
    starts,
    ends,
    lineNumbers,
    labels,
    comments,
    spanKinds,
    labelsAtOffset,
    labelToDef,
  };
}

/** O(log N) lookup of the index into `ByteLineIndex` arrays holding `fileOffset`, or -1. */
export function findByteLineIdx(index: ByteLineIndex, fileOffset: number): number {
  let lo = 0;
  let hi = index.starts.length - 1;
  while (lo <= hi) {
    const mid = (lo + hi) >> 1;
    const s = index.starts[mid] as number;
    const e = index.ends[mid] as number;
    if (fileOffset < s) {
      hi = mid - 1;
    } else if (fileOffset >= e) {
      lo = mid + 1;
    } else {
      return mid;
    }
  }
  return -1;
}

/** O(log N) lookup of the 1-based line number holding `fileOffset`, or fallback nearest line. */
export function lineForByteOffset(index: ByteLineIndex, fileOffset: number): number {
  const idx = findByteLineIdx(index, fileOffset);
  if (idx >= 0) {
    return index.lineNumbers[idx] as number;
  }
  if (index.lineNumbers.length === 0) {
    return 1;
  }
  if (fileOffset < (index.starts[0] as number)) {
    return index.lineNumbers[0] as number;
  }
  return index.lineNumbers[index.lineNumbers.length - 1] as number;
}

export function parseHexSource(text: string, file: string): ReturnType<typeof parseHexWithMap> {
  return parseHexWithMap(text, file);
}
