/**
 * Bounded regular-file reader for WebAssembly module inputs.
 *
 * Opens the target path once with `O_NONBLOCK`, inspects that descriptor with `fstatSync`
 * to reject non-regular files (FIFOs, character devices, directories) and oversized files
 * before allocating, and reads at most `maxBytes + 1` bytes so files that grow after `fstat`
 * cannot exceed the cap.
 */
import { closeSync, constants, fstatSync, lstatSync, openSync, readSync } from "node:fs";

const O_NONBLOCK_FLAG: number = process.platform === "win32" ? 0 : constants.O_NONBLOCK;
const O_NOFOLLOW_FLAG: number = process.platform === "win32" ? 0 : constants.O_NOFOLLOW;
const WASM_OPEN_FLAGS: number = constants.O_RDONLY | O_NONBLOCK_FLAG;
const WASM_TEXT_OPEN_FLAGS: number = WASM_OPEN_FLAGS | O_NOFOLLOW_FLAG;

/** Hard cap on UTF-8 bytes read for a `--source` hex file in `zero profile --wasm` and `zero fuzz --wasm`. */
export const MAX_WASM_SOURCE_BYTES = 8 * 1024 * 1024;

export type BoundedWasmRead =
  | { ok: true; bytes: Uint8Array }
  | { ok: false; kind: "unreadable"; detail: string }
  | { ok: false; kind: "too-large"; size: number };

export type BoundedWasmTextRead =
  | { ok: true; text: string }
  | { ok: false; kind: "unreadable"; detail: string }
  | { ok: false; kind: "too-large"; size: number };

export function readWasmFileBounded(path: string, maxBytes: number): BoundedWasmRead {
  let fd = -1;
  try {
    fd = openSync(path, WASM_OPEN_FLAGS);
  } catch {
    return { ok: false, kind: "unreadable", detail: `cannot read ${path}` };
  }
  try {
    const stat = fstatSync(fd);
    if (stat.isFile() === false) {
      return { ok: false, kind: "unreadable", detail: `cannot read ${path}: not a regular file` };
    }
    if (!Number.isFinite(stat.size) || stat.size < 0 || stat.size > maxBytes) {
      return { ok: false, kind: "too-large", size: stat.size };
    }
    const limit = maxBytes + 1;
    const chunkCap = limit < 65536 ? limit : 65536;
    const chunk = Buffer.alloc(chunkCap);
    let out = new Uint8Array(stat.size > 0 ? stat.size : 0);
    let total = 0;
    while (total < limit) {
      const remaining = limit - total;
      const want = remaining < chunkCap ? remaining : chunkCap;
      const n = readSync(fd, chunk, 0, want, null);
      if (n <= 0) break;
      if (total + n > maxBytes) {
        return { ok: false, kind: "too-large", size: total + n };
      }
      if (total + n > out.length) {
        let nextCap = out.length === 0 ? 4096 : out.length * 2;
        if (nextCap < total + n) nextCap = total + n;
        if (nextCap > maxBytes) nextCap = maxBytes;
        const next = new Uint8Array(nextCap);
        next.set(out, 0);
        out = next;
      }
      for (let i = 0; i < n; i++) {
        out[total + i] = chunk[i] as number;
      }
      total += n;
    }
    if (total !== out.length) {
      const exact = new Uint8Array(total);
      for (let i = 0; i < total; i++) {
        exact[i] = out[i] as number;
      }
      return { ok: true, bytes: exact };
    }
    return { ok: true, bytes: out };
  } catch {
    return { ok: false, kind: "unreadable", detail: `cannot read ${path}` };
  } finally {
    closeSync(fd);
  }
}

/**
 * Bounded regular-file UTF-8 reader for `--source` hex files.
 *
 * Refuses symlinks (`O_NOFOLLOW`), non-regular files (FIFOs, directories, devices) without
 * blocking (`O_NONBLOCK` + `fstat`), and files exceeding `maxBytes` before or during reads.
 */
export function readWasmTextFileBounded(path: string, maxBytes: number): BoundedWasmTextRead {
  if (process.platform === "win32") {
    try {
      if (lstatSync(path).isSymbolicLink()) {
        return { ok: false, kind: "unreadable", detail: `cannot read ${path}: symbolic link refused` };
      }
    } catch {
      return { ok: false, kind: "unreadable", detail: `cannot read ${path}` };
    }
  }
  let fd = -1;
  try {
    fd = openSync(path, WASM_TEXT_OPEN_FLAGS);
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error);
    let isSym = message.indexOf("ELOOP") >= 0 || message.toLowerCase().indexOf("symbolic link") >= 0;
    if (isSym === false) {
      try {
        isSym = lstatSync(path).isSymbolicLink();
      } catch {
        isSym = false;
      }
    }
    if (isSym) {
      return { ok: false, kind: "unreadable", detail: `cannot read ${path}: symbolic link refused` };
    }
    return { ok: false, kind: "unreadable", detail: `cannot read ${path}` };
  }
  try {
    const stat = fstatSync(fd);
    if (stat.isFile() === false) {
      return { ok: false, kind: "unreadable", detail: `cannot read ${path}: not a regular file` };
    }
    if (!Number.isFinite(stat.size) || stat.size < 0 || stat.size > maxBytes) {
      return { ok: false, kind: "too-large", size: stat.size };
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
      return { ok: false, kind: "too-large", size: total };
    }
    return { ok: true, text: Buffer.concat(chunks, total).toString("utf8") };
  } catch {
    return { ok: false, kind: "unreadable", detail: `cannot read ${path}` };
  } finally {
    closeSync(fd);
  }
}
