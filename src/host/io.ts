import { closeSync, constants, fstatSync, openSync, readSync } from "node:fs";

export const BOUNDED_OPEN_FLAGS: number = constants.O_RDONLY | (process.platform === "win32" ? 0 : constants.O_NONBLOCK);
export const O_NOFOLLOW_FLAG: number = process.platform === "win32" ? 0 : constants.O_NOFOLLOW;

type BoundedBytesRead =
  | { ok: true; bytes: Uint8Array }
  | { ok: false; kind: "unreadable" | "non-regular" }
  | { ok: false; kind: "too-large"; size: number };

/**
 * Opens a file non-blocking, verifies it is a regular file, checks `fstat` size before
 * allocating, and reads at most `maxBytes + 1` bytes.
 */
export function readRegularBytesBounded(path: string, maxBytes: number, noFollow: boolean = false): BoundedBytesRead {
  let fd = -1;
  try {
    fd = openSync(path, noFollow ? BOUNDED_OPEN_FLAGS | O_NOFOLLOW_FLAG : BOUNDED_OPEN_FLAGS);
  } catch {
    return { ok: false, kind: "unreadable" };
  }
  try {
    const stat = fstatSync(fd);
    if (stat.isFile() === false) {
      return { ok: false, kind: "non-regular" };
    }
    if (stat.size > maxBytes) {
      return { ok: false, kind: "too-large", size: stat.size };
    }
    // One extra byte detects a file growing between fstat and read without a second copy.
    const buf = Buffer.alloc(stat.size + 1);
    let total = 0;
    while (total < buf.length) {
      const n = readSync(fd, buf, total, buf.length - total, null);
      if (n === 0) break;
      total += n;
    }
    if (total > maxBytes) return { ok: false, kind: "too-large", size: total };
    if (total !== stat.size) return { ok: false, kind: "unreadable" };
    return { ok: true, bytes: new Uint8Array(buf.buffer, buf.byteOffset, total) };
  } catch {
    return { ok: false, kind: "unreadable" };
  } finally {
    closeSync(fd);
  }
}
