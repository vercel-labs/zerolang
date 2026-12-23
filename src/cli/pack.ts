/**
 * `zero pack`: writes exact raw bytes from an authored `.hex` file to `--out`.
 *
 * Strips comments and fills skipped ruler offsets with `0x00` bytes via `packHexWithGaps`.
 * Never assembles, relocates, or synthesizes any instruction byte.
 */
import {
  closeSync,
  constants,
  fchmodSync,
  fstatSync,
  ftruncateSync,
  lstatSync,
  openSync,
  readSync,
  writeSync,
} from "node:fs";

import { digestBuffer } from "../receipt/receipt.ts";
import { packHexWithGaps } from "../verify/source-map.ts";

const PACK_FILE_MAX_BYTES = 16 * 1024 * 1024;
const O_NONBLOCK_FLAG: number = process.platform === "win32" ? 0 : constants.O_NONBLOCK;
const O_NOFOLLOW_FLAG: number = process.platform === "win32" ? 0 : constants.O_NOFOLLOW;
const PACK_READ_FLAGS: number = constants.O_RDONLY | O_NONBLOCK_FLAG;
const PACK_WRITE_FLAGS: number =
  constants.O_WRONLY | constants.O_CREAT | O_NOFOLLOW_FLAG | O_NONBLOCK_FLAG;

type PackFileRead =
  | { ok: true; text: string }
  | { ok: false; kind: "unreadable"; detail: string }
  | { ok: false; kind: "too-large"; size: number };

/**
 * Opens a `.hex` input non-blocking, refuses non-regular files, checks `fstat` size before
 * allocating, and reads at most `PACK_FILE_MAX_BYTES` bytes.
 */
function readPackFile(path: string): PackFileRead {
  let fd = -1;
  try {
    fd = openSync(path, PACK_READ_FLAGS);
  } catch {
    return { ok: false, kind: "unreadable", detail: "cannot read " + path };
  }
  try {
    const stat = fstatSync(fd);
    if (stat.isFile() === false) {
      return { ok: false, kind: "unreadable", detail: "cannot read " + path + ": not a regular file" };
    }
    if (stat.size > PACK_FILE_MAX_BYTES) {
      return { ok: false, kind: "too-large", size: stat.size };
    }
    const limit = PACK_FILE_MAX_BYTES + 1;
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
    if (total > PACK_FILE_MAX_BYTES) {
      return { ok: false, kind: "too-large", size: total };
    }
    return { ok: true, text: Buffer.concat(chunks, total).toString("utf8") };
  } catch {
    return { ok: false, kind: "unreadable", detail: "cannot read " + path };
  } finally {
    closeSync(fd);
  }
}

type PackFileWrite =
  | { ok: true }
  | { ok: false; code: "symlink-refused" | "write-failed"; message: string };

/**
 * Opens the output path with `O_NOFOLLOW`, verifies the descriptor is a regular file before
 * truncating, writes all bytes through the open descriptor, and sets mode `0755` via `fchmod`
 * when `executable` is requested so the symlink check, write, and chmod cannot race.
 */
function writePackFile(outPath: string, buffer: Buffer, executable: boolean): PackFileWrite {
  // Windows has no `O_NOFOLLOW`, so check for an existing symlink before opening.
  if (O_NOFOLLOW_FLAG === 0) {
    try {
      if (lstatSync(outPath).isSymbolicLink()) {
        return {
          ok: false,
          code: "symlink-refused",
          message: outPath + " is a symbolic link; refusing to overwrite",
        };
      }
    } catch {
      // Missing path: proceed to create it.
    }
  }
  let fd = -1;
  try {
    fd = openSync(outPath, PACK_WRITE_FLAGS, executable ? 0o755 : 0o644);
  } catch (error) {
    const detail = error instanceof Error ? error.message : String(error);
    let isSym = detail.indexOf("ELOOP") >= 0 || detail.toLowerCase().indexOf("symbolic link") >= 0;
    if (isSym === false) {
      try {
        isSym = lstatSync(outPath).isSymbolicLink();
      } catch {
        isSym = false;
      }
    }
    if (isSym) {
      return {
        ok: false,
        code: "symlink-refused",
        message: outPath + " is a symbolic link; refusing to overwrite",
      };
    }
    return { ok: false, code: "write-failed", message: "cannot write " + outPath + ": " + detail };
  }
  try {
    const stat = fstatSync(fd);
    if (stat.isFile() === false) {
      return { ok: false, code: "write-failed", message: "cannot write " + outPath + ": not a regular file" };
    }
    ftruncateSync(fd, 0);
    let offset = 0;
    while (offset < buffer.length) {
      const n = writeSync(fd, buffer, offset, buffer.length - offset);
      if (n <= 0) {
        return { ok: false, code: "write-failed", message: "short write to " + outPath };
      }
      offset += n;
    }
    if (executable) {
      fchmodSync(fd, 0o755);
    }
    return { ok: true };
  } catch (error) {
    const detail = error instanceof Error ? error.message : String(error);
    return { ok: false, code: "write-failed", message: "cannot write " + outPath + ": " + detail };
  } finally {
    closeSync(fd);
  }
}

export type PackCommandIO = {
  emit: (line: string) => void;
  refuse: (code: string, message: string) => number;
  usageError: (message: string) => number;
  exitOk: number;
  exitRejected: number;
};

export function runPackCommand(
  file: string | null,
  outPath: string | null,
  executable: boolean,
  io: PackCommandIO,
): number {
  if (file === null || outPath === null) {
    return io.usageError("pack needs --file <path> and --out <path>");
  }
  const input = readPackFile(file);
  if (input.ok === false) {
    if (input.kind === "unreadable") {
      return io.usageError(input.detail);
    }
    return io.refuse(
      "file-too-large",
      file + " is " + String(input.size) + " bytes, past the " + String(PACK_FILE_MAX_BYTES) + "-byte pack input bound",
    );
  }
  const packed = packHexWithGaps(input.text);
  if (packed.ok === false) {
    io.emit(JSON.stringify({
      ok: false,
      code: packed.error.code,
      message: packed.error.message,
      line: packed.error.line,
      file,
    }, null, 2));
    return io.exitRejected;
  }
  const written = writePackFile(outPath, packed.buffer, executable);
  if (written.ok === false) {
    return io.refuse(written.code, written.message);
  }
  io.emit(JSON.stringify({
    ok: true,
    code: "packed",
    file,
    out: outPath,
    bytes: packed.buffer.length,
    gaps: packed.gaps,
    sha256: digestBuffer(packed.buffer),
    executable,
  }, null, 2));
  return io.exitOk;
}
