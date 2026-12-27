/**
 * Frozen non-colliding library status-code ABI (`library_status_v1`) and sans-I/O
 * stateful step contract constants for `zerolang-contract-v2` catalog routines.
 *
 * Linux kernel syscalls report errors in `-4095..-1` (`-errno`). Library routines
 * using `status_abi: "library_status_v1"` return `0` (`STATUS_OK`) or a non-negative
 * count on success and negative status codes strictly inside `-0x100FF..-0x10000`
 * (`-65791..-65536`), so library status codes never collide with Linux `-errno`.
 * Full-width 64-bit parsed values or secondary outputs travel in a secondary register
 * or caller-owned output pointer rather than sharing the status register.
 */

export const LINUX_ERRNO_MIN = -4095;
export const LINUX_ERRNO_MAX = -1;

export const LIBRARY_STATUS_MIN = -0x100ff;
export const LIBRARY_STATUS_MAX = -0x10000;

export const STATUS_OK = 0;
export const ERR_OVERFLOW = -0x10001;
export const ERR_SYNTAX = -0x10002;
export const ERR_TRUNCATED = -0x10003;
export const ERR_INVALID_ARG = -0x10004;
export const ERR_NOT_FOUND = -0x10005;
export const ERR_WOULD_BLOCK = -0x10006;
export const ERR_AUTH_FAILED = -0x10007;
export const ERR_IO = -0x10008;
export const STATUS_NEED_INPUT = -0x10009;
export const STATUS_HAVE_OUTPUT = -0x1000a;
export const STATUS_EOF = -0x1000b;
export const STATUS_CANCELLED = -0x1000c;

export type LibraryStatusEntry = {
  readonly name: string;
  readonly code: number;
  readonly description: string;
};

export const LIBRARY_STATUS_CODES: readonly LibraryStatusEntry[] = [
  { name: "STATUS_OK", code: STATUS_OK, description: "success" },
  { name: "ERR_OVERFLOW", code: ERR_OVERFLOW, description: "arithmetic or destination buffer overflow" },
  { name: "ERR_SYNTAX", code: ERR_SYNTAX, description: "malformed input syntax or invalid encoding" },
  { name: "ERR_TRUNCATED", code: ERR_TRUNCATED, description: "input ended before a complete token or frame" },
  { name: "ERR_INVALID_ARG", code: ERR_INVALID_ARG, description: "caller passed an invalid argument or state version" },
  { name: "ERR_NOT_FOUND", code: ERR_NOT_FOUND, description: "requested key, header, or entry does not exist" },
  { name: "ERR_WOULD_BLOCK", code: ERR_WOULD_BLOCK, description: "operation requires non-blocking retry" },
  { name: "ERR_AUTH_FAILED", code: ERR_AUTH_FAILED, description: "authentication tag or signature check failed" },
  { name: "ERR_IO", code: ERR_IO, description: "underlying I/O or host capability failure" },
  { name: "STATUS_NEED_INPUT", code: STATUS_NEED_INPUT, description: "sans-I/O step needs more input bytes" },
  { name: "STATUS_HAVE_OUTPUT", code: STATUS_HAVE_OUTPUT, description: "sans-I/O step produced output and awaits drain" },
  { name: "STATUS_EOF", code: STATUS_EOF, description: "clean end-of-stream reached" },
  { name: "STATUS_CANCELLED", code: STATUS_CANCELLED, description: "caller-requested cancellation observed" },
];

export type StatusAbiMode = "raw" | "errno" | "library_status_v1";

export const STATUS_ABI_MODES: readonly StatusAbiMode[] = [
  "raw",
  "errno",
  "library_status_v1",
];

export type StepApiShape = "sans_io_step" | "stateful_init" | "stateful_finish";

export const STEP_API_SHAPES: readonly StepApiShape[] = [
  "sans_io_step",
  "stateful_init",
  "stateful_finish",
];

export const STEP_STATE_MIN_BYTES = 16;
export const STEP_STATE_MAX_BYTES = 65536;
export const STEP_STATE_MAX_VERSION = 65535;

/** True when `code` falls in the reserved Linux `-errno` band (`-4095..-1`). */
export function isLinuxErrnoCode(code: number): boolean {
  return Number.isInteger(code) && code >= LINUX_ERRNO_MIN && code <= LINUX_ERRNO_MAX;
}

/** True when `code` falls in the reserved non-colliding library status band (`-0x100FF..-0x10000`). */
export function isLibraryStatusCode(code: number): boolean {
  return Number.isInteger(code) && code >= LIBRARY_STATUS_MIN && code <= LIBRARY_STATUS_MAX;
}

/** Returns the canonical name for a frozen `library_status_v1` code, or `null` when unassigned. */
export function libraryStatusName(code: number): string | null {
  for (let i = 0; i < LIBRARY_STATUS_CODES.length; i++) {
    const entry = LIBRARY_STATUS_CODES[i]!;
    if (entry.code === code) {
      return entry.name;
    }
  }
  return null;
}
