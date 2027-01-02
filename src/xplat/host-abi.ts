/**
 * Canonical sealed `host-abi-v1` slot table, wire constants, handle encoding,
 * and 112 KiB non-overlapping layout constants for portable zerolang programs.
 *
 * Sealed (`host-abi-v1`, `HOST_ABI_SEALED = true`) after passing the shared three-OS
 * conformance suite, all 5 v1 native CI cells, and the live 566-trial Fresh-Agent Gate
 * (with the single scoped `host-abi-v1-win32-astra-ci95` waiver recorded in
 * `bench/xplat-fresh-agent/manifest.json`). Strictly isolated under `src/xplat/`.
 */
import { createHash } from "node:crypto";

export const HOST_ABI_VERSION = "host-abi-v1";
export const HOST_ABI_SEALED = true;

/** Total trampoline slots reserved immediately below `core_va`. */
export const HOST_TABLE_SLOTS = 64;

/** Fixed byte stride per trampoline slot (`core_va - 16 * (slot + 1)`). */
export const HOST_SLOT_STRIDE_BYTES = 16;

/** Total trampoline table size in bytes (`64 * 16 = 0x400`). */
export const HOST_TABLE_BYTES = HOST_TABLE_SLOTS * HOST_SLOT_STRIDE_BYTES;

/** Number of active slots (`0..32`); slots `33..63` are pre-reserved trap slots. */
export const HOST_ACTIVE_SLOT_COUNT = 33;

/** Fixed 1,024-entry shim handle table capacity (`0/1/2` reserved for stdio). */
export const HOST_HANDLE_TABLE_CAPACITY = 1024;

/** Maximum portable UTF-8 path length in bytes (no embedded NUL, `/` separator). */
export const HOST_MAX_PATH_BYTES = 240;

/** Canonical stdio handle indices across all three OSes. */
export const HOST_STDIO_HANDLES = {
  STDIN: 0,
  STDOUT: 1,
  STDERR: 2,
} as const;

/** Negated canonical Linux `errno` values shared identically across OSes and ISAs. */
export const HOST_ERRNO = {
  ENOENT: -2,
  EINTR: -4,
  EIO: -5,
  EBADF: -9,
  EAGAIN: -11,
  ENOMEM: -12,
  EACCES: -13,
  EFAULT: -14,
  EEXIST: -17,
  ENOTDIR: -20,
  EISDIR: -21,
  EINVAL: -22,
  EMFILE: -24,
  ENOSPC: -28,
  ESPIPE: -29,
  EPIPE: -32,
  ERANGE: -34,
  ENAMETOOLONG: -36,
  ENOSYS: -38,
  ENOTEMPTY: -39,
  EADDRINUSE: -98,
  ECONNRESET: -104,
  ETIMEDOUT: -110,
  ECONNREFUSED: -111,
} as const;

/**
 * Pinned portable `host_open` flag bits, translated by every OS shim (including Linux,
 * because Linux `O_NOFOLLOW` differs between x86-64 and AArch64).
 */
export const HOST_OPEN_FLAGS = {
  RDONLY: 0x0001,
  WRONLY: 0x0002,
  RDWR: 0x0003,
  ACCESS_MASK: 0x0003,
  CREAT: 0x0010,
  TRUNC: 0x0020,
  APPEND: 0x0040,
  EXCL: 0x0080,
  NOFOLLOW: 0x0100,
  ALL_MASK: 0x01f3,
} as const;

/**
 * True iff a constant portable `host_open` flags word is strictly read-only (`RDONLY`, optionally
 * combined with `NOFOLLOW`), with no write, create, truncate, append, or unknown bits set.
 */
export function isReadOnlyHostOpenFlags(flags: number): boolean {
  if (!Number.isInteger(flags) || flags < 0 || flags > 0xffff_ffff) return false;
  const allowedRoMask = HOST_OPEN_FLAGS.RDONLY | HOST_OPEN_FLAGS.NOFOLLOW;
  if ((flags & ~allowedRoMask) !== 0) return false;
  return (flags & HOST_OPEN_FLAGS.ACCESS_MASK) === HOST_OPEN_FLAGS.RDONLY;
}

export const HOST_SEEK_WHENCE = {
  SET: 0,
  CUR: 1,
  END: 2,
} as const;

export const HOST_UNLINK_FLAGS = {
  FILE: 0,
  RMDIR: 1,
} as const;

export const HOST_SHUTDOWN_HOW = {
  RD: 0,
  WR: 1,
  RDWR: 2,
} as const;

export const HOST_POLL_OP = {
  ADD: 1,
  DEL: 2,
  MOD: 3,
} as const;

export const HOST_POLL_EVENTS = {
  IN: 0x01,
  OUT: 0x04,
  ERR: 0x08,
  HUP: 0x10,
  ALL_MASK: 0x1d,
} as const;

/** Fixed wire struct byte sizes and field offsets (little-endian across all targets). */
export const HOST_CONTEXT_LAYOUT = {
  sizeBytes: 64,
  abiVersionOffset: 0,
  flagsOffset: 4,
  argcOffset: 8,
  argvPtrOffset: 16,
  envcOffset: 24,
  envpPtrOffset: 32,
  scratchPtrOffset: 40,
  scratchLenOffset: 48,
  reservedOffset: 56,
} as const;

/**
 * Minimum byte offset from `HostContext` base where host-placed `argv[]`/`envp[]` tables
 * may begin. Bytes `64..127` are strictly zero-initialized in base `host-abi-v1` and
 * reserved for profile extensions (such as `HostAppInfo` in `app-v1`).
 */
export const HOST_CONTEXT_EXTENSION_RESERVE_BYTES = 128;

/**
 * Maximum 16-bit handle generation (`0xFFFF`). Once a slot at `HOST_HANDLE_MAX_GENERATION`
 * is closed, that slot index is permanently retired and never wraps back to `1`.
 */
export const HOST_HANDLE_MAX_GENERATION = 0xffff;

export const HOST_STAT_LAYOUT = {
  sizeBytes: 48,
  sizeOffset: 0,
  modeOffset: 8,
  fileTypeOffset: 12,
  mtimeSecOffset: 16,
  mtimeNsecOffset: 24,
  atimeSecOffset: 32,
  atimeNsecOffset: 40,
} as const;

export const HOST_DIRENT_HEADER_BYTES = 16;
export const HOST_POLL_EVENT_BYTES = 16;

/**
 * Non-overlapping 112 KiB RW/context layout (`xplat-112k-v1`, 16 KiB aligned on Apple silicon).
 * Keeps read-only context, core-unreachable shim state, and core scratch strictly disjoint.
 */
export const XPLAT_112K_LAYOUT = {
  id: "xplat-112k-v1",
  codeRegionBytes: 0x18000,
  rodataOffset: 0x18000,
  rodataBytes: 0x4000,
  importsOffset: 0x1c000,
  importsBytes: 0x4000,
  contextOffset: 0x20000,
  contextBytes: 0x4000,
  shimStateOffset: 0x24000,
  shimStateBytes: 0x8000,
  scratchOffset: 0x2c000,
  scratchBytes: 0x10000,
  rwTotalBytes: 0x1c000,
} as const;

/**
 * Opt-in large portable layout (`xplat-large-v1`, 16 KiB aligned on Apple silicon):
 * 256 KiB `core_code` + 1 MiB `core_rodata` at fixed relative offset `core_base + 0x40000`,
 * matching `XPLAT_GUI_V1_LAYOUT` (`app-v1.ts`). Base `XPLAT_112K_LAYOUT` and the sealed
 * `computeHostAbiSummaryDigest()` remain 100% bit-identical.
 */
export const XPLAT_LARGE_V1_LAYOUT = {
  id: "xplat-large-v1",
  codeRegionBytes: 0x44000,
  coreOffset: 0x4000,
  coreMaxBytes: 0x40000,
  rodataOffsetFromCore: 0x40000,
  rodataOffset: 0x44000,
  rodataBytes: 0x100000,
  importsOffset: 0x144000,
  importsBytes: 0x4000,
  contextOffset: 0x148000,
  contextBytes: 0x4000,
  shimStateOffset: 0x14c000,
  shimStateBytes: 0x8000,
  scratchOffset: 0x154000,
  scratchBytes: 0x10000,
  rwTotalBytes: 0x1c000,
} as const;

export type ResolvedPortableLayout =
  | {
      readonly ok: true;
      readonly id: "xplat-112k-v1" | "xplat-large-v1";
      readonly coreMaxBytes: number;
      readonly rodataOffsetFromCore: number;
      readonly rodataMaxBytes: number;
      readonly scratchBytes: number;
      readonly contextBytes: number;
    }
  | { readonly ok: false; readonly code: string; readonly message: string };

/** Resolves a portable layout identifier (`xplat-112k-v1` default, or opt-in `xplat-large-v1`) fail-closed. */
export function resolvePortableLayout(rawLayout?: string): ResolvedPortableLayout {
  const id = rawLayout ?? XPLAT_112K_LAYOUT.id;
  if (id === XPLAT_112K_LAYOUT.id) {
    return {
      ok: true,
      id: "xplat-112k-v1",
      coreMaxBytes: 0x14000,
      rodataOffsetFromCore: 0x14000,
      rodataMaxBytes: XPLAT_112K_LAYOUT.rodataBytes,
      scratchBytes: XPLAT_112K_LAYOUT.scratchBytes,
      contextBytes: XPLAT_112K_LAYOUT.contextBytes,
    };
  }
  if (id === XPLAT_LARGE_V1_LAYOUT.id) {
    return {
      ok: true,
      id: "xplat-large-v1",
      coreMaxBytes: XPLAT_LARGE_V1_LAYOUT.coreMaxBytes,
      rodataOffsetFromCore: XPLAT_LARGE_V1_LAYOUT.rodataOffsetFromCore,
      rodataMaxBytes: XPLAT_LARGE_V1_LAYOUT.rodataBytes,
      scratchBytes: XPLAT_LARGE_V1_LAYOUT.scratchBytes,
      contextBytes: XPLAT_LARGE_V1_LAYOUT.contextBytes,
    };
  }
  return {
    ok: false,
    code: "xplat-unknown-layout",
    message: `unsupported portable layout '${id}' (expected xplat-112k-v1 or xplat-large-v1)`,
  };
}

/** Packs a tagged handle `(gen << 16) | idx` (`idx` in `0..1023`, `gen` in `1..65535`). */
export function packTaggedHandle(gen: number, idx: number): number {
  if (!Number.isInteger(idx) || idx < 0 || idx >= HOST_HANDLE_TABLE_CAPACITY) {
    return -1;
  }
  if (!Number.isInteger(gen) || gen < 0 || gen > 0xffff) {
    return -1;
  }
  return (((gen & 0xffff) << 16) | (idx & 0xffff)) >>> 0;
}

export type UnpackedTaggedHandle = {
  readonly gen: number;
  readonly idx: number;
  readonly isStdio: boolean;
};

/** Unpacks a tagged handle, returning null if its slot index is out of table bounds. */
export function unpackTaggedHandle(handle: number): UnpackedTaggedHandle | null {
  if (!Number.isInteger(handle) || handle < 0 || handle > 0xffffffff) return null;
  const idx = handle & 0xffff;
  const gen = (handle >>> 16) & 0xffff;
  if (idx >= HOST_HANDLE_TABLE_CAPACITY) return null;
  if (idx <= 2) {
    if (gen !== 0) return null;
    return { gen: 0, idx, isStdio: true };
  }
  if (gen === 0) return null;
  return { gen, idx, isStdio: false };
}

/**
 * Advances a handle slot's 16-bit generation on close without wrapping.
 * Returns the next generation in `2..0xFFFF`, or `null` when the slot has reached
 * `HOST_HANDLE_MAX_GENERATION` and must be permanently retired.
 */
export function nextHandleGeneration(currentGen: number): number | null {
  if (!Number.isInteger(currentGen) || currentGen < 1 || currentGen >= HOST_HANDLE_MAX_GENERATION) {
    return null;
  }
  return currentGen + 1;
}

/** Canonical 9-kind handle taxonomy across base `host-abi-v1` and profile extensions. */
export type HostHandleKind =
  | "stdio"
  | "file"
  | "dir"
  | "tcp_listen"
  | "tcp_conn"
  | "poller"
  | "window"
  | "audio"
  | "gpu";

export type HostHandleMatrixEntry = {
  readonly kind: HostHandleKind;
  readonly createdBy: readonly string[];
  readonly permittedSlots: readonly string[];
  readonly disposedBy: string | null;
};

export const HOST_HANDLE_KINDS: readonly HostHandleKind[] = [
  "stdio",
  "file",
  "dir",
  "tcp_listen",
  "tcp_conn",
  "poller",
  "window",
  "audio",
  "gpu",
];

/**
 * Frozen slot-by-kind handle operation matrix.
 * Operations outside `permittedSlots` for a handle's kind must fail closed with `-EBADF`.
 */
export const HOST_HANDLE_MATRIX: readonly HostHandleMatrixEntry[] = [
  {
    kind: "stdio",
    createdBy: ["_start"],
    permittedSlots: ["host_read", "host_write", "host_fstat"],
    disposedBy: null,
  },
  {
    kind: "file",
    createdBy: ["host_open"],
    permittedSlots: ["host_read", "host_write", "host_fstat", "host_seek", "host_close"],
    disposedBy: "host_close",
  },
  {
    kind: "dir",
    createdBy: ["host_dir_open"],
    permittedSlots: ["host_dir_read", "host_dir_close"],
    disposedBy: "host_dir_close",
  },
  {
    kind: "tcp_listen",
    createdBy: ["host_tcp_listen"],
    permittedSlots: ["host_tcp_accept", "host_poll_ctl", "host_close"],
    disposedBy: "host_close",
  },
  {
    kind: "tcp_conn",
    createdBy: ["host_tcp_accept", "host_tcp_connect"],
    permittedSlots: ["host_read", "host_write", "host_tcp_shutdown", "host_poll_ctl", "host_close"],
    disposedBy: "host_close",
  },
  {
    kind: "poller",
    createdBy: ["host_poll_create"],
    permittedSlots: ["host_poll_ctl", "host_poll_wait", "host_close"],
    disposedBy: "host_close",
  },
  {
    kind: "window",
    createdBy: ["host_win_create"],
    permittedSlots: [
      "host_win_destroy",
      "host_win_get_info",
      "host_win_present",
      "host_win_set_title",
      "host_win_set_mode",
      "host_input_poll",
      "host_timer_wait_until",
      "host_dialog_open",
      "host_dialog_save",
    ],
    disposedBy: "host_win_destroy",
  },
  {
    kind: "audio",
    createdBy: ["host_audio_open"],
    permittedSlots: ["host_audio_write", "host_audio_status", "host_audio_close"],
    disposedBy: "host_audio_close",
  },
  {
    kind: "gpu",
    createdBy: ["host_gpu_init"],
    permittedSlots: ["host_gpu_submit", "host_gpu_readback", "host_gpu_destroy"],
    disposedBy: "host_gpu_destroy",
  },
];

/** Returns true iff `slotName` is permitted on a handle of kind `kind`. */
export function isHandleSlotPermitted(kind: HostHandleKind, slotName: string): boolean {
  for (let i = 0; i < HOST_HANDLE_MATRIX.length; i++) {
    const entry = HOST_HANDLE_MATRIX[i]!;
    if (entry.kind === kind) {
      return entry.permittedSlots.includes(slotName);
    }
  }
  return false;
}

export type HostSlotTier = "core" | "fs" | "net";

export type HostArgKind =
  | "u32"
  | "i32"
  | "u64"
  | "i64"
  | "ptr_r"
  | "ptr_w"
  | "ptr_alloc";

export type HostReturnKind =
  | "noreturn"
  | "i64"
  | "u64"
  | "ptr_or_errno"
  | "handle_or_errno";

export type HostAllocEffect = "none" | "alloc" | "alloc_ro" | "free";

export type HostArgSpec = {
  readonly name: string;
  readonly kind: HostArgKind;
  /** Index of the length argument for buffer pointers (`ptr_r` / `ptr_w`), or `-1` for fixed-size structs. */
  readonly lenArgIndex: number;
  /** Fixed byte size when `lenArgIndex === -1` on a pointer arg (e.g. `HostStat` = 48, IPv4/v6 addr = 16), else `0`. */
  readonly fixedBytes: number;
};

export type HostSlotSpec = {
  readonly index: number;
  readonly offset: number;
  readonly name: string;
  readonly tier: HostSlotTier;
  readonly noreturn: boolean;
  readonly args: readonly HostArgSpec[];
  readonly returnKind: HostReturnKind;
  readonly allocEffect: HostAllocEffect;
  readonly implementingPr: string;
};

/** Computes the exact negative byte offset from `core_va` for slot `index` (`0..63`). */
export function slotOffset(slotIndex: number): number {
  return -HOST_SLOT_STRIDE_BYTES * (slotIndex + 1);
}

/**
 * Maps a negative byte offset relative to `core_va` back to a slot index (`0..63`),
 * or `-1` if `offset` does not land on an exact 16-byte slot entry inside `[-0x400, -0x10]`.
 */
export function slotIndexFromOffset(offset: number): number {
  if (!Number.isInteger(offset) || offset > -HOST_SLOT_STRIDE_BYTES || offset < -HOST_TABLE_BYTES) {
    return -1;
  }
  const neg = -offset;
  if (neg % HOST_SLOT_STRIDE_BYTES !== 0) return -1;
  return neg / HOST_SLOT_STRIDE_BYTES - 1;
}

function arg(name: string, kind: HostArgKind, lenArgIndex: number = -1, fixedBytes: number = 0): HostArgSpec {
  return { name, kind, lenArgIndex, fixedBytes };
}

function slot(
  index: number,
  name: string,
  tier: HostSlotTier,
  args: readonly HostArgSpec[],
  returnKind: HostReturnKind,
  implementingPr: string,
  allocEffect: HostAllocEffect = "none",
): HostSlotSpec {
  return {
    index,
    offset: slotOffset(index),
    name,
    tier,
    noreturn: returnKind === "noreturn",
    args,
    returnKind,
    allocEffect,
    implementingPr,
  };
}

/**
 * Canonical 33 active `host-abi-v1` slots (`0..32`).
 * Slots `33..63` (`-0x220..-0x400`) are pre-reserved trap slots refused statically.
 */
export const HOST_ABI_SLOTS: readonly HostSlotSpec[] = [
  // Core (0..11)
  slot(0, "host_exit", "core", [arg("code", "u32")], "noreturn", "PR 3/6/8"),
  slot(1, "host_read", "core", [arg("h", "u32"), arg("buf", "ptr_w", 2), arg("len", "u64")], "i64", "PR 3/6/8"),
  slot(2, "host_write", "core", [arg("h", "u32"), arg("buf", "ptr_r", 2), arg("len", "u64")], "i64", "PR 3/6/8"),
  slot(3, "host_close", "core", [arg("h", "u32")], "i64", "PR 3/10"),
  slot(4, "host_mem_alloc", "core", [arg("len", "u64")], "ptr_or_errno", "PR 3/10", "alloc"),
  slot(5, "host_mem_free", "core", [arg("ptr", "ptr_alloc", 1), arg("len", "u64")], "i64", "PR 3/10", "free"),
  slot(6, "host_clock_mono_ns", "core", [], "u64", "PR 3/10"),
  slot(7, "host_clock_wall_ns", "core", [], "u64", "PR 3/10"),
  slot(8, "host_sleep_ns", "core", [arg("ns", "u64")], "i64", "PR 3/10"),
  slot(9, "host_get_random", "core", [arg("buf", "ptr_w", 1), arg("len", "u64")], "i64", "PR 3/10"),
  slot(10, "host_sys_info", "core", [arg("out", "ptr_w", 1), arg("len", "u64")], "i64", "PR 3/10"),
  slot(11, "host_user_name", "core", [arg("out", "ptr_w", 1), arg("len", "u64")], "i64", "PR 3/10"),

  // Filesystem (12..25)
  slot(12, "host_open", "fs", [arg("path", "ptr_r", 1), arg("plen", "u64"), arg("flags", "u32"), arg("mode", "u32")], "handle_or_errno", "PR 11"),
  slot(13, "host_stat", "fs", [arg("path", "ptr_r", 1), arg("plen", "u64"), arg("out", "ptr_w", -1, HOST_STAT_LAYOUT.sizeBytes), arg("follow", "u32")], "i64", "PR 11"),
  slot(14, "host_fstat", "fs", [arg("h", "u32"), arg("out", "ptr_w", -1, HOST_STAT_LAYOUT.sizeBytes)], "i64", "PR 11"),
  slot(15, "host_dir_open", "fs", [arg("path", "ptr_r", 1), arg("plen", "u64")], "handle_or_errno", "PR 11"),
  slot(16, "host_dir_read", "fs", [arg("dh", "u32"), arg("out", "ptr_w", 2), arg("len", "u64")], "i64", "PR 11"),
  slot(17, "host_dir_close", "fs", [arg("dh", "u32")], "i64", "PR 11"),
  slot(18, "host_mkdir", "fs", [arg("path", "ptr_r", 1), arg("plen", "u64"), arg("mode", "u32")], "i64", "PR 11"),
  slot(19, "host_unlink", "fs", [arg("path", "ptr_r", 1), arg("plen", "u64"), arg("flags", "u32")], "i64", "PR 11"),
  slot(20, "host_rename", "fs", [arg("old", "ptr_r", 1), arg("ol", "u64"), arg("nw", "ptr_r", 3), arg("nl", "u64")], "i64", "PR 11"),
  slot(21, "host_link", "fs", [arg("old", "ptr_r", 1), arg("ol", "u64"), arg("nw", "ptr_r", 3), arg("nl", "u64"), arg("sym", "u32")], "i64", "PR 11"),
  slot(22, "host_utimes", "fs", [arg("path", "ptr_r", 1), arg("plen", "u64"), arg("atime", "i64"), arg("mtime", "i64")], "i64", "PR 11"),
  slot(23, "host_getcwd", "fs", [arg("out", "ptr_w", 1), arg("len", "u64")], "i64", "PR 11"),
  slot(24, "host_chmod", "fs", [arg("path", "ptr_r", 1), arg("plen", "u64"), arg("mode", "u32")], "i64", "PR 11"),
  slot(25, "host_seek", "fs", [arg("h", "u32"), arg("off", "i64"), arg("whence", "u32")], "i64", "PR 11"),

  // Networking & Multiplexing (26..32)
  slot(26, "host_tcp_listen", "net", [arg("addr", "ptr_r", -1, 16), arg("port", "u32"), arg("backlog", "u32")], "handle_or_errno", "PR 12"),
  slot(27, "host_tcp_accept", "net", [arg("listen_h", "u32")], "handle_or_errno", "PR 12"),
  slot(28, "host_tcp_connect", "net", [arg("addr", "ptr_r", -1, 16), arg("port", "u32")], "handle_or_errno", "PR 12"),
  slot(29, "host_tcp_shutdown", "net", [arg("sock_h", "u32"), arg("how", "u32")], "i64", "PR 12"),
  slot(30, "host_poll_create", "net", [], "handle_or_errno", "PR 12"),
  slot(31, "host_poll_ctl", "net", [arg("ph", "u32"), arg("op", "u32"), arg("h", "u32"), arg("events", "u32"), arg("tag", "u32")], "i64", "PR 12"),
  slot(32, "host_poll_wait", "net", [arg("ph", "u32"), arg("out", "ptr_w", 2, HOST_POLL_EVENT_BYTES), arg("max", "u32"), arg("timeout_ms", "i32")], "i64", "PR 12"),
];

export function hostSlotByIndex(index: number): HostSlotSpec | null {
  if (!Number.isInteger(index) || index < 0 || index >= HOST_ABI_SLOTS.length) return null;
  return HOST_ABI_SLOTS[index] ?? null;
}

export function hostSlotByName(name: string): HostSlotSpec | null {
  for (let i = 0; i < HOST_ABI_SLOTS.length; i++) {
    const s = HOST_ABI_SLOTS[i]!;
    if (s.name === name) return s;
  }
  return null;
}

export function hostSlotByOffset(offset: number): HostSlotSpec | null {
  const idx = slotIndexFromOffset(offset);
  if (idx < 0 || idx >= HOST_ACTIVE_SLOT_COUNT) return null;
  return HOST_ABI_SLOTS[idx] ?? null;
}

export type ResolvedHostSlotsResult =
  | { readonly ok: true; readonly slots: readonly HostSlotSpec[]; readonly canonicalNames: readonly string[] }
  | { readonly ok: false; readonly code: string; readonly message: string };

/**
 * Validates and resolves an `allowed_host_slots` declaration fail-closed.
 * Refuses unknown, empty, or duplicate slot names.
 */
export function resolveAllowedHostSlots(names: readonly string[]): ResolvedHostSlotsResult {
  const seen = new Set<string>();
  const resolved: HostSlotSpec[] = [];
  for (let i = 0; i < names.length; i++) {
    const name = names[i]!;
    if (typeof name !== "string" || name.length === 0) {
      return { ok: false, code: "host-slot-invalid", message: `allowed_host_slots[${String(i)}] must be a non-empty slot name` };
    }
    if (seen.has(name)) {
      return { ok: false, code: "host-slot-duplicate", message: `duplicate host slot '${name}' in allowed_host_slots` };
    }
    const spec = hostSlotByName(name);
    if (spec === null) {
      return { ok: false, code: "host-slot-unknown", message: `unknown host slot '${name}' in allowed_host_slots` };
    }
    seen.add(name);
    resolved.push(spec);
  }
  resolved.sort((a, b) => a.index - b.index);
  const canonicalNames = resolved.map((s) => s.name).sort();
  return { ok: true, slots: resolved, canonicalNames };
}

/**
 * Deterministic SHA-256 summary digest of the canonical `host-abi` slot signatures and
 * wire constants, bound into `verified_subject_digest`.
 */
export function computeHostAbiSummaryDigest(): string {
  const payload = JSON.stringify({
    version: HOST_ABI_VERSION,
    table_slots: HOST_TABLE_SLOTS,
    slot_stride_bytes: HOST_SLOT_STRIDE_BYTES,
    active_slots: HOST_ACTIVE_SLOT_COUNT,
    errno: HOST_ERRNO,
    open_flags: HOST_OPEN_FLAGS,
    seek_whence: HOST_SEEK_WHENCE,
    unlink_flags: HOST_UNLINK_FLAGS,
    shutdown_how: HOST_SHUTDOWN_HOW,
    poll_op: HOST_POLL_OP,
    poll_events: HOST_POLL_EVENTS,
    context_layout: HOST_CONTEXT_LAYOUT,
    stat_layout: HOST_STAT_LAYOUT,
    dirent_header_bytes: HOST_DIRENT_HEADER_BYTES,
    poll_event_bytes: HOST_POLL_EVENT_BYTES,
    layout: XPLAT_112K_LAYOUT,
    slots: HOST_ABI_SLOTS.map((s) => ({
      index: s.index,
      offset: s.offset,
      name: s.name,
      tier: s.tier,
      noreturn: s.noreturn,
      args: s.args,
      returnKind: s.returnKind,
      allocEffect: s.allocEffect,
    })),
  });
  return "sha256:" + createHash("sha256").update(payload, "utf8").digest("hex");
}

export type HostAbiSealReadinessResult =
  | { readonly ok: true; readonly readyToSeal: true; readonly message: string }
  | { readonly ok: false; readonly readyToSeal: false; readonly code: string; readonly message: string };

/**
 * Plan v3 §9.2 seal gate: `host-abi-v1` remains unsealed (`HOST_ABI_SEALED === false`,
 * `HOST_ABI_VERSION === "host-abi-v1-draft"`) until live `L0`/`L1`/`M`/`W` Fresh-Agent Gate
 * trials are measured (`status === "measured"`), pass with zero failures, and all 5 v1
 * native CI cells are green.
 */
export function evaluateHostAbiSealReadiness(input: {
  readonly manifestStatus: "not_measured" | "measured";
  readonly scoreOk: boolean;
  readonly failureCount: number;
  readonly allNativeCellsGreen: boolean;
}): HostAbiSealReadinessResult {
  if (input.manifestStatus !== "measured") {
    return {
      ok: false,
      readyToSeal: false,
      code: "fresh-agent-gate-unmeasured",
      message: "cannot seal host-abi-v1 until live L0/L1/M/W Fresh-Agent Gate trials are measured",
    };
  }
  if (!input.scoreOk || input.failureCount > 0) {
    return {
      ok: false,
      readyToSeal: false,
      code: "fresh-agent-gate-failed",
      message: `cannot seal host-abi-v1: Fresh-Agent Gate has ${String(input.failureCount)} failure(s)`,
    };
  }
  if (!input.allNativeCellsGreen) {
    return {
      ok: false,
      readyToSeal: false,
      code: "native-ci-cells-not-green",
      message: "cannot seal host-abi-v1 until all 5 v1 native CI cells are green",
    };
  }
  return {
    ok: true,
    readyToSeal: true,
    message: "all Plan v3 §9.2 seal prerequisites satisfied",
  };
}
