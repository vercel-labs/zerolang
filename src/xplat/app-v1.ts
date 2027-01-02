/**
 * Opt-in `host-abi-app-v1` profile (slots `33..46`), single fixed `xplat-gui-v1` virtual
 * layout, `HostAppInfo` (`ctx + 64..127`), and wire struct definitions.
 *
 * Strictly additive: base `host-abi-v1` (`HOST_ABI_SLOTS` 0..32) and
 * `computeHostAbiSummaryDigest()` remain 100% bit-identical when no app profile is enabled.
 * Every slot uses at most 4 register arguments (`rdi, rsi, rdx, rcx` / `x0..x3`), fitting
 * directly into Win64's 4 register parameters with zero stack arguments.
 *
 * Strictly isolated under `src/xplat/` and statically typed for `scriptc --strict`.
 */
import { createHash } from "node:crypto";

import {
  HOST_ABI_SLOTS,
  HOST_ACTIVE_SLOT_COUNT,
  HOST_ERRNO,
  HOST_MAX_PATH_BYTES,
  slotOffset,
  type HostSlotSpec,
  type ResolvedHostSlotsResult,
} from "./host-abi.ts";
import {
  GPU_V1_PROFILE_ID,
  GPU_V1_SLOT_END,
  GPU_V1_SLOT_START,
  HOST_GPU_V1_SLOTS,
} from "./gpu-v1.ts";

export const APP_V1_PROFILE_ID = "host-abi-app-v1-draft";
export const APP_V1_SLOT_START = 33;
export const APP_V1_SLOT_COUNT = 15;
/** Exclusive end of the contiguous `33..46` GUI/audio/dialog slot block (`47..50` belong to `gpu-v1`). */
export const APP_V1_SLOT_END = 47;
/** Dedicated read-only file mapping slot in `host-abi-app-v1` (offset `-0x340`, `<= 4` args). */
export const APP_V1_MMAP_SLOT = 51;
/** Exclusive upper bound across all active `app-v1` (and `gpu-v1`) slots (`0..51`); `52..63` remain trap slots. */
export const APP_V1_MAX_SLOT_END = 52;
/** Maximum concurrently open file handles permitted for an app (prevents OS fd exhaustion). */
export const HOST_APP_MAX_OPEN_FILES = 64;
/** `host_mmap_ro` flags (reserved; must be `0`). */
export const HOST_APP_MMAP_FLAGS = {
  NONE: 0,
  ALL_MASK: 0,
} as const;

/** Runtime-observed flags carried in `HostContext +4` (no redundant profile bit). */
export const HOST_CTX_FLAGS = {
  FTZ_ACTIVE: 1 << 0,
} as const;

/**
 * Single fixed virtual layout `"xplat-gui-v1"` (16 KiB page aligned on Apple silicon).
 * File backing trims `core_code` and `core_rodata` to used 16 KiB pages while preserving
 * fixed relative `core -> rodata` (`+0x1000000`, 16 MiB) and trampoline (`-0x400..-0x010`) offsets.
 */
export const XPLAT_GUI_V1_LAYOUT = {
  id: "xplat-gui-v1",
  pageAlignBytes: 0x4000,
  trampolineBytes: 0x400,
  coreCodeOffset: 0x0,
  coreCodeMaxBytes: 0x1000000, // 16 MiB VA span RX (stays well within AArch64 b/bl ±128 MiB and x86-64 rel32 ±2 GiB)
  rodataOffsetFromCore: 0x1000000, // core_base + 0x1000000 (16 MiB)
  rodataMaxBytes: 0x4000000, // 64 MiB VA span R (matches maxFramebufferBytes and guest alloc budget)
  contextBytes: 0x4000, // 16 KiB RW -> R
  contextHeaderBytes: 128, // HostContext [0..63] + HostAppInfo [64..127]; argv/env at 128+
  scratchBytes: 0x10000, // 64 KiB RW
  maxFramebufferBytes: 64 * 1024 * 1024, // 64 MiB
  maxIoBytes: 16 * 1024 * 1024, // 16 MiB per-call host_read/host_write/host_audio_write cap (> returns -EINVAL)
  maxTitleBytes: 256,
  maxInputPollBatch: 256,
} as const;

/** Fixed 64-byte `HostAppInfo` layout at `HostContext + 64..127` (little-endian). */
export const HOST_APP_INFO_LAYOUT = {
  baseOffset: 64,
  sizeBytes: 64,
  appAbiVersionOffset: 64, // u32
  maxWindowsOffset: 68, // u32 (1)
  maxAudioStreamsOffset: 72, // u32 (1)
  reserved0Offset: 76, // u32 (0)
  maxFbBytesOffset: 80, // u64 (64 MiB)
  actualRodataBytesOffset: 88, // u64
  coreCodeBytesOffset: 96, // u64
  gpuMemBudgetBytesOffset: 104, // u64
  reserved1Offset: 112, // u64 (0)
  reserved2Offset: 120, // u64 (0)
} as const;

/** Wire struct sizes (bytes, little-endian) for `host-abi-app-v1`. */
export const HOST_APP_WIRE_SIZES = {
  WIN_DESC: 48,
  WIN_INFO: 96,
  PRESENT_DESC: 32,
  INPUT_EVENT: 32,
  AUDIO_DESC: 24,
  AUDIO_STATUS: 32,
  DIALOG_DESC: 32,
} as const;

/** `HostWinDesc.flags` (`BORDERLESS` intentionally omitted). */
export const HOST_WIN_FLAGS = {
  RESIZABLE: 1 << 0,
  FULLSCREEN: 1 << 1,
  ALL_MASK: (1 << 0) | (1 << 1),
} as const;

/** `HostWinInfo.state_flags`. */
export const HOST_WIN_STATE_FLAGS = {
  FOCUSED: 1 << 0,
  MINIMIZED: 1 << 1,
  FULLSCREEN: 1 << 2,
  RESIZED: 1 << 3,
  CLOSE_REQUESTED: 1 << 4,
  OCCLUDED: 1 << 5,
  INPUT_OVERFLOW: 1 << 6,
} as const;

/** `HostPresentDesc.flags` (pixel format is pinned to `BGRX8888` sRGB, alpha ignored). */
export const HOST_PRESENT_FLAGS = {
  WAIT_VSYNC: 1 << 0,
  SCALE_INTEGER: 1 << 1,
  SCALE_NEAREST: 1 << 2,
  SCALE_LINEAR: 1 << 3,
  NONBLOCKING: 1 << 4,
  ALL_MASK: 0x1f,
} as const;

/** `host_win_present` non-negative return codes. */
export const HOST_PRESENT_RESULT = {
  OK: 0,
  RESIZED: 1,
  INTERRUPTED_OR_FULL: 2,
} as const;

/** `host_win_set_mode` constant-proved `mode_op` values bound into `allowed_sub_ops`. */
export const HOST_WIN_MODE_OP = {
  CURSOR_SHAPE: 1,
  FULLSCREEN: 2,
  CURSOR_LOCK: 3,
  CLOSE_ACK: 4,
} as const;

export const HOST_APP_SUB_OP_NAMES: ReadonlyMap<number, string> = new Map<number, string>([
  [HOST_WIN_MODE_OP.CURSOR_SHAPE, "gui-cursor-shape"],
  [HOST_WIN_MODE_OP.FULLSCREEN, "gui-fullscreen"],
  [HOST_WIN_MODE_OP.CURSOR_LOCK, "gui-cursor-lock"],
  [HOST_WIN_MODE_OP.CLOSE_ACK, "gui-close-ack"],
]);

/** Canonical `HostInputEvent.kind` (`32 B` LE). */
export const HOST_INPUT_KIND = {
  KEY_DOWN: 1,
  KEY_UP: 2,
  TEXT_UTF8: 3,
  MOUSE_MOVE: 4,
  MOUSE_MOVE_REL: 5,
  MOUSE_BUTTON: 6,
  MOUSE_WHEEL: 7,
  WIN_RESIZE: 8,
  WIN_CLOSE: 9,
  WIN_FOCUS: 10,
} as const;

/** Canonical `HostInputEvent.mods` bitmask. */
export const HOST_INPUT_MODS = {
  SHIFT: 1 << 0,
  CTRL: 1 << 1,
  ALT: 1 << 2,
  SUPER: 1 << 3,
  REPEAT: 1 << 4,
  LOST: 1 << 5,
} as const;

/** `HostAudioDesc.fmt` and `flags`. */
export const HOST_AUDIO_FMT = {
  S16_LE: 1,
  F32_LE: 2,
} as const;

export const HOST_AUDIO_FLAGS = {
  WAKE_ON_WATERMARK: 1 << 0,
} as const;

export const HOST_AUDIO_STATUS_FLAGS = {
  NO_DEVICE: 1 << 0,
  DISCONTINUITY: 1 << 1,
} as const;

/** `host_timer_wait_until` flags and wake-reason return bitmask. */
export const HOST_TIMER_WAIT_FLAGS = {
  WAKE_ON_AUDIO: 1 << 0,
  WAKE_ON_INPUT: 1 << 1,
  ALL_MASK: 0x03,
} as const;

export const HOST_TIMER_WAKE_REASON = {
  DEADLINE: 1 << 0,
  AUDIO: 1 << 1,
  INPUT: 1 << 2,
  CLOSE: 1 << 3,
  RESIZE: 1 << 4,
} as const;

/**
 * Canonical 14-slot `host-abi-app-v1` table (`33..46`).
 * Every slot takes `<= 4` register arguments; slots `47..63` remain free trap slots.
 */
export const HOST_APP_V1_SLOTS: readonly HostSlotSpec[] = [
  {
    index: 33,
    name: "host_win_create",
    tier: "core",
    offset: slotOffset(33),
    args: [
      { name: "desc", kind: "ptr_r", lenArgIndex: -1, fixedBytes: HOST_APP_WIRE_SIZES.WIN_DESC },
      { name: "title", kind: "ptr_r", lenArgIndex: 2, fixedBytes: 0 },
      { name: "title_len", kind: "u64", lenArgIndex: -1, fixedBytes: 0 },
    ],
    returnKind: "handle_or_errno",
    noreturn: false,
    allocEffect: "none",
    implementingPr: "PR 3",
  },
  {
    index: 34,
    name: "host_win_destroy",
    tier: "core",
    offset: slotOffset(34),
    args: [{ name: "win_h", kind: "u32", lenArgIndex: -1, fixedBytes: 0 }],
    returnKind: "i64",
    noreturn: false,
    allocEffect: "none",
    implementingPr: "PR 3",
  },
  {
    index: 35,
    name: "host_win_info",
    tier: "core",
    offset: slotOffset(35),
    args: [
      { name: "win_h", kind: "u32", lenArgIndex: -1, fixedBytes: 0 },
      { name: "out", kind: "ptr_w", lenArgIndex: -1, fixedBytes: HOST_APP_WIRE_SIZES.WIN_INFO },
    ],
    returnKind: "i64",
    noreturn: false,
    allocEffect: "none",
    implementingPr: "PR 3",
  },
  {
    index: 36,
    name: "host_win_present",
    tier: "core",
    offset: slotOffset(36),
    args: [
      { name: "win_h", kind: "u32", lenArgIndex: -1, fixedBytes: 0 },
      { name: "desc", kind: "ptr_r", lenArgIndex: -1, fixedBytes: HOST_APP_WIRE_SIZES.PRESENT_DESC },
      { name: "pixels", kind: "ptr_r", lenArgIndex: 3, fixedBytes: 0 },
      { name: "pixel_bytes", kind: "u64", lenArgIndex: -1, fixedBytes: 0 },
    ],
    returnKind: "i64",
    noreturn: false,
    allocEffect: "none",
    implementingPr: "PR 3",
  },
  {
    index: 37,
    name: "host_win_set_title",
    tier: "core",
    offset: slotOffset(37),
    args: [
      { name: "win_h", kind: "u32", lenArgIndex: -1, fixedBytes: 0 },
      { name: "title", kind: "ptr_r", lenArgIndex: 2, fixedBytes: 0 },
      { name: "title_len", kind: "u64", lenArgIndex: -1, fixedBytes: 0 },
    ],
    returnKind: "i64",
    noreturn: false,
    allocEffect: "none",
    implementingPr: "PR 3",
  },
  {
    index: 38,
    name: "host_win_set_mode",
    tier: "core",
    offset: slotOffset(38),
    args: [
      { name: "win_h", kind: "u32", lenArgIndex: -1, fixedBytes: 0 },
      { name: "mode_op", kind: "u32", lenArgIndex: -1, fixedBytes: 0 },
      { name: "val", kind: "u64", lenArgIndex: -1, fixedBytes: 0 },
    ],
    returnKind: "i64",
    noreturn: false,
    allocEffect: "none",
    implementingPr: "PR 3",
  },
  {
    index: 39,
    name: "host_input_poll",
    tier: "core",
    offset: slotOffset(39),
    args: [
      { name: "win_h", kind: "u32", lenArgIndex: -1, fixedBytes: 0 },
      { name: "out", kind: "ptr_w", lenArgIndex: 2, fixedBytes: HOST_APP_WIRE_SIZES.INPUT_EVENT },
      { name: "max", kind: "u32", lenArgIndex: -1, fixedBytes: 0 },
    ],
    returnKind: "i64",
    noreturn: false,
    allocEffect: "none",
    implementingPr: "PR 3",
  },
  {
    index: 40,
    name: "host_audio_open",
    tier: "core",
    offset: slotOffset(40),
    args: [
      { name: "desc", kind: "ptr_r", lenArgIndex: -1, fixedBytes: HOST_APP_WIRE_SIZES.AUDIO_DESC },
    ],
    returnKind: "handle_or_errno",
    noreturn: false,
    allocEffect: "none",
    implementingPr: "PR 3",
  },
  {
    index: 41,
    name: "host_audio_write",
    tier: "core",
    offset: slotOffset(41),
    args: [
      { name: "audio_h", kind: "u32", lenArgIndex: -1, fixedBytes: 0 },
      { name: "samples", kind: "ptr_r", lenArgIndex: 2, fixedBytes: 0 },
      { name: "byte_len", kind: "u64", lenArgIndex: -1, fixedBytes: 0 },
    ],
    returnKind: "i64",
    noreturn: false,
    allocEffect: "none",
    implementingPr: "PR 3",
  },
  {
    index: 42,
    name: "host_audio_status",
    tier: "core",
    offset: slotOffset(42),
    args: [
      { name: "audio_h", kind: "u32", lenArgIndex: -1, fixedBytes: 0 },
      { name: "out", kind: "ptr_w", lenArgIndex: -1, fixedBytes: HOST_APP_WIRE_SIZES.AUDIO_STATUS },
    ],
    returnKind: "i64",
    noreturn: false,
    allocEffect: "none",
    implementingPr: "PR 3",
  },
  {
    index: 43,
    name: "host_audio_close",
    tier: "core",
    offset: slotOffset(43),
    args: [{ name: "audio_h", kind: "u32", lenArgIndex: -1, fixedBytes: 0 }],
    returnKind: "i64",
    noreturn: false,
    allocEffect: "none",
    implementingPr: "PR 3",
  },
  {
    index: 44,
    name: "host_timer_wait_until",
    tier: "core",
    offset: slotOffset(44),
    args: [
      { name: "win_h", kind: "u32", lenArgIndex: -1, fixedBytes: 0 },
      { name: "deadline_ns", kind: "u64", lenArgIndex: -1, fixedBytes: 0 },
      { name: "flags", kind: "u32", lenArgIndex: -1, fixedBytes: 0 },
    ],
    returnKind: "u64",
    noreturn: false,
    allocEffect: "none",
    implementingPr: "PR 3",
  },
  {
    index: 45,
    name: "host_dialog_open",
    tier: "fs",
    offset: slotOffset(45),
    args: [
      { name: "win_h", kind: "u32", lenArgIndex: -1, fixedBytes: 0 },
      { name: "desc", kind: "ptr_r", lenArgIndex: -1, fixedBytes: HOST_APP_WIRE_SIZES.DIALOG_DESC },
    ],
    returnKind: "handle_or_errno",
    noreturn: false,
    allocEffect: "none",
    implementingPr: "PR 3",
  },
  {
    index: 46,
    name: "host_dialog_save",
    tier: "fs",
    offset: slotOffset(46),
    args: [
      { name: "win_h", kind: "u32", lenArgIndex: -1, fixedBytes: 0 },
      { name: "desc", kind: "ptr_r", lenArgIndex: -1, fixedBytes: HOST_APP_WIRE_SIZES.DIALOG_DESC },
    ],
    returnKind: "handle_or_errno",
    noreturn: false,
    allocEffect: "none",
    implementingPr: "PR 3",
  },
  {
    index: APP_V1_MMAP_SLOT,
    name: "host_mmap_ro",
    tier: "fs",
    offset: slotOffset(APP_V1_MMAP_SLOT),
    args: [
      { name: "h", kind: "u32", lenArgIndex: -1, fixedBytes: 0 },
      { name: "off", kind: "u64", lenArgIndex: -1, fixedBytes: 0 },
      { name: "len", kind: "u64", lenArgIndex: -1, fixedBytes: 0 },
      { name: "flags", kind: "u32", lenArgIndex: -1, fixedBytes: 0 },
    ],
    returnKind: "ptr_or_errno",
    noreturn: false,
    allocEffect: "alloc_ro",
    implementingPr: "app-asset-files",
  },
];

const APP_V1_SLOT_BY_NAME = new Map<string, HostSlotSpec>();
const APP_V1_SLOT_BY_INDEX = new Map<number, HostSlotSpec>();
for (let i = 0; i < HOST_APP_V1_SLOTS.length; i++) {
  const s = HOST_APP_V1_SLOTS[i]!;
  APP_V1_SLOT_BY_NAME.set(s.name, s);
  APP_V1_SLOT_BY_INDEX.set(s.index, s);
}

const GPU_V1_SLOT_BY_NAME = new Map<string, HostSlotSpec>();
const GPU_V1_SLOT_BY_INDEX = new Map<number, HostSlotSpec>();
for (let i = 0; i < HOST_GPU_V1_SLOTS.length; i++) {
  const s = HOST_GPU_V1_SLOTS[i]!;
  GPU_V1_SLOT_BY_NAME.set(s.name, s);
  GPU_V1_SLOT_BY_INDEX.set(s.index, s);
}

/** Returns true iff `activeProfiles` opts into `app-v1`. */
export function hasAppV1Profile(activeProfiles?: readonly string[]): boolean {
  if (activeProfiles === undefined || activeProfiles.length === 0) return false;
  for (let i = 0; i < activeProfiles.length; i++) {
    const p = activeProfiles[i]!;
    if (p === APP_V1_PROFILE_ID || p === "app-v1") return true;
  }
  return false;
}

/** Returns true iff `activeProfiles` opts into `gpu-v1` (which requires `app-v1`). */
export function hasGpuV1Profile(activeProfiles?: readonly string[]): boolean {
  if (activeProfiles === undefined || activeProfiles.length === 0) return false;
  for (let i = 0; i < activeProfiles.length; i++) {
    const p = activeProfiles[i]!;
    if (p === GPU_V1_PROFILE_ID || p === "gpu-v1") return true;
  }
  return false;
}

export function appV1SlotByIndex(index: number): HostSlotSpec | null {
  return APP_V1_SLOT_BY_INDEX.get(index) ?? null;
}

export function appV1SlotByName(name: string): HostSlotSpec | null {
  return APP_V1_SLOT_BY_NAME.get(name) ?? null;
}

export function gpuV1SlotByIndex(index: number): HostSlotSpec | null {
  return GPU_V1_SLOT_BY_INDEX.get(index) ?? null;
}

export type ValidatedAppAssetPath =
  | { readonly ok: true; readonly path: string; readonly segments: readonly string[] }
  | { readonly ok: false; readonly errno: number; readonly message: string };

const WIN_RESERVED_DEVICE_NAMES: ReadonlySet<string> = new Set([
  "CON", "PRN", "AUX", "NUL",
  "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8", "COM9",
  "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
]);

function isStrictUtf8(bytes: Uint8Array): boolean {
  let i = 0;
  while (i < bytes.length) {
    const b0 = bytes[i]!;
    if (b0 < 0x80) {
      i += 1;
    } else if (b0 >= 0xc2 && b0 <= 0xdf) {
      if (i + 1 >= bytes.length) return false;
      const b1 = bytes[i + 1]!;
      if ((b1 & 0xc0) !== 0x80) return false;
      i += 2;
    } else if (b0 >= 0xe0 && b0 <= 0xef) {
      if (i + 2 >= bytes.length) return false;
      const b1 = bytes[i + 1]!;
      const b2 = bytes[i + 2]!;
      if ((b1 & 0xc0) !== 0x80 || (b2 & 0xc0) !== 0x80) return false;
      if (b0 === 0xe0 && b1 < 0xa0) return false; // overlong
      if (b0 === 0xed && b1 >= 0xa0) return false; // UTF-16 surrogates
      i += 3;
    } else if (b0 >= 0xf0 && b0 <= 0xf4) {
      if (i + 3 >= bytes.length) return false;
      const b1 = bytes[i + 1]!;
      const b2 = bytes[i + 2]!;
      const b3 = bytes[i + 3]!;
      if ((b1 & 0xc0) !== 0x80 || (b2 & 0xc0) !== 0x80 || (b3 & 0xc0) !== 0x80) return false;
      if (b0 === 0xf0 && b1 < 0x90) return false; // overlong
      if (b0 === 0xf4 && b1 >= 0x90) return false; // > U+10FFFF
      i += 4;
    } else {
      return false;
    }
  }
  return true;
}

/**
 * Validates a portable app-bundle relative asset path fail-closed.
 * Enforces identical confinement rules across Linux, macOS, Windows, and Headless Replay v2:
 *  - non-empty, `<= 240` bytes (`-ENAMETOOLONG` above 240, `-EINVAL` on empty)
 *  - strict UTF-8 with zero embedded NUL or ASCII control bytes
 *  - strictly relative POSIX path: forbids leading `/` (`-EACCES`), `\` (`-EACCES`), `:` (`-EACCES`),
 *    `..` segments (`-EACCES`), `.` / empty / trailing `/` segments (`-EINVAL`), and Windows
 *    reserved device names or trailing dot/space (`-EINVAL`)
 */
export function validateAppAssetRelativePath(raw: Uint8Array | string): ValidatedAppAssetPath {
  const bytes = typeof raw === "string" ? new TextEncoder().encode(raw) : raw;
  if (bytes.length === 0) {
    return { ok: false, errno: HOST_ERRNO.EINVAL, message: "asset path must be non-empty" };
  }
  if (bytes.length > HOST_MAX_PATH_BYTES) {
    return { ok: false, errno: HOST_ERRNO.ENAMETOOLONG, message: "asset path exceeds 240 bytes" };
  }
  if (bytes[0] === 0x2f) {
    return { ok: false, errno: HOST_ERRNO.EACCES, message: "absolute asset path is forbidden" };
  }
  for (let i = 0; i < bytes.length; i++) {
    const b = bytes[i]!;
    if (b === 0x00 || b < 0x20 || b === 0x7f) {
      return { ok: false, errno: HOST_ERRNO.EINVAL, message: "asset path contains NUL or control byte" };
    }
    if (b === 0x5c || b === 0x3a) {
      return { ok: false, errno: HOST_ERRNO.EACCES, message: "asset path contains forbidden separator or drive/stream character" };
    }
  }
  if (!isStrictUtf8(bytes)) {
    return { ok: false, errno: HOST_ERRNO.EINVAL, message: "asset path is not valid UTF-8" };
  }
  const path = new TextDecoder("utf-8").decode(bytes);
  if (path.endsWith("/")) {
    return { ok: false, errno: HOST_ERRNO.EINVAL, message: "asset path must not end with '/'" };
  }
  const segments = path.split("/");
  for (let i = 0; i < segments.length; i++) {
    const seg = segments[i]!;
    if (seg.length === 0) {
      return { ok: false, errno: HOST_ERRNO.EINVAL, message: "asset path contains empty segment" };
    }
    if (seg === "..") {
      return { ok: false, errno: HOST_ERRNO.EACCES, message: "parent traversal ('..') is forbidden" };
    }
    if (seg === ".") {
      return { ok: false, errno: HOST_ERRNO.EINVAL, message: "dot segment ('.') is forbidden" };
    }
    if (seg.endsWith(".") || seg.endsWith(" ")) {
      return { ok: false, errno: HOST_ERRNO.EINVAL, message: "segment must not end with '.' or space" };
    }
    const dotIdx = seg.indexOf(".");
    const stem = (dotIdx >= 0 ? seg.slice(0, dotIdx) : seg).toUpperCase();
    if (WIN_RESERVED_DEVICE_NAMES.has(stem)) {
      return { ok: false, errno: HOST_ERRNO.EINVAL, message: `reserved device segment '${seg}' is forbidden` };
    }
  }
  return { ok: true, path, segments };
}

/**
 * Deterministic SHA-256 digest of the opt-in `host-abi-app-v1` extension profile (separate
 * from `computeHostAbiSummaryDigest()`, which remains strictly base v1 `0..32`).
 */
export function computeAppV1ExtensionDigest(): string {
  const payload = JSON.stringify({
    profile: APP_V1_PROFILE_ID,
    slot_start: APP_V1_SLOT_START,
    slot_count: APP_V1_SLOT_COUNT,
    layout: XPLAT_GUI_V1_LAYOUT,
    app_info: HOST_APP_INFO_LAYOUT,
    wire_sizes: HOST_APP_WIRE_SIZES,
    win_flags: HOST_WIN_FLAGS,
    present_flags: HOST_PRESENT_FLAGS,
    mode_ops: HOST_WIN_MODE_OP,
    input_kinds: HOST_INPUT_KIND,
    audio_fmt: HOST_AUDIO_FMT,
    timer_wait_flags: HOST_TIMER_WAIT_FLAGS,
    timer_wake_reason: HOST_TIMER_WAKE_REASON,
    slots: HOST_APP_V1_SLOTS,
  });
  return "sha256:" + createHash("sha256").update(payload).digest("hex");
}

/**
 * Canonical semantics revision digest for `app-v1` runtime contracts (vsync, input, audio, dialogs).
 * Precomputed constant (`sha256(JSON.stringify(semantics))`) to avoid top-level hashing on CLI import.
 */
export const APP_V1_SEMANTICS_REV: string =
  "sha256:3fa17fa21dd5659de25e13c9d621a558d52e2205eb1ed8c4f0fea426cf0123d7";

/**
 * Resolves `allowedHostSlots` against base `host-abi-v1` (`0..32`) plus any opted-in profiles.
 * Fails closed when an `app-v1` slot (`33..46`) is requested without opting into `app-v1`,
 * or when any unknown/reserved slot is named.
 */
export function resolveHostSlotsWithProfiles(
  names: readonly string[],
  activeProfiles?: readonly string[],
): ResolvedHostSlotsResult {
  const allowAppV1 = hasAppV1Profile(activeProfiles);
  const allowGpuV1 = hasGpuV1Profile(activeProfiles);
  if (allowGpuV1 && !allowAppV1) {
    return {
      ok: false,
      code: "host-slot-profile-required",
      message: `profile '${GPU_V1_PROFILE_ID}' requires prerequisite profile '${APP_V1_PROFILE_ID}'`,
    };
  }
  const byName = new Map<string, HostSlotSpec>();
  for (let i = 0; i < HOST_ABI_SLOTS.length; i++) {
    const s = HOST_ABI_SLOTS[i]!;
    byName.set(s.name, s);
  }
  if (allowAppV1) {
    for (let i = 0; i < HOST_APP_V1_SLOTS.length; i++) {
      const s = HOST_APP_V1_SLOTS[i]!;
      byName.set(s.name, s);
    }
  }
  if (allowGpuV1) {
    for (let i = 0; i < HOST_GPU_V1_SLOTS.length; i++) {
      const s = HOST_GPU_V1_SLOTS[i]!;
      byName.set(s.name, s);
    }
  }
  const seen = new Set<string>();
  const resolved: HostSlotSpec[] = [];
  for (let i = 0; i < names.length; i++) {
    const raw = names[i]!.trim();
    if (raw.length === 0) continue;
    const spec = byName.get(raw);
    if (spec === undefined) {
      if (!allowAppV1 && APP_V1_SLOT_BY_NAME.has(raw)) {
        return {
          ok: false,
          code: "host-slot-profile-required",
          message: `host slot '${raw}' requires opt-in profile '${APP_V1_PROFILE_ID}'`,
        };
      }
      if (!allowGpuV1 && GPU_V1_SLOT_BY_NAME.has(raw)) {
        return {
          ok: false,
          code: "host-slot-profile-required",
          message: `host slot '${raw}' requires opt-in profile '${GPU_V1_PROFILE_ID}'`,
        };
      }
      return {
        ok: false,
        code: "host-slot-unknown",
        message: `unknown or reserved host-abi slot '${raw}'`,
      };
    }
    if (!seen.has(spec.name)) {
      seen.add(spec.name);
      resolved.push(spec);
    }
  }
  resolved.sort((a, b) => a.index - b.index);
  return {
    ok: true,
    slots: resolved,
    canonicalNames: resolved.map((s) => s.name),
  };
}

/** Active slot ceiling given opted-in profiles (`33` base v1, `52` `app-v1` / `app-v1`+`gpu-v1`). */
export function activeSlotCountForProfiles(activeProfiles?: readonly string[]): number {
  if (hasAppV1Profile(activeProfiles) && hasGpuV1Profile(activeProfiles)) return APP_V1_MAX_SLOT_END;
  return hasAppV1Profile(activeProfiles) ? APP_V1_MAX_SLOT_END : HOST_ACTIVE_SLOT_COUNT;
}

/**
 * Exact active-slot membership predicate given opted-in profiles:
 *  - base `host-abi-v1`: `0..32`
 *  - `host-abi-app-v1`: `0..46` and `51` (`host_mmap_ro`); `47..50` remain reserved without `gpu-v1`
 *  - `host-abi-app-v1` + `host-abi-gpu-v1`: `0..51`; `52..63` remain trap slots
 */
export function isActiveSlotForProfiles(slotIndex: number, activeProfiles?: readonly string[]): boolean {
  if (!Number.isInteger(slotIndex) || slotIndex < 0) return false;
  if (slotIndex < HOST_ACTIVE_SLOT_COUNT) return true;
  const allowAppV1 = hasAppV1Profile(activeProfiles);
  if (!allowAppV1) return false;
  if (slotIndex >= APP_V1_SLOT_START && slotIndex < APP_V1_SLOT_END) return true;
  if (slotIndex === APP_V1_MMAP_SLOT) return true;
  if (hasGpuV1Profile(activeProfiles) && slotIndex >= GPU_V1_SLOT_START && slotIndex < GPU_V1_SLOT_END) {
    return true;
  }
  return false;
}
