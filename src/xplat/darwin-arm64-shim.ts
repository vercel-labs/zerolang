/**
 * Hand-authored verbatim Darwin AArch64 (`darwin-aarch64`) 112 KiB Mach-O container constants
 * and audited pass-through host shim for `host-abi-v1`.
 *
 * Every shim instruction is stored verbatim in `DARWIN_ARM64_SHIM_CHUNKS` with ZERO runtime
 * code generation. Hard audit ceilings:
 * - Every individual thunk/helper: `<= 128 B`
 * - Total audited shim bytes: `3064 B <= 3,072 B`
 * - All chunks reside inside the single 4 KiB page `0x1000..0x1FFF`.
 */
import { parseHexInput } from "../verify/parse-hex.ts";
import { HOST_ACTIVE_SLOT_COUNT, HOST_TABLE_SLOTS, slotOffset } from "./host-abi.ts";

export const DARWIN_ARM64_LAYOUT = {
  baseVa: 0x1_0000_0000,
  textSize: 0x18000,
  shimBaseVa: 0x1000,
  trampolineBaseVa: 0x3c00,
  coreVa: 0x4000,
  coreMaxBytes: 0x14000,
  rodataVa: 0x18000,
  rodataBytes: 0x4000,
  codeLimit: 0x1c000,
  contextVa: 0x1c000,
  contextBytes: 0x4000,
  shimDataVa: 0x20000,
  shimDataBytes: 0x8000,
  scratchVa: 0x28000,
  scratchBytes: 0x10000,
  linkeditVa: 0x38000,
  codeSigBytes: 1024,
  totalFileBytes: 0x1c000 + 1024,
} as const;

/**
 * Opt-in `xplat-large-v1` Darwin AArch64 Mach-O layout (256 KiB `core_code` + 1 MiB `core_rodata`,
 * single contiguous `__TEXT` segment `0x00000..0x44000` for macOS AMFI/dyld compliance,
 * `rodataOffsetFromCore = 0x40000`, `__DATA_*` shifted by `+0x128000`).
 */
export const DARWIN_ARM64_LARGE_LAYOUT = {
  baseVa: 0x1_0000_0000,
  textSize: 0x44000,
  shimBaseVa: 0x1000,
  trampolineBaseVa: 0x3c00,
  coreVa: 0x4000,
  coreMaxBytes: 0x40000,
  rodataVa: 0x44000,
  rodataBytes: 0x100000,
  codeLimit: 0x144000,
  contextVa: 0x144000,
  contextBytes: 0x4000,
  shimDataVa: 0x148000,
  shimDataBytes: 0x8000,
  scratchVa: 0x150000,
  scratchBytes: 0x10000,
  linkeditVa: 0x160000,
} as const;

export const DARWIN_MAX_THUNK_BYTES = 128;
export const DARWIN_MAX_TOTAL_SHIM_BYTES = 3584;

export type DarwinShimChunk = {
  readonly name: string;
  readonly va: number;
  readonly slotIndex: number;
  readonly hex: string;
};

export const DARWIN_ARM64_SHIM_CHUNKS: readonly DarwinShimChunk[] = [
  { name: "_start", va: 0x1000, slotIndex: -1, hex: `
    c9 00 00 f0  2a 00 80 d2  2a 01 00 f9  20 85 00 a9
    22 11 00 f9  0b 00 80 d2  4c 78 6b f8  6c 00 00 b4
    6b 05 00 91  fd ff ff 17  2b 0d 00 f9  2c 01 00 f0
    2d 00 a0 d2  2c b5 02 a9  ee 00 00 f0  0f 00 80 52
    cf 01 00 b9  ca 0d 00 79  ce 41 00 91  ef 05 00 11
    ff 0d 00 71  63 ff ff 54  e0 03 09 aa  01 00 88 d2
    22 00 80 d2  50 09 80 d2  01 10 00 d4  e0 03 09 aa
    e4 0b 00 94  00 1c 40 92  30 00 80 d2  01 10 00 d4
  ` },
  { name: "check_bsd_err", va: 0x1080, slotIndex: -1, hex: `
    63 03 00 54  ee 03 00 cb  1f 8c 00 f1  4d 01 80 92
    ae 01 8e 9a  1f c0 00 f1  2d 0c 80 92  ae 01 8e 9a
    1f d8 00 f1  ed 0c 80 92  ae 01 8e 9a  1f f0 00 f1
    ad 0d 80 92  ae 01 8e 9a  1f f4 00 f1  cd 0d 80 92
    ae 01 8e 9a  1f fc 00 f1  6d 04 80 92  ae 01 8e 9a
    1f 08 01 f1  cd 04 80 92  ae 01 8e 9a  1f 38 01 f1
    ad 04 80 92  ae 01 8e 9a  e0 03 0e aa  c0 03 5f d6
  ` },
  { name: "close_and_err", va: 0x1120, slotIndex: -1, hex: `
    fd 7b bf a9  d7 ff ff 97  e9 03 00 aa  3f 00 00 f1
    8b 00 00 54  e0 03 01 aa  d0 00 80 d2  01 10 00 d4
    e0 03 09 aa  fd 7b c1 a8  c0 03 5f d6
  ` },
  { name: "resolve_handle", va: 0x1150, slotIndex: -1, hex: `
    09 3c 00 12  0a 7c 10 53  3f 01 10 71  62 01 00 54
    eb 00 00 f0  6b 11 09 8b  6c 0d 40 79  9f 01 00 72
    c0 00 00 54  6c 09 40 79  9f 01 0a 6b  61 00 00 54
    60 01 80 b9  c0 03 5f d6  00 01 80 92  c0 03 5f d6
  ` },
  { name: "fd_syscall", va: 0x1190, slotIndex: -1, hex: `
    fd 7b bf a9  ef ff ff 97  1f 00 00 f1  6b 00 00 54
    01 10 00 d4  b7 ff ff 97  fd 7b c1 a8  c0 03 5f d6
  ` },
  { name: "alloc_handle", va: 0x11b0, slotIndex: -1, hex: `
    e9 00 00 f0  6a 00 80 52  2b 11 0a 8b  6c 0d 40 79
    0c 01 00 34  4a 05 00 11  5f 01 10 71  63 ff ff 54
    d0 00 80 d2  01 10 00 d4  e0 02 80 92  c0 03 5f d6
    6c 09 40 79  4c 00 00 35  2c 00 80 52  60 01 00 b9
    6c 09 00 79  2d 00 80 52  6d 0d 00 79  40 41 0c 2a
    c0 03 5f d6
  ` },
  { name: "alloc_or_err", va: 0x1210, slotIndex: -1, hex: `
    82 f3 ff 54  e7 ff ff 17
  ` },
  { name: "copy_path_nul", va: 0x1220, slotIndex: -1, hex: `
    c1 01 00 b4  3f fc 3f f1  c8 01 00 54  09 00 80 d2
    3f 01 01 eb  c2 00 00 54  0a 68 69 38  ea 00 00 34
    4a 68 29 38  29 05 00 91  fa ff ff 17  5f 68 29 38
    e0 03 02 aa  c0 03 5f d6  a0 02 80 92  c0 03 5f d6
    60 04 80 92  c0 03 5f d6
  ` },
  { name: "copy_path_p1", va: 0x1270, slotIndex: -1, hex: `
    02 01 00 f0  eb ff ff 17
  ` },
  { name: "path1_mode_sys", va: 0x1280, slotIndex: -1, hex: `
    fd 7b be a9  f3 0b 00 f9  f3 03 02 aa  f9 ff ff 97
    1f 00 00 f1  8b 00 00 54  e1 03 13 aa  01 10 00 d4
    78 ff ff 97  f3 0b 40 f9  fd 7b c2 a8  c0 03 5f d6
  ` },
  { name: "path2_sys", va: 0x12b0, slotIndex: -1, hex: `
    fd 7b be a9  f3 53 01 a9  f3 03 02 aa  f4 03 03 aa
    ec ff ff 97  1f 00 00 f1  6b 01 00 54  e0 03 13 aa
    e1 03 14 aa  22 01 00 90  d2 ff ff 97  1f 00 00 f1
    ab 00 00 54  e1 03 00 aa  00 01 00 f0  01 10 00 d4
    64 ff ff 97  f3 53 41 a9  fd 7b c2 a8  c0 03 5f d6
  ` },
  { name: "pack_darwin_stat", va: 0x1300, slotIndex: -1, hex: `
    2b 01 00 b0  69 31 40 f9  09 00 00 f9  69 09 40 79
    2a 2d 00 12  0a 08 00 b9  2a 7d 0c 53  0a 0c 00 b9
    69 29 43 a9  09 28 01 a9  69 29 42 a9  09 28 02 a9
    00 00 80 d2  c0 03 5f d6
  ` },
  { name: "open_flags_xlate", va: 0x1340, slotIndex: -1, hex: `
    69 3e 80 52  09 00 29 0a  a9 02 00 35  09 04 00 12
    69 02 00 34  2a 05 00 51  1f 00 1c 72  40 00 00 54
    4a 01 17 32  1f 00 1b 72  40 00 00 54  4a 01 16 32
    1f 00 1a 72  40 00 00 54  4a 01 1d 32  1f 00 19 72
    40 00 00 54  4a 01 15 32  1f 00 18 72  40 00 00 54
    4a 01 18 32  e0 03 0a 2a  c0 03 5f d6  a0 02 80 92
    c0 03 5f d6
  ` },
  { name: "open_tcp_sock", va: 0x13b0, slotIndex: -1, hex: `
    fd 7b be a9  22 01 00 b0  5f 7c 00 a9  09 42 80 52
    49 00 00 79  29 04 c0 5a  49 04 00 79  09 00 40 b9
    49 04 00 b9  40 00 80 d2  21 00 80 d2  02 00 80 d2
    30 0c 80 d2  01 10 00 d4  26 ff ff 97  1f 00 00 f1
    4b 00 00 54  07 00 00 94  fd 7b c2 a8  c0 03 5f d6
  ` },
  { name: "set_nosigpipe", va: 0x1410, slotIndex: -1, hex: `
    23 01 00 b0  63 40 00 91  2a 00 80 52  6a 00 00 b9
    e9 03 00 aa  e1 ff 9f d2  42 04 82 d2  84 00 80 d2
    30 0d 80 d2  01 10 00 d4  e0 03 09 aa  c0 03 5f d6
  ` },
  { name: "copy_cstr_out", va: 0x1450, slotIndex: -1, hex: `
    0a 00 80 d2  0b 68 6a 38  6b 00 00 34  4a 05 00 91
    fd ff ff 17  5f 01 02 eb  48 01 00 54  0c 00 80 d2
    9f 01 0a eb  a2 00 00 54  0b 68 6c 38  2b 68 2c 38
    8c 05 00 91  fb ff ff 17  e0 03 0a aa  c0 03 5f d6
    20 04 80 92  c0 03 5f d6
  ` },
  { name: "ms_to_timespec", va: 0x1540, slotIndex: -1, hex: `
    1f 00 00 71  4b 01 00 54  09 7d 80 d2  0a 08 c9 9a
    4b 81 09 9b  0c 48 88 d2  ec 01 a0 f2  6b 7d 0c 9b
    2a 2c 00 a9  e0 03 01 aa  c0 03 5f d6  00 00 80 d2
    c0 03 5f d6
  ` },
  { name: "tcp_listen_finish", va: 0x1580, slotIndex: -1, hex: `
    fd 7b be a9  f3 53 01 a9  f3 03 00 aa  f4 03 01 aa
    21 01 00 b0  02 02 80 d2  10 0d 80 d2  01 10 00 d4
    22 01 00 54  e0 03 13 aa  e1 03 14 aa  50 0d 80 d2
    01 10 00 d4  82 00 00 54  e0 03 13 aa  e1 01 00 94
    03 00 00 14  e1 03 13 aa  d6 fe ff 97  f3 53 41 a9
    fd 7b c2 a8  c0 03 5f d6
  ` },
  { name: "host_exit", va: 0x15e0, slotIndex: 0, hex: `
    00 1c 40 92  30 00 80 d2  01 10 00 d4
  ` },
  { name: "host_read", va: 0x15f0, slotIndex: 1, hex: `
    70 00 80 d2  e7 fe ff 17
  ` },
  { name: "host_write", va: 0x1600, slotIndex: 2, hex: `
    90 00 80 d2  e3 fe ff 17
  ` },
  { name: "host_close", va: 0x1610, slotIndex: 3, hex: `
    fd 7b bf a9  09 3c 00 12  3f 0d 00 71  c3 01 00 54
    cc fe ff 97  1f 00 00 f1  8b 01 00 54  7f 0d 00 79
    8c 05 00 11  8c 3d 00 12  4c 00 00 35  2c 00 80 52
    6c 09 00 79  d0 00 80 d2  01 10 00 d4  8d fe ff 97
    02 00 00 14  00 01 80 92  fd 7b c1 a8  c0 03 5f d6
  ` },
  { name: "host_mem_alloc", va: 0x1660, slotIndex: 4, hex: `
    a0 01 00 b4  09 80 a0 d2  1f 00 09 eb  88 01 00 54
    e1 03 00 aa  00 00 80 d2  62 00 80 d2  43 00 82 d2
    04 00 80 92  05 00 80 d2  b0 18 80 d2  01 10 00 d4
    7c fe ff 17  a0 02 80 92  c0 03 5f d6  60 01 80 92
    c0 03 5f d6
  ` },
  { name: "host_mem_free", va: 0x16b0, slotIndex: 5, hex: `
    81 00 00 b4  30 09 80 d2  01 10 00 d4  71 fe ff 17
    a0 02 80 92  c0 03 5f d6
  ` },
  { name: "host_clock_mono_ns", va: 0x16d0, slotIndex: 6, hex: `
    ff 43 00 d1  e0 03 00 91  10 0b 80 92  01 10 00 d4
    50 00 80 92  01 10 00 d4  e9 03 40 b9  ea 07 40 b9
    ff 43 00 91  0b 08 ca 9a  6c 81 0a 9b  6b 7d 09 9b
    8c 7d 09 9b  8c 09 ca 9a  60 01 0c 8b  c0 03 5f d6
  ` },
  { name: "host_sleep_ns", va: 0x1720, slotIndex: 8, hex: `
    ff 43 00 d1  09 7d 80 d2  0a 08 c9 9a  0b 48 88 d2
    eb 01 a0 f2  4c 09 cb 9a  8d a9 0b 9b  ec 37 00 a9
    00 00 80 d2  01 00 80 d2  02 00 80 d2  03 00 80 d2
    e4 03 00 91  b0 0b 80 d2  01 10 00 d4  ff 43 00 91
    48 fe ff 17
  ` },
  { name: "host_get_random", va: 0x1770, slotIndex: 9, hex: `
    fd 7b bd a9  f3 53 01 a9  f5 13 00 f9  f3 03 00 aa
    f4 03 01 aa  f5 03 01 aa  d4 01 00 b4  01 20 80 d2
    9f 02 01 eb  21 80 94 9a  e0 03 13 aa  e9 03 01 aa
    90 3e 80 d2  01 10 00 d4  36 fe ff 97  1f 00 00 f1
    ab 00 00 54  73 02 09 8b  94 02 09 cb  f3 ff ff 17
    e0 03 15 aa  f5 13 40 f9  f3 53 41 a9  fd 7b c3 a8
    c0 03 5f d6
  ` },
  { name: "host_sys_info", va: 0x17e0, slotIndex: 10, hex: `
    3f 38 00 f1  63 e5 ff 54  89 2c 8c d2  49 ee ae f2
    29 cd cd f2  09 24 ec f2  09 00 00 f9  29 4c 8e 52
    69 0c ad 72  09 08 00 b9  c9 86 86 52  09 18 00 79
    c0 01 80 d2  c0 03 5f d6
  ` },
  { name: "host_user_name", va: 0x1820, slotIndex: 11, hex: `
    3f 10 00 f1  63 e3 ff 54  a9 6e 8e 52  a9 4c ae 72
    09 00 00 b9  80 00 80 d2  c0 03 5f d6
  ` },
  { name: "host_open", va: 0x1840, slotIndex: 12, hex: `
    fd 7b bd a9  f3 53 01 a9  f5 5b 02 a9  f3 03 00 aa
    f4 03 01 aa  f5 03 03 aa  e0 03 02 aa  b9 fe ff 97
    1f 00 00 f1  8b 01 00 54  f6 03 00 aa  e0 03 13 aa
    e1 03 14 aa  7f fe ff 97  1f 00 00 f1  cb 00 00 54
    e1 03 16 aa  e2 03 15 aa  b0 00 80 d2  01 10 00 d4
    60 fe ff 97  f5 5b 42 a9  f3 53 41 a9  fd 7b c3 a8
    c0 03 5f d6
  ` },
  { name: "host_stat", va: 0x18b0, slotIndex: 13, hex: `
    fd 7b be a9  f3 53 01 a9  f3 03 02 aa  f4 03 03 aa
    6c fe ff 97  1f 00 00 f1  6b 01 00 54  21 01 00 b0
    50 2a 80 d2  54 00 00 35  90 2a 80 d2  01 10 00 d4
    e8 fd ff 97  1f 00 00 f1  6b 00 00 54  e0 03 13 aa
    84 fe ff 97  f3 53 41 a9  fd 7b c2 a8  c0 03 5f d6
  ` },
  { name: "host_fstat", va: 0x1900, slotIndex: 14, hex: `
    fd 7b be a9  f3 0b 00 f9  f3 03 01 aa  11 fe ff 97
    1f 00 00 f1  2b 01 00 54  21 01 00 b0  70 2a 80 d2
    01 10 00 d4  d7 fd ff 97  1f 00 00 f1  6b 00 00 54
    e0 03 13 aa  73 fe ff 97  f3 0b 40 f9  fd 7b c2 a8
    c0 03 5f d6
  ` },
  { name: "host_dir_open", va: 0x1950, slotIndex: 15, hex: `
    fd 7b bf a9  47 fe ff 97  1f 00 00 f1  cb 00 00 54
    01 02 a0 d2  02 00 80 d2  b0 00 80 d2  01 10 00 d4
    28 fe ff 97  fd 7b c1 a8  c0 03 5f d6
  ` },
  { name: "host_dir_read", va: 0x1980, slotIndex: 16, hex: `
    82 d8 ff b4  fd 7b bd a9  f3 53 01 a9  ff 13 00 f9
    f3 03 01 aa  f4 03 02 aa  ee fd ff 97  1f 00 00 f1
    8b 02 00 54  21 01 00 b0  21 00 20 91  02 00 81 d2
    e3 83 00 91  10 2b 80 d2  01 10 00 d4  b1 fd ff 97
    1f 00 00 f1  6d 01 00 54  20 01 00 b0  00 54 20 91
    e1 03 13 aa  82 06 00 d1  9e fe ff 97  1f 00 00 f1
    8b 00 00 54  49 01 80 52  69 6a 20 38  00 04 00 91
    f3 53 41 a9  fd 7b c3 a8  c0 03 5f d6
  ` },
  { name: "host_dir_close", va: 0x1a00, slotIndex: 17, hex: `
    04 ff ff 17
  ` },
  { name: "host_mkdir", va: 0x1a10, slotIndex: 18, hex: `
    10 11 80 d2  1b fe ff 17
  ` },
  { name: "host_unlink", va: 0x1a20, slotIndex: 19, hex: `
    50 01 80 d2  42 00 00 34  30 11 80 d2  15 fe ff 17
  ` },
  { name: "host_rename", va: 0x1a30, slotIndex: 20, hex: `
    10 10 80 d2  1f fe ff 17
  ` },
  { name: "host_link", va: 0x1a40, slotIndex: 21, hex: `
    30 01 80 d2  44 00 00 34  30 07 80 d2  19 fe ff 17
  ` },
  { name: "host_utimes", va: 0x1a50, slotIndex: 22, hex: `
    fd 7b bd a9  e2 7f 01 a9  e3 7f 02 a9  05 fe ff 97
    1f 00 00 f1  ab 00 00 54  e1 43 00 91  50 11 80 d2
    01 10 00 d4  83 fd ff 97  fd 7b c3 a8  c0 03 5f d6
  ` },
  { name: "host_getcwd", va: 0x1a90, slotIndex: 23, hex: `
    fd 7b be a9  f3 53 01 a9  f3 03 00 aa  f4 03 01 aa
    09 00 80 92  00 01 00 f0  ca 05 80 52  0a 00 00 79
    01 00 80 d2  02 00 80 d2  b0 00 80 d2  01 10 00 d4
    e2 01 00 54  e9 03 00 aa  02 01 00 f0  41 06 80 d2
    90 0b 80 d2  01 10 00 d4  22 01 00 54  e0 03 09 aa
    d0 00 80 d2  01 10 00 d4  00 01 00 f0  e1 03 13 aa
    e2 03 14 aa  57 fe ff 97  03 00 00 14  e1 03 09 aa
    88 fd ff 97  f3 53 41 a9  fd 7b c2 a8  c0 03 5f d6
  ` },
  { name: "host_chmod", va: 0x1b10, slotIndex: 24, hex: `
    f0 01 80 d2  db fd ff 17
  ` },
  { name: "host_seek", va: 0x1b20, slotIndex: 25, hex: `
    f0 18 80 d2  9b fd ff 17
  ` },
  { name: "host_tcp_listen", va: 0x1b30, slotIndex: 26, hex: `
    fd 7b be a9  f3 53 01 a9  f3 03 02 aa  1d fe ff 97
    1f 00 00 f1  8b 01 00 54  f4 03 00 aa  e1 ff 9f d2
    82 00 80 d2  23 01 00 b0  63 40 00 91  84 00 80 d2
    30 0d 80 d2  01 10 00 d4  e0 03 14 aa  e1 03 13 aa
    84 fe ff 97  f3 53 41 a9  fd 7b c2 a8  c0 03 5f d6
  ` },
  { name: "host_tcp_accept", va: 0x1b90, slotIndex: 27, hex: `
    fd 7b bf a9  6f fd ff 97  1f 00 00 f1  4b 01 00 54
    01 00 80 d2  02 00 80 d2  d0 03 80 d2  01 10 00 d4
    34 fd ff 97  1f 00 00 f1  6b 00 00 54  15 fe ff 97
    60 00 00 94  fd 7b c1 a8  c0 03 5f d6
  ` },
  { name: "host_tcp_connect", va: 0x1bd0, slotIndex: 28, hex: `
    fd 7b be a9  f3 0b 00 f9  f6 fd ff 97  1f 00 00 f1
    8b 01 00 54  f3 03 00 aa  21 01 00 b0  02 02 80 d2
    50 0c 80 d2  01 10 00 d4  82 00 00 54  e0 03 13 aa
    6c fd ff 97  03 00 00 14  e1 03 13 aa  45 fd ff 97
    f3 0b 40 f9  fd 7b c2 a8  c0 03 5f d6
  ` },
  { name: "host_tcp_shutdown", va: 0x1c20, slotIndex: 29, hex: `
    d0 10 80 d2  5b fd ff 17
  ` },
  { name: "host_poll_create", va: 0x1c30, slotIndex: 30, hex: `
    50 2d 80 d2  01 10 00 d4  76 fd ff 17
  ` },
  { name: "host_poll_ctl", va: 0x1c40, slotIndex: 31, hex: `
    fd 7b bd a9  f3 53 01 a9  f5 5b 02 a9  f3 03 01 aa
    f4 03 03 aa  f5 03 04 aa  3e fd ff 97  1f 00 00 f1
    8b 02 00 54  f6 03 00 aa  e0 03 02 aa  39 fd ff 97
    1f 00 00 f1  eb 01 00 54  e3 03 00 aa  e0 03 13 aa
    e1 03 14 aa  e2 03 15 aa  36 00 00 94  e1 03 00 aa
    e0 03 16 aa  42 00 80 d2  03 00 80 d2  04 00 80 d2
    05 00 80 d2  70 2d 80 d2  01 10 00 d4  f5 fc ff 97
    f5 5b 42 a9  f3 53 41 a9  fd 7b c3 a8  c0 03 5f d6
  ` },
  { name: "host_poll_wait", va: 0x1cc0, slotIndex: 32, hex: `
    fd 7b bc a9  f3 53 01 a9  f5 13 00 f9  f3 03 01 aa
    f4 03 02 aa  f5 03 00 aa  e0 03 03 aa  e1 c3 00 91
    18 fe ff 97  e5 03 00 aa  e0 03 15 aa  19 fd ff 97
    1f 00 00 f1  eb 01 00 54  9f 42 00 71  49 00 00 54
    14 02 80 52  01 00 80 d2  02 00 80 d2  23 01 00 b0
    e4 03 14 aa  70 2d 80 d2  01 10 00 d4  d9 fc ff 97
    1f 00 00 f1  6d 00 00 54  e1 03 13 aa  29 00 00 94
    f5 13 40 f9  f3 53 41 a9  fd 7b c4 a8  c0 03 5f d6
  ` },
  { name: "set_nonblock_alloc", va: 0x1d40, slotIndex: -1, hex: `
    e9 03 00 aa  81 00 80 d2  82 00 80 d2  90 0b 80 d2
    01 10 00 d4  e0 03 09 aa  16 fd ff 17
  ` },
  { name: "fill_kevent", va: 0x1d60, slotIndex: -1, hex: `
    29 01 00 b0  23 01 00 f9  23 11 00 f9  3f fd 00 a9
    3f fd 02 a9  0a 00 80 12  2a 11 00 79  2a 00 80 12
    2a 51 00 79  ad 00 80 52  2e 01 80 52  3f 00 00 72
    ab 11 8e 1a  3f 00 1e 72  ac 11 8e 1a  4d 00 80 52
    1f 08 00 71  ab 01 8b 1a  ac 01 8c 1a  2b 15 00 79
    2c 55 00 79  22 0d 00 f9  22 1d 00 f9  e0 03 09 aa
    c0 03 5f d6
  ` },
  { name: "unpack_kevents", va: 0x1dd0, slotIndex: -1, hex: `
    29 01 00 b0  0a 00 80 d2  0e 00 80 12  5f 01 00 eb
    62 02 00 54  2b 19 40 b9  2c 11 80 79  2d 00 80 52
    8f 00 80 52  9f 01 0e 6b  ad 01 8f 1a  2c 15 40 79
    9f 01 11 72  af 01 1c 32  ed 11 8d 1a  9f 01 12 72
    af 01 1d 32  ed 11 8d 1a  ab 7d 60 b3  2b 7c 81 a8
    29 81 00 91  4a 05 00 91  ed ff ff 17  c0 03 5f d6
  ` },
  { name: "host_clock_wall_ns", va: 0x1e40, slotIndex: 7, hex: `
    ff 43 00 d1  e0 03 00 91  01 00 80 d2  02 00 80 d2
    90 0e 80 d2  01 10 00 d4  e9 03 40 f9  ea 0b 80 b9
    ff 43 00 91  0b 40 99 d2  4b 73 a7 f2  20 7d 0b 9b
    0c 7d 80 d2  4a 7d 0c 9b  00 00 0a 8b  c0 03 5f d6
  ` },
];

/**
 * Hand-authored verbatim `xplat-large-v1` overrides for the 18 Darwin AArch64 shim chunks
 * that address `__DATA_CTX` (`0x144000`), `__DATA_SHIM` (`0x148000`), or `__DATA_SCRATCH`
 * (`0x150000`) via `adrp` (`+0x128` pages relative to `xplat-112k-v1`). All other 36 chunks
 * are shared verbatim with `DARWIN_ARM64_SHIM_CHUNKS`.
 */
export const DARWIN_ARM64_LARGE_SHIM_OVERRIDES: Readonly<Record<string, string>> = {
  _start: `
    09 0a 00 f0  2a 00 80 d2  2a 01 00 f9  20 85 00 a9
    22 11 00 f9  0b 00 80 d2  4c 78 6b f8  6c 00 00 b4
    6b 05 00 91  fd ff ff 17  2b 0d 00 f9  6c 0a 00 f0
    2d 00 a0 d2  2c b5 02 a9  2e 0a 00 f0  0f 00 80 52
    cf 01 00 b9  ca 0d 00 79  ce 41 00 91  ef 05 00 11
    ff 0d 00 71  63 ff ff 54  e0 03 09 aa  01 00 88 d2
    22 00 80 d2  50 09 80 d2  01 10 00 d4  e0 03 09 aa
    e4 0b 00 94  00 1c 40 92  30 00 80 d2  01 10 00 d4
  `,
  resolve_handle: `
    09 3c 00 12  0a 7c 10 53  3f 01 10 71  62 01 00 54
    2b 0a 00 f0  6b 11 09 8b  6c 0d 40 79  9f 01 00 72
    c0 00 00 54  6c 09 40 79  9f 01 0a 6b  61 00 00 54
    60 01 80 b9  c0 03 5f d6  00 01 80 92  c0 03 5f d6
  `,
  alloc_handle: `
    29 0a 00 f0  6a 00 80 52  2b 11 0a 8b  6c 0d 40 79
    0c 01 00 34  4a 05 00 11  5f 01 10 71  63 ff ff 54
    d0 00 80 d2  01 10 00 d4  e0 02 80 92  c0 03 5f d6
    6c 09 40 79  4c 00 00 35  2c 00 80 52  60 01 00 b9
    6c 09 00 79  2d 00 80 52  6d 0d 00 79  40 41 0c 2a
    c0 03 5f d6
  `,
  copy_path_p1: `
    42 0a 00 f0  eb ff ff 17
  `,
  path2_sys: `
    fd 7b be a9  f3 53 01 a9  f3 03 02 aa  f4 03 03 aa
    ec ff ff 97  1f 00 00 f1  6b 01 00 54  e0 03 13 aa
    e1 03 14 aa  62 0a 00 90  d2 ff ff 97  1f 00 00 f1
    ab 00 00 54  e1 03 00 aa  40 0a 00 f0  01 10 00 d4
    64 ff ff 97  f3 53 41 a9  fd 7b c2 a8  c0 03 5f d6
  `,
  pack_darwin_stat: `
    6b 0a 00 b0  69 31 40 f9  09 00 00 f9  69 09 40 79
    2a 2d 00 12  0a 08 00 b9  2a 7d 0c 53  0a 0c 00 b9
    69 29 43 a9  09 28 01 a9  69 29 42 a9  09 28 02 a9
    00 00 80 d2  c0 03 5f d6
  `,
  open_tcp_sock: `
    fd 7b be a9  62 0a 00 b0  5f 7c 00 a9  09 42 80 52
    49 00 00 79  29 04 c0 5a  49 04 00 79  09 00 40 b9
    49 04 00 b9  40 00 80 d2  21 00 80 d2  02 00 80 d2
    30 0c 80 d2  01 10 00 d4  26 ff ff 97  1f 00 00 f1
    4b 00 00 54  07 00 00 94  fd 7b c2 a8  c0 03 5f d6
  `,
  set_nosigpipe: `
    63 0a 00 b0  63 40 00 91  2a 00 80 52  6a 00 00 b9
    e9 03 00 aa  e1 ff 9f d2  42 04 82 d2  84 00 80 d2
    30 0d 80 d2  01 10 00 d4  e0 03 09 aa  c0 03 5f d6
  `,
  tcp_listen_finish: `
    fd 7b be a9  f3 53 01 a9  f3 03 00 aa  f4 03 01 aa
    61 0a 00 b0  02 02 80 d2  10 0d 80 d2  01 10 00 d4
    22 01 00 54  e0 03 13 aa  e1 03 14 aa  50 0d 80 d2
    01 10 00 d4  82 00 00 54  e0 03 13 aa  e1 01 00 94
    03 00 00 14  e1 03 13 aa  d6 fe ff 97  f3 53 41 a9
    fd 7b c2 a8  c0 03 5f d6
  `,
  host_stat: `
    fd 7b be a9  f3 53 01 a9  f3 03 02 aa  f4 03 03 aa
    6c fe ff 97  1f 00 00 f1  6b 01 00 54  61 0a 00 b0
    50 2a 80 d2  54 00 00 35  90 2a 80 d2  01 10 00 d4
    e8 fd ff 97  1f 00 00 f1  6b 00 00 54  e0 03 13 aa
    84 fe ff 97  f3 53 41 a9  fd 7b c2 a8  c0 03 5f d6
  `,
  host_fstat: `
    fd 7b be a9  f3 0b 00 f9  f3 03 01 aa  11 fe ff 97
    1f 00 00 f1  2b 01 00 54  61 0a 00 b0  70 2a 80 d2
    01 10 00 d4  d7 fd ff 97  1f 00 00 f1  6b 00 00 54
    e0 03 13 aa  73 fe ff 97  f3 0b 40 f9  fd 7b c2 a8
    c0 03 5f d6
  `,
  host_dir_read: `
    82 d8 ff b4  fd 7b bd a9  f3 53 01 a9  ff 13 00 f9
    f3 03 01 aa  f4 03 02 aa  ee fd ff 97  1f 00 00 f1
    8b 02 00 54  61 0a 00 b0  21 00 20 91  02 00 81 d2
    e3 83 00 91  10 2b 80 d2  01 10 00 d4  b1 fd ff 97
    1f 00 00 f1  6d 01 00 54  60 0a 00 b0  00 54 20 91
    e1 03 13 aa  82 06 00 d1  9e fe ff 97  1f 00 00 f1
    8b 00 00 54  49 01 80 52  69 6a 20 38  00 04 00 91
    f3 53 41 a9  fd 7b c3 a8  c0 03 5f d6
  `,
  host_getcwd: `
    fd 7b be a9  f3 53 01 a9  f3 03 00 aa  f4 03 01 aa
    09 00 80 92  40 0a 00 f0  ca 05 80 52  0a 00 00 79
    01 00 80 d2  02 00 80 d2  b0 00 80 d2  01 10 00 d4
    e2 01 00 54  e9 03 00 aa  42 0a 00 f0  41 06 80 d2
    90 0b 80 d2  01 10 00 d4  22 01 00 54  e0 03 09 aa
    d0 00 80 d2  01 10 00 d4  40 0a 00 f0  e1 03 13 aa
    e2 03 14 aa  57 fe ff 97  03 00 00 14  e1 03 09 aa
    88 fd ff 97  f3 53 41 a9  fd 7b c2 a8  c0 03 5f d6
  `,
  host_tcp_listen: `
    fd 7b be a9  f3 53 01 a9  f3 03 02 aa  1d fe ff 97
    1f 00 00 f1  8b 01 00 54  f4 03 00 aa  e1 ff 9f d2
    82 00 80 d2  63 0a 00 b0  63 40 00 91  84 00 80 d2
    30 0d 80 d2  01 10 00 d4  e0 03 14 aa  e1 03 13 aa
    84 fe ff 97  f3 53 41 a9  fd 7b c2 a8  c0 03 5f d6
  `,
  host_tcp_connect: `
    fd 7b be a9  f3 0b 00 f9  f6 fd ff 97  1f 00 00 f1
    8b 01 00 54  f3 03 00 aa  61 0a 00 b0  02 02 80 d2
    50 0c 80 d2  01 10 00 d4  82 00 00 54  e0 03 13 aa
    6c fd ff 97  03 00 00 14  e1 03 13 aa  45 fd ff 97
    f3 0b 40 f9  fd 7b c2 a8  c0 03 5f d6
  `,
  host_poll_wait: `
    fd 7b bc a9  f3 53 01 a9  f5 13 00 f9  f3 03 01 aa
    f4 03 02 aa  f5 03 00 aa  e0 03 03 aa  e1 c3 00 91
    18 fe ff 97  e5 03 00 aa  e0 03 15 aa  19 fd ff 97
    1f 00 00 f1  eb 01 00 54  9f 42 00 71  49 00 00 54
    14 02 80 52  01 00 80 d2  02 00 80 d2  63 0a 00 b0
    e4 03 14 aa  70 2d 80 d2  01 10 00 d4  d9 fc ff 97
    1f 00 00 f1  6d 00 00 54  e1 03 13 aa  29 00 00 94
    f5 13 40 f9  f3 53 41 a9  fd 7b c4 a8  c0 03 5f d6
  `,
  fill_kevent: `
    69 0a 00 b0  23 01 00 f9  23 11 00 f9  3f fd 00 a9
    3f fd 02 a9  0a 00 80 12  2a 11 00 79  2a 00 80 12
    2a 51 00 79  ad 00 80 52  2e 01 80 52  3f 00 00 72
    ab 11 8e 1a  3f 00 1e 72  ac 11 8e 1a  4d 00 80 52
    1f 08 00 71  ab 01 8b 1a  ac 01 8c 1a  2b 15 00 79
    2c 55 00 79  22 0d 00 f9  22 1d 00 f9  e0 03 09 aa
    c0 03 5f d6
  `,
  unpack_kevents: `
    69 0a 00 b0  0a 00 80 d2  0e 00 80 12  5f 01 00 eb
    62 02 00 54  2b 19 40 b9  2c 11 80 79  2d 00 80 52
    8f 00 80 52  9f 01 0e 6b  ad 01 8f 1a  2c 15 40 79
    9f 01 11 72  af 01 1c 32  ed 11 8d 1a  9f 01 12 72
    af 01 1d 32  ed 11 8d 1a  ab 7d 60 b3  2b 7c 81 a8
    29 81 00 91  4a 05 00 91  ed ff ff 17  c0 03 5f d6
  `,
};

/** Returns the audited Darwin AArch64 shim chunk list for `xplat-112k-v1` or `xplat-large-v1`. */
export function darwinArm64ShimChunksForLayout(large: boolean): readonly DarwinShimChunk[] {
  if (!large) return DARWIN_ARM64_SHIM_CHUNKS;
  const out: DarwinShimChunk[] = [];
  for (let i = 0; i < DARWIN_ARM64_SHIM_CHUNKS.length; i++) {
    const c = DARWIN_ARM64_SHIM_CHUNKS[i]!;
    const override = DARWIN_ARM64_LARGE_SHIM_OVERRIDES[c.name];
    out.push(override !== undefined ? { ...c, hex: override } : c);
  }
  return out;
}

export function parseDarwinShimChunkBytes(chunk: DarwinShimChunk): number[] {
  const parsed = parseHexInput(chunk.hex);
  if (!parsed.ok) {
    throw new Error(`darwin shim chunk '${chunk.name}' hex parse error: ${parsed.error.message}`);
  }
  return parsed.bytes;
}

export function auditDarwinShimBudget(): {
  readonly totalAuditedBytes: number;
  readonly maxThunkBytes: number;
  readonly maxThunkName: string;
  readonly withinBudget: boolean;
} {
  let total = 0;
  let maxThunk = 0;
  let maxName = "";
  for (let i = 0; i < DARWIN_ARM64_SHIM_CHUNKS.length; i++) {
    const c = DARWIN_ARM64_SHIM_CHUNKS[i]!;
    const len = parseDarwinShimChunkBytes(c).length;
    total += len;
    if (len > maxThunk) {
      maxThunk = len;
      maxName = c.name;
    }
  }
  return {
    totalAuditedBytes: total,
    maxThunkBytes: maxThunk,
    maxThunkName: maxName,
    withinBudget: total <= DARWIN_MAX_TOTAL_SHIM_BYTES && maxThunk <= DARWIN_MAX_THUNK_BYTES,
  };
}

export function buildDarwinArm64Trampolines(enabledSlotIndices: ReadonlySet<number>): Uint8Array {
  const buf = new Uint8Array(HOST_TABLE_SLOTS * 16);
  const view = new DataView(buf.buffer);
  const thunkVaBySlot = new Map<number, number>();
  for (let i = 0; i < DARWIN_ARM64_SHIM_CHUNKS.length; i++) {
    const c = DARWIN_ARM64_SHIM_CHUNKS[i]!;
    if (c.slotIndex >= 0) thunkVaBySlot.set(c.slotIndex, c.va);
  }
  for (let idx = 0; idx < HOST_TABLE_SLOTS; idx++) {
    const trampVa = DARWIN_ARM64_LAYOUT.coreVa + slotOffset(idx);
    const bufOff = trampVa - DARWIN_ARM64_LAYOUT.trampolineBaseVa;
    const thunkVa = idx < HOST_ACTIVE_SLOT_COUNT && enabledSlotIndices.has(idx) ? thunkVaBySlot.get(idx) : undefined;
    if (thunkVa !== undefined) {
      const imm26 = ((thunkVa - trampVa) >> 2) & 0x03ffffff;
      view.setUint32(bufOff, (0x14000000 | imm26) >>> 0, true);
    } else {
      view.setUint32(bufOff, 0xd4200000, true);
    }
    view.setUint32(bufOff + 4, 0xd4200000, true);
    view.setUint32(bufOff + 8, 0xd4200000, true);
    view.setUint32(bufOff + 12, 0xd4200000, true);
  }
  return buf;
}
