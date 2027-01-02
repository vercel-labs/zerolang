/**
 * Hand-authored verbatim Darwin x86-64 (`darwin-x86_64`) 112 KiB Mach-O container constants
 * and audited pass-through host shim for sealed `host-abi-v1` (all 33 active slots `0..32`).
 *
 * Every shim instruction and trampoline entry is stored verbatim in hex with ZERO runtime
 * code generation. Hard audit ceilings:
 * - Every individual thunk/helper: <= 128 B (max measured: 128 B)
 * - Total audited shim bytes: 3031 B <= 3,584 B
 * - All chunks reside inside the single 4 KiB page 0x1000..0x1FFF.
 */
import { parseHexInput } from "../verify/parse-hex.ts";
import { HOST_ACTIVE_SLOT_COUNT, HOST_TABLE_SLOTS, slotOffset } from "./host-abi.ts";

export const DARWIN_X64_LAYOUT = {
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
  codeSigBytes: 2048,
  totalFileBytes: 0x1c000 + 2048,
} as const;

/**
 * Opt-in `xplat-large-v1` Darwin x86-64 Mach-O layout (256 KiB `core_code` + 1 MiB `core_rodata`,
 * single contiguous `__TEXT` segment `0x00000..0x44000`, `rodataOffsetFromCore = 0x40000`,
 * `__DATA_*` shifted by `+0x128000`).
 */
export const DARWIN_X64_LARGE_LAYOUT = {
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

/** Fixed VA inside `__TEXT` where pinned startup CPUID/XGETBV gates are stamped when `cpuLevel > x86-64-v1`. */
export const DARWIN_X64_CPU_GATE_VA = 0x3800;

/**
 * Hand-authored verbatim Darwin x86-64 startup CPUID/XGETBV gates at `0x3800`.
 * Preserves `LC_MAIN` entry registers (`rdi=argc, rsi=argv, rdx=envp`) and `rbx`,
 * exits `126` via Darwin BSD `SYS_exit` (`0x02000001`) if required hardware features
 * are absent, and tail-jumps to `_start` (`0x1000`) on pass.
 */
export const DARWIN_X64_CPU_GATE_HEX: Readonly<Record<"x86-64-v2" | "x86-64-v3" | "x86-64-v4", string>> = {
  "x86-64-v2": `
    57 56 52 53
    31 c0 0f a2 83 f8 01 72 21
    b8 01 00 00 00 0f a2 81 e1 01 22 98 00 81 f9 01 22 98 00 75 0c
    b8 01 00 00 80 0f a2 f6 c1 01 75 0c
    bf 7e 00 00 00 b8 01 00 00 02 0f 05
    5b 5a 5e 5f e9 bd d7 ff ff
  `,
  "x86-64-v3": `
    57 56 52 53
    31 c0 0f a2 83 f8 07 72 48
    b8 01 00 00 00 0f a2 81 e1 01 32 d8 38 81 f9 01 32 d8 38 75 33
    31 c9 0f 01 d0 83 e0 06 83 f8 06 75 26
    b8 07 00 00 00 31 c9 0f a2 81 e3 28 01 00 00 81 fb 28 01 00 00 75 0f
    b8 01 00 00 80 0f a2 80 e1 21 80 f9 21 74 0c
    bf 7e 00 00 00 b8 01 00 00 02 0f 05
    5b 5a 5e 5f e9 96 d7 ff ff
  `,
  "x86-64-v4": `
    57 56 52 53
    31 c0 0f a2 83 f8 07 72 46
    b8 01 00 00 00 0f a2 81 e1 01 32 d8 38 81 f9 01 32 d8 38 75 31
    31 c9 0f 01 d0 24 e6 3c e6 75 26
    b8 07 00 00 00 31 c9 0f a2 81 e3 28 01 03 d0 81 fb 28 01 03 d0 75 0f
    b8 01 00 00 80 0f a2 80 e1 21 80 f9 21 74 0c
    bf 7e 00 00 00 b8 01 00 00 02 0f 05
    5b 5a 5e 5f e9 98 d7 ff ff
  `,
};

export const DARWIN_X64_MAX_THUNK_BYTES = 128;
export const DARWIN_X64_MAX_TOTAL_SHIM_BYTES = 3584;

export type DarwinX64ShimChunk = {
  readonly name: string;
  readonly va: number;
  readonly slotIndex: number;
  readonly hex: string;
};

export const DARWIN_X64_SHIM_CHUNKS: readonly DarwinX64ShimChunk[] = [
  { name: "_start", va: 0x1000, slotIndex: -1, hex: `
    48 8d 1d f9 af 01 00 c7 03 01 00 00 00 48 89 7b
    08 48 89 73 10 48 89 53 20 31 c9 48 83 3c ca 00
    74 05 48 ff c1 eb f4 48 89 4b 18 48 8d 05 ce 6f
    02 00 48 89 43 28 48 c7 43 30 00 00 01 00 48 83
    e4 f0 e8 19 00 00 00 48 89 df 31 db e8 af 2f 00
    00 89 c7 81 e7 ff 00 00 00 b8 01 00 00 02 0f 05
  ` },
  { name: "_start_init", va: 0x1060, slotIndex: -1, hex: `
    48 8d 3d 99 af 01 00 be 00 40 00 00 ba 01 00 00
    00 b8 4a 00 00 02 0f 05 48 8d 35 81 ef 01 00 31
    c9 89 0c ce 66 c7 44 ce 06 01 00 48 ff c1 48 83
    f9 03 72 ed c7 04 ce ff ff ff ff 66 c7 44 ce 04
    01 00 48 ff c1 48 81 f9 00 04 00 00 72 e6 c3
  ` },
  { name: "check_bsd_err", va: 0x10b0, slotIndex: -1, hex: `
    73 6e 48 89 c1 48 f7 d8 83 f9 23 75 08 48 c7 c0
    f5 ff ff ff c3 83 f9 30 75 08 48 c7 c0 9e ff ff
    ff c3 83 f9 36 75 08 48 c7 c0 98 ff ff ff c3 83
    f9 3c 75 08 48 c7 c0 92 ff ff ff c3 83 f9 3d 75
    08 48 c7 c0 91 ff ff ff c3 83 f9 3e 75 08 48 c7
    c0 d8 ff ff ff c3 83 f9 3f 75 08 48 c7 c0 dc ff
    ff ff c3 83 f9 42 75 08 48 c7 c0 d9 ff ff ff c3
    c3
  ` },
  { name: "resolve_handle", va: 0x1130, slotIndex: -1, hex: `
    41 89 fa 41 81 e2 ff ff 00 00 41 81 fa 00 04 00
    00 73 22 4c 8d 1d b6 ee 01 00 66 43 83 7c d3 06
    01 75 12 89 f8 c1 e8 10 66 43 39 44 d3 04 75 05
    43 8b 04 d3 c3 48 c7 c0 f7 ff ff ff c3
  ` },
  { name: "alloc_handle", va: 0x1170, slotIndex: -1, hex: `
    4c 8d 1d 89 ee 01 00 b9 03 00 00 00 66 41 83 7c
    cb 06 00 74 1b 48 ff c1 48 81 f9 00 04 00 00 72
    eb b8 06 00 00 02 0f 05 48 c7 c0 e8 ff ff ff c3
    41 89 3c cb 66 41 c7 44 cb 06 01 00 41 0f b7 44
    cb 04 c1 e0 10 09 c8 c3
  ` },
  { name: "copy_path_nul", va: 0x11c0, slotIndex: -1, hex: `
    48 85 f6 74 24 48 81 fe f0 00 00 00 77 23 31 c9
    8a 04 0f 84 c0 74 12 88 04 0a 48 ff c1 48 39 f1
    72 ee c6 04 0a 00 31 c0 c3 48 c7 c0 ea ff ff ff
    c3 48 c7 c0 dc ff ff ff c3
  ` },
  { name: "copy_two_paths", va: 0x1200, slotIndex: -1, hex: `
    53 41 54 48 89 d3 49 89 cc 48 8d 15 f0 0d 02 00
    e8 ab ff ff ff 48 85 c0 78 12 48 89 df 4c 89 e6
    48 8d 15 d9 0e 02 00 e8 94 ff ff ff 41 5c 5b c3
  ` },
  { name: "pack_darwin_stat", va: 0x1230, slotIndex: -1, hex: `
    48 8b 47 60 48 89 06 0f b7 47 04 89 c1 81 e1 ff
    0f 00 00 89 4e 08 c1 e8 0c 89 46 0c 48 8b 47 30
    48 89 46 10 48 8b 47 38 48 89 46 18 48 8b 47 20
    48 89 46 20 48 8b 47 28 48 89 46 28 31 c0 c3
  ` },
  { name: "open_flags_xlate", va: 0x1270, slotIndex: -1, hex: `
    f7 c7 0c fe ff ff 75 52 89 f8 83 e0 03 85 c0 74
    49 ff c8 0d 00 00 00 01 f7 c7 10 00 00 00 74 05
    0d 00 02 00 00 f7 c7 20 00 00 00 74 05 0d 00 04
    00 00 f7 c7 40 00 00 00 74 05 0d 08 00 00 00 f7
    c7 80 00 00 00 74 05 0d 00 08 00 00 f7 c7 00 01
    00 00 74 05 0d 00 01 00 00 c3 48 c7 c0 ea ff ff
    ff c3
  ` },
  { name: "fill_sockaddr_darwin", va: 0x12e0, slotIndex: -1, hex: `
    48 8d 05 19 10 02 00 c6 00 10 c6 40 01 02 89 f1
    86 c9 66 89 48 02 89 78 04 48 c7 40 08 00 00 00
    00 c3
  ` },
  { name: "set_sock_nosigpipe", va: 0x1310, slotIndex: -1, hex: `
    4c 8d 15 09 10 02 00 41 c7 02 01 00 00 00 be ff
    ff 00 00 ba 22 10 00 00 41 b8 04 00 00 00 b8 69
    00 00 02 0f 05 c3
  ` },
  { name: "set_sock_reuseaddr", va: 0x1340, slotIndex: -1, hex: `
    4c 8d 15 d9 0f 02 00 be ff ff 00 00 ba 04 00 00
    00 41 b8 04 00 00 00 b8 69 00 00 02 0f 05 c3
  ` },
  { name: "set_sock_nonblock", va: 0x1360, slotIndex: -1, hex: `
    be 04 00 00 00 ba 04 00 00 00 b8 5c 00 00 02 0f
    05 c3
  ` },
  { name: "close_and_ret_err", va: 0x1380, slotIndex: -1, hex: `
    49 89 f1 b8 06 00 00 02 0f 05 4c 89 c8 c3
  ` },
  { name: "host_exit", va: 0x1390, slotIndex: 0, hex: `
    81 e7 ff 00 00 00 b8 01 00 00 02 0f 05
  ` },
  { name: "host_read", va: 0x13a0, slotIndex: 1, hex: `
    e8 8b fd ff ff 48 85 c0 78 0e 89 c7 b8 03 00 00
    02 0f 05 e9 f8 fc ff ff c3
  ` },
  { name: "host_write", va: 0x13c0, slotIndex: 2, hex: `
    e8 6b fd ff ff 48 85 c0 78 0e 89 c7 b8 04 00 00
    02 0f 05 e9 d8 fc ff ff c3
  ` },
  { name: "host_close", va: 0x13e0, slotIndex: 3, hex: `
    89 f9 81 e1 ff ff 00 00 83 f9 03 72 56 81 f9 00
    04 00 00 73 4e 4c 8d 1d 04 ec 01 00 66 41 83 7c
    cb 06 01 75 3e 89 f8 c1 e8 10 66 41 39 44 cb 04
    75 31 41 8b 3c cb 3d ff ff 00 00 74 12 ff c0 66
    41 89 44 cb 04 66 41 c7 44 cb 06 00 00 eb 08 66
    41 c7 44 cb 06 02 00 b8 06 00 00 02 0f 05 e9 6d
    fc ff ff 48 c7 c0 f7 ff ff ff c3
  ` },
  { name: "host_mem_alloc", va: 0x1450, slotIndex: 4, hex: `
    48 85 ff 74 3d 48 81 ff 00 00 00 04 77 3c 48 81
    c7 ff 0f 00 00 48 81 e7 00 f0 ff ff 48 89 fe 31
    ff ba 03 00 00 00 41 ba 02 10 00 00 49 c7 c0 ff
    ff ff ff 45 31 c9 b8 c5 00 00 02 0f 05 e9 1e fc
    ff ff 48 c7 c0 ea ff ff ff c3 48 c7 c0 f4 ff ff
    ff c3
  ` },
  { name: "host_mem_free", va: 0x14b0, slotIndex: 5, hex: `
    48 85 f6 74 1a 48 81 c6 ff 0f 00 00 48 81 e6 00
    f0 ff ff b8 49 00 00 02 0f 05 e9 e1 fb ff ff 48
    c7 c0 ea ff ff ff c3
  ` },
  { name: "host_clock_mono_ns", va: 0x14e0, slotIndex: 6, hex: `
    48 8d 3d 19 0e 02 00 b8 59 00 00 01 0f 05 b8 03
    00 00 01 0f 05 48 8d 0d 04 0e 02 00 8b 31 8b 79
    04 48 f7 e6 48 f7 f7 c3
  ` },
  { name: "host_clock_wall_ns", va: 0x1510, slotIndex: 7, hex: `
    48 8d 3d e9 0d 02 00 31 f6 31 d2 b8 74 00 00 02
    0f 05 48 69 c0 00 ca 9a 3b 89 d2 48 69 d2 e8 03
    00 00 48 01 d0 c3
  ` },
  { name: "host_sleep_ns", va: 0x1540, slotIndex: 8, hex: `
    48 89 f8 31 d2 b9 00 ca 9a 3b 48 f7 f1 4c 8d 05
    ac 0d 02 00 49 89 00 48 89 d0 31 d2 b9 e8 03 00
    00 48 f7 f1 41 89 40 08 31 ff 31 f6 31 d2 45 31
    d2 b8 5d 00 00 02 0f 05 e9 33 fb ff ff
  ` },
  { name: "host_get_random", va: 0x1580, slotIndex: 9, hex: `
    48 81 fe 00 01 00 00 76 05 be 00 01 00 00 49 89
    f1 b8 f4 01 00 02 0f 05 72 04 4c 89 c8 c3 e9 0d
    fb ff ff
  ` },
  { name: "host_sys_info", va: 0x15b0, slotIndex: 10, hex: `
    48 83 fe 0d 72 1e 48 b8 64 61 72 77 69 6e 20 78
    48 89 07 c7 47 08 38 36 5f 36 c6 47 0c 34 b8 0d
    00 00 00 c3 48 c7 c0 de ff ff ff c3
  ` },
  { name: "host_user_name", va: 0x15e0, slotIndex: 11, hex: `
    48 83 fe 04 72 0c c7 07 75 73 65 72 b8 04 00 00
    00 c3 48 c7 c0 de ff ff ff c3
  ` },
  { name: "host_open", va: 0x1600, slotIndex: 12, hex: `
    53 41 54 89 d3 41 89 cc 48 8d 15 f1 09 02 00 e8
    ac fb ff ff 48 85 c0 78 30 89 df e8 50 fc ff ff
    48 85 c0 78 24 48 8d 3d d4 09 02 00 89 c6 44 89
    e2 b8 05 00 00 02 0f 05 e8 73 fa ff ff 48 85 c0
    78 07 89 c7 e8 27 fb ff ff 41 5c 5b c3
  ` },
  { name: "host_stat", va: 0x1650, slotIndex: 13, hex: `
    53 41 54 48 89 d3 41 89 cc 48 8d 15 a0 09 02 00
    e8 5b fb ff ff 48 85 c0 78 3c 48 8d 3d 8f 09 02
    00 48 8d 35 88 0b 02 00 45 85 e4 74 09 b8 52 01
    00 02 0f 05 eb 07 b8 54 01 00 02 0f 05 e8 1e fa
    ff ff 48 85 c0 78 0f 48 8d 3d 62 0b 02 00 48 89
    de e8 8a fb ff ff 41 5c 5b c3
  ` },
  { name: "host_fstat", va: 0x16b0, slotIndex: 14, hex: `
    53 48 89 f3 e8 77 fa ff ff 48 85 c0 78 29 89 c7
    48 8d 35 39 0b 02 00 b8 53 01 00 02 0f 05 e8 dd
    f9 ff ff 48 85 c0 78 0f 48 8d 3d 21 0b 02 00 48
    89 de e8 49 fb ff ff 5b c3
  ` },
  { name: "host_dir_open", va: 0x16f0, slotIndex: 15, hex: `
    48 8d 15 09 09 02 00 e8 c4 fa ff ff 48 85 c0 78
    26 48 8d 3d f8 08 02 00 be 00 00 10 01 31 d2 b8
    05 00 00 02 0f 05 e8 95 f9 ff ff 48 85 c0 78 07
    89 c7 e9 49 fa ff ff c3
  ` },
  { name: "host_dir_read", va: 0x1730, slotIndex: 16, hex: `
    e8 fb f9 ff ff 48 85 c0 78 15 89 c7 4c 8d 15 b5
    10 02 00 b8 58 01 00 02 0f 05 e9 61 f9 ff ff c3
  ` },
  { name: "host_dir_close", va: 0x1750, slotIndex: 17, hex: `
    e9 8b fc ff ff
  ` },
  { name: "host_mkdir", va: 0x1760, slotIndex: 18, hex: `
    53 89 d3 48 8d 15 96 08 02 00 e8 51 fa ff ff 48
    85 c0 78 15 48 8d 3d 85 08 02 00 89 de b8 88 00
    00 02 0f 05 e8 27 f9 ff ff 5b c3
  ` },
  { name: "host_unlink", va: 0x1790, slotIndex: 19, hex: `
    53 89 d3 48 8d 15 66 08 02 00 e8 21 fa ff ff 48
    85 c0 78 21 48 8d 3d 55 08 02 00 83 fb 01 74 09
    b8 0a 00 00 02 0f 05 eb 07 b8 89 00 00 02 0f 05
    e8 eb f8 ff ff 5b c3
  ` },
  { name: "host_rename", va: 0x17d0, slotIndex: 20, hex: `
    e8 2b fa ff ff 48 85 c0 78 1a 48 8d 3d 1f 08 02
    00 48 8d 35 18 09 02 00 b8 80 00 00 02 0f 05 e9
    bc f8 ff ff c3
  ` },
  { name: "host_link", va: 0x1800, slotIndex: 21, hex: `
    53 44 89 c3 e8 f7 f9 ff ff 48 85 c0 78 27 48 8d
    3d eb 07 02 00 48 8d 35 e4 08 02 00 85 db 75 09
    b8 09 00 00 02 0f 05 eb 07 b8 39 00 00 02 0f 05
    e8 7b f8 ff ff 5b c3
  ` },
  { name: "host_utimes", va: 0x1840, slotIndex: 22, hex: `
    53 41 54 48 89 d3 49 89 cc 48 8d 15 b0 07 02 00
    e8 6b f9 ff ff 48 85 c0 78 31 48 8d 35 9f 0a 02
    00 48 89 1e 48 c7 46 08 00 00 00 00 4c 89 66 10
    48 c7 46 18 00 00 00 00 48 8d 3d 81 07 02 00 b8
    8a 00 00 02 0f 05 e8 25 f8 ff ff 41 5c 5b c3
  ` },
  { name: "copy_cstr_out", va: 0x1890, slotIndex: -1, hex: `
    31 c9 80 3c 0f 00 74 05 48 ff c1 eb f5 48 39 d1
    77 18 48 89 c8 31 d2 48 39 c2 73 0d 44 8a 04 17
    44 88 04 16 48 ff c2 eb ee c3 48 c7 c0 de ff ff
    ff c3
  ` },
  { name: "host_getcwd", va: 0x18d0, slotIndex: 23, hex: `
    53 41 54 41 55 48 89 fb 49 89 f4 48 8d 3d 1e 07
    02 00 66 c7 07 2e 00 be 00 00 10 01 31 d2 b8 05
    00 00 02 0f 05 e8 b6 f7 ff ff 48 85 c0 78 4b 49
    89 c5 89 c7 be 32 00 00 00 48 8d 15 f0 1e 02 00
    b8 5c 00 00 02 0f 05 e8 94 f7 ff ff 48 85 c0 78
    1e 44 89 ef b8 06 00 00 02 0f 05 48 8d 3d ce 1e
    02 00 48 89 de 4c 89 e2 e8 53 ff ff ff eb 0b 44
    89 ef 48 89 c6 e8 36 fa ff ff 41 5d 41 5c 5b c3
  ` },
  { name: "host_chmod", va: 0x1950, slotIndex: 24, hex: `
    53 89 d3 48 8d 15 a6 06 02 00 e8 61 f8 ff ff 48
    85 c0 78 15 48 8d 3d 95 06 02 00 89 de b8 0f 00
    00 02 0f 05 e8 37 f7 ff ff 5b c3
  ` },
  { name: "host_seek", va: 0x1980, slotIndex: 25, hex: `
    e8 ab f7 ff ff 48 85 c0 78 0e 89 c7 b8 c7 00 00
    02 0f 05 e9 18 f7 ff ff c3
  ` },
  { name: "tcp_listen_finish", va: 0x19a0, slotIndex: -1, hex: `
    53 41 54 89 fb 41 89 cc 89 f7 89 d6 e8 2f f9 ff
    ff 89 df e8 58 f9 ff ff 89 df e8 a1 f9 ff ff 89
    df e8 7a f9 ff ff 89 df 48 8d 35 31 09 02 00 ba
    10 00 00 00 b8 68 00 00 02 0f 05 e8 d0 f6 ff ff
    48 85 c0 78 1f 89 df 44 89 e6 b8 6a 00 00 02 0f
    05 e8 ba f6 ff ff 48 85 c0 78 09 89 df e8 6e f7
    ff ff eb 0a 89 df 48 89 c6 e8 72 f9 ff ff 41 5c
    5b c3
  ` },
  { name: "host_tcp_listen", va: 0x1a20, slotIndex: 26, hex: `
    44 8b 0f 41 89 f0 41 89 d2 bf 02 00 00 00 be 01
    00 00 00 31 d2 b8 61 00 00 02 0f 05 e8 6f f6 ff
    ff 48 85 c0 78 10 89 c7 44 89 ce 44 89 c2 44 89
    d1 e9 4a ff ff ff c3
  ` },
  { name: "host_tcp_accept", va: 0x1a60, slotIndex: 27, hex: `
    53 e8 ca f6 ff ff 48 85 c0 78 2e 89 c7 31 f6 31
    d2 b8 1e 00 00 02 0f 05 e8 33 f6 ff ff 48 85 c0
    78 17 89 c3 89 df e8 85 f8 ff ff 89 df e8 ce f8
    ff ff 89 df e8 d7 f6 ff ff 5b c3
  ` },
  { name: "host_tcp_connect", va: 0x1aa0, slotIndex: 28, hex: `
    53 41 54 8b 1f 41 89 f4 bf 02 00 00 00 be 01 00
    00 00 31 d2 b8 61 00 00 02 0f 05 e8 f0 f5 ff ff
    48 85 c0 78 45 89 df 44 89 e6 89 c3 e8 0f f8 ff
    ff 89 df e8 38 f8 ff ff 89 df 48 8d 35 1f 08 02
    00 ba 10 00 00 00 b8 62 00 00 02 0f 05 e8 be f5
    ff ff 48 85 c0 78 09 89 df e8 72 f6 ff ff eb 0a
    89 df 48 89 c6 e8 76 f8 ff ff 41 5c 5b c3
  ` },
  { name: "host_tcp_shutdown", va: 0x1b10, slotIndex: 29, hex: `
    e8 1b f6 ff ff 48 85 c0 78 0e 89 c7 b8 86 00 00
    02 0f 05 e9 88 f5 ff ff c3
  ` },
  { name: "host_poll_create", va: 0x1b30, slotIndex: 30, hex: `
    b8 6a 01 00 02 0f 05 e8 74 f5 ff ff 48 85 c0 78
    07 89 c7 e9 28 f6 ff ff c3
  ` },
  { name: "kevent_ctl_one", va: 0x1b50, slotIndex: -1, hex: `
    48 8d 05 a9 07 02 00 89 f6 48 89 30 66 89 50 08
    66 89 48 0a c7 40 0c 00 00 00 00 48 c7 40 10 00
    00 00 00 45 89 c0 4c 89 40 18 48 89 c6 ba 01 00
    00 00 45 31 d2 45 31 c0 45 31 c9 b8 6b 01 00 02
    0f 05 e9 19 f5 ff ff
  ` },
  { name: "kevent_apply_pair", va: 0x1ba0, slotIndex: -1, hex: `
    53 41 54 41 55 41 56 89 fb 41 89 f4 41 89 d5 41
    89 ce b9 02 00 00 00 41 f6 c5 01 74 05 b9 01 00
    00 00 89 df 44 89 e6 ba ff ff ff ff 45 89 f0 e8
    7c ff ff ff b9 02 00 00 00 41 f6 c5 04 74 05 b9
    01 00 00 00 89 df 44 89 e6 ba fe ff ff ff 45 89
    f0 e8 5a ff ff ff 31 c0 41 5e 41 5d 41 5c 5b c3
  ` },
  { name: "host_poll_ctl", va: 0x1c00, slotIndex: 31, hex: `
    53 41 54 41 55 41 56 89 d3 41 89 cc 45 89 c5 83
    fe 02 75 03 45 31 e4 e8 14 f5 ff ff 48 85 c0 78
    1f 41 89 c6 89 df e8 05 f5 ff ff 48 85 c0 78 10
    44 89 f7 89 c6 44 89 e2 44 89 e9 e8 60 ff ff ff
    41 5e 41 5d 41 5c 5b c3
  ` },
  { name: "translate_kevents", va: 0x1c50, slotIndex: -1, hex: `
    48 8d 15 a9 07 02 00 31 c9 48 39 f9 73 49 8b 42
    18 89 06 31 c0 66 83 7a 08 ff 75 03 83 c8 01 66
    83 7a 08 fe 75 03 83 c8 04 66 f7 42 0a 00 80 74
    03 83 c8 10 66 f7 42 0a 00 40 74 03 83 c8 08 89
    46 04 48 c7 46 08 00 00 00 00 48 83 c2 20 48 83
    c6 10 48 ff c1 eb b2 48 89 f8 c3
  ` },
  { name: "host_poll_wait", va: 0x1cb0, slotIndex: 32, hex: `
    53 41 54 41 55 48 89 f3 41 89 d4 41 89 cd 41 83
    fc 20 76 06 41 bc 20 00 00 00 e8 61 f4 ff ff 48
    85 c0 78 56 89 c7 45 31 c9 45 85 ed 78 22 44 89
    e8 31 d2 b9 e8 03 00 00 48 f7 f1 4c 8d 0d 0e 06
    02 00 49 89 01 48 69 d2 40 42 0f 00 49 89 51 08
    31 f6 31 d2 4c 8d 15 f5 06 02 00 45 89 e0 b8 6b
    01 00 02 0f 05 e8 96 f3 ff ff 48 85 c0 7e 0b 48
    89 c7 48 89 de e8 26 ff ff ff 41 5d 41 5c 5b c3
  ` },
];

/**
 * Hand-authored verbatim `xplat-large-v1` overrides for the 29 Darwin x86-64 shim chunks
 * referencing `__DATA_CTX` (`0x144000`), `__DATA_SHIM` (`0x148000`), or `__DATA_SCRATCH`
 * (`0x150000`) via RIP-relative `disp32` (`+0x128000` relative to `xplat-112k-v1`).
 */
export const DARWIN_X64_LARGE_SHIM_OVERRIDES: Readonly<Record<string, string>> = {
  _start: `
    48 8d 1d f9 2f 14 00 c7 03 01 00 00 00 48 89 7b
    08 48 89 73 10 48 89 53 20 31 c9 48 83 3c ca 00
    74 05 48 ff c1 eb f4 48 89 4b 18 48 8d 05 ce ef
    14 00 48 89 43 28 48 c7 43 30 00 00 01 00 48 83
    e4 f0 e8 19 00 00 00 48 89 df 31 db e8 af 2f 00
    00 89 c7 81 e7 ff 00 00 00 b8 01 00 00 02 0f 05
  `,
  _start_init: `
    48 8d 3d 99 2f 14 00 be 00 40 00 00 ba 01 00 00
    00 b8 4a 00 00 02 0f 05 48 8d 35 81 6f 14 00 31
    c9 89 0c ce 66 c7 44 ce 06 01 00 48 ff c1 48 83
    f9 03 72 ed c7 04 ce ff ff ff ff 66 c7 44 ce 04
    01 00 48 ff c1 48 81 f9 00 04 00 00 72 e6 c3
  `,
  resolve_handle: `
    41 89 fa 41 81 e2 ff ff 00 00 41 81 fa 00 04 00
    00 73 22 4c 8d 1d b6 6e 14 00 66 43 83 7c d3 06
    01 75 12 89 f8 c1 e8 10 66 43 39 44 d3 04 75 05
    43 8b 04 d3 c3 48 c7 c0 f7 ff ff ff c3
  `,
  alloc_handle: `
    4c 8d 1d 89 6e 14 00 b9 03 00 00 00 66 41 83 7c
    cb 06 00 74 1b 48 ff c1 48 81 f9 00 04 00 00 72
    eb b8 06 00 00 02 0f 05 48 c7 c0 e8 ff ff ff c3
    41 89 3c cb 66 41 c7 44 cb 06 01 00 41 0f b7 44
    cb 04 c1 e0 10 09 c8 c3
  `,
  copy_two_paths: `
    53 41 54 48 89 d3 49 89 cc 48 8d 15 f0 8d 14 00
    e8 ab ff ff ff 48 85 c0 78 12 48 89 df 4c 89 e6
    48 8d 15 d9 8e 14 00 e8 94 ff ff ff 41 5c 5b c3
  `,
  fill_sockaddr_darwin: `
    48 8d 05 19 90 14 00 c6 00 10 c6 40 01 02 89 f1
    86 c9 66 89 48 02 89 78 04 48 c7 40 08 00 00 00
    00 c3
  `,
  set_sock_nosigpipe: `
    4c 8d 15 09 90 14 00 41 c7 02 01 00 00 00 be ff
    ff 00 00 ba 22 10 00 00 41 b8 04 00 00 00 b8 69
    00 00 02 0f 05 c3
  `,
  set_sock_reuseaddr: `
    4c 8d 15 d9 8f 14 00 be ff ff 00 00 ba 04 00 00
    00 41 b8 04 00 00 00 b8 69 00 00 02 0f 05 c3
  `,
  host_close: `
    89 f9 81 e1 ff ff 00 00 83 f9 03 72 56 81 f9 00
    04 00 00 73 4e 4c 8d 1d 04 6c 14 00 66 41 83 7c
    cb 06 01 75 3e 89 f8 c1 e8 10 66 41 39 44 cb 04
    75 31 41 8b 3c cb 3d ff ff 00 00 74 12 ff c0 66
    41 89 44 cb 04 66 41 c7 44 cb 06 00 00 eb 08 66
    41 c7 44 cb 06 02 00 b8 06 00 00 02 0f 05 e9 6d
    fc ff ff 48 c7 c0 f7 ff ff ff c3
  `,
  host_clock_mono_ns: `
    48 8d 3d 19 8e 14 00 b8 59 00 00 01 0f 05 b8 03
    00 00 01 0f 05 48 8d 0d 04 8e 14 00 8b 31 8b 79
    04 48 f7 e6 48 f7 f7 c3
  `,
  host_clock_wall_ns: `
    48 8d 3d e9 8d 14 00 31 f6 31 d2 b8 74 00 00 02
    0f 05 48 69 c0 00 ca 9a 3b 89 d2 48 69 d2 e8 03
    00 00 48 01 d0 c3
  `,
  host_sleep_ns: `
    48 89 f8 31 d2 b9 00 ca 9a 3b 48 f7 f1 4c 8d 05
    ac 8d 14 00 49 89 00 48 89 d0 31 d2 b9 e8 03 00
    00 48 f7 f1 41 89 40 08 31 ff 31 f6 31 d2 45 31
    d2 b8 5d 00 00 02 0f 05 e9 33 fb ff ff
  `,
  host_open: `
    53 41 54 89 d3 41 89 cc 48 8d 15 f1 89 14 00 e8
    ac fb ff ff 48 85 c0 78 30 89 df e8 50 fc ff ff
    48 85 c0 78 24 48 8d 3d d4 89 14 00 89 c6 44 89
    e2 b8 05 00 00 02 0f 05 e8 73 fa ff ff 48 85 c0
    78 07 89 c7 e8 27 fb ff ff 41 5c 5b c3
  `,
  host_stat: `
    53 41 54 48 89 d3 41 89 cc 48 8d 15 a0 89 14 00
    e8 5b fb ff ff 48 85 c0 78 3c 48 8d 3d 8f 89 14
    00 48 8d 35 88 8b 14 00 45 85 e4 74 09 b8 52 01
    00 02 0f 05 eb 07 b8 54 01 00 02 0f 05 e8 1e fa
    ff ff 48 85 c0 78 0f 48 8d 3d 62 8b 14 00 48 89
    de e8 8a fb ff ff 41 5c 5b c3
  `,
  host_fstat: `
    53 48 89 f3 e8 77 fa ff ff 48 85 c0 78 29 89 c7
    48 8d 35 39 8b 14 00 b8 53 01 00 02 0f 05 e8 dd
    f9 ff ff 48 85 c0 78 0f 48 8d 3d 21 8b 14 00 48
    89 de e8 49 fb ff ff 5b c3
  `,
  host_dir_open: `
    48 8d 15 09 89 14 00 e8 c4 fa ff ff 48 85 c0 78
    26 48 8d 3d f8 88 14 00 be 00 00 10 01 31 d2 b8
    05 00 00 02 0f 05 e8 95 f9 ff ff 48 85 c0 78 07
    89 c7 e9 49 fa ff ff c3
  `,
  host_dir_read: `
    e8 fb f9 ff ff 48 85 c0 78 15 89 c7 4c 8d 15 b5
    90 14 00 b8 58 01 00 02 0f 05 e9 61 f9 ff ff c3
  `,
  host_mkdir: `
    53 89 d3 48 8d 15 96 88 14 00 e8 51 fa ff ff 48
    85 c0 78 15 48 8d 3d 85 88 14 00 89 de b8 88 00
    00 02 0f 05 e8 27 f9 ff ff 5b c3
  `,
  host_unlink: `
    53 89 d3 48 8d 15 66 88 14 00 e8 21 fa ff ff 48
    85 c0 78 21 48 8d 3d 55 88 14 00 83 fb 01 74 09
    b8 0a 00 00 02 0f 05 eb 07 b8 89 00 00 02 0f 05
    e8 eb f8 ff ff 5b c3
  `,
  host_rename: `
    e8 2b fa ff ff 48 85 c0 78 1a 48 8d 3d 1f 88 14
    00 48 8d 35 18 89 14 00 b8 80 00 00 02 0f 05 e9
    bc f8 ff ff c3
  `,
  host_link: `
    53 44 89 c3 e8 f7 f9 ff ff 48 85 c0 78 27 48 8d
    3d eb 87 14 00 48 8d 35 e4 88 14 00 85 db 75 09
    b8 09 00 00 02 0f 05 eb 07 b8 39 00 00 02 0f 05
    e8 7b f8 ff ff 5b c3
  `,
  host_utimes: `
    53 41 54 48 89 d3 49 89 cc 48 8d 15 b0 87 14 00
    e8 6b f9 ff ff 48 85 c0 78 31 48 8d 35 9f 8a 14
    00 48 89 1e 48 c7 46 08 00 00 00 00 4c 89 66 10
    48 c7 46 18 00 00 00 00 48 8d 3d 81 87 14 00 b8
    8a 00 00 02 0f 05 e8 25 f8 ff ff 41 5c 5b c3
  `,
  host_getcwd: `
    53 41 54 41 55 48 89 fb 49 89 f4 48 8d 3d 1e 87
    14 00 66 c7 07 2e 00 be 00 00 10 01 31 d2 b8 05
    00 00 02 0f 05 e8 b6 f7 ff ff 48 85 c0 78 4b 49
    89 c5 89 c7 be 32 00 00 00 48 8d 15 f0 9e 14 00
    b8 5c 00 00 02 0f 05 e8 94 f7 ff ff 48 85 c0 78
    1e 44 89 ef b8 06 00 00 02 0f 05 48 8d 3d ce 9e
    14 00 48 89 de 4c 89 e2 e8 53 ff ff ff eb 0b 44
    89 ef 48 89 c6 e8 36 fa ff ff 41 5d 41 5c 5b c3
  `,
  host_chmod: `
    53 89 d3 48 8d 15 a6 86 14 00 e8 61 f8 ff ff 48
    85 c0 78 15 48 8d 3d 95 86 14 00 89 de b8 0f 00
    00 02 0f 05 e8 37 f7 ff ff 5b c3
  `,
  tcp_listen_finish: `
    53 41 54 89 fb 41 89 cc 89 f7 89 d6 e8 2f f9 ff
    ff 89 df e8 58 f9 ff ff 89 df e8 a1 f9 ff ff 89
    df e8 7a f9 ff ff 89 df 48 8d 35 31 89 14 00 ba
    10 00 00 00 b8 68 00 00 02 0f 05 e8 d0 f6 ff ff
    48 85 c0 78 1f 89 df 44 89 e6 b8 6a 00 00 02 0f
    05 e8 ba f6 ff ff 48 85 c0 78 09 89 df e8 6e f7
    ff ff eb 0a 89 df 48 89 c6 e8 72 f9 ff ff 41 5c
    5b c3
  `,
  host_tcp_connect: `
    53 41 54 8b 1f 41 89 f4 bf 02 00 00 00 be 01 00
    00 00 31 d2 b8 61 00 00 02 0f 05 e8 f0 f5 ff ff
    48 85 c0 78 45 89 df 44 89 e6 89 c3 e8 0f f8 ff
    ff 89 df e8 38 f8 ff ff 89 df 48 8d 35 1f 88 14
    00 ba 10 00 00 00 b8 62 00 00 02 0f 05 e8 be f5
    ff ff 48 85 c0 78 09 89 df e8 72 f6 ff ff eb 0a
    89 df 48 89 c6 e8 76 f8 ff ff 41 5c 5b c3
  `,
  kevent_ctl_one: `
    48 8d 05 a9 87 14 00 89 f6 48 89 30 66 89 50 08
    66 89 48 0a c7 40 0c 00 00 00 00 48 c7 40 10 00
    00 00 00 45 89 c0 4c 89 40 18 48 89 c6 ba 01 00
    00 00 45 31 d2 45 31 c0 45 31 c9 b8 6b 01 00 02
    0f 05 e9 19 f5 ff ff
  `,
  translate_kevents: `
    48 8d 15 a9 87 14 00 31 c9 48 39 f9 73 49 8b 42
    18 89 06 31 c0 66 83 7a 08 ff 75 03 83 c8 01 66
    83 7a 08 fe 75 03 83 c8 04 66 f7 42 0a 00 80 74
    03 83 c8 10 66 f7 42 0a 00 40 74 03 83 c8 08 89
    46 04 48 c7 46 08 00 00 00 00 48 83 c2 20 48 83
    c6 10 48 ff c1 eb b2 48 89 f8 c3
  `,
  host_poll_wait: `
    53 41 54 41 55 48 89 f3 41 89 d4 41 89 cd 41 83
    fc 20 76 06 41 bc 20 00 00 00 e8 61 f4 ff ff 48
    85 c0 78 56 89 c7 45 31 c9 45 85 ed 78 22 44 89
    e8 31 d2 b9 e8 03 00 00 48 f7 f1 4c 8d 0d 0e 86
    14 00 49 89 01 48 69 d2 40 42 0f 00 49 89 51 08
    31 f6 31 d2 4c 8d 15 f5 86 14 00 45 89 e0 b8 6b
    01 00 02 0f 05 e8 96 f3 ff ff 48 85 c0 7e 0b 48
    89 c7 48 89 de e8 26 ff ff ff 41 5d 41 5c 5b c3
  `,
};

/** Returns the audited Darwin x86-64 shim chunk list for `xplat-112k-v1` or `xplat-large-v1`. */
export function darwinX64ShimChunksForLayout(large: boolean): readonly DarwinX64ShimChunk[] {
  if (!large) return DARWIN_X64_SHIM_CHUNKS;
  const out: DarwinX64ShimChunk[] = [];
  for (let i = 0; i < DARWIN_X64_SHIM_CHUNKS.length; i++) {
    const c = DARWIN_X64_SHIM_CHUNKS[i]!;
    const override = DARWIN_X64_LARGE_SHIM_OVERRIDES[c.name];
    out.push(override !== undefined ? { ...c, hex: override } : c);
  }
  return out;
}

/** Parses the pinned verbatim Darwin x86-64 CPU gate for `x86-64-v2/v3/v4` (returns null for `x86-64-v1`). */
export function parseDarwinX64CpuGateBytes(cpuLevel: string): number[] | null {
  if (cpuLevel !== "x86-64-v2" && cpuLevel !== "x86-64-v3" && cpuLevel !== "x86-64-v4") {
    return null;
  }
  const res = parseHexInput(DARWIN_X64_CPU_GATE_HEX[cpuLevel]);
  if (!res.ok) {
    throw new Error(`invalid darwin-x86_64 cpu gate hex for ${cpuLevel}: ${res.error.message}`);
  }
  return res.bytes;
}

/** Verbatim disabled trampoline entry (16 B of `int3` `0xCC` traps). */
export const DARWIN_X64_DISABLED_TRAMPOLINE_HEX =
  "cc cc cc cc cc cc cc cc cc cc cc cc cc cc cc cc";

/** Verbatim enabled 16-byte trampoline entries for active slots 0..32 (`jmp rel32; int3...`). */
export const DARWIN_X64_ENABLED_TRAMPOLINES_HEX: readonly string[] = [
  "e9 9b d3 ff ff cc cc cc cc cc cc cc cc cc cc cc", // slot 0 (host_exit @ 0x1390)
  "e9 bb d3 ff ff cc cc cc cc cc cc cc cc cc cc cc", // slot 1 (host_read @ 0x13a0)
  "e9 eb d3 ff ff cc cc cc cc cc cc cc cc cc cc cc", // slot 2 (host_write @ 0x13c0)
  "e9 1b d4 ff ff cc cc cc cc cc cc cc cc cc cc cc", // slot 3 (host_close @ 0x13e0)
  "e9 9b d4 ff ff cc cc cc cc cc cc cc cc cc cc cc", // slot 4 (host_mem_alloc @ 0x1450)
  "e9 0b d5 ff ff cc cc cc cc cc cc cc cc cc cc cc", // slot 5 (host_mem_free @ 0x14b0)
  "e9 4b d5 ff ff cc cc cc cc cc cc cc cc cc cc cc", // slot 6 (host_clock_mono_ns @ 0x14e0)
  "e9 8b d5 ff ff cc cc cc cc cc cc cc cc cc cc cc", // slot 7 (host_clock_wall_ns @ 0x1510)
  "e9 cb d5 ff ff cc cc cc cc cc cc cc cc cc cc cc", // slot 8 (host_sleep_ns @ 0x1540)
  "e9 1b d6 ff ff cc cc cc cc cc cc cc cc cc cc cc", // slot 9 (host_get_random @ 0x1580)
  "e9 5b d6 ff ff cc cc cc cc cc cc cc cc cc cc cc", // slot 10 (host_sys_info @ 0x15b0)
  "e9 9b d6 ff ff cc cc cc cc cc cc cc cc cc cc cc", // slot 11 (host_user_name @ 0x15e0)
  "e9 cb d6 ff ff cc cc cc cc cc cc cc cc cc cc cc", // slot 12 (host_open @ 0x1600)
  "e9 2b d7 ff ff cc cc cc cc cc cc cc cc cc cc cc", // slot 13 (host_stat @ 0x1650)
  "e9 9b d7 ff ff cc cc cc cc cc cc cc cc cc cc cc", // slot 14 (host_fstat @ 0x16b0)
  "e9 eb d7 ff ff cc cc cc cc cc cc cc cc cc cc cc", // slot 15 (host_dir_open @ 0x16f0)
  "e9 3b d8 ff ff cc cc cc cc cc cc cc cc cc cc cc", // slot 16 (host_dir_read @ 0x1730)
  "e9 6b d8 ff ff cc cc cc cc cc cc cc cc cc cc cc", // slot 17 (host_dir_close @ 0x1750)
  "e9 8b d8 ff ff cc cc cc cc cc cc cc cc cc cc cc", // slot 18 (host_mkdir @ 0x1760)
  "e9 cb d8 ff ff cc cc cc cc cc cc cc cc cc cc cc", // slot 19 (host_unlink @ 0x1790)
  "e9 1b d9 ff ff cc cc cc cc cc cc cc cc cc cc cc", // slot 20 (host_rename @ 0x17d0)
  "e9 5b d9 ff ff cc cc cc cc cc cc cc cc cc cc cc", // slot 21 (host_link @ 0x1800)
  "e9 ab d9 ff ff cc cc cc cc cc cc cc cc cc cc cc", // slot 22 (host_utimes @ 0x1840)
  "e9 4b da ff ff cc cc cc cc cc cc cc cc cc cc cc", // slot 23 (host_getcwd @ 0x18d0)
  "e9 db da ff ff cc cc cc cc cc cc cc cc cc cc cc", // slot 24 (host_chmod @ 0x1950)
  "e9 1b db ff ff cc cc cc cc cc cc cc cc cc cc cc", // slot 25 (host_seek @ 0x1980)
  "e9 cb db ff ff cc cc cc cc cc cc cc cc cc cc cc", // slot 26 (host_tcp_listen @ 0x1a20)
  "e9 1b dc ff ff cc cc cc cc cc cc cc cc cc cc cc", // slot 27 (host_tcp_accept @ 0x1a60)
  "e9 6b dc ff ff cc cc cc cc cc cc cc cc cc cc cc", // slot 28 (host_tcp_connect @ 0x1aa0)
  "e9 eb dc ff ff cc cc cc cc cc cc cc cc cc cc cc", // slot 29 (host_tcp_shutdown @ 0x1b10)
  "e9 1b dd ff ff cc cc cc cc cc cc cc cc cc cc cc", // slot 30 (host_poll_create @ 0x1b30)
  "e9 fb dd ff ff cc cc cc cc cc cc cc cc cc cc cc", // slot 31 (host_poll_ctl @ 0x1c00)
  "e9 bb de ff ff cc cc cc cc cc cc cc cc cc cc cc", // slot 32 (host_poll_wait @ 0x1cb0)
];

export function parseDarwinX64ShimChunkBytes(chunk: DarwinX64ShimChunk): number[] {
  const res = parseHexInput(chunk.hex);
  if (!res.ok) {
    throw new Error(`invalid darwin-x86_64 shim hex in '${chunk.name}': ${res.error.message}`);
  }
  return res.bytes;
}

export type DarwinX64ShimStats = {
  readonly totalAuditedBytes: number;
  readonly maxThunkBytes: number;
  readonly maxThunkName: string;
  readonly chunkCount: number;
  readonly withinCeilings: boolean;
};

export function measureDarwinX64ShimStats(
  chunks: readonly DarwinX64ShimChunk[] = DARWIN_X64_SHIM_CHUNKS,
): DarwinX64ShimStats {
  let total = 0;
  let maxBytes = 0;
  let maxName = "";
  for (let i = 0; i < chunks.length; i++) {
    const c = chunks[i]!;
    const len = parseDarwinX64ShimChunkBytes(c).length;
    total += len;
    if (len > maxBytes) {
      maxBytes = len;
      maxName = c.name;
    }
  }
  return {
    totalAuditedBytes: total,
    maxThunkBytes: maxBytes,
    maxThunkName: maxName,
    chunkCount: chunks.length,
    withinCeilings:
      total <= DARWIN_X64_MAX_TOTAL_SHIM_BYTES && maxBytes <= DARWIN_X64_MAX_THUNK_BYTES,
  };
}

export function darwinX64SlotThunkVa(slotIndex: number): number | null {
  for (let i = 0; i < DARWIN_X64_SHIM_CHUNKS.length; i++) {
    const c = DARWIN_X64_SHIM_CHUNKS[i]!;
    if (c.slotIndex === slotIndex) return c.va;
  }
  return null;
}

function parseTrampHex(label: string, hex: string): number[] {
  const res = parseHexInput(hex);
  if (!res.ok || res.bytes.length !== 16) {
    throw new Error(`invalid darwin-x86_64 trampoline hex for ${label}`);
  }
  return res.bytes;
}

/** Stamps the 1,024-byte 64-slot trampoline table (`0x3C00..0x3FFF`) using verbatim hex entries. */
export function buildDarwinX64Trampolines(enabledSlotIndices: ReadonlySet<number>): Uint8Array {
  const table = new Uint8Array(HOST_TABLE_SLOTS * 16);
  const disabled = parseTrampHex("disabled", DARWIN_X64_DISABLED_TRAMPOLINE_HEX);
  for (let i = 0; i < HOST_TABLE_SLOTS; i++) {
    const entryVa = DARWIN_X64_LAYOUT.coreVa + slotOffset(i);
    const tableOff = entryVa - DARWIN_X64_LAYOUT.trampolineBaseVa;
    const entry =
      i < HOST_ACTIVE_SLOT_COUNT && enabledSlotIndices.has(i)
        ? parseTrampHex(`slot-${String(i)}`, DARWIN_X64_ENABLED_TRAMPOLINES_HEX[i]!)
        : disabled;
    table.set(entry, tableOff);
  }
  return table;
}
