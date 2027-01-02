/**
 * Hand-authored verbatim Linux AArch64 (`linux-aarch64`) 112 KiB PIE ELF64 container template
 * and audited pass-through host shim for sealed `host-abi-v1` (all 33 active slots `0..32`).
 *
 * Every machine-code byte in this file is stored verbatim in hex; nothing assembles, synthesizes,
 * or rewrites instructions. `packLinuxArm64PortableElf` stamps verbatim header, shim, enabled/trap
 * trampoline entries, core, and rodata bytes into fixed offsets.
 *
 * Fixed virtual & file layout (`xplat-112k-v1`, file size = `0x1C000` = 114,688 B):
 *   0x0000..0x011F  ELF64 header (64 B, EM_AARCH64=0xB7) + 4 program headers (224 B)
 *   0x1000..0x1FFF  Audited AArch64 host shim (2704 B <= 3,072 B; every chunk <= 128 B)
 *   0x3C00..0x3FFF  64-slot direct trampoline table (`slot i` at `0x3FF0 - 16*i`)
 *   0x4000..0x17FFF `core_main` (80 KiB RX, padded with `brk #0` = `0xD4200000`)
 *   0x18000..0x1BFFF `core_rodata` (16 KiB R, padded with `0x00`)
 *   VM 0x20000..0x23FFF `HostContext` (16 KiB, RW -> `PROT_READ` after init)
 *   VM 0x24000..0x2BFFF `shim_state`  (32 KiB RW: 1024x8 B handle table at 0x24000, scratch at 0x26000)
 *   VM 0x2C000..0x3BFFF `scratch`     (64 KiB RW core scratch)
 */
import { parseHexInput } from "../verify/parse-hex.ts";
import { HOST_ACTIVE_SLOT_COUNT, HOST_TABLE_SLOTS, slotOffset } from "./host-abi.ts";

/** Plan v3 §5 hard audited byte ceilings. */
export const LINUX_ARM64_MAX_THUNK_BYTES = 128;
export const LINUX_ARM64_MAX_TOTAL_SHIM_BYTES = 3072;

export const LINUX_ARM64_FILE_BYTES = 0x1c000;
export const LINUX_ARM64_CORE_VA = 0x4000;
export const LINUX_ARM64_CORE_MAX_BYTES = 0x14000;
export const LINUX_ARM64_RODATA_VA = 0x18000;
export const LINUX_ARM64_RODATA_MAX_BYTES = 0x4000;
export const LINUX_ARM64_TRAMPOLINE_BASE = 0x3c00;

/**
 * Opt-in `xplat-large-v1` Linux AArch64 container constants (256 KiB code + 1 MiB rodata).
 * Keeps all 45 audited shim chunks at `0x1000..0x1FFF` and data at `0x20000..0x3BFFF` verbatim,
 * placing trampolines at `0x3FC00..0x3FFFF`, `core_main` at `0x40000..0x7FFFF`, and
 * `core_rodata` at `0x80000..0x17FFFF` (`rodataOffsetFromCore = 0x40000`, 16 KiB aligned).
 */
export const LINUX_ARM64_LARGE_SHIM_FILE_BYTES = 0x8000;
export const LINUX_ARM64_LARGE_CORE_SEG_VA = 0x3c000;
export const LINUX_ARM64_LARGE_CORE_SEG_OFF = 0x8000;
export const LINUX_ARM64_LARGE_CORE_SEG_BYTES = 0x44000;
export const LINUX_ARM64_LARGE_TRAMPOLINE_BASE = 0x3fc00;
export const LINUX_ARM64_LARGE_CORE_VA = 0x40000;
export const LINUX_ARM64_LARGE_CORE_MAX_BYTES = 0x40000;
export const LINUX_ARM64_LARGE_RODATA_VA = 0x80000;
export const LINUX_ARM64_LARGE_RODATA_OFF = 0x4c000;
export const LINUX_ARM64_LARGE_RODATA_MAX_BYTES = 0x100000;
export const LINUX_ARM64_LARGE_FILE_BYTES = 0x14c000;

/** Verbatim 4-byte AArch64 bridge at `0x4000` (`b +0x3c000 -> 0x40000`) for `xplat-large-v1`. */
export const LINUX_ARM64_LARGE_ENTRY_BRIDGE_HEX = "00 f0 00 14";

/** Fixed VA inside RX shim region where the pinned `AT_HWCAP` gate for `armv8.2-a` lives. */
export const LINUX_ARM64_CPU_GATE_VA = 0x3800;

/**
 * Hand-authored verbatim Linux AArch64 `AT_HWCAP` startup gate for `armv8.2-a` at `0x3800`.
 * Walks `[sp]` (`argc`, `argv`, `envp`, `auxv`), locates `AT_HWCAP` (`16`), verifies
 * `HWCAP_CRC32 (1<<7) | HWCAP_ASIMDDP (1<<20)` (`0x00100080`), exits `126` via
 * `exit_group` (`x8=94`) on failure, and branches to `_start` (`0x1000`) on pass.
 */
export const LINUX_ARM64_CPU_GATE_V82_HEX = `
  e9 03 40 f9  ea 23 00 91  4a 0d 09 8b  4a 21 00 91
  4b 85 40 f8  eb ff ff b5  4b 31 c1 a8  0b 01 00 b4
  7f 41 00 f1  a1 ff ff 54  0d 10 80 d2  0d 02 a0 f2
  8c 01 0d 8a  9f 01 0d eb  80 00 00 54  c0 0f 80 d2
  c8 0b 80 d2  01 00 00 d4  ee f5 ff 17
`;

export type LinuxArm64ShimChunk = {
  readonly name: string;
  readonly va: number;
  readonly slotIndex: number; // -1 for startup/helper, 0..32 for slot thunks
  readonly hex: string;
};

/** Verbatim ELF64 PIE header (e_machine = EM_AARCH64 = 0xB7) + 4 program headers (288 B at offset 0x0000). */
export const LINUX_ARM64_ELF_HEADER_HEX = `
; === ELF64 Header (64 B, 0x0000..0x003F) ===
7f 45 4c 46 02 01 01 00  00 00 00 00 00 00 00 00  ; e_ident: ELF64 LSB v1
03 00 b7 00 01 00 00 00                           ; e_type=ET_DYN, e_machine=EM_AARCH64(0xB7), e_version=1
00 10 00 00 00 00 00 00                           ; e_entry = 0x1000
40 00 00 00 00 00 00 00                           ; e_phoff = 64
00 00 00 00 00 00 00 00                           ; e_shoff = 0
00 00 00 00 40 00 38 00  04 00 00 00 00 00 00 00  ; e_flags=0, ehsize=64, phentsize=56, phnum=4

; === Phdr 0: PT_LOAD (PF_R | PF_X, 0x0000..0x17FFF) ===
01 00 00 00 05 00 00 00                           ; PT_LOAD, PF_R|PF_X
00 00 00 00 00 00 00 00                           ; p_offset = 0x0
00 00 00 00 00 00 00 00                           ; p_vaddr  = 0x0
00 00 00 00 00 00 00 00                           ; p_paddr  = 0x0
00 80 01 00 00 00 00 00                           ; p_filesz = 0x18000
00 80 01 00 00 00 00 00                           ; p_memsz  = 0x18000
00 10 00 00 00 00 00 00                           ; p_align  = 0x1000

; === Phdr 1: PT_LOAD (PF_R, core_rodata 0x18000..0x1BFFF) ===
01 00 00 00 04 00 00 00                           ; PT_LOAD, PF_R
00 80 01 00 00 00 00 00                           ; p_offset = 0x18000
00 80 01 00 00 00 00 00                           ; p_vaddr  = 0x18000
00 80 01 00 00 00 00 00                           ; p_paddr  = 0x18000
00 40 00 00 00 00 00 00                           ; p_filesz = 0x4000
00 40 00 00 00 00 00 00                           ; p_memsz  = 0x4000
00 10 00 00 00 00 00 00                           ; p_align  = 0x1000

; === Phdr 2: PT_LOAD (PF_R | PF_W, BSS 0x20000..0x3BFFF, 112 KiB) ===
01 00 00 00 06 00 00 00                           ; PT_LOAD, PF_R|PF_W
00 c0 01 00 00 00 00 00                           ; p_offset = 0x1C000
00 00 02 00 00 00 00 00                           ; p_vaddr  = 0x20000
00 00 02 00 00 00 00 00                           ; p_paddr  = 0x20000
00 00 00 00 00 00 00 00                           ; p_filesz = 0
00 c0 01 00 00 00 00 00                           ; p_memsz  = 0x1C000
00 10 00 00 00 00 00 00                           ; p_align  = 0x1000

; === Phdr 3: PT_GNU_STACK (PF_R | PF_W, NX stack) ===
51 e5 74 64 06 00 00 00                           ; PT_GNU_STACK, PF_R|PF_W
00 00 00 00 00 00 00 00                           ; p_offset = 0
00 00 00 00 00 00 00 00                           ; p_vaddr  = 0
00 00 00 00 00 00 00 00                           ; p_paddr  = 0
00 00 00 00 00 00 00 00                           ; p_filesz = 0
00 00 00 00 00 00 00 00                           ; p_memsz  = 0
10 00 00 00 00 00 00 00                           ; p_align  = 16
`;

/** Verbatim hand-authored `_start` + shared helpers + all 33 audited slot thunks (`0..32`). */
export const LINUX_ARM64_SHIM_CHUNKS: readonly LinuxArm64ShimChunk[] = [
  { name: "_start", va: 0x1000, slotIndex: -1, hex: `
    e9 00 00 f0  2a 00 80 52  2a 01 00 b9  ea 03 40 f9
    2a 05 00 f9  eb 23 00 91  2b 09 00 f9  6c 0d 0a 8b
    8c 21 00 91  2c 11 00 f9  0d 00 80 d2  8e 79 6d f8
    6e 00 00 b4  ad 05 00 91  fd ff ff 17  2d 0d 00 f9
    4a 01 00 f0  2a 15 00 f9  2b 00 a0 d2  2b 19 00 f9
    08 00 00 94  e0 00 00 f0  ea 0b 00 94  00 1c 40 92
    c8 0b 80 d2  01 00 00 d4
  ` },
  { name: "_start_init", va: 0x1070, slotIndex: -1, hex: `
    21 01 00 b0  21 00 0a 91  29 00 80 d2  29 00 00 f9
    a0 01 80 d2  02 00 80 d2  03 01 80 d2  c8 10 80 d2
    01 00 00 d4  e0 00 00 f0  01 00 88 d2  22 00 80 d2
    48 1c 80 d2  01 00 00 d4  09 01 00 f0  0a 00 80 52
    2b 00 80 52  2c 0d 0a 8b  8a 01 00 b9  8b 0d 00 79
    4a 05 00 11  5f 0d 00 71  63 ff ff 54  0d 00 80 12
    2c 0d 0a 8b  8d 01 00 b9  8b 09 00 79  4a 05 00 11
    5f 01 10 71  63 ff ff 54  c0 03 5f d6
  ` },
  { name: "resolve_handle", va: 0x10f0, slotIndex: -1, hex: `
    09 3c 00 12  0a 7c 10 53  3f 01 10 71  62 01 00 54
    0b 01 00 f0  6b 0d 09 8b  6c 0d 40 79  9f 05 00 71
    c1 00 00 54  6c 09 40 79  9f 01 0a 6b  61 00 00 54
    60 01 80 b9  c0 03 5f d6  00 01 80 92  c0 03 5f d6
  ` },
  { name: "alloc_handle", va: 0x1130, slotIndex: -1, hex: `
    09 01 00 f0  6a 00 80 52  2b 0d 0a 8b  6c 0d 40 79
    0c 01 00 34  4a 05 00 11  5f 01 10 71  63 ff ff 54
    28 07 80 d2  01 00 00 d4  e0 02 80 92  c0 03 5f d6
    60 01 00 b9  2d 00 80 52  6d 0d 00 79  6c 09 40 79
    40 41 0c 2a  c0 03 5f d6
  ` },
  { name: "copy_path_nul", va: 0x1180, slotIndex: -1, hex: `
    c1 01 00 b4  3f c0 03 f1  c8 01 00 54  09 00 80 d2
    3f 01 01 eb  c2 00 00 54  0a 68 69 38  ea 00 00 34
    4a 68 29 38  29 05 00 91  fa ff ff 17  5f 68 29 38
    00 00 80 d2  c0 03 5f d6  a0 02 80 92  c0 03 5f d6
    60 04 80 92  c0 03 5f d6
  ` },
  { name: "copy_two_paths", va: 0x11d0, slotIndex: -1, hex: `
    fd 7b be a9  f3 53 01 a9  f3 03 02 aa  f4 03 03 aa
    22 01 00 b0  e7 ff ff 97  c0 00 f8 b7  e0 03 13 aa
    e1 03 14 aa  22 01 00 b0  42 00 04 91  e1 ff ff 97
    f3 53 41 a9  fd 7b c2 a8  c0 03 5f d6
  ` },
  { name: "pack_host_stat", va: 0x1210, slotIndex: -1, hex: `
    09 18 40 f9  29 00 00 f9  09 10 40 b9  2a 2d 00 12
    2a 08 00 b9  2a 7d 0c 53  2a 0c 00 b9  09 a8 45 a9
    29 28 01 a9  09 a8 44 a9  29 28 02 a9  00 00 80 d2
    c0 03 5f d6
  ` },
  { name: "open_flags_xlate", va: 0x1250, slotIndex: -1, hex: `
    69 3e 80 12  1f 00 09 6a  21 02 00 54  09 04 00 12
    e9 01 00 34  29 05 00 51  29 01 0d 32  40 00 20 36
    29 01 1a 32  40 00 28 36  29 01 17 32  40 00 30 36
    29 01 16 32  40 00 38 36  29 01 19 32  40 00 40 36
    29 01 11 32  e0 03 09 2a  c0 03 5f d6  a0 02 80 92
    c0 03 5f d6
  ` },
  { name: "fill_sockaddr", va: 0x12b0, slotIndex: -1, hex: `
    29 01 00 b0  29 01 0a 91  4a 00 80 52  2a 01 00 79
    2a 04 c0 5a  2a 05 00 79  20 05 00 b9  3f 05 00 f9
    e0 03 09 aa  c0 03 5f d6
  ` },
  { name: "set_reuseaddr", va: 0x12e0, slotIndex: -1, hex: `
    23 01 00 b0  63 40 0a 91  29 00 80 52  69 00 00 b9
    21 00 80 d2  42 00 80 d2  84 00 80 d2  08 1a 80 d2
    01 00 00 d4  c0 03 5f d6
  ` },
  { name: "close_and_ret_err", va: 0x1310, slotIndex: -1, hex: `
    e9 03 00 aa  e0 03 01 aa  28 07 80 d2  01 00 00 d4
    e0 03 09 aa  c0 03 5f d6
  ` },
  { name: "host_exit", va: 0x1330, slotIndex: 0, hex: `
    00 1c 40 92  c8 0b 80 d2  01 00 00 d4
  ` },
  { name: "host_read", va: 0x1340, slotIndex: 1, hex: `
    fd 7b bf a9  6b ff ff 97  60 00 f8 b7  e8 07 80 d2
    01 00 00 d4  fd 7b c1 a8  c0 03 5f d6
  ` },
  { name: "host_write", va: 0x1360, slotIndex: 2, hex: `
    fd 7b bf a9  63 ff ff 97  60 00 f8 b7  08 08 80 d2
    01 00 00 d4  fd 7b c1 a8  c0 03 5f d6
  ` },
  { name: "host_close", va: 0x1380, slotIndex: 3, hex: `
    09 3c 00 12  0a 7c 10 53  3f 0d 00 71  03 03 00 54
    3f 01 10 71  c2 02 00 54  0b 01 00 f0  6b 0d 09 8b
    6c 0d 40 79  9f 05 00 71  21 02 00 54  6c 09 40 79
    9f 01 0a 6b  c1 01 00 54  60 01 80 b9  ed ff 9f 52
    5f 01 0d 6b  a0 00 00 54  4a 05 00 11  6a 09 00 79
    7f 0d 00 79  03 00 00 14  4d 00 80 52  6d 0d 00 79
    28 07 80 d2  01 00 00 d4  c0 03 5f d6  00 01 80 92
    c0 03 5f d6
  ` },
  { name: "host_mem_alloc", va: 0x1400, slotIndex: 4, hex: `
    c0 01 00 b4  09 80 a0 d2  1f 00 09 eb  a8 01 00 54
    01 fc 3f 91  21 cc 74 92  00 00 80 d2  62 00 80 d2
    43 04 80 d2  04 00 80 92  05 00 80 d2  c8 1b 80 d2
    01 00 00 d4  c0 03 5f d6  a0 02 80 92  c0 03 5f d6
    60 01 80 92  c0 03 5f d6
  ` },
  { name: "host_mem_free", va: 0x1450, slotIndex: 5, hex: `
    c1 00 00 b4  21 fc 3f 91  21 cc 74 92  e8 1a 80 d2
    01 00 00 d4  c0 03 5f d6  a0 02 80 92  c0 03 5f d6
  ` },
  { name: "host_clock_mono_ns", va: 0x1470, slotIndex: 6, hex: `
    20 00 80 d2  21 01 00 b0  21 00 0a 91  28 0e 80 d2
    01 00 00 d4  29 01 00 b0  29 01 0a 91  2a 2d 40 a9
    0c 40 99 d2  4c 73 a7 f2  40 2d 0c 9b  c0 03 5f d6
  ` },
  { name: "host_clock_wall_ns", va: 0x14a0, slotIndex: 7, hex: `
    00 00 80 d2  21 01 00 b0  21 00 0a 91  28 0e 80 d2
    01 00 00 d4  29 01 00 b0  29 01 0a 91  2a 2d 40 a9
    0c 40 99 d2  4c 73 a7 f2  40 2d 0c 9b  c0 03 5f d6
  ` },
  { name: "host_sleep_ns", va: 0x14d0, slotIndex: 8, hex: `
    0a 40 99 d2  4a 73 a7 f2  09 08 ca 9a  2b 81 0a 9b
    20 01 00 b0  00 00 0a 91  09 2c 00 a9  01 00 80 d2
    a8 0c 80 d2  01 00 00 d4  c0 03 5f d6
  ` },
  { name: "host_get_random", va: 0x1500, slotIndex: 9, hex: `
    02 00 80 d2  c8 22 80 d2  01 00 00 d4  c0 03 5f d6
  ` },
  { name: "host_sys_info", va: 0x1510, slotIndex: 10, hex: `
    3f 34 00 f1  a3 01 00 54  89 2d 8d d2  c9 ad ae f2
    09 0f c4 f2  29 2c ec f2  09 00 00 f9  49 6e 8c 52
    09 cd a6 72  09 08 00 b9  89 06 80 52  09 30 00 39
    a0 01 80 d2  c0 03 5f d6  20 04 80 92  c0 03 5f d6
  ` },
  { name: "host_user_name", va: 0x1550, slotIndex: 11, hex: `
    3f 10 00 f1  c3 00 00 54  a9 6e 8e 52  a9 4c ae 72
    09 00 00 b9  80 00 80 d2  c0 03 5f d6  20 04 80 92
    c0 03 5f d6
  ` },
  { name: "host_open", va: 0x1580, slotIndex: 12, hex: `
    fd 7b be a9  f3 53 01 a9  f3 03 02 2a  f4 03 03 2a
    22 01 00 b0  fb fe ff 97  80 01 f8 b7  e0 03 13 2a
    2c ff ff 97  20 01 f8 b7  e2 03 00 2a  60 0c 80 92
    21 01 00 b0  e3 03 14 2a  08 07 80 d2  01 00 00 d4
    40 00 f8 b7  db fe ff 97  f3 53 41 a9  fd 7b c2 a8
    c0 03 5f d6
  ` },
  { name: "host_stat", va: 0x15e0, slotIndex: 13, hex: `
    fd 7b be a9  f3 53 01 a9  f3 03 02 aa  f4 03 03 2a
    22 01 00 b0  e3 fe ff 97  e0 01 f8 b7  60 0c 80 92
    21 01 00 b0  22 00 08 91  09 00 80 d2  0a 20 80 d2
    9f 02 00 71  43 01 89 9a  e8 09 80 d2  01 00 00 d4
    a0 00 f8 b7  20 01 00 b0  00 00 08 91  e1 03 13 aa
    f8 fe ff 97  f3 53 41 a9  fd 7b c2 a8  c0 03 5f d6
  ` },
  { name: "host_fstat", va: 0x1640, slotIndex: 14, hex: `
    fd 7b be a9  f3 0b 00 f9  f3 03 01 aa  a9 fe ff 97
    40 01 f8 b7  21 01 00 b0  21 00 08 91  08 0a 80 d2
    01 00 00 d4  a0 00 f8 b7  20 01 00 b0  00 00 08 91
    e1 03 13 aa  e7 fe ff 97  f3 0b 40 f9  fd 7b c2 a8
    c0 03 5f d6
  ` },
  { name: "host_dir_open", va: 0x1690, slotIndex: 15, hex: `
    fd 7b bf a9  22 01 00 b0  ba fe ff 97  40 01 f8 b7
    60 0c 80 92  21 01 00 b0  02 00 88 52  02 01 a0 72
    03 00 80 d2  08 07 80 d2  01 00 00 d4  40 00 f8 b7
    9c fe ff 97  fd 7b c1 a8  c0 03 5f d6
  ` },
  { name: "host_dir_read", va: 0x16d0, slotIndex: 16, hex: `
    fd 7b bf a9  87 fe ff 97  60 00 f8 b7  a8 07 80 d2
    01 00 00 d4  fd 7b c1 a8  c0 03 5f d6
  ` },
  { name: "host_dir_close", va: 0x16f0, slotIndex: 17, hex: `
    24 ff ff 17
  ` },
  { name: "host_mkdir", va: 0x1700, slotIndex: 18, hex: `
    fd 7b be a9  f3 0b 00 f9  f3 03 02 2a  22 01 00 b0
    9c fe ff 97  c0 00 f8 b7  60 0c 80 92  21 01 00 b0
    e2 03 13 2a  48 04 80 d2  01 00 00 d4  f3 0b 40 f9
    fd 7b c2 a8  c0 03 5f d6
  ` },
  { name: "host_unlink", va: 0x1740, slotIndex: 19, hex: `
    fd 7b be a9  f3 0b 00 f9  f3 03 02 2a  22 01 00 b0
    8c fe ff 97  20 01 f8 b7  60 0c 80 92  21 01 00 b0
    09 40 80 d2  0a 00 80 d2  7f 06 00 71  22 01 8a 9a
    68 04 80 d2  01 00 00 d4  f3 0b 40 f9  fd 7b c2 a8
    c0 03 5f d6
  ` },
  { name: "host_rename", va: 0x1790, slotIndex: 20, hex: `
    fd 7b bf a9  8f fe ff 97  e0 00 f8 b7  60 0c 80 92
    21 01 00 b0  62 0c 80 92  23 00 04 91  c8 04 80 d2
    01 00 00 d4  fd 7b c1 a8  c0 03 5f d6
  ` },
  { name: "host_link", va: 0x17c0, slotIndex: 21, hex: `
    fd 7b be a9  f3 0b 00 f9  f3 03 04 2a  81 fe ff 97
    e0 01 f8 b7  33 01 00 35  60 0c 80 92  21 01 00 b0
    62 0c 80 92  23 00 04 91  04 00 80 d2  a8 04 80 d2
    01 00 00 d4  06 00 00 14  20 01 00 b0  61 0c 80 92
    02 00 04 91  88 04 80 d2  01 00 00 d4  f3 0b 40 f9
    fd 7b c2 a8  c0 03 5f d6
  ` },
  { name: "host_utimes", va: 0x1820, slotIndex: 22, hex: `
    fd 7b be a9  f3 53 01 a9  f3 03 02 aa  f4 03 03 aa
    22 01 00 b0  53 fe ff 97  20 01 f8 b7  21 01 00 b0
    22 00 0a 91  53 7c 00 a9  54 7c 01 a9  60 0c 80 92
    03 00 80 d2  08 0b 80 d2  01 00 00 d4  f3 53 41 a9
    fd 7b c2 a8  c0 03 5f d6
  ` },
  { name: "host_getcwd", va: 0x1870, slotIndex: 23, hex: `
    28 02 80 d2  01 00 00 d4  1f 00 00 f1  4d 00 00 54
    00 04 00 d1  c0 03 5f d6
  ` },
  { name: "host_chmod", va: 0x1890, slotIndex: 24, hex: `
    fd 7b be a9  f3 0b 00 f9  f3 03 02 2a  22 01 00 b0
    38 fe ff 97  e0 00 f8 b7  60 0c 80 92  21 01 00 b0
    e2 03 13 2a  03 00 80 d2  a8 06 80 d2  01 00 00 d4
    f3 0b 40 f9  fd 7b c2 a8  c0 03 5f d6
  ` },
  { name: "host_seek", va: 0x18d0, slotIndex: 25, hex: `
    fd 7b bf a9  07 fe ff 97  60 00 f8 b7  c8 07 80 d2
    01 00 00 d4  fd 7b c1 a8  c0 03 5f d6
  ` },
  { name: "tcp_listen_finish", va: 0x18f0, slotIndex: -1, hex: `
    fd 7b be a9  f3 53 01 a9  f3 03 00 2a  f4 03 03 2a
    e0 03 01 2a  e1 03 02 2a  6a fe ff 97  e0 03 13 2a
    74 fe ff 97  e0 03 13 2a  21 01 00 b0  21 00 0a 91
    02 02 80 d2  08 19 80 d2  01 00 00 d4  20 01 f8 b7
    e0 03 13 2a  e1 03 14 2a  28 19 80 d2  01 00 00 d4
    80 00 f8 b7  e0 03 13 2a  fa fd ff 97  03 00 00 14
    e1 03 13 2a  6f fe ff 97  f3 53 41 a9  fd 7b c2 a8
    c0 03 5f d6
  ` },
  { name: "host_tcp_listen", va: 0x1970, slotIndex: 26, hex: `
    09 00 40 b9  ea 03 01 2a  eb 03 02 2a  40 00 80 d2
    21 00 81 52  01 01 a0 72  02 00 80 d2  c8 18 80 d2
    01 00 00 d4  a0 00 f8 b7  e1 03 09 2a  e2 03 0a 2a
    e3 03 0b 2a  d3 ff ff 17  c0 03 5f d6
  ` },
  { name: "host_tcp_accept", va: 0x19b0, slotIndex: 27, hex: `
    fd 7b bf a9  cf fd ff 97  20 01 f8 b7  01 00 80 d2
    02 00 80 d2  03 00 81 52  03 01 a0 72  48 1e 80 d2
    01 00 00 d4  40 00 f8 b7  d6 fd ff 97  fd 7b c1 a8
    c0 03 5f d6
  ` },
  { name: "host_tcp_connect", va: 0x19f0, slotIndex: 28, hex: `
    fd 7b be a9  f3 53 01 a9  13 00 40 b9  f4 03 01 2a
    40 00 80 d2  21 00 80 52  01 01 a0 72  02 00 80 d2
    c8 18 80 d2  01 00 00 d4  20 02 f8 b7  e9 03 00 2a
    e0 03 13 2a  e1 03 14 2a  f3 03 09 2a  21 fe ff 97
    e1 03 00 aa  e0 03 13 2a  02 02 80 d2  68 19 80 d2
    01 00 00 d4  80 00 f8 b7  e0 03 13 2a  b9 fd ff 97
    03 00 00 14  e1 03 13 2a  2e fe ff 97  f3 53 41 a9
    fd 7b c2 a8  c0 03 5f d6
  ` },
  { name: "host_tcp_shutdown", va: 0x1a70, slotIndex: 29, hex: `
    fd 7b bf a9  9f fd ff 97  60 00 f8 b7  48 1a 80 d2
    01 00 00 d4  fd 7b c1 a8  c0 03 5f d6
  ` },
  { name: "host_poll_create", va: 0x1a90, slotIndex: 30, hex: `
    fd 7b bf a9  00 01 a0 52  88 02 80 d2  01 00 00 d4
    40 00 f8 b7  a3 fd ff 97  fd 7b c1 a8  c0 03 5f d6
  ` },
  { name: "host_poll_ctl", va: 0x1ab0, slotIndex: 31, hex: `
    fd 7b be a9  f3 53 01 a9  29 01 00 b0  29 01 0a 91
    23 01 00 b9  3f 05 00 b9  ea 03 04 2a  2a 05 00 f9
    f3 03 01 2a  f4 03 02 2a  86 fd ff 97  a0 01 f8 b7
    e9 03 00 2a  e0 03 14 2a  f4 03 09 2a  81 fd ff 97
    00 01 f8 b7  e2 03 00 2a  e0 03 14 2a  e1 03 13 2a
    23 01 00 b0  63 00 0a 91  a8 02 80 d2  01 00 00 d4
    f3 53 41 a9  fd 7b c2 a8  c0 03 5f d6
  ` },
  { name: "host_poll_wait", va: 0x1b20, slotIndex: 32, hex: `
    fd 7b be a9  f3 0b 00 f9  f3 03 01 aa  09 04 80 52
    5f 80 00 71  42 90 89 9a  6e fd ff 97  c0 02 f8 b7
    21 01 00 b0  21 00 0c 91  04 00 80 d2  05 01 80 d2
    c8 02 80 d2  01 00 00 d4  1f 00 00 f1  cd 01 00 54
    09 00 80 d2  2a 01 00 b0  4a 01 0c 91  4b 09 40 b9
    6b 02 00 b9  4b 01 40 b9  6b 06 00 b9  7f 06 00 f9
    4a 41 00 91  73 42 00 91  29 05 00 91  3f 01 00 eb
    e3 fe ff 54  f3 0b 40 f9  fd 7b c2 a8  c0 03 5f d6
  ` },
];

/** Parses a verbatim Linux AArch64 shim chunk's hex bytes. */
export function parseLinuxArm64ShimChunkBytes(chunk: LinuxArm64ShimChunk): number[] {
  const res = parseHexInput(chunk.hex);
  if (!res.ok) {
    throw new Error(`invalid linux-aarch64 shim hex in '${chunk.name}': ${res.error.message}`);
  }
  return res.bytes;
}

export type LinuxArm64ShimStats = {
  readonly totalAuditedBytes: number;
  readonly maxThunkBytes: number;
  readonly maxThunkName: string;
  readonly chunkCount: number;
  readonly withinCeilings: boolean;
};

/** Measures audited Linux AArch64 shim byte counts against the hard §5 ceilings. */
export function measureLinuxArm64ShimStats(
  chunks: readonly LinuxArm64ShimChunk[] = LINUX_ARM64_SHIM_CHUNKS,
): LinuxArm64ShimStats {
  let total = 0;
  let maxBytes = 0;
  let maxName = "";
  for (let i = 0; i < chunks.length; i++) {
    const c = chunks[i]!;
    const len = parseLinuxArm64ShimChunkBytes(c).length;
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
      total <= LINUX_ARM64_MAX_TOTAL_SHIM_BYTES && maxBytes <= LINUX_ARM64_MAX_THUNK_BYTES,
  };
}

/** Looks up the fixed virtual address of active slot `slotIndex` (`0..32`). */
export function linuxArm64SlotThunkVa(slotIndex: number): number | null {
  for (let i = 0; i < LINUX_ARM64_SHIM_CHUNKS.length; i++) {
    const c = LINUX_ARM64_SHIM_CHUNKS[i]!;
    if (c.slotIndex === slotIndex) return c.va;
  }
  return null;
}

/** Verbatim disabled trampoline entry (16 B: four `brk #0` traps). */
export const LINUX_ARM64_DISABLED_TRAMPOLINE_HEX = "00 00 20 d4  00 00 20 d4  00 00 20 d4  00 00 20 d4";

/** Verbatim enabled 16-byte trampoline entries for active slots 0..32 (`b thunk_va; brk #0; brk #0; brk #0`). */
export const LINUX_ARM64_ENABLED_TRAMPOLINES_HEX: readonly string[] = [
  "d0 f4 ff 17  00 00 20 d4  00 00 20 d4  00 00 20 d4", // slot 0 (host_exit @ 0x1330)
  "d8 f4 ff 17  00 00 20 d4  00 00 20 d4  00 00 20 d4", // slot 1 (host_read @ 0x1340)
  "e4 f4 ff 17  00 00 20 d4  00 00 20 d4  00 00 20 d4", // slot 2 (host_write @ 0x1360)
  "f0 f4 ff 17  00 00 20 d4  00 00 20 d4  00 00 20 d4", // slot 3 (host_close @ 0x1380)
  "14 f5 ff 17  00 00 20 d4  00 00 20 d4  00 00 20 d4", // slot 4 (host_mem_alloc @ 0x1400)
  "2c f5 ff 17  00 00 20 d4  00 00 20 d4  00 00 20 d4", // slot 5 (host_mem_free @ 0x1450)
  "38 f5 ff 17  00 00 20 d4  00 00 20 d4  00 00 20 d4", // slot 6 (host_clock_mono_ns @ 0x1470)
  "48 f5 ff 17  00 00 20 d4  00 00 20 d4  00 00 20 d4", // slot 7 (host_clock_wall_ns @ 0x14a0)
  "58 f5 ff 17  00 00 20 d4  00 00 20 d4  00 00 20 d4", // slot 8 (host_sleep_ns @ 0x14d0)
  "68 f5 ff 17  00 00 20 d4  00 00 20 d4  00 00 20 d4", // slot 9 (host_get_random @ 0x1500)
  "70 f5 ff 17  00 00 20 d4  00 00 20 d4  00 00 20 d4", // slot 10 (host_sys_info @ 0x1510)
  "84 f5 ff 17  00 00 20 d4  00 00 20 d4  00 00 20 d4", // slot 11 (host_user_name @ 0x1550)
  "94 f5 ff 17  00 00 20 d4  00 00 20 d4  00 00 20 d4", // slot 12 (host_open @ 0x1580)
  "b0 f5 ff 17  00 00 20 d4  00 00 20 d4  00 00 20 d4", // slot 13 (host_stat @ 0x15e0)
  "cc f5 ff 17  00 00 20 d4  00 00 20 d4  00 00 20 d4", // slot 14 (host_fstat @ 0x1640)
  "e4 f5 ff 17  00 00 20 d4  00 00 20 d4  00 00 20 d4", // slot 15 (host_dir_open @ 0x1690)
  "f8 f5 ff 17  00 00 20 d4  00 00 20 d4  00 00 20 d4", // slot 16 (host_dir_read @ 0x16d0)
  "04 f6 ff 17  00 00 20 d4  00 00 20 d4  00 00 20 d4", // slot 17 (host_dir_close @ 0x16f0)
  "0c f6 ff 17  00 00 20 d4  00 00 20 d4  00 00 20 d4", // slot 18 (host_mkdir @ 0x1700)
  "20 f6 ff 17  00 00 20 d4  00 00 20 d4  00 00 20 d4", // slot 19 (host_unlink @ 0x1740)
  "38 f6 ff 17  00 00 20 d4  00 00 20 d4  00 00 20 d4", // slot 20 (host_rename @ 0x1790)
  "48 f6 ff 17  00 00 20 d4  00 00 20 d4  00 00 20 d4", // slot 21 (host_link @ 0x17c0)
  "64 f6 ff 17  00 00 20 d4  00 00 20 d4  00 00 20 d4", // slot 22 (host_utimes @ 0x1820)
  "7c f6 ff 17  00 00 20 d4  00 00 20 d4  00 00 20 d4", // slot 23 (host_getcwd @ 0x1870)
  "88 f6 ff 17  00 00 20 d4  00 00 20 d4  00 00 20 d4", // slot 24 (host_chmod @ 0x1890)
  "9c f6 ff 17  00 00 20 d4  00 00 20 d4  00 00 20 d4", // slot 25 (host_seek @ 0x18d0)
  "c8 f6 ff 17  00 00 20 d4  00 00 20 d4  00 00 20 d4", // slot 26 (host_tcp_listen @ 0x1970)
  "dc f6 ff 17  00 00 20 d4  00 00 20 d4  00 00 20 d4", // slot 27 (host_tcp_accept @ 0x19b0)
  "f0 f6 ff 17  00 00 20 d4  00 00 20 d4  00 00 20 d4", // slot 28 (host_tcp_connect @ 0x19f0)
  "14 f7 ff 17  00 00 20 d4  00 00 20 d4  00 00 20 d4", // slot 29 (host_tcp_shutdown @ 0x1a70)
  "20 f7 ff 17  00 00 20 d4  00 00 20 d4  00 00 20 d4", // slot 30 (host_poll_create @ 0x1a90)
  "2c f7 ff 17  00 00 20 d4  00 00 20 d4  00 00 20 d4", // slot 31 (host_poll_ctl @ 0x1ab0)
  "4c f7 ff 17  00 00 20 d4  00 00 20 d4  00 00 20 d4", // slot 32 (host_poll_wait @ 0x1b20)
];

/**
 * Verbatim enabled 16-byte trampoline entries for `xplat-large-v1` (`0x3FC00..0x3FFFF`,
 * `slot i` at `0x3FFF0 - 16*i` branching back to the unchanged shim thunks at `0x1330..0x1B20`).
 */
export const LINUX_ARM64_LARGE_ENABLED_TRAMPOLINES_HEX: readonly string[] = [
  "d0 04 ff 17  00 00 20 d4  00 00 20 d4  00 00 20 d4", // slot 0 (host_exit @ 0x1330)
  "d8 04 ff 17  00 00 20 d4  00 00 20 d4  00 00 20 d4", // slot 1 (host_read @ 0x1340)
  "e4 04 ff 17  00 00 20 d4  00 00 20 d4  00 00 20 d4", // slot 2 (host_write @ 0x1360)
  "f0 04 ff 17  00 00 20 d4  00 00 20 d4  00 00 20 d4", // slot 3 (host_close @ 0x1380)
  "14 05 ff 17  00 00 20 d4  00 00 20 d4  00 00 20 d4", // slot 4 (host_mem_alloc @ 0x1400)
  "2c 05 ff 17  00 00 20 d4  00 00 20 d4  00 00 20 d4", // slot 5 (host_mem_free @ 0x1450)
  "38 05 ff 17  00 00 20 d4  00 00 20 d4  00 00 20 d4", // slot 6 (host_clock_mono_ns @ 0x1470)
  "48 05 ff 17  00 00 20 d4  00 00 20 d4  00 00 20 d4", // slot 7 (host_clock_wall_ns @ 0x14a0)
  "58 05 ff 17  00 00 20 d4  00 00 20 d4  00 00 20 d4", // slot 8 (host_sleep_ns @ 0x14d0)
  "68 05 ff 17  00 00 20 d4  00 00 20 d4  00 00 20 d4", // slot 9 (host_get_random @ 0x1500)
  "70 05 ff 17  00 00 20 d4  00 00 20 d4  00 00 20 d4", // slot 10 (host_sys_info @ 0x1510)
  "84 05 ff 17  00 00 20 d4  00 00 20 d4  00 00 20 d4", // slot 11 (host_user_name @ 0x1550)
  "94 05 ff 17  00 00 20 d4  00 00 20 d4  00 00 20 d4", // slot 12 (host_open @ 0x1580)
  "b0 05 ff 17  00 00 20 d4  00 00 20 d4  00 00 20 d4", // slot 13 (host_stat @ 0x15e0)
  "cc 05 ff 17  00 00 20 d4  00 00 20 d4  00 00 20 d4", // slot 14 (host_fstat @ 0x1640)
  "e4 05 ff 17  00 00 20 d4  00 00 20 d4  00 00 20 d4", // slot 15 (host_dir_open @ 0x1690)
  "f8 05 ff 17  00 00 20 d4  00 00 20 d4  00 00 20 d4", // slot 16 (host_dir_read @ 0x16d0)
  "04 06 ff 17  00 00 20 d4  00 00 20 d4  00 00 20 d4", // slot 17 (host_dir_close @ 0x16f0)
  "0c 06 ff 17  00 00 20 d4  00 00 20 d4  00 00 20 d4", // slot 18 (host_mkdir @ 0x1700)
  "20 06 ff 17  00 00 20 d4  00 00 20 d4  00 00 20 d4", // slot 19 (host_unlink @ 0x1740)
  "38 06 ff 17  00 00 20 d4  00 00 20 d4  00 00 20 d4", // slot 20 (host_rename @ 0x1790)
  "48 06 ff 17  00 00 20 d4  00 00 20 d4  00 00 20 d4", // slot 21 (host_link @ 0x17c0)
  "64 06 ff 17  00 00 20 d4  00 00 20 d4  00 00 20 d4", // slot 22 (host_utimes @ 0x1820)
  "7c 06 ff 17  00 00 20 d4  00 00 20 d4  00 00 20 d4", // slot 23 (host_getcwd @ 0x1870)
  "88 06 ff 17  00 00 20 d4  00 00 20 d4  00 00 20 d4", // slot 24 (host_chmod @ 0x1890)
  "9c 06 ff 17  00 00 20 d4  00 00 20 d4  00 00 20 d4", // slot 25 (host_seek @ 0x18d0)
  "c8 06 ff 17  00 00 20 d4  00 00 20 d4  00 00 20 d4", // slot 26 (host_tcp_listen @ 0x1970)
  "dc 06 ff 17  00 00 20 d4  00 00 20 d4  00 00 20 d4", // slot 27 (host_tcp_accept @ 0x19b0)
  "f0 06 ff 17  00 00 20 d4  00 00 20 d4  00 00 20 d4", // slot 28 (host_tcp_connect @ 0x19f0)
  "14 07 ff 17  00 00 20 d4  00 00 20 d4  00 00 20 d4", // slot 29 (host_tcp_shutdown @ 0x1a70)
  "20 07 ff 17  00 00 20 d4  00 00 20 d4  00 00 20 d4", // slot 30 (host_poll_create @ 0x1a90)
  "2c 07 ff 17  00 00 20 d4  00 00 20 d4  00 00 20 d4", // slot 31 (host_poll_ctl @ 0x1ab0)
  "4c 07 ff 17  00 00 20 d4  00 00 20 d4  00 00 20 d4", // slot 32 (host_poll_wait @ 0x1b20)
];

function parseTrampolineHex(label: string, hex: string): number[] {
  const res = parseHexInput(hex);
  if (!res.ok || res.bytes.length !== 16) {
    throw new Error(`invalid linux-aarch64 trampoline hex for ${label}`);
  }
  return res.bytes;
}

/**
 * Stamps the 1,024-byte 64-slot trampoline table (`0x3C00..0x3FFF` for `xplat-112k-v1`,
 * or `0x3FC00..0x3FFFF` when `large === true`) using verbatim hex entries.
 */
export function buildLinuxArm64TrampolineTable(
  enabledSlotIndices: ReadonlySet<number>,
  large: boolean = false,
): Uint8Array {
  const table = new Uint8Array(HOST_TABLE_SLOTS * 16);
  const disabledBytes = parseTrampolineHex("disabled", LINUX_ARM64_DISABLED_TRAMPOLINE_HEX);
  const enabledHex = large ? LINUX_ARM64_LARGE_ENABLED_TRAMPOLINES_HEX : LINUX_ARM64_ENABLED_TRAMPOLINES_HEX;
  const coreVa = large ? LINUX_ARM64_LARGE_CORE_VA : LINUX_ARM64_CORE_VA;
  const trampBase = large ? LINUX_ARM64_LARGE_TRAMPOLINE_BASE : LINUX_ARM64_TRAMPOLINE_BASE;
  for (let i = 0; i < HOST_TABLE_SLOTS; i++) {
    const entryVa = coreVa + slotOffset(i);
    const tableOff = entryVa - trampBase;
    const entryBytes =
      i < HOST_ACTIVE_SLOT_COUNT && enabledSlotIndices.has(i)
        ? parseTrampolineHex(`slot-${String(i)}`, enabledHex[i]!)
        : disabledBytes;
    table.set(entryBytes, tableOff);
  }
  return table;
}

/** Parses the pinned verbatim Linux AArch64 `AT_HWCAP` gate for `armv8.2-a` (null for `armv8.0-a`). */
export function parseLinuxArm64CpuGateBytes(cpuLevel: string): number[] | null {
  if (cpuLevel !== "armv8.2-a") return null;
  const res = parseHexInput(LINUX_ARM64_CPU_GATE_V82_HEX);
  if (!res.ok) {
    throw new Error(`invalid linux-aarch64 cpu gate hex: ${res.error.message}`);
  }
  return res.bytes;
}
