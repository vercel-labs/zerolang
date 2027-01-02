/**
 * Hand-authored verbatim Windows ARM64 (`win32-aarch64`) 112 KiB PE32+ audited host shim
 * for `host-abi-v1-draft` Phase 9 slice (`0: host_exit`, `1: host_read`, `2: host_write`).
 *
 * Every machine-code byte in this file is authored directly in hex; nothing assembles,
 * synthesizes, or rewrites instructions. `packWin32Arm64PortablePe` stamps verbatim PE32+
 * headers (`Machine = 0xAA64`), audited Win64 ARM64 shim chunks, 8-byte `.pdata` + `.xdata`
 * unwind metadata, `.reloc` ASLR table, enabled/trap trampoline entries (`brk #0xF000`),
 * verified OS-free `arch-aarch64` core bytes, and rodata bytes into fixed RVAs.
 *
 * Windows ARM64 ABI invariants respected across all 9 chunks:
 *   - `x18` (TEB) is NEVER read or written anywhere in the shim.
 *   - `sp` stays 16-byte aligned at all times.
 *   - Every framed chunk establishes `stp x29, x30, [sp, #-N]!; ...; mov x29, sp` and tears
 *     down via `mov sp, x29; ...; ldp x29, x30, [sp], #N; ret`, matching its `.xdata` 1:1.
 *   - Every indirect call is strictly the pinned 3-instruction IAT sequence
 *     `adrp x16, 0x1C000; ldr x16, [x16, #slotOff]; blr x16` (no other `br`/`blr`).
 *
 * Fixed PE32+ RVA & File layout (`xplat-112k-v1`, File == RVA for disk sections, 4 KiB align):
 *   0x0000..0x0FFF  DOS + PE32+ headers (`0xAA64`) + 6 section headers (SizeOfHeaders = 0x1000)
 *   0x1000..0x1FFF  `.text` audited Win64 ARM64 shim chunks (`<= 3,072 B` total, `<= 128 B`/thunk)
 *   0x2000..0x3BFF  `.text` `brk #0xF000` (`00 00 3e d4`) trap padding
 *   0x3C00..0x3FFF  `.text` 64-slot trampoline table (`slot i` at `0x3FF0 - 16*i`)
 *   0x4000..0x17FFF `.text` `core_main` (80 KiB RX, padded with `brk #0xF000`)
 *   0x18000..0x1BFFF `.rodata` `core_rodata` (16 KiB R, padded with `0x00`)
 *   0x1C000..0x1FFFF `.rdata` IAT (`0x1C000`) + Imports (`0x1C100`) + `.pdata` (`0x1C800`)
 *                   + `.xdata` (`0x1D800`) + ASLR self-ptr (`0x1EE00`) + `.reloc` (`0x1F000`)
 *   VM 0x20000..0x23FFF `.ctx` `HostContext` + UTF-8 `argv` (16 KiB, `RW -> PAGE_READONLY`)
 *   VM 0x24000..0x2BFFF `.shim` private shim state (32 KiB RW, disjoint from `.ctx`/`.scratch`)
 *   VM 0x2C000..0x3BFFF `.scratch` core scratch (64 KiB RW)
 */
import { parseHexInput } from "../verify/parse-hex.ts";

/** Plan v3 §5 hard audited byte ceilings. */
export const WIN32_ARM64_MAX_AUDITED_THUNK_BYTES = 128;
export const WIN32_ARM64_MAX_TOTAL_AUDITED_SHIM_BYTES = 3584;

/** Windows ARM64 `__debugbreak()` instruction (`brk #0xF000`, raises `EXCEPTION_BREAKPOINT`). */
export const WIN32_ARM64_BRK_WORD = 0xd43e0000;

export const WIN32_ARM64_LAYOUT = {
  imageBase: 0x140000000,
  fileAlignment: 0x200,
  sectionAlignment: 0x1000,
  headerBytes: 0x1000,
  textRva: 0x1000,
  textSize: 0x17000,
  shimBaseRva: 0x1000,
  shimRegionBytes: 0x2c00,
  trampolineBaseRva: 0x3c00,
  trampolineTopRva: 0x3ff0,
  trampolineBytes: 0x400,
  coreRva: 0x4000,
  coreMaxBytes: 0x14000,
  rodataRva: 0x18000,
  rodataBytes: 0x4000,
  rdataRva: 0x1c000,
  rdataBytes: 0x4000,
  iatRva: 0x1c000,
  importDirRva: 0x1c210,
  pdataRva: 0x1c800,
  pdataMaxBytes: 0x1000,
  xdataRva: 0x1d800,
  xdataMaxBytes: 0x1600,
  aslrSlotRva: 0x1ee00,
  relocRva: 0x1f000,
  ctxRva: 0x20000,
  ctxBytes: 0x4000,
  shimDataRva: 0x24000,
  shimDataBytes: 0x8000,
  scratchRva: 0x2c000,
  scratchBytes: 0x10000,
  totalFileBytes: 0x20000,
  sizeOfImage: 0x3c000,
  /** PE optional header offset of `SizeOfStackReserve` (`e_lfanew=0x80 + 4 + 20 + 0x48`). */
  stackReserveHeaderRva: 0xe0,
} as const;

/**
 * Opt-in `xplat-large-v1` Windows ARM64 PE32+ layout (256 KiB code + 1 MiB rodata).
 * Keeps `.text`, `.rdata`, `.ctx`, `.shim`, and `.scratch` at their exact `xplat-112k-v1` RVAs,
 * followed contiguously by `.core` (`0x3C000..0x7FFFF`, trampolines `0x3FC00..0x3FFFF`,
 * `core_main` `0x40000..0x7FFFF`) and `.rodata` (`0x80000..0x17FFFF`, `rodataOffsetFromCore = 0x40000`).
 */
export const WIN32_ARM64_LARGE_LAYOUT = {
  textSize: 0x1b000,
  coreSecRva: 0x3c000,
  coreSecSize: 0x44000,
  coreSecRawPtr: 0x20000,
  trampolineBaseRva: 0x3fc00,
  trampolineTopRva: 0x3fff0,
  coreRva: 0x40000,
  coreMaxBytes: 0x40000,
  rodataRva: 0x80000,
  rodataBytes: 0x100000,
  rodataRawPtr: 0x64000,
  totalFileBytes: 0x164000,
  sizeOfImage: 0x180000,
} as const;

/** Verbatim 4-byte AArch64 bridge at `0x4000` (`b +0x3c000 -> 0x40000`) for `xplat-large-v1`. */
export const WIN32_ARM64_LARGE_ENTRY_BRIDGE_HEX = "00 f0 00 14";

/** Fixed RVA inside the `0x1538..0x1580` `.text` gap where the `IsProcessorFeaturePresent` gate lives. */
export const WIN32_ARM64_CPU_GATE_RVA = 0x1540;

/** Optional `KERNEL32.dll` import slot 39 (`0x1C138`) added when `cpuLevel === "armv8.2-a"`. */
export const WIN32_ARM64_CPU_GATE_IMPORT = "IsProcessorFeaturePresent";

/**
 * Hand-authored verbatim Win32 ARM64 startup `IsProcessorFeaturePresent` gate for `armv8.2-a`
 * at `0x1540` (64 B, canonical `stp x29,x30,[sp,#-0x10]!; mov x29,sp` frame).
 * Verifies `PF_ARM_V8_CRC32_INSTRUCTIONS_AVAILABLE (31)` and `PF_ARM_V82_DP_INSTRUCTIONS_AVAILABLE (43)`
 * via `KERNEL32!IsProcessorFeaturePresent` (IAT `0x1C138`), exits `126` via `_start`'s `ExitProcess`
 * (`0x1130`) on missing features, and branches to `_start` (`0x1000`) on pass.
 */
export const WIN32_ARM64_CPU_GATE_V82_HEX = `
  fd 7b bf a9  fd 03 00 91  e0 03 80 52  d0 00 00 f0
  10 9e 40 f9  00 02 3f d6  00 01 00 34  60 05 80 52
  d0 00 00 f0  10 9e 40 f9  00 02 3f d6  60 00 00 34
  fd 7b c1 a8  a3 fe ff 17  c0 0f 80 52  ed fe ff 17
`;

/**
 * Hand-authored verbatim `veh_handler` override for `xplat-large-v1` at `0x1200`:
 * updates `sizeOfImage` check from `0x3C000` to `0x180000`.
 */
export const WIN32_ARM64_VEH_HANDLER_LARGE_HEX = `
fd 7b be a9                    ; 1200: stp x29, x30, [sp, #-0x20]!
f3 53 01 a9                    ; 1204: stp x19, x20, [sp, #0x10]
fd 03 00 91                    ; 1208: mov x29, sp
01 00 40 f9                    ; 120c: ldr x1, [x0, #0]
34 00 40 b9                    ; 1210: ldr w20, [x1, #0]
02 04 40 f9                    ; 1214: ldr x2, [x0, #8]
43 84 40 f9                    ; 1218: ldr x3, [x2, #0x108]
04 01 00 f0                    ; 121c: adrp x4, +0x23000 -> 0x24000
84 10 40 f9                    ; 1220: ldr x4, [x4, #0x20]
63 00 04 cb                    ; 1224: sub x3, x3, x4
05 00 80 d2                    ; 1228: mov x5, #0
05 03 a0 f2                    ; 122c: movk x5, #0x18, lsl #16 ; 0x180000 (sizeOfImage)
7f 00 05 eb                    ; 1230: cmp x3, x5
42 01 00 54                    ; 1234: b.hs +0x28 -> 0x125c
d0 00 00 f0                    ; 1238: adrp x16, +0x1b000 -> 0x1C000
10 2e 40 f9                    ; 123c: ldr x16, [x16, #0x58]
00 02 3f d6                    ; 1240: blr x16
c0 00 00 35                    ; 1244: cbnz w0, +0x18 -> 0x125c
00 00 80 92                    ; 1248: mov x0, #-1
e1 03 14 2a                    ; 124c: mov w1, w20
d0 00 00 f0                    ; 1250: adrp x16, +0x1b000 -> 0x1C000
10 06 40 f9                    ; 1254: ldr x16, [x16, #0x08]
00 02 3f d6                    ; 1258: blr x16
00 00 80 52                    ; 125c: mov w0, #0
bf 03 00 91                    ; 1260: mov sp, x29
f3 53 41 a9                    ; 1264: ldp x19, x20, [sp, #0x10]
fd 7b c2 a8                    ; 1268: ldp x29, x30, [sp], #0x20
c0 03 5f d6                    ; 126c: ret
`;

/** Fixed `KERNEL32.dll` IAT imports at `0x1C000 + index * 8`. */
export const WIN32_ARM64_KERNEL32_IMPORTS: readonly string[] = [
  "ExitProcess",                    // 0:  0x1C000
  "TerminateProcess",               // 1:  0x1C008
  "GetStdHandle",                   // 2:  0x1C010
  "ReadFile",                       // 3:  0x1C018
  "WriteFile",                      // 4:  0x1C020
  "GetLastError",                   // 5:  0x1C028
  "VirtualProtect",                 // 6:  0x1C030
  "SetErrorMode",                   // 7:  0x1C038
  "AddVectoredExceptionHandler",    // 8:  0x1C040
  "GetCommandLineW",                // 9:  0x1C048
  "WideCharToMultiByte",            // 10: 0x1C050
  "IsDebuggerPresent",              // 11: 0x1C058
  "CloseHandle",                    // 12: 0x1C060
  "VirtualAlloc",                   // 13: 0x1C068
  "VirtualFree",                    // 14: 0x1C070
  "QueryPerformanceCounter",        // 15: 0x1C078
  "QueryPerformanceFrequency",      // 16: 0x1C080
  "GetSystemTimePreciseAsFileTime", // 17: 0x1C088
  "Sleep",                          // 18: 0x1C090
  "MultiByteToWideChar",            // 19: 0x1C098
  "CreateFileW",                    // 20: 0x1C0A0
  "SetFilePointerEx",               // 21: 0x1C0A8
  "GetFileInformationByHandle",     // 22: 0x1C0B0
  "GetFileAttributesExW",           // 23: 0x1C0B8
  "FindFirstFileW",                 // 24: 0x1C0C0
  "FindNextFileW",                  // 25: 0x1C0C8
  "FindClose",                      // 26: 0x1C0D0
  "CreateDirectoryW",               // 27: 0x1C0D8
  "DeleteFileW",                    // 28: 0x1C0E0
  "RemoveDirectoryW",               // 29: 0x1C0E8
  "MoveFileExW",                    // 30: 0x1C0F0
  "CreateHardLinkW",                // 31: 0x1C0F8
  "CreateSymbolicLinkW",            // 32: 0x1C100
  "SetFileTime",                    // 33: 0x1C108
  "GetCurrentDirectoryW",           // 34: 0x1C110
  "SetFileAttributesW",             // 35: 0x1C118
  "CreateWaitableTimerExW",         // 36: 0x1C120
  "SetWaitableTimer",               // 37: 0x1C128
  "WaitForSingleObject",            // 38: 0x1C130
];

/** Fixed `bcrypt.dll` IAT import at `0x1C180` (after KERNEL32 NULL terminator at `0x1C120`). */
export const WIN32_ARM64_BCRYPT_IMPORTS: readonly string[] = [
  "BCryptGenRandom", // 0: 0x1C180
];
export const WIN32_ARM64_BCRYPT_IAT_RVA = 0x1c180;

/** Fixed `WS2_32.dll` IAT imports at `0x1C190` (after bcrypt NULL terminator at `0x1C188`). */
export const WIN32_ARM64_WS2_32_IMPORTS: readonly string[] = [
  "WSAStartup",       // 0:  0x1C190
  "WSAGetLastError",  // 1:  0x1C198
  "socket",           // 2:  0x1C1A0
  "setsockopt",       // 3:  0x1C1A8
  "ioctlsocket",      // 4:  0x1C1B0
  "bind",             // 5:  0x1C1B8
  "listen",           // 6:  0x1C1C0
  "accept",           // 7:  0x1C1C8
  "connect",          // 8:  0x1C1D0
  "shutdown",         // 9:  0x1C1D8
  "closesocket",      // 10: 0x1C1E0
  "recv",             // 11: 0x1C1E8
  "send",             // 12: 0x1C1F0
  "WSAPoll",          // 13: 0x1C1F8
];
export const WIN32_ARM64_WS2_32_IAT_RVA = 0x1c190;

export type Win32Arm64ShimUnwindKind =
  | "frame-fp-x19x20-32"
  | "frame-fp-16-ehandler"
  | "frame-fp-32-ehandler"
  | "frame-fp-64-ehandler"
  | "leaf";

export type Win32Arm64ShimChunkKind = "audited_os_thunk" | "self_verified";

export type Win32Arm64ShimChunk = {
  readonly name: string;
  readonly rva: number;
  readonly slotIndex: number;
  readonly requiredAnySlot?: readonly number[];
  readonly unwind: Win32Arm64ShimUnwindKind;
  readonly kind?: Win32Arm64ShimChunkKind;
  readonly hex: string;
};

/**
 * Verbatim hand-authored Win64 ARM64 audited shim chunks (`<= 3,072 B` total, `<= 128 B`/thunk).
 */
export const WIN32_ARM64_SHIM_CHUNKS: readonly Win32Arm64ShimChunk[] = [
  // === 1. _start at 0x1000 (332 B) ===
  // Prolog: stp x29, x30, [sp, #-0x20]!; stp x19, x20, [sp, #0x10]; mov x29, sp
  {
    name: "_start",
    rva: 0x1000,
    slotIndex: -1,
    unwind: "frame-fp-x19x20-32",
    hex: `
fd 7b be a9                    ; 1000: stp x29, x30, [sp, #-0x20]!
f3 53 01 a9                    ; 1004: stp x19, x20, [sp, #0x10]
fd 03 00 91                    ; 1008: mov x29, sp
f3 ff ff f0                    ; 100c: adrp x19, -0x1000              -> 0x0000 (ImageBase)
74 92 40 91                    ; 1010: add x20, x19, #0x24, lsl #12   -> 0x24000 (.shim)
93 12 00 f9                    ; 1014: str x19, [x20, #0x20]          ; imageBase
a0 83 00 91                    ; 1018: add x0, x29, #0x20             ; stackHigh = entry SP
80 1a 00 f9                    ; 101c: str x0, [x20, #0x30]           ; stackHigh
61 72 40 f9                    ; 1020: ldr x1, [x19, #0xe0]           ; SizeOfStackReserve
00 00 01 cb                    ; 1024: sub x0, x0, x1                 ; stackLow
80 16 00 f9                    ; 1028: str x0, [x20, #0x28]           ; stackLow
; SetErrorMode(0x8003) -> IAT[7] (0x1C038)
60 00 90 52                    ; 102c: mov w0, #0x8003
d0 00 00 f0                    ; 1030: adrp x16, +0x1b000             -> 0x1C000
10 1e 40 f9                    ; 1034: ldr x16, [x16, #0x38]          ; SetErrorMode
00 02 3f d6                    ; 1038: blr x16
; AddVectoredExceptionHandler(1, veh_handler @ 0x1200) -> IAT[8] (0x1C040)
20 00 80 52                    ; 103c: mov w0, #1
01 0e 00 10                    ; 1040: adr x1, +0x1c0                 -> 0x1200 (veh_handler)
d0 00 00 f0                    ; 1044: adrp x16, +0x1b000             -> 0x1C000
10 22 40 f9                    ; 1048: ldr x16, [x16, #0x40]          ; AddVectoredExceptionHandler
00 02 3f d6                    ; 104c: blr x16
; GetStdHandle(-10, -11, -12) -> IAT[2] (0x1C010)
20 01 80 12                    ; 1050: mov w0, #-10                   ; STD_INPUT_HANDLE
d0 00 00 f0                    ; 1054: adrp x16, +0x1b000             -> 0x1C000
10 0a 40 f9                    ; 1058: ldr x16, [x16, #0x10]          ; GetStdHandle
00 02 3f d6                    ; 105c: blr x16
80 02 00 f9                    ; 1060: str x0, [x20, #0x00]           ; hStdin
40 01 80 12                    ; 1064: mov w0, #-11                   ; STD_OUTPUT_HANDLE
d0 00 00 f0                    ; 1068: adrp x16, +0x1b000             -> 0x1C000
10 0a 40 f9                    ; 106c: ldr x16, [x16, #0x10]          ; GetStdHandle
00 02 3f d6                    ; 1070: blr x16
80 06 00 f9                    ; 1074: str x0, [x20, #0x08]           ; hStdout
60 01 80 12                    ; 1078: mov w0, #-12                   ; STD_ERROR_HANDLE
d0 00 00 f0                    ; 107c: adrp x16, +0x1b000             -> 0x1C000
10 0a 40 f9                    ; 1080: ldr x16, [x16, #0x10]          ; GetStdHandle
00 02 3f d6                    ; 1084: blr x16
80 0a 00 f9                    ; 1088: str x0, [x20, #0x10]           ; hStderr
; GetCommandLineW() -> IAT[9] (0x1C048)
d0 00 00 f0                    ; 108c: adrp x16, +0x1b000             -> 0x1C000
10 26 40 f9                    ; 1090: ldr x16, [x16, #0x48]          ; GetCommandLineW
00 02 3f d6                    ; 1094: blr x16
; WideCharToMultiByte(65001, 0, lpWide, -1, 0x24100, 4096, 0, 0) -> IAT[10] (0x1C050)
e2 03 00 aa                    ; 1098: mov x2, x0                     ; lpWideCharStr
20 bd 9f 52                    ; 109c: mov w0, #65001                 ; CP_UTF8 (0xFDE9)
01 00 80 52                    ; 10a0: mov w1, #0                     ; dwFlags = 0
03 00 80 12                    ; 10a4: mov w3, #-1                    ; cchWideChar = -1
84 02 04 91                    ; 10a8: add x4, x20, #0x100            -> 0x24100 (utf8_cmdline)
05 00 82 52                    ; 10ac: mov w5, #4096                  ; cbMultiByte = 4096
06 00 80 d2                    ; 10b0: mov x6, #0                     ; lpDefaultChar = NULL
07 00 80 d2                    ; 10b4: mov x7, #0                     ; lpUsedDefaultChar = NULL
d0 00 00 f0                    ; 10b8: adrp x16, +0x1b000             -> 0x1C000
10 2a 40 f9                    ; 10bc: ldr x16, [x16, #0x50]          ; WideCharToMultiByte
00 02 3f d6                    ; 10c0: blr x16
; Force NUL at utf8_cmdline[4095] (0x250FF)
81 06 40 91                    ; 10c4: add x1, x20, #0x1, lsl #12     -> 0x25000
3f fc 03 39                    ; 10c8: strb wzr, [x1, #0xff]          -> 0x250FF
; parse_cmdline_utf8() -> returns x0 = argc
4d 01 00 94                    ; 10cc: bl +0x534                      -> 0x1600 (parse_cmdline_utf8)
; Populate HostContext at 0x20000 (128 B)
61 82 40 91                    ; 10d0: add x1, x19, #0x20, lsl #12    -> 0x20000 (.ctx)
22 00 80 52                    ; 10d4: mov w2, #1
22 00 00 b9                    ; 10d8: str w2, [x1, #0]               ; version = 1
3f 04 00 b9                    ; 10dc: str wzr, [x1, #4]              ; flags = 0
20 04 00 f9                    ; 10e0: str x0, [x1, #8]               ; argc
22 00 04 91                    ; 10e4: add x2, x1, #0x100             -> 0x20100 (argv_ptr)
22 08 00 f9                    ; 10e8: str x2, [x1, #16]              ; argv_ptr
62 62 40 91                    ; 10ec: add x2, x19, #0x18, lsl #12    -> 0x18000 (rodata_ptr)
22 0c 00 f9                    ; 10f0: str x2, [x1, #24]              ; rodata_ptr
02 00 88 d2                    ; 10f4: mov x2, #0x4000
22 10 00 f9                    ; 10f8: str x2, [x1, #32]              ; rodata_len
62 b2 40 91                    ; 10fc: add x2, x19, #0x2c, lsl #12    -> 0x2C000 (scratch_ptr)
22 14 00 f9                    ; 1100: str x2, [x1, #40]              ; scratch_ptr
22 00 a0 d2                    ; 1104: mov x2, #0x10000
22 18 00 f9                    ; 1108: str x2, [x1, #48]              ; scratch_len
; VirtualProtect(0x20000, 0x4000, PAGE_READONLY=2, 0x24018) -> IAT[6] (0x1C030)
e0 03 01 aa                    ; 110c: mov x0, x1                     ; 0x20000
01 00 88 d2                    ; 1110: mov x1, #0x4000                ; dwSize = 16 KiB
42 00 80 52                    ; 1114: mov w2, #2                     ; PAGE_READONLY
83 62 00 91                    ; 1118: add x3, x20, #0x18             ; &oldProtect
d0 00 00 f0                    ; 111c: adrp x16, +0x1b000             -> 0x1C000
10 1a 40 f9                    ; 1120: ldr x16, [x16, #0x30]          ; VirtualProtect
00 02 3f d6                    ; 1124: blr x16
; Call core_main(0x20000)
60 82 40 91                    ; 1128: add x0, x19, #0x20, lsl #12    -> 0x20000 (&HostContext)
b5 0b 00 94                    ; 112c: bl +0x2ed4                     -> 0x4000 (core_main)
; If core_main returns, ExitProcess(w0) -> IAT[0] (0x1C000)
d0 00 00 f0                    ; 1130: adrp x16, +0x1b000             -> 0x1C000
10 02 40 f9                    ; 1134: ldr x16, [x16, #0x00]          ; ExitProcess
00 02 3f d6                    ; 1138: blr x16
bf 03 00 91                    ; 113c: mov sp, x29
f3 53 41 a9                    ; 1140: ldp x19, x20, [sp, #0x10]
fd 7b c2 a8                    ; 1144: ldp x29, x30, [sp], #0x20
c0 03 5f d6                    ; 1148: ret
`,
  },

  // === 2. veh_handler at 0x1200 (112 B) ===
  // Selective VEH (S4): inspects ARM64_NT_CONTEXT.Pc (+0x108); terminates on in-image
  // exceptions when no debugger is attached, passes external DLL exceptions through.
  {
    name: "veh_handler",
    rva: 0x1200,
    slotIndex: -1,
    unwind: "frame-fp-x19x20-32",
    hex: `
fd 7b be a9                    ; 1200: stp x29, x30, [sp, #-0x20]!
f3 53 01 a9                    ; 1204: stp x19, x20, [sp, #0x10]
fd 03 00 91                    ; 1208: mov x29, sp
01 00 40 f9                    ; 120c: ldr x1, [x0, #0]               ; ExceptionRecord
34 00 40 b9                    ; 1210: ldr w20, [x1, #0]              ; ExceptionCode
02 04 40 f9                    ; 1214: ldr x2, [x0, #8]               ; ContextRecord
43 84 40 f9                    ; 1218: ldr x3, [x2, #0x108]           ; ARM64_NT_CONTEXT.Pc
04 01 00 f0                    ; 121c: adrp x4, +0x23000              -> 0x24000 (.shim)
84 10 40 f9                    ; 1220: ldr x4, [x4, #0x20]            ; imageBase
63 00 04 cb                    ; 1224: sub x3, x3, x4                 ; pc - imageBase
05 00 98 d2                    ; 1228: mov x5, #0xc000
65 00 a0 f2                    ; 122c: movk x5, #0x3, lsl #16         ; 0x3c000 (sizeOfImage)
7f 00 05 eb                    ; 1230: cmp x3, x5
42 01 00 54                    ; 1234: b.hs +0x28                     -> 0x125c (.continue)
d0 00 00 f0                    ; 1238: adrp x16, +0x1b000             -> 0x1C000
10 2e 40 f9                    ; 123c: ldr x16, [x16, #0x58]          ; IsDebuggerPresent
00 02 3f d6                    ; 1240: blr x16
c0 00 00 35                    ; 1244: cbnz w0, +0x18                 -> 0x125c (.continue)
00 00 80 92                    ; 1248: mov x0, #-1                    ; GetCurrentProcess()
e1 03 14 2a                    ; 124c: mov w1, w20                    ; ExceptionCode
d0 00 00 f0                    ; 1250: adrp x16, +0x1b000             -> 0x1C000
10 06 40 f9                    ; 1254: ldr x16, [x16, #0x08]          ; TerminateProcess
00 02 3f d6                    ; 1258: blr x16
; .continue (125c):
00 00 80 52                    ; 125c: mov w0, #0                     ; EXCEPTION_CONTINUE_SEARCH
bf 03 00 91                    ; 1260: mov sp, x29
f3 53 41 a9                    ; 1264: ldp x19, x20, [sp, #0x10]
fd 7b c2 a8                    ; 1268: ldp x29, x30, [sp], #0x20
c0 03 5f d6                    ; 126c: ret
`,
  },

  // === 3. thunk_unwind_handler at 0x1280 (8 B) ===
  // Language-specific exception handler for host thunks (X=1 in `.xdata`).
  {
    name: "thunk_unwind_handler",
    rva: 0x1280,
    slotIndex: -1,
    unwind: "leaf",
    kind: "self_verified",
    hex: `
20 00 80 52                    ; 1280: mov w0, #1                     ; ExceptionContinueSearch
c0 03 5f d6                    ; 1284: ret
`,
  },

  // === 4. check_out_buf at 0x1740 (136 B, leaf) ===
  // Leaf bounds validator (S1): checks [x1, x1 + x2) lies inside .scratch, caller live stack
  // [sp + 0x20, stackHigh] (excluding the calling thunk's 32 B frame), OR an active allocTable
  // entry at 0x25100 (128 * 16 B). Preserves x1, x2, x7; returns x0 = 0 (ok) or -14 (-HOST_EFAULT).
  {
    name: "check_out_buf",
    rva: 0x1740,
    slotIndex: -1,
    unwind: "leaf",
    kind: "self_verified",
    hex: `
02 04 00 b4                    ; 1740: cbz x2, +0x80                  -> 0x17c0 (.ok)
23 00 02 ab                    ; 1744: adds x3, x1, x2                ; end = buf + len
82 03 00 54                    ; 1748: b.cs +0x70                     -> 0x17b8 (.efault)
06 01 00 f0                    ; 174c: adrp x6, +0x23000              -> 0x24000 (.shim)
c4 10 40 f9                    ; 1750: ldr x4, [x6, #0x20]            ; imageBase
; Check .scratch [imageBase + 0x2C000, imageBase + 0x3C000]
85 b0 40 91                    ; 1754: add x5, x4, #0x2c, lsl #12
84 f0 40 91                    ; 1758: add x4, x4, #0x3c, lsl #12
3f 00 05 eb                    ; 175c: cmp x1, x5
63 00 00 54                    ; 1760: b.lo +0x0c                     -> 0x176c (.chk_stk)
7f 00 04 eb                    ; 1764: cmp x3, x4
c9 02 00 54                    ; 1768: b.ls +0x58                     -> 0x17c0 (.ok)
; .chk_stk (176c): Check caller live stack [sp + 0x20, stackHigh]
e5 83 00 91                    ; 176c: add x5, sp, #0x20              ; callerSp (excludes thunk frame)
c4 18 40 f9                    ; 1770: ldr x4, [x6, #0x30]            ; stackHigh
3f 00 05 eb                    ; 1774: cmp x1, x5
63 00 00 54                    ; 1778: b.lo +0x0c                     -> 0x1784 (.chk_alloc)
7f 00 04 eb                    ; 177c: cmp x3, x4
09 02 00 54                    ; 1780: b.ls +0x40                     -> 0x17c0 (.ok)
; .chk_alloc (1784): Scan allocTable at 0x25100 (128 * 16 B = 2048 B)
26 01 00 90                    ; 1784: adrp x6, +0x24000              -> 0x25000
c6 00 04 91                    ; 1788: add x6, x6, #0x100             -> 0x25100 (allocTable)
09 00 81 d2                    ; 178c: mov x9, #2048
c9 00 09 8b                    ; 1790: add x9, x6, x9                 ; table end
; .aloop (1794):
c5 10 c1 a8                    ; 1794: ldp x5, x4, [x6], #16          ; x5=ptr, x4=len
c5 00 00 b4                    ; 1798: cbz x5, +0x18                  -> 0x17b0 (.anext)
3f 00 05 eb                    ; 179c: cmp x1, x5
83 00 00 54                    ; 17a0: b.lo +0x10                     -> 0x17b0 (.anext)
a4 00 04 8b                    ; 17a4: add x4, x5, x4                 ; ptr + len
7f 00 04 eb                    ; 17a8: cmp x3, x4
a9 00 00 54                    ; 17ac: b.ls +0x14                     -> 0x17c0 (.ok)
; .anext (17b0):
df 00 09 eb                    ; 17b0: cmp x6, x9
03 ff ff 54                    ; 17b4: b.lo -0x20                     -> 0x1794 (.aloop)
; .efault (17b8):
a0 01 80 92                    ; 17b8: mov x0, #-14                   ; -HOST_EFAULT
c0 03 5f d6                    ; 17bc: ret
; .ok (17c0):
00 00 80 d2                    ; 17c0: mov x0, #0
c0 03 5f d6                    ; 17c4: ret
`,
  },

  // === 5. check_in_buf at 0x17D0 (184 B, leaf) ===
  // Leaf input validator for host_write: checks [x1, x1 + x2) lies inside .scratch, .rodata,
  // .ctx, live stack, OR an active allocTable entry. Preserves x1, x2, x7; returns x0 = 0 or -14.
  {
    name: "check_in_buf",
    rva: 0x17d0,
    slotIndex: -1,
    unwind: "leaf",
    kind: "self_verified",
    hex: `
82 05 00 b4                    ; 17d0: cbz x2, +0xb0                  -> 0x1880 (.ok)
23 00 02 ab                    ; 17d4: adds x3, x1, x2                ; end = buf + len
02 05 00 54                    ; 17d8: b.cs +0xa0                     -> 0x1878 (.efault)
06 01 00 f0                    ; 17dc: adrp x6, +0x23000              -> 0x24000 (.shim)
c8 10 40 f9                    ; 17e0: ldr x8, [x6, #0x20]            ; imageBase
; Check .scratch [0x2C000, 0x3C000]
05 b1 40 91                    ; 17e4: add x5, x8, #0x2c, lsl #12
04 f1 40 91                    ; 17e8: add x4, x8, #0x3c, lsl #12
3f 00 05 eb                    ; 17ec: cmp x1, x5
63 00 00 54                    ; 17f0: b.lo +0x0c                     -> 0x17fc (.chk_ro)
7f 00 04 eb                    ; 17f4: cmp x3, x4
49 04 00 54                    ; 17f8: b.ls +0x88                     -> 0x1880 (.ok)
; .chk_ro (17fc): Check .rodata [0x18000, 0x1C000]
05 61 40 91                    ; 17fc: add x5, x8, #0x18, lsl #12
04 71 40 91                    ; 1800: add x4, x8, #0x1c, lsl #12
3f 00 05 eb                    ; 1804: cmp x1, x5
63 00 00 54                    ; 1808: b.lo +0x0c                     -> 0x1814 (.chk_ctx)
7f 00 04 eb                    ; 180c: cmp x3, x4
89 03 00 54                    ; 1810: b.ls +0x70                     -> 0x1880 (.ok)
; .chk_ctx (1814): Check .ctx [0x20000, 0x24000]
05 81 40 91                    ; 1814: add x5, x8, #0x20, lsl #12
04 91 40 91                    ; 1818: add x4, x8, #0x24, lsl #12
3f 00 05 eb                    ; 181c: cmp x1, x5
63 00 00 54                    ; 1820: b.lo +0x0c                     -> 0x182c (.chk_stk)
7f 00 04 eb                    ; 1824: cmp x3, x4
c9 02 00 54                    ; 1828: b.ls +0x58                     -> 0x1880 (.ok)
; .chk_stk (182c): Check live stack [stackLow, stackHigh]
c5 14 40 f9                    ; 182c: ldr x5, [x6, #0x28]
c4 18 40 f9                    ; 1830: ldr x4, [x6, #0x30]
3f 00 05 eb                    ; 1834: cmp x1, x5
63 00 00 54                    ; 1838: b.lo +0x0c                     -> 0x1844 (.chk_alloc)
7f 00 04 eb                    ; 183c: cmp x3, x4
09 02 00 54                    ; 1840: b.ls +0x40                     -> 0x1880 (.ok)
; .chk_alloc (1844): Scan allocTable at 0x25100 (128 * 16 B)
26 01 00 90                    ; 1844: adrp x6, +0x24000              -> 0x25000
c6 00 04 91                    ; 1848: add x6, x6, #0x100             -> 0x25100
09 00 81 d2                    ; 184c: mov x9, #2048
c9 00 09 8b                    ; 1850: add x9, x6, x9
; .aloop (1854):
c5 10 c1 a8                    ; 1854: ldp x5, x4, [x6], #16
c5 00 00 b4                    ; 1858: cbz x5, +0x18                  -> 0x1870 (.anext)
3f 00 05 eb                    ; 185c: cmp x1, x5
83 00 00 54                    ; 1860: b.lo +0x10                     -> 0x1870 (.anext)
a4 00 04 8b                    ; 1864: add x4, x5, x4
7f 00 04 eb                    ; 1868: cmp x3, x4
a9 00 00 54                    ; 186c: b.ls +0x14                     -> 0x1880 (.ok)
; .anext (1870):
df 00 09 eb                    ; 1870: cmp x6, x9
03 ff ff 54                    ; 1874: b.lo -0x20                     -> 0x1854 (.aloop)
; .efault (1878):
a0 01 80 92                    ; 1878: mov x0, #-14
c0 03 5f d6                    ; 187c: ret
; .ok (1880):
00 00 80 d2                    ; 1880: mov x0, #0
c0 03 5f d6                    ; 1884: ret
`,
  },

  // === 6. map_win32_err at 0x13A0 (4 B tail branch -> map_win32_err_fs at 0x2800) ===
  {
    name: "map_win32_err",
    rva: 0x13a0,
    slotIndex: -1,
    unwind: "leaf",
    kind: "self_verified",
    hex: `
18 05 00 14                    ; 13a0: b +0x1460                       -> 0x2800 (map_win32_err_fs)
`,
  },

  // === 7. slot_0_exit at 0x1400 (32 B <= 128 B) ===
  // host_exit(x0=code) -> ExitProcess(w0)
  {
    name: "slot_0_exit",
    rva: 0x1400,
    slotIndex: 0,
    unwind: "frame-fp-16-ehandler",
    hex: `
fd 7b bf a9                    ; 1400: stp x29, x30, [sp, #-0x10]!
fd 03 00 91                    ; 1404: mov x29, sp
d0 00 00 f0                    ; 1408: adrp x16, +0x1b000             -> 0x1C000
10 02 40 f9                    ; 140c: ldr x16, [x16, #0x00]          ; ExitProcess
00 02 3f d6                    ; 1410: blr x16
bf 03 00 91                    ; 1414: mov sp, x29
fd 7b c1 a8                    ; 1418: ldp x29, x30, [sp], #0x10
c0 03 5f d6                    ; 141c: ret
`,
  },

  // === 8. slot_1_read at 0x1480 (72 B <= 128 B, self_verified; checks output buffer against own 32 B frame, then dispatches to read_file_checked / read_sock_checked) ===
  {
    name: "slot_1_read",
    rva: 0x1480,
    slotIndex: 1,
    unwind: "frame-fp-32-ehandler",
    kind: "self_verified",
    hex: `
fd 7b be a9                    ; 1480: stp x29, x30, [sp, #-0x20]!
fd 03 00 91                    ; 1484: mov x29, sp
06 00 80 52                    ; 1488: mov w6, #0                     ; mode = 0 (read)
19 05 00 94                    ; 148c: bl +0x1464                     -> 0x28f0 (handle_resolve_rw -> x0, w7)
40 01 00 b4                    ; 1490: cbz x0, +0x28                  -> 0x14b8 (.ebadf)
e0 0b 00 f9                    ; 1494: str x0, [sp, #0x10]            ; save resolved HANDLE/SOCKET
aa 00 00 94                    ; 1498: bl +0x2a8                      -> 0x1740 (check_out_buf; preserves x1, x2, x7)
00 01 00 b5                    ; 149c: cbnz x0, +0x20                 -> 0x14bc (.done)
e0 0b 40 f9                    ; 14a0: ldr x0, [sp, #0x10]            ; restore HANDLE/SOCKET
67 00 38 37                    ; 14a4: tbnz w7, #7, +0x0c             -> 0x14b0 (.sock)
1e 04 00 94                    ; 14a8: bl +0x1078                     -> 0x2520 (read_file_checked)
04 00 00 14                    ; 14ac: b +0x10                        -> 0x14bc (.done)
; .sock (14b0):
34 00 00 94                    ; 14b0: bl +0xd0                       -> 0x1580 (read_sock_checked)
02 00 00 14                    ; 14b4: b +0x08                        -> 0x14bc (.done)
; .ebadf (14b8):
00 01 80 92                    ; 14b8: mov x0, #-9
; .done (14bc):
bf 03 00 91                    ; 14bc: mov sp, x29
fd 7b c2 a8                    ; 14c0: ldp x29, x30, [sp], #0x20
c0 03 5f d6                    ; 14c4: ret
`,
  },

  // === 9. slot_2_write at 0x1500 (64 B <= 128 B, self_verified; dispatches to write_file_checked / write_sock_checked) ===
  {
    name: "slot_2_write",
    rva: 0x1500,
    slotIndex: 2,
    unwind: "frame-fp-16-ehandler",
    kind: "self_verified",
    hex: `
fd 7b bf a9                    ; 1500: stp x29, x30, [sp, #-0x10]!
fd 03 00 91                    ; 1504: mov x29, sp
26 00 80 52                    ; 1508: mov w6, #1                     ; mode = 1 (write)  [RVA 0x1508: unwind probe]
f9 04 00 94                    ; 150c: bl +0x13e4                     -> 0x28f0 (handle_resolve_rw -> x0, w7)
c0 00 00 b4                    ; 1510: cbz x0, +0x18                  -> 0x1528 (.ebadf)
67 00 38 37                    ; 1514: tbnz w7, #7, +0x0c             -> 0x1520 (.sock)
16 07 00 94                    ; 1518: bl +0x1c58                     -> 0x3170 (write_file_checked)
04 00 00 14                    ; 151c: b +0x10                        -> 0x152c (.done)
; .sock (1520):
c0 ff ff 97                    ; 1520: bl -0x100                      -> 0x1420 (write_sock_checked)
02 00 00 14                    ; 1524: b +0x08                        -> 0x152c (.done)
; .ebadf (1528):
00 01 80 92                    ; 1528: mov x0, #-9
; .done (152c):
bf 03 00 91                    ; 152c: mov sp, x29
fd 7b c1 a8                    ; 1530: ldp x29, x30, [sp], #0x10
c0 03 5f d6                    ; 1534: ret
`,
  },

  // === 10. parse_cmdline_utf8 at 0x1600 (300 B) ===
  // Leaf UTF-8 Win32 CRT command-line parser (exact backslash-before-quote + "" rules):
  // reads 0x24100, fills argv pointers at 0x20100 (<= 127 args + NULL) and strings at
  // 0x21000 (<= 12,000 B), returns x0 = argc.
  {
    name: "parse_cmdline_utf8",
    rva: 0x1600,
    slotIndex: -1,
    unwind: "leaf",
    kind: "self_verified",
    hex: `
01 01 00 f0                    ; 1600: adrp x1, +0x23000              -> 0x24000
21 00 04 91                    ; 1604: add x1, x1, #0x100             -> 0x24100 (src)
e2 00 00 f0                    ; 1608: adrp x2, +0x1f000              -> 0x20000
42 00 04 91                    ; 160c: add x2, x2, #0x100             -> 0x20100 (argv_table)
03 01 00 90                    ; 1610: adrp x3, +0x20000              -> 0x21000 (dst)
04 dc 85 d2                    ; 1614: mov x4, #12000                 ; dst budget (0x2ee0)
64 00 04 8b                    ; 1618: add x4, x3, x4                 ; dst_limit
00 00 80 d2                    ; 161c: mov x0, #0                     ; argc = 0
; .skip_ws (1620):
26 00 40 39                    ; 1620: ldrb w6, [x1]
df 80 00 71                    ; 1624: cmp w6, #0x20                  ; ' '
60 00 00 54                    ; 1628: b.eq +0x0c                     -> 0x1634 (.ws_adv)
df 24 00 71                    ; 162c: cmp w6, #0x09                  ; '\\t'
61 00 00 54                    ; 1630: b.ne +0x0c                     -> 0x163c (.check_end)
21 04 00 91                    ; 1634: add x1, x1, #1                 ; .ws_adv
fa ff ff 17                    ; 1638: b -0x18                        -> 0x1620 (.skip_ws)
; .check_end (163c):
46 07 00 34                    ; 163c: cbz w6, +0xe8                  -> 0x1724 (.finish)
1f fc 01 f1                    ; 1640: cmp x0, #127
0a 07 00 54                    ; 1644: b.ge +0xe0                     -> 0x1724 (.finish)
43 78 20 f8                    ; 1648: str x3, [x2, x0, lsl #3]       ; argv[argc] = dst
00 04 00 91                    ; 164c: add x0, x0, #1                 ; argc++
05 00 80 52                    ; 1650: mov w5, #0                     ; in_quote = 0
; .char_loop (1654):
26 00 40 39                    ; 1654: ldrb w6, [x1]
26 06 00 34                    ; 1658: cbz w6, +0xc4                  -> 0x171c (.end_arg)
a5 00 00 35                    ; 165c: cbnz w5, +0x14                 -> 0x1670 (.not_ws)
df 80 00 71                    ; 1660: cmp w6, #0x20
c0 05 00 54                    ; 1664: b.eq +0xb8                     -> 0x171c (.end_arg)
df 24 00 71                    ; 1668: cmp w6, #0x09
80 05 00 54                    ; 166c: b.eq +0xb0                     -> 0x171c (.end_arg)
; .not_ws (1670):
df 70 01 71                    ; 1670: cmp w6, #0x5c                  ; '\\\\'
81 03 00 54                    ; 1674: b.ne +0x70                     -> 0x16e4 (.check_quote)
; Count backslash run: x7 = count
07 00 80 d2                    ; 1678: mov x7, #0
; .bs_count (167c):
21 04 00 91                    ; 167c: add x1, x1, #1
e7 04 00 91                    ; 1680: add x7, x7, #1
26 00 40 39                    ; 1684: ldrb w6, [x1]
df 70 01 71                    ; 1688: cmp w6, #0x5c
80 ff ff 54                    ; 168c: b.eq -0x10                     -> 0x167c (.bs_count)
; If next char is '"', emit (x7 >> 1) backslashes; odd -> literal '"', even -> .handle_quote
df 88 00 71                    ; 1690: cmp w6, #0x22                  ; '"'
a1 01 00 54                    ; 1694: b.ne +0x34                     -> 0x16c8 (.bs_emit_all)
e8 fc 41 d3                    ; 1698: lsr x8, x7, #1                 ; half = x7 >> 1
89 0b 80 52                    ; 169c: mov w9, #0x5c
; .bs_half_loop (16a0):
c8 00 00 b4                    ; 16a0: cbz x8, +0x18                  -> 0x16b8 (.bs_check_odd)
7f 00 04 eb                    ; 16a4: cmp x3, x4
42 00 00 54                    ; 16a8: b.hs +0x08                     -> 0x16b0
69 14 00 38                    ; 16ac: strb w9, [x3], #1
08 05 00 d1                    ; 16b0: sub x8, x8, #1
fb ff ff 17                    ; 16b4: b -0x14                        -> 0x16a0 (.bs_half_loop)
; .bs_check_odd (16b8):
a7 01 00 36                    ; 16b8: tbz w7, #0, +0x34              -> 0x16ec (.handle_quote)
21 04 00 91                    ; 16bc: add x1, x1, #1                 ; consume '"'
46 04 80 52                    ; 16c0: mov w6, #0x22                  ; literal '"'
12 00 00 14                    ; 16c4: b +0x48                        -> 0x170c (.emit_char)
; .bs_emit_all (16c8):
89 0b 80 52                    ; 16c8: mov w9, #0x5c
; .bs_all_loop (16cc):
47 fc ff b4                    ; 16cc: cbz x7, -0x78                  -> 0x1654 (.char_loop)
7f 00 04 eb                    ; 16d0: cmp x3, x4
42 00 00 54                    ; 16d4: b.hs +0x08                     -> 0x16dc
69 14 00 38                    ; 16d8: strb w9, [x3], #1
e7 04 00 d1                    ; 16dc: sub x7, x7, #1
fb ff ff 17                    ; 16e0: b -0x14                        -> 0x16cc (.bs_all_loop)
; .check_quote (16e4):
df 88 00 71                    ; 16e4: cmp w6, #0x22                  ; '"'
01 01 00 54                    ; 16e8: b.ne +0x20                     -> 0x1708 (.emit_regular)
; .handle_quote (16ec):
21 04 00 91                    ; 16ec: add x1, x1, #1                 ; consume '"'
85 00 00 34                    ; 16f0: cbz w5, +0x10                  -> 0x1700 (.toggle_q)
26 00 40 39                    ; 16f4: ldrb w6, [x1]
df 88 00 71                    ; 16f8: cmp w6, #0x22                  ; "" inside quotes -> literal '"'
60 00 00 54                    ; 16fc: b.eq +0x0c                     -> 0x1708 (.emit_regular)
; .toggle_q (1700):
a5 00 00 52                    ; 1700: eor w5, w5, #1
d4 ff ff 17                    ; 1704: b -0xb0                        -> 0x1654 (.char_loop)
; .emit_regular (1708):
21 04 00 91                    ; 1708: add x1, x1, #1
; .emit_char (170c):
7f 00 04 eb                    ; 170c: cmp x3, x4
42 00 00 54                    ; 1710: b.hs +0x08                     -> 0x1718
66 14 00 38                    ; 1714: strb w6, [x3], #1
cf ff ff 17                    ; 1718: b -0xc4                        -> 0x1654 (.char_loop)
; .end_arg (171c):
7f 14 00 38                    ; 171c: strb wzr, [x3], #1
c0 ff ff 17                    ; 1720: b -0x100                       -> 0x1620 (.skip_ws)
; .finish (1724):
5f 78 20 f8                    ; 1724: str xzr, [x2, x0, lsl #3]      ; argv[argc] = NULL
c0 03 5f d6                    ; 1728: ret
`,
  },

  // === 11. alloc_slot_find at 0x1890 (96 B, leaf) ===
  // Input: x0 = requested len. Checks 0 < x0 <= 64 MiB, page-aligns x0 -> x1, verifies
  // allocTotalBytes (0x24048) + x1 <= 64 MiB, scans allocTable (0x25100, 128 * 16 B)
  // for a free slot. Output: x0 = byte offset (0..2032) or -22/-12, x1 = aligned len.
  {
    name: "alloc_slot_find",
    rva: 0x1890,
    slotIndex: -1,
    unwind: "leaf",
    kind: "self_verified",
    hex: `
80 02 00 b4                    ; 1890: cbz x0, +0x50                  -> 0x18e0 (.einval)
04 80 a0 d2                    ; 1894: movz x4, #0x400, lsl #16       ; 0x4000000 (64 MiB)
1f 00 04 eb                    ; 1898: cmp x0, x4
68 02 00 54                    ; 189c: b.hi +0x4c                     -> 0x18e8 (.enomem)
01 fc 3f 91                    ; 18a0: add x1, x0, #0xfff
21 cc 74 92                    ; 18a4: and x1, x1, #~0xfff            ; page-aligned
02 01 00 f0                    ; 18a8: adrp x2, +0x23000              -> 0x24000 (.shim)
43 24 40 f9                    ; 18ac: ldr x3, [x2, #0x48]            ; allocTotalBytes
63 00 01 8b                    ; 18b0: add x3, x3, x1
7f 00 04 eb                    ; 18b4: cmp x3, x4
88 01 00 54                    ; 18b8: b.hi +0x30                     -> 0x18e8 (.enomem)
22 01 00 90                    ; 18bc: adrp x2, +0x24000              -> 0x25000
42 00 04 91                    ; 18c0: add x2, x2, #0x100             -> 0x25100 (allocTable)
00 00 80 d2                    ; 18c4: mov x0, #0                     ; offset = 0
; .scan (18c8):
45 68 60 f8                    ; 18c8: ldr x5, [x2, x0]               ; entry.ptr
05 01 00 b4                    ; 18cc: cbz x5, +0x20                  -> 0x18ec (.ret)
00 40 00 91                    ; 18d0: add x0, x0, #16
1f 00 20 f1                    ; 18d4: cmp x0, #2048
83 ff ff 54                    ; 18d8: b.lo -0x10                     -> 0x18c8 (.scan)
03 00 00 14                    ; 18dc: b +0x0c                        -> 0x18e8 (.enomem)
; .einval (18e0):
a0 02 80 92                    ; 18e0: mov x0, #-22                   ; -EINVAL
c0 03 5f d6                    ; 18e4: ret
; .enomem (18e8):
60 01 80 92                    ; 18e8: mov x0, #-12                   ; -ENOMEM
; .ret (18ec):
c0 03 5f d6                    ; 18ec: ret
`,
  },

  // === 12. handle_detach at 0x18F0 (96 B, leaf) ===
  // Input: x0 = tagged handle. Validates idx in 3..1023, active==1, gen match; clears active,
  // bumps gen (skipping 0 -> 1), returns x0 = raw HANDLE (or 0 on -EBADF).
  {
    name: "handle_detach",
    rva: 0x18f0,
    slotIndex: -1,
    unwind: "leaf",
    kind: "self_verified",
    hex: `
01 3c 00 12                    ; 18f0: and w1, w0, #0xffff            ; idx
3f 0c 00 71                    ; 18f4: cmp w1, #3
83 02 00 54                    ; 18f8: b.lo +0x50                     -> 0x1948 (.bad)
3f 00 10 71                    ; 18fc: cmp w1, #1024
42 02 00 54                    ; 1900: b.hs +0x48                     -> 0x1948 (.bad)
21 24 40 92                    ; 1904: and x1, x1, #0x3ff             ; bounded 0..1023
22 01 00 b0                    ; 1908: adrp x2, +0x25000              -> 0x26000 (handleTable)
42 10 01 8b                    ; 190c: add x2, x2, x1, lsl #4         ; &handleTable[idx]
43 28 40 39                    ; 1910: ldrb w3, [x2, #10]             ; active
a3 01 00 34                    ; 1914: cbz w3, +0x34                  -> 0x1948 (.bad)
04 7c 10 53                    ; 1918: lsr w4, w0, #16                ; gen
45 10 40 79                    ; 191c: ldrh w5, [x2, #8]
bf 00 04 6b                    ; 1920: cmp w5, w4
21 01 00 54                    ; 1924: b.ne +0x24                     -> 0x1948 (.bad)
40 00 40 f9                    ; 1928: ldr x0, [x2, #0]               ; HANDLE
5f 28 00 39                    ; 192c: strb wzr, [x2, #10]            ; active = 0
84 04 00 11                    ; 1930: add w4, w4, #1
84 3c 00 12                    ; 1934: and w4, w4, #0xffff
44 00 00 35                    ; 1938: cbnz w4, +0x08                 -> 0x1940
24 00 80 52                    ; 193c: mov w4, #1                     ; skip gen 0
44 10 00 79                    ; 1940: strh w4, [x2, #8]
c0 03 5f d6                    ; 1944: ret
; .bad (1948):
00 00 80 d2                    ; 1948: mov x0, #0
c0 03 5f d6                    ; 194c: ret
`,
  },

  // === 13. slot_3_close at 0x1950 (96 B <= 128 B, self_verified; files=1, dirs=2/3, sockets=4, polls=5) ===
  {
    name: "slot_3_close",
    rva: 0x1950,
    slotIndex: 3,
    unwind: "frame-fp-16-ehandler",
    kind: "self_verified",
    hex: `
fd 7b bf a9                    ; 1950: stp x29, x30, [sp, #-0x10]!
fd 03 00 91                    ; 1954: mov x29, sp
36 04 00 94                    ; 1958: bl +0x10d8                     -> 0x2a30 (handle_detach_full -> x0, w1=kind, w2=aux)
20 02 00 b4                    ; 195c: cbz x0, +0x44                  -> 0x19a0 (.ebadf)
3f 04 00 71                    ; 1960: cmp w1, #1
61 00 00 54                    ; 1964: b.ne +0x0c                     -> 0x1970 (.chk_sock)
4a fe ff 97                    ; 1968: bl -0x6d8                      -> 0x1290 (call_close_handle)
0b 00 00 14                    ; 196c: b +0x2c                        -> 0x1998 (.chk)
; .chk_sock (1970):
3f 18 00 71                    ; 1970: cmp w1, #6                     ; socket (kind=6, distinct from dir_eof=4)
61 00 00 54                    ; 1974: b.ne +0x0c                     -> 0x1980 (.chk_poll)
96 03 00 94                    ; 1978: bl +0xe58                      -> 0x27d0 (wsa_closesocket)
0a 00 00 14                    ; 197c: b +0x28                        -> 0x19a4 (.done)
; .chk_poll (1980):
3f 14 00 71                    ; 1980: cmp w1, #5
61 00 00 54                    ; 1984: b.ne +0x0c                     -> 0x1990 (.dir)
0a fe ff 97                    ; 1988: bl -0x7d8                      -> 0x11b0 (poll_set_free; takes w2!)
06 00 00 14                    ; 198c: b +0x18                        -> 0x19a4 (.done)
; .dir (1990):
ec 04 00 94                    ; 1990: bl +0x13b0                     -> 0x2d40 (dir_slot_free)
47 fe ff 97                    ; 1994: bl -0x6e4                      -> 0x12b0 (call_find_close)
; .chk (1998):
06 01 00 94                    ; 1998: bl +0x418                      -> 0x1db0 (win32_bool_ret)
02 00 00 14                    ; 199c: b +0x08                        -> 0x19a4 (.done)
; .ebadf (19a0):
00 01 80 92                    ; 19a0: mov x0, #-9
; .done (19a4):
bf 03 00 91                    ; 19a4: mov sp, x29
fd 7b c1 a8                    ; 19a8: ldp x29, x30, [sp], #0x10
c0 03 5f d6                    ; 19ac: ret
`,
  },

  // === 14. slot_4_mem_alloc at 0x19B0 (76 B <= 128 B, self_verified) ===
  {
    name: "slot_4_mem_alloc",
    rva: 0x19b0,
    slotIndex: 4,
    unwind: "frame-fp-32-ehandler",
    kind: "self_verified",
    hex: `
fd 7b be a9                    ; 19b0: stp x29, x30, [sp, #-0x20]!
fd 03 00 91                    ; 19b4: mov x29, sp
b6 ff ff 97                    ; 19b8: bl -0x128                      -> 0x1890 (alloc_slot_find)
a0 01 00 b7                    ; 19bc: tbnz x0, #63, +0x34            -> 0x19f0 (.done)
e0 07 01 a9                    ; 19c0: stp x0, x1, [sp, #0x10]        ; slotOff, alignedLen
00 00 80 d2                    ; 19c4: mov x0, #0
02 00 86 52                    ; 19c8: mov w2, #0x3000
83 00 80 52                    ; 19cc: mov w3, #4
40 fe ff 97                    ; 19d0: bl -0x700                      -> 0x12d0 (call_valloc)
1f 20 03 d5                    ; 19d4: nop
1f 20 03 d5                    ; 19d8: nop
80 00 00 b4                    ; 19dc: cbz x0, +0x10                  -> 0x19ec (.enomem)
e3 07 41 a9                    ; 19e0: ldp x3, x1, [sp, #0x10]
7b 05 00 94                    ; 19e4: bl +0x15ec                     -> 0x2fd0 (alloc_slot_commit)
02 00 00 14                    ; 19e8: b +0x08                        -> 0x19f0 (.done)
; .enomem (19ec):
60 01 80 92                    ; 19ec: mov x0, #-12
; .done (19f0):
bf 03 00 91                    ; 19f0: mov sp, x29
fd 7b c2 a8                    ; 19f4: ldp x29, x30, [sp], #0x20
c0 03 5f d6                    ; 19f8: ret
`,
  },

  // === 15. alloc_slot_remove at 0x1A40 (104 B, leaf) ===
  // Input: x0 = ptr, x1 = len. Aligns len, removes matching entry from allocTable (0x25100),
  // updates allocTotalBytes (0x24048). Returns x0 = ptr on match, or 0 on mismatch.
  {
    name: "alloc_slot_remove",
    rva: 0x1a40,
    slotIndex: -1,
    unwind: "leaf",
    kind: "self_verified",
    hex: `
00 02 00 b4                    ; 1a40: cbz x0, +0x40                  -> 0x1a80 (.fail)
e1 01 00 b4                    ; 1a44: cbz x1, +0x3c                  -> 0x1a80 (.fail)
21 fc 3f 91                    ; 1a48: add x1, x1, #0xfff
21 cc 74 92                    ; 1a4c: and x1, x1, #~0xfff            ; aligned len
22 01 00 90                    ; 1a50: adrp x2, +0x24000              -> 0x25000
42 00 04 91                    ; 1a54: add x2, x2, #0x100             -> 0x25100 (allocTable)
03 00 80 d2                    ; 1a58: mov x3, #0
; .scan (1a5c):
44 00 03 8b                    ; 1a5c: add x4, x2, x3
85 18 40 a9                    ; 1a60: ldp x5, x6, [x4, #0]
bf 00 00 eb                    ; 1a64: cmp x5, x0
61 00 00 54                    ; 1a68: b.ne +0x0c                     -> 0x1a74 (.next)
df 00 01 eb                    ; 1a6c: cmp x6, x1
c0 00 00 54                    ; 1a70: b.eq +0x18                     -> 0x1a88 (.found)
; .next (1a74):
63 40 00 91                    ; 1a74: add x3, x3, #16
7f 00 20 f1                    ; 1a78: cmp x3, #2048
03 ff ff 54                    ; 1a7c: b.lo -0x20                     -> 0x1a5c (.scan)
; .fail (1a80):
00 00 80 d2                    ; 1a80: mov x0, #0
c0 03 5f d6                    ; 1a84: ret
; .found (1a88):
63 18 7c 92                    ; 1a88: and x3, x3, #0x7f0             ; bounded 0..2032
44 00 03 8b                    ; 1a8c: add x4, x2, x3
9f 7c 00 a9                    ; 1a90: stp xzr, xzr, [x4, #0]
02 01 00 f0                    ; 1a94: adrp x2, +0x23000              -> 0x24000 (.shim)
45 24 40 f9                    ; 1a98: ldr x5, [x2, #0x48]
a5 00 01 cb                    ; 1a9c: sub x5, x5, x1
45 24 00 f9                    ; 1aa0: str x5, [x2, #0x48]
c0 03 5f d6                    ; 1aa4: ret
`,
  },

  // === 16. slot_5_mem_free at 0x1AB0 (64 B <= 128 B, self_verified) ===
  // host_mem_free(x0=ptr, x1=len) -> 0 or -EINVAL (-22)
  {
    name: "slot_5_mem_free",
    rva: 0x1ab0,
    slotIndex: 5,
    unwind: "frame-fp-16-ehandler",
    kind: "self_verified",
    hex: `
fd 7b bf a9                    ; 1ab0: stp x29, x30, [sp, #-0x10]!
fd 03 00 91                    ; 1ab4: mov x29, sp
e2 ff ff 97                    ; 1ab8: bl -0x78                       -> 0x1a40 (alloc_slot_remove)
20 01 00 b4                    ; 1abc: cbz x0, +0x24                  -> 0x1ae0 (.einval)
01 00 80 d2                    ; 1ac0: mov x1, #0                     ; dwSize = 0
02 00 90 52                    ; 1ac4: mov w2, #0x8000                ; MEM_RELEASE
0a fe ff 97                    ; 1ac8: bl -0x7d8                      -> 0x12f0 (call_vfree)
1f 20 03 d5                    ; 1acc: nop
1f 20 03 d5                    ; 1ad0: nop
60 00 00 34                    ; 1ad4: cbz w0, +0x0c                  -> 0x1ae0 (.einval)
00 00 80 d2                    ; 1ad8: mov x0, #0
02 00 00 14                    ; 1adc: b +0x08                        -> 0x1ae4 (.done)
; .einval (1ae0):
a0 02 80 92                    ; 1ae0: mov x0, #-22                   ; -EINVAL
; .done (1ae4):
bf 03 00 91                    ; 1ae4: mov sp, x29
fd 7b c1 a8                    ; 1ae8: ldp x29, x30, [sp], #0x10
c0 03 5f d6                    ; 1aec: ret
`,
  },

  // === 15. slot_6_clock_mono_ns at 0x1B00 (60 B <= 128 B) ===
  {
    name: "slot_6_clock_mono_ns",
    rva: 0x1b00,
    slotIndex: 6,
    unwind: "frame-fp-32-ehandler",
    hex: `
fd 7b be a9                    ; 1b00: stp x29, x30, [sp, #-0x20]!
fd 03 00 91                    ; 1b04: mov x29, sp
e0 63 00 91                    ; 1b08: add x0, sp, #0x18              ; &freq
d0 00 00 f0                    ; 1b0c: adrp x16, +0x1b000             -> 0x1C000
10 42 40 f9                    ; 1b10: ldr x16, [x16, #0x80]          ; QueryPerformanceFrequency
00 02 3f d6                    ; 1b14: blr x16
e0 43 00 91                    ; 1b18: add x0, sp, #0x10              ; &counter
d0 00 00 f0                    ; 1b1c: adrp x16, +0x1b000             -> 0x1C000
10 3e 40 f9                    ; 1b20: ldr x16, [x16, #0x78]          ; QueryPerformanceCounter
00 02 3f d6                    ; 1b24: blr x16
e0 07 41 a9                    ; 1b28: ldp x0, x1, [sp, #0x10]        ; x0=counter, x1=freq
39 05 00 94                    ; 1b2c: bl +0x14e4                     -> 0x3010 (qpc_to_ns)
bf 03 00 91                    ; 1b30: mov sp, x29
fd 7b c2 a8                    ; 1b34: ldp x29, x30, [sp], #0x20
c0 03 5f d6                    ; 1b38: ret
`,
  },

  // === 16. slot_7_clock_wall_ns at 0x1B80 (44 B <= 128 B) ===
  {
    name: "slot_7_clock_wall_ns",
    rva: 0x1b80,
    slotIndex: 7,
    unwind: "frame-fp-32-ehandler",
    hex: `
fd 7b be a9                    ; 1b80: stp x29, x30, [sp, #-0x20]!
fd 03 00 91                    ; 1b84: mov x29, sp
e0 43 00 91                    ; 1b88: add x0, sp, #0x10              ; &FILETIME
d0 00 00 f0                    ; 1b8c: adrp x16, +0x1b000             -> 0x1C000
10 46 40 f9                    ; 1b90: ldr x16, [x16, #0x88]          ; GetSystemTimePreciseAsFileTime
00 02 3f d6                    ; 1b94: blr x16
e0 0b 40 f9                    ; 1b98: ldr x0, [sp, #0x10]
2d 05 00 94                    ; 1b9c: bl +0x14b4                     -> 0x3050 (ft_to_unix_ns)
bf 03 00 91                    ; 1ba0: mov sp, x29
fd 7b c2 a8                    ; 1ba4: ldp x29, x30, [sp], #0x20
c0 03 5f d6                    ; 1ba8: ret
`,
  },

  // === 17a. slot_8_sleep_ns at 0x1BE0 (88 B <= 128 B) ===
  // Uses CREATE_WAITABLE_TIMER_HIGH_RESOLUTION, falling back to Sleep if unavailable.
  {
    name: "slot_8_sleep_ns",
    rva: 0x1be0,
    slotIndex: 8,
    unwind: "frame-fp-32-ehandler",
    hex: `
fd 7b be a9                    ; 1be0: stp x29, x30, [sp, #-0x20]!
fd 03 00 91                    ; 1be4: mov x29, sp
20 02 00 b4                    ; 1be8: cbz x0, +0x44                  -> 0x1c2c (.done)
e0 0b 00 f9                    ; 1bec: str x0, [sp, #0x10]            ; save ns
00 00 80 d2                    ; 1bf0: mov x0, #0                     ; lpTimerAttributes = NULL
01 00 80 d2                    ; 1bf4: mov x1, #0                     ; lpTimerName = NULL
42 00 80 52                    ; 1bf8: mov w2, #2                     ; CREATE_WAITABLE_TIMER_HIGH_RESOLUTION
63 00 80 52                    ; 1bfc: mov w3, #0x0003
e3 03 a0 72                    ; 1c00: movk w3, #0x001f, lsl #16      ; TIMER_ALL_ACCESS (0x1f0003)
d0 00 00 f0                    ; 1c04: adrp x16, +0x1b000             -> 0x1C000
10 92 40 f9                    ; 1c08: ldr x16, [x16, #0x120]         ; CreateWaitableTimerExW
00 02 3f d6                    ; 1c0c: blr x16
80 00 00 b4                    ; 1c10: cbz x0, +0x10                  -> 0x1c20 (.fallback)
e1 0b 40 f9                    ; 1c14: ldr x1, [sp, #0x10]            ; ns
42 03 00 94                    ; 1c18: bl +0xd08                      -> 0x2920 (timer_arm_wait)
03 00 00 14                    ; 1c1c: b +0x0c                        -> 0x1c28 (.ret0)
; .fallback (1c20):
e0 0b 40 f9                    ; 1c20: ldr x0, [sp, #0x10]            ; ns
c7 ff ff 97                    ; 1c24: bl -0xe4                       -> 0x1b40 (sleep_fallback)
; .ret0 (1c28):
00 00 80 d2                    ; 1c28: mov x0, #0
; .done (1c2c):
bf 03 00 91                    ; 1c2c: mov sp, x29
fd 7b c2 a8                    ; 1c30: ldp x29, x30, [sp], #0x20
c0 03 5f d6                    ; 1c34: ret
`,
  },

  // === 17b. ns_to_due100 at 0x2900 (28 B, self_verified, zero OS IAT calls) ===
  {
    name: "ns_to_due100",
    rva: 0x2900,
    slotIndex: -1,
    requiredAnySlot: [8],
    unwind: "leaf",
    kind: "self_verified",
    hex: `
81 0c 80 d2                    ; 2900: mov x1, #100
02 08 c1 9a                    ; 2904: udiv x2, x0, x1
43 80 01 9b                    ; 2908: msub x3, x2, x1, x0
7f 00 00 f1                    ; 290c: cmp x3, #0
42 04 82 9a                    ; 2910: csinc x2, x2, x2, eq           ; ceil(ns / 100)
e0 03 02 cb                    ; 2914: neg x0, x2                     ; negative 100-ns dueTime
c0 03 5f d6                    ; 2918: ret
`,
  },

  // === 17c. timer_arm_wait at 0x2920 (112 B <= 128 B) ===
  {
    name: "timer_arm_wait",
    rva: 0x2920,
    slotIndex: -1,
    requiredAnySlot: [8],
    unwind: "frame-fp-32-ehandler",
    hex: `
fd 7b be a9                    ; 2920: stp x29, x30, [sp, #-0x20]!
fd 03 00 91                    ; 2924: mov x29, sp
e0 0b 00 f9                    ; 2928: str x0, [sp, #0x10]            ; save hTimer
e0 03 01 aa                    ; 292c: mov x0, x1                     ; ns
f4 ff ff 97                    ; 2930: bl -0x30                       -> 0x2900 (ns_to_due100)
e0 0f 00 f9                    ; 2934: str x0, [sp, #0x18]            ; dueTime
e0 0b 40 f9                    ; 2938: ldr x0, [sp, #0x10]            ; hTimer
e1 63 00 91                    ; 293c: add x1, sp, #0x18              ; &dueTime
02 00 80 d2                    ; 2940: mov x2, #0                     ; lPeriod = 0
03 00 80 d2                    ; 2944: mov x3, #0                     ; pfnCompletion = NULL
04 00 80 d2                    ; 2948: mov x4, #0                     ; lpArg = NULL
05 00 80 d2                    ; 294c: mov x5, #0                     ; fResume = FALSE
d0 00 00 d0                    ; 2950: adrp x16, +0x1a000             -> 0x1C000
10 96 40 f9                    ; 2954: ldr x16, [x16, #0x128]         ; SetWaitableTimer
00 02 3f d6                    ; 2958: blr x16
c0 00 00 34                    ; 295c: cbz w0, +0x18                  -> 0x2974 (.close)
e0 0b 40 f9                    ; 2960: ldr x0, [sp, #0x10]            ; hTimer
01 00 80 12                    ; 2964: movn w1, #0                    ; INFINITE
d0 00 00 d0                    ; 2968: adrp x16, +0x1a000             -> 0x1C000
10 9a 40 f9                    ; 296c: ldr x16, [x16, #0x130]         ; WaitForSingleObject
00 02 3f d6                    ; 2970: blr x16
; .close (2974):
e0 0b 40 f9                    ; 2974: ldr x0, [sp, #0x10]            ; hTimer
d0 00 00 d0                    ; 2978: adrp x16, +0x1a000             -> 0x1C000
10 32 40 f9                    ; 297c: ldr x16, [x16, #0x60]          ; CloseHandle
00 02 3f d6                    ; 2980: blr x16
bf 03 00 91                    ; 2984: mov sp, x29
fd 7b c2 a8                    ; 2988: ldp x29, x30, [sp], #0x20
c0 03 5f d6                    ; 298c: ret
`,
  },

  // === 17d. sleep_fallback at 0x1B40 (36 B <= 128 B) ===
  {
    name: "sleep_fallback",
    rva: 0x1b40,
    slotIndex: -1,
    requiredAnySlot: [8],
    unwind: "frame-fp-16-ehandler",
    hex: `
fd 7b bf a9                    ; 1b40: stp x29, x30, [sp, #-0x10]!
fd 03 00 91                    ; 1b44: mov x29, sp
4e 05 00 94                    ; 1b48: bl +0x1538                     -> 0x3080 (ns_to_ms)
d0 00 00 f0                    ; 1b4c: adrp x16, +0x1b000             -> 0x1C000
10 4a 40 f9                    ; 1b50: ldr x16, [x16, #0x90]          ; Sleep
00 02 3f d6                    ; 1b54: blr x16
bf 03 00 91                    ; 1b58: mov sp, x29
fd 7b c1 a8                    ; 1b5c: ldp x29, x30, [sp], #0x10
c0 03 5f d6                    ; 1b60: ret
`,
  },

  // === 18. slot_9_get_random at 0x1C40 (100 B <= 128 B) ===
  // host_get_random(x0=buf, x1=len) -> bytes_filled or -HOST_ERRNO
  {
    name: "slot_9_get_random",
    rva: 0x1c40,
    slotIndex: 9,
    unwind: "frame-fp-32-ehandler",
    hex: `
fd 7b be a9                    ; 1c40: stp x29, x30, [sp, #-0x20]!
fd 03 00 91                    ; 1c44: mov x29, sp
21 02 00 b4                    ; 1c48: cbz x1, +0x44                  -> 0x1c8c (.zero)
e2 03 01 aa                    ; 1c4c: mov x2, x1                     ; len
e1 03 00 aa                    ; 1c50: mov x1, x0                     ; buf
bb fe ff 97                    ; 1c54: bl -0x514                      -> 0x1740 (check_out_buf)
00 02 00 b5                    ; 1c58: cbnz x0, +0x40                 -> 0x1c98 (.done)
e3 7b 00 32                    ; 1c5c: mov w3, #0x7fffffff
5f 00 03 eb                    ; 1c60: cmp x2, x3
62 80 82 9a                    ; 1c64: csel x2, x3, x2, hi            ; cbBuffer
e2 0b 00 f9                    ; 1c68: str x2, [sp, #0x10]            ; save len
00 00 80 d2                    ; 1c6c: mov x0, #0                     ; hAlgorithm = NULL
43 00 80 52                    ; 1c70: mov w3, #2                     ; BCRYPT_USE_SYSTEM_PREFERRED_RNG
d0 00 00 f0                    ; 1c74: adrp x16, +0x1b000             -> 0x1C000
10 c2 40 f9                    ; 1c78: ldr x16, [x16, #0x180]         ; BCryptGenRandom (0x1C180)
00 02 3f d6                    ; 1c7c: blr x16
a0 00 00 35                    ; 1c80: cbnz w0, +0x14                 -> 0x1c94 (.eio)
e0 0b 40 f9                    ; 1c84: ldr x0, [sp, #0x10]
04 00 00 14                    ; 1c88: b +0x10                        -> 0x1c98 (.done)
; .zero (1c8c):
00 00 80 d2                    ; 1c8c: mov x0, #0
02 00 00 14                    ; 1c90: b +0x08                        -> 0x1c98 (.done)
; .eio (1c94):
80 00 80 92                    ; 1c94: mov x0, #-5                    ; -EIO
; .done (1c98):
bf 03 00 91                    ; 1c98: mov sp, x29
fd 7b c2 a8                    ; 1c9c: ldp x29, x30, [sp], #0x20
c0 03 5f d6                    ; 1ca0: ret
`,
  },

  // === 19. slot_10_sys_info at 0x1CB0 (96 B <= 128 B) ===
  // host_sys_info(x0=out, x1=len) -> 13 ("win32 aarch64") or -ERANGE/-EFAULT
  {
    name: "slot_10_sys_info",
    rva: 0x1cb0,
    slotIndex: 10,
    unwind: "frame-fp-32-ehandler",
    kind: "self_verified",
    hex: `
fd 7b be a9                    ; 1cb0: stp x29, x30, [sp, #-0x20]!
fd 03 00 91                    ; 1cb4: mov x29, sp
3f 34 00 f1                    ; 1cb8: cmp x1, #13
23 02 00 54                    ; 1cbc: b.lo +0x44                     -> 0x1d00 (.erange)
e1 03 00 aa                    ; 1cc0: mov x1, x0                     ; out
a2 01 80 d2                    ; 1cc4: mov x2, #13                    ; len = 13
9e fe ff 97                    ; 1cc8: bl -0x588                      -> 0x1740 (check_out_buf)
c0 01 00 b5                    ; 1ccc: cbnz x0, +0x38                 -> 0x1d04 (.done)
e3 2e 8d d2                    ; 1cd0: movz x3, #0x6977               ; "wi"
c3 6d a6 f2                    ; 1cd4: movk x3, #0x336e, lsl #16      ; "n3"
43 06 c4 f2                    ; 1cd8: movk x3, #0x2032, lsl #32      ; "2 "
23 2c ec f2                    ; 1cdc: movk x3, #0x6161, lsl #48      ; "aa"
23 00 00 f9                    ; 1ce0: str x3, [x1, #0]
43 6e 8c 52                    ; 1ce4: movz w3, #0x6372               ; "rc"
03 cd a6 72                    ; 1ce8: movk w3, #0x3668, lsl #16      ; "h6"
23 08 00 b9                    ; 1cec: str w3, [x1, #8]
83 06 80 52                    ; 1cf0: movz w3, #0x34                 ; "4"
23 30 00 39                    ; 1cf4: strb w3, [x1, #12]
a0 01 80 d2                    ; 1cf8: mov x0, #13
02 00 00 14                    ; 1cfc: b +0x08                        -> 0x1d04 (.done)
; .erange (1d00):
20 04 80 92                    ; 1d00: mov x0, #-34                   ; -ERANGE
; .done (1d04):
bf 03 00 91                    ; 1d04: mov sp, x29
fd 7b c2 a8                    ; 1d08: ldp x29, x30, [sp], #0x20
c0 03 5f d6                    ; 1d0c: ret
`,
  },

  // === 20. slot_11_user_name at 0x1D20 (68 B <= 128 B) ===
  // host_user_name(x0=out, x1=len) -> 4 ("user") or -ERANGE/-EFAULT
  {
    name: "slot_11_user_name",
    rva: 0x1d20,
    slotIndex: 11,
    unwind: "frame-fp-32-ehandler",
    kind: "self_verified",
    hex: `
fd 7b be a9                    ; 1d20: stp x29, x30, [sp, #-0x20]!
fd 03 00 91                    ; 1d24: mov x29, sp
3f 10 00 f1                    ; 1d28: cmp x1, #4
43 01 00 54                    ; 1d2c: b.lo +0x28                     -> 0x1d54 (.erange)
e1 03 00 aa                    ; 1d30: mov x1, x0                     ; out
82 00 80 d2                    ; 1d34: mov x2, #4                     ; len = 4
82 fe ff 97                    ; 1d38: bl -0x5f8                      -> 0x1740 (check_out_buf)
e0 00 00 b5                    ; 1d3c: cbnz x0, +0x1c                 -> 0x1d58 (.done)
a3 6e 8e 52                    ; 1d40: movz w3, #0x7375               ; "us"
a3 4c ae 72                    ; 1d44: movk w3, #0x7265, lsl #16      ; "er"
23 00 00 b9                    ; 1d48: str w3, [x1, #0]
80 00 80 d2                    ; 1d4c: mov x0, #4
02 00 00 14                    ; 1d50: b +0x08                        -> 0x1d58 (.done)
; .erange (1d54):
20 04 80 92                    ; 1d54: mov x0, #-34                   ; -ERANGE
; .done (1d58):
bf 03 00 91                    ; 1d58: mov sp, x29
fd 7b c2 a8                    ; 1d5c: ldp x29, x30, [sp], #0x20
c0 03 5f d6                    ; 1d60: ret
`,
  },

  // === 21. win32_err_ret at 0x1D80 (40 B <= 128 B) ===
  // Shared OS error helper: calls GetLastError() -> map_win32_err_fs(w0, w1=0).
  {
    name: "win32_err_ret",
    rva: 0x1d80,
    slotIndex: -1,
    requiredAnySlot: [2, 3, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25],
    unwind: "frame-fp-16-ehandler",
    hex: `
fd 7b bf a9                    ; 1d80: stp x29, x30, [sp, #-0x10]!
fd 03 00 91                    ; 1d84: mov x29, sp
d0 00 00 f0                    ; 1d88: adrp x16, +0x1b000             -> 0x1C000
10 16 40 f9                    ; 1d8c: ldr x16, [x16, #0x28]          ; GetLastError
00 02 3f d6                    ; 1d90: blr x16
01 00 80 52                    ; 1d94: mov w1, #0
9a 02 00 94                    ; 1d98: bl +0xa68                      -> 0x2800 (map_win32_err_fs)
bf 03 00 91                    ; 1d9c: mov sp, x29
fd 7b c1 a8                    ; 1da0: ldp x29, x30, [sp], #0x10
c0 03 5f d6                    ; 1da4: ret
`,
  },

  // === 22. win32_bool_ret at 0x1DB0 (36 B <= 128 B) ===
  // Converts Win32 BOOL in w0 -> 0 on non-zero, else calls win32_err_ret (0x1D80).
  {
    name: "win32_bool_ret",
    rva: 0x1db0,
    slotIndex: -1,
    requiredAnySlot: [3, 17, 18, 19, 20, 21, 22, 24],
    unwind: "frame-fp-16-ehandler",
    kind: "self_verified",
    hex: `
fd 7b bf a9                    ; 1db0: stp x29, x30, [sp, #-0x10]!
fd 03 00 91                    ; 1db4: mov x29, sp
60 00 00 34                    ; 1db8: cbz w0, +0x0c                  -> 0x1dc4 (.err)
00 00 80 d2                    ; 1dbc: mov x0, #0
02 00 00 14                    ; 1dc0: b +0x08                        -> 0x1dc8 (.done)
; .err (1dc4):
ef ff ff 97                    ; 1dc4: bl -0x44                       -> 0x1d80 (win32_err_ret)
; .done (1dc8):
bf 03 00 91                    ; 1dc8: mov sp, x29
fd 7b c1 a8                    ; 1dcc: ldp x29, x30, [sp], #0x10
c0 03 5f d6                    ; 1dd0: ret
`,
  },

  // === 23. utf8_to_pathW at 0x1DE0 (112 B <= 128 B) ===
  {
    name: "utf8_to_pathW",
    rva: 0x1de0,
    slotIndex: -1,
    requiredAnySlot: [12, 13, 15, 18, 19, 20, 21, 22, 24],
    unwind: "frame-fp-32-ehandler",
    hex: `
fd 7b be a9                    ; 1de0: stp x29, x30, [sp, #-0x20]!
fd 03 00 91                    ; 1de4: mov x29, sp
e2 13 00 b9                    ; 1de8: str w2, [sp, #0x10]            ; bufSelect (0 or 1)
e0 0f 00 f9                    ; 1dec: str x0, [sp, #0x18]            ; save path
3c 04 00 94                    ; 1df0: bl +0x10f0                     -> 0x2ee0 (check_path_in; preserves x1!)
80 02 00 b7                    ; 1df4: tbnz x0, #63, +0x50            -> 0x1e44 (.done)
e2 0f 40 f9                    ; 1df8: ldr x2, [sp, #0x18]
e3 03 01 2a                    ; 1dfc: mov w3, w1
24 01 00 90                    ; 1e00: adrp x4, +0x24000              -> 0x25000
84 00 24 91                    ; 1e04: add x4, x4, #0x900
e5 13 40 b9                    ; 1e08: ldr w5, [sp, #0x10]
45 00 00 34                    ; 1e0c: cbz w5, +0x08                  -> 0x1e14
84 00 08 91                    ; 1e10: add x4, x4, #0x200
20 bd 9f 52                    ; 1e14: mov w0, #65001                 ; CP_UTF8 (0xfde9)
01 01 80 52                    ; 1e18: mov w1, #8
45 1f 80 52                    ; 1e1c: mov w5, #250
d0 00 00 f0                    ; 1e20: adrp x16, +0x1b000             -> 0x1C000
10 4e 40 f9                    ; 1e24: ldr x16, [x16, #0x98]          ; MultiByteToWideChar
00 02 3f d6                    ; 1e28: blr x16
1f 00 00 71                    ; 1e2c: cmp w0, #0
8d 00 00 54                    ; 1e30: b.le +0x10                     -> 0x1e40 (.einval)
e1 13 40 b9                    ; 1e34: ldr w1, [sp, #0x10]            ; bufSelect
a2 04 00 94                    ; 1e38: bl +0x1288                     -> 0x30c0 (nul_term_pathW; preserves x0!)
02 00 00 14                    ; 1e3c: b +0x08                        -> 0x1e44 (.done)
; .einval (1e40):
a0 02 80 92                    ; 1e40: mov x0, #-22
; .done (1e44):
bf 03 00 91                    ; 1e44: mov sp, x29
fd 7b c2 a8                    ; 1e48: ldp x29, x30, [sp], #0x20
c0 03 5f d6                    ; 1e4c: ret
`,
  },

  // === 24. path1_getattr at 0x1E80 (84 B <= 128 B) ===
  {
    name: "path1_getattr",
    rva: 0x1e80,
    slotIndex: -1,
    requiredAnySlot: [13, 15, 24],
    unwind: "frame-fp-32-ehandler",
    hex: `
fd 7b be a9                    ; 1e80: stp x29, x30, [sp, #-0x20]!
fd 03 00 91                    ; 1e84: mov x29, sp
02 00 80 52                    ; 1e88: mov w2, #0
d5 ff ff 97                    ; 1e8c: bl -0xac                       -> 0x1de0 (utf8_to_pathW)
c0 01 00 b7                    ; 1e90: tbnz x0, #63, +0x38            -> 0x1ec8 (.done)
e0 0b 00 f9                    ; 1e94: str x0, [sp, #0x10]
20 01 00 90                    ; 1e98: adrp x0, +0x24000              -> 0x25000
00 00 24 91                    ; 1e9c: add x0, x0, #0x900
01 00 80 52                    ; 1ea0: mov w1, #0
22 01 00 90                    ; 1ea4: adrp x2, +0x24000              -> 0x25000
42 00 34 91                    ; 1ea8: add x2, x2, #0xd00
d0 00 00 f0                    ; 1eac: adrp x16, +0x1b000             -> 0x1C000
10 5e 40 f9                    ; 1eb0: ldr x16, [x16, #0xb8]          ; GetFileAttributesExW
00 02 3f d6                    ; 1eb4: blr x16
60 00 00 34                    ; 1eb8: cbz w0, +0x0c                  -> 0x1ec4 (.err)
e0 0b 40 f9                    ; 1ebc: ldr x0, [sp, #0x10]
02 00 00 14                    ; 1ec0: b +0x08                        -> 0x1ec8 (.done)
; .err (1ec4):
af ff ff 97                    ; 1ec4: bl -0x144                      -> 0x1d80 (win32_err_ret)
; .done (1ec8):
bf 03 00 91                    ; 1ec8: mov sp, x29
fd 7b c2 a8                    ; 1ecc: ldp x29, x30, [sp], #0x20
c0 03 5f d6                    ; 1ed0: ret
`,
  },

  // === 25. utf8_to_path2W at 0x1EE0 (48 B <= 128 B) ===
  {
    name: "utf8_to_path2W",
    rva: 0x1ee0,
    slotIndex: -1,
    requiredAnySlot: [20, 21],
    unwind: "frame-fp-32-ehandler",
    kind: "self_verified",
    hex: `
fd 7b be a9                    ; 1ee0: stp x29, x30, [sp, #-0x20]!
fd 03 00 91                    ; 1ee4: mov x29, sp
e2 0f 01 a9                    ; 1ee8: stp x2, x3, [sp, #0x10]
02 00 80 52                    ; 1eec: mov w2, #0
bc ff ff 97                    ; 1ef0: bl -0x110                      -> 0x1de0 (utf8_to_pathW)
80 00 00 b7                    ; 1ef4: tbnz x0, #63, +0x10            -> 0x1f04 (.done)
e0 07 41 a9                    ; 1ef8: ldp x0, x1, [sp, #0x10]
22 00 80 52                    ; 1efc: mov w2, #1
b8 ff ff 97                    ; 1f00: bl -0x120                      -> 0x1de0 (utf8_to_pathW)
; .done (1f04):
bf 03 00 91                    ; 1f04: mov sp, x29
fd 7b c2 a8                    ; 1f08: ldp x29, x30, [sp], #0x20
c0 03 5f d6                    ; 1f0c: ret
`,
  },

  // === 26. emit_utf16_out at 0x1F20 (116 B <= 128 B) ===
  {
    name: "emit_utf16_out",
    rva: 0x1f20,
    slotIndex: -1,
    requiredAnySlot: [16, 23],
    unwind: "frame-fp-64-ehandler",
    hex: `
fd 7b bc a9                    ; 1f20: stp x29, x30, [sp, #-0x40]!
fd 03 00 91                    ; 1f24: mov x29, sp
e0 0f 01 a9                    ; 1f28: stp x0, x3, [sp, #0x10]        ; srcW, cch
e4 23 00 b9                    ; 1f2c: str w4, [sp, #0x20]            ; isDirRead
04 fe ff 97                    ; 1f30: bl -0x7f0                      -> 0x1740 (check_out_buf)
a0 02 00 b5                    ; 1f34: cbnz x0, +0x54                 -> 0x1f88 (.done)
02 02 00 b4                    ; 1f38: cbz x2, +0x40                  -> 0x1f78 (.overflow: outLen==0!)
e3 7b 00 32                    ; 1f3c: mov w3, #0x7fffffff
5f 00 03 eb                    ; 1f40: cmp x2, x3
62 80 82 9a                    ; 1f44: csel x2, x3, x2, hi
e4 03 01 aa                    ; 1f48: mov x4, x1
e5 03 02 aa                    ; 1f4c: mov x5, x2
e2 0f 41 a9                    ; 1f50: ldp x2, x3, [sp, #0x10]
20 bd 9f 52                    ; 1f54: mov w0, #65001                 ; CP_UTF8 (0xfde9)
01 00 80 52                    ; 1f58: mov w1, #0
06 00 80 d2                    ; 1f5c: mov x6, #0
07 00 80 d2                    ; 1f60: mov x7, #0
d0 00 00 f0                    ; 1f64: adrp x16, +0x1b000             -> 0x1C000
10 2a 40 f9                    ; 1f68: ldr x16, [x16, #0x50]          ; WideCharToMultiByte
00 02 3f d6                    ; 1f6c: blr x16
1f 00 00 71                    ; 1f70: cmp w0, #0
ac 00 00 54                    ; 1f74: b.gt +0x14                     -> 0x1f88 (.done)
; .overflow (1f78):
e4 23 40 b9                    ; 1f78: ldr w4, [sp, #0x20]
20 04 80 92                    ; 1f7c: mov x0, #-34                   ; -ERANGE (getcwd)
44 00 00 34                    ; 1f80: cbz w4, +0x08                  -> 0x1f88 (.done)
a0 02 80 92                    ; 1f84: mov x0, #-22                   ; -EINVAL (dir_read)
; .done (1f88):
bf 03 00 91                    ; 1f88: mov sp, x29
fd 7b c4 a8                    ; 1f8c: ldp x29, x30, [sp], #0x40
c0 03 5f d6                    ; 1f90: ret
`,
  },

  // === 27. slot_12_open at 0x1FA0 (112 B <= 128 B, self_verified) ===
  {
    name: "slot_12_open",
    rva: 0x1fa0,
    slotIndex: 12,
    unwind: "frame-fp-32-ehandler",
    kind: "self_verified",
    hex: `
fd 7b be a9                    ; 1fa0: stp x29, x30, [sp, #-0x20]!
fd 03 00 91                    ; 1fa4: mov x29, sp
e2 13 00 b9                    ; 1fa8: str w2, [sp, #0x10]
02 00 80 52                    ; 1fac: mov w2, #0
8c ff ff 97                    ; 1fb0: bl -0x1d0                      -> 0x1de0 (utf8_to_pathW)
80 02 00 b7                    ; 1fb4: tbnz x0, #63, +0x50            -> 0x2004 (.done)
e0 13 40 b9                    ; 1fb8: ldr w0, [sp, #0x10]
c9 02 00 94                    ; 1fbc: bl +0xb24                      -> 0x2ae0 (open_flags_xlate)
20 02 00 b7                    ; 1fc0: tbnz x0, #63, +0x44            -> 0x2004 (.done)
e1 03 00 2a                    ; 1fc4: mov w1, w0
20 01 00 90                    ; 1fc8: adrp x0, +0x24000              -> 0x25000
00 00 24 91                    ; 1fcc: add x0, x0, #0x900
e2 00 80 52                    ; 1fd0: mov w2, #7
03 00 80 d2                    ; 1fd4: mov x3, #0
06 00 80 d2                    ; 1fd8: mov x6, #0
cd fc ff 97                    ; 1fdc: bl -0xccc                      -> 0x1310 (call_create_file_w)
1f 20 03 d5                    ; 1fe0: nop
1f 20 03 d5                    ; 1fe4: nop
1f 04 00 b1                    ; 1fe8: cmn x0, #1
a0 00 00 54                    ; 1fec: b.eq +0x14                     -> 0x2000 (.err)
e2 13 40 b9                    ; 1ff0: ldr w2, [sp, #0x10]
42 18 06 53                    ; 1ff4: ubfx w2, w2, #6, #1
66 01 00 94                    ; 1ff8: bl +0x598                      -> 0x2590 (alloc_or_close_file)
02 00 00 14                    ; 1ffc: b +0x08                        -> 0x2004 (.done)
; .err (2000):
60 ff ff 97                    ; 2000: bl -0x280                      -> 0x1d80 (win32_err_ret)
; .done (2004):
bf 03 00 91                    ; 2004: mov sp, x29
fd 7b c2 a8                    ; 2008: ldp x29, x30, [sp], #0x20
c0 03 5f d6                    ; 200c: ret
`,
  },

  // === 28. slot_13_stat at 0x2020 (52 B <= 128 B, self_verified) ===
  {
    name: "slot_13_stat",
    rva: 0x2020,
    slotIndex: 13,
    unwind: "frame-fp-32-ehandler",
    kind: "self_verified",
    hex: `
fd 7b be a9                    ; 2020: stp x29, x30, [sp, #-0x20]!
fd 03 00 91                    ; 2024: mov x29, sp
e2 0b 00 f9                    ; 2028: str x2, [sp, #0x10]            ; save out
95 ff ff 97                    ; 202c: bl -0x1ac                      -> 0x1e80 (path1_getattr -> 0x25D00)
a0 00 00 b7                    ; 2030: tbnz x0, #63, +0x14            -> 0x2044 (.done)
00 00 80 52                    ; 2034: mov w0, #0                     ; isByHandle = 0
da 02 00 94                    ; 2038: bl +0xb68                      -> 0x2ba0 (pack_win32_stat -> 0x25D40)
e1 0b 40 f9                    ; 203c: ldr x1, [sp, #0x10]            ; out
30 04 00 94                    ; 2040: bl +0x10c0                     -> 0x3100 (copy_stat_out)
; .done (2044):
bf 03 00 91                    ; 2044: mov sp, x29
fd 7b c2 a8                    ; 2048: ldp x29, x30, [sp], #0x20
c0 03 5f d6                    ; 204c: ret
`,
  },

  // === 29. slot_14_fstat at 0x2080 (92 B <= 128 B, self_verified) ===
  {
    name: "slot_14_fstat",
    rva: 0x2080,
    slotIndex: 14,
    unwind: "frame-fp-32-ehandler",
    kind: "self_verified",
    hex: `
fd 7b be a9                    ; 2080: stp x29, x30, [sp, #-0x20]!
fd 03 00 91                    ; 2084: mov x29, sp
e1 0b 00 f9                    ; 2088: str x1, [sp, #0x10]
46 00 80 52                    ; 208c: mov w6, #2
18 02 00 94                    ; 2090: bl +0x860                      -> 0x28f0 (handle_resolve_rw)
c0 01 00 b4                    ; 2094: cbz x0, +0x38                  -> 0x20cc (.ebadf)
01 01 00 f0                    ; 2098: adrp x1, +0x23000              -> 0x25000
21 00 34 91                    ; 209c: add x1, x1, #0xd00
a8 01 00 94                    ; 20a0: bl +0x6a0                      -> 0x2740 (call_get_file_info)
1f 20 03 d5                    ; 20a4: nop
1f 20 03 d5                    ; 20a8: nop
c0 00 00 34                    ; 20ac: cbz w0, +0x18                  -> 0x20c4 (.err)
20 00 80 52                    ; 20b0: mov w0, #1
bb 02 00 94                    ; 20b4: bl +0xaec                      -> 0x2ba0 (pack_win32_stat)
e1 0b 40 f9                    ; 20b8: ldr x1, [sp, #0x10]
11 04 00 94                    ; 20bc: bl +0x1044                     -> 0x3100 (copy_stat_out)
04 00 00 14                    ; 20c0: b +0x10                        -> 0x20d0 (.done)
; .err (20c4):
2f ff ff 97                    ; 20c4: bl -0x344                      -> 0x1d80 (win32_err_ret)
02 00 00 14                    ; 20c8: b +0x08                        -> 0x20d0 (.done)
; .ebadf (20cc):
00 01 80 92                    ; 20cc: mov x0, #-9
; .done (20d0):
bf 03 00 91                    ; 20d0: mov sp, x29
fd 7b c2 a8                    ; 20d4: ldp x29, x30, [sp], #0x20
c0 03 5f d6                    ; 20d8: ret
`,
  },

  // === 30. slot_15_dir_open at 0x2110 (56 B <= 128 B, self_verified) ===
  {
    name: "slot_15_dir_open",
    rva: 0x2110,
    slotIndex: 15,
    unwind: "frame-fp-16-ehandler",
    kind: "self_verified",
    hex: `
fd 7b bf a9                    ; 2110: stp x29, x30, [sp, #-0x10]!
fd 03 00 91                    ; 2114: mov x29, sp
5a ff ff 97                    ; 2118: bl -0x298                      -> 0x1e80 (path1_getattr)
00 01 00 b7                    ; 211c: tbnz x0, #63, +0x20            -> 0x213c (.done)
01 01 00 f0                    ; 2120: adrp x1, +0x23000              -> 0x25000
21 00 34 91                    ; 2124: add x1, x1, #0xd00
22 00 40 b9                    ; 2128: ldr w2, [x1, #0]
62 00 20 36                    ; 212c: tbz w2, #4, +0x0c              -> 0x2138 (.enotdir)
28 01 00 94                    ; 2130: bl +0x4a0                      -> 0x25d0 (dir_open_find)
02 00 00 14                    ; 2134: b +0x08                        -> 0x213c (.done)
; .enotdir (2138):
60 02 80 92                    ; 2138: mov x0, #-20
; .done (213c):
bf 03 00 91                    ; 213c: mov sp, x29
fd 7b c1 a8                    ; 2140: ldp x29, x30, [sp], #0x10
c0 03 5f d6                    ; 2144: ret
`,
  },

  // === 31. slot_16_dir_read at 0x2160 (120 B <= 128 B) ===
  {
    name: "slot_16_dir_read",
    rva: 0x2160,
    slotIndex: 16,
    unwind: "frame-fp-64-ehandler",
    hex: `
fd 7b bc a9                    ; 2160: stp x29, x30, [sp, #-0x40]!
fd 03 00 91                    ; 2164: mov x29, sp
e1 0b 01 a9                    ; 2168: stp x1, x2, [sp, #0x10]
19 03 00 94                    ; 216c: bl +0xc64                      -> 0x2dd0 (dir_read_prep)
1f 00 00 f1                    ; 2170: cmp x0, #0
cd 02 00 54                    ; 2174: b.le +0x58                     -> 0x21cc (.done)
e2 0f 02 a9                    ; 2178: stp x2, x3, [sp, #0x20]
1f 04 00 f1                    ; 217c: cmp x0, #1
80 01 00 54                    ; 2180: b.eq +0x30                     -> 0x21b0 (.emit)
e0 03 01 aa                    ; 2184: mov x0, x1
42 04 40 92                    ; 2188: and x2, x2, #3
41 01 00 90                    ; 218c: adrp x1, +0x28000              -> 0x2A000
21 28 02 8b                    ; 2190: add x1, x1, x2, lsl #10
d0 00 00 d0                    ; 2194: adrp x16, +0x1a000             -> 0x1C000
10 66 40 f9                    ; 2198: ldr x16, [x16, #0xc8]          ; FindNextFileW
00 02 3f d6                    ; 219c: blr x16
80 00 00 35                    ; 21a0: cbnz w0, +0x10                 -> 0x21b0 (.emit)
e0 17 40 f9                    ; 21a4: ldr x0, [sp, #0x28]
46 03 00 94                    ; 21a8: bl +0xd18                      -> 0x2ec0 (dir_mark_eof)
08 00 00 14                    ; 21ac: b +0x20                        -> 0x21cc (.done)
; .emit (21b0):
e0 13 40 f9                    ; 21b0: ldr x0, [sp, #0x20]
2b 03 00 94                    ; 21b4: bl +0xcac                      -> 0x2e60 (append_lf_utf16 -> x0=cFileName, w3=cch, w4=1)
e1 0b 41 a9                    ; 21b8: ldp x1, x2, [sp, #0x10]
59 ff ff 97                    ; 21bc: bl -0x29c                      -> 0x1f20 (emit_utf16_out)
60 00 00 b6                    ; 21c0: tbz x0, #63, +0x0c             -> 0x21cc (.done: success!)
e1 17 40 f9                    ; 21c4: ldr x1, [sp, #0x28]            ; idx
e2 03 00 94                    ; 21c8: bl +0xf88                      -> 0x3150 (dir_mark_pending: preserves x0)
; .done (21cc):
bf 03 00 91                    ; 21cc: mov sp, x29
fd 7b c4 a8                    ; 21d0: ldp x29, x30, [sp], #0x40
c0 03 5f d6                    ; 21d4: ret
`,
  },

  // === 32. slot_17_dir_close at 0x21F0 (4 B <= 128 B, self_verified) ===
  {
    name: "slot_17_dir_close",
    rva: 0x21f0,
    slotIndex: 17,
    unwind: "leaf",
    kind: "self_verified",
    hex: `
d8 fd ff 17                    ; 21f0: b -0x8a0                       -> 0x1950 (slot_3_close)
`,
  },

  // === 33. slot_18_mkdir at 0x2200 (60 B <= 128 B, self_verified) ===
  {
    name: "slot_18_mkdir",
    rva: 0x2200,
    slotIndex: 18,
    unwind: "frame-fp-16-ehandler",
    kind: "self_verified",
    hex: `
fd 7b bf a9                    ; 2200: stp x29, x30, [sp, #-0x10]!
fd 03 00 91                    ; 2204: mov x29, sp
02 00 80 52                    ; 2208: mov w2, #0
f5 fe ff 97                    ; 220c: bl -0x42c                      -> 0x1de0 (utf8_to_pathW)
00 01 00 b7                    ; 2210: tbnz x0, #63, +0x20            -> 0x2230 (.done)
00 01 00 f0                    ; 2214: adrp x0, +0x23000              -> 0x25000
00 00 24 91                    ; 2218: add x0, x0, #0x900
01 00 80 d2                    ; 221c: mov x1, #0
44 fc ff 97                    ; 2220: bl -0xef0                      -> 0x1330 (call_create_dir_w)
1f 20 03 d5                    ; 2224: nop
1f 20 03 d5                    ; 2228: nop
e1 fe ff 97                    ; 222c: bl -0x47c                      -> 0x1db0 (win32_bool_ret)
; .done (2230):
bf 03 00 91                    ; 2230: mov sp, x29
fd 7b c1 a8                    ; 2234: ldp x29, x30, [sp], #0x10
c0 03 5f d6                    ; 2238: ret
`,
  },

  // === 34. slot_19_unlink at 0x2240 (100 B <= 128 B, self_verified) ===
  {
    name: "slot_19_unlink",
    rva: 0x2240,
    slotIndex: 19,
    unwind: "frame-fp-32-ehandler",
    kind: "self_verified",
    hex: `
fd 7b be a9                    ; 2240: stp x29, x30, [sp, #-0x20]!
fd 03 00 91                    ; 2244: mov x29, sp
5f 04 00 71                    ; 2248: cmp w2, #1
48 02 00 54                    ; 224c: b.hi +0x48                     -> 0x2294 (.einval)
e2 13 00 b9                    ; 2250: str w2, [sp, #0x10]
02 00 80 52                    ; 2254: mov w2, #0
e2 fe ff 97                    ; 2258: bl -0x478                      -> 0x1de0 (utf8_to_pathW)
e0 01 00 b7                    ; 225c: tbnz x0, #63, +0x3c            -> 0x2298 (.done)
00 01 00 f0                    ; 2260: adrp x0, +0x23000              -> 0x25000
00 00 24 91                    ; 2264: add x0, x0, #0x900
e1 13 40 b9                    ; 2268: ldr w1, [sp, #0x10]
a1 00 00 35                    ; 226c: cbnz w1, +0x14                 -> 0x2280 (.rmdir)
38 fc ff 97                    ; 2270: bl -0xf20                      -> 0x1350 (call_delete_file_w)
1f 20 03 d5                    ; 2274: nop
1f 20 03 d5                    ; 2278: nop
04 00 00 14                    ; 227c: b +0x10                        -> 0x228c (.chk)
; .rmdir (2280):
3c fc ff 97                    ; 2280: bl -0xf10                      -> 0x1370 (call_remove_dir_w)
1f 20 03 d5                    ; 2284: nop
1f 20 03 d5                    ; 2288: nop
; .chk (228c):
c9 fe ff 97                    ; 228c: bl -0x4dc                      -> 0x1db0 (win32_bool_ret)
02 00 00 14                    ; 2290: b +0x08                        -> 0x2298 (.done)
; .einval (2294):
a0 02 80 92                    ; 2294: mov x0, #-22
; .done (2298):
bf 03 00 91                    ; 2298: mov sp, x29
fd 7b c2 a8                    ; 229c: ldp x29, x30, [sp], #0x20
c0 03 5f d6                    ; 22a0: ret
`,
  },

  // === 35. slot_20_rename at 0x22B0 (64 B <= 128 B, self_verified) ===
  {
    name: "slot_20_rename",
    rva: 0x22b0,
    slotIndex: 20,
    unwind: "frame-fp-16-ehandler",
    kind: "self_verified",
    hex: `
fd 7b bf a9                    ; 22b0: stp x29, x30, [sp, #-0x10]!
fd 03 00 91                    ; 22b4: mov x29, sp
0a ff ff 97                    ; 22b8: bl -0x3d8                      -> 0x1ee0 (utf8_to_path2W)
40 01 00 b7                    ; 22bc: tbnz x0, #63, +0x28            -> 0x22e4 (.done)
00 01 00 f0                    ; 22c0: adrp x0, +0x23000              -> 0x25000
00 00 24 91                    ; 22c4: add x0, x0, #0x900
01 01 00 f0                    ; 22c8: adrp x1, +0x23000              -> 0x25000
21 00 2c 91                    ; 22cc: add x1, x1, #0xb00
22 00 80 52                    ; 22d0: mov w2, #1
fb 00 00 94                    ; 22d4: bl +0x3ec                      -> 0x26c0 (call_move_file_w)
1f 20 03 d5                    ; 22d8: nop
1f 20 03 d5                    ; 22dc: nop
b4 fe ff 97                    ; 22e0: bl -0x530                      -> 0x1db0 (win32_bool_ret)
; .done (22e4):
bf 03 00 91                    ; 22e4: mov sp, x29
fd 7b c1 a8                    ; 22e8: ldp x29, x30, [sp], #0x10
c0 03 5f d6                    ; 22ec: ret
`,
  },

  // === 36. slot_21_link at 0x2300 (100 B <= 128 B, self_verified) ===
  {
    name: "slot_21_link",
    rva: 0x2300,
    slotIndex: 21,
    unwind: "frame-fp-32-ehandler",
    kind: "self_verified",
    hex: `
fd 7b be a9                    ; 2300: stp x29, x30, [sp, #-0x20]!
fd 03 00 91                    ; 2304: mov x29, sp
e4 13 00 b9                    ; 2308: str w4, [sp, #0x10]
f5 fe ff 97                    ; 230c: bl -0x42c                      -> 0x1ee0 (utf8_to_path2W)
40 02 00 b7                    ; 2310: tbnz x0, #63, +0x48            -> 0x2358 (.done)
00 01 00 f0                    ; 2314: adrp x0, +0x23000              -> 0x25000
00 00 2c 91                    ; 2318: add x0, x0, #0xb00
01 01 00 f0                    ; 231c: adrp x1, +0x23000              -> 0x25000
21 00 24 91                    ; 2320: add x1, x1, #0x900
e3 13 40 b9                    ; 2324: ldr w3, [sp, #0x10]
c3 00 00 35                    ; 2328: cbnz w3, +0x18                 -> 0x2340 (.sym)
02 00 80 d2                    ; 232c: mov x2, #0
ec 00 00 94                    ; 2330: bl +0x3b0                      -> 0x26e0 (call_hard_link_w)
1f 20 03 d5                    ; 2334: nop
1f 20 03 d5                    ; 2338: nop
06 00 00 14                    ; 233c: b +0x18                        -> 0x2354 (.chk)
; .sym (2340):
42 00 80 52                    ; 2340: mov w2, #2
ef 00 00 94                    ; 2344: bl +0x3bc                      -> 0x2700 (call_sym_link_w)
1f 20 03 d5                    ; 2348: nop
1f 20 03 d5                    ; 234c: nop
00 1c 00 12                    ; 2350: and w0, w0, #0xff
; .chk (2354):
97 fe ff 97                    ; 2354: bl -0x5a4                      -> 0x1db0 (win32_bool_ret)
; .done (2358):
bf 03 00 91                    ; 2358: mov sp, x29
fd 7b c2 a8                    ; 235c: ldp x29, x30, [sp], #0x20
c0 03 5f d6                    ; 2360: ret
`,
  },

  // === 37. slot_22_utimes at 0x2370 (108 B <= 128 B, self_verified) ===
  {
    name: "slot_22_utimes",
    rva: 0x2370,
    slotIndex: 22,
    unwind: "frame-fp-32-ehandler",
    kind: "self_verified",
    hex: `
fd 7b be a9                    ; 2370: stp x29, x30, [sp, #-0x20]!
fd 03 00 91                    ; 2374: mov x29, sp
e2 0f 01 a9                    ; 2378: stp x2, x3, [sp, #0x10]
02 00 80 52                    ; 237c: mov w2, #0
98 fe ff 97                    ; 2380: bl -0x5a0                      -> 0x1de0 (utf8_to_pathW)
60 02 00 b7                    ; 2384: tbnz x0, #63, +0x4c            -> 0x23d0 (.done)
e0 07 41 a9                    ; 2388: ldp x0, x1, [sp, #0x10]
41 02 00 94                    ; 238c: bl +0x904                      -> 0x2c90 (store_utimes_ft)
00 01 00 f0                    ; 2390: adrp x0, +0x23000              -> 0x25000
00 00 24 91                    ; 2394: add x0, x0, #0x900
01 20 80 52                    ; 2398: mov w1, #0x100
e2 00 80 52                    ; 239c: mov w2, #7
03 00 80 d2                    ; 23a0: mov x3, #0
64 00 80 52                    ; 23a4: mov w4, #3
05 40 a0 52                    ; 23a8: movz w5, #0x200, lsl #16
06 00 80 d2                    ; 23ac: mov x6, #0
d8 fb ff 97                    ; 23b0: bl -0x10a0                     -> 0x1310 (call_create_file_w)
1f 20 03 d5                    ; 23b4: nop
1f 20 03 d5                    ; 23b8: nop
1f 04 00 b1                    ; 23bc: cmn x0, #1
60 00 00 54                    ; 23c0: b.eq +0x0c                     -> 0x23cc (.err)
a7 00 00 94                    ; 23c4: bl +0x29c                      -> 0x2660 (utimes_apply)
02 00 00 14                    ; 23c8: b +0x08                        -> 0x23d0 (.done)
; .err (23cc):
6d fe ff 97                    ; 23cc: bl -0x64c                      -> 0x1d80 (win32_err_ret)
; .done (23d0):
bf 03 00 91                    ; 23d0: mov sp, x29
fd 7b c2 a8                    ; 23d4: ldp x29, x30, [sp], #0x20
c0 03 5f d6                    ; 23d8: ret
`,
  },

  // === 38. slot_23_getcwd at 0x23F0 (100 B <= 128 B, self_verified) ===
  {
    name: "slot_23_getcwd",
    rva: 0x23f0,
    slotIndex: 23,
    unwind: "frame-fp-32-ehandler",
    kind: "self_verified",
    hex: `
fd 7b be a9                    ; 23f0: stp x29, x30, [sp, #-0x20]!
fd 03 00 91                    ; 23f4: mov x29, sp
e0 07 01 a9                    ; 23f8: stp x0, x1, [sp, #0x10]
e0 1f 80 52                    ; 23fc: mov w0, #255
01 01 00 f0                    ; 2400: adrp x1, +0x23000              -> 0x25000
21 00 24 91                    ; 2404: add x1, x1, #0x900
da 00 00 94                    ; 2408: bl +0x368                      -> 0x2770 (call_get_cwd_w)
1f 20 03 d5                    ; 240c: nop
1f 20 03 d5                    ; 2410: nop
80 01 00 34                    ; 2414: cbz w0, +0x30                  -> 0x2444 (.err)
1f fc 03 71                    ; 2418: cmp w0, #255
08 01 00 54                    ; 241c: b.hi +0x20                     -> 0x243c (.erange)
e3 03 00 2a                    ; 2420: mov w3, w0
04 00 80 52                    ; 2424: mov w4, #0
e1 0b 41 a9                    ; 2428: ldp x1, x2, [sp, #0x10]
00 01 00 f0                    ; 242c: adrp x0, +0x23000              -> 0x25000
00 00 24 91                    ; 2430: add x0, x0, #0x900
bb fe ff 97                    ; 2434: bl -0x514                      -> 0x1f20 (emit_utf16_out)
04 00 00 14                    ; 2438: b +0x10                        -> 0x2448 (.done)
; .erange (243c):
20 04 80 92                    ; 243c: mov x0, #-34
02 00 00 14                    ; 2440: b +0x08                        -> 0x2448 (.done)
; .err (2444):
4f fe ff 97                    ; 2444: bl -0x6c4                      -> 0x1d80 (win32_err_ret)
; .done (2448):
bf 03 00 91                    ; 2448: mov sp, x29
fd 7b c2 a8                    ; 244c: ldp x29, x30, [sp], #0x20
c0 03 5f d6                    ; 2450: ret
`,
  },

  // === 39. slot_24_chmod at 0x2460 (84 B <= 128 B, self_verified) ===
  {
    name: "slot_24_chmod",
    rva: 0x2460,
    slotIndex: 24,
    unwind: "frame-fp-32-ehandler",
    kind: "self_verified",
    hex: `
fd 7b be a9                    ; 2460: stp x29, x30, [sp, #-0x20]!
fd 03 00 91                    ; 2464: mov x29, sp
e2 13 00 b9                    ; 2468: str w2, [sp, #0x10]
85 fe ff 97                    ; 246c: bl -0x5ec                      -> 0x1e80 (path1_getattr)
c0 01 00 b7                    ; 2470: tbnz x0, #63, +0x38            -> 0x24a8 (.done)
03 01 00 f0                    ; 2474: adrp x3, +0x23000              -> 0x25000
63 00 34 91                    ; 2478: add x3, x3, #0xd00
61 00 40 b9                    ; 247c: ldr w1, [x3, #0]
21 78 1f 12                    ; 2480: and w1, w1, #~1
e2 13 40 b9                    ; 2484: ldr w2, [sp, #0x10]
42 00 38 37                    ; 2488: tbnz w2, #7, +0x08             -> 0x2490
21 00 00 32                    ; 248c: orr w1, w1, #1
00 01 00 f0                    ; 2490: adrp x0, +0x23000              -> 0x25000
00 00 24 91                    ; 2494: add x0, x0, #0x900
a2 00 00 94                    ; 2498: bl +0x288                      -> 0x2720 (call_set_attrs_w)
1f 20 03 d5                    ; 249c: nop
1f 20 03 d5                    ; 24a0: nop
43 fe ff 97                    ; 24a4: bl -0x6f4                      -> 0x1db0 (win32_bool_ret)
; .done (24a8):
bf 03 00 91                    ; 24a8: mov sp, x29
fd 7b c2 a8                    ; 24ac: ldp x29, x30, [sp], #0x20
c0 03 5f d6                    ; 24b0: ret
`,
  },

  // === 40. slot_25_seek at 0x24C0 (92 B <= 128 B) ===
  {
    name: "slot_25_seek",
    rva: 0x24c0,
    slotIndex: 25,
    unwind: "frame-fp-32-ehandler",
    hex: `
fd 7b be a9                    ; 24c0: stp x29, x30, [sp, #-0x20]!
fd 03 00 91                    ; 24c4: mov x29, sp
5f 08 00 71                    ; 24c8: cmp w2, #2
c8 01 00 54                    ; 24cc: b.hi +0x38                     -> 0x2504 (.einval)
46 00 80 52                    ; 24d0: mov w6, #2
07 01 00 94                    ; 24d4: bl +0x41c                      -> 0x28f0 (handle_resolve_rw)
a0 01 00 b4                    ; 24d8: cbz x0, +0x34                  -> 0x250c (.ebadf)
e3 03 02 2a                    ; 24dc: mov w3, w2
e2 43 00 91                    ; 24e0: add x2, sp, #0x10
d0 00 00 d0                    ; 24e4: adrp x16, +0x1a000             -> 0x1C000
10 56 40 f9                    ; 24e8: ldr x16, [x16, #0xa8]          ; SetFilePointerEx
00 02 3f d6                    ; 24ec: blr x16
60 00 00 34                    ; 24f0: cbz w0, +0x0c                  -> 0x24fc (.err)
e0 0b 40 f9                    ; 24f4: ldr x0, [sp, #0x10]
06 00 00 14                    ; 24f8: b +0x18                        -> 0x2510 (.done)
; .err (24fc):
21 fe ff 97                    ; 24fc: bl -0x77c                      -> 0x1d80 (win32_err_ret)
04 00 00 14                    ; 2500: b +0x10                        -> 0x2510 (.done)
; .einval (2504):
a0 02 80 92                    ; 2504: mov x0, #-22
02 00 00 14                    ; 2508: b +0x08                        -> 0x2510 (.done)
; .ebadf (250c):
00 01 80 92                    ; 250c: mov x0, #-9
; .done (2510):
bf 03 00 91                    ; 2510: mov sp, x29
fd 7b c2 a8                    ; 2514: ldp x29, x30, [sp], #0x20
c0 03 5f d6                    ; 2518: ret
`,
  },

  // === 41. alloc_or_close_file at 0x2590 (56 B <= 128 B) ===
  {
    name: "alloc_or_close_file",
    rva: 0x2590,
    slotIndex: -1,
    requiredAnySlot: [12],
    unwind: "frame-fp-32-ehandler",
    hex: `
fd 7b be a9                    ; 2590: stp x29, x30, [sp, #-0x20]!
fd 03 00 91                    ; 2594: mov x29, sp
e0 0b 00 f9                    ; 2598: str x0, [sp, #0x10]
21 00 80 52                    ; 259c: mov w1, #1
04 01 00 94                    ; 25a0: bl +0x410                      -> 0x29b0 (handle_alloc)
c0 00 00 b6                    ; 25a4: tbz x0, #63, +0x18             -> 0x25bc (.done)
e0 0b 40 f9                    ; 25a8: ldr x0, [sp, #0x10]
d0 00 00 d0                    ; 25ac: adrp x16, +0x1a000             -> 0x1C000
10 32 40 f9                    ; 25b0: ldr x16, [x16, #0x60]          ; CloseHandle
00 02 3f d6                    ; 25b4: blr x16
e0 02 80 92                    ; 25b8: mov x0, #-24
; .done (25bc):
bf 03 00 91                    ; 25bc: mov sp, x29
fd 7b c2 a8                    ; 25c0: ldp x29, x30, [sp], #0x20
c0 03 5f d6                    ; 25c4: ret
`,
  },

  // === 42. dir_open_find at 0x25D0 (132 B) ===
  {
    name: "dir_open_find",
    rva: 0x25d0,
    slotIndex: -1,
    requiredAnySlot: [15],
    unwind: "frame-fp-32-ehandler",
    hex: `
fd 7b be a9                    ; 25d0: stp x29, x30, [sp, #-0x20]!
fd 03 00 91                    ; 25d4: mov x29, sp
e6 01 00 94                    ; 25d8: bl +0x798                      -> 0x2d70 (append_dir_wildcard)
c1 01 00 94                    ; 25dc: bl +0x704                      -> 0x2ce0 (dir_slot_alloc)
40 03 00 b7                    ; 25e0: tbnz x0, #63, +0x68            -> 0x2648 (.done)
e0 13 00 b9                    ; 25e4: str w0, [sp, #0x10]
02 04 40 92                    ; 25e8: and x2, x0, #3
41 01 00 90                    ; 25ec: adrp x1, +0x28000              -> 0x2A000
21 28 02 8b                    ; 25f0: add x1, x1, x2, lsl #10
00 01 00 f0                    ; 25f4: adrp x0, +0x23000              -> 0x25000
00 00 24 91                    ; 25f8: add x0, x0, #0x900
d0 00 00 d0                    ; 25fc: adrp x16, +0x1a000             -> 0x1C000
10 62 40 f9                    ; 2600: ldr x16, [x16, #0xc0]          ; FindFirstFileW
00 02 3f d6                    ; 2604: blr x16
1f 04 00 b1                    ; 2608: cmn x0, #1
80 01 00 54                    ; 260c: b.eq +0x30                     -> 0x263c (.free_err)
e0 0f 00 f9                    ; 2610: str x0, [sp, #0x18]
41 00 80 52                    ; 2614: mov w1, #2
e2 13 40 b9                    ; 2618: ldr w2, [sp, #0x10]
e5 00 00 94                    ; 261c: bl +0x394                      -> 0x29b0 (handle_alloc)
40 01 00 b6                    ; 2620: tbz x0, #63, +0x28             -> 0x2648 (.done)
e0 0f 40 f9                    ; 2624: ldr x0, [sp, #0x18]
d0 00 00 d0                    ; 2628: adrp x16, +0x1a000             -> 0x1C000
10 6a 40 f9                    ; 262c: ldr x16, [x16, #0xd0]          ; FindClose
00 02 3f d6                    ; 2630: blr x16
e0 02 80 92                    ; 2634: mov x0, #-24
02 00 00 14                    ; 2638: b +0x08                        -> 0x2640 (.free_slot)
; .free_err (263c):
d1 fd ff 97                    ; 263c: bl -0x8bc                      -> 0x1d80 (win32_err_ret)
; .free_slot (2640):
e2 13 40 b9                    ; 2640: ldr w2, [sp, #0x10]
bf 01 00 94                    ; 2644: bl +0x6fc                      -> 0x2d40 (dir_slot_free)
; .done (2648):
bf 03 00 91                    ; 2648: mov sp, x29
fd 7b c2 a8                    ; 264c: ldp x29, x30, [sp], #0x20
c0 03 5f d6                    ; 2650: ret
`,
  },

  // === 43. utimes_apply at 0x2660 (80 B <= 128 B) ===
  // Continuation of slot_22_utimes: x0=hFile, [0x25D00]=ftA, [0x25D08]=ftM.
  {
    name: "utimes_apply",
    rva: 0x2660,
    slotIndex: -1,
    requiredAnySlot: [22],
    unwind: "frame-fp-32-ehandler",
    hex: `
fd 7b be a9                    ; 2660: stp x29, x30, [sp, #-0x20]!
fd 03 00 91                    ; 2664: mov x29, sp
e0 0b 00 f9                    ; 2668: str x0, [sp, #0x10]            ; save hFile
01 00 80 d2                    ; 266c: mov x1, #0                     ; lpCreationTime = NULL
02 01 00 f0                    ; 2670: adrp x2, +0x23000              -> 0x25000
42 00 34 91                    ; 2674: add x2, x2, #0xd00             -> 0x25D00 (&ftA)
43 20 00 91                    ; 2678: add x3, x2, #8                 -> 0x25D08 (&ftM)
d0 00 00 d0                    ; 267c: adrp x16, +0x1a000             -> 0x1C000
10 86 40 f9                    ; 2680: ldr x16, [x16, #0x108]         ; SetFileTime
00 02 3f d6                    ; 2684: blr x16
e0 1b 00 b9                    ; 2688: str w0, [sp, #0x18]            ; save ok
e0 0b 40 f9                    ; 268c: ldr x0, [sp, #0x10]
d0 00 00 d0                    ; 2690: adrp x16, +0x1a000             -> 0x1C000
10 32 40 f9                    ; 2694: ldr x16, [x16, #0x60]          ; CloseHandle
00 02 3f d6                    ; 2698: blr x16
e0 1b 40 b9                    ; 269c: ldr w0, [sp, #0x18]
c4 fd ff 97                    ; 26a0: bl -0x8f0                      -> 0x1db0 (win32_bool_ret)
bf 03 00 91                    ; 26a4: mov sp, x29
fd 7b c2 a8                    ; 26a8: ldp x29, x30, [sp], #0x20
c0 03 5f d6                    ; 26ac: ret
`,
  },

  // === SELF-VERIFIED PURE ARM64 LEAF HELPERS (0x2800..0x3050, ZERO IAT CALLS) ===

  // === S1. map_win32_err_fs at 0x2800 (self_verified, leaf) ===
  {
    name: "map_win32_err_fs",
    rva: 0x2800,
    slotIndex: -1,
    unwind: "leaf",
    kind: "self_verified",
    hex: `
1f 08 00 71                    ; 2800: cmp w0, #2
60 00 00 54                    ; 2804: b.eq +0x0c                     -> 0x2810
1f 0c 00 71                    ; 2808: cmp w0, #3
61 00 00 54                    ; 280c: b.ne +0x0c                     -> 0x2818
20 00 80 92                    ; 2810: mov x0, #-2                    ; -ENOENT
c0 03 5f d6                    ; 2814: ret
1f 14 00 71                    ; 2818: cmp w0, #5
60 00 00 54                    ; 281c: b.eq +0x0c                     -> 0x2828
1f 80 00 71                    ; 2820: cmp w0, #32
61 00 00 54                    ; 2824: b.ne +0x0c                     -> 0x2830
80 01 80 92                    ; 2828: mov x0, #-13                   ; -EACCES
c0 03 5f d6                    ; 282c: ret
1f 18 00 71                    ; 2830: cmp w0, #6
61 00 00 54                    ; 2834: b.ne +0x0c                     -> 0x2840
00 01 80 92                    ; 2838: mov x0, #-9                    ; -EBADF
c0 03 5f d6                    ; 283c: ret
1f 20 00 71                    ; 2840: cmp w0, #8
60 00 00 54                    ; 2844: b.eq +0x0c                     -> 0x2850
1f 38 00 71                    ; 2848: cmp w0, #14
61 00 00 54                    ; 284c: b.ne +0x0c                     -> 0x2858
60 01 80 92                    ; 2850: mov x0, #-12                   ; -ENOMEM
c0 03 5f d6                    ; 2854: ret
1f 40 01 71                    ; 2858: cmp w0, #80
60 00 00 54                    ; 285c: b.eq +0x0c                     -> 0x2868
1f dc 02 71                    ; 2860: cmp w0, #183
61 00 00 54                    ; 2864: b.ne +0x0c                     -> 0x2870
00 02 80 92                    ; 2868: mov x0, #-17                   ; -EEXIST
c0 03 5f d6                    ; 286c: ret
1f 5c 01 71                    ; 2870: cmp w0, #87
60 00 00 54                    ; 2874: b.eq +0x0c                     -> 0x2880
1f ec 01 71                    ; 2878: cmp w0, #123
61 00 00 54                    ; 287c: b.ne +0x0c                     -> 0x2888
a0 02 80 92                    ; 2880: mov x0, #-22                   ; -EINVAL
c0 03 5f d6                    ; 2884: ret
1f b4 01 71                    ; 2888: cmp w0, #109
60 00 00 54                    ; 288c: b.eq +0x0c                     -> 0x2898
1f a0 03 71                    ; 2890: cmp w0, #232
a1 00 00 54                    ; 2894: b.ne +0x14                     -> 0x28a8
e0 03 80 92                    ; 2898: mov x0, #-32                   ; -EPIPE
41 00 00 34                    ; 289c: cbz w1, +0x08                  -> 0x28a4
00 00 80 d2                    ; 28a0: mov x0, #0                     ; read EOF
c0 03 5f d6                    ; 28a4: ret
1f 44 02 71                    ; 28a8: cmp w0, #145
61 00 00 54                    ; 28ac: b.ne +0x0c                     -> 0x28b8
c0 04 80 92                    ; 28b0: mov x0, #-39                   ; -ENOTEMPTY
c0 03 5f d6                    ; 28b4: ret
1f 2c 04 71                    ; 28b8: cmp w0, #267
61 00 00 54                    ; 28bc: b.ne +0x0c                     -> 0x28c8
60 02 80 92                    ; 28c0: mov x0, #-20                   ; -ENOTDIR
c0 03 5f d6                    ; 28c4: ret
1f c0 01 71                    ; 28c8: cmp w0, #112
61 00 00 54                    ; 28cc: b.ne +0x0c                     -> 0x28d8
60 03 80 92                    ; 28d0: mov x0, #-28                   ; -ENOSPC
c0 03 5f d6                    ; 28d4: ret
80 00 80 92                    ; 28d8: mov x0, #-5                    ; -EIO
c0 03 5f d6                    ; 28dc: ret
`,
  },

  // === S2. handle_resolve_rw at 0x28F0 (4 B tail branch -> handle_resolve_rw_impl at 0x3900) ===
  {
    name: "handle_resolve_rw",
    rva: 0x28f0,
    slotIndex: -1,
    unwind: "leaf",
    kind: "self_verified",
    hex: `
04 04 00 14                    ; 28f0: b +0x1010                      -> 0x3900 (handle_resolve_rw_impl)
`,
  },

  // === S3. handle_alloc at 0x29B0 (self_verified, leaf) ===
  {
    name: "handle_alloc",
    rva: 0x29b0,
    slotIndex: -1,
    unwind: "leaf",
    kind: "self_verified",
    hex: `
24 01 00 90                    ; 29b0: adrp x4, +0x24000              -> 0x26000
63 00 80 d2                    ; 29b4: mov x3, #3
; .scan (29b8):
65 24 40 92                    ; 29b8: and x5, x3, #0x3ff
86 10 05 8b                    ; 29bc: add x6, x4, x5, lsl #4
c7 28 40 39                    ; 29c0: ldrb w7, [x6, #10]
c7 00 00 34                    ; 29c4: cbz w7, +0x18                  -> 0x29dc (.found)
63 04 00 91                    ; 29c8: add x3, x3, #1
7f 00 10 f1                    ; 29cc: cmp x3, #1024
43 ff ff 54                    ; 29d0: b.lo -0x18                     -> 0x29b8 (.scan)
e0 02 80 92                    ; 29d4: mov x0, #-24
c0 03 5f d6                    ; 29d8: ret
; .found (29dc):
c0 00 00 f9                    ; 29dc: str x0, [x6, #0]
c1 28 00 39                    ; 29e0: strb w1, [x6, #10]
3f 04 00 71                    ; 29e4: cmp w1, #1
61 00 00 54                    ; 29e8: b.ne +0x0c                     -> 0x29f4
c2 2c 00 39                    ; 29ec: strb w2, [x6, #11]
02 00 00 14                    ; 29f0: b +0x08                        -> 0x29f8
c2 0c 00 b9                    ; 29f4: str w2, [x6, #12]
c7 10 40 79                    ; 29f8: ldrh w7, [x6, #8]
67 00 00 35                    ; 29fc: cbnz w7, +0x0c                 -> 0x2a08
27 00 80 52                    ; 2a00: mov w7, #1
c7 10 00 79                    ; 2a04: strh w7, [x6, #8]
60 40 07 2a                    ; 2a08: orr w0, w3, w7, lsl #16
c0 03 5f d6                    ; 2a0c: ret
`,
  },

  // === S4. handle_detach_full at 0x2A30 (self_verified, leaf) ===
  {
    name: "handle_detach_full",
    rva: 0x2a30,
    slotIndex: -1,
    unwind: "leaf",
    kind: "self_verified",
    hex: `
04 fc 60 d3                    ; 2a30: lsr x4, x0, #32
24 03 00 b5                    ; 2a34: cbnz x4, +0x64                 -> 0x2a98 (.bad)
03 3c 00 12                    ; 2a38: and w3, w0, #0xffff
7f 0c 00 71                    ; 2a3c: cmp w3, #3
c3 02 00 54                    ; 2a40: b.lo +0x58                     -> 0x2a98 (.bad)
7f 00 10 71                    ; 2a44: cmp w3, #1024
82 02 00 54                    ; 2a48: b.hs +0x50                     -> 0x2a98 (.bad)
63 24 40 92                    ; 2a4c: and x3, x3, #0x3ff
24 01 00 90                    ; 2a50: adrp x4, +0x24000              -> 0x26000
84 10 03 8b                    ; 2a54: add x4, x4, x3, lsl #4
81 28 40 39                    ; 2a58: ldrb w1, [x4, #10]
e1 01 00 34                    ; 2a5c: cbz w1, +0x3c                  -> 0x2a98 (.bad)
05 7c 10 53                    ; 2a60: lsr w5, w0, #16
86 10 40 79                    ; 2a64: ldrh w6, [x4, #8]
df 00 05 6b                    ; 2a68: cmp w6, w5
61 01 00 54                    ; 2a6c: b.ne +0x2c                     -> 0x2a98 (.bad)
82 0c 40 b9                    ; 2a70: ldr w2, [x4, #12]
80 00 40 f9                    ; 2a74: ldr x0, [x4, #0]
9f 28 00 39                    ; 2a78: strb wzr, [x4, #10]
a5 04 00 11                    ; 2a7c: add w5, w5, #1
a5 3c 00 12                    ; 2a80: and w5, w5, #0xffff
45 00 00 35                    ; 2a84: cbnz w5, +0x08                 -> 0x2a8c
25 00 80 52                    ; 2a88: mov w5, #1
85 10 00 79                    ; 2a8c: strh w5, [x4, #8]
c0 03 5f d6                    ; 2a90: ret
1f 20 03 d5                    ; 2a94: nop
; .bad (2a98):
00 00 80 d2                    ; 2a98: mov x0, #0
c0 03 5f d6                    ; 2a9c: ret
`,
  },

  // === S5. open_flags_xlate at 0x2AE0 (self_verified, leaf) ===
  {
    name: "open_flags_xlate",
    rva: 0x2ae0,
    slotIndex: -1,
    unwind: "leaf",
    kind: "self_verified",
    hex: `
61 3e 80 52                    ; 2ae0: mov w1, #0x1f3
01 00 21 0a                    ; 2ae4: bic w1, w0, w1
41 03 00 35                    ; 2ae8: cbnz w1, +0x68                 -> 0x2b50 (.einval)
01 04 00 12                    ; 2aec: and w1, w0, #3
01 03 00 34                    ; 2af0: cbz w1, +0x60                  -> 0x2b50 (.einval)
02 00 80 52                    ; 2af4: mov w2, #0
41 00 00 36                    ; 2af8: tbz w1, #0, +0x08              -> 0x2b00
42 00 01 32                    ; 2afc: orr w2, w2, #0x80000000
41 00 08 36                    ; 2b00: tbz w1, #1, +0x08              -> 0x2b08
42 00 02 32                    ; 2b04: orr w2, w2, #0x40000000
64 00 80 52                    ; 2b08: mov w4, #3
00 01 20 36                    ; 2b0c: tbz w0, #4, +0x20              -> 0x2b2c (.nocreat)
84 00 80 52                    ; 2b10: mov w4, #4
60 00 38 36                    ; 2b14: tbz w0, #7, +0x0c              -> 0x2b20
24 00 80 52                    ; 2b18: mov w4, #1
08 00 00 14                    ; 2b1c: b +0x20                        -> 0x2b3c (.attr)
40 00 28 36                    ; 2b20: tbz w0, #5, +0x08              -> 0x2b28
44 00 80 52                    ; 2b24: mov w4, #2
05 00 00 14                    ; 2b28: b +0x14                        -> 0x2b3c (.attr)
; .nocreat (2b2c):
40 00 28 36                    ; 2b2c: tbz w0, #5, +0x08              -> 0x2b34
a4 00 80 52                    ; 2b30: mov w4, #5
1f 20 03 d5                    ; 2b34: nop
1f 20 03 d5                    ; 2b38: nop
; .attr (2b3c):
05 10 80 52                    ; 2b3c: mov w5, #0x80
40 00 40 36                    ; 2b40: tbz w0, #8, +0x08              -> 0x2b48
a5 00 0b 32                    ; 2b44: orr w5, w5, #0x00200000
e0 03 02 2a                    ; 2b48: mov w0, w2
c0 03 5f d6                    ; 2b4c: ret
; .einval (2b50):
a0 02 80 92                    ; 2b50: mov x0, #-22
c0 03 5f d6                    ; 2b54: ret
`,
  },

  // === S6. pack_win32_stat at 0x2BA0 (self_verified, leaf) ===
  {
    name: "pack_win32_stat",
    rva: 0x2ba0,
    slotIndex: -1,
    unwind: "leaf",
    kind: "self_verified",
    hex: `
01 01 00 f0                    ; 2ba0: adrp x1, +0x23000              -> 0x25000
21 00 34 91                    ; 2ba4: add x1, x1, #0xd00             -> 0x25D00
22 00 01 91                    ; 2ba8: add x2, x1, #0x40              -> 0x25D40
23 1c 40 b9                    ; 2bac: ldr w3, [x1, #28]
24 20 40 b9                    ; 2bb0: ldr w4, [x1, #32]
60 00 00 34                    ; 2bb4: cbz w0, +0x0c                  -> 0x2bc0
23 20 40 b9                    ; 2bb8: ldr w3, [x1, #32]
24 24 40 b9                    ; 2bbc: ldr w4, [x1, #36]
83 80 03 aa                    ; 2bc0: orr x3, x4, x3, lsl #32
43 00 00 f9                    ; 2bc4: str x3, [x2, #0]
23 00 40 b9                    ; 2bc8: ldr w3, [x1, #0]
04 01 80 52                    ; 2bcc: mov w4, #8
85 34 80 52                    ; 2bd0: mov w5, #0x1a4
63 00 20 36                    ; 2bd4: tbz w3, #4, +0x0c              -> 0x2be0
84 00 80 52                    ; 2bd8: mov w4, #4
a5 3d 80 52                    ; 2bdc: mov w5, #0x1ed
43 00 50 36                    ; 2be0: tbz w3, #10, +0x08             -> 0x2be8
44 01 80 52                    ; 2be4: mov w4, #10
63 00 00 36                    ; 2be8: tbz w3, #0, +0x0c              -> 0x2bf4
46 12 80 52                    ; 2bec: mov w6, #0x92
a5 00 26 0a                    ; 2bf0: bic w5, w5, w6
45 08 00 b9                    ; 2bf4: str w5, [x2, #8]
44 0c 00 b9                    ; 2bf8: str w4, [x2, #12]
06 00 90 d2                    ; 2bfc: movz x6, #0x8000
c6 a7 ba f2                    ; 2c00: movk x6, #0xd53e, lsl #16
c6 3b d6 f2                    ; 2c04: movk x6, #0xb1de, lsl #32
a6 33 e0 f2                    ; 2c08: movk x6, #0x019d, lsl #48
07 d0 92 d2                    ; 2c0c: movz x7, #0x9680
07 13 a0 f2                    ; 2c10: movk x7, #0x0098, lsl #16
88 0c 80 d2                    ; 2c14: mov x8, #100
23 40 41 f8                    ; 2c18: ldur x3, [x1, #20]
63 00 06 eb                    ; 2c1c: subs x3, x3, x6
a3 00 00 54                    ; 2c20: b.lo +0x14                     -> 0x2c34
64 08 c7 9a                    ; 2c24: udiv x4, x3, x7
85 8c 07 9b                    ; 2c28: msub x5, x4, x7, x3
a5 7c 08 9b                    ; 2c2c: mul x5, x5, x8
03 00 00 14                    ; 2c30: b +0x0c                        -> 0x2c3c
04 00 80 d2                    ; 2c34: mov x4, #0
05 00 80 d2                    ; 2c38: mov x5, #0
44 14 01 a9                    ; 2c3c: stp x4, x5, [x2, #16]
23 c0 40 f8                    ; 2c40: ldur x3, [x1, #12]
63 00 06 eb                    ; 2c44: subs x3, x3, x6
a3 00 00 54                    ; 2c48: b.lo +0x14                     -> 0x2c5c
64 08 c7 9a                    ; 2c4c: udiv x4, x3, x7
85 8c 07 9b                    ; 2c50: msub x5, x4, x7, x3
a5 7c 08 9b                    ; 2c54: mul x5, x5, x8
03 00 00 14                    ; 2c58: b +0x0c                        -> 0x2c64
04 00 80 d2                    ; 2c5c: mov x4, #0
05 00 80 d2                    ; 2c60: mov x5, #0
44 14 02 a9                    ; 2c64: stp x4, x5, [x2, #32]
00 00 80 d2                    ; 2c68: mov x0, #0
c0 03 5f d6                    ; 2c6c: ret
`,
  },

  // === S7. store_utimes_ft at 0x2C90 (self_verified, leaf) ===
  {
    name: "store_utimes_ft",
    rva: 0x2c90,
    slotIndex: -1,
    unwind: "leaf",
    kind: "self_verified",
    hex: `
02 00 90 d2                    ; 2c90: movz x2, #0x8000
c2 a7 ba f2                    ; 2c94: movk x2, #0xd53e, lsl #16
c2 3b d6 f2                    ; 2c98: movk x2, #0xb1de, lsl #32
a2 33 e0 f2                    ; 2c9c: movk x2, #0x019d, lsl #48
03 d0 92 d2                    ; 2ca0: movz x3, #0x9680
03 13 a0 f2                    ; 2ca4: movk x3, #0x0098, lsl #16
00 08 03 9b                    ; 2ca8: madd x0, x0, x3, x2
21 08 03 9b                    ; 2cac: madd x1, x1, x3, x2
04 01 00 f0                    ; 2cb0: adrp x4, +0x23000              -> 0x25000
84 00 34 91                    ; 2cb4: add x4, x4, #0xd00             -> 0x25D00
80 04 00 a9                    ; 2cb8: stp x0, x1, [x4, #0]
c0 03 5f d6                    ; 2cbc: ret
`,
  },

  // === S8. dir_slot_alloc at 0x2CE0 (self_verified, leaf) ===
  {
    name: "dir_slot_alloc",
    rva: 0x2ce0,
    slotIndex: -1,
    unwind: "leaf",
    kind: "self_verified",
    hex: `
41 01 00 90                    ; 2ce0: adrp x1, +0x28000              -> 0x2A000
00 00 80 d2                    ; 2ce4: mov x0, #0
; .scan (2ce8):
02 04 40 92                    ; 2ce8: and x2, x0, #3
23 28 02 8b                    ; 2cec: add x3, x1, x2, lsl #10
64 60 49 39                    ; 2cf0: ldrb w4, [x3, #600]
c4 00 00 34                    ; 2cf4: cbz w4, +0x18                  -> 0x2d0c (.found)
00 04 00 91                    ; 2cf8: add x0, x0, #1
1f 10 00 f1                    ; 2cfc: cmp x0, #4                     ; 4 concurrent dir slots at 0x2A000..0x2AFFF
43 ff ff 54                    ; 2d00: b.lo -0x18                     -> 0x2ce8
e0 02 80 92                    ; 2d04: mov x0, #-24
c0 03 5f d6                    ; 2d08: ret
; .found (2d0c):
24 00 80 52                    ; 2d0c: mov w4, #1
64 60 09 39                    ; 2d10: strb w4, [x3, #600]
c0 03 5f d6                    ; 2d14: ret
`,
  },

  // === S9. dir_slot_free at 0x2D40 (self_verified, leaf) ===
  {
    name: "dir_slot_free",
    rva: 0x2d40,
    slotIndex: -1,
    unwind: "leaf",
    kind: "self_verified",
    hex: `
43 04 40 92                    ; 2d40: and x3, x2, #3
44 01 00 90                    ; 2d44: adrp x4, +0x28000              -> 0x2A000
84 28 03 8b                    ; 2d48: add x4, x4, x3, lsl #10
9f 60 09 39                    ; 2d4c: strb wzr, [x4, #600]
c0 03 5f d6                    ; 2d50: ret
`,
  },

  // === S10. append_dir_wildcard at 0x2D70 (self_verified, leaf) ===
  {
    name: "append_dir_wildcard",
    rva: 0x2d70,
    slotIndex: -1,
    unwind: "leaf",
    kind: "self_verified",
    hex: `
01 01 00 f0                    ; 2d70: adrp x1, +0x23000              -> 0x25000
21 00 24 91                    ; 2d74: add x1, x1, #0x900             -> 0x25900
00 1c 40 92                    ; 2d78: and x0, x0, #0xff
02 04 00 d1                    ; 2d7c: sub x2, x0, #1
42 1c 40 92                    ; 2d80: and x2, x2, #0xff
23 04 02 8b                    ; 2d84: add x3, x1, x2, lsl #1
64 00 40 79                    ; 2d88: ldrh w4, [x3, #0]
9f 70 01 71                    ; 2d8c: cmp w4, #0x5c
e0 00 00 54                    ; 2d90: b.eq +0x1c                     -> 0x2dac (.star)
9f bc 00 71                    ; 2d94: cmp w4, #0x2f
a0 00 00 54                    ; 2d98: b.eq +0x14                     -> 0x2dac (.star)
23 04 00 8b                    ; 2d9c: add x3, x1, x0, lsl #1
84 0b 80 52                    ; 2da0: mov w4, #0x5c
64 00 00 79                    ; 2da4: strh w4, [x3, #0]
00 04 00 91                    ; 2da8: add x0, x0, #1
; .star (2dac):
00 1c 40 92                    ; 2dac: and x0, x0, #0xff
23 04 00 8b                    ; 2db0: add x3, x1, x0, lsl #1
44 05 80 52                    ; 2db4: mov w4, #0x2a
64 00 00 79                    ; 2db8: strh w4, [x3, #0]
7f 04 00 79                    ; 2dbc: strh wzr, [x3, #2]
c0 03 5f d6                    ; 2dc0: ret
`,
  },

  // === S11. dir_read_prep at 0x2DD0 (self_verified, leaf) ===
  {
    name: "dir_read_prep",
    rva: 0x2dd0,
    slotIndex: -1,
    unwind: "leaf",
    kind: "self_verified",
    hex: `
04 fc 60 d3                    ; 2dd0: lsr x4, x0, #32
e4 03 00 b5                    ; 2dd4: cbnz x4, +0x7c                 -> 0x2e50 (.ebadf)
03 3c 00 12                    ; 2dd8: and w3, w0, #0xffff
7f 0c 00 71                    ; 2ddc: cmp w3, #3
83 03 00 54                    ; 2de0: b.lo +0x70                     -> 0x2e50 (.ebadf)
7f 00 10 71                    ; 2de4: cmp w3, #1024
42 03 00 54                    ; 2de8: b.hs +0x68                     -> 0x2e50 (.ebadf)
63 24 40 92                    ; 2dec: and x3, x3, #0x3ff
24 01 00 90                    ; 2df0: adrp x4, +0x24000              -> 0x26000
84 10 03 8b                    ; 2df4: add x4, x4, x3, lsl #4
05 7c 10 53                    ; 2df8: lsr w5, w0, #16
86 10 40 79                    ; 2dfc: ldrh w6, [x4, #8]
df 00 05 6b                    ; 2e00: cmp w6, w5
61 02 00 54                    ; 2e04: b.ne +0x4c                     -> 0x2e50 (.ebadf)
86 28 40 39                    ; 2e08: ldrb w6, [x4, #10]
df 08 00 71                    ; 2e0c: cmp w6, #2
03 02 00 54                    ; 2e10: b.lo +0x40                     -> 0x2e50 (.ebadf)
df 10 00 71                    ; 2e14: cmp w6, #4
80 01 00 54                    ; 2e18: b.eq +0x30                     -> 0x2e48 (.eof)
a8 01 00 54                    ; 2e1c: b.hi +0x34                     -> 0x2e50 (.ebadf)
81 00 40 f9                    ; 2e20: ldr x1, [x4, #0]
82 0c 40 b9                    ; 2e24: ldr w2, [x4, #12]
df 08 00 71                    ; 2e28: cmp w6, #2
a1 00 00 54                    ; 2e2c: b.ne +0x14                     -> 0x2e40 (.next)
66 00 80 52                    ; 2e30: mov w6, #3
86 28 00 39                    ; 2e34: strb w6, [x4, #10]
20 00 80 d2                    ; 2e38: mov x0, #1
c0 03 5f d6                    ; 2e3c: ret
; .next (2e40):
40 00 80 d2                    ; 2e40: mov x0, #2
c0 03 5f d6                    ; 2e44: ret
; .eof (2e48):
00 00 80 d2                    ; 2e48: mov x0, #0
c0 03 5f d6                    ; 2e4c: ret
; .ebadf (2e50):
00 01 80 92                    ; 2e50: mov x0, #-9
c0 03 5f d6                    ; 2e54: ret
`,
  },

  // === S12. append_lf_utf16 at 0x2E60 (self_verified, leaf, idempotent on retry) ===
  // Input: x0 = dirSlot. Appends '\n' (0x0a) at end of cFileName (stopping at NUL or existing '\n').
  // Output: x0 = cFileName, w3 = cchWithLf, w4 = 1.
  {
    name: "append_lf_utf16",
    rva: 0x2e60,
    slotIndex: -1,
    unwind: "leaf",
    kind: "self_verified",
    hex: `
01 04 40 92                    ; 2e60: and x1, x0, #3
42 01 00 90                    ; 2e64: adrp x2, +0x28000              -> 0x2A000
42 28 01 8b                    ; 2e68: add x2, x2, x1, lsl #10
42 b0 00 91                    ; 2e6c: add x2, x2, #44
00 00 80 d2                    ; 2e70: mov x0, #0
; .loop (2e74):
03 1c 40 92                    ; 2e74: and x3, x0, #0xff
44 04 03 8b                    ; 2e78: add x4, x2, x3, lsl #1
85 00 40 79                    ; 2e7c: ldrh w5, [x4, #0]
c5 00 00 34                    ; 2e80: cbz w5, +0x18                  -> 0x2e98 (.done)
bf 28 00 71                    ; 2e84: cmp w5, #0x0a                  ; already LF from retried dir_read?
80 00 00 54                    ; 2e88: b.eq +0x10                     -> 0x2e98 (.done)
00 04 00 91                    ; 2e8c: add x0, x0, #1
1f fc 03 f1                    ; 2e90: cmp x0, #255
03 ff ff 54                    ; 2e94: b.lo -0x20                     -> 0x2e74 (.loop)
; .done (2e98):
03 1c 40 92                    ; 2e98: and x3, x0, #0xff
44 04 03 8b                    ; 2e9c: add x4, x2, x3, lsl #1
45 01 80 52                    ; 2ea0: mov w5, #0x0a
85 00 00 79                    ; 2ea4: strh w5, [x4, #0]
03 04 00 11                    ; 2ea8: add w3, w0, #1                 ; w3 = cchWithLf
e0 03 02 aa                    ; 2eac: mov x0, x2                     ; x0 = cFileName
24 00 80 52                    ; 2eb0: mov w4, #1                     ; w4 = isDirRead = 1
c0 03 5f d6                    ; 2eb4: ret
`,
  },

  // === S13. dir_mark_eof at 0x2EC0 (self_verified, leaf) ===
  // Input: x0 = idx (3..1023). Sets handleTable[idx].active = 4 (EOF), returns x0 = 0.
  {
    name: "dir_mark_eof",
    rva: 0x2ec0,
    slotIndex: -1,
    unwind: "leaf",
    kind: "self_verified",
    hex: `
01 24 40 92                    ; 2ec0: and x1, x0, #0x3ff
22 01 00 90                    ; 2ec4: adrp x2, +0x24000              -> 0x26000
42 10 01 8b                    ; 2ec8: add x2, x2, x1, lsl #4
83 00 80 52                    ; 2ecc: mov w3, #4
43 28 00 39                    ; 2ed0: strb w3, [x2, #10]
00 00 80 d2                    ; 2ed4: mov x0, #0
c0 03 5f d6                    ; 2ed8: ret
`,
  },

  // === S14. check_path_in at 0x2EE0 (self_verified, leaf) ===
  {
    name: "check_path_in",
    rva: 0x2ee0,
    slotIndex: -1,
    unwind: "leaf",
    kind: "self_verified",
    hex: `
c1 05 00 b4                    ; 2ee0: cbz x1, +0xb8                  -> 0x2f98 (.einval)
3f c0 03 f1                    ; 2ee4: cmp x1, #240
c8 05 00 54                    ; 2ee8: b.hi +0xb8                     -> 0x2fa0 (.etoolong)
03 00 01 ab                    ; 2eec: adds x3, x0, x1
02 05 00 54                    ; 2ef0: b.hs +0xa0                     -> 0x2f90 (.efault)
06 01 00 d0                    ; 2ef4: adrp x6, +0x22000              -> 0x24000
c8 10 40 f9                    ; 2ef8: ldr x8, [x6, #0x20]            ; imageBase
05 b1 40 91                    ; 2efc: add x5, x8, #0x2c, lsl #12
04 f1 40 91                    ; 2f00: add x4, x8, #0x3c, lsl #12
1f 00 05 eb                    ; 2f04: cmp x0, x5
63 00 00 54                    ; 2f08: b.lo +0x0c                     -> 0x2f14
7f 00 04 eb                    ; 2f0c: cmp x3, x4
c9 04 00 54                    ; 2f10: b.ls +0x98                     -> 0x2fa8 (.nulchk)
05 61 40 91                    ; 2f14: add x5, x8, #0x18, lsl #12
04 71 40 91                    ; 2f18: add x4, x8, #0x1c, lsl #12
1f 00 05 eb                    ; 2f1c: cmp x0, x5
63 00 00 54                    ; 2f20: b.lo +0x0c                     -> 0x2f2c
7f 00 04 eb                    ; 2f24: cmp x3, x4
09 04 00 54                    ; 2f28: b.ls +0x80                     -> 0x2fa8 (.nulchk)
05 81 40 91                    ; 2f2c: add x5, x8, #0x20, lsl #12
04 91 40 91                    ; 2f30: add x4, x8, #0x24, lsl #12
1f 00 05 eb                    ; 2f34: cmp x0, x5
63 00 00 54                    ; 2f38: b.lo +0x0c                     -> 0x2f44
7f 00 04 eb                    ; 2f3c: cmp x3, x4
49 03 00 54                    ; 2f40: b.ls +0x68                     -> 0x2fa8 (.nulchk)
c5 14 40 f9                    ; 2f44: ldr x5, [x6, #0x28]
c4 18 40 f9                    ; 2f48: ldr x4, [x6, #0x30]
1f 00 05 eb                    ; 2f4c: cmp x0, x5
63 00 00 54                    ; 2f50: b.lo +0x0c                     -> 0x2f5c
7f 00 04 eb                    ; 2f54: cmp x3, x4
89 02 00 54                    ; 2f58: b.ls +0x50                     -> 0x2fa8 (.nulchk)
06 01 00 f0                    ; 2f5c: adrp x6, +0x23000              -> 0x25000
c6 00 04 91                    ; 2f60: add x6, x6, #0x100             -> 0x25100
09 00 81 d2                    ; 2f64: mov x9, #2048
c9 00 09 8b                    ; 2f68: add x9, x6, x9
; .aloop (2f6c):
c5 10 c1 a8                    ; 2f6c: ldp x5, x4, [x6], #16
c5 00 00 b4                    ; 2f70: cbz x5, +0x18                  -> 0x2f88 (.anext)
1f 00 05 eb                    ; 2f74: cmp x0, x5
83 00 00 54                    ; 2f78: b.lo +0x10                     -> 0x2f88 (.anext)
a4 00 04 8b                    ; 2f7c: add x4, x5, x4
7f 00 04 eb                    ; 2f80: cmp x3, x4
29 01 00 54                    ; 2f84: b.ls +0x24                     -> 0x2fa8 (.nulchk)
; .anext (2f88):
df 00 09 eb                    ; 2f88: cmp x6, x9
03 ff ff 54                    ; 2f8c: b.lo -0x20                     -> 0x2f6c
; .efault (2f90):
a0 01 80 92                    ; 2f90: mov x0, #-14
c0 03 5f d6                    ; 2f94: ret
; .einval (2f98):
a0 02 80 92                    ; 2f98: mov x0, #-22
c0 03 5f d6                    ; 2f9c: ret
; .etoolong (2fa0):
60 04 80 92                    ; 2fa0: mov x0, #-36
c0 03 5f d6                    ; 2fa4: ret
; .nulchk (2fa8):
04 00 80 d2                    ; 2fa8: mov x4, #0
; .nloop (2fac):
05 68 64 38                    ; 2fac: ldrb w5, [x0, x4]
45 ff ff 34                    ; 2fb0: cbz w5, -0x18                  -> 0x2f98 (.einval)
84 04 00 91                    ; 2fb4: add x4, x4, #1
9f 00 01 eb                    ; 2fb8: cmp x4, x1
83 ff ff 54                    ; 2fbc: b.lo -0x10                     -> 0x2fac
00 00 80 d2                    ; 2fc0: mov x0, #0
c0 03 5f d6                    ; 2fc4: ret
`,
  },

  // === S15. alloc_slot_commit at 0x2FD0 (self_verified, leaf) ===
  // Input: x0 = ptr, x1 = alignedLen, x3 = slotOff. Writes allocTable[slot] + adds allocTotalBytes.
  {
    name: "alloc_slot_commit",
    rva: 0x2fd0,
    slotIndex: -1,
    unwind: "leaf",
    kind: "self_verified",
    hex: `
63 18 7c 92                    ; 2fd0: and x3, x3, #0x7f0             ; bounded 0..2032
02 01 00 f0                    ; 2fd4: adrp x2, +0x23000              -> 0x25000
42 00 04 91                    ; 2fd8: add x2, x2, #0x100             -> 0x25100
42 00 03 8b                    ; 2fdc: add x2, x2, x3
40 04 00 a9                    ; 2fe0: stp x0, x1, [x2, #0]
02 01 00 d0                    ; 2fe4: adrp x2, +0x22000              -> 0x24000
44 24 40 f9                    ; 2fe8: ldr x4, [x2, #0x48]
84 00 01 8b                    ; 2fec: add x4, x4, x1
44 24 00 f9                    ; 2ff0: str x4, [x2, #0x48]
c0 03 5f d6                    ; 2ff4: ret
`,
  },

  // === S16. qpc_to_ns at 0x3010 (self_verified, leaf) ===
  // Input: x0 = counter, x1 = freq. Output: x0 = ns.
  {
    name: "qpc_to_ns",
    rva: 0x3010,
    slotIndex: -1,
    unwind: "leaf",
    kind: "self_verified",
    hex: `
21 01 00 b4                    ; 3010: cbz x1, +0x24                  -> 0x3034 (.zero)
02 08 c1 9a                    ; 3014: udiv x2, x0, x1
43 80 01 9b                    ; 3018: msub x3, x2, x1, x0
04 40 99 d2                    ; 301c: movz x4, #0xca00
44 73 a7 f2                    ; 3020: movk x4, #0x3b9a, lsl #16
40 7c 04 9b                    ; 3024: mul x0, x2, x4
63 7c 04 9b                    ; 3028: mul x3, x3, x4
63 08 c1 9a                    ; 302c: udiv x3, x3, x1
00 00 03 8b                    ; 3030: add x0, x0, x3
c0 03 5f d6                    ; 3034: ret
; .zero (3038):
00 00 80 d2                    ; 3038: mov x0, #0
c0 03 5f d6                    ; 303c: ret
`,
  },

  // === S17. ft_to_unix_ns at 0x3050 (self_verified, leaf) ===
  // Input: x0 = FILETIME. Output: x0 = unix epoch ns.
  {
    name: "ft_to_unix_ns",
    rva: 0x3050,
    slotIndex: -1,
    unwind: "leaf",
    kind: "self_verified",
    hex: `
01 00 90 d2                    ; 3050: movz x1, #0x8000
c1 a7 ba f2                    ; 3054: movk x1, #0xd53e, lsl #16
c1 3b d6 f2                    ; 3058: movk x1, #0xb1de, lsl #32
a1 33 e0 f2                    ; 305c: movk x1, #0x019d, lsl #48
00 00 01 eb                    ; 3060: subs x0, x0, x1
83 00 00 54                    ; 3064: b.lo +0x10                     -> 0x3074 (.zero)
82 0c 80 d2                    ; 3068: mov x2, #100
00 7c 02 9b                    ; 306c: mul x0, x0, x2
c0 03 5f d6                    ; 3070: ret
; .zero (3074):
00 00 80 d2                    ; 3074: mov x0, #0
c0 03 5f d6                    ; 3078: ret
`,
  },

  // === S18. ns_to_ms at 0x3080 (self_verified, leaf) ===
  // Input: x0 = ns (>= 1). Output: x0 = ms clamped to [1, 0x7fffffff].
  {
    name: "ns_to_ms",
    rva: 0x3080,
    slotIndex: -1,
    unwind: "leaf",
    kind: "self_verified",
    hex: `
01 48 88 d2                    ; 3080: movz x1, #0x4240
e1 01 a0 f2                    ; 3084: movk x1, #0x000f, lsl #16
02 08 c1 9a                    ; 3088: udiv x2, x0, x1
43 80 01 9b                    ; 308c: msub x3, x2, x1, x0
7f 00 00 f1                    ; 3090: cmp x3, #0
e3 07 9f 9a                    ; 3094: cset x3, ne
40 00 03 8b                    ; 3098: add x0, x2, x3
e1 7b 00 32                    ; 309c: mov w1, #0x7fffffff
1f 00 01 eb                    ; 30a0: cmp x0, x1
20 80 80 9a                    ; 30a4: csel x0, x1, x0, hi
c0 03 5f d6                    ; 30a8: ret
`,
  },

  // === S19. nul_term_pathW at 0x30C0 (self_verified, leaf) ===
  {
    name: "nul_term_pathW",
    rva: 0x30c0,
    slotIndex: -1,
    unwind: "leaf",
    kind: "self_verified",
    hex: `
02 1c 40 92                    ; 30c0: and x2, x0, #0xff
04 01 00 d0                    ; 30c4: adrp x4, +0x22000              -> 0x25000
84 00 24 91                    ; 30c8: add x4, x4, #0x900
41 00 00 34                    ; 30cc: cbz w1, +0x08                  -> 0x30d4
84 00 08 91                    ; 30d0: add x4, x4, #0x200
84 04 02 8b                    ; 30d4: add x4, x4, x2, lsl #1
9f 00 00 79                    ; 30d8: strh wzr, [x4, #0]
c0 03 5f d6                    ; 30dc: ret
`,
  },

  // === S20. copy_stat_out at 0x3100 (self_verified, frame-fp-16-ehandler, zero IAT) ===
  {
    name: "copy_stat_out",
    rva: 0x3100,
    slotIndex: -1,
    requiredAnySlot: [13, 14],
    unwind: "frame-fp-16-ehandler",
    kind: "self_verified",
    hex: `
fd 7b bf a9                    ; 3100: stp x29, x30, [sp, #-0x10]!
fd 03 00 91                    ; 3104: mov x29, sp
02 06 80 d2                    ; 3108: mov x2, #48
8d f9 ff 97                    ; 310c: bl -0x19cc                     -> 0x1740 (check_out_buf)
40 01 00 b5                    ; 3110: cbnz x0, +0x28                 -> 0x3138 (.done)
03 01 00 d0                    ; 3114: adrp x3, +0x22000              -> 0x25000
63 00 35 91                    ; 3118: add x3, x3, #0xd40
64 14 40 a9                    ; 311c: ldp x4, x5, [x3, #0]
24 14 00 a9                    ; 3120: stp x4, x5, [x1, #0]
64 14 41 a9                    ; 3124: ldp x4, x5, [x3, #16]
24 14 01 a9                    ; 3128: stp x4, x5, [x1, #16]
64 14 42 a9                    ; 312c: ldp x4, x5, [x3, #32]
24 14 02 a9                    ; 3130: stp x4, x5, [x1, #32]
00 00 80 d2                    ; 3134: mov x0, #0
; .done (3138):
bf 03 00 91                    ; 3138: mov sp, x29
fd 7b c1 a8                    ; 313c: ldp x29, x30, [sp], #0x10
c0 03 5f d6                    ; 3140: ret
`,
  },

  // === S21. dir_mark_pending at 0x3150 (self_verified, leaf) ===
  // Input: x1 = idx (3..1023), x0 = error return value (preserved). Sets handleTable[idx].active = 2 (pending).
  {
    name: "dir_mark_pending",
    rva: 0x3150,
    slotIndex: -1,
    unwind: "leaf",
    kind: "self_verified",
    hex: `
21 24 40 92                    ; 3150: and x1, x1, #0x3ff
02 01 00 f0                    ; 3154: adrp x2, +0x23000              -> 0x26000
42 10 01 8b                    ; 3158: add x2, x2, x1, lsl #4
43 00 80 52                    ; 315c: mov w3, #2
43 28 00 39                    ; 3160: strb w3, [x2, #10]
c0 03 5f d6                    ; 3164: ret
`,
  },

  // === A1..A14: Minimal 32-40 B single-API audited_os_thunk wrappers (in 0x1290..0x138F and 0x26C0..0x278F) ===
  {
    name: "call_close_handle", rva: 0x1290, slotIndex: -1, requiredAnySlot: [3, 17], unwind: "frame-fp-16-ehandler",
    hex: `
fd 7b bf a9  fd 03 00 91  d0 00 00 f0  10 32 40 f9
00 02 3f d6  bf 03 00 91  fd 7b c1 a8  c0 03 5f d6
`,
  },
  {
    name: "call_find_close", rva: 0x12b0, slotIndex: -1, requiredAnySlot: [3, 17], unwind: "frame-fp-16-ehandler",
    hex: `
fd 7b bf a9  fd 03 00 91  d0 00 00 f0  10 6a 40 f9
00 02 3f d6  bf 03 00 91  fd 7b c1 a8  c0 03 5f d6
`,
  },
  {
    name: "call_valloc", rva: 0x12d0, slotIndex: -1, requiredAnySlot: [4], unwind: "frame-fp-16-ehandler",
    hex: `
fd 7b bf a9  fd 03 00 91  d0 00 00 f0  10 36 40 f9
00 02 3f d6  bf 03 00 91  fd 7b c1 a8  c0 03 5f d6
`,
  },
  {
    name: "call_vfree", rva: 0x12f0, slotIndex: -1, requiredAnySlot: [5], unwind: "frame-fp-16-ehandler",
    hex: `
fd 7b bf a9  fd 03 00 91  d0 00 00 f0  10 3a 40 f9
00 02 3f d6  bf 03 00 91  fd 7b c1 a8  c0 03 5f d6
`,
  },
  {
    name: "call_create_file_w", rva: 0x1310, slotIndex: -1, requiredAnySlot: [12, 22], unwind: "frame-fp-16-ehandler",
    hex: `
fd 7b bf a9  fd 03 00 91  d0 00 00 f0  10 52 40 f9
00 02 3f d6  bf 03 00 91  fd 7b c1 a8  c0 03 5f d6
`,
  },
  {
    name: "call_create_dir_w", rva: 0x1330, slotIndex: -1, requiredAnySlot: [18], unwind: "frame-fp-16-ehandler",
    hex: `
fd 7b bf a9  fd 03 00 91  d0 00 00 f0  10 6e 40 f9
00 02 3f d6  bf 03 00 91  fd 7b c1 a8  c0 03 5f d6
`,
  },
  {
    name: "call_delete_file_w", rva: 0x1350, slotIndex: -1, requiredAnySlot: [19], unwind: "frame-fp-16-ehandler",
    hex: `
fd 7b bf a9  fd 03 00 91  d0 00 00 f0  10 72 40 f9
00 02 3f d6  bf 03 00 91  fd 7b c1 a8  c0 03 5f d6
`,
  },
  {
    name: "call_remove_dir_w", rva: 0x1370, slotIndex: -1, requiredAnySlot: [19], unwind: "frame-fp-16-ehandler",
    hex: `
fd 7b bf a9  fd 03 00 91  d0 00 00 f0  10 76 40 f9
00 02 3f d6  bf 03 00 91  fd 7b c1 a8  c0 03 5f d6
`,
  },
  {
    name: "call_move_file_w", rva: 0x26c0, slotIndex: -1, requiredAnySlot: [20], unwind: "frame-fp-16-ehandler",
    hex: `
fd 7b bf a9  fd 03 00 91  d0 00 00 d0  10 7a 40 f9
00 02 3f d6  bf 03 00 91  fd 7b c1 a8  c0 03 5f d6
`,
  },
  {
    name: "call_hard_link_w", rva: 0x26e0, slotIndex: -1, requiredAnySlot: [21], unwind: "frame-fp-16-ehandler",
    hex: `
fd 7b bf a9  fd 03 00 91  d0 00 00 d0  10 7e 40 f9
00 02 3f d6  bf 03 00 91  fd 7b c1 a8  c0 03 5f d6
`,
  },
  {
    name: "call_sym_link_w", rva: 0x2700, slotIndex: -1, requiredAnySlot: [21], unwind: "frame-fp-16-ehandler",
    hex: `
fd 7b bf a9  fd 03 00 91  d0 00 00 d0  10 82 40 f9
00 02 3f d6  bf 03 00 91  fd 7b c1 a8  c0 03 5f d6
`,
  },
  {
    name: "call_set_attrs_w", rva: 0x2720, slotIndex: -1, requiredAnySlot: [24], unwind: "frame-fp-16-ehandler",
    hex: `
fd 7b bf a9  fd 03 00 91  d0 00 00 d0  10 8e 40 f9
00 02 3f d6  bf 03 00 91  fd 7b c1 a8  c0 03 5f d6
`,
  },
  {
    name: "call_get_file_info", rva: 0x2740, slotIndex: -1, requiredAnySlot: [14], unwind: "frame-fp-16-ehandler",
    hex: `
fd 7b bf a9  fd 03 00 91  01 01 00 f0  21 00 34 91
d0 00 00 d0  10 5a 40 f9  00 02 3f d6  bf 03 00 91
fd 7b c1 a8  c0 03 5f d6
`,
  },
  {
    name: "call_get_cwd_w", rva: 0x2770, slotIndex: -1, requiredAnySlot: [23], unwind: "frame-fp-16-ehandler",
    hex: `
fd 7b bf a9  fd 03 00 91  01 01 00 f0  21 00 24 91
d0 00 00 d0  10 8a 40 f9  00 02 3f d6  bf 03 00 91
fd 7b c1 a8  c0 03 5f d6
`,
  },

  // === N1. wsa_err_ret at 0x27A0 (audited_os_thunk, 36 B) ===
  {
    name: "wsa_err_ret", rva: 0x27a0, slotIndex: -1, requiredAnySlot: [1, 2, 3, 17, 26, 27, 28, 29, 32], unwind: "frame-fp-16-ehandler",
    hex: `
fd 7b bf a9                    ; 27a0: stp x29, x30, [sp, #-0x10]!
fd 03 00 91                    ; 27a4: mov x29, sp
d0 00 00 d0                    ; 27a8: adrp x16, +0x1a000             -> 0x1C000
10 ce 40 f9                    ; 27ac: ldr x16, [x16, #0x198]         ; WSAGetLastError
00 02 3f d6                    ; 27b0: blr x16
97 04 00 94                    ; 27b4: bl +0x125c                     -> 0x3a10 (map_wsa_err)
bf 03 00 91                    ; 27b8: mov sp, x29
fd 7b c1 a8                    ; 27bc: ldp x29, x30, [sp], #0x10
c0 03 5f d6                    ; 27c0: ret
`,
  },

  // === N2. wsa_closesocket at 0x27D0 (audited_os_thunk, 44 B) ===
  {
    name: "wsa_closesocket", rva: 0x27d0, slotIndex: -1, requiredAnySlot: [3, 17, 26, 27, 28], unwind: "frame-fp-16-ehandler",
    hex: `
fd 7b bf a9                    ; 27d0: stp x29, x30, [sp, #-0x10]!
fd 03 00 91                    ; 27d4: mov x29, sp
d0 00 00 d0                    ; 27d8: adrp x16, +0x1a000             -> 0x1C000
10 f2 40 f9                    ; 27dc: ldr x16, [x16, #0x1e0]         ; closesocket
00 02 3f d6                    ; 27e0: blr x16
40 00 00 34                    ; 27e4: cbz w0, +0x08                  -> 0x27ec (.done)
ee ff ff 97                    ; 27e8: bl -0x48                       -> 0x27a0 (wsa_err_ret)
; .done (27ec):
bf 03 00 91                    ; 27ec: mov sp, x29
fd 7b c1 a8                    ; 27f0: ldp x29, x30, [sp], #0x10
c0 03 5f d6                    ; 27f4: ret
`,
  },

  // === N3. wsa_shutdown at 0x1150 (audited_os_thunk, 44 B) ===
  {
    name: "wsa_shutdown", rva: 0x1150, slotIndex: -1, requiredAnySlot: [29], unwind: "frame-fp-16-ehandler",
    hex: `
fd 7b bf a9                    ; 1150: stp x29, x30, [sp, #-0x10]!
fd 03 00 91                    ; 1154: mov x29, sp
d0 00 00 f0                    ; 1158: adrp x16, +0x1b000             -> 0x1C000
10 ee 40 f9                    ; 115c: ldr x16, [x16, #0x1d8]         ; shutdown
00 02 3f d6                    ; 1160: blr x16
40 00 00 34                    ; 1164: cbz w0, +0x08                  -> 0x116c (.done)
8e 05 00 94                    ; 1168: bl +0x1638                     -> 0x27a0 (wsa_err_ret)
; .done (116c):
bf 03 00 91                    ; 116c: mov sp, x29
fd 7b c1 a8                    ; 1170: ldp x29, x30, [sp], #0x10
c0 03 5f d6                    ; 1174: ret
`,
  },

  // === S22. fill_sockaddr_in at 0x1180 (self_verified, leaf, 36 B) ===
  // Input: x0 = addr_ptr (4 B IPv4 network order), w1 = port (host order). Writes 16 B sockaddr_in at 0x25F00.
  {
    name: "fill_sockaddr_in", rva: 0x1180, slotIndex: -1, requiredAnySlot: [26, 28], unwind: "leaf", kind: "self_verified",
    hex: `
22 01 00 90                    ; 1180: adrp x2, +0x24000              -> 0x25000
42 00 3c 91                    ; 1184: add x2, x2, #0xf00             -> 0x25F00 (sockaddr_in)
43 00 80 52                    ; 1188: mov w3, #2                     ; AF_INET
43 00 00 79                    ; 118c: strh w3, [x2, #0]
23 04 c0 5a                    ; 1190: rev16 w3, w1                   ; htons(port)
43 04 00 79                    ; 1194: strh w3, [x2, #2]
03 00 40 b9                    ; 1198: ldr w3, [x0, #0]               ; IPv4
43 04 00 b9                    ; 119c: str w3, [x2, #4]
5f 04 00 f9                    ; 11a0: str xzr, [x2, #8]
c0 03 5f d6                    ; 11a4: ret
`,
  },

  // === S23. poll_set_free at 0x11B0 (self_verified, leaf, 32 B) ===
  // Input: w2 = pollIdx (0..1). Clears pollSetUsed[w2] at 0x24058 + w2*4; returns x0 = 0.
  {
    name: "poll_set_free", rva: 0x11b0, slotIndex: -1, requiredAnySlot: [3, 17, 30], unwind: "leaf", kind: "self_verified",
    hex: `
5f 08 00 71                    ; 11b0: cmp w2, #2
c2 00 00 54                    ; 11b4: b.hs +0x18                     -> 0x11cc (.done)
42 00 00 12                    ; 11b8: and w2, w2, #1
03 01 00 f0                    ; 11bc: adrp x3, +0x23000              -> 0x24000
63 60 01 91                    ; 11c0: add x3, x3, #0x58              -> 0x24058
63 08 02 8b                    ; 11c4: add x3, x3, x2, lsl #2
7f 00 00 b9                    ; 11c8: str wzr, [x3, #0]
; .done (11cc):
00 00 80 d2                    ; 11cc: mov x0, #0
c0 03 5f d6                    ; 11d0: ret
`,
  },

  // === N4. wsa_set_nonblock at 0x13B0 (audited_os_thunk, 56 B) ===
  // Input: x0 = SOCKET. Sets FIONBIO (0x8004667E) = 1 at 0x25F10.
  {
    name: "wsa_set_nonblock", rva: 0x13b0, slotIndex: -1, requiredAnySlot: [26, 27, 28], unwind: "frame-fp-16-ehandler",
    hex: `
fd 7b bf a9                    ; 13b0: stp x29, x30, [sp, #-0x10]!
fd 03 00 91                    ; 13b4: mov x29, sp
22 01 00 90                    ; 13b8: adrp x2, +0x24000              -> 0x25000
42 40 3c 91                    ; 13bc: add x2, x2, #0xf10             -> 0x25F10
23 00 80 52                    ; 13c0: mov w3, #1
43 00 00 b9                    ; 13c4: str w3, [x2, #0]
c1 cf 8c 52                    ; 13c8: movz w1, #0x667e
81 00 b0 72                    ; 13cc: movk w1, #0x8004, lsl #16      ; FIONBIO
d0 00 00 f0                    ; 13d0: adrp x16, +0x1b000             -> 0x1C000
10 da 40 f9                    ; 13d4: ldr x16, [x16, #0x1b0]         ; ioctlsocket
00 02 3f d6                    ; 13d8: blr x16
bf 03 00 91                    ; 13dc: mov sp, x29
fd 7b c1 a8                    ; 13e0: ldp x29, x30, [sp], #0x10
c0 03 5f d6                    ; 13e4: ret
`,
  },

  // === N5. write_sock_checked at 0x1420 (audited_os_thunk, 80 B) ===
  // Input: x0=SOCKET, x1=buf, x2=len. Calls check_in_buf(x1,x2) + send(x0,x1,min(len,INT32_MAX),0).
  {
    name: "write_sock_checked", rva: 0x1420, slotIndex: -1, requiredAnySlot: [2], unwind: "frame-fp-32-ehandler",
    hex: `
fd 7b be a9                    ; 1420: stp x29, x30, [sp, #-0x20]!
fd 03 00 91                    ; 1424: mov x29, sp
e0 0b 00 f9                    ; 1428: str x0, [sp, #0x10]            ; save sock
e9 00 00 94                    ; 142c: bl +0x3a4                      -> 0x17d0 (check_in_buf)
a0 01 00 b5                    ; 1430: cbnz x0, +0x34                 -> 0x1464 (.done)
82 01 00 b4                    ; 1434: cbz x2, +0x30                  -> 0x1464 (.done: len==0 -> x0=0)
e3 7b 00 32                    ; 1438: mov w3, #0x7fffffff
5f 00 03 eb                    ; 143c: cmp x2, x3
62 80 82 9a                    ; 1440: csel x2, x3, x2, hi
e0 0b 40 f9                    ; 1444: ldr x0, [sp, #0x10]
03 00 80 52                    ; 1448: mov w3, #0                     ; flags = 0
d0 00 00 f0                    ; 144c: adrp x16, +0x1b000             -> 0x1C000
10 fa 40 f9                    ; 1450: ldr x16, [x16, #0x1f0]         ; send
00 02 3f d6                    ; 1454: blr x16
00 7c 40 93                    ; 1458: sxtw x0, w0
40 00 f8 b6                    ; 145c: tbz x0, #63, +0x08             -> 0x1464 (.done)
d0 04 00 94                    ; 1460: bl +0x1340                     -> 0x27a0 (wsa_err_ret)
; .done (1464):
bf 03 00 91                    ; 1464: mov sp, x29
fd 7b c2 a8                    ; 1468: ldp x29, x30, [sp], #0x20
c0 03 5f d6                    ; 146c: ret
`,
  },

  // === N6. read_sock_checked at 0x1580 (audited_os_thunk, 80 B) ===
  // Input: x0=SOCKET, x1=buf, x2=len. Calls check_out_buf(x1,x2) + recv(x0,x1,min(len,INT32_MAX),0).
  {
    name: "read_sock_checked", rva: 0x1580, slotIndex: -1, requiredAnySlot: [1], unwind: "frame-fp-32-ehandler",
    hex: `
fd 7b be a9                    ; 1580: stp x29, x30, [sp, #-0x20]!
fd 03 00 91                    ; 1584: mov x29, sp
e0 0b 00 f9                    ; 1588: str x0, [sp, #0x10]            ; save sock
6d 00 00 94                    ; 158c: bl +0x1b4                      -> 0x1740 (check_out_buf)
a0 01 00 b5                    ; 1590: cbnz x0, +0x34                 -> 0x15c4 (.done)
82 01 00 b4                    ; 1594: cbz x2, +0x30                  -> 0x15c4 (.done: len==0 -> x0=0)
e3 7b 00 32                    ; 1598: mov w3, #0x7fffffff
5f 00 03 eb                    ; 159c: cmp x2, x3
62 80 82 9a                    ; 15a0: csel x2, x3, x2, hi
e0 0b 40 f9                    ; 15a4: ldr x0, [sp, #0x10]
03 00 80 52                    ; 15a8: mov w3, #0                     ; flags = 0
d0 00 00 f0                    ; 15ac: adrp x16, +0x1b000             -> 0x1C000
10 f6 40 f9                    ; 15b0: ldr x16, [x16, #0x1e8]         ; recv
00 02 3f d6                    ; 15b4: blr x16
00 7c 40 93                    ; 15b8: sxtw x0, w0
40 00 f8 b6                    ; 15bc: tbz x0, #63, +0x08             -> 0x15c4 (.done)
78 04 00 94                    ; 15c0: bl +0x11e0                     -> 0x27a0 (wsa_err_ret)
; .done (15c4):
bf 03 00 91                    ; 15c4: mov sp, x29
fd 7b c2 a8                    ; 15c8: ldp x29, x30, [sp], #0x20
c0 03 5f d6                    ; 15cc: ret
`,
  },

  // === N7. read_file_checked at 0x2520 (audited_os_thunk, 108 B) ===
  // Input: x0=HANDLE, x1=buf, x2=len. Calls check_out_buf + ReadFile + GetLastError/map_win32_err.
  {
    name: "read_file_checked", rva: 0x2520, slotIndex: -1, requiredAnySlot: [1], unwind: "frame-fp-32-ehandler",
    hex: `
fd 7b be a9                    ; 2520: stp x29, x30, [sp, #-0x20]!
fd 03 00 91                    ; 2524: mov x29, sp
e0 0f 00 f9                    ; 2528: str x0, [sp, #0x18]            ; save HANDLE
85 fc ff 97                    ; 252c: bl -0xdec                      -> 0x1740 (check_out_buf)
80 02 00 b5                    ; 2530: cbnz x0, +0x50                 -> 0x2580 (.done)
e3 7b 00 32                    ; 2534: mov w3, #0x7fffffff
5f 00 03 eb                    ; 2538: cmp x2, x3
62 80 82 9a                    ; 253c: csel x2, x3, x2, hi
e0 0f 40 f9                    ; 2540: ldr x0, [sp, #0x18]
ff 13 00 b9                    ; 2544: str wzr, [sp, #0x10]
e3 43 00 91                    ; 2548: add x3, sp, #0x10
04 00 80 d2                    ; 254c: mov x4, #0
d0 00 00 d0                    ; 2550: adrp x16, +0x1a000             -> 0x1C000
10 0e 40 f9                    ; 2554: ldr x16, [x16, #0x18]          ; ReadFile
00 02 3f d6                    ; 2558: blr x16
60 00 00 34                    ; 255c: cbz w0, +0x0c                  -> 0x2568 (.err)
e0 13 40 b9                    ; 2560: ldr w0, [sp, #0x10]
07 00 00 14                    ; 2564: b +0x1c                        -> 0x2580 (.done)? -> 0x2580!
; .err (2568):
d0 00 00 d0                    ; 2568: adrp x16, +0x1a000             -> 0x1C000
10 16 40 f9                    ; 256c: ldr x16, [x16, #0x28]          ; GetLastError
00 02 3f d6                    ; 2570: blr x16
21 00 80 52                    ; 2574: mov w1, #1                     ; read EOF on BROKEN_PIPE
8a fb ff 97                    ; 2578: bl -0x11d8                     -> 0x13a0 (map_win32_err)
01 00 00 14                    ; 257c: b +0x04                        -> 0x2580 (.done)
; .done (2580):
bf 03 00 91                    ; 2580: mov sp, x29
fd 7b c2 a8                    ; 2584: ldp x29, x30, [sp], #0x20
c0 03 5f d6                    ; 2588: ret
`,
  },

  // === N8. write_file_checked at 0x3170 (audited_os_thunk, 100 B) ===
  // Input: x0=HANDLE, x1=buf, x2=len, w7=flags (bit0=APPEND). Calls check_in_buf + WriteFile + win32_err_ret.
  {
    name: "write_file_checked", rva: 0x3170, slotIndex: -1, requiredAnySlot: [2], unwind: "frame-fp-32-ehandler",
    hex: `
fd 7b be a9                    ; 3170: stp x29, x30, [sp, #-0x20]!
fd 03 00 91                    ; 3174: mov x29, sp
e0 0f 00 f9                    ; 3178: str x0, [sp, #0x18]
95 f9 ff 97                    ; 317c: bl -0x19ac                     -> 0x17d0 (check_in_buf)
60 02 00 b5                    ; 3180: cbnz x0, +0x4c                 -> 0x31cc (.done)
e3 7b 00 32                    ; 3184: mov w3, #0x7fffffff
5f 00 03 eb                    ; 3188: cmp x2, x3
62 80 82 9a                    ; 318c: csel x2, x3, x2, hi
e0 0f 40 f9                    ; 3190: ldr x0, [sp, #0x18]
ff 13 00 b9                    ; 3194: str wzr, [sp, #0x10]
e3 43 00 91                    ; 3198: add x3, sp, #0x10
04 00 80 d2                    ; 319c: mov x4, #0
67 00 00 36                    ; 31a0: tbz w7, #0, +0x0c              -> 0x31ac (.dowrite)
04 01 00 d0                    ; 31a4: adrp x4, +0x22000              -> 0x25000
84 00 3e 91                    ; 31a8: add x4, x4, #0xf80             -> 0x25F80 (appendOvl)
; .dowrite (31ac):
d0 00 00 b0                    ; 31ac: adrp x16, +0x19000             -> 0x1C000
10 12 40 f9                    ; 31b0: ldr x16, [x16, #0x20]          ; WriteFile
00 02 3f d6                    ; 31b4: blr x16
60 00 00 34                    ; 31b8: cbz w0, +0x0c                  -> 0x31c4 (.err)
e0 13 40 b9                    ; 31bc: ldr w0, [sp, #0x10]
03 00 00 14                    ; 31c0: b +0x0c                        -> 0x31cc (.done)
; .err (31c4):
ef fa ff 97                    ; 31c4: bl -0x1444                     -> 0x1d80 (win32_err_ret)
01 00 00 14                    ; 31c8: b +0x04                        -> 0x31cc (.done)
; .done (31cc):
bf 03 00 91                    ; 31cc: mov sp, x29
fd 7b c2 a8                    ; 31d0: ldp x29, x30, [sp], #0x20
c0 03 5f d6                    ; 31d4: ret
`,
  },

  // === N9. wsa_ensure_open at 0x31E0 (audited_os_thunk, 144 B) ===
  // Input: w0 = nonblock (0 or 1). Initializes WSAStartup(0x0202) lazily, opens TCP IPv4 socket,
  // optionally calls wsa_set_nonblock. Returns x0 = SOCKET or -HOST_ERRNO.
  {
    name: "wsa_ensure_open", rva: 0x31e0, slotIndex: -1, requiredAnySlot: [26, 28], unwind: "frame-fp-32-ehandler",
    hex: `
fd 7b be a9                    ; 31e0: stp x29, x30, [sp, #-0x20]!
fd 03 00 91                    ; 31e4: mov x29, sp
e0 13 00 b9                    ; 31e8: str w0, [sp, #0x10]            ; nonblock
04 01 00 b0                    ; 31ec: adrp x4, +0x21000              -> 0x24000
85 40 41 39                    ; 31f0: ldrb w5, [x4, #0x50]           ; wsaInited
65 01 00 35                    ; 31f4: cbnz w5, +0x2c                 -> 0x3220 (.open)
40 40 80 52                    ; 31f8: mov w0, #0x0202
01 01 00 d0                    ; 31fc: adrp x1, +0x22000              -> 0x25000
21 00 34 91                    ; 3200: add x1, x1, #0xd00             -> 0x25D00 (WSADATA)
d0 00 00 b0                    ; 3204: adrp x16, +0x19000             -> 0x1C000
10 ca 40 f9                    ; 3208: ldr x16, [x16, #0x190]         ; WSAStartup
00 02 3f d6                    ; 320c: blr x16
80 02 00 35                    ; 3210: cbnz w0, +0x50                 -> 0x3260 (.eio)
04 01 00 b0                    ; 3214: adrp x4, +0x21000              -> 0x24000
25 00 80 52                    ; 3218: mov w5, #1
85 40 01 39                    ; 321c: strb w5, [x4, #0x50]
; .open (3220):
40 00 80 52                    ; 3220: mov w0, #2                     ; AF_INET
21 00 80 52                    ; 3224: mov w1, #1                     ; SOCK_STREAM
c2 00 80 52                    ; 3228: mov w2, #6                     ; IPPROTO_TCP
d0 00 00 b0                    ; 322c: adrp x16, +0x19000             -> 0x1C000
10 d2 40 f9                    ; 3230: ldr x16, [x16, #0x1a0]         ; socket
00 02 3f d6                    ; 3234: blr x16
1f 04 00 b1                    ; 3238: cmn x0, #1
e0 00 00 54                    ; 323c: b.eq +0x1c                     -> 0x3258 (.err)
e1 13 40 b9                    ; 3240: ldr w1, [sp, #0x10]
01 01 00 34                    ; 3244: cbz w1, +0x20                  -> 0x3264 (.done)
e0 0f 00 f9                    ; 3248: str x0, [sp, #0x18]
59 f8 ff 97                    ; 324c: bl -0x1e9c                     -> 0x13b0 (wsa_set_nonblock)
e0 0f 40 f9                    ; 3250: ldr x0, [sp, #0x18]
04 00 00 14                    ; 3254: b +0x10                        -> 0x3264 (.done)
; .err (3258):
52 fd ff 97                    ; 3258: bl -0xab8                      -> 0x27a0 (wsa_err_ret)
02 00 00 14                    ; 325c: b +0x08                        -> 0x3264 (.done)
; .eio (3260):
80 00 80 92                    ; 3260: mov x0, #-5                    ; -EIO
; .done (3264):
bf 03 00 91                    ; 3264: mov sp, x29
fd 7b c2 a8                    ; 3268: ldp x29, x30, [sp], #0x20
c0 03 5f d6                    ; 326c: ret
`,
  },

  // === N10. wsa_bind_listen at 0x3270 (audited_os_thunk, 88 B) ===
  // Input: x0 = SOCKET, w1 = backlog. Uses sockaddr_in at 0x25F00. Returns 0 or -HOST_ERRNO.
  {
    name: "wsa_bind_listen", rva: 0x3270, slotIndex: -1, requiredAnySlot: [26], unwind: "frame-fp-32-ehandler",
    hex: `
fd 7b be a9                    ; 3270: stp x29, x30, [sp, #-0x20]!
fd 03 00 91                    ; 3274: mov x29, sp
e0 0b 00 f9                    ; 3278: str x0, [sp, #0x10]            ; sock
e1 1b 00 b9                    ; 327c: str w1, [sp, #0x18]            ; backlog
01 01 00 d0                    ; 3280: adrp x1, +0x22000              -> 0x25000
21 00 3c 91                    ; 3284: add x1, x1, #0xf00             -> 0x25F00
02 02 80 52                    ; 3288: mov w2, #16
d0 00 00 b0                    ; 328c: adrp x16, +0x19000             -> 0x1C000
10 de 40 f9                    ; 3290: ldr x16, [x16, #0x1b8]         ; bind
00 02 3f d6                    ; 3294: blr x16
00 01 00 35                    ; 3298: cbnz w0, +0x20                 -> 0x32b8 (.err)
e0 0b 40 f9                    ; 329c: ldr x0, [sp, #0x10]
e1 1b 40 b9                    ; 32a0: ldr w1, [sp, #0x18]
d0 00 00 b0                    ; 32a4: adrp x16, +0x19000             -> 0x1C000
10 e2 40 f9                    ; 32a8: ldr x16, [x16, #0x1c0]         ; listen
00 02 3f d6                    ; 32ac: blr x16
40 00 00 35                    ; 32b0: cbnz w0, +0x08                 -> 0x32b8 (.err)
02 00 00 14                    ; 32b4: b +0x08                        -> 0x32bc (.done)
; .err (32b8):
3a fd ff 97                    ; 32b8: bl -0xb18                      -> 0x27a0 (wsa_err_ret)
; .done (32bc):
bf 03 00 91                    ; 32bc: mov sp, x29
fd 7b c2 a8                    ; 32c0: ldp x29, x30, [sp], #0x20
c0 03 5f d6                    ; 32c4: ret
`,
  },

  // === N11. wsa_accept_nb at 0x32D0 (audited_os_thunk, 68 B) ===
  // Input: x0 = listen SOCKET. Calls accept(s, 0, 0) + wsa_set_nonblock. Returns client SOCKET or -HOST_ERRNO.
  {
    name: "wsa_accept_nb", rva: 0x32d0, slotIndex: -1, requiredAnySlot: [27], unwind: "frame-fp-32-ehandler",
    hex: `
fd 7b be a9                    ; 32d0: stp x29, x30, [sp, #-0x20]!
fd 03 00 91                    ; 32d4: mov x29, sp
01 00 80 d2                    ; 32d8: mov x1, #0
02 00 80 d2                    ; 32dc: mov x2, #0
d0 00 00 b0                    ; 32e0: adrp x16, +0x19000             -> 0x1C000
10 e6 40 f9                    ; 32e4: ldr x16, [x16, #0x1c8]         ; accept
00 02 3f d6                    ; 32e8: blr x16
1f 04 00 b1                    ; 32ec: cmn x0, #1
a0 00 00 54                    ; 32f0: b.eq +0x14                     -> 0x3304 (.err)
e0 0b 00 f9                    ; 32f4: str x0, [sp, #0x10]
2e f8 ff 97                    ; 32f8: bl -0x1f48                     -> 0x13b0 (wsa_set_nonblock)
e0 0b 40 f9                    ; 32fc: ldr x0, [sp, #0x10]
02 00 00 14                    ; 3300: b +0x08                        -> 0x3308 (.done)
; .err (3304):
27 fd ff 97                    ; 3304: bl -0xb64                      -> 0x27a0 (wsa_err_ret)
; .done (3308):
bf 03 00 91                    ; 3308: mov sp, x29
fd 7b c2 a8                    ; 330c: ldp x29, x30, [sp], #0x20
c0 03 5f d6                    ; 3310: ret
`,
  },

  // === N12. wsa_connect at 0x3320 (audited_os_thunk, 56 B) ===
  // Input: x0 = SOCKET. Uses sockaddr_in at 0x25F00. Returns 0 or -HOST_ERRNO.
  {
    name: "wsa_connect", rva: 0x3320, slotIndex: -1, requiredAnySlot: [28], unwind: "frame-fp-16-ehandler",
    hex: `
fd 7b bf a9                    ; 3320: stp x29, x30, [sp, #-0x10]!
fd 03 00 91                    ; 3324: mov x29, sp
01 01 00 d0                    ; 3328: adrp x1, +0x22000              -> 0x25000
21 00 3c 91                    ; 332c: add x1, x1, #0xf00             -> 0x25F00
02 02 80 52                    ; 3330: mov w2, #16
d0 00 00 b0                    ; 3334: adrp x16, +0x19000             -> 0x1C000
10 ea 40 f9                    ; 3338: ldr x16, [x16, #0x1d0]         ; connect
00 02 3f d6                    ; 333c: blr x16
40 00 00 34                    ; 3340: cbz w0, +0x08                  -> 0x3348 (.done)
17 fd ff 97                    ; 3344: bl -0xba4                      -> 0x27a0 (wsa_err_ret)
; .done (3348):
bf 03 00 91                    ; 3348: mov sp, x29
fd 7b c1 a8                    ; 334c: ldp x29, x30, [sp], #0x10
c0 03 5f d6                    ; 3350: ret
`,
  },

  // === N13. wsa_poll at 0x3360 (audited_os_thunk, 92 B) ===
  // Input: w0 = nfds, w1 = timeout_ms. If nfds==0 calls Sleep(timeout_ms) (if >0) and returns 0;
  // else calls WSAPoll(0x2B000, nfds, timeout_ms). Returns count (>=0) or -HOST_ERRNO.
  {
    name: "wsa_poll", rva: 0x3360, slotIndex: -1, requiredAnySlot: [32], unwind: "frame-fp-16-ehandler",
    hex: `
fd 7b bf a9                    ; 3360: stp x29, x30, [sp, #-0x10]!
fd 03 00 91                    ; 3364: mov x29, sp
80 01 00 34                    ; 3368: cbz w0, +0x30                  -> 0x3398 (.empty)
e2 03 01 2a                    ; 336c: mov w2, w1                     ; timeout_ms
e1 03 00 2a                    ; 3370: mov w1, w0                     ; nfds
40 01 00 90                    ; 3374: adrp x0, +0x28000              -> 0x2B000
00 00 20 91                    ; 3378: add x0, x0, #0x800             -> 0x2B800 (wsaPollFds)
d0 00 00 b0                    ; 337c: adrp x16, +0x19000             -> 0x1C000
10 fe 40 f9                    ; 3380: ldr x16, [x16, #0x1f8]         ; WSAPoll
00 02 3f d6                    ; 3384: blr x16
00 7c 40 93                    ; 3388: sxtw x0, w0
40 01 f8 b6                    ; 338c: tbz x0, #63, +0x28             -> 0x33b4 (.done)
04 fd ff 97                    ; 3390: bl -0xbf0                      -> 0x27a0 (wsa_err_ret)
08 00 00 14                    ; 3394: b +0x20                        -> 0x33b4 (.done)
; .empty (3398):
3f 00 00 71                    ; 3398: cmp w1, #0
ad 00 00 54                    ; 339c: b.le +0x14                     -> 0x33b0 (.zero)
e0 03 01 2a                    ; 33a0: mov w0, w1
d0 00 00 b0                    ; 33a4: adrp x16, +0x19000             -> 0x1C000
10 4a 40 f9                    ; 33a8: ldr x16, [x16, #0x90]          ; Sleep
00 02 3f d6                    ; 33ac: blr x16
; .zero (33b0):
00 00 80 d2                    ; 33b0: mov x0, #0
; .done (33b4):
bf 03 00 91                    ; 33b4: mov sp, x29
fd 7b c1 a8                    ; 33b8: ldp x29, x30, [sp], #0x10
c0 03 5f d6                    ; 33bc: ret
`,
  },

  // === S25. slot_26_tcp_listen at 0x33C0 (self_verified, 84 B <= 128 B) ===
  // host_tcp_listen(x0=addr_ptr, w1=port, w2=backlog) -> listen_h or -HOST_ERRNO
  {
    name: "slot_26_tcp_listen", rva: 0x33c0, slotIndex: 26, unwind: "frame-fp-32-ehandler", kind: "self_verified",
    hex: `
fd 7b be a9                    ; 33c0: stp x29, x30, [sp, #-0x20]!
fd 03 00 91                    ; 33c4: mov x29, sp
e2 13 00 b9                    ; 33c8: str w2, [sp, #0x10]            ; backlog
6d f7 ff 97                    ; 33cc: bl -0x224c                     -> 0x1180 (fill_sockaddr_in)
20 00 80 52                    ; 33d0: mov w0, #1                     ; nonblock = 1
83 ff ff 97                    ; 33d4: bl -0x1f4                      -> 0x31e0 (wsa_ensure_open)
80 01 f8 b7                    ; 33d8: tbnz x0, #63, +0x30            -> 0x3408 (.done)
e0 0f 00 f9                    ; 33dc: str x0, [sp, #0x18]            ; sock
e1 13 40 b9                    ; 33e0: ldr w1, [sp, #0x10]            ; backlog
a3 ff ff 97                    ; 33e4: bl -0x174                      -> 0x3270 (wsa_bind_listen)
80 00 f8 b7                    ; 33e8: tbnz x0, #63, +0x10            -> 0x33f8 (.close_err)
e0 0f 40 f9                    ; 33ec: ldr x0, [sp, #0x18]
c4 01 00 94                    ; 33f0: bl +0x710                      -> 0x3b00 (alloc_or_close_sock)
05 00 00 14                    ; 33f4: b +0x14                        -> 0x3408 (.done)
; .close_err (33f8):
e0 0b 00 f9                    ; 33f8: str x0, [sp, #0x10]            ; save -errno
e0 0f 40 f9                    ; 33fc: ldr x0, [sp, #0x18]
f4 fc ff 97                    ; 3400: bl -0xc30                      -> 0x27d0 (wsa_closesocket)
e0 0b 40 f9                    ; 3404: ldr x0, [sp, #0x10]
; .done (3408):
bf 03 00 91                    ; 3408: mov sp, x29
fd 7b c2 a8                    ; 340c: ldp x29, x30, [sp], #0x20
c0 03 5f d6                    ; 3410: ret
`,
  },

  // === S26. slot_27_tcp_accept at 0x3420 (self_verified, 56 B <= 128 B) ===
  // host_tcp_accept(x0=listen_h) -> client_h or -HOST_ERRNO
  {
    name: "slot_27_tcp_accept", rva: 0x3420, slotIndex: 27, unwind: "frame-fp-16-ehandler", kind: "self_verified",
    hex: `
fd 7b bf a9                    ; 3420: stp x29, x30, [sp, #-0x10]!
fd 03 00 91                    ; 3424: mov x29, sp
86 00 80 52                    ; 3428: mov w6, #4                     ; mode = 4 (socket)
31 fd ff 97                    ; 342c: bl -0xb3c                      -> 0x28f0 (handle_resolve_rw)
a0 00 00 b4                    ; 3430: cbz x0, +0x14                  -> 0x3444 (.ebadf)
a7 ff ff 97                    ; 3434: bl -0x164                      -> 0x32d0 (wsa_accept_nb)
80 00 f8 b7                    ; 3438: tbnz x0, #63, +0x10            -> 0x3448 (.done)
b1 01 00 94                    ; 343c: bl +0x6c4                      -> 0x3b00 (alloc_or_close_sock)
02 00 00 14                    ; 3440: b +0x08                        -> 0x3448 (.done)
; .ebadf (3444):
00 01 80 92                    ; 3444: mov x0, #-9
; .done (3448):
bf 03 00 91                    ; 3448: mov sp, x29
fd 7b c1 a8                    ; 344c: ldp x29, x30, [sp], #0x10
c0 03 5f d6                    ; 3450: ret
`,
  },

  // === S27. slot_28_tcp_connect at 0x3460 (self_verified, 76 B <= 128 B) ===
  // host_tcp_connect(x0=addr_ptr, w1=port) -> client_h or -HOST_ERRNO
  {
    name: "slot_28_tcp_connect", rva: 0x3460, slotIndex: 28, unwind: "frame-fp-32-ehandler", kind: "self_verified",
    hex: `
fd 7b be a9                    ; 3460: stp x29, x30, [sp, #-0x20]!
fd 03 00 91                    ; 3464: mov x29, sp
46 f7 ff 97                    ; 3468: bl -0x22e8                     -> 0x1180 (fill_sockaddr_in)
00 00 80 52                    ; 346c: mov w0, #0                     ; nonblock = 0 (blocking connect)
5c ff ff 97                    ; 3470: bl -0x290                      -> 0x31e0 (wsa_ensure_open)
60 01 f8 b7                    ; 3474: tbnz x0, #63, +0x2c            -> 0x34a0 (.done)
e0 0f 00 f9                    ; 3478: str x0, [sp, #0x18]            ; sock
a9 ff ff 97                    ; 347c: bl -0x15c                      -> 0x3320 (wsa_connect)
80 00 f8 b7                    ; 3480: tbnz x0, #63, +0x10            -> 0x3490 (.close_err)
e0 0f 40 f9                    ; 3484: ldr x0, [sp, #0x18]
9e 01 00 94                    ; 3488: bl +0x678                      -> 0x3b00 (alloc_or_close_sock)
05 00 00 14                    ; 348c: b +0x14                        -> 0x34a0 (.done)
; .close_err (3490):
e0 0b 00 f9                    ; 3490: str x0, [sp, #0x10]
e0 0f 40 f9                    ; 3494: ldr x0, [sp, #0x18]
ce fc ff 97                    ; 3498: bl -0xcc8                      -> 0x27d0 (wsa_closesocket)
e0 0b 40 f9                    ; 349c: ldr x0, [sp, #0x10]
; .done (34a0):
bf 03 00 91                    ; 34a0: mov sp, x29
fd 7b c2 a8                    ; 34a4: ldp x29, x30, [sp], #0x20
c0 03 5f d6                    ; 34a8: ret
`,
  },

  // === S28. slot_29_tcp_shutdown at 0x34B0 (self_verified, 64 B <= 128 B) ===
  // host_tcp_shutdown(x0=sock_h, w1=how) -> 0 or -HOST_ERRNO
  {
    name: "slot_29_tcp_shutdown", rva: 0x34b0, slotIndex: 29, unwind: "frame-fp-16-ehandler", kind: "self_verified",
    hex: `
fd 7b bf a9                    ; 34b0: stp x29, x30, [sp, #-0x10]!
fd 03 00 91                    ; 34b4: mov x29, sp
3f 08 00 71                    ; 34b8: cmp w1, #2
28 01 00 54                    ; 34bc: b.hi +0x24                     -> 0x34e0 (.einval)
86 00 80 52                    ; 34c0: mov w6, #4                     ; mode = 4 (socket)
0b fd ff 97                    ; 34c4: bl -0xbd4                      -> 0x28f0 (handle_resolve_rw)
80 00 00 b4                    ; 34c8: cbz x0, +0x10                  -> 0x34d8 (.ebadf)
21 f7 ff 97                    ; 34cc: bl -0x237c                     -> 0x1150 (wsa_shutdown)
05 00 00 14                    ; 34d0: b +0x14                        -> 0x34e4 (.done)
1f 20 03 d5                    ; 34d4: nop
; .ebadf (34d8):
00 01 80 92                    ; 34d8: mov x0, #-9
02 00 00 14                    ; 34dc: b +0x08                        -> 0x34e4 (.done)
; .einval (34e0):
a0 02 80 92                    ; 34e0: mov x0, #-22
; .done (34e4):
bf 03 00 91                    ; 34e4: mov sp, x29
fd 7b c1 a8                    ; 34e8: ldp x29, x30, [sp], #0x10
c0 03 5f d6                    ; 34ec: ret
`,
  },

  // === S29. slot_30_poll_create at 0x34F0 (self_verified, 68 B <= 128 B) ===
  // host_poll_create() -> poll_h or -EMFILE
  {
    name: "slot_30_poll_create", rva: 0x34f0, slotIndex: 30, unwind: "frame-fp-32-ehandler", kind: "self_verified",
    hex: `
fd 7b be a9                    ; 34f0: stp x29, x30, [sp, #-0x20]!
fd 03 00 91                    ; 34f4: mov x29, sp
4e 00 00 94                    ; 34f8: bl +0x138                      -> 0x3630 (poll_set_alloc -> x0=pollIdx or -24)
80 01 f8 b7                    ; 34fc: tbnz x0, #63, +0x30            -> 0x352c (.done)
e0 13 00 b9                    ; 3500: str w0, [sp, #0x10]            ; save pollIdx
e2 03 00 2a                    ; 3504: mov w2, w0                     ; aux = pollIdx
20 00 80 d2                    ; 3508: mov x0, #1                     ; non-zero sentinel
a1 00 80 52                    ; 350c: mov w1, #5                     ; kind = 5 (poll)
28 fd ff 97                    ; 3510: bl -0xb60                      -> 0x29b0 (handle_alloc)
c0 00 f8 b6                    ; 3514: tbz x0, #63, +0x18             -> 0x352c (.done)
e2 13 40 b9                    ; 3518: ldr w2, [sp, #0x10]
25 f7 ff 97                    ; 351c: bl -0x236c                     -> 0x11b0 (poll_set_free)
e0 02 80 92                    ; 3520: mov x0, #-24                   ; -EMFILE
02 00 00 14                    ; 3524: b +0x08                        -> 0x352c (.done)
1f 20 03 d5                    ; 3528: nop
; .done (352c):
bf 03 00 91                    ; 352c: mov sp, x29
fd 7b c2 a8                    ; 3530: ldp x29, x30, [sp], #0x20
c0 03 5f d6                    ; 3534: ret
`,
  },

  // === S30. slot_31_poll_ctl at 0x3540 (self_verified, 92 B <= 128 B) ===
  // host_poll_ctl(x0=ph, w1=op, w2=target_h, w3=events, w4=tag) -> 0 or -HOST_ERRNO
  {
    name: "slot_31_poll_ctl", rva: 0x3540, slotIndex: 31, unwind: "frame-fp-64-ehandler", kind: "self_verified",
    hex: `
fd 7b bc a9                    ; 3540: stp x29, x30, [sp, #-0x40]!
fd 03 00 91                    ; 3544: mov x29, sp
e1 0b 02 29                    ; 3548: stp w1, w2, [sp, #0x10]        ; op, target_h
e3 13 03 29                    ; 354c: stp w3, w4, [sp, #0x18]        ; events, tag
a6 00 80 52                    ; 3550: mov w6, #5                     ; mode = 5 (poll)
e7 fc ff 97                    ; 3554: bl -0xc64                      -> 0x28f0 (handle_resolve_rw -> x0=1, w7=pollIdx)
80 01 00 b4                    ; 3558: cbz x0, +0x30                  -> 0x3588 (.ebadf)
e7 23 00 b9                    ; 355c: str w7, [sp, #0x20]            ; save pollIdx
e0 17 40 b9                    ; 3560: ldr w0, [sp, #0x14]            ; target_h (zero-extended)
86 00 80 52                    ; 3564: mov w6, #4                     ; mode = 4 (socket)
e2 fc ff 97                    ; 3568: bl -0xc78                      -> 0x28f0 (handle_resolve_rw)
e0 00 00 b4                    ; 356c: cbz x0, +0x1c                  -> 0x3588 (.ebadf)
e0 23 40 b9                    ; 3570: ldr w0, [sp, #0x20]            ; pollIdx
e1 0b 42 29                    ; 3574: ldp w1, w2, [sp, #0x10]        ; op, target_h
e3 13 43 29                    ; 3578: ldp w3, w4, [sp, #0x18]        ; events, tag
45 00 00 94                    ; 357c: bl +0x114                      -> 0x3690 (poll_ctl_exec)
03 00 00 14                    ; 3580: b +0x0c                        -> 0x358c (.done)
1f 20 03 d5                    ; 3584: nop
; .ebadf (3588):
00 01 80 92                    ; 3588: mov x0, #-9
; .done (358c):
bf 03 00 91                    ; 358c: mov sp, x29
fd 7b c4 a8                    ; 3590: ldp x29, x30, [sp], #0x40
c0 03 5f d6                    ; 3594: ret
`,
  },

  // === S31. slot_32_poll_wait at 0x35A0 (self_verified, 128 B <= 128 B) ===
  // host_poll_wait(x0=ph, x1=out, w2=max, w3=timeout_ms) -> count (>=0) or -HOST_ERRNO
  {
    name: "slot_32_poll_wait", rva: 0x35a0, slotIndex: 32, unwind: "frame-fp-64-ehandler", kind: "self_verified",
    hex: `
fd 7b bc a9                    ; 35a0: stp x29, x30, [sp, #-0x40]!
fd 03 00 91                    ; 35a4: mov x29, sp
5f c0 00 71                    ; 35a8: cmp w2, #48
49 00 00 54                    ; 35ac: b.ls +0x08                     -> 0x35b4
02 06 80 52                    ; 35b0: mov w2, #48                    ; clamp max to 48 (768 B in 0x2BD00..0x2BFFF)
e1 0b 00 f9                    ; 35b4: str x1, [sp, #0x10]            ; out
e2 0f 03 29                    ; 35b8: stp w2, w3, [sp, #0x18]        ; max, timeout_ms
a6 00 80 52                    ; 35bc: mov w6, #5                     ; mode = 5 (poll)
cc fc ff 97                    ; 35c0: bl -0xcd0                      -> 0x28f0 (handle_resolve_rw -> x0=1, w7=pollIdx)
60 02 00 b4                    ; 35c4: cbz x0, +0x4c                  -> 0x3610 (.ebadf)
e7 23 00 b9                    ; 35c8: str w7, [sp, #0x20]            ; pollIdx
e1 0b 40 f9                    ; 35cc: ldr x1, [sp, #0x10]            ; out
e2 1b 40 b9                    ; 35d0: ldr w2, [sp, #0x18]            ; max
42 ec 7c d3                    ; 35d4: lsl x2, x2, #4                 ; max * 16
5a f8 ff 97                    ; 35d8: bl -0x1e98                     -> 0x1740 (check_out_buf)
c0 01 00 b5                    ; 35dc: cbnz x0, +0x38                 -> 0x3614 (.done)
e0 23 40 b9                    ; 35e0: ldr w0, [sp, #0x20]            ; pollIdx
6b 00 00 94                    ; 35e4: bl +0x1ac                      -> 0x3790 (poll_wait_prep -> w0=nfds)
e0 27 00 b9                    ; 35e8: str w0, [sp, #0x24]            ; nfds
e1 1f 40 b9                    ; 35ec: ldr w1, [sp, #0x1c]            ; timeout_ms
5c ff ff 97                    ; 35f0: bl -0x290                      -> 0x3360 (wsa_poll)
1f 00 00 f1                    ; 35f4: cmp x0, #0
ed 00 00 54                    ; 35f8: b.le +0x1c                     -> 0x3614 (.done)
e0 27 40 b9                    ; 35fc: ldr w0, [sp, #0x24]            ; nfds
e1 1b 40 b9                    ; 3600: ldr w1, [sp, #0x18]            ; max
e2 0b 40 f9                    ; 3604: ldr x2, [sp, #0x10]            ; out
52 01 00 94                    ; 3608: bl +0x548                      -> 0x3b50 (copy_poll_events_out)
02 00 00 14                    ; 360c: b +0x08                        -> 0x3614 (.done)
; .ebadf (3610):
00 01 80 92                    ; 3610: mov x0, #-9
; .done (3614):
bf 03 00 91                    ; 3614: mov sp, x29
fd 7b c4 a8                    ; 3618: ldp x29, x30, [sp], #0x40
c0 03 5f d6                    ; 361c: ret
`,
  },

  // === S32. poll_set_alloc at 0x3630 (self_verified, leaf, 84 B) ===
  // Finds free poll set i in 0..1 at 0x24058, zeroes pollSets[i] (0x2A000 + i*2048), returns x0 = i or -24.
  {
    name: "poll_set_alloc", rva: 0x3630, slotIndex: -1, requiredAnySlot: [30], unwind: "leaf", kind: "self_verified",
    hex: `
01 01 00 b0                    ; 3630: adrp x1, +0x21000              -> 0x24000
21 60 01 91                    ; 3634: add x1, x1, #0x58              -> 0x24058
00 00 80 d2                    ; 3638: mov x0, #0
22 00 40 b9                    ; 363c: ldr w2, [x1, #0]
c2 00 00 34                    ; 3640: cbz w2, +0x18                  -> 0x3658 (.use)
20 00 80 d2                    ; 3644: mov x0, #1
22 04 40 b9                    ; 3648: ldr w2, [x1, #4]
62 00 00 34                    ; 364c: cbz w2, +0x0c                  -> 0x3658 (.use)
e0 02 80 92                    ; 3650: mov x0, #-24                   ; -EMFILE
c0 03 5f d6                    ; 3654: ret
; .use (3658):
22 00 80 52                    ; 3658: mov w2, #1
22 78 20 b8                    ; 365c: str w2, [x1, x0, lsl #2]
43 01 00 90                    ; 3660: adrp x3, +0x28000              -> 0x2B000 (pollSets)
63 28 00 8b                    ; 3664: add x3, x3, x0, lsl #10        ; + i * 1024 (64 entries x 16 B)
04 00 80 d2                    ; 3668: mov x4, #0
; .zloop (366c):
7f 0c 00 b9                    ; 366c: str wzr, [x3, #12]             ; active = 0
63 40 00 91                    ; 3670: add x3, x3, #16
84 04 00 91                    ; 3674: add x4, x4, #1
9f 00 01 f1                    ; 3678: cmp x4, #64
83 ff ff 54                    ; 367c: b.lo -0x10                     -> 0x366c (.zloop)
c0 03 5f d6                    ; 3680: ret
`,
  },

  // === S33. poll_ctl_exec at 0x3690 (self_verified, leaf, 184 B) ===
  // Input: w0=pollIdx (0..1), w1=op (1=ADD, 2=DEL, 3=MOD), w2=target_h, w3=events, w4=tag.
  {
    name: "poll_ctl_exec", rva: 0x3690, slotIndex: -1, requiredAnySlot: [31], unwind: "leaf", kind: "self_verified",
    hex: `
45 01 00 90                    ; 3690: adrp x5, +0x28000              -> 0x2B000 (pollSets)
00 00 00 12                    ; 3694: and w0, w0, #1
a5 28 00 8b                    ; 3698: add x5, x5, x0, lsl #10        ; x5 = &pollSets[pollIdx][0]
06 00 80 92                    ; 369c: mov x6, #-1                    ; free_off = -1
07 00 80 92                    ; 36a0: mov x7, #-1                    ; found_off = -1
08 00 80 d2                    ; 36a4: mov x8, #0                     ; off = 0
; .scan (36a8):
a9 00 08 8b                    ; 36a8: add x9, x5, x8
2a 0d 40 b9                    ; 36ac: ldr w10, [x9, #12]             ; active
aa 00 00 35                    ; 36b0: cbnz w10, +0x14                -> 0x36c4 (.chk_match)
df 04 00 b1                    ; 36b4: cmn x6, #1
01 01 00 54                    ; 36b8: b.ne +0x20                     -> 0x36d8 (.next)
e6 03 08 aa                    ; 36bc: mov x6, x8                     ; first free
06 00 00 14                    ; 36c0: b +0x18                        -> 0x36d8 (.next)
; .chk_match (36c4):
2a 01 40 b9                    ; 36c4: ldr w10, [x9, #0]              ; target_h
5f 01 02 6b                    ; 36c8: cmp w10, w2
61 00 00 54                    ; 36cc: b.ne +0x0c                     -> 0x36d8 (.next)
e7 03 08 aa                    ; 36d0: mov x7, x8                     ; found_off
1f 20 03 d5                    ; 36d4: nop
; .next (36d8):
08 41 00 91                    ; 36d8: add x8, x8, #16
1f 01 10 f1                    ; 36dc: cmp x8, #1024
43 fe ff 54                    ; 36e0: b.lo -0x38                     -> 0x36a8 (.scan)
; Dispatch on w1 (op): 1=ADD, 2=DEL, 3=MOD
3f 04 00 71                    ; 36e4: cmp w1, #1
e0 00 00 54                    ; 36e8: b.eq +0x1c                     -> 0x3704 (.add)
3f 08 00 71                    ; 36ec: cmp w1, #2
80 02 00 54                    ; 36f0: b.eq +0x50                     -> 0x3740 (.del)
3f 0c 00 71                    ; 36f4: cmp w1, #3
60 03 00 54                    ; 36f8: b.eq +0x6c                     -> 0x3764 (.mod)
a0 02 80 92                    ; 36fc: mov x0, #-22                   ; -EINVAL
c0 03 5f d6                    ; 3700: ret
; .add (3704):
ff 04 00 b1                    ; 3704: cmn x7, #1
60 00 00 54                    ; 3708: b.eq +0x0c                     -> 0x3714
00 02 80 92                    ; 370c: mov x0, #-17                   ; -EEXIST
c0 03 5f d6                    ; 3710: ret
df 04 00 b1                    ; 3714: cmn x6, #1
61 00 00 54                    ; 3718: b.ne +0x0c                     -> 0x3724
60 01 80 92                    ; 371c: mov x0, #-12                   ; -ENOMEM
c0 03 5f d6                    ; 3720: ret
c6 14 7c 92                    ; 3724: and x6, x6, #0x3f0             ; proved small bounded
a9 00 06 8b                    ; 3728: add x9, x5, x6
22 0d 00 29                    ; 372c: stp w2, w3, [x9, #0]           ; target_h, events
2a 00 80 52                    ; 3730: mov w10, #1
24 29 01 29                    ; 3734: stp w4, w10, [x9, #8]          ; tag, active=1
00 00 80 d2                    ; 3738: mov x0, #0
c0 03 5f d6                    ; 373c: ret
; .del (3740):
ff 04 00 b1                    ; 3740: cmn x7, #1
61 00 00 54                    ; 3744: b.ne +0x0c                     -> 0x3750
20 00 80 92                    ; 3748: mov x0, #-2                    ; -ENOENT
c0 03 5f d6                    ; 374c: ret
e7 14 7c 92                    ; 3750: and x7, x7, #0x3f0             ; proved small bounded
a9 00 07 8b                    ; 3754: add x9, x5, x7
3f 0d 00 b9                    ; 3758: str wzr, [x9, #12]             ; active = 0
00 00 80 d2                    ; 375c: mov x0, #0
c0 03 5f d6                    ; 3760: ret
; .mod (3764):
ff 04 00 b1                    ; 3764: cmn x7, #1
61 00 00 54                    ; 3768: b.ne +0x0c                     -> 0x3774
20 00 80 92                    ; 376c: mov x0, #-2                    ; -ENOENT
c0 03 5f d6                    ; 3770: ret
e7 14 7c 92                    ; 3774: and x7, x7, #0x3f0             ; proved small bounded
a9 00 07 8b                    ; 3778: add x9, x5, x7
23 05 00 b9                    ; 377c: str w3, [x9, #4]               ; events
24 09 00 b9                    ; 3780: str w4, [x9, #8]               ; tag
00 00 80 d2                    ; 3784: mov x0, #0
c0 03 5f d6                    ; 3788: ret
`,
  },

  // === S34. poll_wait_prep at 0x3790 (self_verified, leaf, 184 B) ===
  // Input: w0 = pollIdx (0..1). Walks pollSets[pollIdx][0..127], populates wsaPollFds (0x2B000) and wsaPollTags (0x2B800).
  // Output: x0 = nfds (0..128).
  {
    name: "poll_wait_prep", rva: 0x3790, slotIndex: -1, requiredAnySlot: [32], unwind: "leaf", kind: "self_verified",
    hex: `
41 01 00 90                    ; 3790: adrp x1, +0x28000              -> 0x2B000 (pollSets)
00 00 00 12                    ; 3794: and w0, w0, #1
21 28 00 8b                    ; 3798: add x1, x1, x0, lsl #10
42 01 00 90                    ; 379c: adrp x2, +0x28000              -> 0x2B000
42 00 20 91                    ; 37a0: add x2, x2, #0x800             -> 0x2B800 (wsaPollFds)
43 00 10 91                    ; 37a4: add x3, x2, #0x400             -> 0x2BC00 (wsaPollTags)
04 01 00 f0                    ; 37a8: adrp x4, +0x23000              -> 0x26000 (handleTable)
00 00 80 d2                    ; 37ac: mov x0, #0                     ; nfds = 0
05 00 80 d2                    ; 37b0: mov x5, #0                     ; off = 0
; .loop (37b4):
26 00 05 8b                    ; 37b4: add x6, x1, x5
c7 0c 40 b9                    ; 37b8: ldr w7, [x6, #12]              ; active
e7 03 00 34                    ; 37bc: cbz w7, +0x7c                  -> 0x3838 (.next)
c7 00 40 b9                    ; 37c0: ldr w7, [x6, #0]               ; target_h
e8 3c 00 12                    ; 37c4: and w8, w7, #0xffff            ; idx
1f 0d 00 71                    ; 37c8: cmp w8, #3
63 03 00 54                    ; 37cc: b.lo +0x6c                     -> 0x3838 (.next)
1f 01 10 71                    ; 37d0: cmp w8, #1024
22 03 00 54                    ; 37d4: b.hs +0x64                     -> 0x3838 (.next)
08 25 40 92                    ; 37d8: and x8, x8, #0x3ff
89 10 08 8b                    ; 37dc: add x9, x4, x8, lsl #4         ; &handleTable[idx]
ea 7c 10 53                    ; 37e0: lsr w10, w7, #16               ; gen
2b 11 40 79                    ; 37e4: ldrh w11, [x9, #8]
7f 01 0a 6b                    ; 37e8: cmp w11, w10
61 02 00 54                    ; 37ec: b.ne +0x4c                     -> 0x3838 (.next)
2b 29 40 39                    ; 37f0: ldrb w11, [x9, #10]            ; kind
7f 19 00 71                    ; 37f4: cmp w11, #6                    ; socket (kind=6)?
01 02 00 54                    ; 37f8: b.ne +0x40                     -> 0x3838 (.next)
; Valid socket: write WSAPOLLFD at [x2 + (x0&0x3f)*16] and tag at [x3 + (x0&0x3f)*4]
2a 01 40 f9                    ; 37fc: ldr x10, [x9, #0]              ; SOCKET
0c 14 40 92                    ; 3800: and x12, x0, #0x3f             ; proved small bounded
4b 10 0c 8b                    ; 3804: add x11, x2, x12, lsl #4
6a 01 00 f9                    ; 3808: str x10, [x11, #0]             ; fd = SOCKET
c7 04 40 b9                    ; 380c: ldr w7, [x6, #4]               ; host events
0a 00 80 52                    ; 3810: mov w10, #0                    ; wsa events
47 00 00 36                    ; 3814: tbz w7, #0, +0x08              -> 0x381c
4a 01 18 32                    ; 3818: orr w10, w10, #0x100           ; POLLRDNORM
47 00 10 36                    ; 381c: tbz w7, #2, +0x08              -> 0x3824
4a 01 1c 32                    ; 3820: orr w10, w10, #0x10            ; POLLWRNORM
6a 09 00 b9                    ; 3824: str w10, [x11, #8]             ; events (lo16) + revents=0 (hi16)
c7 08 40 b9                    ; 3828: ldr w7, [x6, #8]               ; tag
6b 08 0c 8b                    ; 382c: add x11, x3, x12, lsl #2
67 01 00 b9                    ; 3830: str w7, [x11, #0]              ; wsaPollTags[nfds] = tag
00 04 00 91                    ; 3834: add x0, x0, #1                 ; nfds++
; .next (3838):
a5 40 00 91                    ; 3838: add x5, x5, #16
bf 00 10 f1                    ; 383c: cmp x5, #1024
a3 fb ff 54                    ; 3840: b.lo -0x8c                     -> 0x37b4 (.loop)
c0 03 5f d6                    ; 3844: ret
`,
  },

  // === S35. poll_wait_unpack at 0x3850 (self_verified, leaf, 152 B) ===
  // Input: w0 = nfds, w1 = max (<= 64). Translates wsaPollFds (0x2B000) + wsaPollTags (0x2B800)
  // into staging buffer 0x2BA00 (HostPollEvent[0..count-1]). Output: x0 = outCount.
  {
    name: "poll_wait_unpack", rva: 0x3850, slotIndex: -1, requiredAnySlot: [32], unwind: "leaf", kind: "self_verified",
    hex: `
42 01 00 90                    ; 3850: adrp x2, +0x28000              -> 0x2B000
42 00 20 91                    ; 3854: add x2, x2, #0x800             -> 0x2B800 (wsaPollFds)
43 00 10 91                    ; 3858: add x3, x2, #0x400             -> 0x2BC00 (wsaPollTags)
64 00 04 91                    ; 385c: add x4, x3, #0x100             -> 0x2BD00 (stageOut)
1f 20 03 d5                    ; 3860: nop                            ; preserves branch offsets
e5 03 00 2a                    ; 3864: mov w5, w0                     ; nfds
00 00 80 d2                    ; 3868: mov x0, #0                     ; outCount = 0
06 00 80 d2                    ; 386c: mov x6, #0                     ; i = 0
; .loop (3870):
df 00 05 6b                    ; 3870: cmp w6, w5
82 03 00 54                    ; 3874: b.hs +0x70                     -> 0x38e4 (.done)
1f 00 01 6b                    ; 3878: cmp w0, w1
42 03 00 54                    ; 387c: b.hs +0x68                     -> 0x38e4 (.done)
47 10 06 8b                    ; 3880: add x7, x2, x6, lsl #4
e8 14 40 79                    ; 3884: ldrh w8, [x7, #10]             ; revents
a8 02 00 34                    ; 3888: cbz w8, +0x54                  -> 0x38dc (.next)
09 00 80 52                    ; 388c: mov w9, #0                     ; host_ev = 0
1f 05 18 72                    ; 3890: tst w8, #0x300                 ; POLLRDNORM|POLLRDBAND
40 00 00 54                    ; 3894: b.eq +0x08                     -> 0x389c
29 01 00 32                    ; 3898: orr w9, w9, #1                 ; IN
48 00 20 36                    ; 389c: tbz w8, #4, +0x08              -> 0x38a4
29 01 1e 32                    ; 38a0: orr w9, w9, #4                 ; OUT
aa 00 80 52                    ; 38a4: mov w10, #5                    ; POLLERR|POLLNVAL
1f 01 0a 6a                    ; 38a8: tst w8, w10
40 00 00 54                    ; 38ac: b.eq +0x08                     -> 0x38b4
29 01 1d 32                    ; 38b0: orr w9, w9, #8                 ; ERR
68 00 08 36                    ; 38b4: tbz w8, #1, +0x0c              -> 0x38c0 (skip HUP)
49 00 00 37                    ; 38b8: tbnz w9, #0, +0x08             -> 0x38c0 (skip HUP if IN set)
29 01 1c 32                    ; 38bc: orr w9, w9, #0x10              ; HUP
; Store HostPollEvent at [x4 + (x0&0x3f)*16]
e9 00 00 34                    ; 38c0: cbz w9, +0x1c                  -> 0x38dc (.next)
6a 78 66 b8                    ; 38c4: ldr w10, [x3, x6, lsl #2]      ; tag
0c 14 40 92                    ; 38c8: and x12, x0, #0x3f             ; proved small bounded
8b 10 0c 8b                    ; 38cc: add x11, x4, x12, lsl #4
6a 25 00 29                    ; 38d0: stp w10, w9, [x11, #0]         ; tag, events
7f 05 00 f9                    ; 38d4: str xzr, [x11, #8]             ; reserved = 0
00 04 00 91                    ; 38d8: add x0, x0, #1                 ; outCount++
; .next (38dc):
c6 04 00 91                    ; 38dc: add x6, x6, #1
e4 ff ff 17                    ; 38e0: b -0x70                        -> 0x3870 (.loop)
; .done (38e4):
c0 03 5f d6                    ; 38e4: ret
`,
  },

  // === S36. handle_resolve_rw_impl at 0x3900 (self_verified, leaf, 240 B) ===
  // Input: x0 = host handle, w6 = mode (0=read, 1=write, 2=any file, 4=socket, 5=poll).
  // Output: x0 = OS HANDLE/SOCKET/1 (or 0 on EBADF), w7 = flags/aux (bit7=0x80 for socket in modes 0/1; pollIdx in mode 5).
  {
    name: "handle_resolve_rw_impl", rva: 0x3900, slotIndex: -1, unwind: "leaf", kind: "self_verified",
    hex: `
07 00 80 52                    ; 3900: mov w7, #0
1f 08 00 f1                    ; 3904: cmp x0, #2
28 02 00 54                    ; 3908: b.hi +0x44                     -> 0x394c (.tbl)
c6 00 00 35                    ; 390c: cbnz w6, +0x18                 -> 0x3924 (.chk_w)
a0 01 00 b5                    ; 3910: cbnz x0, +0x34                 -> 0x3944 (.bad)
04 01 00 b0                    ; 3914: adrp x4, +0x21000              -> 0x24000
80 00 40 f9                    ; 3918: ldr x0, [x4, #0]
07 00 00 14                    ; 391c: b +0x1c                        -> 0x3938 (.chk_std)
1f 20 03 d5                    ; 3920: nop
; .chk_w (3924):
df 04 00 71                    ; 3924: cmp w6, #1
e1 00 00 54                    ; 3928: b.ne +0x1c                     -> 0x3944 (.bad)
c0 00 00 b4                    ; 392c: cbz x0, +0x18                  -> 0x3944 (.bad)
04 01 00 b0                    ; 3930: adrp x4, +0x21000              -> 0x24000
80 78 60 f8                    ; 3934: ldr x0, [x4, x0, lsl #3]
; .chk_std (3938):
04 04 00 91                    ; 3938: add x4, x0, #1
9f 04 00 f1                    ; 393c: cmp x4, #1
48 00 00 54                    ; 3940: b.hi +0x08                     -> 0x3948 (ret)
; .bad (3944):
00 00 80 d2                    ; 3944: mov x0, #0
c0 03 5f d6                    ; 3948: ret
; .tbl (394c):
04 fc 60 d3                    ; 394c: lsr x4, x0, #32
a4 ff ff b5                    ; 3950: cbnz x4, -0x0c                 -> 0x3944 (.bad)
03 3c 00 12                    ; 3954: and w3, w0, #0xffff
7f 0c 00 71                    ; 3958: cmp w3, #3
43 ff ff 54                    ; 395c: b.lo -0x18                     -> 0x3944 (.bad)
7f 00 10 71                    ; 3960: cmp w3, #1024
02 ff ff 54                    ; 3964: b.hs -0x20                     -> 0x3944 (.bad)
63 24 40 92                    ; 3968: and x3, x3, #0x3ff
04 01 00 f0                    ; 396c: adrp x4, +0x23000              -> 0x26000 (handleTable)
84 10 03 8b                    ; 3970: add x4, x4, x3, lsl #4
05 7c 10 53                    ; 3974: lsr w5, w0, #16
88 10 40 79                    ; 3978: ldrh w8, [x4, #8]
1f 01 05 6b                    ; 397c: cmp w8, w5
21 fe ff 54                    ; 3980: b.ne -0x3c                     -> 0x3944 (.bad)
88 28 40 39                    ; 3984: ldrb w8, [x4, #10]             ; kind
df 10 00 71                    ; 3988: cmp w6, #4
a0 02 00 54                    ; 398c: b.eq +0x54                     -> 0x39e0 (.sock_only)
df 14 00 71                    ; 3990: cmp w6, #5
e0 02 00 54                    ; 3994: b.eq +0x5c                     -> 0x39f0 (.poll_only)
; modes 0 (read), 1 (write), 2 (any file)
1f 05 00 71                    ; 3998: cmp w8, #1
41 01 00 54                    ; 399c: b.ne +0x28                     -> 0x39c4 (.maybe_sock_rw)
87 2c 40 39                    ; 39a0: ldrb w7, [x4, #11]
80 00 40 f9                    ; 39a4: ldr x0, [x4, #0]
c7 00 00 36                    ; 39a8: tbz w7, #0, +0x18              -> 0x39c0 (.ok_ret)
04 01 00 d0                    ; 39ac: adrp x4, +0x22000              -> 0x25000
84 00 3e 91                    ; 39b0: add x4, x4, #0xf80             -> 0x25F80 (appendOvl)
9f 7c 00 a9                    ; 39b4: stp xzr, xzr, [x4, #0]
08 00 80 92                    ; 39b8: mov x8, #-1
88 7c 01 a9                    ; 39bc: stp x8, xzr, [x4, #16]
; .ok_ret (39c0):
c0 03 5f d6                    ; 39c0: ret
; .maybe_sock_rw (39c4): allow kind==6 in modes 0 and 1 ONLY
df 08 00 71                    ; 39c4: cmp w6, #2
e2 fb ff 54                    ; 39c8: b.hs -0x84                     -> 0x3944 (.bad)
1f 19 00 71                    ; 39cc: cmp w8, #6
a1 fb ff 54                    ; 39d0: b.ne -0x8c                     -> 0x3944 (.bad)
07 10 80 52                    ; 39d4: mov w7, #0x80                  ; bit7 = is_socket
80 00 40 f9                    ; 39d8: ldr x0, [x4, #0]
c0 03 5f d6                    ; 39dc: ret
; .sock_only (39e0):
1f 19 00 71                    ; 39e0: cmp w8, #6
01 fb ff 54                    ; 39e4: b.ne -0xa0                     -> 0x3944 (.bad)
80 00 40 f9                    ; 39e8: ldr x0, [x4, #0]
c0 03 5f d6                    ; 39ec: ret
; .poll_only (39f0):
1f 15 00 71                    ; 39f0: cmp w8, #5
81 fa ff 54                    ; 39f4: b.ne -0xb0                     -> 0x3944 (.bad)
87 0c 40 b9                    ; 39f8: ldr w7, [x4, #12]              ; pollIdx
80 00 40 f9                    ; 39fc: ldr x0, [x4, #0]               ; 1
c0 03 5f d6                    ; 3a00: ret
`,
  },

  // === S37. map_wsa_err at 0x3A10 (self_verified, leaf, 212 B) ===
  // Input: w0 = WSAGetLastError(). Output: x0 = -HOST_ERRNO.
  {
    name: "map_wsa_err", rva: 0x3a10, slotIndex: -1, requiredAnySlot: [1, 2, 3, 17, 26, 27, 28, 29, 32], unwind: "leaf", kind: "self_verified",
    hex: `
01 e2 84 52                    ; 3a10: mov w1, #10000
00 00 01 4b                    ; 3a14: sub w0, w0, w1                 ; delta = wsaErr - 10000
82 00 80 92                    ; 3a18: mov x2, #-5                    ; default -EIO
1f 10 00 71                    ; 3a1c: cmp w0, #4                     ; WSAEINTR -> -4
63 00 80 92                    ; 3a20: mov x3, #-4
62 00 82 9a                    ; 3a24: csel x2, x3, x2, eq
1f 24 00 71                    ; 3a28: cmp w0, #9                     ; WSAEBADF -> -9
03 01 80 92                    ; 3a2c: mov x3, #-9
62 00 82 9a                    ; 3a30: csel x2, x3, x2, eq
1f 98 00 71                    ; 3a34: cmp w0, #38                    ; WSAENOTSOCK -> -9
62 00 82 9a                    ; 3a38: csel x2, x3, x2, eq
1f 34 00 71                    ; 3a3c: cmp w0, #13                    ; WSAEACCES -> -13
83 01 80 92                    ; 3a40: mov x3, #-13
62 00 82 9a                    ; 3a44: csel x2, x3, x2, eq
1f 38 00 71                    ; 3a48: cmp w0, #14                    ; WSAEFAULT -> -14
a3 01 80 92                    ; 3a4c: mov x3, #-14
62 00 82 9a                    ; 3a50: csel x2, x3, x2, eq
1f 58 00 71                    ; 3a54: cmp w0, #22                    ; WSAEINVAL -> -22
a3 02 80 92                    ; 3a58: mov x3, #-22
62 00 82 9a                    ; 3a5c: csel x2, x3, x2, eq
1f 60 00 71                    ; 3a60: cmp w0, #24                    ; WSAEMFILE -> -24
e3 02 80 92                    ; 3a64: mov x3, #-24
62 00 82 9a                    ; 3a68: csel x2, x3, x2, eq
1f 8c 00 71                    ; 3a6c: cmp w0, #35                    ; WSAEWOULDBLOCK -> -11
43 01 80 92                    ; 3a70: mov x3, #-11
62 00 82 9a                    ; 3a74: csel x2, x3, x2, eq
1f 90 00 71                    ; 3a78: cmp w0, #36                    ; WSAEINPROGRESS -> -11
62 00 82 9a                    ; 3a7c: csel x2, x3, x2, eq
1f c0 00 71                    ; 3a80: cmp w0, #48                    ; WSAEADDRINUSE -> -98
23 0c 80 92                    ; 3a84: mov x3, #-98
62 00 82 9a                    ; 3a88: csel x2, x3, x2, eq
1f c4 00 71                    ; 3a8c: cmp w0, #49                    ; WSAEADDRNOTAVAIL -> -99
43 0c 80 92                    ; 3a90: mov x3, #-99
62 00 82 9a                    ; 3a94: csel x2, x3, x2, eq
1f d4 00 71                    ; 3a98: cmp w0, #53                    ; WSAECONNABORTED -> -104
e3 0c 80 92                    ; 3a9c: mov x3, #-104
62 00 82 9a                    ; 3aa0: csel x2, x3, x2, eq
1f d8 00 71                    ; 3aa4: cmp w0, #54                    ; WSAECONNRESET -> -104
62 00 82 9a                    ; 3aa8: csel x2, x3, x2, eq
1f e4 00 71                    ; 3aac: cmp w0, #57                    ; WSAENOTCONN -> -107
43 0d 80 92                    ; 3ab0: mov x3, #-107
62 00 82 9a                    ; 3ab4: csel x2, x3, x2, eq
1f f0 00 71                    ; 3ab8: cmp w0, #60                    ; WSAETIMEDOUT -> -110
a3 0d 80 92                    ; 3abc: mov x3, #-110
62 00 82 9a                    ; 3ac0: csel x2, x3, x2, eq
1f f4 00 71                    ; 3ac4: cmp w0, #61                    ; WSAECONNREFUSED -> -111
c3 0d 80 92                    ; 3ac8: mov x3, #-111
62 00 82 9a                    ; 3acc: csel x2, x3, x2, eq
e0 03 02 aa                    ; 3ad0: mov x0, x2
c0 03 5f d6                    ; 3ad4: ret
`,
  },

  // === S38. alloc_or_close_sock at 0x3B00 (self_verified, frame-fp-32-ehandler, 52 B) ===
  // Input: x0 = SOCKET. Allocates handleTable kind=4; on EMFILE closes socket and returns -24.
  {
    name: "alloc_or_close_sock", rva: 0x3b00, slotIndex: -1, requiredAnySlot: [26, 27, 28], unwind: "frame-fp-32-ehandler", kind: "self_verified",
    hex: `
fd 7b be a9                    ; 3b00: stp x29, x30, [sp, #-0x20]!
fd 03 00 91                    ; 3b04: mov x29, sp
e0 0b 00 f9                    ; 3b08: str x0, [sp, #0x10]
c1 00 80 52                    ; 3b0c: mov w1, #6                     ; kind = 6 (socket, distinct from dir_eof=4)
02 00 80 52                    ; 3b10: mov w2, #0
a7 fb ff 97                    ; 3b14: bl -0x1164                     -> 0x29b0 (handle_alloc)
80 00 f8 b6                    ; 3b18: tbz x0, #63, +0x10             -> 0x3b28 (.done)
e0 0b 40 f9                    ; 3b1c: ldr x0, [sp, #0x10]
2c fb ff 97                    ; 3b20: bl -0x1350                     -> 0x27d0 (wsa_closesocket)
e0 02 80 92                    ; 3b24: mov x0, #-24                   ; -EMFILE
; .done (3b28):
bf 03 00 91                    ; 3b28: mov sp, x29
fd 7b c2 a8                    ; 3b2c: ldp x29, x30, [sp], #0x20
c0 03 5f d6                    ; 3b30: ret
`,
  },

  // === S39. copy_poll_events_out at 0x3B50 (self_verified, frame-fp-64-ehandler, 88 B) ===
  // Input: w0 = nfds, w1 = max, x2 = guest out. Unpacks via poll_wait_unpack to 0x2BA00, then copies
  // each 16 B event into guest out via copy_poll_event_out (each bounded by check_out_buf(ptr, 16)).
  // Output: x0 = outCount (or -EFAULT).
  {
    name: "copy_poll_events_out", rva: 0x3b50, slotIndex: -1, requiredAnySlot: [32], unwind: "frame-fp-64-ehandler", kind: "self_verified",
    hex: `
fd 7b bc a9                    ; 3b50: stp x29, x30, [sp, #-0x40]!
fd 03 00 91                    ; 3b54: mov x29, sp
e2 0b 00 f9                    ; 3b58: str x2, [sp, #0x10]            ; guest out
3d ff ff 97                    ; 3b5c: bl -0x30c                      -> 0x3850 (poll_wait_unpack -> x0=outCount)
e0 0f 00 f9                    ; 3b60: str x0, [sp, #0x18]            ; outCount
ff 13 00 f9                    ; 3b64: str xzr, [sp, #0x20]           ; i = 0
; .loop (3b68):
e4 13 40 f9                    ; 3b68: ldr x4, [sp, #0x20]            ; i
e5 0f 40 f9                    ; 3b6c: ldr x5, [sp, #0x18]            ; outCount
9f 00 05 eb                    ; 3b70: cmp x4, x5
82 01 00 54                    ; 3b74: b.hs +0x30                     -> 0x3ba4 (.ok)
e1 0b 40 f9                    ; 3b78: ldr x1, [sp, #0x10]            ; guest out
21 10 04 8b                    ; 3b7c: add x1, x1, x4, lsl #4         ; out + i*16
43 01 00 90                    ; 3b80: adrp x3, +0x28000              -> 0x2B000
63 00 34 91                    ; 3b84: add x3, x3, #0xd00             -> 0x2BD00 (stageOut)
63 10 04 8b                    ; 3b88: add x3, x3, x4, lsl #4         ; stageOut + i*16
0d 00 00 94                    ; 3b8c: bl +0x34                       -> 0x3bc0 (copy_poll_event_out)
c0 00 00 b5                    ; 3b90: cbnz x0, +0x18                 -> 0x3ba8 (.done: error)
e4 13 40 f9                    ; 3b94: ldr x4, [sp, #0x20]
84 04 00 91                    ; 3b98: add x4, x4, #1
e4 13 00 f9                    ; 3b9c: str x4, [sp, #0x20]
f2 ff ff 17                    ; 3ba0: b -0x38                        -> 0x3b68 (.loop)
; .ok (3ba4):
e0 0f 40 f9                    ; 3ba4: ldr x0, [sp, #0x18]            ; return outCount
; .done (3ba8):
bf 03 00 91                    ; 3ba8: mov sp, x29
fd 7b c4 a8                    ; 3bac: ldp x29, x30, [sp], #0x40
c0 03 5f d6                    ; 3bb0: ret
`,
  },

  // === S40. copy_poll_event_out at 0x3BC0 (self_verified, frame-fp-32-ehandler, 52 B) ===
  // Input: x1 = guest dst (16 B), x3 = src (in .shim 0x2BA00+). Saves x3 across check_out_buf(x1, 16) then stp [x1, #0].
  {
    name: "copy_poll_event_out", rva: 0x3bc0, slotIndex: -1, requiredAnySlot: [32], unwind: "frame-fp-32-ehandler", kind: "self_verified",
    hex: `
fd 7b be a9                    ; 3bc0: stp x29, x30, [sp, #-0x20]!
fd 03 00 91                    ; 3bc4: mov x29, sp
e3 0b 00 f9                    ; 3bc8: str x3, [sp, #0x10]            ; save src
02 02 80 d2                    ; 3bcc: mov x2, #16
dc f6 ff 97                    ; 3bd0: bl -0x2490                     -> 0x1740 (check_out_buf)
a0 00 00 b5                    ; 3bd4: cbnz x0, +0x14                 -> 0x3be8 (.done)
e3 0b 40 f9                    ; 3bd8: ldr x3, [sp, #0x10]            ; restore src
64 14 40 a9                    ; 3bdc: ldp x4, x5, [x3, #0]
24 14 00 a9                    ; 3be0: stp x4, x5, [x1, #0]
00 00 80 d2                    ; 3be4: mov x0, #0
; .done (3be8):
bf 03 00 91                    ; 3be8: mov sp, x29
fd 7b c2 a8                    ; 3bec: ldp x29, x30, [sp], #0x20
c0 03 5f d6                    ; 3bf0: ret
`,
  },
];

/** Parses a verbatim hex Win32 ARM64 shim chunk into raw bytes. */
export function parseWin32Arm64ShimChunkBytes(chunk: Win32Arm64ShimChunk): number[] {
  const parsed = parseHexInput(chunk.hex);
  if (!parsed.ok) {
    throw new Error(`win32-aarch64 shim chunk '${chunk.name}' hex parse error: ${parsed.error.message}`);
  }
  return parsed.bytes;
}

function writeU32LE(buf: Uint8Array, offset: number, value: number): void {
  buf[offset] = value & 0xff;
  buf[offset + 1] = (value >>> 8) & 0xff;
  buf[offset + 2] = (value >>> 16) & 0xff;
  buf[offset + 3] = (value >>> 24) & 0xff;
}

/**
 * Builds the 1,024-byte 64-slot Win32 ARM64 trampoline table (`0x3C00..0x3FFF`).
 * Slot `i` sits at `0x3FF0 - 16*i` (16 bytes = 4 AArch64 words).
 * Enabled implemented slots emit `b <thunkRva>` followed by 3× `brk #0xF000`;
 * disabled/unimplemented slots stay 4× `brk #0xF000`.
 */
export function buildWin32Arm64Trampolines(
  enabledSlotIndices: ReadonlySet<number>,
  trampolineTopRva: number = WIN32_ARM64_LAYOUT.trampolineTopRva,
  trampolineBaseRva: number = WIN32_ARM64_LAYOUT.trampolineBaseRva,
): Uint8Array {
  const table = new Uint8Array(WIN32_ARM64_LAYOUT.trampolineBytes);
  for (let off = 0; off < table.length; off += 4) {
    writeU32LE(table, off, WIN32_ARM64_BRK_WORD);
  }
  const thunkRvaBySlot = new Map<number, number>();
  for (let i = 0; i < WIN32_ARM64_SHIM_CHUNKS.length; i++) {
    const ch = WIN32_ARM64_SHIM_CHUNKS[i]!;
    if (ch.slotIndex >= 0) {
      thunkRvaBySlot.set(ch.slotIndex, ch.rva);
    }
  }
  for (let slot = 0; slot < 64; slot++) {
    if (!enabledSlotIndices.has(slot)) continue;
    const targetRva = thunkRvaBySlot.get(slot);
    if (targetRva === undefined) continue;
    const slotRva = trampolineTopRva - slot * 16;
    const off = slotRva - trampolineBaseRva;
    const imm26 = ((targetRva - slotRva) >> 2) & 0x03ffffff;
    const bWord = (0x14000000 | imm26) >>> 0;
    writeU32LE(table, off, bWord);
  }
  return table;
}

/** Parses the pinned verbatim Win32 ARM64 `IsProcessorFeaturePresent` gate for `armv8.2-a` (null for `armv8.0-a`). */
export function parseWin32Arm64CpuGateBytes(cpuLevel: string): number[] | null {
  if (cpuLevel !== "armv8.2-a") return null;
  const parsed = parseHexInput(WIN32_ARM64_CPU_GATE_V82_HEX);
  if (!parsed.ok) {
    throw new Error(`win32-aarch64 cpu gate hex parse error: ${parsed.error.message}`);
  }
  return parsed.bytes;
}

/** Parses a verbatim hex snippet for Win32 ARM64 large-layout helpers. */
export function parseWin32Arm64FixedHex(label: string, hex: string): number[] {
  const parsed = parseHexInput(hex);
  if (!parsed.ok) {
    throw new Error(`win32-aarch64 ${label} hex parse error: ${parsed.error.message}`);
  }
  return parsed.bytes;
}
