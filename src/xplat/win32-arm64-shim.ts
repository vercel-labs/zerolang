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
export const WIN32_ARM64_MAX_TOTAL_AUDITED_SHIM_BYTES = 3072;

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
  shimRegionBytes: 0x1000,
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
  importDirRva: 0x1c100,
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
];

/** Fixed `bcrypt.dll` IAT import at `0x1C0A0` (after KERNEL32 NULL terminator at `0x1C098`). */
export const WIN32_ARM64_BCRYPT_IMPORTS: readonly string[] = [
  "BCryptGenRandom", // 0: 0x1C0A0
];
export const WIN32_ARM64_BCRYPT_IAT_RVA = 0x1c0a0;

export type Win32Arm64ShimUnwindKind =
  | "frame-fp-x19x20-32"
  | "frame-fp-16-ehandler"
  | "frame-fp-32-ehandler"
  | "leaf";

export type Win32Arm64ShimChunk = {
  readonly name: string;
  readonly rva: number;
  readonly slotIndex: number; // -1 for startup/helpers, 0..2 for Phase 9 slot thunks
  readonly unwind: Win32Arm64ShimUnwindKind;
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

  // === 6. map_win32_err at 0x13A0 (96 B) ===
  // Leaf error mapper: w0 = Win32 GetLastError(), w1 = 1 (read EOF on BROKEN_PIPE) or 0 (write EPIPE).
  {
    name: "map_win32_err",
    rva: 0x13a0,
    slotIndex: -1,
    unwind: "leaf",
    hex: `
1f b4 01 71                    ; 13a0: cmp w0, #109                   ; ERROR_BROKEN_PIPE
a1 00 00 54                    ; 13a4: b.ne +0x14                     -> 0x13b8
e0 03 80 92                    ; 13a8: mov x0, #-32                   ; -HOST_EPIPE
41 00 00 34                    ; 13ac: cbz w1, +0x08                  -> 0x13b4 (ret)
00 00 80 d2                    ; 13b0: mov x0, #0                     ; EOF on read
c0 03 5f d6                    ; 13b4: ret
1f 18 00 71                    ; 13b8: cmp w0, #6                     ; ERROR_INVALID_HANDLE
61 00 00 54                    ; 13bc: b.ne +0x0c                     -> 0x13c8
00 01 80 92                    ; 13c0: mov x0, #-9                    ; -HOST_EBADF
c0 03 5f d6                    ; 13c4: ret
1f 14 00 71                    ; 13c8: cmp w0, #5                     ; ERROR_ACCESS_DENIED
61 00 00 54                    ; 13cc: b.ne +0x0c                     -> 0x13d8
80 01 80 92                    ; 13d0: mov x0, #-13                   ; -HOST_EACCES
c0 03 5f d6                    ; 13d4: ret
1f 20 00 71                    ; 13d8: cmp w0, #8                     ; ERROR_NOT_ENOUGH_MEMORY
61 00 00 54                    ; 13dc: b.ne +0x0c                     -> 0x13e8
60 01 80 92                    ; 13e0: mov x0, #-12                   ; -HOST_ENOMEM
c0 03 5f d6                    ; 13e4: ret
1f 5c 01 71                    ; 13e8: cmp w0, #87                    ; ERROR_INVALID_PARAMETER
61 00 00 54                    ; 13ec: b.ne +0x0c                     -> 0x13f8
a0 02 80 92                    ; 13f0: mov x0, #-22                   ; -HOST_EINVAL
c0 03 5f d6                    ; 13f4: ret
80 00 80 92                    ; 13f8: mov x0, #-5                    ; -HOST_EIO
c0 03 5f d6                    ; 13fc: ret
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

  // === 8. slot_1_read at 0x1480 (116 B <= 128 B) ===
  // host_read(x0=handle, x1=buf, x2=len) -> x0=bytes_read or -HOST_ERRNO
  {
    name: "slot_1_read",
    rva: 0x1480,
    slotIndex: 1,
    unwind: "frame-fp-32-ehandler",
    hex: `
fd 7b be a9                    ; 1480: stp x29, x30, [sp, #-0x20]!
fd 03 00 91                    ; 1484: mov x29, sp
e0 02 00 b5                    ; 1488: cbnz x0, +0x5c                 -> 0x14e4 (.ebadf)
ad 00 00 94                    ; 148c: bl +0x2b4                      -> 0x1740 (check_out_buf)
c0 02 00 b5                    ; 1490: cbnz x0, +0x58                 -> 0x14e8 (.done)
e3 7b 00 32                    ; 1494: mov w3, #0x7fffffff            ; clamp len to INT32_MAX
5f 00 03 eb                    ; 1498: cmp x2, x3
62 80 82 9a                    ; 149c: csel x2, x3, x2, hi
00 01 00 f0                    ; 14a0: adrp x0, +0x23000              -> 0x24000 (.shim)
00 00 40 f9                    ; 14a4: ldr x0, [x0, #0x00]            ; hStdin
ff 13 00 b9                    ; 14a8: str wzr, [sp, #0x10]           ; nRead = 0
e3 43 00 91                    ; 14ac: add x3, sp, #0x10              ; &nRead
04 00 80 d2                    ; 14b0: mov x4, #0                     ; lpOverlapped = NULL
d0 00 00 f0                    ; 14b4: adrp x16, +0x1b000             -> 0x1C000
10 0e 40 f9                    ; 14b8: ldr x16, [x16, #0x18]          ; ReadFile
00 02 3f d6                    ; 14bc: blr x16
60 00 00 34                    ; 14c0: cbz w0, +0x0c                  -> 0x14cc (.err)
e0 13 40 b9                    ; 14c4: ldr w0, [sp, #0x10]            ; bytesRead
08 00 00 14                    ; 14c8: b +0x20                        -> 0x14e8 (.done)
; .err (14cc):
d0 00 00 f0                    ; 14cc: adrp x16, +0x1b000             -> 0x1C000
10 16 40 f9                    ; 14d0: ldr x16, [x16, #0x28]          ; GetLastError
00 02 3f d6                    ; 14d4: blr x16
21 00 80 52                    ; 14d8: mov w1, #1                     ; read: BROKEN_PIPE -> EOF (0)
b1 ff ff 97                    ; 14dc: bl -0x13c                      -> 0x13a0 (map_win32_err)
02 00 00 14                    ; 14e0: b +0x08                        -> 0x14e8 (.done)
; .ebadf (14e4):
00 01 80 92                    ; 14e4: mov x0, #-9                    ; -HOST_EBADF
; .done (14e8):
bf 03 00 91                    ; 14e8: mov sp, x29
fd 7b c2 a8                    ; 14ec: ldp x29, x30, [sp], #0x20
c0 03 5f d6                    ; 14f0: ret
`,
  },

  // === 9. slot_2_write at 0x1500 (128 B <= 128 B) ===
  // host_write(x0=handle, x1=buf, x2=len) -> x0=bytes_written or -HOST_ERRNO
  {
    name: "slot_2_write",
    rva: 0x1500,
    slotIndex: 2,
    unwind: "frame-fp-32-ehandler",
    hex: `
fd 7b be a9                    ; 1500: stp x29, x30, [sp, #-0x20]!
fd 03 00 91                    ; 1504: mov x29, sp
03 04 00 d1                    ; 1508: sub x3, x0, #1                 ; accept only handle 1 or 2
7f 04 00 f1                    ; 150c: cmp x3, #1
08 03 00 54                    ; 1510: b.hi +0x60                     -> 0x1570 (.ebadf)
e7 03 00 aa                    ; 1514: mov x7, x0                     ; save handle in x7 (preserved by check_in_buf)
ae 00 00 94                    ; 1518: bl +0x2b8                      -> 0x17d0 (check_in_buf)
c0 02 00 b5                    ; 151c: cbnz x0, +0x58                 -> 0x1574 (.done)
e3 7b 00 32                    ; 1520: mov w3, #0x7fffffff            ; clamp len to INT32_MAX
5f 00 03 eb                    ; 1524: cmp x2, x3
62 80 82 9a                    ; 1528: csel x2, x3, x2, hi
05 01 00 f0                    ; 152c: adrp x5, +0x23000              -> 0x24000 (.shim)
a0 78 67 f8                    ; 1530: ldr x0, [x5, x7, lsl #3]       ; hStdout (+8) or hStderr (+16)
ff 13 00 b9                    ; 1534: str wzr, [sp, #0x10]           ; nWritten = 0
e3 43 00 91                    ; 1538: add x3, sp, #0x10              ; &nWritten
04 00 80 d2                    ; 153c: mov x4, #0                     ; lpOverlapped = NULL
d0 00 00 f0                    ; 1540: adrp x16, +0x1b000             -> 0x1C000
10 12 40 f9                    ; 1544: ldr x16, [x16, #0x20]          ; WriteFile
00 02 3f d6                    ; 1548: blr x16
60 00 00 34                    ; 154c: cbz w0, +0x0c                  -> 0x1558 (.err)
e0 13 40 b9                    ; 1550: ldr w0, [sp, #0x10]            ; bytesWritten
08 00 00 14                    ; 1554: b +0x20                        -> 0x1574 (.done)
; .err (1558):
d0 00 00 f0                    ; 1558: adrp x16, +0x1b000             -> 0x1C000
10 16 40 f9                    ; 155c: ldr x16, [x16, #0x28]          ; GetLastError
00 02 3f d6                    ; 1560: blr x16
01 00 80 52                    ; 1564: mov w1, #0                     ; write: BROKEN_PIPE -> -EPIPE
8e ff ff 97                    ; 1568: bl -0x1c8                      -> 0x13a0 (map_win32_err)
02 00 00 14                    ; 156c: b +0x08                        -> 0x1574 (.done)
; .ebadf (1570):
00 01 80 92                    ; 1570: mov x0, #-9                    ; -HOST_EBADF
; .done (1574):
bf 03 00 91                    ; 1574: mov sp, x29
fd 7b c2 a8                    ; 1578: ldp x29, x30, [sp], #0x20
c0 03 5f d6                    ; 157c: ret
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

  // === 13. slot_3_close at 0x1950 (80 B <= 128 B) ===
  // host_close(x0=handle) -> 0 or -HOST_ERRNO
  {
    name: "slot_3_close",
    rva: 0x1950,
    slotIndex: 3,
    unwind: "frame-fp-32-ehandler",
    hex: `
fd 7b be a9                    ; 1950: stp x29, x30, [sp, #-0x20]!
fd 03 00 91                    ; 1954: mov x29, sp
e6 ff ff 97                    ; 1958: bl -0x68                       -> 0x18f0 (handle_detach)
a0 01 00 b4                    ; 195c: cbz x0, +0x34                  -> 0x1990 (.ebadf)
d0 00 00 f0                    ; 1960: adrp x16, +0x1b000             -> 0x1C000
10 32 40 f9                    ; 1964: ldr x16, [x16, #0x60]          ; CloseHandle
00 02 3f d6                    ; 1968: blr x16
60 00 00 34                    ; 196c: cbz w0, +0x0c                  -> 0x1978 (.err)
00 00 80 d2                    ; 1970: mov x0, #0
08 00 00 14                    ; 1974: b +0x20                        -> 0x1994 (.done)
; .err (1978):
d0 00 00 f0                    ; 1978: adrp x16, +0x1b000             -> 0x1C000
10 16 40 f9                    ; 197c: ldr x16, [x16, #0x28]          ; GetLastError
00 02 3f d6                    ; 1980: blr x16
01 00 80 52                    ; 1984: mov w1, #0
86 fe ff 97                    ; 1988: bl -0x5e8                      -> 0x13a0 (map_win32_err)
02 00 00 14                    ; 198c: b +0x08                        -> 0x1994 (.done)
; .ebadf (1990):
00 01 80 92                    ; 1990: mov x0, #-9                    ; -EBADF
; .done (1994):
bf 03 00 91                    ; 1994: mov sp, x29
fd 7b c2 a8                    ; 1998: ldp x29, x30, [sp], #0x20
c0 03 5f d6                    ; 199c: ret
`,
  },

  // === 14. slot_4_mem_alloc at 0x19B0 (112 B <= 128 B) ===
  // host_mem_alloc(x0=len) -> ptr or -HOST_ERRNO (4 KiB page-aligned RW, 64 MiB cap)
  {
    name: "slot_4_mem_alloc",
    rva: 0x19b0,
    slotIndex: 4,
    unwind: "frame-fp-32-ehandler",
    hex: `
fd 7b be a9                    ; 19b0: stp x29, x30, [sp, #-0x20]!
fd 03 00 91                    ; 19b4: mov x29, sp
b6 ff ff 97                    ; 19b8: bl -0x128                      -> 0x1890 (alloc_slot_find)
c0 02 00 b7                    ; 19bc: tbnz x0, #63, +0x58            -> 0x1a14 (.done)
e0 07 01 a9                    ; 19c0: stp x0, x1, [sp, #0x10]        ; save slotOff, alignedLen
00 00 80 d2                    ; 19c4: mov x0, #0                     ; lpAddress = NULL
02 00 86 52                    ; 19c8: mov w2, #0x3000                ; MEM_COMMIT|MEM_RESERVE
83 00 80 52                    ; 19cc: mov w3, #4                     ; PAGE_READWRITE
d0 00 00 f0                    ; 19d0: adrp x16, +0x1b000             -> 0x1C000
10 36 40 f9                    ; 19d4: ldr x16, [x16, #0x68]          ; VirtualAlloc
00 02 3f d6                    ; 19d8: blr x16
a0 01 00 b4                    ; 19dc: cbz x0, +0x34                  -> 0x1a10 (.enomem)
e3 07 41 a9                    ; 19e0: ldp x3, x1, [sp, #0x10]        ; slotOff, alignedLen
63 18 7c 92                    ; 19e4: and x3, x3, #0x7f0             ; bounded 0..2032
22 01 00 90                    ; 19e8: adrp x2, +0x24000              -> 0x25000
42 00 04 91                    ; 19ec: add x2, x2, #0x100             -> 0x25100 (allocTable)
42 00 03 8b                    ; 19f0: add x2, x2, x3                 ; &allocTable[slot]
40 04 00 a9                    ; 19f4: stp x0, x1, [x2, #0]           ; entry.ptr, entry.len
02 01 00 f0                    ; 19f8: adrp x2, +0x23000              -> 0x24000 (.shim)
44 24 40 f9                    ; 19fc: ldr x4, [x2, #0x48]            ; allocTotalBytes
84 00 01 8b                    ; 1a00: add x4, x4, x1
44 24 00 f9                    ; 1a04: str x4, [x2, #0x48]
03 00 00 14                    ; 1a08: b +0x0c                        -> 0x1a14 (.done)
1f 20 03 d5                    ; 1a0c: nop
; .enomem (1a10):
60 01 80 92                    ; 1a10: mov x0, #-12                   ; -ENOMEM
; .done (1a14):
bf 03 00 91                    ; 1a14: mov sp, x29
fd 7b c2 a8                    ; 1a18: ldp x29, x30, [sp], #0x20
c0 03 5f d6                    ; 1a1c: ret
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

  // === 16. slot_5_mem_free at 0x1AB0 (64 B <= 128 B) ===
  // host_mem_free(x0=ptr, x1=len) -> 0 or -EINVAL (-22)
  {
    name: "slot_5_mem_free",
    rva: 0x1ab0,
    slotIndex: 5,
    unwind: "frame-fp-16-ehandler",
    hex: `
fd 7b bf a9                    ; 1ab0: stp x29, x30, [sp, #-0x10]!
fd 03 00 91                    ; 1ab4: mov x29, sp
e2 ff ff 97                    ; 1ab8: bl -0x78                       -> 0x1a40 (alloc_slot_remove)
20 01 00 b4                    ; 1abc: cbz x0, +0x24                  -> 0x1ae0 (.einval)
01 00 80 d2                    ; 1ac0: mov x1, #0                     ; dwSize = 0
02 00 90 52                    ; 1ac4: mov w2, #0x8000                ; MEM_RELEASE
d0 00 00 f0                    ; 1ac8: adrp x16, +0x1b000             -> 0x1C000
10 3a 40 f9                    ; 1acc: ldr x16, [x16, #0x70]          ; VirtualFree
00 02 3f d6                    ; 1ad0: blr x16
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

  // === 15. slot_6_clock_mono_ns at 0x1B00 (104 B <= 128 B) ===
  // host_clock_mono_ns() -> u64 monotonic nanoseconds (overflow-free QPC)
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
e0 0b 40 f9                    ; 1b28: ldr x0, [sp, #0x10]            ; counter
e1 0f 40 f9                    ; 1b2c: ldr x1, [sp, #0x18]            ; freq
41 01 00 b4                    ; 1b30: cbz x1, +0x28                  -> 0x1b58 (.zero)
02 08 c1 9a                    ; 1b34: udiv x2, x0, x1                ; sec
43 80 01 9b                    ; 1b38: msub x3, x2, x1, x0            ; rem
04 40 99 d2                    ; 1b3c: movz x4, #0xca00
44 73 a7 f2                    ; 1b40: movk x4, #0x3b9a, lsl #16      ; 1,000,000,000
40 7c 04 9b                    ; 1b44: mul x0, x2, x4                 ; sec * 1e9
63 7c 04 9b                    ; 1b48: mul x3, x3, x4                 ; rem * 1e9
63 08 c1 9a                    ; 1b4c: udiv x3, x3, x1                ; (rem * 1e9) / freq
00 00 03 8b                    ; 1b50: add x0, x0, x3
02 00 00 14                    ; 1b54: b +0x08                        -> 0x1b5c (.done)
; .zero (1b58):
00 00 80 d2                    ; 1b58: mov x0, #0
; .done (1b5c):
bf 03 00 91                    ; 1b5c: mov sp, x29
fd 7b c2 a8                    ; 1b60: ldp x29, x30, [sp], #0x20
c0 03 5f d6                    ; 1b64: ret
`,
  },

  // === 16. slot_7_clock_wall_ns at 0x1B80 (80 B <= 128 B) ===
  // host_clock_wall_ns() -> u64 Unix epoch nanoseconds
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
01 00 90 d2                    ; 1b9c: movz x1, #0x8000
c1 a7 ba f2                    ; 1ba0: movk x1, #0xd53e, lsl #16
c1 3b d6 f2                    ; 1ba4: movk x1, #0xb1de, lsl #32
a1 33 e0 f2                    ; 1ba8: movk x1, #0x019d, lsl #48      ; 0x019db1ded53e8000
00 00 01 eb                    ; 1bac: subs x0, x0, x1
83 00 00 54                    ; 1bb0: b.lo +0x10                     -> 0x1bc0 (.zero)
82 0c 80 d2                    ; 1bb4: mov x2, #100
00 7c 02 9b                    ; 1bb8: mul x0, x0, x2
02 00 00 14                    ; 1bbc: b +0x08                        -> 0x1bc4 (.done)
; .zero (1bc0):
00 00 80 d2                    ; 1bc0: mov x0, #0
; .done (1bc4):
bf 03 00 91                    ; 1bc4: mov sp, x29
fd 7b c2 a8                    ; 1bc8: ldp x29, x30, [sp], #0x20
c0 03 5f d6                    ; 1bcc: ret
`,
  },

  // === 17. slot_8_sleep_ns at 0x1BE0 (80 B <= 128 B) ===
  // host_sleep_ns(x0=ns) -> 0
  {
    name: "slot_8_sleep_ns",
    rva: 0x1be0,
    slotIndex: 8,
    unwind: "frame-fp-16-ehandler",
    hex: `
fd 7b bf a9                    ; 1be0: stp x29, x30, [sp, #-0x10]!
fd 03 00 91                    ; 1be4: mov x29, sp
e0 01 00 b4                    ; 1be8: cbz x0, +0x3c                  -> 0x1c24 (.done)
01 48 88 d2                    ; 1bec: movz x1, #0x4240
e1 01 a0 f2                    ; 1bf0: movk x1, #0x000f, lsl #16      ; 1,000,000
02 08 c1 9a                    ; 1bf4: udiv x2, x0, x1                ; ms
43 80 01 9b                    ; 1bf8: msub x3, x2, x1, x0            ; rem_ns
7f 00 00 f1                    ; 1bfc: cmp x3, #0
e3 07 9f 9a                    ; 1c00: cset x3, ne
40 00 03 8b                    ; 1c04: add x0, x2, x3                 ; round up >= 1 ms
e1 7b 00 32                    ; 1c08: mov w1, #0x7fffffff
1f 00 01 eb                    ; 1c0c: cmp x0, x1
20 80 80 9a                    ; 1c10: csel x0, x1, x0, hi
d0 00 00 f0                    ; 1c14: adrp x16, +0x1b000             -> 0x1C000
10 4a 40 f9                    ; 1c18: ldr x16, [x16, #0x90]          ; Sleep
00 02 3f d6                    ; 1c1c: blr x16
; .done (1c20):
00 00 80 d2                    ; 1c20: mov x0, #0
bf 03 00 91                    ; 1c24: mov sp, x29
fd 7b c1 a8                    ; 1c28: ldp x29, x30, [sp], #0x10
c0 03 5f d6                    ; 1c2c: ret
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
10 52 40 f9                    ; 1c78: ldr x16, [x16, #0xa0]          ; BCryptGenRandom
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
export function buildWin32Arm64Trampolines(enabledSlotIndices: ReadonlySet<number>): Uint8Array {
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
    const slotRva = WIN32_ARM64_LAYOUT.trampolineTopRva - slot * 16;
    const off = slotRva - WIN32_ARM64_LAYOUT.trampolineBaseRva;
    const imm26 = ((targetRva - slotRva) >> 2) & 0x03ffffff;
    const bWord = (0x14000000 | imm26) >>> 0;
    writeU32LE(table, off, bWord);
  }
  return table;
}

