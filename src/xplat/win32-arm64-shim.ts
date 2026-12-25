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
  "ExitProcess",                 // 0:  0x1C000
  "TerminateProcess",            // 1:  0x1C008
  "GetStdHandle",                // 2:  0x1C010
  "ReadFile",                    // 3:  0x1C018
  "WriteFile",                   // 4:  0x1C020
  "GetLastError",                // 5:  0x1C028
  "VirtualProtect",              // 6:  0x1C030
  "SetErrorMode",                // 7:  0x1C038
  "AddVectoredExceptionHandler", // 8:  0x1C040
  "GetCommandLineW",             // 9:  0x1C048
  "WideCharToMultiByte",         // 10: 0x1C050
  "IsDebuggerPresent",           // 11: 0x1C058
];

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

  // === 4. check_out_buf at 0x12A0 (84 B) ===
  // Leaf bounds validator (S1): checks [x1, x1 + x2) lies inside .scratch OR live stack.
  // Preserves x1, x2, x7; returns x0 = 0 (ok) or -14 (-HOST_EFAULT).
  {
    name: "check_out_buf",
    rva: 0x12a0,
    slotIndex: -1,
    unwind: "leaf",
    hex: `
62 02 00 b4                    ; 12a0: cbz x2, +0x4c                  -> 0x12ec (.ok)
23 00 02 ab                    ; 12a4: adds x3, x1, x2                ; end = buf + len
e2 01 00 54                    ; 12a8: b.cs +0x3c                     -> 0x12e4 (.efault)
06 01 00 f0                    ; 12ac: adrp x6, +0x23000              -> 0x24000 (.shim)
c4 10 40 f9                    ; 12b0: ldr x4, [x6, #0x20]            ; imageBase
; Check .scratch [imageBase + 0x2C000, imageBase + 0x3C000]
85 b0 40 91                    ; 12b4: add x5, x4, #0x2c, lsl #12
84 f0 40 91                    ; 12b8: add x4, x4, #0x3c, lsl #12
3f 00 05 eb                    ; 12bc: cmp x1, x5
63 00 00 54                    ; 12c0: b.lo +0x0c                     -> 0x12cc (.chk_stk)
7f 00 04 eb                    ; 12c4: cmp x3, x4
29 01 00 54                    ; 12c8: b.ls +0x24                     -> 0x12ec (.ok)
; .chk_stk (12cc): Check caller live stack [sp + 0x20, stackHigh] (excludes thunk frame [sp, sp + 0x20))
e5 83 00 91                    ; 12cc: add x5, sp, #0x20              ; callerSp (excludes slot_1_read frame)
c4 18 40 f9                    ; 12d0: ldr x4, [x6, #0x30]            ; stackHigh
3f 00 05 eb                    ; 12d4: cmp x1, x5
63 00 00 54                    ; 12d8: b.lo +0x0c                     -> 0x12e4 (.efault)
7f 00 04 eb                    ; 12dc: cmp x3, x4
69 00 00 54                    ; 12e0: b.ls +0x0c                     -> 0x12ec (.ok)
; .efault (12e4):
a0 01 80 92                    ; 12e4: mov x0, #-14                   ; -HOST_EFAULT
c0 03 5f d6                    ; 12e8: ret
; .ok (12ec):
00 00 80 d2                    ; 12ec: mov x0, #0
c0 03 5f d6                    ; 12f0: ret
`,
  },

  // === 5. check_in_buf at 0x1300 (132 B) ===
  // Leaf input validator for host_write: checks [x1, x1 + x2) lies inside .scratch, .rodata,
  // .ctx, or live stack. Preserves x1, x2, x7; returns x0 = 0 (ok) or -14 (-HOST_EFAULT).
  {
    name: "check_in_buf",
    rva: 0x1300,
    slotIndex: -1,
    unwind: "leaf",
    hex: `
e2 03 00 b4                    ; 1300: cbz x2, +0x7c                  -> 0x137c (.ok)
23 00 02 ab                    ; 1304: adds x3, x1, x2                ; end = buf + len
62 03 00 54                    ; 1308: b.cs +0x6c                     -> 0x1374 (.efault)
06 01 00 f0                    ; 130c: adrp x6, +0x23000              -> 0x24000 (.shim)
c8 10 40 f9                    ; 1310: ldr x8, [x6, #0x20]            ; imageBase
; Check .scratch [0x2C000, 0x3C000]
05 b1 40 91                    ; 1314: add x5, x8, #0x2c, lsl #12
04 f1 40 91                    ; 1318: add x4, x8, #0x3c, lsl #12
3f 00 05 eb                    ; 131c: cmp x1, x5
63 00 00 54                    ; 1320: b.lo +0x0c                     -> 0x132c (.chk_ro)
7f 00 04 eb                    ; 1324: cmp x3, x4
a9 02 00 54                    ; 1328: b.ls +0x54                     -> 0x137c (.ok)
; .chk_ro (132c): Check .rodata [0x18000, 0x1C000]
05 61 40 91                    ; 132c: add x5, x8, #0x18, lsl #12
04 71 40 91                    ; 1330: add x4, x8, #0x1c, lsl #12
3f 00 05 eb                    ; 1334: cmp x1, x5
63 00 00 54                    ; 1338: b.lo +0x0c                     -> 0x1344 (.chk_ctx)
7f 00 04 eb                    ; 133c: cmp x3, x4
e9 01 00 54                    ; 1340: b.ls +0x3c                     -> 0x137c (.ok)
; .chk_ctx (1344): Check .ctx [0x20000, 0x24000]
05 81 40 91                    ; 1344: add x5, x8, #0x20, lsl #12
04 91 40 91                    ; 1348: add x4, x8, #0x24, lsl #12
3f 00 05 eb                    ; 134c: cmp x1, x5
63 00 00 54                    ; 1350: b.lo +0x0c                     -> 0x135c (.chk_stk)
7f 00 04 eb                    ; 1354: cmp x3, x4
29 01 00 54                    ; 1358: b.ls +0x24                     -> 0x137c (.ok)
; .chk_stk (135c): Check live stack [stackLow, stackHigh]
c5 14 40 f9                    ; 135c: ldr x5, [x6, #0x28]            ; stackLow
c4 18 40 f9                    ; 1360: ldr x4, [x6, #0x30]            ; stackHigh
3f 00 05 eb                    ; 1364: cmp x1, x5
63 00 00 54                    ; 1368: b.lo +0x0c                     -> 0x1374 (.efault)
7f 00 04 eb                    ; 136c: cmp x3, x4
69 00 00 54                    ; 1370: b.ls +0x0c                     -> 0x137c (.ok)
; .efault (1374):
a0 01 80 92                    ; 1374: mov x0, #-14                   ; -HOST_EFAULT
c0 03 5f d6                    ; 1378: ret
; .ok (137c):
00 00 80 d2                    ; 137c: mov x0, #0
c0 03 5f d6                    ; 1380: ret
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
85 ff ff 97                    ; 148c: bl -0x1ec                      -> 0x12a0 (check_out_buf)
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
7a ff ff 97                    ; 1518: bl -0x218                      -> 0x1300 (check_in_buf)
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

