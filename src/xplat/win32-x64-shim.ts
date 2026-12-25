/**
 * Hand-authored verbatim Windows x86-64 (`win32-x86_64`) 112 KiB PE32+ audited host shim
 * for `host-abi-v1-draft` Phase 8 slice (`0: host_exit`, `1: host_read`, `2: host_write`).
 *
 * Every machine-code byte in this file is authored directly in hex; nothing assembles,
 * synthesizes, or rewrites instructions. `packWin32X64PortablePe` stamps verbatim PE32+
 * headers, audited Win64 shim chunks, `.pdata`/`.xdata` unwind metadata, `.reloc` ASLR
 * table, enabled/trap trampoline entries, core bytes, and rodata bytes into fixed RVAs.
 *
 * Fixed PE32+ RVA & File layout (`xplat-112k-v1`, File == RVA for disk sections, 4 KiB align):
 *   0x0000..0x0FFF  DOS + PE32+ headers + 6 section headers (SizeOfHeaders = 0x1000)
 *   0x1000..0x1FFF  `.text` audited Win64 shim chunks (`<= 3,072 B` total, `<= 128 B`/thunk)
 *   0x2000..0x3BFF  `.text` `0xCC` (`int3`) trap padding
 *   0x3C00..0x3FFF  `.text` 64-slot trampoline table (`slot i` at `0x3FF0 - 16*i`)
 *   0x4000..0x17FFF `.text` `core_main` (80 KiB RX, padded with `0xCC`)
 *   0x18000..0x1BFFF `.rodata` `core_rodata` (16 KiB R, padded with `0x00`)
 *   0x1C000..0x1FFFF `.rdata` IAT (`0x1C000`) + Imports (`0x1C100`) + `.pdata` (`0x1C800`)
 *                   + `.xdata` (`0x1D800`) + ASLR self-ptr (`0x1EE00`) + `.reloc` (`0x1F000`)
 *   VM 0x20000..0x23FFF `.ctx` `HostContext` + UTF-8 `argv` (16 KiB, `RW -> PAGE_READONLY`)
 *   VM 0x24000..0x2BFFF `.shim` private shim state (32 KiB RW, disjoint from `.ctx`/`.scratch`)
 *   VM 0x2C000..0x3BFFF `.scratch` core scratch (64 KiB RW)
 */
import { parseHexInput } from "../verify/parse-hex.ts";

/** Plan v3 §5 hard audited byte ceilings. */
export const WIN32_X64_MAX_AUDITED_THUNK_BYTES = 128;
export const WIN32_X64_MAX_TOTAL_AUDITED_SHIM_BYTES = 3072;

export const WIN32_X64_LAYOUT = {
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
export const WIN32_X64_KERNEL32_IMPORTS: readonly string[] = [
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
export const WIN32_X64_BCRYPT_IMPORTS: readonly string[] = [
  "BCryptGenRandom", // 0: 0x1C0A0
];
export const WIN32_X64_BCRYPT_IAT_RVA = 0x1c0a0;

export type Win32ShimUnwindKind = "frame-rbp" | "frame-rbp-ehandler" | "leaf";

export type Win32X64ShimChunk = {
  readonly name: string;
  readonly rva: number;
  readonly slotIndex: number; // -1 for startup/helpers, 0..2 for Phase 8 slot thunks
  readonly unwind: Win32ShimUnwindKind;
  readonly hex: string;
};

/**
 * Verbatim hand-authored Win64 x86-64 audited shim chunks.
 * Every chunk with `unwind !== "leaf"` starts with `push rbp; mov rbp, rsp` (4 B prolog)
 * so Windows x64 `RtlVirtualUnwind` unwinds cleanly across dynamic `and rsp, -16` alignment.
 */
export const WIN32_X64_SHIM_CHUNKS: readonly Win32X64ShimChunk[] = [
  // === 1. _start at 0x1000 ===
  {
    name: "_start",
    rva: 0x1000,
    slotIndex: -1,
    unwind: "frame-rbp",
    hex: `
55                             ; 1000: push rbp
48 89 e5                       ; 1001: mov rbp, rsp
48 83 e4 f0                    ; 1004: and rsp, -16
48 83 ec 30                    ; 1008: sub rsp, 0x30
4c 8d 25 ed ef ff ff           ; 100c: lea r12, [rip - 0x1013]         -> 0x0000 (runtime ImageBase)
4c 89 25 06 30 02 00           ; 1013: mov [rip + 0x23006], r12        -> 0x24020 (imageBase)
48 8d 45 08                    ; 101a: lea rax, [rbp + 8]              ; stackHigh
48 89 05 0b 30 02 00           ; 101e: mov [rip + 0x2300b], rax        -> 0x24030 (stackHigh)
49 2b 84 24 e0 00 00 00        ; 1025: sub rax, [r12 + 0xe0]           ; stackLow = stackHigh - SizeOfStackReserve
48 89 05 f4 2f 02 00           ; 102d: mov [rip + 0x22ff4], rax        -> 0x24028 (stackLow)
b9 03 80 00 00                 ; 1034: mov ecx, 0x8003                 ; SEM_FAILCRITICALERRORS|NOGPFAULTERRORBOX|NOOPENFILEERRORBOX
ff 15 f9 af 01 00              ; 1039: call [rip + 0x1aff9]            -> IAT[7] SetErrorMode (0x1C038)
b9 01 00 00 00                 ; 103f: mov ecx, 1                      ; First = 1
48 8d 15 35 02 00 00           ; 1044: lea rdx, [rip + 0x235]          -> 0x1280 (veh_handler)
ff 15 ef af 01 00              ; 104b: call [rip + 0x1afef]            -> IAT[8] AddVectoredExceptionHandler (0x1C040)
b9 f6 ff ff ff                 ; 1051: mov ecx, -10                    ; STD_INPUT_HANDLE
ff 15 b4 af 01 00              ; 1056: call [rip + 0x1afb4]            -> IAT[2] GetStdHandle (0x1C010)
48 89 05 9d 2f 02 00           ; 105c: mov [rip + 0x22f9d], rax        -> 0x24000 (hStdin)
b9 f5 ff ff ff                 ; 1063: mov ecx, -11                    ; STD_OUTPUT_HANDLE
ff 15 a2 af 01 00              ; 1068: call [rip + 0x1afa2]            -> IAT[2] GetStdHandle (0x1C010)
48 89 05 93 2f 02 00           ; 106e: mov [rip + 0x22f93], rax        -> 0x24008 (hStdout)
b9 f4 ff ff ff                 ; 1075: mov ecx, -12                    ; STD_ERROR_HANDLE
ff 15 90 af 01 00              ; 107a: call [rip + 0x1af90]            -> IAT[2] GetStdHandle (0x1C010)
48 89 05 89 2f 02 00           ; 1080: mov [rip + 0x22f89], rax        -> 0x24010 (hStderr)
4c 8d 2d 72 ef 01 00           ; 1087: lea r13, [rip + 0x1ef72]        -> 0x20000 (HostContext)
41 c7 45 00 01 00 00 00        ; 108e: mov dword [r13 + 0x00], 1       ; abi_version = 1
49 8d 85 80 00 00 00           ; 1096: lea rax, [r13 + 0x80]           ; argv_ptr = 0x20080
49 89 45 10                    ; 109d: mov [r13 + 0x10], rax
49 8d 45 78                    ; 10a1: lea rax, [r13 + 0x78]           ; envp_ptr -> NULL qword
49 89 45 20                    ; 10a5: mov [r13 + 0x20], rax
49 8d 84 24 00 c0 02 00        ; 10a9: lea rax, [r12 + 0x2c000]        ; scratch_ptr
49 89 45 28                    ; 10b1: mov [r13 + 0x28], rax
49 c7 45 30 00 00 01 00        ; 10b5: mov qword [r13 + 0x30], 0x10000 ; scratch_len
49 8d 84 24 00 80 01 00        ; 10bd: lea rax, [r12 + 0x18000]        ; rodata_ptr
49 89 45 38                    ; 10c5: mov [r13 + 0x38], rax
49 c7 45 40 00 40 00 00        ; 10c9: mov qword [r13 + 0x40], 0x4000  ; rodata_len
49 8d 84 24 f0 3f 00 00        ; 10d1: lea rax, [r12 + 0x3ff0]         ; host_table_ptr
49 89 45 50                    ; 10d9: mov [r13 + 0x50], rax
e8 1e 05 00 00                 ; 10dd: call +0x51e                     -> 0x1600 (parse_cmdline_utf8)
4c 89 e9                       ; 10e2: mov rcx, r13                    ; lpAddress = 0x20000
ba 00 40 00 00                 ; 10e5: mov edx, 0x4000                 ; dwSize = 16 KiB
41 b8 02 00 00 00              ; 10ea: mov r8d, 2                      ; PAGE_READONLY
4c 8d 0d 21 2f 02 00           ; 10f0: lea r9, [rip + 0x22f21]         -> 0x24018 (&oldProt)
ff 15 33 af 01 00              ; 10f7: call [rip + 0x1af33]            -> IAT[6] VirtualProtect (0x1C030)
4c 89 ef                       ; 10fd: mov rdi, r13                    ; portable core_main arg0 = &HostContext
31 c0                          ; 1100: xor eax, eax
31 c9                          ; 1102: xor ecx, ecx
31 d2                          ; 1104: xor edx, edx
31 f6                          ; 1106: xor esi, esi
45 31 c0                       ; 1108: xor r8d, r8d
45 31 c9                       ; 110b: xor r9d, r9d
e8 ed 2e 00 00                 ; 110e: call +0x2eed                    -> 0x4000 (core_main)
89 c1                          ; 1113: mov ecx, eax
81 e1 ff 00 00 00              ; 1115: and ecx, 0xff
ff 15 df ae 01 00              ; 111b: call [rip + 0x1aedf]            -> IAT[0] ExitProcess (0x1C000)
0f 0b                          ; 1121: ud2
`,
  },

  // === 2. parse_cmdline_utf8 at 0x1600 ===
  // Converts GetCommandLineW() into UTF-8 at [r13 + 0x880], tokenizes into argv[0..254] at [r13 + 0x80]
  // using exact Win32 CRT backslash-run + quote rules (matching CommandLineToArgvW / append_quoted_arg),
  // and stores argc at [r13 + 8]. Expects r13 = 0x20000 (HostContext).
  {
    name: "parse_cmdline_utf8",
    rva: 0x1600,
    slotIndex: -1,
    unwind: "frame-rbp",
    hex: `
55                             ; 1600: push rbp
48 89 e5                       ; 1601: mov rbp, rsp
48 83 e4 f0                    ; 1604: and rsp, -16
48 83 ec 40                    ; 1608: sub rsp, 0x40
ff 15 36 aa 01 00              ; 160c: call [rip + 0x1aa36]            -> IAT[9] GetCommandLineW (0x1C048)
48 85 c0                       ; 1612: test rax, rax
74 7c                          ; 1615: jz +0x7c                        -> 0x1693 (.zero_argc)
b9 e9 fd 00 00                 ; 1617: mov ecx, 65001                  ; CP_UTF8
31 d2                          ; 161c: xor edx, edx                    ; dwFlags = 0
49 89 c0                       ; 161e: mov r8, rax                     ; lpWideCharStr
41 b9 ff ff ff ff              ; 1621: mov r9d, -1                     ; cchWideChar = -1
49 8d 85 80 08 00 00           ; 1627: lea rax, [r13 + 0x880]          ; dst UTF-8 pool
48 89 44 24 20                 ; 162e: mov [rsp + 0x20], rax           ; lpMultiByteStr
48 c7 44 24 28 00 37 00 00     ; 1633: mov qword [rsp + 0x28], 0x3700  ; cbMultiByte
31 c0                          ; 163c: xor eax, eax
48 89 44 24 30                 ; 163e: mov [rsp + 0x30], rax           ; lpDefaultChar = NULL
48 89 44 24 38                 ; 1643: mov [rsp + 0x38], rax           ; lpUsedDefaultChar = NULL
ff 15 02 aa 01 00              ; 1648: call [rip + 0x1aa02]            -> IAT[10] WideCharToMultiByte (0x1C050)
85 c0                          ; 164e: test eax, eax
7e 41                          ; 1650: jle +0x41                       -> 0x1693 (.zero_argc)
4d 8d 85 80 08 00 00           ; 1652: lea r8, [r13 + 0x880]           ; src
4d 89 c1                       ; 1659: mov r9, r8                      ; dst
45 31 d2                       ; 165c: xor r10d, r10d                  ; argc = 0
4d 8d 9d 80 00 00 00           ; 165f: lea r11, [r13 + 0x80]           ; &argv[0]
; .skip_ws (0x1666):
41 0f b6 00                    ; 1666: movzx eax, byte [r8]
3c 20                          ; 166a: cmp al, 0x20 (' ')
74 04                          ; 166c: je +4                           -> 0x1672
3c 09                          ; 166e: cmp al, 0x09 ('\\t')
75 05                          ; 1670: jne +5                          -> 0x1677
49 ff c0                       ; 1672: inc r8
eb ef                          ; 1675: jmp -17                         -> 0x1666 (.skip_ws)
; .check_end (0x1677):
84 c0                          ; 1677: test al, al
74 1c                          ; 1679: jz +28                          -> 0x1697 (.store_argc)
41 81 fa ff 00 00 00           ; 167b: cmp r10d, 255
73 13                          ; 1682: jae +19                         -> 0x1697 (.store_argc)
4f 89 0c d3                    ; 1684: mov [r11 + r10*8], r9           ; argv[argc] = dst
49 ff c2                       ; 1688: inc r10
31 d2                          ; 168b: xor edx, edx                    ; in_quote = 0
eb 12                          ; 168d: jmp +18                         -> 0x16a1 (.char_loop)
90 90 90 90                    ; 168f: nop pad
; .zero_argc (0x1693):
45 31 d2                       ; 1693: xor r10d, r10d
90                             ; 1696: nop
; .store_argc (0x1697):
4d 89 55 08                    ; 1697: mov [r13 + 8], r10              ; ctx.argc = argc
48 89 ec                       ; 169b: mov rsp, rbp
5d                             ; 169e: pop rbp
c3                             ; 169f: ret
90                             ; 16a0: nop
; .char_loop (0x16a1):
41 0f b6 00                    ; 16a1: movzx eax, byte [r8]
84 c0                          ; 16a5: test al, al
74 66                          ; 16a7: jz +102                         -> 0x170f (.end_arg)
85 d2                          ; 16a9: test edx, edx
75 08                          ; 16ab: jnz +8                          -> 0x16b5 (.check_quote)
3c 20                          ; 16ad: cmp al, 0x20 (' ')
74 5b                          ; 16af: je +91                          -> 0x170c (.end_arg_adv)
3c 09                          ; 16b1: cmp al, 0x09 ('\\t')
74 57                          ; 16b3: je +87                          -> 0x170c (.end_arg_adv)
; .check_quote (0x16b5):
3c 22                          ; 16b5: cmp al, 0x22 ('"')
75 08                          ; 16b7: jne +8                          -> 0x16c1 (.check_bs)
; .toggle_quote (0x16b9):
83 f2 01                       ; 16b9: xor edx, 1
49 ff c0                       ; 16bc: inc r8
eb e0                          ; 16bf: jmp -32                         -> 0x16a1 (.char_loop)
; .check_bs (0x16c1): exact Win32 CRT backslash-run rule
3c 5c                          ; 16c1: cmp al, 0x5c ('\\\\')
75 3c                          ; 16c3: jne +60                         -> 0x1701 (.emit_char)
31 c9                          ; 16c5: xor ecx, ecx                    ; bs_count = 0
; .count_bs (0x16c7):
41 80 38 5c                    ; 16c7: cmp byte [r8], 0x5c ('\\\\')
75 07                          ; 16cb: jne +7                          -> 0x16d4 (.after_bs)
ff c1                          ; 16cd: inc ecx
49 ff c0                       ; 16cf: inc r8
eb f3                          ; 16d2: jmp -13                         -> 0x16c7 (.count_bs)
; .after_bs (0x16d4):
41 80 38 22                    ; 16d4: cmp byte [r8], 0x22 ('"')
74 0e                          ; 16d8: je +14                          -> 0x16e8 (.bs_before_quote)
; .emit_all_bs (0x16da):
41 c6 01 5c                    ; 16da: mov byte [r9], 0x5c ('\\\\')
49 ff c1                       ; 16de: inc r9
ff c9                          ; 16e1: dec ecx
75 f5                          ; 16e3: jnz -11                         -> 0x16da (.emit_all_bs)
eb ba                          ; 16e5: jmp -70                         -> 0x16a1 (.char_loop)
90                             ; 16e7: nop
; .bs_before_quote (0x16e8):
89 c8                          ; 16e8: mov eax, ecx                    ; save bs_count
d1 e9                          ; 16ea: shr ecx, 1                      ; emit bs_count / 2 backslashes
85 c9                          ; 16ec: test ecx, ecx
74 0b                          ; 16ee: jz +11                          -> 0x16fb (.bs_quote_parity)
; .emit_half_bs (0x16f0):
41 c6 01 5c                    ; 16f0: mov byte [r9], 0x5c ('\\\\')
49 ff c1                       ; 16f4: inc r9
ff c9                          ; 16f7: dec ecx
75 f5                          ; 16f9: jnz -11                         -> 0x16f0 (.emit_half_bs)
; .bs_quote_parity (0x16fb):
a8 01                          ; 16fb: test al, 1                      ; odd bs -> literal '"', even -> toggle quote
74 ba                          ; 16fd: jz -70                          -> 0x16b9 (.toggle_quote)
b0 22                          ; 16ff: mov al, 0x22 ('"')
; .emit_char (0x1701):
41 88 01                       ; 1701: mov [r9], al
49 ff c1                       ; 1704: inc r9
49 ff c0                       ; 1707: inc r8
eb 95                          ; 170a: jmp -107                        -> 0x16a1 (.char_loop)
; .end_arg_adv (0x170c):
49 ff c0                       ; 170c: inc r8
; .end_arg (0x170f):
41 c6 01 00                    ; 170f: mov byte [r9], 0
49 ff c1                       ; 1713: inc r9
e9 4b ff ff ff                 ; 1716: jmp -181                        -> 0x1666 (.skip_ws)
`,
  },

  // === 3. veh_handler at 0x1280 ===
  // Selective first-chance VEH (Plan v3 §3.2 S4):
  // - Yields EXCEPTION_CONTINUE_SEARCH (0) for BREAKPOINT/SINGLE_STEP when a debugger is attached.
  // - Terminates via TerminateProcess(-1, code) ONLY if faulting Rip lies in `.text`
  //   ([imageBase + 0x1000, imageBase + 0x18000)) OR code is a fatal hardware exception
  //   (ACCESS_VIOLATION, STACK_OVERFLOW, ILLEGAL_INSTRUCTION, PRIV_INSTRUCTION,
  //   INT_DIVIDE_BY_ZERO, or BREAKPOINT without debugger).
  // - Yields EXCEPTION_CONTINUE_SEARCH (0) for harmless internal DLL exceptions.
  {
    name: "veh_handler",
    rva: 0x1280,
    slotIndex: -1,
    unwind: "frame-rbp",
    hex: `
55                             ; 1280: push rbp
48 89 e5                       ; 1281: mov rbp, rsp
48 83 e4 f0                    ; 1284: and rsp, -16
48 83 ec 30                    ; 1288: sub rsp, 0x30
48 8b 11                       ; 128c: mov rdx, [rcx]                  ; ExceptionRecord
4c 8b 41 08                    ; 128f: mov r8, [rcx + 8]               ; ContextRecord
8b 02                          ; 1293: mov eax, [rdx]                  ; ExceptionCode
4d 8b 88 f8 00 00 00           ; 1295: mov r9, [r8 + 0xf8]             ; ContextRecord->Rip
89 45 f8                       ; 129c: mov [rbp - 8], eax
4c 89 4d f0                    ; 129f: mov [rbp - 16], r9
3d 03 00 00 80                 ; 12a3: cmp eax, 0x80000003             ; STATUS_BREAKPOINT
74 07                          ; 12a8: je +7                           -> 0x12b1
3d 04 00 00 80                 ; 12aa: cmp eax, 0x80000004             ; STATUS_SINGLE_STEP
75 18                          ; 12af: jne +24                         -> 0x12c9 (.check_range)
ff 15 a1 ad 01 00              ; 12b1: call [rip + 0x1ada1]            -> IAT[11] IsDebuggerPresent (0x1C058)
85 c0                          ; 12b7: test eax, eax
75 48                          ; 12b9: jnz +72                         -> 0x1303 (.continue_search)
8b 45 f8                       ; 12bb: mov eax, [rbp - 8]
3d 03 00 00 80                 ; 12be: cmp eax, 0x80000003
74 45                          ; 12c3: je +69                          -> 0x130a (.fatal)
4c 8b 4d f0                    ; 12c5: mov r9, [rbp - 16]
; .check_range (0x12c9):
4c 2b 0d 50 2d 02 00           ; 12c9: sub r9, [rip + 0x22d50]         -> 0x24020 (imageBase)
49 81 e9 00 10 00 00           ; 12d0: sub r9, 0x1000
49 81 f9 00 70 01 00           ; 12d7: cmp r9, 0x17000
72 2a                          ; 12de: jb +42                          -> 0x130a (.fatal)
3d 05 00 00 c0                 ; 12e0: cmp eax, 0xc0000005             ; ACCESS_VIOLATION
74 23                          ; 12e5: je +35                          -> 0x130a (.fatal)
3d fd 00 00 c0                 ; 12e7: cmp eax, 0xc00000fd             ; STACK_OVERFLOW
74 1c                          ; 12ec: je +28                          -> 0x130a (.fatal)
3d 1d 00 00 c0                 ; 12ee: cmp eax, 0xc000001d             ; ILLEGAL_INSTRUCTION
74 15                          ; 12f3: je +21                          -> 0x130a (.fatal)
3d 96 00 00 c0                 ; 12f5: cmp eax, 0xc0000096             ; PRIV_INSTRUCTION
74 0e                          ; 12fa: je +14                          -> 0x130a (.fatal)
3d 94 00 00 c0                 ; 12fc: cmp eax, 0xc0000094             ; INT_DIVIDE_BY_ZERO
74 07                          ; 1301: je +7                           -> 0x130a (.fatal)
; .continue_search (0x1303):
31 c0                          ; 1303: xor eax, eax                    ; EXCEPTION_CONTINUE_SEARCH
48 89 ec                       ; 1305: mov rsp, rbp
5d                             ; 1308: pop rbp
c3                             ; 1309: ret
; .fatal (0x130a):
48 c7 c1 ff ff ff ff           ; 130a: mov rcx, -1
89 c2                          ; 1311: mov edx, eax
ff 15 ef ac 01 00              ; 1313: call [rip + 0x1acef]            -> IAT[1] TerminateProcess (0x1C008)
0f 0b                          ; 1319: ud2
`,
  },

  // === 4. thunk_unwind_handler at 0x1320 ===
  // SEH language-specific handler attached via UNW_FLAG_EHANDLER to every host thunk frame
  // so OS exceptions never unwind past a thunk boundary through core (Plan v3 §3.2 AR4).
  {
    name: "thunk_unwind_handler",
    rva: 0x1320,
    slotIndex: -1,
    unwind: "frame-rbp",
    hex: `
55                             ; 1320: push rbp
48 89 e5                       ; 1321: mov rbp, rsp
48 83 e4 f0                    ; 1324: and rsp, -16
48 83 ec 30                    ; 1328: sub rsp, 0x30
8b 01                          ; 132c: mov eax, [rcx]                  ; ExceptionRecord->ExceptionCode
89 45 f8                       ; 132e: mov [rbp - 8], eax
3d 03 00 00 80                 ; 1331: cmp eax, 0x80000003
74 07                          ; 1336: je +7                           -> 0x133f
3d 04 00 00 80                 ; 1338: cmp eax, 0x80000004
75 14                          ; 133d: jne +20                         -> 0x1353 (.term)
ff 15 13 ad 01 00              ; 133f: call [rip + 0x1ad13]            -> IAT[11] IsDebuggerPresent (0x1C058)
85 c0                          ; 1345: test eax, eax
74 0a                          ; 1347: jz +10                          -> 0x1353 (.term)
b8 01 00 00 00                 ; 1349: mov eax, 1                      ; ExceptionContinueSearch
48 89 ec                       ; 134e: mov rsp, rbp
5d                             ; 1351: pop rbp
c3                             ; 1352: ret
; .term (0x1353):
48 c7 c1 ff ff ff ff           ; 1353: mov rcx, -1
8b 55 f8                       ; 135a: mov edx, [rbp - 8]
ff 15 a5 ac 01 00              ; 135d: call [rip + 0x1aca5]            -> IAT[1] TerminateProcess (0x1C008)
0f 0b                          ; 1363: ud2
`,
  },

  // === 5. check_out_buf at 0x1740 (118 B) ===
  // Runtime output-buffer range check (Plan v3 §5 S1):
  // Inputs: rsi = buf, rdx = len. Output: rax = 0 if [buf, buf+len) lies in core `.scratch`,
  // core stack [stackLow, stackHigh], or an active `host_mem_alloc` entry in `allocTable`
  // (0x25100, 128 entries) without 64-bit wraparound; else -14 (-EFAULT).
  {
    name: "check_out_buf",
    rva: 0x1740,
    slotIndex: -1,
    unwind: "leaf",
    hex: `
48 85 d2                       ; 1740: test rdx, rdx
74 69                          ; 1743: jz +105                         -> 0x17ae (.ok)
4c 8d 04 16                    ; 1745: lea r8, [rsi + rdx]             ; end
49 39 f0                       ; 1749: cmp r8, rsi
72 64                          ; 174c: jb +100                         -> 0x17b2 (.fault)
; Check .scratch [imageBase + 0x2C000, imageBase + 0x3C000]
4c 8d 0d ab a8 02 00           ; 174e: lea r9, [rip + 0x2a8ab]         -> 0x2C000 (scratch start)
4d 8d 91 00 00 01 00           ; 1755: lea r10, [r9 + 0x10000]         -> 0x3C000 (scratch end)
4c 39 ce                       ; 175c: cmp rsi, r9
72 05                          ; 175f: jb +5                           -> 0x1766 (.try_stack)
4d 39 d0                       ; 1761: cmp r8, r10
76 48                          ; 1764: jbe +72                         -> 0x17ae (.ok)
; .try_stack (0x1766): check [stackLow, stackHigh] from 0x24028 / 0x24030
4c 8b 0d bb 28 02 00           ; 1766: mov r9, [rip + 0x228bb]         -> 0x24028 (stackLow)
4c 8b 15 bc 28 02 00           ; 176d: mov r10, [rip + 0x228bc]        -> 0x24030 (stackHigh)
4c 39 ce                       ; 1774: cmp rsi, r9
72 05                          ; 1777: jb +5                           -> 0x177e (.try_alloc)
4d 39 d0                       ; 1779: cmp r8, r10
76 30                          ; 177c: jbe +48                         -> 0x17ae (.ok)
; .try_alloc (0x177e): scan allocTable at 0x25100 (128 * 16 B = 2048 B)
4c 8d 0d 7b 39 02 00           ; 177e: lea r9, [rip + 0x2397b]         -> 0x25100 (allocTable)
31 c9                          ; 1785: xor ecx, ecx
; .aloop (0x1787):
4d 8b 14 09                    ; 1787: mov r10, [r9 + rcx]             ; entry.ptr
4d 85 d2                       ; 178b: test r10, r10
74 11                          ; 178e: jz +17                          -> 0x17a1 (.anext)
4c 39 d6                       ; 1790: cmp rsi, r10
72 0c                          ; 1793: jb +12                          -> 0x17a1 (.anext)
4d 03 54 09 08                 ; 1795: add r10, [r9 + rcx + 8]         ; entry.ptr + entry.len
4d 39 d0                       ; 179a: cmp r8, r10
76 0f                          ; 179d: jbe +15                         -> 0x17ae (.ok)
90 90                          ; 179f: nop pad
; .anext (0x17a1):
83 c1 10                       ; 17a1: add ecx, 16
81 f9 00 08 00 00              ; 17a4: cmp ecx, 2048
72 db                          ; 17aa: jb -37                          -> 0x1787 (.aloop)
eb 04                          ; 17ac: jmp +4                          -> 0x17b2 (.fault)
; .ok (0x17ae):
31 c0                          ; 17ae: xor eax, eax
c3                             ; 17b0: ret
90                             ; 17b1: nop
; .fault (0x17b2):
48 c7 c0 f2 ff ff ff           ; 17b2: mov rax, -14                    ; -EFAULT
c3                             ; 17b9: ret
`,
  },

  // === 6. xlate_win32_err at 0x13C0 ===
  // Maps Win32 GetLastError() in eax -> canonical -HOST_ERRNO in rax.
  {
    name: "xlate_win32_err",
    rva: 0x13c0,
    slotIndex: -1,
    unwind: "leaf",
    hex: `
83 f8 06                       ; 13c0: cmp eax, 6                      ; ERROR_INVALID_HANDLE
75 08                          ; 13c3: jne +8                          -> 0x13cd
48 c7 c0 f7 ff ff ff           ; 13c5: mov rax, -9                     ; -EBADF
c3                             ; 13cc: ret
83 f8 05                       ; 13cd: cmp eax, 5                      ; ERROR_ACCESS_DENIED
75 08                          ; 13d0: jne +8                          -> 0x13da
48 c7 c0 f3 ff ff ff           ; 13d2: mov rax, -13                    ; -EACCES
c3                             ; 13d9: ret
83 f8 08                       ; 13da: cmp eax, 8                      ; ERROR_NOT_ENOUGH_MEMORY
74 05                          ; 13dd: je +5                           -> 0x13e4
83 f8 0e                       ; 13df: cmp eax, 14                     ; ERROR_OUTOFMEMORY
75 08                          ; 13e2: jne +8                          -> 0x13ec
48 c7 c0 f4 ff ff ff           ; 13e4: mov rax, -12                    ; -ENOMEM
c3                             ; 13eb: ret
83 f8 6d                       ; 13ec: cmp eax, 109                    ; ERROR_BROKEN_PIPE
74 07                          ; 13ef: je +7                           -> 0x13f8
3d e8 00 00 00                 ; 13f1: cmp eax, 232                    ; ERROR_NO_DATA
75 08                          ; 13f6: jne +8                          -> 0x1400? Wait -> move slot_0_exit to 0x1420!
48 c7 c0 e0 ff ff ff           ; 13f8: mov rax, -32                    ; -EPIPE
c3                             ; 13ff: ret
83 f8 57                       ; 1400: cmp eax, 87                     ; ERROR_INVALID_PARAMETER
75 08                          ; 1403: jne +8                          -> 0x140d
48 c7 c0 ea ff ff ff           ; 1405: mov rax, -22                    ; -EINVAL
c3                             ; 140c: ret
48 c7 c0 fb ff ff ff           ; 140d: mov rax, -5                     ; -EIO
c3                             ; 1414: ret
`,
  },

  // === 7. slot_0_exit at 0x1420 (28 B <= 128 B) ===
  {
    name: "slot_0_exit",
    rva: 0x1420,
    slotIndex: 0,
    unwind: "frame-rbp-ehandler",
    hex: `
55                             ; 1420: push rbp
48 89 e5                       ; 1421: mov rbp, rsp
48 83 e4 f0                    ; 1424: and rsp, -16
48 83 ec 20                    ; 1428: sub rsp, 0x20
89 f9                          ; 142c: mov ecx, edi
81 e1 ff 00 00 00              ; 142e: and ecx, 0xff
ff 15 c6 ab 01 00              ; 1434: call [rip + 0x1abc6]            -> IAT[0] ExitProcess (0x1C000)
0f 0b                          ; 143a: ud2
`,
  },

  // === 8. slot_1_read at 0x1480 (120 B <= 128 B) ===
  // host_read(rdi=handle, rsi=buf, rdx=len) -> rax=bytes_read or -HOST_ERRNO
  {
    name: "slot_1_read",
    rva: 0x1480,
    slotIndex: 1,
    unwind: "frame-rbp-ehandler",
    hex: `
55                             ; 1480: push rbp
48 89 e5                       ; 1481: mov rbp, rsp
48 83 e4 f0                    ; 1484: and rsp, -16
48 83 ec 40                    ; 1488: sub rsp, 0x40
48 85 ff                       ; 148c: test rdi, rdi                   ; handle == STDIN (0)?
75 5e                          ; 148f: jnz +94                         -> 0x14ef (.ebadf)
e8 aa 02 00 00                 ; 1491: call +0x2aa                     -> 0x1740 (check_out_buf)
48 85 c0                       ; 1496: test rax, rax
75 57                          ; 1499: jnz +87                         -> 0x14f2 (.ret)
48 85 d2                       ; 149b: test rdx, rdx                   ; len == 0 -> return 0 (rax is 0)
74 52                          ; 149e: jz +82                          -> 0x14f2 (.ret)
41 b8 ff ff ff 7f              ; 14a0: mov r8d, 0x7fffffff
4c 39 c2                       ; 14a6: cmp rdx, r8
4c 0f 42 c2                    ; 14a9: cmovb r8, rdx                   ; r8d = min(len, 0x7fffffff)
48 8b 0d 4c 2b 02 00           ; 14ad: mov rcx, [rip + 0x22b4c]        -> 0x24000 (hStdin)
48 8d 41 01                    ; 14b4: lea rax, [rcx + 1]
48 83 f8 01                    ; 14b8: cmp rax, 1                      ; hStdin == 0 or -1?
76 31                          ; 14bc: jbe +49                         -> 0x14ef (.ebadf)
48 89 f2                       ; 14be: mov rdx, rsi                    ; lpBuffer
4c 8d 4d f8                    ; 14c1: lea r9, [rbp - 8]               ; lpNumberOfBytesRead
48 83 64 24 20 00              ; 14c5: and qword [rsp + 0x20], 0       ; lpOverlapped = NULL
ff 15 47 ab 01 00              ; 14cb: call [rip + 0x1ab47]            -> IAT[3] ReadFile (0x1C018)
85 c0                          ; 14d1: test eax, eax
74 05                          ; 14d3: jz +5                           -> 0x14da (.err)
8b 45 f8                       ; 14d5: mov eax, [rbp - 8]
eb 18                          ; 14d8: jmp +24                         -> 0x14f2 (.ret)
; .err (0x14da):
ff 15 48 ab 01 00              ; 14da: call [rip + 0x1ab48]            -> IAT[5] GetLastError (0x1C028)
83 e8 6d                       ; 14e0: sub eax, 109                    ; ERROR_BROKEN_PIPE -> 0 (EOF)
74 0d                          ; 14e3: jz +13                          -> 0x14f2 (.ret)
83 c0 6d                       ; 14e5: add eax, 109
e8 d3 fe ff ff                 ; 14e8: call -0x12d                     -> 0x13c0 (xlate_win32_err)
eb 03                          ; 14ed: jmp +3                          -> 0x14f2 (.ret)
; .ebadf (0x14ef):
6a f7                          ; 14ef: push -9
58                             ; 14f1: pop rax                         ; -EBADF
; .ret (0x14f2):
48 89 ec                       ; 14f2: mov rsp, rbp
5d                             ; 14f5: pop rbp
c3                             ; 14f6: ret
`,
  },

  // === 9. slot_2_write at 0x1520 (125 B <= 128 B) ===
  // host_write(rdi=handle, rsi=buf, rdx=len) -> rax=bytes_written or -HOST_ERRNO
  {
    name: "slot_2_write",
    rva: 0x1520,
    slotIndex: 2,
    unwind: "frame-rbp-ehandler",
    hex: `
55                             ; 1520: push rbp
48 89 e5                       ; 1521: mov rbp, rsp
48 83 e4 f0                    ; 1524: and rsp, -16
48 83 ec 40                    ; 1528: sub rsp, 0x40
48 ff cf                       ; 152c: dec rdi                         ; STDOUT(1)->0, STDERR(2)->1
48 83 ff 01                    ; 152f: cmp rdi, 1
77 5b                          ; 1533: ja +91                          -> 0x1590 (.ebadf)
31 c0                          ; 1535: xor eax, eax
48 85 d2                       ; 1537: test rdx, rdx                   ; len == 0 -> return 0
74 5c                          ; 153a: jz +92                          -> 0x1598 (.ret)
4c 8d 04 16                    ; 153c: lea r8, [rsi + rdx]
49 39 f0                       ; 1540: cmp r8, rsi
72 50                          ; 1543: jb +80                          -> 0x1595 (.efault)
41 b8 ff ff ff 7f              ; 1545: mov r8d, 0x7fffffff
4c 39 c2                       ; 154b: cmp rdx, r8
4c 0f 42 c2                    ; 154e: cmovb r8, rdx
48 8d 05 af 2a 02 00           ; 1552: lea rax, [rip + 0x22aaf]        -> 0x24008 (&hStdout)
48 8b 0c f8                    ; 1559: mov rcx, [rax + rdi*8]          ; hStdout or hStderr
48 8d 41 01                    ; 155d: lea rax, [rcx + 1]
48 83 f8 01                    ; 1561: cmp rax, 1
76 29                          ; 1565: jbe +41                         -> 0x1590 (.ebadf)
48 89 f2                       ; 1567: mov rdx, rsi
4c 8d 4d f8                    ; 156a: lea r9, [rbp - 8]
48 83 64 24 20 00              ; 156e: and qword [rsp + 0x20], 0
ff 15 a6 aa 01 00              ; 1574: call [rip + 0x1aaa6]            -> IAT[4] WriteFile (0x1C020)
85 c0                          ; 157a: test eax, eax
74 05                          ; 157c: jz +5                           -> 0x1583 (.err)
8b 45 f8                       ; 157e: mov eax, [rbp - 8]
eb 15                          ; 1581: jmp +21                         -> 0x1598 (.ret)
; .err (0x1583):
ff 15 9f aa 01 00              ; 1583: call [rip + 0x1aa9f]            -> IAT[5] GetLastError (0x1C028)
e8 32 fe ff ff                 ; 1589: call -0x1ce                     -> 0x13c0 (xlate_win32_err)
eb 08                          ; 158e: jmp +8                          -> 0x1598 (.ret)
; .ebadf (0x1590):
6a f7                          ; 1590: push -9
58                             ; 1592: pop rax                         ; -EBADF
eb 03                          ; 1593: jmp +3                          -> 0x1598 (.ret)
; .efault (0x1595):
6a f2                          ; 1595: push -14
58                             ; 1597: pop rax                         ; -EFAULT
; .ret (0x1598):
48 89 ec                       ; 1598: mov rsp, rbp
5d                             ; 159b: pop rbp
c3                             ; 159c: ret
`,
  },

  // === 10. alloc_slot_find at 0x17E0 (66 B, leaf) ===
  // Input: rdi = requested len (1..64 MiB). Page-aligns rdi upward, checks
  // allocTotalBytes (0x24048) + rdi <= 64 MiB, scans allocTable (0x25100, 128 * 16 B) for a free slot.
  // Output: rax = byte offset or -12 (-ENOMEM), rdi = page-aligned size.
  {
    name: "alloc_slot_find",
    rva: 0x17e0,
    slotIndex: -1,
    unwind: "leaf",
    hex: `
48 81 c7 ff 0f 00 00           ; 17e0: add rdi, 0xfff
48 81 e7 00 f0 ff ff           ; 17e7: and rdi, -0x1000                ; page-aligned
48 8b 05 53 28 02 00           ; 17ee: mov rax, [rip + 0x22853]        -> 0x24048 (allocTotalBytes)
48 01 f8                       ; 17f5: add rax, rdi
48 3d 00 00 00 04              ; 17f8: cmp rax, 0x4000000              ; 64 MiB cap
77 1a                          ; 17fe: ja +26                          -> 0x181a (.enomem)
4c 8d 0d f9 38 02 00           ; 1800: lea r9, [rip + 0x238f9]         -> 0x25100 (allocTable)
31 c0                          ; 1807: xor eax, eax
; .scan (0x1809):
49 83 3c 01 00                 ; 1809: cmp qword [r9 + rax], 0
74 11                          ; 180e: je +17                          -> 0x1821 (.ret)
83 c0 10                       ; 1810: add eax, 16
3d 00 08 00 00                 ; 1813: cmp eax, 2048
72 ef                          ; 1818: jb -17                          -> 0x1809 (.scan)
; .enomem (0x181a):
48 c7 c0 f4 ff ff ff           ; 181a: mov rax, -12                    ; -ENOMEM
; .ret (0x1821):
c3                             ; 1821: ret
`,
  },

  // === 11. slot_3_close at 0x1830 (122 B <= 128 B) ===
  // host_close(rdi=handle) -> 0 or -HOST_ERRNO
  {
    name: "slot_3_close",
    rva: 0x1830,
    slotIndex: 3,
    unwind: "frame-rbp-ehandler",
    hex: `
55                             ; 1830: push rbp
48 89 e5                       ; 1831: mov rbp, rsp
48 83 e4 f0                    ; 1834: and rsp, -16
48 83 ec 20                    ; 1838: sub rsp, 0x20
0f b7 cf                       ; 183c: movzx ecx, di                   ; idx = h & 0xffff
83 f9 03                       ; 183f: cmp ecx, 3
72 60                          ; 1842: jb +96                          -> 0x18a4 (.ebadf)
81 f9 00 04 00 00              ; 1844: cmp ecx, 1024
73 58                          ; 184a: jae +88                         -> 0x18a4 (.ebadf)
c1 e1 04                       ; 184c: shl ecx, 4                      ; idx * 16
4c 8d 05 aa 47 02 00           ; 184f: lea r8, [rip + 0x247aa]         -> 0x26000 (handleTable)
41 80 7c 08 0a 00              ; 1856: cmp byte [r8 + rcx + 10], 0     ; active?
74 46                          ; 185c: je +70                          -> 0x18a4 (.ebadf)
89 f8                          ; 185e: mov eax, edi
c1 e8 10                       ; 1860: shr eax, 16                     ; gen
66 41 39 44 08 08              ; 1863: cmp word [r8 + rcx + 8], ax
75 39                          ; 1869: jne +57                         -> 0x18a4 (.ebadf)
4d 8b 0c 08                    ; 186b: mov r9, [r8 + rcx]              ; HANDLE
41 c6 44 08 0a 00              ; 186f: mov byte [r8 + rcx + 10], 0     ; active = 0
ff c0                          ; 1875: inc eax
66 85 c0                       ; 1877: test ax, ax
75 02                          ; 187a: jnz +2
ff c0                          ; 187c: inc eax                         ; skip gen 0
66 41 89 44 08 08              ; 187e: mov word [r8 + rcx + 8], ax
4c 89 c9                       ; 1884: mov rcx, r9                     ; hObject
ff 15 d3 a7 01 00              ; 1887: call [rip + 0x1a7d3]            -> IAT[12] CloseHandle (0x1C060)
85 c0                          ; 188d: test eax, eax
74 04                          ; 188f: jz +4                           -> 0x1895 (.err)
31 c0                          ; 1891: xor eax, eax
eb 14                          ; 1893: jmp +20                         -> 0x18a9 (.ret)
; .err (0x1895):
ff 15 8d a7 01 00              ; 1895: call [rip + 0x1a78d]            -> IAT[5] GetLastError (0x1C028)
e8 20 fb ff ff                 ; 189b: call -0x4e0                     -> 0x13c0 (xlate_win32_err)
eb 07                          ; 18a0: jmp +7                          -> 0x18a9 (.ret)
90 90                          ; 18a2: nop pad
; .ebadf (0x18a4):
6a f7                          ; 18a4: push -9
58                             ; 18a6: pop rax                         ; -EBADF
90 90                          ; 18a7: nop pad
; .ret (0x18a9):
48 89 ec                       ; 18a9: mov rsp, rbp
5d                             ; 18ac: pop rbp
c3                             ; 18ad: ret
`,
  },

  // === 12. slot_4_mem_alloc at 0x18C0 (118 B <= 128 B) ===
  // host_mem_alloc(rdi=len) -> ptr or -HOST_ERRNO (4 KiB page-aligned RW, 64 MiB cap)
  {
    name: "slot_4_mem_alloc",
    rva: 0x18c0,
    slotIndex: 4,
    unwind: "frame-rbp-ehandler",
    hex: `
55                             ; 18c0: push rbp
48 89 e5                       ; 18c1: mov rbp, rsp
48 83 e4 f0                    ; 18c4: and rsp, -16
48 83 ec 30                    ; 18c8: sub rsp, 0x30
48 85 ff                       ; 18cc: test rdi, rdi
74 58                          ; 18cf: jz +88                          -> 0x1929 (.einval)
48 81 ff 00 00 00 04           ; 18d1: cmp rdi, 0x4000000              ; 64 MiB cap
77 54                          ; 18d8: ja +84                          -> 0x192e (.enomem)
e8 01 ff ff ff                 ; 18da: call -0xff                      -> 0x17e0 (alloc_slot_find; aligns rdi)
48 85 c0                       ; 18df: test rax, rax
78 4d                          ; 18e2: js +77                          -> 0x1931 (.ret)
48 89 7d f8                    ; 18e4: mov [rbp - 8], rdi              ; aligned
48 89 45 f0                    ; 18e8: mov [rbp - 16], rax             ; slot offset
31 c9                          ; 18ec: xor ecx, ecx                    ; lpAddress = NULL
48 89 fa                       ; 18ee: mov rdx, rdi                    ; dwSize
41 b8 00 30 00 00              ; 18f1: mov r8d, 0x3000                 ; MEM_COMMIT|MEM_RESERVE
41 b9 04 00 00 00              ; 18f7: mov r9d, 4                      ; PAGE_READWRITE
ff 15 65 a7 01 00              ; 18fd: call [rip + 0x1a765]            -> IAT[13] VirtualAlloc (0x1C068)
48 85 c0                       ; 1903: test rax, rax
74 26                          ; 1906: jz +38                          -> 0x192e (.enomem)
48 8b 55 f8                    ; 1908: mov rdx, [rbp - 8]              ; aligned
48 8b 4d f0                    ; 190c: mov rcx, [rbp - 16]             ; slot offset
4c 8d 0d e9 37 02 00           ; 1910: lea r9, [rip + 0x237e9]         -> 0x25100 (allocTable)
49 89 04 09                    ; 1917: mov [r9 + rcx], rax             ; entry.ptr
49 89 54 09 08                 ; 191b: mov [r9 + rcx + 8], rdx         ; entry.len
48 01 15 21 27 02 00           ; 1920: add [rip + 0x22721], rdx        -> 0x24048 (allocTotalBytes)
eb 08                          ; 1927: jmp +8                          -> 0x1931 (.ret)
; .einval (0x1929):
6a ea                          ; 1929: push -22
58                             ; 192b: pop rax                         ; -EINVAL
eb 03                          ; 192c: jmp +3                          -> 0x1931 (.ret)
; .enomem (0x192e):
6a f4                          ; 192e: push -12
58                             ; 1930: pop rax                         ; -ENOMEM
; .ret (0x1931):
48 89 ec                       ; 1931: mov rsp, rbp
5d                             ; 1934: pop rbp
c3                             ; 1935: ret
`,
  },

  // === 13. slot_5_mem_free at 0x1950 (120 B <= 128 B) ===
  // host_mem_free(rdi=ptr, rsi=len) -> 0 or -EINVAL (-22)
  {
    name: "slot_5_mem_free",
    rva: 0x1950,
    slotIndex: 5,
    unwind: "frame-rbp-ehandler",
    hex: `
55                             ; 1950: push rbp
48 89 e5                       ; 1951: mov rbp, rsp
48 83 e4 f0                    ; 1954: and rsp, -16
48 83 ec 20                    ; 1958: sub rsp, 0x20
48 85 ff                       ; 195c: test rdi, rdi
74 5f                          ; 195f: jz +95                          -> 0x19c0 (.einval)
48 85 f6                       ; 1961: test rsi, rsi
74 5a                          ; 1964: jz +90                          -> 0x19c0 (.einval)
48 81 c6 ff 0f 00 00           ; 1966: add rsi, 0xfff
48 81 e6 00 f0 ff ff           ; 196d: and rsi, -0x1000                ; aligned
4c 8d 0d 85 37 02 00           ; 1974: lea r9, [rip + 0x23785]         -> 0x25100 (allocTable)
31 c9                          ; 197b: xor ecx, ecx
; .scan (0x197d):
49 39 3c 09                    ; 197d: cmp [r9 + rcx], rdi
75 07                          ; 1981: jne +7                          -> 0x198a (.next)
49 39 74 09 08                 ; 1983: cmp [r9 + rcx + 8], rsi
74 0d                          ; 1988: je +13                          -> 0x1997 (.found)
; .next (0x198a):
83 c1 10                       ; 198a: add ecx, 16
81 f9 00 08 00 00              ; 198d: cmp ecx, 2048
72 e8                          ; 1993: jb -24                          -> 0x197d (.scan)
eb 29                          ; 1995: jmp +41                         -> 0x19c0 (.einval)
; .found (0x1997):
31 d2                          ; 1997: xor edx, edx                    ; 0 (also dwSize for VirtualFree)
49 89 14 09                    ; 1999: mov [r9 + rcx], rdx
49 89 54 09 08                 ; 199d: mov [r9 + rcx + 8], rdx
48 29 35 9f 26 02 00           ; 19a2: sub [rip + 0x2269f], rsi        -> 0x24048 (allocTotalBytes)
48 89 f9                       ; 19a9: mov rcx, rdi                    ; lpAddress
41 b8 00 80 00 00              ; 19ac: mov r8d, 0x8000                 ; MEM_RELEASE
ff 15 b8 a6 01 00              ; 19b2: call [rip + 0x1a6b8]            -> IAT[14] VirtualFree (0x1C070)
85 c0                          ; 19b8: test eax, eax
74 04                          ; 19ba: jz +4                           -> 0x19c0 (.einval)
31 c0                          ; 19bc: xor eax, eax
eb 03                          ; 19be: jmp +3                          -> 0x19c3 (.ret)
; .einval (0x19c0):
6a ea                          ; 19c0: push -22
58                             ; 19c2: pop rax                         ; -EINVAL
; .ret (0x19c3):
48 89 ec                       ; 19c3: mov rsp, rbp
5d                             ; 19c6: pop rbp
c3                             ; 19c7: ret
`,
  },

  // === 14. slot_6_clock_mono_ns at 0x19E0 (87 B <= 128 B) ===
  // host_clock_mono_ns() -> u64 monotonic nanoseconds (overflow-free QPC)
  {
    name: "slot_6_clock_mono_ns",
    rva: 0x19e0,
    slotIndex: 6,
    unwind: "frame-rbp-ehandler",
    hex: `
55                             ; 19e0: push rbp
48 89 e5                       ; 19e1: mov rbp, rsp
48 83 e4 f0                    ; 19e4: and rsp, -16
48 83 ec 30                    ; 19e8: sub rsp, 0x30
48 8d 4d f0                    ; 19ec: lea rcx, [rbp - 16]             ; &freq
ff 15 8a a6 01 00              ; 19f0: call [rip + 0x1a68a]            -> IAT[16] QueryPerformanceFrequency (0x1C080)
48 8d 4d f8                    ; 19f6: lea rcx, [rbp - 8]              ; &counter
ff 15 78 a6 01 00              ; 19fa: call [rip + 0x1a678]            -> IAT[15] QueryPerformanceCounter (0x1C078)
4c 8b 45 f0                    ; 1a00: mov r8, [rbp - 16]              ; freq
4d 85 c0                       ; 1a04: test r8, r8
74 27                          ; 1a07: jz +39                          -> 0x1a30 (.zero)
48 8b 45 f8                    ; 1a09: mov rax, [rbp - 8]              ; counter
31 d2                          ; 1a0d: xor edx, edx
49 f7 f0                       ; 1a0f: div r8                          ; rax = sec, rdx = rem
41 b9 00 ca 9a 3b              ; 1a12: mov r9d, 1000000000
49 0f af c1                    ; 1a18: imul rax, r9                    ; sec * 1e9
48 89 c1                       ; 1a1c: mov rcx, rax
48 89 d0                       ; 1a1f: mov rax, rdx                    ; rem
49 0f af c1                    ; 1a22: imul rax, r9                    ; rem * 1e9
31 d2                          ; 1a26: xor edx, edx
49 f7 f0                       ; 1a28: div r8                          ; (rem * 1e9) / freq
48 01 c8                       ; 1a2b: add rax, rcx
eb 02                          ; 1a2e: jmp +2                          -> 0x1a32 (.ret)
; .zero (0x1a30):
31 c0                          ; 1a30: xor eax, eax
; .ret (0x1a32):
48 89 ec                       ; 1a32: mov rsp, rbp
5d                             ; 1a35: pop rbp
c3                             ; 1a36: ret
`,
  },

  // === 15. slot_7_clock_wall_ns at 0x1A40 (54 B <= 128 B) ===
  // host_clock_wall_ns() -> u64 Unix epoch nanoseconds
  {
    name: "slot_7_clock_wall_ns",
    rva: 0x1a40,
    slotIndex: 7,
    unwind: "frame-rbp-ehandler",
    hex: `
55                             ; 1a40: push rbp
48 89 e5                       ; 1a41: mov rbp, rsp
48 83 e4 f0                    ; 1a44: and rsp, -16
48 83 ec 30                    ; 1a48: sub rsp, 0x30
48 8d 4d f8                    ; 1a4c: lea rcx, [rbp - 8]              ; &FILETIME
ff 15 32 a6 01 00              ; 1a50: call [rip + 0x1a632]            -> IAT[17] GetSystemTimePreciseAsFileTime (0x1C088)
48 8b 45 f8                    ; 1a56: mov rax, [rbp - 8]
48 b9 00 80 3e d5 de b1 9d 01  ; 1a5a: mov rcx, 0x019db1ded53e8000     ; 1601->1970 100ns ticks
48 29 c8                       ; 1a64: sub rax, rcx
72 06                          ; 1a67: jb +6                           -> 0x1a6f (.zero)
48 6b c0 64                    ; 1a69: imul rax, rax, 100
eb 02                          ; 1a6d: jmp +2                          -> 0x1a71 (.ret)
; .zero (0x1a6f):
31 c0                          ; 1a6f: xor eax, eax
; .ret (0x1a71):
48 89 ec                       ; 1a71: mov rsp, rbp
5d                             ; 1a74: pop rbp
c3                             ; 1a75: ret
`,
  },

  // === 16. slot_8_sleep_ns at 0x1A80 (63 B <= 128 B) ===
  // host_sleep_ns(rdi=ns) -> 0
  {
    name: "slot_8_sleep_ns",
    rva: 0x1a80,
    slotIndex: 8,
    unwind: "frame-rbp-ehandler",
    hex: `
55                             ; 1a80: push rbp
48 89 e5                       ; 1a81: mov rbp, rsp
48 83 e4 f0                    ; 1a84: and rsp, -16
48 83 ec 20                    ; 1a88: sub rsp, 0x20
48 85 ff                       ; 1a8c: test rdi, rdi
74 27                          ; 1a8f: jz +39                          -> 0x1ab8 (.done)
48 89 f8                       ; 1a91: mov rax, rdi
31 d2                          ; 1a94: xor edx, edx
b9 40 42 0f 00                 ; 1a96: mov ecx, 1000000
48 f7 f1                       ; 1a9b: div rcx                         ; rax = ms, rdx = rem_ns
48 85 d2                       ; 1a9e: test rdx, rdx
74 03                          ; 1aa1: jz +3
48 ff c0                       ; 1aa3: inc rax                         ; round up >= 1 ms
b9 ff ff ff 7f                 ; 1aa6: mov ecx, 0x7fffffff
48 39 c8                       ; 1aab: cmp rax, rcx
48 0f 42 c8                    ; 1aae: cmovb rcx, rax
ff 15 d8 a5 01 00              ; 1ab2: call [rip + 0x1a5d8]            -> IAT[18] Sleep (0x1C090)
; .done (0x1ab8):
31 c0                          ; 1ab8: xor eax, eax
48 89 ec                       ; 1aba: mov rsp, rbp
5d                             ; 1abd: pop rbp
c3                             ; 1abe: ret
`,
  },

  // === 17. slot_9_get_random at 0x1AD0 (89 B <= 128 B) ===
  // host_get_random(rdi=buf, rsi=len) -> bytes_filled or -HOST_ERRNO
  {
    name: "slot_9_get_random",
    rva: 0x1ad0,
    slotIndex: 9,
    unwind: "frame-rbp-ehandler",
    hex: `
55                             ; 1ad0: push rbp
48 89 e5                       ; 1ad1: mov rbp, rsp
48 83 e4 f0                    ; 1ad4: and rsp, -16
48 83 ec 30                    ; 1ad8: sub rsp, 0x30
48 85 f6                       ; 1adc: test rsi, rsi
74 3c                          ; 1adf: jz +60                          -> 0x1b1d (.zero)
48 89 f2                       ; 1ae1: mov rdx, rsi                    ; len
48 89 fe                       ; 1ae4: mov rsi, rdi                    ; buf
e8 54 fc ff ff                 ; 1ae7: call -0x3ac                     -> 0x1740 (check_out_buf)
48 85 c0                       ; 1aec: test rax, rax
75 33                          ; 1aef: jnz +51                         -> 0x1b24 (.ret)
41 b8 ff ff ff 7f              ; 1af1: mov r8d, 0x7fffffff
4c 39 c2                       ; 1af7: cmp rdx, r8
4c 0f 42 c2                    ; 1afa: cmovb r8, rdx                   ; cbBuffer = min(len, INT32_MAX)
4c 89 45 f8                    ; 1afe: mov [rbp - 8], r8
31 c9                          ; 1b02: xor ecx, ecx                    ; hAlgorithm = NULL
48 89 f2                       ; 1b04: mov rdx, rsi                    ; pbBuffer
41 b9 02 00 00 00              ; 1b07: mov r9d, 2                      ; BCRYPT_USE_SYSTEM_PREFERRED_RNG
ff 15 8d a5 01 00              ; 1b0d: call [rip + 0x1a58d]            -> IAT[19] BCryptGenRandom (0x1C0A0)
85 c0                          ; 1b13: test eax, eax                   ; NTSTATUS == 0?
75 0a                          ; 1b15: jnz +10                         -> 0x1b21 (.eio)
48 8b 45 f8                    ; 1b17: mov rax, [rbp - 8]
eb 07                          ; 1b1b: jmp +7                          -> 0x1b24 (.ret)
; .zero (0x1b1d):
31 c0                          ; 1b1d: xor eax, eax
eb 03                          ; 1b1f: jmp +3                          -> 0x1b24 (.ret)
; .eio (0x1b21):
6a fb                          ; 1b21: push -5
58                             ; 1b23: pop rax                         ; -EIO
; .ret (0x1b24):
48 89 ec                       ; 1b24: mov rsp, rbp
5d                             ; 1b27: pop rbp
c3                             ; 1b28: ret
`,
  },

  // === 18. slot_10_sys_info at 0x1B40 (71 B <= 128 B) ===
  // host_sys_info(rdi=out, rsi=len) -> 12 ("win32 x86_64") or -ERANGE/-EFAULT
  {
    name: "slot_10_sys_info",
    rva: 0x1b40,
    slotIndex: 10,
    unwind: "frame-rbp-ehandler",
    hex: `
55                             ; 1b40: push rbp
48 89 e5                       ; 1b41: mov rbp, rsp
48 83 e4 f0                    ; 1b44: and rsp, -16
48 83 ec 20                    ; 1b48: sub rsp, 0x20
48 83 fe 0c                    ; 1b4c: cmp rsi, 12
72 2d                          ; 1b50: jb +45                          -> 0x1b7f (.erange)
48 89 fe                       ; 1b52: mov rsi, rdi
ba 0c 00 00 00                 ; 1b55: mov edx, 12
e8 e1 fb ff ff                 ; 1b5a: call -0x41f                     -> 0x1740 (check_out_buf)
48 85 c0                       ; 1b5f: test rax, rax
75 1e                          ; 1b62: jnz +30                         -> 0x1b82 (.ret)
48 b8 77 69 6e 33 32 20 78 38  ; 1b64: mov rax, "win32 x8"
48 89 06                       ; 1b6e: mov [rsi], rax
c7 46 08 36 5f 36 34           ; 1b71: mov dword [rsi + 8], "6_64"
b8 0c 00 00 00                 ; 1b78: mov eax, 12
eb 03                          ; 1b7d: jmp +3                          -> 0x1b82 (.ret)
; .erange (0x1b7f):
6a de                          ; 1b7f: push -34
58                             ; 1b81: pop rax                         ; -ERANGE
; .ret (0x1b82):
48 89 ec                       ; 1b82: mov rsp, rbp
5d                             ; 1b85: pop rbp
c3                             ; 1b86: ret
`,
  },

  // === 19. slot_11_user_name at 0x1B90 (57 B <= 128 B) ===
  // host_user_name(rdi=out, rsi=len) -> 4 ("user") or -ERANGE/-EFAULT
  {
    name: "slot_11_user_name",
    rva: 0x1b90,
    slotIndex: 11,
    unwind: "frame-rbp-ehandler",
    hex: `
55                             ; 1b90: push rbp
48 89 e5                       ; 1b91: mov rbp, rsp
48 83 e4 f0                    ; 1b94: and rsp, -16
48 83 ec 20                    ; 1b98: sub rsp, 0x20
48 83 fe 04                    ; 1b9c: cmp rsi, 4
72 1f                          ; 1ba0: jb +31                          -> 0x1bc1 (.erange)
48 89 fe                       ; 1ba2: mov rsi, rdi
ba 04 00 00 00                 ; 1ba5: mov edx, 4
e8 91 fb ff ff                 ; 1baa: call -0x46f                     -> 0x1740 (check_out_buf)
48 85 c0                       ; 1baf: test rax, rax
75 10                          ; 1bb2: jnz +16                         -> 0x1bc4 (.ret)
c7 06 75 73 65 72              ; 1bb4: mov dword [rsi], "user"
b8 04 00 00 00                 ; 1bba: mov eax, 4
eb 03                          ; 1bbf: jmp +3                          -> 0x1bc4 (.ret)
; .erange (0x1bc1):
6a de                          ; 1bc1: push -34
58                             ; 1bc3: pop rax                         ; -ERANGE
; .ret (0x1bc4):
48 89 ec                       ; 1bc4: mov rsp, rbp
5d                             ; 1bc7: pop rbp
c3                             ; 1bc8: ret
`,
  },
];

export function buildWin32X64Trampolines(enabledSlotIndices: ReadonlySet<number>): Uint8Array {
  const table = new Uint8Array(WIN32_X64_LAYOUT.trampolineBytes);
  table.fill(0xcc); // int3 trap on every disabled / reserved slot

  const thunkBySlot = new Map<number, number>();
  for (let i = 0; i < WIN32_X64_SHIM_CHUNKS.length; i++) {
    const ch = WIN32_X64_SHIM_CHUNKS[i]!;
    if (ch.slotIndex >= 0) thunkBySlot.set(ch.slotIndex, ch.rva);
  }

  const view = new DataView(table.buffer);
  for (const slot of enabledSlotIndices) {
    const targetRva = thunkBySlot.get(slot);
    if (targetRva === undefined) continue;
    const entryRva = WIN32_X64_LAYOUT.trampolineTopRva - slot * 16;
    const off = entryRva - WIN32_X64_LAYOUT.trampolineBaseRva;
    if (off < 0 || off + 16 > table.length) continue;
    // Direct `jmp rel32` (5 B) followed by 11 x `0xCC` trap padding
    table[off] = 0xe9;
    view.setInt32(off + 1, targetRva - (entryRva + 5), true);
  }
  return table;
}

export function parseWin32ShimChunkBytes(chunk: Win32X64ShimChunk): readonly number[] {
  const parsed = parseHexInput(chunk.hex);
  if (!parsed.ok) {
    throw new Error(`Invalid hex in win32 shim chunk ${chunk.name}: ${parsed.error}`);
  }
  return parsed.bytes;
}
