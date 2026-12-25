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

  // === 5. check_out_buf at 0x1370 ===
  // Runtime output-buffer range check (Plan v3 §5 S1):
  // Inputs: rsi = buf, rdx = len. Output: rax = 0 if [buf, buf+len) lies in core `.scratch`
  // or core stack [stackLow, stackHigh] without 64-bit wraparound; else -14 (-EFAULT).
  {
    name: "check_out_buf",
    rva: 0x1370,
    slotIndex: -1,
    unwind: "leaf",
    hex: `
48 85 d2                       ; 1370: test rdx, rdx
74 39                          ; 1373: jz +57                          -> 0x13ae (.ok)
4c 8d 04 16                    ; 1375: lea r8, [rsi + rdx]             ; end
49 39 f0                       ; 1379: cmp r8, rsi
72 35                          ; 137c: jb +53                          -> 0x13b3 (.fault)
; Check .scratch [imageBase + 0x2C000, imageBase + 0x3C000]
4c 8d 0d 7b ac 02 00           ; 137e: lea r9, [rip + 0x2ac7b]         -> 0x2C000 (scratch start)
4d 8d 91 00 00 01 00           ; 1385: lea r10, [r9 + 0x10000]         -> 0x3C000 (scratch end)
4c 39 ce                       ; 138c: cmp rsi, r9
72 05                          ; 138f: jb +5                           -> 0x1396 (.try_stack)
4d 39 d0                       ; 1391: cmp r8, r10
76 18                          ; 1394: jbe +24                         -> 0x13ae (.ok)
; .try_stack (0x1396): check [stackLow, stackHigh] from 0x24028 / 0x24030
4c 8b 0d 8b 2c 02 00           ; 1396: mov r9, [rip + 0x22c8b]         -> 0x24028 (stackLow)
4c 8b 15 8c 2c 02 00           ; 139d: mov r10, [rip + 0x22c8c]        -> 0x24030 (stackHigh)
4c 39 ce                       ; 13a4: cmp rsi, r9
72 0a                          ; 13a7: jb +10                          -> 0x13b3 (.fault)
4d 39 d0                       ; 13a9: cmp r8, r10
77 05                          ; 13ac: ja +5                           -> 0x13b3 (.fault)
; .ok (0x13ae):
31 c0                          ; 13ae: xor eax, eax
c3                             ; 13b0: ret
90 90                          ; 13b1: nop pad
; .fault (0x13b3):
48 c7 c0 f2 ff ff ff           ; 13b3: mov rax, -14                    ; -EFAULT
c3                             ; 13ba: ret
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
e8 da fe ff ff                 ; 1491: call -0x126                     -> 0x1370 (check_out_buf)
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
