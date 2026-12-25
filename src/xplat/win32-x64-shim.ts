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
  importDirRva: 0x1c200,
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
];

/** Fixed `bcrypt.dll` IAT import at `0x1C180` (after KERNEL32 NULL terminator at `0x1C120`). */
export const WIN32_X64_BCRYPT_IMPORTS: readonly string[] = [
  "BCryptGenRandom", // 0: 0x1C180
];
export const WIN32_X64_BCRYPT_IAT_RVA = 0x1c180;

export type Win32ShimUnwindKind = "frame-rbp" | "frame-rbp-ehandler" | "leaf";

export type Win32ShimChunkKind = "audited_os_thunk" | "self_verified";

export type Win32X64ShimChunk = {
  readonly name: string;
  readonly rva: number;
  readonly slotIndex: number;
  readonly unwind: Win32ShimUnwindKind;
  /** Plan v3 §5 split: `"audited_os_thunk"` (default, <= 3,072 B total) vs `"self_verified"` (zero OS IAT calls). */
  readonly kind?: Win32ShimChunkKind;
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
  // === 3. parse_cmdline_utf8 at 0x1600 (92 B audited_os_thunk) ===
  // Fetches GetCommandLineW() -> WideCharToMultiByte(CP_UTF8) into [r13 + 0x880],
  // then delegates pure CRT backslash-quote tokenization to `tokenize_cmdline_utf8` (self_verified at 0x2E70).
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
74 44                          ; 1615: jz +0x44                        -> 0x165b (.zero_argc)
b9 e9 fd 00 00                 ; 1617: mov ecx, 65001                  ; CP_UTF8
31 d2                          ; 161c: xor edx, edx                    ; dwFlags = 0
49 89 c0                       ; 161e: mov r8, rax                     ; lpWideCharStr
41 b9 ff ff ff ff              ; 1621: mov r9d, -1                     ; cchWideChar = -1
49 8d 85 80 08 00 00           ; 1627: lea rax, [r13 + 0x880]          ; dst UTF-8 pool
48 89 44 24 20                 ; 162e: mov [rsp + 0x20], rax
48 c7 44 24 28 00 37 00 00     ; 1633: mov qword [rsp + 0x28], 0x3700
31 c0                          ; 163c: xor eax, eax
48 89 44 24 30                 ; 163e: mov [rsp + 0x30], rax
48 89 44 24 38                 ; 1643: mov [rsp + 0x38], rax
ff 15 02 aa 01 00              ; 1648: call [rip + 0x1aa02]            -> IAT[10] WideCharToMultiByte (0x1C050)
85 c0                          ; 164e: test eax, eax
7e 09                          ; 1650: jle +9                          -> 0x165b (.zero_argc)
e8 19 18 00 00                 ; 1652: call +0x1819                    -> 0x2e70 (tokenize_cmdline_utf8)
eb 08                          ; 1657: jmp +8                          -> 0x1661 (.ret)
90 90                          ; 1659: nop; nop
; .zero_argc (0x165b):
49 83 65 08 00                 ; 165b: and qword [r13 + 8], 0
90                             ; 1660: nop
; .ret (0x1661):
48 89 ec                       ; 1661: mov rsp, rbp
5d                             ; 1664: pop rbp
c3                             ; 1665: ret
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
    kind: "self_verified",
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

  // === 6. xlate_win32_err at 0x13C0 (5 B tail jump -> xlate_win32_err_fs at 0x2800) ===
  {
    name: "xlate_win32_err",
    rva: 0x13c0,
    slotIndex: -1,
    unwind: "leaf",
    kind: "self_verified",
    hex: `
e9 3b 14 00 00                 ; 13c0: jmp +0x143b                     -> 0x2800 (xlate_win32_err_fs)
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

  // === 8. slot_1_read at 0x1480 (118 B <= 128 B) ===
  // host_read(rdi=handle, rsi=buf, rdx=len) -> rax=bytes_read or -HOST_ERRNO (supports stdin + open file handles)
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
45 31 d2                       ; 148c: xor r10d, r10d                  ; mode = 0 (read)
e8 2c 14 00 00                 ; 148f: call +0x142c                    -> 0x28c0 (handle_resolve_rw -> rcx=HANDLE)
48 85 c9                       ; 1494: test rcx, rcx
74 57                          ; 1497: jz +87                          -> 0x14f0 (.ebadf)
48 89 4d f0                    ; 1499: mov [rbp - 16], rcx             ; save HANDLE across check_out_buf
e8 9e 02 00 00                 ; 149d: call +0x29e                     -> 0x1740 (check_out_buf)
48 85 c0                       ; 14a2: test rax, rax
75 4e                          ; 14a5: jnz +78                         -> 0x14f5 (.ret)
48 85 d2                       ; 14a7: test rdx, rdx                   ; len == 0 -> return 0
74 49                          ; 14aa: jz +73                          -> 0x14f5 (.ret)
41 b8 ff ff ff 7f              ; 14ac: mov r8d, 0x7fffffff
4c 39 c2                       ; 14b2: cmp rdx, r8
4c 0f 42 c2                    ; 14b5: cmovb r8, rdx                   ; r8d = min(len, INT32_MAX)
48 8b 4d f0                    ; 14b9: mov rcx, [rbp - 16]             ; HANDLE
48 89 f2                       ; 14bd: mov rdx, rsi                    ; lpBuffer
4c 8d 4d f8                    ; 14c0: lea r9, [rbp - 8]               ; lpNumberOfBytesRead
48 83 64 24 20 00              ; 14c4: and qword [rsp + 0x20], 0       ; lpOverlapped = NULL
ff 15 48 ab 01 00              ; 14ca: call [rip + 0x1ab48]            -> IAT[3] ReadFile (0x1C018)
85 c0                          ; 14d0: test eax, eax
74 05                          ; 14d2: jz +5                           -> 0x14d9 (.err)
8b 45 f8                       ; 14d4: mov eax, [rbp - 8]
eb 1c                          ; 14d7: jmp +28                         -> 0x14f5 (.ret)
; .err (0x14d9):
ff 15 49 ab 01 00              ; 14d9: call [rip + 0x1ab49]            -> IAT[5] GetLastError (0x1C028)
83 f8 6d                       ; 14df: cmp eax, 109                    ; ERROR_BROKEN_PIPE -> 0 (EOF)
75 04                          ; 14e2: jne +4                          -> 0x14e8
31 c0                          ; 14e4: xor eax, eax
eb 0d                          ; 14e6: jmp +13                         -> 0x14f5 (.ret)
e8 d3 fe ff ff                 ; 14e8: call -0x12d                     -> 0x13c0 (xlate_win32_err)
eb 06                          ; 14ed: jmp +6                          -> 0x14f5 (.ret)
90                             ; 14ef: nop
; .ebadf (0x14f0):
6a f7                          ; 14f0: push -9
58                             ; 14f2: pop rax                         ; -EBADF
eb 00                          ; 14f3: jmp +0                          -> 0x14f5 (.ret)
; .ret (0x14f5):
48 89 ec                       ; 14f5: mov rsp, rbp
5d                             ; 14f8: pop rbp
c3                             ; 14f9: ret
`,
  },

  // === 9. slot_2_write at 0x1520 (128 B <= 128 B) ===
  // host_write(rdi=handle, rsi=buf, rdx=len) -> rax=bytes_written or -HOST_ERRNO (supports stdout/stderr + open file handles + APPEND)
  {
    name: "slot_2_write",
    rva: 0x1520,
    slotIndex: 2,
    unwind: "frame-rbp-ehandler",
    hex: `
55                             ; 1520: push rbp
48 89 e5                       ; 1521: mov rbp, rsp
48 83 e4 f0                    ; 1524: and rsp, -16
48 83 ec 60                    ; 1528: sub rsp, 0x60
41 ba 01 00 00 00              ; 152c: mov r10d, 1                     ; mode = 1 (write)  [RVA 0x152C: unwind probe]
e8 89 13 00 00                 ; 1532: call +0x1389                    -> 0x28c0 (handle_resolve_rw -> rcx=HANDLE, r11d=flags)
48 85 c9                       ; 1537: test rcx, rcx
74 54                          ; 153a: jz +84                          -> 0x1590 (.ebadf)
31 c0                          ; 153c: xor eax, eax
48 85 d2                       ; 153e: test rdx, rdx                   ; len == 0 -> return 0
74 58                          ; 1541: jz +88                          -> 0x159b (.ret)
4c 8d 04 16                    ; 1543: lea r8, [rsi + rdx]
49 39 f0                       ; 1547: cmp r8, rsi
72 49                          ; 154a: jb +73                          -> 0x1595 (.efault)
41 b8 ff ff ff 7f              ; 154c: mov r8d, 0x7fffffff
4c 39 c2                       ; 1552: cmp rdx, r8
4c 0f 42 c2                    ; 1555: cmovb r8, rdx                   ; r8d = min(len, INT32_MAX)
48 83 64 24 20 00              ; 1559: and qword [rsp + 0x20], 0       ; lpOverlapped = NULL
41 f6 c3 01                    ; 155f: test r11b, 1                    ; APPEND flag?
74 0e                          ; 1563: jz +14                          -> 0x1573 (.dowrite)
48 8d 45 d8                    ; 1565: lea rax, [rbp - 0x28]
e8 82 17 00 00                 ; 1569: call +0x1782                    -> 0x2cf0 (init_append_ovl)
48 89 44 24 20                 ; 156e: mov [rsp + 0x20], rax
; .dowrite (0x1573):
48 89 f2                       ; 1573: mov rdx, rsi                    ; lpBuffer
4c 8d 4d f8                    ; 1576: lea r9, [rbp - 8]               ; lpNumberOfBytesWritten
ff 15 a0 aa 01 00              ; 157a: call [rip + 0x1aaa0]            -> IAT[4] WriteFile (0x1C020)
85 c0                          ; 1580: test eax, eax
74 05                          ; 1582: jz +5                           -> 0x1589 (.err)
8b 45 f8                       ; 1584: mov eax, [rbp - 8]
eb 12                          ; 1587: jmp +18                         -> 0x159b (.ret)
; .err (0x1589):
e8 52 06 00 00                 ; 1589: call +0x652                     -> 0x1be0 (win32_err_ret)
eb 0b                          ; 158e: jmp +11                         -> 0x159b (.ret)
; .ebadf (0x1590):
6a f7                          ; 1590: push -9
58                             ; 1592: pop rax                         ; -EBADF
eb 06                          ; 1593: jmp +6                          -> 0x159b (.ret)
; .efault (0x1595):
6a f2                          ; 1595: push -14
58                             ; 1597: pop rax                         ; -EFAULT
90 90 90                       ; 1598: nop pad
; .ret (0x159b):
48 89 ec                       ; 159b: mov rsp, rbp
5d                             ; 159e: pop rbp
c3                             ; 159f: ret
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
    kind: "self_verified",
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

  // === 11. slot_3_close at 0x1830 (76 B <= 128 B) ===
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
e8 8f 11 00 00                 ; 183c: call +0x118f                    -> 0x29d0 (handle_detach_full)
48 85 c0                       ; 1841: test rax, rax
74 28                          ; 1844: jz +40                          -> 0x186e (.ebadf)
48 89 c1                       ; 1846: mov rcx, rax
41 83 fa 01                    ; 1849: cmp r10d, 1
75 08                          ; 184d: jne +8                          -> 0x1857 (.dir)
ff 15 0b a8 01 00              ; 184f: call [rip + 0x1a80b]            -> IAT[12] CloseHandle (0x1C060)
eb 0e                          ; 1855: jmp +14                         -> 0x1865 (.chk)
; .dir (0x1857):
44 89 df                       ; 1857: mov edi, r11d
e8 f1 15 00 00                 ; 185a: call +0x15f1                    -> 0x2e50 (dir_slot_free; preserves rcx!)
ff 15 6b a8 01 00              ; 185f: call [rip + 0x1a86b]            -> IAT[26] FindClose (0x1C0D0)
; .chk (0x1865):
e8 66 03 00 00                 ; 1865: call +0x0366                    -> 0x1bd0 (win32_bool_ret)
eb 05                          ; 186a: jmp +5                          -> 0x1871 (.ret)
90 90                          ; 186c: nop; nop
; .ebadf (0x186e):
6a f7                          ; 186e: push -9
58                             ; 1870: pop rax
; .ret (0x1871):
48 89 ec                       ; 1871: mov rsp, rbp
5d                             ; 1874: pop rbp
c3                             ; 1875: ret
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
74 46                          ; 18cf: jz +70                          -> 0x1917 (.einval)
48 81 ff 00 00 00 04           ; 18d1: cmp rdi, 0x4000000              ; 64 MiB cap
77 42                          ; 18d8: ja +66                          -> 0x191c (.enomem)
e8 01 ff ff ff                 ; 18da: call -0xff                      -> 0x17e0 (alloc_slot_find)
48 85 c0                       ; 18df: test rax, rax
78 3b                          ; 18e2: js +59                          -> 0x191f (.ret)
48 89 7d f8                    ; 18e4: mov [rbp - 8], rdi
48 89 45 f0                    ; 18e8: mov [rbp - 16], rax
31 c9                          ; 18ec: xor ecx, ecx
48 89 fa                       ; 18ee: mov rdx, rdi
41 b8 00 30 00 00              ; 18f1: mov r8d, 0x3000
41 b9 04 00 00 00              ; 18f7: mov r9d, 4
ff 15 65 a7 01 00              ; 18fd: call [rip + 0x1a765]            -> IAT[13] VirtualAlloc (0x1C068)
48 85 c0                       ; 1903: test rax, rax
74 14                          ; 1906: jz +20                          -> 0x191c (.enomem)
48 8b 55 f8                    ; 1908: mov rdx, [rbp - 8]
48 8b 4d f0                    ; 190c: mov rcx, [rbp - 16]
e8 ab 16 00 00                 ; 1910: call +0x16ab                    -> 0x2fc0 (alloc_slot_commit)
eb 08                          ; 1915: jmp +8                          -> 0x191f (.ret)
; .einval (0x1917):
6a ea                          ; 1917: push -22
58                             ; 1919: pop rax
eb 03                          ; 191a: jmp +3                          -> 0x191f (.ret)
; .enomem (0x191c):
6a f4                          ; 191c: push -12
58                             ; 191e: pop rax
; .ret (0x191f):
48 89 ec                       ; 191f: mov rsp, rbp
5d                             ; 1922: pop rbp
c3                             ; 1923: ret
`,
  },

  // === 13. slot_5_mem_free at 0x1950 (55 B <= 128 B) ===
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
e8 3f 14 00 00                 ; 195c: call +0x143f                    -> 0x2da0 (alloc_slot_remove: rax=ptr or 0)
48 85 c0                       ; 1961: test rax, rax
74 19                          ; 1964: jz +25                          -> 0x197f (.einval)
48 89 c1                       ; 1966: mov rcx, rax                    ; lpAddress
31 d2                          ; 1969: xor edx, edx                    ; dwSize = 0
41 b8 00 80 00 00              ; 196b: mov r8d, 0x8000                 ; MEM_RELEASE
ff 15 f9 a6 01 00              ; 1971: call [rip + 0x1a6f9]            -> IAT[14] VirtualFree (0x1C070)
85 c0                          ; 1977: test eax, eax
74 04                          ; 1979: jz +4                           -> 0x197f (.einval)
31 c0                          ; 197b: xor eax, eax
eb 03                          ; 197d: jmp +3                          -> 0x1982 (.ret)
; .einval (0x197f):
6a ea                          ; 197f: push -22
58                             ; 1981: pop rax
; .ret (0x1982):
48 89 ec                       ; 1982: mov rsp, rbp
5d                             ; 1985: pop rbp
c3                             ; 1986: ret
`,
  },

  // === 14. slot_6_clock_mono_ns at 0x19E0 (47 B <= 128 B) ===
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
48 8b 45 f8                    ; 1a00: mov rax, [rbp - 8]              ; counter
48 8b 4d f0                    ; 1a04: mov rcx, [rbp - 16]             ; freq
e8 33 15 00 00                 ; 1a08: call +0x1533                    -> 0x2f40 (qpc_to_ns)
48 89 ec                       ; 1a0d: mov rsp, rbp
5d                             ; 1a10: pop rbp
c3                             ; 1a11: ret
`,
  },

  // === 15. slot_7_clock_wall_ns at 0x1A40 (36 B <= 128 B) ===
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
e8 11 15 00 00                 ; 1a5a: call +0x1511                    -> 0x2f70 (ft_to_unix_ns)
48 89 ec                       ; 1a5f: mov rsp, rbp
5d                             ; 1a62: pop rbp
c3                             ; 1a63: ret
`,
  },

  // === 16. slot_8_sleep_ns at 0x1A80 (35 B <= 128 B) ===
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
74 0b                          ; 1a8f: jz +11                          -> 0x1a9c (.done)
e8 fa 14 00 00                 ; 1a91: call +0x14fa                    -> 0x2f90 (ns_to_ms -> ecx)
ff 15 f4 a5 01 00              ; 1a96: call [rip + 0x1a5f4]            -> IAT[18] Sleep (0x1C090)
; .done (0x1a9c):
31 c0                          ; 1a9c: xor eax, eax
48 89 ec                       ; 1a9e: mov rsp, rbp
5d                             ; 1aa1: pop rbp
c3                             ; 1aa2: ret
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
ff 15 6d a6 01 00              ; 1b0d: call [rip + 0x1a66d]            -> IAT bcrypt BCryptGenRandom (0x1C180)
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
    kind: "self_verified",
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
    kind: "self_verified",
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

  // === 19b. win32_bool_ret at 0x1BD0 (12 B leaf) ===
  // Converts Win32 BOOL in eax -> 0 on non-zero, or tail-jumps to win32_err_ret (0x1BE0) on 0.
  {
    name: "win32_bool_ret",
    rva: 0x1bd0,
    slotIndex: -1,
    unwind: "leaf",
    hex: `
85 c0                          ; 1bd0: test eax, eax
75 05                          ; 1bd2: jnz +5                          -> 0x1bd9
e9 07 00 00 00                 ; 1bd4: jmp +7                          -> 0x1be0 (win32_err_ret)
31 c0                          ; 1bd9: xor eax, eax
c3                             ; 1bdb: ret
`,
  },

  // === 20. win32_err_ret at 0x1BE0 (25 B <= 128 B) ===
  // Shared error-return OS helper: calls GetLastError() and translates -> canonical -HOST_ERRNO in rax.
  {
    name: "win32_err_ret",
    rva: 0x1be0,
    slotIndex: -1,
    unwind: "frame-rbp",
    hex: `
55                             ; 1be0: push rbp
48 89 e5                       ; 1be1: mov rbp, rsp
48 83 e4 f0                    ; 1be4: and rsp, -16
48 83 ec 20                    ; 1be8: sub rsp, 0x20
ff 15 36 a4 01 00              ; 1bec: call [rip + 0x1a436]            -> IAT[5] GetLastError (0x1C028)
e8 09 0c 00 00                 ; 1bf2: call +0x0c09                    -> 0x2800 (xlate_win32_err_fs)
48 89 ec                       ; 1bf7: mov rsp, rbp
5d                             ; 1bfa: pop rbp
c3                             ; 1bfb: ret
`,
  },

  // === 21. utf8_to_pathW at 0x1C00 (92 B <= 128 B) ===
  // Input: rdi=path_utf8, rsi=plen, rdx=dstW (0x25900 or 0x25B00).
  // Validates path via check_path_in, converts UTF-8 -> UTF-16LE via MultiByteToWideChar, NUL-terminates.
  // Output: rax = wcharCount (>= 1) or -HOST_ERRNO (< 0).
  {
    name: "utf8_to_pathW",
    rva: 0x1c00,
    slotIndex: -1,
    unwind: "frame-rbp",
    hex: `
55                             ; 1c00: push rbp
48 89 e5                       ; 1c01: mov rbp, rsp
48 83 e4 f0                    ; 1c04: and rsp, -16
48 83 ec 40                    ; 1c08: sub rsp, 0x40
48 89 55 f8                    ; 1c0c: mov [rbp - 8], rdx              ; save dstW
e8 cb 0f 00 00                 ; 1c10: call +0x0fcb                    -> 0x2be0 (check_path_in)
48 85 c0                       ; 1c15: test rax, rax
78 3a                          ; 1c18: js +58                          -> 0x1c54 (.ret)
b9 e9 fd 00 00                 ; 1c1a: mov ecx, 65001                  ; CP_UTF8
ba 08 00 00 00                 ; 1c1f: mov edx, 8                      ; MB_ERR_INVALID_CHARS
49 89 f8                       ; 1c24: mov r8, rdi                     ; lpMultiByteStr
41 89 f1                       ; 1c27: mov r9d, esi                    ; cbMultiByte
48 8b 45 f8                    ; 1c2a: mov rax, [rbp - 8]              ; lpWideCharStr
48 89 44 24 20                 ; 1c2e: mov [rsp + 0x20], rax
c7 44 24 28 fa 00 00 00        ; 1c33: mov dword [rsp + 0x28], 250     ; cchWideChar = 250
ff 15 57 a4 01 00              ; 1c3b: call [rip + 0x1a457]            -> IAT[19] MultiByteToWideChar (0x1C098)
85 c0                          ; 1c41: test eax, eax
7e 0c                          ; 1c43: jle +12                         -> 0x1c51 (.einval)
48 8b 55 f8                    ; 1c45: mov rdx, [rbp - 8]
66 c7 04 42 00 00              ; 1c49: mov word [rdx + rax*2], 0       ; NUL terminate
eb 03                          ; 1c4f: jmp +3                          -> 0x1c54 (.ret)
; .einval (0x1c51):
6a ea                          ; 1c51: push -22
58                             ; 1c53: pop rax
; .ret (0x1c54):
48 89 ec                       ; 1c54: mov rsp, rbp
5d                             ; 1c57: pop rbp
c3                             ; 1c58: ret
`,
  },

  // === 22. slot_12_open at 0x1C70 (118 B <= 128 B) ===
  // host_open(rdi=path, rsi=plen, edx=flags, ecx=mode) -> tagged_handle or -HOST_ERRNO
  {
    name: "slot_12_open",
    rva: 0x1c70,
    slotIndex: 12,
    unwind: "frame-rbp-ehandler",
    hex: `
55                             ; 1c70: push rbp
48 89 e5                       ; 1c71: mov rbp, rsp
48 83 e4 f0                    ; 1c74: and rsp, -16
48 83 ec 50                    ; 1c78: sub rsp, 0x50
89 55 f8                       ; 1c7c: mov [rbp - 8], edx              ; save portable flags
48 8d 15 7a 3c 02 00           ; 1c7f: lea rdx, [rip + 0x23c7a]        -> 0x25900 (pathBuf1W)
e8 75 ff ff ff                 ; 1c86: call -0x8b                      -> 0x1c00 (utf8_to_pathW)
48 85 c0                       ; 1c8b: test rax, rax
78 51                          ; 1c8e: js +81                          -> 0x1ce1 (.ret)
8b 7d f8                       ; 1c90: mov edi, [rbp - 8]              ; portable flags
e8 a8 0d 00 00                 ; 1c93: call +0x0da8                    -> 0x2a40 (open_flags_xlate)
48 85 c0                       ; 1c98: test rax, rax
78 44                          ; 1c9b: js +68                          -> 0x1ce1 (.ret)
89 54 24 20                    ; 1c9d: mov [rsp + 0x20], edx           ; dwCreationDisposition
89 4c 24 28                    ; 1ca1: mov [rsp + 0x28], ecx           ; dwFlagsAndAttributes
48 83 64 24 30 00              ; 1ca5: and qword [rsp + 0x30], 0       ; hTemplateFile = NULL
48 8d 0d 4e 3c 02 00           ; 1cab: lea rcx, [rip + 0x23c4e]        -> 0x25900 (pathBuf1W)
89 c2                          ; 1cb2: mov edx, eax                    ; dwDesiredAccess
41 b8 07 00 00 00              ; 1cb4: mov r8d, 7                      ; FILE_SHARE_READ|WRITE|DELETE
45 31 c9                       ; 1cba: xor r9d, r9d                    ; lpSecurityAttributes = NULL
ff 15 dd a3 01 00              ; 1cbd: call [rip + 0x1a3dd]            -> IAT[20] CreateFileW (0x1C0A0)
48 83 f8 ff                    ; 1cc3: cmp rax, -1
74 13                          ; 1cc7: je +19                          -> 0x1cdc (.err)
48 89 c7                       ; 1cc9: mov rdi, rax                    ; HANDLE
8b 55 f8                       ; 1ccc: mov edx, [rbp - 8]              ; flags
c1 ea 06                       ; 1ccf: shr edx, 6
83 e2 01                       ; 1cd2: and edx, 1                      ; APPEND bit
e8 46 07 00 00                 ; 1cd5: call +0x0746                    -> 0x2420 (alloc_or_close_file)
eb 05                          ; 1cda: jmp +5                          -> 0x1ce1 (.ret)
; .err (0x1cdc):
e8 ff fe ff ff                 ; 1cdc: call -0x101                     -> 0x1be0 (win32_err_ret)
; .ret (0x1ce1):
48 89 ec                       ; 1ce1: mov rsp, rbp
5d                             ; 1ce4: pop rbp
c3                             ; 1ce5: ret
`,
  },

  // === 23. slot_13_stat at 0x1D10 (83 B <= 128 B) ===
  // host_stat(rdi=path, rsi=plen, rdx=out(48B), ecx=follow) -> 0 or -HOST_ERRNO
  {
    name: "slot_13_stat",
    rva: 0x1d10,
    slotIndex: 13,
    unwind: "frame-rbp-ehandler",
    hex: `
55                             ; 1d10: push rbp
48 89 e5                       ; 1d11: mov rbp, rsp
48 83 e4 f0                    ; 1d14: and rsp, -16
48 83 ec 30                    ; 1d18: sub rsp, 0x30
48 89 7d f8                    ; 1d1c: mov [rbp - 8], rdi              ; path
48 89 75 f0                    ; 1d20: mov [rbp - 16], rsi             ; plen
48 89 55 e8                    ; 1d24: mov [rbp - 24], rdx             ; out
48 89 d6                       ; 1d28: mov rsi, rdx                    ; out
ba 30 00 00 00                 ; 1d2b: mov edx, 48
e8 0b fa ff ff                 ; 1d30: call -0x5f5                     -> 0x1740 (check_out_buf)
48 85 c0                       ; 1d35: test rax, rax
75 24                          ; 1d38: jnz +36                         -> 0x1d5e (.ret)
48 8b 7d f8                    ; 1d3a: mov rdi, [rbp - 8]
48 8b 75 f0                    ; 1d3e: mov rsi, [rbp - 16]
e8 99 07 00 00                 ; 1d42: call +0x0799                    -> 0x24e0 (path1_getattr)
48 85 c0                       ; 1d47: test rax, rax
78 12                          ; 1d4a: js +18                          -> 0x1d5e (.ret)
48 8d 3d ad 3f 02 00           ; 1d4c: lea rdi, [rip + 0x23fad]        -> 0x25D00
48 8b 75 e8                    ; 1d53: mov rsi, [rbp - 24]             ; out
31 d2                          ; 1d57: xor edx, edx                    ; isByHandle = 0
e8 6a 0d 00 00                 ; 1d59: call +0x0d6a                    -> 0x2ac8 (pack_win32_stat)
; .ret (0x1d5e):
48 89 ec                       ; 1d5e: mov rsp, rbp
5d                             ; 1d61: pop rbp
c3                             ; 1d62: ret
`,
  },

  // === 24. slot_14_fstat at 0x1DA0 (110 B <= 128 B) ===
  // host_fstat(rdi=h, rsi=out(48B)) -> 0 or -HOST_ERRNO
  {
    name: "slot_14_fstat",
    rva: 0x1da0,
    slotIndex: 14,
    unwind: "frame-rbp-ehandler",
    hex: `
55                             ; 1da0: push rbp
48 89 e5                       ; 1da1: mov rbp, rsp
48 83 e4 f0                    ; 1da4: and rsp, -16
48 83 ec 30                    ; 1da8: sub rsp, 0x30
48 89 75 f8                    ; 1dac: mov [rbp - 8], rsi              ; out
41 ba 02 00 00 00              ; 1db0: mov r10d, 2                     ; mode = 2 (any file handle)
e8 05 0b 00 00                 ; 1db6: call +0x0b05                    -> 0x28c0 (handle_resolve_rw)
48 85 c9                       ; 1dbb: test rcx, rcx
74 46                          ; 1dbe: jz +70                          -> 0x1e06 (.ebadf)
48 89 4d f0                    ; 1dc0: mov [rbp - 16], rcx             ; save HANDLE
ba 30 00 00 00                 ; 1dc4: mov edx, 48                     ; HostStat size
e8 72 f9 ff ff                 ; 1dc9: call -0x68e                     -> 0x1740 (check_out_buf)
48 85 c0                       ; 1dce: test rax, rax
75 36                          ; 1dd1: jnz +54                         -> 0x1e09 (.ret)
48 8b 4d f0                    ; 1dd3: mov rcx, [rbp - 16]             ; hFile
48 8d 15 22 3f 02 00           ; 1dd7: lea rdx, [rip + 0x23f22]        -> 0x25D00
ff 15 cc a2 01 00              ; 1dde: call [rip + 0x1a2cc]            -> IAT[22] GetFileInformationByHandle (0x1C0B0)
85 c0                          ; 1de4: test eax, eax
74 17                          ; 1de6: jz +23                          -> 0x1dff (.err)
48 8d 3d 11 3f 02 00           ; 1de8: lea rdi, [rip + 0x23f11]        -> 0x25D00
48 8b 75 f8                    ; 1def: mov rsi, [rbp - 8]              ; out
ba 01 00 00 00                 ; 1df3: mov edx, 1                      ; isByHandle = 1
e8 cb 0c 00 00                 ; 1df8: call +0x0ccb                    -> 0x2ac8 (pack_win32_stat)
eb 0a                          ; 1dfd: jmp +10                         -> 0x1e09 (.ret)
; .err (0x1dff):
e8 dc fd ff ff                 ; 1dff: call -0x224                     -> 0x1be0 (win32_err_ret)
eb 03                          ; 1e04: jmp +3                          -> 0x1e09 (.ret)
; .ebadf (0x1e06):
6a f7                          ; 1e06: push -9
58                             ; 1e08: pop rax
; .ret (0x1e09):
48 89 ec                       ; 1e09: mov rsp, rbp
5d                             ; 1e0c: pop rbp
c3                             ; 1e0d: ret
`,
  },

  // === 25. slot_15_dir_open at 0x1E20 (49 B <= 128 B) ===
  {
    name: "slot_15_dir_open",
    rva: 0x1e20,
    slotIndex: 15,
    unwind: "frame-rbp-ehandler",
    hex: `
55                             ; 1e20: push rbp
48 89 e5                       ; 1e21: mov rbp, rsp
48 83 e4 f0                    ; 1e24: and rsp, -16
48 83 ec 20                    ; 1e28: sub rsp, 0x20
e8 af 06 00 00                 ; 1e2c: call +0x06af                    -> 0x24e0 (path1_getattr)
48 85 c0                       ; 1e31: test rax, rax
78 16                          ; 1e34: js +22                          -> 0x1e4c (.ret)
f6 05 c3 3e 02 00 10           ; 1e36: test byte [rip + 0x23ec3], 0x10 -> 0x25D00 dwFileAttributes & DIRECTORY
74 0a                          ; 1e3d: jz +10                          -> 0x1e49 (.enotdir)
48 89 c7                       ; 1e3f: mov rdi, rax
e8 09 06 00 00                 ; 1e42: call +0x0609                    -> 0x2450 (dir_open_find)
eb 03                          ; 1e47: jmp +3                          -> 0x1e4c (.ret)
; .enotdir (0x1e49):
6a ec                          ; 1e49: push -20
58                             ; 1e4b: pop rax
; .ret (0x1e4c):
48 89 ec                       ; 1e4c: mov rsp, rbp
5d                             ; 1e4f: pop rbp
c3                             ; 1e50: ret
`,
  },

  // === 26. slot_16_dir_read at 0x1EF0 (114 B <= 128 B) ===
  {
    name: "slot_16_dir_read",
    rva: 0x1ef0,
    slotIndex: 16,
    unwind: "frame-rbp-ehandler",
    hex: `
55                             ; 1ef0: push rbp
48 89 e5                       ; 1ef1: mov rbp, rsp
48 83 e4 f0                    ; 1ef4: and rsp, -16
48 83 ec 40                    ; 1ef8: sub rsp, 0x40
48 89 75 f8                    ; 1efc: mov [rbp - 8], rsi              ; out
48 89 55 f0                    ; 1f00: mov [rbp - 16], rdx             ; len
e8 07 0e 00 00                 ; 1f04: call +0x0e07                    -> 0x2d10 (dir_read_prep)
48 85 c0                       ; 1f09: test rax, rax
7e 50                          ; 1f0c: jle +80                         -> 0x1f5e (.ret)
48 89 55 e8                    ; 1f0e: mov [rbp - 24], rdx             ; &dirFindData[dirSlot]
4c 89 45 e0                    ; 1f12: mov [rbp - 32], r8              ; &entry
83 f8 01                       ; 1f16: cmp eax, 1                      ; pending?
74 16                          ; 1f19: je +22                          -> 0x1f31 (.emit)
ff 15 a7 a1 01 00              ; 1f1b: call [rip + 0x1a1a7]            -> IAT[25] FindNextFileW (0x1C0C8)
85 c0                          ; 1f21: test eax, eax
75 0c                          ; 1f23: jnz +12                         -> 0x1f31 (.emit)
48 8b 45 e0                    ; 1f25: mov rax, [rbp - 32]
c6 40 0a 04                    ; 1f29: mov byte [rax + 10], 4          ; EOF
31 c0                          ; 1f2d: xor eax, eax
eb 2d                          ; 1f2f: jmp +45                         -> 0x1f5e (.ret)
; .emit (0x1f31):
48 8b 7d e8                    ; 1f31: mov rdi, [rbp - 24]
48 83 c7 2c                    ; 1f35: add rdi, 44                     ; cFileName
48 8b 75 f8                    ; 1f39: mov rsi, [rbp - 8]
48 8b 55 f0                    ; 1f3d: mov rdx, [rbp - 16]
b9 ff ff ff ff                 ; 1f41: mov ecx, -1
41 b8 01 00 00 00              ; 1f46: mov r8d, 1
e8 2f 04 00 00                 ; 1f4c: call +0x042f                    -> 0x2380 (emit_utf16_out)
48 85 c0                       ; 1f51: test rax, rax
79 08                          ; 1f54: jns +8                          -> 0x1f5e (.ret)
48 8b 55 e0                    ; 1f56: mov rdx, [rbp - 32]             ; &entry
c6 42 0a 02                    ; 1f5a: mov byte [rdx + 10], 2          ; keep pending on error so retry does not skip entry
; .ret (0x1f5e):
48 89 ec                       ; 1f5e: mov rsp, rbp
5d                             ; 1f61: pop rbp
c3                             ; 1f62: ret
`,
  },

  // === 27. slot_17_dir_close at 0x1FA0 (5 B <= 128 B) ===
  // host_dir_close(rdi=dh) -> tail jump to slot_3_close (0x1830)
  {
    name: "slot_17_dir_close",
    rva: 0x1fa0,
    slotIndex: 17,
    unwind: "leaf",
    hex: `
e9 8b f8 ff ff                 ; 1fa0: jmp -0x775                      -> 0x1830 (slot_3_close)
`,
  },

  // === 28. slot_18_mkdir at 0x1FB0 (54 B <= 128 B) ===
  {
    name: "slot_18_mkdir",
    rva: 0x1fb0,
    slotIndex: 18,
    unwind: "frame-rbp-ehandler",
    hex: `
55                             ; 1fb0: push rbp
48 89 e5                       ; 1fb1: mov rbp, rsp
48 83 e4 f0                    ; 1fb4: and rsp, -16
48 83 ec 20                    ; 1fb8: sub rsp, 0x20
48 8d 15 3d 39 02 00           ; 1fbc: lea rdx, [rip + 0x2393d]        -> 0x25900 (pathBuf1W)
e8 38 fc ff ff                 ; 1fc3: call -0x3c8                     -> 0x1c00 (utf8_to_pathW)
48 85 c0                       ; 1fc8: test rax, rax
78 14                          ; 1fcb: js +20                          -> 0x1fe1 (.ret)
48 8d 0d 2c 39 02 00           ; 1fcd: lea rcx, [rip + 0x2392c]        -> 0x25900
31 d2                          ; 1fd4: xor edx, edx
ff 15 fc a0 01 00              ; 1fd6: call [rip + 0x1a0fc]            -> IAT[27] CreateDirectoryW (0x1C0D8)
e8 ef fb ff ff                 ; 1fdc: call -0x411                     -> 0x1bd0 (win32_bool_ret)
; .ret (0x1fe1):
48 89 ec                       ; 1fe1: mov rsp, rbp
5d                             ; 1fe4: pop rbp
c3                             ; 1fe5: ret
`,
  },

  // === 29. slot_19_unlink at 0x2000 (79 B <= 128 B) ===
  {
    name: "slot_19_unlink",
    rva: 0x2000,
    slotIndex: 19,
    unwind: "frame-rbp-ehandler",
    hex: `
55                             ; 2000: push rbp
48 89 e5                       ; 2001: mov rbp, rsp
48 83 e4 f0                    ; 2004: and rsp, -16
48 83 ec 30                    ; 2008: sub rsp, 0x30
83 fa 01                       ; 200c: cmp edx, 1
77 36                          ; 200f: ja +54                          -> 0x2047 (.einval)
89 55 f8                       ; 2011: mov [rbp - 8], edx
48 8d 15 e5 38 02 00           ; 2014: lea rdx, [rip + 0x238e5]        -> 0x25900
e8 e0 fb ff ff                 ; 201b: call -0x420                     -> 0x1c00 (utf8_to_pathW)
48 85 c0                       ; 2020: test rax, rax
78 25                          ; 2023: js +37                          -> 0x204a (.ret)
48 8d 0d d4 38 02 00           ; 2025: lea rcx, [rip + 0x238d4]        -> 0x25900
83 7d f8 01                    ; 202c: cmp dword [rbp - 8], 1
74 08                          ; 2030: je +8                           -> 0x203a (.rmdir)
ff 15 a8 a0 01 00              ; 2032: call [rip + 0x1a0a8]            -> IAT[28] DeleteFileW (0x1C0E0)
eb 06                          ; 2038: jmp +6                          -> 0x2040 (.chk)
; .rmdir (0x203a):
ff 15 a8 a0 01 00              ; 203a: call [rip + 0x1a0a8]            -> IAT[29] RemoveDirectoryW (0x1C0E8)
; .chk (0x2040):
e8 8b fb ff ff                 ; 2040: call -0x475                     -> 0x1bd0 (win32_bool_ret)
eb 03                          ; 2045: jmp +3                          -> 0x204a (.ret)
; .einval (0x2047):
6a ea                          ; 2047: push -22
58                             ; 2049: pop rax
; .ret (0x204a):
48 89 ec                       ; 204a: mov rsp, rbp
5d                             ; 204d: pop rbp
c3                             ; 204e: ret
`,
  },

  // === 30. slot_20_rename at 0x2060 (58 B <= 128 B) ===
  {
    name: "slot_20_rename",
    rva: 0x2060,
    slotIndex: 20,
    unwind: "frame-rbp-ehandler",
    hex: `
55                             ; 2060: push rbp
48 89 e5                       ; 2061: mov rbp, rsp
48 83 e4 f0                    ; 2064: and rsp, -16
48 83 ec 20                    ; 2068: sub rsp, 0x20
e8 bf 04 00 00                 ; 206c: call +0x04bf                    -> 0x2530 (utf8_to_path2W)
48 85 c0                       ; 2071: test rax, rax
78 1f                          ; 2074: js +31                          -> 0x2095 (.ret)
48 8d 0d 83 38 02 00           ; 2076: lea rcx, [rip + 0x23883]        -> 0x25900
48 8d 15 7c 3a 02 00           ; 207d: lea rdx, [rip + 0x23a7c]        -> 0x25B00
41 b8 01 00 00 00              ; 2084: mov r8d, 1
ff 15 60 a0 01 00              ; 208a: call [rip + 0x1a060]            -> IAT[30] MoveFileExW (0x1C0F0)
e8 3b fb ff ff                 ; 2090: call -0x4c5                     -> 0x1bd0 (win32_bool_ret)
; .ret (0x2095):
48 89 ec                       ; 2095: mov rsp, rbp
5d                             ; 2098: pop rbp
c3                             ; 2099: ret
`,
  },

  // === 31. slot_21_link at 0x20D0 (89 B <= 128 B) ===
  {
    name: "slot_21_link",
    rva: 0x20d0,
    slotIndex: 21,
    unwind: "frame-rbp-ehandler",
    hex: `
55                             ; 20d0: push rbp
48 89 e5                       ; 20d1: mov rbp, rsp
48 83 e4 f0                    ; 20d4: and rsp, -16
48 83 ec 30                    ; 20d8: sub rsp, 0x30
44 89 45 f8                    ; 20dc: mov [rbp - 8], r8d              ; sym
e8 4b 04 00 00                 ; 20e0: call +0x044b                    -> 0x2530 (utf8_to_path2W)
48 85 c0                       ; 20e5: test rax, rax
78 3a                          ; 20e8: js +58                          -> 0x2124 (.ret)
48 8d 0d 0f 3a 02 00           ; 20ea: lea rcx, [rip + 0x23a0f]        -> 0x25B00 (newW)
48 8d 15 08 38 02 00           ; 20f1: lea rdx, [rip + 0x23808]        -> 0x25900 (oldW)
83 7d f8 00                    ; 20f8: cmp dword [rbp - 8], 0
75 0d                          ; 20fc: jne +13                         -> 0x210b (.sym)
45 31 c0                       ; 20fe: xor r8d, r8d
ff 15 f1 9f 01 00              ; 2101: call [rip + 0x19ff1]            -> IAT[31] CreateHardLinkW (0x1C0F8)
85 c0                          ; 2107: test eax, eax
eb 0e                          ; 2109: jmp +14                         -> 0x2119 (.chk)
; .sym (0x210b):
41 b8 02 00 00 00              ; 210b: mov r8d, 2
ff 15 e9 9f 01 00              ; 2111: call [rip + 0x19fe9]            -> IAT[32] CreateSymbolicLinkW (0x1C100)
84 c0                          ; 2117: test al, al
; .chk (0x2119):
74 04                          ; 2119: jz +4                           -> 0x211f (.err)
31 c0                          ; 211b: xor eax, eax
eb 05                          ; 211d: jmp +5                          -> 0x2124 (.ret)
; .err (0x211f):
e8 bc fa ff ff                 ; 211f: call -0x544                     -> 0x1be0 (win32_err_ret)
; .ret (0x2124):
48 89 ec                       ; 2124: mov rsp, rbp
5d                             ; 2127: pop rbp
c3                             ; 2128: ret
`,
  },

  // === 32. slot_22_utimes at 0x2160 (125 B <= 128 B) ===
  {
    name: "slot_22_utimes",
    rva: 0x2160,
    slotIndex: 22,
    unwind: "frame-rbp-ehandler",
    hex: `
55                             ; 2160: push rbp
48 89 e5                       ; 2161: mov rbp, rsp
48 83 e4 f0                    ; 2164: and rsp, -16
48 83 ec 50                    ; 2168: sub rsp, 0x50
48 89 55 f8                    ; 216c: mov [rbp - 8], rdx
48 89 4d f0                    ; 2170: mov [rbp - 16], rcx
48 8d 15 85 37 02 00           ; 2174: lea rdx, [rip + 0x23785]        -> 0x25900 (pathBuf1W)
e8 80 fa ff ff                 ; 217b: call -0x580                     -> 0x1c00 (utf8_to_pathW)
48 85 c0                       ; 2180: test rax, rax
78 53                          ; 2183: js +83                          -> 0x21d8 (.ret)
48 8b 7d f8                    ; 2185: mov rdi, [rbp - 8]
48 8b 75 f0                    ; 2189: mov rsi, [rbp - 16]
e8 de 09 00 00                 ; 218d: call +0x09de                    -> 0x2b70 (store_utimes_ft)
c7 44 24 20 03 00 00 00        ; 2192: mov dword [rsp + 0x20], 3
c7 44 24 28 00 00 00 02        ; 219a: mov dword [rsp + 0x28], 0x2000000
48 83 64 24 30 00              ; 21a2: and qword [rsp + 0x30], 0
48 8d 0d 51 37 02 00           ; 21a8: lea rcx, [rip + 0x23751]        -> 0x25900
ba 00 01 00 00                 ; 21af: mov edx, 0x100
41 b8 07 00 00 00              ; 21b4: mov r8d, 7
45 31 c9                       ; 21ba: xor r9d, r9d
ff 15 dd 9e 01 00              ; 21bd: call [rip + 0x19edd]            -> IAT[20] CreateFileW (0x1C0A0)
48 83 f8 ff                    ; 21c3: cmp rax, -1
74 0a                          ; 21c7: je +10                          -> 0x21d3 (.err)
48 89 c7                       ; 21c9: mov rdi, rax
e8 a5 03 00 00                 ; 21cc: call +0x03a5                    -> 0x2576 (utimes_apply)
eb 05                          ; 21d1: jmp +5                          -> 0x21d8 (.ret)
; .err (0x21d3):
e8 08 fa ff ff                 ; 21d3: call -0x5f8                     -> 0x1be0 (win32_err_ret)
; .ret (0x21d8):
48 89 ec                       ; 21d8: mov rsp, rbp
5d                             ; 21db: pop rbp
c3                             ; 21dc: ret
`,
  },

  // === 33. slot_23_getcwd at 0x2220 (107 B <= 128 B) ===
  {
    name: "slot_23_getcwd",
    rva: 0x2220,
    slotIndex: 23,
    unwind: "frame-rbp-ehandler",
    hex: `
55                             ; 2220: push rbp
48 89 e5                       ; 2221: mov rbp, rsp
48 83 e4 f0                    ; 2224: and rsp, -16
48 83 ec 50                    ; 2228: sub rsp, 0x50
48 89 7d f8                    ; 222c: mov [rbp - 8], rdi
48 89 75 f0                    ; 2230: mov [rbp - 16], rsi
48 89 f2                       ; 2234: mov rdx, rsi
48 89 fe                       ; 2237: mov rsi, rdi
e8 01 f5 ff ff                 ; 223a: call -0xaff                     -> 0x1740 (check_out_buf)
48 85 c0                       ; 223f: test rax, rax
75 42                          ; 2242: jnz +66                         -> 0x2286 (.ret)
b9 ff 00 00 00                 ; 2244: mov ecx, 255
48 8d 15 b0 36 02 00           ; 2249: lea rdx, [rip + 0x236b0]        -> 0x25900 (pathBuf1W)
ff 15 ba 9e 01 00              ; 2250: call [rip + 0x19eba]            -> IAT[34] GetCurrentDirectoryW (0x1C110)
85 c0                          ; 2256: test eax, eax
74 27                          ; 2258: jz +39                          -> 0x2281 (.err)
3d ff 00 00 00                 ; 225a: cmp eax, 255
77 1b                          ; 225f: ja +27                          -> 0x227c (.erange)
48 8d 3d 98 36 02 00           ; 2261: lea rdi, [rip + 0x23698]        -> 0x25900
48 8b 75 f8                    ; 2268: mov rsi, [rbp - 8]
48 8b 55 f0                    ; 226c: mov rdx, [rbp - 16]
89 c1                          ; 2270: mov ecx, eax
45 31 c0                       ; 2272: xor r8d, r8d
e8 06 01 00 00                 ; 2275: call +0x0106                    -> 0x2380 (emit_utf16_out)
eb 0a                          ; 227a: jmp +10                         -> 0x2286 (.ret)
; .erange (0x227c):
6a de                          ; 227c: push -34
58                             ; 227e: pop rax
eb 05                          ; 227f: jmp +5                          -> 0x2286 (.ret)
; .err (0x2281):
e8 5a f9 ff ff                 ; 2281: call -0x6a6                     -> 0x1be0 (win32_err_ret)
; .ret (0x2286):
48 89 ec                       ; 2286: mov rsp, rbp
5d                             ; 2289: pop rbp
c3                             ; 228a: ret
`,
  },

  // === 34. slot_24_chmod at 0x22A0 (77 B <= 128 B) ===
  {
    name: "slot_24_chmod",
    rva: 0x22a0,
    slotIndex: 24,
    unwind: "frame-rbp-ehandler",
    hex: `
55                             ; 22a0: push rbp
48 89 e5                       ; 22a1: mov rbp, rsp
48 83 e4 f0                    ; 22a4: and rsp, -16
48 83 ec 30                    ; 22a8: sub rsp, 0x30
89 55 f8                       ; 22ac: mov [rbp - 8], edx
e8 2c 02 00 00                 ; 22af: call +0x022c                    -> 0x24e0 (path1_getattr)
48 85 c0                       ; 22b4: test rax, rax
78 27                          ; 22b7: js +39                          -> 0x22e0 (.ret)
8b 15 41 3a 02 00              ; 22b9: mov edx, [rip + 0x23a41]        -> 0x25D00
83 e2 fe                       ; 22bf: and edx, -2
f7 45 f8 80 00 00 00           ; 22c2: test dword [rbp - 8], 0x80
75 03                          ; 22c9: jnz +3
83 ca 01                       ; 22cb: or edx, 1
48 8d 0d 2b 36 02 00           ; 22ce: lea rcx, [rip + 0x2362b]        -> 0x25900
ff 15 3d 9e 01 00              ; 22d5: call [rip + 0x19e3d]            -> IAT[35] SetFileAttributesW (0x1C118)
e8 f0 f8 ff ff                 ; 22db: call -0x710                     -> 0x1bd0 (win32_bool_ret)
; .ret (0x22e0):
48 89 ec                       ; 22e0: mov rsp, rbp
5d                             ; 22e3: pop rbp
c3                             ; 22e4: ret
`,
  },

  // === 35. slot_25_seek at 0x2320 (79 B <= 128 B) ===
  {
    name: "slot_25_seek",
    rva: 0x2320,
    slotIndex: 25,
    unwind: "frame-rbp-ehandler",
    hex: `
55                             ; 2320: push rbp
48 89 e5                       ; 2321: mov rbp, rsp
48 83 e4 f0                    ; 2324: and rsp, -16
48 83 ec 30                    ; 2328: sub rsp, 0x30
83 fa 02                       ; 232c: cmp edx, 2
77 31                          ; 232f: ja +49                          -> 0x2362 (.einval)
41 ba 02 00 00 00              ; 2331: mov r10d, 2
e8 84 05 00 00                 ; 2337: call +0x0584                    -> 0x28c0 (handle_resolve_rw)
48 85 c9                       ; 233c: test rcx, rcx
74 26                          ; 233f: jz +38                          -> 0x2367 (.ebadf)
41 89 d1                       ; 2341: mov r9d, edx
48 89 f2                       ; 2344: mov rdx, rsi
4c 8d 45 f8                    ; 2347: lea r8, [rbp - 8]
ff 15 57 9d 01 00              ; 234b: call [rip + 0x19d57]            -> IAT[21] SetFilePointerEx (0x1C0A8)
85 c0                          ; 2351: test eax, eax
74 06                          ; 2353: jz +6                           -> 0x235b (.err)
48 8b 45 f8                    ; 2355: mov rax, [rbp - 8]
eb 0f                          ; 2359: jmp +15                         -> 0x236a (.ret)
; .err (0x235b):
e8 80 f8 ff ff                 ; 235b: call -0x780                     -> 0x1be0 (win32_err_ret)
eb 08                          ; 2360: jmp +8                          -> 0x236a (.ret)
; .einval (0x2362):
6a ea                          ; 2362: push -22
58                             ; 2364: pop rax
eb 03                          ; 2365: jmp +3                          -> 0x236a (.ret)
; .ebadf (0x2367):
6a f7                          ; 2367: push -9
58                             ; 2369: pop rax
; .ret (0x236a):
48 89 ec                       ; 236a: mov rsp, rbp
5d                             ; 236d: pop rbp
c3                             ; 236e: ret
`,
  },

  // === 36. emit_utf16_out at 0x2380 (88 B <= 128 B) ===
  // Shared OS helper for host_dir_read & host_getcwd:
  // Input: rdi=srcW, rsi=out (check_out_buf verified), rdx=outLen, ecx=cchWideChar (-1 for NUL-term), r8d=appendNl (0 or 1).
  {
    name: "emit_utf16_out",
    rva: 0x2380,
    slotIndex: -1,
    unwind: "frame-rbp",
    hex: `
55                             ; 2380: push rbp
48 89 e5                       ; 2381: mov rbp, rsp
48 83 e4 f0                    ; 2384: and rsp, -16
48 83 ec 60                    ; 2388: sub rsp, 0x60                   ; keep [rsp+0x38] disjoint from [rbp-20]
48 89 75 f8                    ; 238c: mov [rbp - 8], rsi              ; out
48 89 55 f0                    ; 2390: mov [rbp - 16], rdx             ; outLen
44 89 45 ec                    ; 2394: mov [rbp - 20], r8d             ; appendNl
49 89 f8                       ; 2398: mov r8, rdi                     ; lpWideCharStr
41 89 c9                       ; 239b: mov r9d, ecx                    ; cchWideChar
b9 e9 fd 00 00                 ; 239e: mov ecx, 65001                  ; CP_UTF8
31 d2                          ; 23a3: xor edx, edx
48 8d 05 54 39 02 00           ; 23a5: lea rax, [rip + 0x23954]        -> 0x25D00 (findScratchW)
48 89 44 24 20                 ; 23ac: mov [rsp + 0x20], rax
c7 44 24 28 00 02 00 00        ; 23b1: mov dword [rsp + 0x28], 512
48 83 64 24 30 00              ; 23b9: and qword [rsp + 0x30], 0
48 83 64 24 38 00              ; 23bf: and qword [rsp + 0x38], 0
ff 15 85 9c 01 00              ; 23c5: call [rip + 0x19c85]            -> IAT[10] WideCharToMultiByte (0x1C050)
48 8b 7d f8                    ; 23cb: mov rdi, [rbp - 8]              ; out
48 8b 75 f0                    ; 23cf: mov rsi, [rbp - 16]             ; outLen
8b 55 ec                       ; 23d3: mov edx, [rbp - 20]             ; appendNl
e8 25 0a 00 00                 ; 23d6: call +0x0a25                    -> 0x2e00 (copy_utf8_out)
48 89 ec                       ; 23db: mov rsp, rbp
5d                             ; 23de: pop rbp
c3                             ; 23df: ret
`,
  },

  // === 37. alloc_or_close_file at 0x2420 (44 B <= 128 B) ===
  {
    name: "alloc_or_close_file",
    rva: 0x2420,
    slotIndex: -1,
    unwind: "frame-rbp",
    hex: `
55                             ; 2420: push rbp
48 89 e5                       ; 2421: mov rbp, rsp
48 83 e4 f0                    ; 2424: and rsp, -16
48 83 ec 20                    ; 2428: sub rsp, 0x20
be 01 00 00 00                 ; 242c: mov esi, 1                      ; active = 1 (file)
e8 2a 05 00 00                 ; 2431: call +0x052a                    -> 0x2960 (handle_alloc)
48 85 c0                       ; 2436: test rax, rax
79 0c                          ; 2439: jns +12                         -> 0x2447 (.ret)
48 89 f9                       ; 243b: mov rcx, rdi
ff 15 1c 9c 01 00              ; 243e: call [rip + 0x19c1c]            -> IAT[12] CloseHandle (0x1C060)
6a e8                          ; 2444: push -24
58                             ; 2446: pop rax                         ; -EMFILE
; .ret (0x2447):
48 89 ec                       ; 2447: mov rsp, rbp
5d                             ; 244a: pop rbp
c3                             ; 244b: ret
`,
  },

  // === 38. dir_open_find at 0x2450 (114 B <= 128 B) ===
  {
    name: "dir_open_find",
    rva: 0x2450,
    slotIndex: -1,
    unwind: "frame-rbp",
    hex: `
55                             ; 2450: push rbp
48 89 e5                       ; 2451: mov rbp, rsp
48 83 e4 f0                    ; 2454: and rsp, -16
48 83 ec 30                    ; 2458: sub rsp, 0x30
48 89 f8                       ; 245c: mov rax, rdi                    ; wcharLen
48 8d 3d 9a 34 02 00           ; 245f: lea rdi, [rip + 0x2349a]        -> 0x25900 (pathBuf1W)
e8 55 08 00 00                 ; 2466: call +0x0855                    -> 0x2cc0 (append_dir_wildcard)
e8 30 07 00 00                 ; 246b: call +0x0730                    -> 0x2ba0 (dir_slot_alloc)
48 85 c0                       ; 2470: test rax, rax
78 48                          ; 2473: js +72                          -> 0x24bd (.ret)
48 89 45 f8                    ; 2475: mov [rbp - 8], rax              ; save dirSlot
48 8d 0d 80 34 02 00           ; 2479: lea rcx, [rip + 0x23480]        -> 0x25900 (pathBuf1W)
ff 15 3a 9c 01 00              ; 2480: call [rip + 0x19c3a]            -> IAT[24] FindFirstFileW (0x1C0C0)
48 83 f8 ff                    ; 2486: cmp rax, -1
74 24                          ; 248a: je +36                          -> 0x24b0 (.free_err)
48 89 c7                       ; 248c: mov rdi, rax
be 02 00 00 00                 ; 248f: mov esi, 2                      ; active = 2 (dir pending)
48 8b 55 f8                    ; 2494: mov rdx, [rbp - 8]              ; dirSlot
e8 c3 04 00 00                 ; 2498: call +0x04c3                    -> 0x2960 (handle_alloc)
48 85 c0                       ; 249d: test rax, rax
79 1b                          ; 24a0: jns +27                         -> 0x24bd (.ret)
48 89 f9                       ; 24a2: mov rcx, rdi
ff 15 25 9c 01 00              ; 24a5: call [rip + 0x19c25]            -> IAT[26] FindClose (0x1C0D0)
6a e8                          ; 24ab: push -24
58                             ; 24ad: pop rax
eb 05                          ; 24ae: jmp +5                          -> 0x24b5 (.free_slot)
; .free_err (0x24b0):
e8 2b f7 ff ff                 ; 24b0: call -0x8d5                     -> 0x1be0 (win32_err_ret)
; .free_slot (0x24b5):
8b 7d f8                       ; 24b5: mov edi, [rbp - 8]
e8 93 09 00 00                 ; 24b8: call +0x0993                    -> 0x2e50 (dir_slot_free)
; .ret (0x24bd):
48 89 ec                       ; 24bd: mov rsp, rbp
5d                             ; 24c0: pop rbp
c3                             ; 24c1: ret
`,
  },

  // === 39. path1_getattr at 0x24E0 (75 B <= 128 B) ===
  {
    name: "path1_getattr",
    rva: 0x24e0,
    slotIndex: -1,
    unwind: "frame-rbp",
    hex: `
55                             ; 24e0: push rbp
48 89 e5                       ; 24e1: mov rbp, rsp
48 83 e4 f0                    ; 24e4: and rsp, -16
48 83 ec 30                    ; 24e8: sub rsp, 0x30
48 8d 15 0d 34 02 00           ; 24ec: lea rdx, [rip + 0x2340d]        -> 0x25900 (pathBuf1W)
e8 08 f7 ff ff                 ; 24f3: call -0x8f8                     -> 0x1c00 (utf8_to_pathW)
48 85 c0                       ; 24f8: test rax, rax
78 29                          ; 24fb: js +41                          -> 0x2526 (.ret)
48 89 45 f8                    ; 24fd: mov [rbp - 8], rax              ; save wcharLen
48 8d 0d f8 33 02 00           ; 2501: lea rcx, [rip + 0x233f8]        -> 0x25900
31 d2                          ; 2508: xor edx, edx
4c 8d 05 ef 37 02 00           ; 250a: lea r8, [rip + 0x237ef]         -> 0x25D00
ff 15 a1 9b 01 00              ; 2511: call [rip + 0x19ba1]            -> IAT[23] GetFileAttributesExW (0x1C0B8)
85 c0                          ; 2517: test eax, eax
74 06                          ; 2519: jz +6                           -> 0x2521 (.err)
48 8b 45 f8                    ; 251b: mov rax, [rbp - 8]
eb 05                          ; 251f: jmp +5                          -> 0x2526 (.ret)
; .err (0x2521):
e8 ba f6 ff ff                 ; 2521: call -0x946                     -> 0x1be0 (win32_err_ret)
; .ret (0x2526):
48 89 ec                       ; 2526: mov rsp, rbp
5d                             ; 2529: pop rbp
c3                             ; 252a: ret
`,
  },

  // === 40. utf8_to_path2W at 0x2530 (62 B <= 128 B) ===
  {
    name: "utf8_to_path2W",
    rva: 0x2530,
    slotIndex: -1,
    unwind: "frame-rbp",
    hex: `
55                             ; 2530: push rbp
48 89 e5                       ; 2531: mov rbp, rsp
48 83 e4 f0                    ; 2534: and rsp, -16
48 83 ec 30                    ; 2538: sub rsp, 0x30
48 89 55 f8                    ; 253c: mov [rbp - 8], rdx
48 89 4d f0                    ; 2540: mov [rbp - 16], rcx
48 8d 15 b5 33 02 00           ; 2544: lea rdx, [rip + 0x233b5]        -> 0x25900
e8 b0 f6 ff ff                 ; 254b: call -0x950                     -> 0x1c00 (utf8_to_pathW)
48 85 c0                       ; 2550: test rax, rax
78 14                          ; 2553: js +20                          -> 0x2569 (.ret)
48 8b 7d f8                    ; 2555: mov rdi, [rbp - 8]
48 8b 75 f0                    ; 2559: mov rsi, [rbp - 16]
48 8d 15 9c 35 02 00           ; 255d: lea rdx, [rip + 0x2359c]        -> 0x25B00
e8 97 f6 ff ff                 ; 2564: call -0x969                     -> 0x1c00 (utf8_to_pathW)
; .ret (0x2569):
48 89 ec                       ; 2569: mov rsp, rbp
5d                             ; 256c: pop rbp
c3                             ; 256d: ret
`,
  },

  // === 41. utimes_apply at 0x2576 (64 B <= 128 B) ===
  // Continuation of slot_22_utimes: rdi = hFile, [0x25D00]=ftA, [0x25D08]=ftM. Calls SetFileTime + CloseHandle.
  {
    name: "utimes_apply",
    rva: 0x2576,
    slotIndex: -1,
    unwind: "frame-rbp",
    hex: `
55                             ; 2576: push rbp
48 89 e5                       ; 2577: mov rbp, rsp
48 83 e4 f0                    ; 257a: and rsp, -16
48 83 ec 30                    ; 257e: sub rsp, 0x30
48 89 7d f8                    ; 2582: mov [rbp - 8], rdi              ; hFile
48 89 f9                       ; 2586: mov rcx, rdi
31 d2                          ; 2589: xor edx, edx                    ; lpCreationTime = NULL
4c 8d 05 6e 37 02 00           ; 258b: lea r8, [rip + 0x2376e]         -> 0x25D00 (&ftA)
4c 8d 0d 6f 37 02 00           ; 2592: lea r9, [rip + 0x2376f]         -> 0x25D08 (&ftM)
ff 15 69 9b 01 00              ; 2599: call [rip + 0x19b69]            -> IAT[33] SetFileTime (0x1C108)
89 45 f4                       ; 259f: mov [rbp - 12], eax
48 8b 4d f8                    ; 25a2: mov rcx, [rbp - 8]
ff 15 b4 9a 01 00              ; 25a6: call [rip + 0x19ab4]            -> IAT[12] CloseHandle (0x1C060)
83 7d f4 00                    ; 25ac: cmp dword [rbp - 12], 0
74 04                          ; 25b0: je +4                           -> 0x25b6 (.err)
31 c0                          ; 25b2: xor eax, eax
eb 05                          ; 25b4: jmp +5                          -> 0x25bb (.ret)
; .err (0x25b6):
e8 25 f6 ff ff                 ; 25b6: call -0x9db                     -> 0x1be0 (win32_err_ret)
; .ret (0x25bb):
48 89 ec                       ; 25bb: mov rsp, rbp
5d                             ; 25be: pop rbp
c3                             ; 25bf: ret
`,
  },

  // === SELF-VERIFIED PURE LEAF HELPERS (0x2800..0x2DF0, ZERO OS IAT CALLS, ZERO RSP TOUCHES) ===

  // === S1. xlate_win32_err_fs at 0x2800 (self_verified, leaf) ===
  {
    name: "xlate_win32_err_fs",
    rva: 0x2800,
    slotIndex: -1,
    unwind: "leaf",
    kind: "self_verified",
    hex: `
83 f8 02                       ; 2800: cmp eax, 2
74 05                          ; 2803: je +5
83 f8 03                       ; 2805: cmp eax, 3
75 08                          ; 2808: jne +8
48 c7 c0 fe ff ff ff c3        ; 280a: mov rax, -2; ret                ; -ENOENT
83 f8 05                       ; 2812: cmp eax, 5
74 05                          ; 2815: je +5
83 f8 20                       ; 2817: cmp eax, 32
75 08                          ; 281a: jne +8
48 c7 c0 f3 ff ff ff c3        ; 281c: mov rax, -13; ret               ; -EACCES
83 f8 06                       ; 2824: cmp eax, 6
75 08                          ; 2827: jne +8
48 c7 c0 f7 ff ff ff c3        ; 2829: mov rax, -9; ret                ; -EBADF
83 f8 08                       ; 2831: cmp eax, 8
74 05                          ; 2834: je +5
83 f8 0e                       ; 2836: cmp eax, 14
75 08                          ; 2839: jne +8
48 c7 c0 f4 ff ff ff c3        ; 283b: mov rax, -12; ret               ; -ENOMEM
83 f8 50                       ; 2843: cmp eax, 80
74 07                          ; 2846: je +7
3d b7 00 00 00                 ; 2848: cmp eax, 183
75 08                          ; 284d: jne +8
48 c7 c0 ef ff ff ff c3        ; 284f: mov rax, -17; ret               ; -EEXIST
83 f8 57                       ; 2857: cmp eax, 87
74 05                          ; 285a: je +5
83 f8 7b                       ; 285c: cmp eax, 123
75 08                          ; 285f: jne +8
48 c7 c0 ea ff ff ff c3        ; 2861: mov rax, -22; ret               ; -EINVAL
83 f8 6d                       ; 2869: cmp eax, 109
74 07                          ; 286c: je +7
3d e8 00 00 00                 ; 286e: cmp eax, 232
75 08                          ; 2873: jne +8
48 c7 c0 e0 ff ff ff c3        ; 2875: mov rax, -32; ret               ; -EPIPE
83 f8 70                       ; 287d: cmp eax, 112
75 08                          ; 2880: jne +8
48 c7 c0 e4 ff ff ff c3        ; 2882: mov rax, -28; ret               ; -ENOSPC
3d 91 00 00 00                 ; 288a: cmp eax, 145
75 08                          ; 288f: jne +8
48 c7 c0 d9 ff ff ff c3        ; 2891: mov rax, -39; ret               ; -ENOTEMPTY
3d 0b 01 00 00                 ; 2899: cmp eax, 267
75 08                          ; 289e: jne +8
48 c7 c0 ec ff ff ff c3        ; 28a0: mov rax, -20; ret               ; -ENOTDIR
48 c7 c0 fb ff ff ff c3        ; 28a8: mov rax, -5; ret                ; -EIO
`,
  },

  // === S2. handle_resolve_rw at 0x28C0 (self_verified, leaf) ===
  {
    name: "handle_resolve_rw",
    rva: 0x28c0,
    slotIndex: -1,
    unwind: "leaf",
    kind: "self_verified",
    hex: `
31 c9                          ; 28c0: xor ecx, ecx
45 31 db                       ; 28c2: xor r11d, r11d
48 83 ff 02                    ; 28c5: cmp rdi, 2
77 37                          ; 28c9: ja +55                          -> 0x2902 (.tbl)
41 83 fa 00                    ; 28cb: cmp r10d, 0
75 0e                          ; 28cf: jne +14                         -> 0x28df
48 85 ff                       ; 28d1: test rdi, rdi
75 2b                          ; 28d4: jnz +43                         -> 0x2901 (.ret0)
48 8b 0d 23 17 02 00           ; 28d6: mov rcx, [rip + 0x21723]        -> 0x24000 (hStdin)
eb 16                          ; 28dd: jmp +22                         -> 0x28f5 (.chk_std)
41 83 fa 01                    ; 28df: cmp r10d, 1
75 1c                          ; 28e3: jne +28                         -> 0x2901 (.ret0)
48 85 ff                       ; 28e5: test rdi, rdi
74 17                          ; 28e8: jz +23                          -> 0x2901 (.ret0)
48 8d 05 0f 17 02 00           ; 28ea: lea rax, [rip + 0x2170f]        -> 0x24000
48 8b 0c f8                    ; 28f1: mov rcx, [rax + rdi*8]
; .chk_std (0x28f5):
48 8d 41 01                    ; 28f5: lea rax, [rcx + 1]
48 83 f8 01                    ; 28f9: cmp rax, 1
77 02                          ; 28fd: ja +2                           -> 0x2901
31 c9                          ; 28ff: xor ecx, ecx
; .ret0 (0x2901):
c3                             ; 2901: ret
; .tbl (0x2902):
48 89 f8                       ; 2902: mov rax, rdi
48 c1 e8 20                    ; 2905: shr rax, 32
85 c0                          ; 2909: test eax, eax
75 4e                          ; 290b: jnz +78                         -> 0x295b (.bad)
0f b7 c7                       ; 290d: movzx eax, di
83 f8 03                       ; 2910: cmp eax, 3
72 46                          ; 2913: jb +70                          -> 0x295b (.bad)
3d 00 04 00 00                 ; 2915: cmp eax, 1024
73 3f                          ; 291a: jae +63                         -> 0x295b (.bad)
c1 e0 04                       ; 291c: shl eax, 4
4c 8d 05 da 36 02 00           ; 291f: lea r8, [rip + 0x236da]         -> 0x26000 (handleTable)
49 01 c0                       ; 2926: add r8, rax
89 f8                          ; 2929: mov eax, edi
c1 e8 10                       ; 292b: shr eax, 16
66 41 39 40 08                 ; 292e: cmp word [r8 + 8], ax
75 26                          ; 2933: jne +38                         -> 0x295b (.bad)
41 0f b6 40 0a                 ; 2935: movzx eax, byte [r8 + 10]
41 83 fa 03                    ; 293a: cmp r10d, 3
74 0e                          ; 293e: je +14                          -> 0x294e (.dir)
83 f8 01                       ; 2940: cmp eax, 1
75 16                          ; 2943: jne +22                         -> 0x295b (.bad)
45 0f b6 58 0b                 ; 2945: movzx r11d, byte [r8 + 11]
49 8b 08                       ; 294a: mov rcx, [r8]
c3                             ; 294d: ret
; .dir (0x294e):
83 f8 02                       ; 294e: cmp eax, 2
72 08                          ; 2951: jb +8                           -> 0x295b (.bad)
45 8b 58 0c                    ; 2953: mov r11d, [r8 + 12]
49 8b 08                       ; 2957: mov rcx, [r8]
c3                             ; 295a: ret
; .bad (0x295b):
31 c9                          ; 295b: xor ecx, ecx
c3                             ; 295d: ret
`,
  },

  // === S3. handle_alloc at 0x2960 (self_verified, leaf) ===
  {
    name: "handle_alloc",
    rva: 0x2960,
    slotIndex: -1,
    unwind: "leaf",
    kind: "self_verified",
    hex: `
4c 8d 05 99 36 02 00           ; 2960: lea r8, [rip + 0x23699]         -> 0x26000 (handleTable)
b9 03 00 00 00                 ; 2967: mov ecx, 3
; .scan (0x296c):
89 c8                          ; 296c: mov eax, ecx
c1 e0 04                       ; 296e: shl eax, 4
41 80 7c 00 0a 00              ; 2971: cmp byte [r8 + rax + 10], 0
74 12                          ; 2977: je +18                          -> 0x298b (.found)
ff c1                          ; 2979: inc ecx
81 f9 00 04 00 00              ; 297b: cmp ecx, 1024
72 e9                          ; 2981: jb -23                          -> 0x296c (.scan)
48 c7 c0 e8 ff ff ff c3        ; 2983: mov rax, -24; ret               ; -EMFILE
; .found (0x298b):
49 89 3c 00                    ; 298b: mov [r8 + rax], rdi
41 88 74 00 0a                 ; 298f: mov byte [r8 + rax + 10], sil
83 fe 01                       ; 2994: cmp esi, 1
75 07                          ; 2997: jne +7                          -> 0x29a0
41 88 54 00 0b                 ; 2999: mov byte [r8 + rax + 11], dl
eb 05                          ; 299e: jmp +5                          -> 0x29a5
41 89 54 00 0c                 ; 29a0: mov dword [r8 + rax + 12], edx
41 0f b7 54 00 08              ; 29a5: movzx edx, word [r8 + rax + 8]
85 d2                          ; 29ab: test edx, edx
75 0b                          ; 29ad: jnz +11                         -> 0x29ba
ba 01 00 00 00                 ; 29af: mov edx, 1
66 41 89 54 00 08              ; 29b4: mov word [r8 + rax + 8], dx
c1 e2 10                       ; 29ba: shl edx, 16
09 ca                          ; 29bd: or edx, ecx
89 d0                          ; 29bf: mov eax, edx
c3                             ; 29c1: ret
`,
  },

  // === S4. handle_detach_full at 0x29D0 (self_verified, leaf) ===
  {
    name: "handle_detach_full",
    rva: 0x29d0,
    slotIndex: -1,
    unwind: "leaf",
    kind: "self_verified",
    hex: `
48 89 f8                       ; 29d0: mov rax, rdi
48 c1 e8 20                    ; 29d3: shr rax, 32
85 c0                          ; 29d7: test eax, eax
75 54                          ; 29d9: jnz +84                         -> 0x2a2f (.bad)
0f b7 cf                       ; 29db: movzx ecx, di
83 f9 03                       ; 29de: cmp ecx, 3
72 4c                          ; 29e1: jb +76                          -> 0x2a2f (.bad)
81 f9 00 04 00 00              ; 29e3: cmp ecx, 1024
73 44                          ; 29e9: jae +68                         -> 0x2a2f (.bad)
c1 e1 04                       ; 29eb: shl ecx, 4
4c 8d 05 0b 36 02 00           ; 29ee: lea r8, [rip + 0x2360b]         -> 0x26000
45 0f b6 54 08 0a              ; 29f5: movzx r10d, byte [r8 + rcx + 10]
45 85 d2                       ; 29fb: test r10d, r10d
74 2f                          ; 29fe: jz +47                          -> 0x2a2f (.bad)
89 f8                          ; 2a00: mov eax, edi
c1 e8 10                       ; 2a02: shr eax, 16
66 41 39 44 08 08              ; 2a05: cmp word [r8 + rcx + 8], ax
75 22                          ; 2a0b: jne +34                         -> 0x2a2f (.bad)
45 8b 5c 08 0c                 ; 2a0d: mov r11d, [r8 + rcx + 12]
4d 8b 0c 08                    ; 2a12: mov r9, [r8 + rcx]
41 c6 44 08 0a 00              ; 2a16: mov byte [r8 + rcx + 10], 0
ff c0                          ; 2a1c: inc eax
66 85 c0                       ; 2a1e: test ax, ax
75 02                          ; 2a21: jnz +2
ff c0                          ; 2a23: inc eax
66 41 89 44 08 08              ; 2a25: mov word [r8 + rcx + 8], ax
4c 89 c8                       ; 2a2b: mov rax, r9
c3                             ; 2a2e: ret
; .bad (0x2a2f):
31 c0                          ; 2a2f: xor eax, eax
c3                             ; 2a31: ret
`,
  },

  // === S5. open_flags_xlate at 0x2A40 (self_verified, leaf) ===
  {
    name: "open_flags_xlate",
    rva: 0x2a40,
    slotIndex: -1,
    unwind: "leaf",
    kind: "self_verified",
    hex: `
f7 c7 0c fe ff ff              ; 2a40: test edi, ~0x1f3
75 72                          ; 2a46: jnz +114                        -> 0x2aba (.einval)
89 f8                          ; 2a48: mov eax, edi
83 e0 03                       ; 2a4a: and eax, 3
85 c0                          ; 2a4d: test eax, eax
74 69                          ; 2a4f: jz +105                         -> 0x2aba (.einval)
31 c9                          ; 2a51: xor ecx, ecx
a8 01                          ; 2a53: test al, 1
74 06                          ; 2a55: jz +6
81 c9 00 00 00 80              ; 2a57: or ecx, 0x80000000              ; GENERIC_READ
a8 02                          ; 2a5d: test al, 2
74 06                          ; 2a5f: jz +6
81 c9 00 00 00 40              ; 2a61: or ecx, 0x40000000              ; GENERIC_WRITE
89 c8                          ; 2a67: mov eax, ecx
ba 03 00 00 00                 ; 2a69: mov edx, 3                      ; OPEN_EXISTING
f7 c7 10 00 00 00              ; 2a6e: test edi, 0x10                  ; CREAT?
74 23                          ; 2a74: jz +35                          -> 0x2a99 (.nocreat)
ba 04 00 00 00                 ; 2a76: mov edx, 4                      ; OPEN_ALWAYS
f7 c7 80 00 00 00              ; 2a7b: test edi, 0x80                  ; EXCL?
74 07                          ; 2a81: jz +7
ba 01 00 00 00                 ; 2a83: mov edx, 1                      ; CREATE_NEW
eb 1c                          ; 2a88: jmp +28                         -> 0x2aa6 (.attr)
f7 c7 20 00 00 00              ; 2a8a: test edi, 0x20                  ; TRUNC?
74 14                          ; 2a90: jz +20                          -> 0x2aa6 (.attr)
ba 02 00 00 00                 ; 2a92: mov edx, 2                      ; CREATE_ALWAYS
eb 0d                          ; 2a97: jmp +13                         -> 0x2aa6 (.attr)
; .nocreat (0x2a99):
f7 c7 20 00 00 00              ; 2a99: test edi, 0x20
74 05                          ; 2a9f: jz +5
ba 05 00 00 00                 ; 2aa1: mov edx, 5                      ; TRUNCATE_EXISTING
; .attr (0x2aa6):
b9 80 00 00 00                 ; 2aa6: mov ecx, 0x80                   ; FILE_ATTRIBUTE_NORMAL
f7 c7 00 01 00 00              ; 2aab: test edi, 0x100                 ; NOFOLLOW?
74 06                          ; 2ab1: jz +6
81 c9 00 00 20 00              ; 2ab3: or ecx, 0x00200000              ; FILE_FLAG_OPEN_REPARSE_POINT
c3                             ; 2ab9: ret
; .einval (0x2aba):
48 c7 c0 ea ff ff ff c3        ; 2aba: mov rax, -22; ret
`,
  },

  // === S6. pack_win32_stat at 0x2AC8 (self_verified, leaf) ===
  {
    name: "pack_win32_stat",
    rva: 0x2ac8,
    slotIndex: -1,
    unwind: "leaf",
    kind: "self_verified",
    hex: `
8b 47 1c                       ; 2ac8: mov eax, [rdi + 28]
8b 4f 20                       ; 2acb: mov ecx, [rdi + 32]
85 d2                          ; 2ace: test edx, edx
74 06                          ; 2ad0: jz +6
8b 47 20                       ; 2ad2: mov eax, [rdi + 32]
8b 4f 24                       ; 2ad5: mov ecx, [rdi + 36]
48 c1 e0 20                    ; 2ad8: shl rax, 32
48 09 c8                       ; 2adc: or rax, rcx
48 89 06                       ; 2adf: mov [rsi], rax
8b 0f                          ; 2ae2: mov ecx, [rdi]
b8 08 00 00 00                 ; 2ae4: mov eax, 8
ba a4 01 00 00                 ; 2ae9: mov edx, 0x1a4
f6 c1 10                       ; 2aee: test cl, 0x10
74 0a                          ; 2af1: jz +10
b8 04 00 00 00                 ; 2af3: mov eax, 4
ba ed 01 00 00                 ; 2af8: mov edx, 0x1ed
f7 c1 00 04 00 00              ; 2afd: test ecx, 0x400
74 05                          ; 2b03: jz +5
b8 0a 00 00 00                 ; 2b05: mov eax, 10
f6 c1 01                       ; 2b0a: test cl, 1
74 06                          ; 2b0d: jz +6                           -> 0x2b15
81 e2 6d ff ff ff              ; 2b0f: and edx, ~0x92                  ; clear write bits (0222), keep owner read (0400)
89 56 08                       ; 2b15: mov [rsi + 8], edx
89 46 0c                       ; 2b18: mov [rsi + 12], eax
49 b8 00 80 3e d5 de b1 9d 01  ; 2b18: mov r8, 116444736000000000
41 b9 80 96 98 00              ; 2b22: mov r9d, 10000000
48 8b 47 14                    ; 2b28: mov rax, [rdi + 20]             ; ftLastWriteTime
31 d2                          ; 2b2c: xor edx, edx
4c 29 c0                       ; 2b2e: sub rax, r8
73 04                          ; 2b31: jae +4                          -> 0x2b37
31 c0                          ; 2b33: xor eax, eax
eb 07                          ; 2b35: jmp +7                          -> 0x2b3e
49 f7 f1                       ; 2b37: div r9
48 6b d2 64                    ; 2b3a: imul rdx, rdx, 100
48 89 46 10                    ; 2b3e: mov [rsi + 16], rax
48 89 56 18                    ; 2b42: mov [rsi + 24], rdx
48 8b 47 0c                    ; 2b46: mov rax, [rdi + 12]             ; ftLastAccessTime
31 d2                          ; 2b4a: xor edx, edx
4c 29 c0                       ; 2b4c: sub rax, r8
73 04                          ; 2b4f: jae +4                          -> 0x2b55
31 c0                          ; 2b51: xor eax, eax
eb 07                          ; 2b53: jmp +7                          -> 0x2b5c
49 f7 f1                       ; 2b55: div r9
48 6b d2 64                    ; 2b58: imul rdx, rdx, 100
48 89 46 20                    ; 2b5c: mov [rsi + 32], rax
48 89 56 28                    ; 2b60: mov [rsi + 40], rdx
31 c0                          ; 2b64: xor eax, eax
c3                             ; 2b66: ret
`,
  },

  // === S7. store_utimes_ft at 0x2B70 (self_verified, leaf) ===
  {
    name: "store_utimes_ft",
    rva: 0x2b70,
    slotIndex: -1,
    unwind: "leaf",
    kind: "self_verified",
    hex: `
48 ba 00 80 3e d5 de b1 9d 01  ; 2b70: mov rdx, 116444736000000000
48 69 c7 80 96 98 00           ; 2b7a: imul rax, rdi, 10000000
48 01 d0                       ; 2b81: add rax, rdx
48 89 05 75 31 02 00           ; 2b84: mov [rip + 0x23175], rax        -> 0x25D00 (ftA)
48 69 c6 80 96 98 00           ; 2b8b: imul rax, rsi, 10000000
48 01 d0                       ; 2b92: add rax, rdx
48 89 05 6c 31 02 00           ; 2b95: mov [rip + 0x2316c], rax        -> 0x25D08 (ftM)
c3                             ; 2b9c: ret
`,
  },

  // === S8. dir_slot_alloc at 0x2BA0 (self_verified, leaf) ===
  // Output: rax = slot (0..7) & rdx = &dirFindData[slot], or rax = -24 (-EMFILE).
  {
    name: "dir_slot_alloc",
    rva: 0x2ba0,
    slotIndex: -1,
    unwind: "leaf",
    kind: "self_verified",
    hex: `
4c 8d 05 59 74 02 00           ; 2ba0: lea r8, [rip + 0x27459]         -> 0x2A000 (dirFindData)
31 c0                          ; 2ba7: xor eax, eax
; .scan (0x2ba9):
89 c1                          ; 2ba9: mov ecx, eax
c1 e1 0a                       ; 2bab: shl ecx, 10
41 80 bc 08 58 02 00 00 00     ; 2bae: cmp byte [r8 + rcx + 600], 0
74 0f                          ; 2bb7: je +15                          -> 0x2bc8 (.found)
ff c0                          ; 2bb9: inc eax
83 f8 08                       ; 2bbb: cmp eax, 8
72 e9                          ; 2bbe: jb -23                          -> 0x2ba9 (.scan)
48 c7 c0 e8 ff ff ff c3        ; 2bc0: mov rax, -24; ret               ; -EMFILE
; .found (0x2bc8):
41 c6 84 08 58 02 00 00 01     ; 2bc8: mov byte [r8 + rcx + 600], 1
49 8d 14 08                    ; 2bd1: lea rdx, [r8 + rcx]
c3                             ; 2bd5: ret
`,
  },

  // === S9. check_path_in at 0x2BE0 (self_verified, leaf) ===
  {
    name: "check_path_in",
    rva: 0x2be0,
    slotIndex: -1,
    unwind: "leaf",
    kind: "self_verified",
    hex: `
48 85 f6                       ; 2be0: test rsi, rsi
0f 84 b3 00 00 00              ; 2be3: jz +0xb3                        -> 0x2c9c (.einval)
48 81 fe f0 00 00 00           ; 2be9: cmp rsi, 240
0f 87 ae 00 00 00              ; 2bf0: ja +0xae                        -> 0x2ca4 (.etoolong)
4c 8d 04 37                    ; 2bf6: lea r8, [rdi + rsi]
49 39 f8                       ; 2bfa: cmp r8, rdi
0f 82 91 00 00 00              ; 2bfd: jb +0x91                        -> 0x2c94 (.efault)
48 8b 05 16 14 02 00           ; 2c03: mov rax, [rip + 0x21416]        -> 0x24020 (imageBase)
48 8d 88 00 c0 02 00           ; 2c0a: lea rcx, [rax + 0x2c000]
48 39 cf                       ; 2c11: cmp rdi, rcx
72 10                          ; 2c14: jb +16                          -> 0x2c26
48 8d 88 00 c0 03 00           ; 2c16: lea rcx, [rax + 0x3c000]
49 39 c8                       ; 2c1d: cmp r8, rcx
0f 86 86 00 00 00              ; 2c20: jbe +0x86                       -> 0x2cac (.nulchk)
48 8d 88 00 80 01 00           ; 2c26: lea rcx, [rax + 0x18000]
48 39 cf                       ; 2c2d: cmp rdi, rcx
72 0c                          ; 2c30: jb +12                          -> 0x2c3e
48 8d 88 00 c0 01 00           ; 2c32: lea rcx, [rax + 0x1c000]
49 39 c8                       ; 2c39: cmp r8, rcx
76 6e                          ; 2c3c: jbe +110                        -> 0x2cac (.nulchk)
48 8d 88 00 00 02 00           ; 2c3e: lea rcx, [rax + 0x20000]
48 39 cf                       ; 2c45: cmp rdi, rcx
72 0c                          ; 2c48: jb +12                          -> 0x2c56
48 8d 88 00 40 02 00           ; 2c4a: lea rcx, [rax + 0x24000]
49 39 c8                       ; 2c51: cmp r8, rcx
76 56                          ; 2c54: jbe +86                         -> 0x2cac (.nulchk)
48 3b 3d cb 13 02 00           ; 2c56: cmp rdi, [rip + 0x213cb]        -> 0x24028 (stackLow)
72 09                          ; 2c5d: jb +9                           -> 0x2c68
4c 3b 05 ca 13 02 00           ; 2c5f: cmp r8, [rip + 0x213ca]         -> 0x24030 (stackHigh)
76 44                          ; 2c66: jbe +68                         -> 0x2cac (.nulchk)
4c 8d 0d 91 24 02 00           ; 2c68: lea r9, [rip + 0x22491]         -> 0x25100 (allocTable)
31 c9                          ; 2c6f: xor ecx, ecx
; .aloop (0x2c71):
49 8b 04 09                    ; 2c71: mov rax, [r9 + rcx]
48 85 c0                       ; 2c75: test rax, rax
74 0f                          ; 2c78: jz +15                          -> 0x2c89 (.anext)
48 39 c7                       ; 2c7a: cmp rdi, rax
72 0a                          ; 2c7d: jb +10                          -> 0x2c89 (.anext)
49 03 44 09 08                 ; 2c7f: add rax, [r9 + rcx + 8]
49 39 c0                       ; 2c84: cmp r8, rax
76 23                          ; 2c87: jbe +35                         -> 0x2cac (.nulchk)
; .anext (0x2c89):
83 c1 10                       ; 2c89: add ecx, 16
81 f9 00 08 00 00              ; 2c8c: cmp ecx, 2048
72 dd                          ; 2c92: jb -35                          -> 0x2c71 (.aloop)
; .efault (0x2c94):
48 c7 c0 f2 ff ff ff c3        ; 2c94: mov rax, -14; ret
; .einval (0x2c9c):
48 c7 c0 ea ff ff ff c3        ; 2c9c: mov rax, -22; ret
; .etoolong (0x2ca4):
48 c7 c0 dc ff ff ff c3        ; 2ca4: mov rax, -36; ret
; .nulchk (0x2cac):
31 c9                          ; 2cac: xor ecx, ecx
; .nloop (0x2cae):
80 3c 0f 00                    ; 2cae: cmp byte [rdi + rcx], 0
74 e8                          ; 2cb2: je -24                          -> 0x2c9c (.einval)
48 ff c1                       ; 2cb4: inc rcx
48 39 f1                       ; 2cb7: cmp rcx, rsi
72 f2                          ; 2cba: jb -14                          -> 0x2cae (.nloop)
31 c0                          ; 2cbc: xor eax, eax
c3                             ; 2cbe: ret
`,
  },

  // === S10. append_dir_wildcard at 0x2CC0 (self_verified, leaf) ===
  {
    name: "append_dir_wildcard",
    rva: 0x2cc0,
    slotIndex: -1,
    unwind: "leaf",
    kind: "self_verified",
    hex: `
66 8b 4c 47 fe                 ; 2cc0: mov cx, [rdi + rax*2 - 2]
66 83 f9 5c                    ; 2cc5: cmp cx, 0x5c
74 0f                          ; 2cc9: je +15                          -> 0x2cda (.star)
66 83 f9 2f                    ; 2ccb: cmp cx, 0x2f
74 09                          ; 2ccf: je +9                           -> 0x2cda (.star)
66 c7 04 47 5c 00              ; 2cd1: mov word [rdi + rax*2], 0x5c
48 ff c0                       ; 2cd7: inc rax
; .star (0x2cda):
66 c7 04 47 2a 00              ; 2cda: mov word [rdi + rax*2], 0x2a
66 c7 44 47 02 00 00           ; 2ce0: mov word [rdi + rax*2 + 2], 0
c3                             ; 2ce7: ret
`,
  },

  // === S11. init_append_ovl at 0x2CF0 (self_verified, leaf) ===
  {
    name: "init_append_ovl",
    rva: 0x2cf0,
    slotIndex: -1,
    unwind: "leaf",
    kind: "self_verified",
    hex: `
48 83 20 00                    ; 2cf0: and qword [rax], 0
48 83 60 08 00                 ; 2cf4: and qword [rax + 8], 0
48 83 48 10 ff                 ; 2cf9: or qword [rax + 16], -1
48 83 60 18 00                 ; 2cfe: and qword [rax + 24], 0
c3                             ; 2d03: ret
`,
  },

  // === S12. dir_read_prep at 0x2D10 (self_verified, frame-rbp, zero IAT calls) ===
  // Input: rdi=dh, rsi=out, rdx=len.
  // Resolves dir handle + validates check_out_buf + inspects active (2=pending->3, 3=next, 4=eof).
  // Output: rax = 0(eof)/1(pending)/2(next)/-errno, rcx=hFind, r8=&entry, rdx=&dirFindData[dirSlot].
  {
    name: "dir_read_prep",
    rva: 0x2d10,
    slotIndex: -1,
    unwind: "frame-rbp",
    kind: "self_verified",
    hex: `
55                             ; 2d10: push rbp
48 89 e5                       ; 2d11: mov rbp, rsp
48 83 e4 f0                    ; 2d14: and rsp, -16
48 83 ec 30                    ; 2d18: sub rsp, 0x30
41 ba 03 00 00 00              ; 2d1c: mov r10d, 3
e8 99 fb ff ff                 ; 2d22: call -0x467                     -> 0x28c0 (handle_resolve_rw)
48 85 c9                       ; 2d27: test rcx, rcx
74 54                          ; 2d2a: jz +84                          -> 0x2d80 (.ebadf)
48 89 4d f8                    ; 2d2c: mov [rbp - 8], rcx
4c 89 45 f0                    ; 2d30: mov [rbp - 16], r8
44 89 5d ec                    ; 2d34: mov [rbp - 20], r11d
e8 03 ea ff ff                 ; 2d38: call -0x15fd                    -> 0x1740 (check_out_buf)
48 85 c0                       ; 2d3d: test rax, rax
75 41                          ; 2d40: jnz +65                         -> 0x2d83 (.ret)
4c 8b 45 f0                    ; 2d42: mov r8, [rbp - 16]              ; &entry
48 8b 4d f8                    ; 2d46: mov rcx, [rbp - 8]              ; hFind
41 0f b6 40 0a                 ; 2d4a: movzx eax, byte [r8 + 10]       ; active
83 f8 04                       ; 2d4f: cmp eax, 4
75 04                          ; 2d52: jne +4
31 c0                          ; 2d54: xor eax, eax                    ; EOF
eb 2b                          ; 2d56: jmp +43                         -> 0x2d83 (.ret)
8b 55 ec                       ; 2d58: mov edx, [rbp - 20]             ; dirSlot
c1 e2 0a                       ; 2d5b: shl edx, 10
4c 8d 0d 9b 72 02 00           ; 2d5e: lea r9, [rip + 0x2729b]         -> 0x2A000
4c 01 ca                       ; 2d65: add rdx, r9                     ; &dirFindData[dirSlot]
83 f8 02                       ; 2d68: cmp eax, 2
75 0c                          ; 2d6b: jne +12                         -> 0x2d79
41 c6 40 0a 03                 ; 2d6d: mov byte [r8 + 10], 3
b8 01 00 00 00                 ; 2d72: mov eax, 1                      ; pending
eb 0a                          ; 2d77: jmp +10                         -> 0x2d83 (.ret)
b8 02 00 00 00                 ; 2d79: mov eax, 2                      ; next
eb 03                          ; 2d7e: jmp +3                          -> 0x2d83 (.ret)
; .ebadf (0x2d80):
6a f7                          ; 2d80: push -9
58                             ; 2d82: pop rax
; .ret (0x2d83):
48 89 ec                       ; 2d83: mov rsp, rbp
5d                             ; 2d86: pop rbp
c3                             ; 2d87: ret
`,
  },

  // === S13. alloc_slot_remove at 0x2DA0 (self_verified, leaf) ===
  {
    name: "alloc_slot_remove",
    rva: 0x2da0,
    slotIndex: -1,
    unwind: "leaf",
    kind: "self_verified",
    hex: `
48 85 ff                       ; 2da0: test rdi, rdi
74 34                          ; 2da3: jz +52                          -> 0x2dd9 (.fail)
48 85 f6                       ; 2da5: test rsi, rsi
74 2f                          ; 2da8: jz +47                          -> 0x2dd9 (.fail)
48 81 c6 ff 0f 00 00           ; 2daa: add rsi, 0xfff
48 81 e6 00 f0 ff ff           ; 2db1: and rsi, -0x1000
4c 8d 0d 41 23 02 00           ; 2db8: lea r9, [rip + 0x22341]         -> 0x25100 (allocTable)
31 c9                          ; 2dbf: xor ecx, ecx
; .scan (0x2dc1):
49 39 3c 09                    ; 2dc1: cmp [r9 + rcx], rdi
75 07                          ; 2dc5: jne +7
49 39 74 09 08                 ; 2dc7: cmp [r9 + rcx + 8], rsi
74 0e                          ; 2dcc: je +14                          -> 0x2ddc (.found)
83 c1 10                       ; 2dce: add ecx, 16
81 f9 00 08 00 00              ; 2dd1: cmp ecx, 2048
72 e8                          ; 2dd7: jb -24                          -> 0x2dc1 (.scan)
; .fail (0x2dd9):
31 c0                          ; 2dd9: xor eax, eax
c3                             ; 2ddb: ret
; .found (0x2ddc):
31 d2                          ; 2ddc: xor edx, edx
49 89 14 09                    ; 2dde: mov [r9 + rcx], rdx
49 89 54 09 08                 ; 2de2: mov [r9 + rcx + 8], rdx
48 29 35 5a 12 02 00           ; 2de7: sub [rip + 0x2125a], rsi        -> 0x24048 (allocTotalBytes)
48 89 f8                       ; 2dee: mov rax, rdi
c3                             ; 2df1: ret
`,
  },

  // === S14. copy_utf8_out at 0x2E00 (self_verified, leaf) ===
  {
    name: "copy_utf8_out",
    rva: 0x2e00,
    slotIndex: -1,
    unwind: "leaf",
    kind: "self_verified",
    hex: `
85 c0                          ; 2e00: test eax, eax
7e 2d                          ; 2e02: jle +45                         -> 0x2e31 (.err)
48 63 c0                       ; 2e04: movsxd rax, eax
4c 8d 05 f2 2e 02 00           ; 2e07: lea r8, [rip + 0x22ef2]         -> 0x25D00
85 d2                          ; 2e0e: test edx, edx
74 06                          ; 2e10: jz +6                           -> 0x2e18
41 c6 44 00 ff 0a              ; 2e12: mov byte [r8 + rax - 1], 0x0a   ; LF
48 39 f0                       ; 2e18: cmp rax, rsi
77 14                          ; 2e1b: ja +20                          -> 0x2e31 (.err)
31 c9                          ; 2e1d: xor ecx, ecx
; .cloop (0x2e1f):
45 0f b6 14 08                 ; 2e1f: movzx r10d, byte [r8 + rcx]
44 88 14 0f                    ; 2e24: mov byte [rdi + rcx], r10b
48 ff c1                       ; 2e28: inc rcx
48 39 c1                       ; 2e2b: cmp rcx, rax
72 ef                          ; 2e2e: jb -17                          -> 0x2e1f (.cloop)
c3                             ; 2e30: ret
; .err (0x2e31):
85 d2                          ; 2e31: test edx, edx
74 08                          ; 2e33: jz +8
48 c7 c0 ea ff ff ff c3        ; 2e35: mov rax, -22; ret               ; -EINVAL (dir_read)
48 c7 c0 de ff ff ff c3        ; 2e3d: mov rax, -34; ret               ; -ERANGE (getcwd)
`,
  },

  // === S15. dir_slot_free at 0x2E50 (self_verified, leaf) ===
  {
    name: "dir_slot_free",
    rva: 0x2e50,
    slotIndex: -1,
    unwind: "leaf",
    kind: "self_verified",
    hex: `
83 e7 07                       ; 2e50: and edi, 7
c1 e7 0a                       ; 2e53: shl edi, 10
4c 8d 05 a3 71 02 00           ; 2e56: lea r8, [rip + 0x271a3]         -> 0x2A000 (dirFindData)
41 c6 84 38 58 02 00 00 00     ; 2e5d: mov byte [r8 + rdi + 600], 0
c3                             ; 2e66: ret
`,
  },

  // === S16. tokenize_cmdline_utf8 at 0x2E70 (self_verified, leaf) ===
  // Pure Win32 CRT backslash-quote tokenizer operating on [r13 + 0x880] -> argv[0..254] at [r13 + 0x80], argc at [r13 + 8].
  {
    name: "tokenize_cmdline_utf8",
    rva: 0x2e70,
    slotIndex: -1,
    unwind: "leaf",
    kind: "self_verified",
    hex: `
4d 8d 85 80 08 00 00           ; 2e70: lea r8, [r13 + 0x880]
4d 89 c1                       ; 2e77: mov r9, r8
45 31 d2                       ; 2e7a: xor r10d, r10d
4d 8d 9d 80 00 00 00           ; 2e7d: lea r11, [r13 + 0x80]
; .skip_ws (0x2e84):
41 0f b6 00                    ; 2e84: movzx eax, byte [r8]
3c 20                          ; 2e88: cmp al, 0x20
74 04                          ; 2e8a: je +4
3c 09                          ; 2e8c: cmp al, 0x09
75 05                          ; 2e8e: jne +5
49 ff c0                       ; 2e90: inc r8
eb ef                          ; 2e93: jmp -17                         -> 0x2e84
; .check_end (0x2e95):
84 c0                          ; 2e95: test al, al
74 18                          ; 2e97: jz +24                          -> 0x2eb1 (.store_argc)
41 81 fa ff 00 00 00           ; 2e99: cmp r10d, 255
73 0f                          ; 2ea0: jae +15                         -> 0x2eb1 (.store_argc)
4f 89 0c d3                    ; 2ea2: mov [r11 + r10*8], r9
49 ff c2                       ; 2ea6: inc r10
31 d2                          ; 2ea9: xor edx, edx
eb 0b                          ; 2eab: jmp +11                         -> 0x2eb8 (.char_loop)
90 90 90 90                    ; 2ead: nop pad
; .store_argc (0x2eb1):
4d 89 55 08                    ; 2eb1: mov [r13 + 8], r10
c3                             ; 2eb5: ret
90 90                          ; 2eb6: nop pad
; .char_loop (0x2eb8):
41 0f b6 00                    ; 2eb8: movzx eax, byte [r8]
84 c0                          ; 2ebc: test al, al
74 66                          ; 2ebe: jz +102                         -> 0x2f26 (.end_arg)
85 d2                          ; 2ec0: test edx, edx
75 08                          ; 2ec2: jnz +8                          -> 0x2ecc
3c 20                          ; 2ec4: cmp al, 0x20
74 5b                          ; 2ec6: je +91                          -> 0x2f23
3c 09                          ; 2ec8: cmp al, 0x09
74 57                          ; 2eca: je +87                          -> 0x2f23
; .check_quote (0x2ecc):
3c 22                          ; 2ecc: cmp al, 0x22
75 08                          ; 2ece: jne +8                          -> 0x2ed8
; .toggle_quote (0x2ed0):
83 f2 01                       ; 2ed0: xor edx, 1
49 ff c0                       ; 2ed3: inc r8
eb e0                          ; 2ed6: jmp -32                         -> 0x2eb8
; .check_bs (0x2ed8):
3c 5c                          ; 2ed8: cmp al, 0x5c
75 3c                          ; 2eda: jne +60                         -> 0x2f18
31 c9                          ; 2edc: xor ecx, ecx
; .count_bs (0x2ede):
41 80 38 5c                    ; 2ede: cmp byte [r8], 0x5c
75 07                          ; 2ee2: jne +7                          -> 0x2eeb
ff c1                          ; 2ee4: inc ecx
49 ff c0                       ; 2ee6: inc r8
eb f3                          ; 2ee9: jmp -13                         -> 0x2ede
; .after_bs (0x2eeb):
41 80 38 22                    ; 2eeb: cmp byte [r8], 0x22
74 0e                          ; 2eef: je +14                          -> 0x2eff
; .emit_all_bs (0x2ef1):
41 c6 01 5c                    ; 2ef1: mov byte [r9], 0x5c
49 ff c1                       ; 2ef5: inc r9
ff c9                          ; 2ef8: dec ecx
75 f5                          ; 2efa: jnz -11                         -> 0x2ef1
eb ba                          ; 2efc: jmp -70                         -> 0x2eb8
90                             ; 2efe: nop
; .bs_before_quote (0x2eff):
89 c8                          ; 2eff: mov eax, ecx
d1 e9                          ; 2f01: shr ecx, 1
85 c9                          ; 2f03: test ecx, ecx
74 0b                          ; 2f05: jz +11                          -> 0x2f12
; .emit_half_bs (0x2f07):
41 c6 01 5c                    ; 2f07: mov byte [r9], 0x5c
49 ff c1                       ; 2f0b: inc r9
ff c9                          ; 2f0e: dec ecx
75 f5                          ; 2f10: jnz -11                         -> 0x2f07
; .bs_quote_parity (0x2f12):
a8 01                          ; 2f12: test al, 1
74 ba                          ; 2f14: jz -70                          -> 0x2ed0
b0 22                          ; 2f16: mov al, 0x22
; .emit_char (0x2f18):
41 88 01                       ; 2f18: mov [r9], al
49 ff c1                       ; 2f1b: inc r9
49 ff c0                       ; 2f1e: inc r8
eb 95                          ; 2f21: jmp -107                        -> 0x2eb8
; .end_arg_adv (0x2f23):
49 ff c0                       ; 2f23: inc r8
; .end_arg (0x2f26):
41 c6 01 00                    ; 2f26: mov byte [r9], 0
49 ff c1                       ; 2f2a: inc r9
e9 52 ff ff ff                 ; 2f2d: jmp -174                        -> 0x2e84
`,
  },

  // === S17. qpc_to_ns at 0x2F40 (self_verified, leaf) ===
  // Input: rax = counter, rcx = freq. Output: rax = ns (overflow-free).
  {
    name: "qpc_to_ns",
    rva: 0x2f40,
    slotIndex: -1,
    unwind: "leaf",
    kind: "self_verified",
    hex: `
48 85 c9                       ; 2f40: test rcx, rcx
75 03                          ; 2f43: jnz +3
31 c0                          ; 2f45: xor eax, eax
c3                             ; 2f47: ret
31 d2                          ; 2f48: xor edx, edx
48 f7 f1                       ; 2f4a: div rcx                         ; rax=sec, rdx=rem
41 b8 00 ca 9a 3b              ; 2f4d: mov r8d, 1000000000
49 0f af c0                    ; 2f53: imul rax, r8
49 89 c1                       ; 2f57: mov r9, rax
48 89 d0                       ; 2f5a: mov rax, rdx
49 0f af c0                    ; 2f5d: imul rax, r8
31 d2                          ; 2f61: xor edx, edx
48 f7 f1                       ; 2f63: div rcx
4c 01 c8                       ; 2f66: add rax, r9
c3                             ; 2f69: ret
`,
  },

  // === S18. ft_to_unix_ns at 0x2F70 (self_verified, leaf) ===
  // Input: rax = FILETIME. Output: rax = unix epoch ns.
  {
    name: "ft_to_unix_ns",
    rva: 0x2f70,
    slotIndex: -1,
    unwind: "leaf",
    kind: "self_verified",
    hex: `
48 b9 00 80 3e d5 de b1 9d 01  ; 2f70: mov rcx, 116444736000000000
48 29 c8                       ; 2f7a: sub rax, rcx
73 03                          ; 2f7d: jae +3
31 c0                          ; 2f7f: xor eax, eax
c3                             ; 2f81: ret
48 6b c0 64                    ; 2f82: imul rax, rax, 100
c3                             ; 2f86: ret
`,
  },

  // === S19. ns_to_ms at 0x2F90 (self_verified, leaf) ===
  // Input: rdi = ns (>= 1). Output: ecx = ms clamped to [1, 0x7fffffff].
  {
    name: "ns_to_ms",
    rva: 0x2f90,
    slotIndex: -1,
    unwind: "leaf",
    kind: "self_verified",
    hex: `
48 89 f8                       ; 2f90: mov rax, rdi
31 d2                          ; 2f93: xor edx, edx
b9 40 42 0f 00                 ; 2f95: mov ecx, 1000000
48 f7 f1                       ; 2f9a: div rcx
48 85 d2                       ; 2f9d: test rdx, rdx
74 03                          ; 2fa0: jz +3
48 ff c0                       ; 2fa2: inc rax
b9 ff ff ff 7f                 ; 2fa5: mov ecx, 0x7fffffff
48 39 c8                       ; 2faa: cmp rax, rcx
48 0f 42 c8                    ; 2fad: cmovb rcx, rax
c3                             ; 2fb1: ret
`,
  },

  // === S20. alloc_slot_commit at 0x2FC0 (self_verified, leaf) ===
  // Input: rax = ptr (from VirtualAlloc), rdx = alignedLen, rcx = slotOffset.
  {
    name: "alloc_slot_commit",
    rva: 0x2fc0,
    slotIndex: -1,
    unwind: "leaf",
    kind: "self_verified",
    hex: `
4c 8d 0d 39 21 02 00           ; 2fc0: lea r9, [rip + 0x22139]         -> 0x25100 (allocTable)
49 89 04 09                    ; 2fc7: mov [r9 + rcx], rax
49 89 54 09 08                 ; 2fcb: mov [r9 + rcx + 8], rdx
48 01 15 71 10 02 00           ; 2fd0: add [rip + 0x21071], rdx        -> 0x24048 (allocTotalBytes)
c3                             ; 2fd7: ret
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
