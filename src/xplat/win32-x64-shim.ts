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
export const WIN32_X64_MAX_TOTAL_AUDITED_SHIM_BYTES = 3584;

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
 * Opt-in `xplat-large-v1` Windows x86-64 PE32+ layout (256 KiB code + 1 MiB rodata).
 * Keeps `.text` (`0x1000..0x1BFFF`), `.rdata` (`0x1C000..0x1FFFF`), `.ctx`, `.shim`, and
 * `.scratch` at their exact `xplat-112k-v1` RVAs so all 33 audited host thunks stay bit-identical,
 * followed contiguously by `.core` (`0x3C000..0x7FFFF`, trampolines `0x3FC00..0x3FFFF`,
 * `core_main` `0x40000..0x7FFFF`) and `.rodata` (`0x80000..0x17FFFF`, `rodataOffsetFromCore = 0x40000`).
 */
export const WIN32_X64_LARGE_LAYOUT = {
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

/** Verbatim 5-byte x86-64 bridge at `0x4000` (`jmp +0x3bffb -> 0x40000`) for `xplat-large-v1`. */
export const WIN32_X64_LARGE_ENTRY_BRIDGE_HEX = "e9 fb bf 03 00";

/** Fixed RVA inside the `0x1123..0x1280` `.text` gap where Win32 x86-64 CPU gates live. */
export const WIN32_X64_CPU_GATE_RVA = 0x1180;

/**
 * Hand-authored verbatim Win32 x86-64 startup CPUID/XGETBV gates at `0x1180`.
 * Uses canonical `frame-rbp` prolog (`push rbp; mov rbp, rsp; and rsp, -16; sub rsp, 0x20`),
 * calls `IAT[0]` `ExitProcess(126)` on missing features, and tail-jumps to `_start` (`0x1000`) on pass.
 */
export const WIN32_X64_CPU_GATE_HEX: Readonly<Record<"x86-64-v2" | "x86-64-v3" | "x86-64-v4", string>> = {
  "x86-64-v2": `
    55 48 89 e5 48 83 e4 f0 48 83 ec 20
    31 c0 0f a2 83 f8 01 72 21
    b8 01 00 00 00 0f a2 81 e1 01 22 98 00 81 f9 01 22 98 00 75 0c
    b8 01 00 00 80 0f a2 f6 c1 01 75 0d
    b9 7e 00 00 00 ff 15 3f ae 01 00 0f 0b
    48 89 ec 5d e9 34 fe ff ff
  `,
  "x86-64-v3": `
    55 48 89 e5 48 83 e4 f0 48 83 ec 20
    31 c0 0f a2 83 f8 07 72 48
    b8 01 00 00 00 0f a2 81 e1 01 32 d8 38 81 f9 01 32 d8 38 75 33
    31 c9 0f 01 d0 83 e0 06 83 f8 06 75 26
    b8 07 00 00 00 31 c9 0f a2 81 e3 28 01 00 00 81 fb 28 01 00 00 75 0f
    b8 01 00 00 80 0f a2 80 e1 21 80 f9 21 74 0d
    b9 7e 00 00 00 ff 15 18 ae 01 00 0f 0b
    48 89 ec 5d e9 0d fe ff ff
  `,
  "x86-64-v4": `
    55 48 89 e5 48 83 e4 f0 48 83 ec 20
    31 c0 0f a2 83 f8 07 72 46
    b8 01 00 00 00 0f a2 81 e1 01 32 d8 38 81 f9 01 32 d8 38 75 31
    31 c9 0f 01 d0 24 e6 3c e6 75 26
    b8 07 00 00 00 31 c9 0f a2 81 e3 28 01 03 d0 81 fb 28 01 03 d0 75 0f
    b8 01 00 00 80 0f a2 80 e1 21 80 f9 21 74 0d
    b9 7e 00 00 00 ff 15 1a ae 01 00 0f 0b
    48 89 ec 5d e9 0f fe ff ff
  `,
};

/**
 * Hand-authored verbatim `veh_handler` override for `xplat-large-v1` at `0x1280`:
 * widens the in-image code range check from `0x17000` (`[0x1000, 0x18000)`) to
 * `0x7F000` (`[0x1000, 0x80000)`) so faults inside `.core` (`0x40000..0x7FFFF`) are caught.
 */
export const WIN32_X64_VEH_HANDLER_LARGE_HEX = `
55                             ; 1280: push rbp
48 89 e5                       ; 1281: mov rbp, rsp
48 83 e4 f0                    ; 1284: and rsp, -16
48 83 ec 30                    ; 1288: sub rsp, 0x30
48 8b 11                       ; 128c: mov rdx, [rcx]
4c 8b 41 08                    ; 128f: mov r8, [rcx + 8]
8b 02                          ; 1293: mov eax, [rdx]
4d 8b 88 f8 00 00 00           ; 1295: mov r9, [r8 + 0xf8]
89 45 f8                       ; 129c: mov [rbp - 8], eax
4c 89 4d f0                    ; 129f: mov [rbp - 16], r9
3d 03 00 00 80                 ; 12a3: cmp eax, 0x80000003
74 07                          ; 12a8: je +7
3d 04 00 00 80                 ; 12aa: cmp eax, 0x80000004
75 18                          ; 12af: jne +24
ff 15 a1 ad 01 00              ; 12b1: call [rip + 0x1ada1] -> IsDebuggerPresent
85 c0                          ; 12b7: test eax, eax
75 48                          ; 12b9: jnz +72
8b 45 f8                       ; 12bb: mov eax, [rbp - 8]
3d 03 00 00 80                 ; 12be: cmp eax, 0x80000003
74 45                          ; 12c3: je +69
4c 8b 4d f0                    ; 12c5: mov r9, [rbp - 16]
4c 2b 0d 50 2d 02 00           ; 12c9: sub r9, [rip + 0x22d50]
49 81 e9 00 10 00 00           ; 12d0: sub r9, 0x1000
49 81 f9 00 f0 07 00           ; 12d7: cmp r9, 0x7f000 (covers .text + .core)
72 2a                          ; 12de: jb +42
3d 05 00 00 c0                 ; 12e0: cmp eax, 0xc0000005
74 23                          ; 12e5: je +35
3d fd 00 00 c0                 ; 12e7: cmp eax, 0xc00000fd
74 1c                          ; 12ec: je +28
3d 1d 00 00 c0                 ; 12ee: cmp eax, 0xc000001d
74 15                          ; 12f3: je +21
3d 96 00 00 c0                 ; 12f5: cmp eax, 0xc0000096
74 0e                          ; 12fa: je +14
3d 94 00 00 c0                 ; 12fc: cmp eax, 0xc0000094
74 07                          ; 1301: je +7
31 c0                          ; 1303: xor eax, eax
48 89 ec                       ; 1305: mov rsp, rbp
5d                             ; 1308: pop rbp
c3                             ; 1309: ret
48 c7 c1 ff ff ff ff           ; 130a: mov rcx, -1
89 c2                          ; 1311: mov edx, eax
ff 15 ef ac 01 00              ; 1313: call [rip + 0x1acef] -> TerminateProcess
0f 0b                          ; 1319: ud2
`;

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
  "CreateWaitableTimerExW",         // 36: 0x1C120
  "SetWaitableTimer",               // 37: 0x1C128
  "WaitForSingleObject",            // 38: 0x1C130
];

/** Fixed `bcrypt.dll` IAT import at `0x1C180` (after KERNEL32 NULL terminator at `0x1C120`). */
export const WIN32_X64_BCRYPT_IMPORTS: readonly string[] = [
  "BCryptGenRandom", // 0: 0x1C180
];
export const WIN32_X64_BCRYPT_IAT_RVA = 0x1c180;

/** Fixed `WS2_32.dll` IAT imports at `0x1C190` (after bcrypt NULL terminator at `0x1C188`). */
export const WIN32_X64_WS2_32_IMPORTS: readonly string[] = [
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
export const WIN32_X64_WS2_32_IAT_RVA = 0x1c190;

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

  // === 8. slot_1_read at 0x1480 (100 B <= 128 B, self_verified; dispatches to call_readfile / wsa_recv) ===
  // host_read(rdi=handle, rsi=buf, rdx=len) -> rax=bytes_read or -HOST_ERRNO (stdin + files + sockets)
  {
    name: "slot_1_read",
    rva: 0x1480,
    slotIndex: 1,
    unwind: "frame-rbp-ehandler",
    kind: "self_verified",
    hex: `
55                             ; 1480: push rbp
48 89 e5                       ; 1481: mov rbp, rsp
48 83 e4 f0                    ; 1484: and rsp, -16
48 83 ec 30                    ; 1488: sub rsp, 0x30
45 31 d2                       ; 148c: xor r10d, r10d                  ; mode = 0 (read)
e8 2c 14 00 00                 ; 148f: call +0x142c                    -> 0x28c0 (handle_resolve_rw -> rcx, r11d)
48 85 c9                       ; 1494: test rcx, rcx
74 41                          ; 1497: jz +65                          -> 0x14da (.ebadf)
48 89 4d f0                    ; 1499: mov [rbp - 16], rcx             ; save HANDLE/SOCKET
44 89 5d f8                    ; 149d: mov [rbp - 8], r11d             ; save flags (bit7 = is_socket)
e8 9a 02 00 00                 ; 14a1: call +0x29a                     -> 0x1740 (check_out_buf)
48 85 c0                       ; 14a6: test rax, rax
75 34                          ; 14a9: jnz +52                         -> 0x14df (.ret)
48 85 d2                       ; 14ab: test rdx, rdx                   ; len == 0 -> return 0
74 2f                          ; 14ae: jz +47                          -> 0x14df (.ret)
41 b8 ff ff ff 7f              ; 14b0: mov r8d, 0x7fffffff
4c 39 c2                       ; 14b6: cmp rdx, r8
4c 0f 42 c2                    ; 14b9: cmovb r8, rdx                   ; r8d = min(len, INT32_MAX)
48 8b 4d f0                    ; 14bd: mov rcx, [rbp - 16]
48 89 f2                       ; 14c1: mov rdx, rsi                    ; lpBuffer
f6 45 f8 80                    ; 14c4: test byte [rbp - 8], 0x80       ; socket?
75 07                          ; 14c8: jnz +7                          -> 0x14d1 (.sock)
e8 31 1b 00 00                 ; 14ca: call +0x1b31                    -> 0x3000 (call_readfile)
eb 0e                          ; 14cf: jmp +14                         -> 0x14df (.ret)
; .sock (0x14d1):
e8 4a 1d 00 00                 ; 14d1: call +0x1d4a                    -> 0x3220 (wsa_recv)
eb 07                          ; 14d6: jmp +7                          -> 0x14df (.ret)
90 90                          ; 14d8: nop pad
; .ebadf (0x14da):
6a f7                          ; 14da: push -9
58                             ; 14dc: pop rax                         ; -EBADF
90 90                          ; 14dd: nop pad
; .ret (0x14df):
48 89 ec                       ; 14df: mov rsp, rbp
5d                             ; 14e2: pop rbp
c3                             ; 14e3: ret
`,
  },

  // === 9. slot_2_write at 0x1520 (112 B <= 128 B, self_verified; dispatches to call_writefile / wsa_send) ===
  // host_write(rdi=handle, rsi=buf, rdx=len) -> rax=bytes_written or -HOST_ERRNO (stdout/stderr + files + APPEND + sockets)
  {
    name: "slot_2_write",
    rva: 0x1520,
    slotIndex: 2,
    unwind: "frame-rbp-ehandler",
    kind: "self_verified",
    hex: `
55                             ; 1520: push rbp
48 89 e5                       ; 1521: mov rbp, rsp
48 83 e4 f0                    ; 1524: and rsp, -16
48 83 ec 60                    ; 1528: sub rsp, 0x60
41 ba 01 00 00 00              ; 152c: mov r10d, 1                     ; mode = 1 (write)  [RVA 0x152C: unwind probe]
e8 89 13 00 00                 ; 1532: call +0x1389                    -> 0x28c0 (handle_resolve_rw -> rcx, r11d)
48 85 c9                       ; 1537: test rcx, rcx
74 4a                          ; 153a: jz +74                          -> 0x1586 (.ebadf)
31 c0                          ; 153c: xor eax, eax
48 85 d2                       ; 153e: test rdx, rdx                   ; len == 0 -> return 0
74 4e                          ; 1541: jz +78                          -> 0x1591 (.ret)
4c 8d 04 16                    ; 1543: lea r8, [rsi + rdx]
49 39 f0                       ; 1547: cmp r8, rsi
72 3f                          ; 154a: jb +63                          -> 0x158b (.efault)
41 b8 ff ff ff 7f              ; 154c: mov r8d, 0x7fffffff
4c 39 c2                       ; 1552: cmp rdx, r8
4c 0f 42 c2                    ; 1555: cmovb r8, rdx                   ; r8d = min(len, INT32_MAX)
48 89 f2                       ; 1559: mov rdx, rsi                    ; lpBuffer
41 f6 c3 80                    ; 155c: test r11b, 0x80                 ; socket?
75 1c                          ; 1560: jnz +28                         -> 0x157e (.sock)
31 c0                          ; 1562: xor eax, eax                    ; ovl = NULL
41 f6 c3 01                    ; 1564: test r11b, 1                    ; APPEND flag?
74 09                          ; 1568: jz +9                           -> 0x1573 (.dowrite)
48 8d 45 d8                    ; 156a: lea rax, [rbp - 0x28]
e8 7d 17 00 00                 ; 156e: call +0x177d                    -> 0x2cf0 (init_append_ovl)
; .dowrite (0x1573):
e8 c8 1a 00 00                 ; 1573: call +0x1ac8                    -> 0x3040 (call_writefile)
eb 17                          ; 1578: jmp +23                         -> 0x1591 (.ret)
90 90 90 90                    ; 157a: nop pad
; .sock (0x157e):
e8 cd 1c 00 00                 ; 157e: call +0x1ccd                    -> 0x3250 (wsa_send)
eb 0c                          ; 1583: jmp +12                         -> 0x1591 (.ret)
90                             ; 1585: nop
; .ebadf (0x1586):
6a f7                          ; 1586: push -9
58                             ; 1588: pop rax                         ; -EBADF
eb 06                          ; 1589: jmp +6                          -> 0x1591 (.ret)
; .efault (0x158b):
6a f2                          ; 158b: push -14
58                             ; 158d: pop rax                         ; -EFAULT
90 90 90                       ; 158e: nop pad
; .ret (0x1591):
48 89 ec                       ; 1591: mov rsp, rbp
5d                             ; 1594: pop rbp
c3                             ; 1595: ret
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

  // === 11. slot_3_close at 0x1830 (90 B <= 128 B, self_verified) ===
  // host_close(rdi=handle) -> 0 or -EBADF (files=1, dirs=2/3, sockets=4, polls=5)
  {
    name: "slot_3_close",
    rva: 0x1830,
    slotIndex: 3,
    unwind: "frame-rbp-ehandler",
    kind: "self_verified",
    hex: `
55                             ; 1830: push rbp
48 89 e5                       ; 1831: mov rbp, rsp
48 83 e4 f0                    ; 1834: and rsp, -16
48 83 ec 20                    ; 1838: sub rsp, 0x20
e8 8f 11 00 00                 ; 183c: call +0x118f                    -> 0x29d0 (handle_detach_full)
48 85 c0                       ; 1841: test rax, rax
74 3c                          ; 1844: jz +60                          -> 0x1882 (.ebadf)
48 89 c1                       ; 1846: mov rcx, rax
41 83 fa 01                    ; 1849: cmp r10d, 1
75 07                          ; 184d: jne +7                          -> 0x1856 (.chk_sock)
e8 1c 18 00 00                 ; 184f: call +0x181c                    -> 0x3070 (call_close_handle)
eb 2f                          ; 1854: jmp +47                         -> 0x1885 (.ret)
; .chk_sock (0x1856):
41 83 fa 06                    ; 1856: cmp r10d, 6                     ; socket (kind=6, distinct from dir_eof=4)
75 07                          ; 185a: jne +7                          -> 0x1863 (.chk_poll)
e8 9f 19 00 00                 ; 185c: call +0x199f                    -> 0x3200 (wsa_closesocket)
eb 22                          ; 1861: jmp +34                         -> 0x1885 (.ret)
; .chk_poll (0x1863):
41 83 fa 05                    ; 1863: cmp r10d, 5
75 0a                          ; 1867: jne +10                         -> 0x1873 (.dir)
44 89 df                       ; 1869: mov edi, r11d
e8 bf 1e 00 00                 ; 186c: call +0x1ebf                    -> 0x3730 (poll_set_free)
eb 12                          ; 1871: jmp +18                         -> 0x1885 (.ret)
; .dir (0x1873):
44 89 df                       ; 1873: mov edi, r11d
e8 d5 15 00 00                 ; 1876: call +0x15d5                    -> 0x2e50 (dir_slot_free; preserves rcx!)
e8 10 18 00 00                 ; 187b: call +0x1810                    -> 0x3090 (call_find_close)
eb 03                          ; 1880: jmp +3                          -> 0x1885 (.ret)
; .ebadf (0x1882):
6a f7                          ; 1882: push -9
58                             ; 1884: pop rax
; .ret (0x1885):
48 89 ec                       ; 1885: mov rsp, rbp
5d                             ; 1888: pop rbp
c3                             ; 1889: ret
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

  // === 16a. ns_to_due100 at 0x2600 (25 B, self_verified, zero OS IAT calls) ===
  // Converts rdi=ns (>= 1) -> rax=-ceil(ns / 100) (negative 100-ns relative FILETIME ticks).
  {
    name: "ns_to_due100",
    rva: 0x2600,
    slotIndex: -1,
    unwind: "leaf",
    kind: "self_verified",
    hex: `
48 89 f8                       ; 2600: mov rax, rdi
31 d2                          ; 2603: xor edx, edx
b9 64 00 00 00                 ; 2605: mov ecx, 100
48 f7 f1                       ; 260a: div rcx
48 85 d2                       ; 260d: test rdx, rdx
74 03                          ; 2610: jz +3                           -> 0x2615
48 ff c0                       ; 2612: inc rax
48 f7 d8                       ; 2615: neg rax
c3                             ; 2618: ret
`,
  },

  // === 16b. timer_arm_wait at 0x2620 (85 B <= 128 B) ===
  // Arms high-res waitable timer (rcx=hTimer, rdx=dueTime), waits INFINITE, and closes handle.
  {
    name: "timer_arm_wait",
    rva: 0x2620,
    slotIndex: -1,
    unwind: "frame-rbp-ehandler",
    hex: `
55                             ; 2620: push rbp
48 89 e5                       ; 2621: mov rbp, rsp
48 83 e4 f0                    ; 2624: and rsp, -16
48 83 ec 40                    ; 2628: sub rsp, 0x40
48 89 4c 24 38                 ; 262c: mov [rsp + 0x38], rcx           ; hTimer
48 89 54 24 30                 ; 2631: mov [rsp + 0x30], rdx           ; dueTime
48 8d 54 24 30                 ; 2636: lea rdx, [rsp + 0x30]           ; &dueTime
45 31 c0                       ; 263b: xor r8d, r8d                    ; lPeriod = 0
45 31 c9                       ; 263e: xor r9d, r9d                    ; pfnCompletion = NULL
4c 89 44 24 20                 ; 2641: mov [rsp + 0x20], r8            ; lpArg = NULL
4c 89 44 24 28                 ; 2646: mov [rsp + 0x28], r8            ; fResume = FALSE
ff 15 d7 9a 01 00              ; 264b: call [rip + 0x19ad7]            -> IAT[37] SetWaitableTimer (0x1C128)
85 c0                          ; 2651: test eax, eax
74 10                          ; 2653: jz +16                          -> 0x2665 (.close)
48 8b 4c 24 38                 ; 2655: mov rcx, [rsp + 0x38]           ; hTimer
ba ff ff ff ff                 ; 265a: mov edx, 0xffffffff             ; INFINITE
ff 15 cb 9a 01 00              ; 265f: call [rip + 0x19acb]            -> IAT[38] WaitForSingleObject (0x1C130)
; .close (0x2665):
48 8b 4c 24 38                 ; 2665: mov rcx, [rsp + 0x38]           ; hTimer
ff 15 f0 99 01 00              ; 266a: call [rip + 0x199f0]            -> IAT[12] CloseHandle (0x1C060)
48 89 ec                       ; 2670: mov rsp, rbp
5d                             ; 2673: pop rbp
c3                             ; 2674: ret
`,
  },

  // === 16c. slot_8_sleep_ns at 0x2680 (102 B <= 128 B) ===
  // Uses CREATE_WAITABLE_TIMER_HIGH_RESOLUTION (sub-ms accuracy), falling back to Sleep if unavailable.
  {
    name: "slot_8_sleep_ns",
    rva: 0x2680,
    slotIndex: 8,
    unwind: "frame-rbp-ehandler",
    hex: `
55                             ; 2680: push rbp
48 89 e5                       ; 2681: mov rbp, rsp
48 83 e4 f0                    ; 2684: and rsp, -16
48 83 ec 30                    ; 2688: sub rsp, 0x30
48 85 ff                       ; 268c: test rdi, rdi
74 4e                          ; 268f: jz +0x4e                        -> 0x26df (.done)
48 89 7c 24 28                 ; 2691: mov [rsp + 0x28], rdi           ; save ns
31 c9                          ; 2696: xor ecx, ecx                    ; lpTimerAttributes = NULL
31 d2                          ; 2698: xor edx, edx                    ; lpTimerName = NULL
41 b8 02 00 00 00              ; 269a: mov r8d, 2                      ; CREATE_WAITABLE_TIMER_HIGH_RESOLUTION
41 b9 03 00 1f 00              ; 26a0: mov r9d, 0x1f0003               ; TIMER_ALL_ACCESS
ff 15 74 9a 01 00              ; 26a6: call [rip + 0x19a74]            -> IAT[36] CreateWaitableTimerExW (0x1C120)
48 85 c0                       ; 26ac: test rax, rax
74 1e                          ; 26af: jz +0x1e                        -> 0x26cf (.fallback)
48 89 44 24 20                 ; 26b1: mov [rsp + 0x20], rax           ; save hTimer
48 8b 7c 24 28                 ; 26b6: mov rdi, [rsp + 0x28]           ; ns
e8 40 ff ff ff                 ; 26bb: call -0xc0                      -> 0x2600 (ns_to_due100)
48 8b 4c 24 20                 ; 26c0: mov rcx, [rsp + 0x20]           ; hTimer
48 89 c2                       ; 26c5: mov rdx, rax                    ; dueTime
e8 53 ff ff ff                 ; 26c8: call -0xad                      -> 0x2620 (timer_arm_wait)
eb 10                          ; 26cd: jmp +0x10                       -> 0x26df (.done)
; .fallback (0x26cf):
48 8b 7c 24 28                 ; 26cf: mov rdi, [rsp + 0x28]           ; ns
e8 b7 08 00 00                 ; 26d4: call +0x8b7                     -> 0x2f90 (ns_to_ms -> ecx)
ff 15 b1 99 01 00              ; 26d9: call [rip + 0x199b1]            -> IAT[18] Sleep (0x1C090)
; .done (0x26df):
31 c0                          ; 26df: xor eax, eax
48 89 ec                       ; 26e1: mov rsp, rbp
5d                             ; 26e4: pop rbp
c3                             ; 26e5: ret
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
    kind: "self_verified",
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
    kind: "self_verified",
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
    kind: "self_verified",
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
e8 ed 14 00 00                 ; 1dde: call +0x14ed                    -> 0x32d0 (call_get_file_info)
90                             ; 1de3: nop (keeps exact offsets below!)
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
    kind: "self_verified",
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

  // === 26. slot_16_dir_read at 0x1EF0 (115 B <= 128 B, self_verified) ===
  {
    name: "slot_16_dir_read",
    rva: 0x1ef0,
    slotIndex: 16,
    unwind: "frame-rbp-ehandler",
    kind: "self_verified",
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
e8 c0 16 00 00                 ; 1f1b: call +0x16c0                    -> 0x35e0 (call_find_next_w)
90                             ; 1f20: nop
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
    kind: "self_verified",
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

  // === 33. slot_23_getcwd at 0x2220 (107 B <= 128 B, self_verified) ===
  {
    name: "slot_23_getcwd",
    rva: 0x2220,
    slotIndex: 23,
    unwind: "frame-rbp-ehandler",
    kind: "self_verified",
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
e8 ab 13 00 00                 ; 2250: call +0x13ab                    -> 0x3600 (call_get_cwd_w)
90                             ; 2255: nop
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
    kind: "self_verified",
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
  // === S2. handle_resolve_rw at 0x28C0 (5 B tail jump -> handle_resolve_rw_impl at 0x3A20) ===
  {
    name: "handle_resolve_rw",
    rva: 0x28c0,
    slotIndex: -1,
    unwind: "leaf",
    kind: "self_verified",
    hex: `
e9 5b 11 00 00                 ; 28c0: jmp +0x115b                     -> 0x3a20 (handle_resolve_rw_impl)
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
83 f8 04                       ; 2bbb: cmp eax, 4                      ; 4 concurrent dir slots at 0x2A000..0x2AFFF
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
83 e7 03                       ; 2e50: and edi, 3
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

  // === N1. call_readfile at 0x3000 (audited_os_thunk, 54 B) ===
  // Input: rcx=HANDLE, rdx=lpBuffer, r8d=len. Calls ReadFile + GetLastError (109->0 else xlate_win32_err).
  {
    name: "call_readfile",
    rva: 0x3000,
    slotIndex: -1,
    unwind: "frame-rbp-ehandler",
    hex: `
55                             ; 3000: push rbp
48 89 e5                       ; 3001: mov rbp, rsp
48 83 e4 f0                    ; 3004: and rsp, -16
48 83 ec 40                    ; 3008: sub rsp, 0x40
4c 8d 4d f8                    ; 300c: lea r9, [rbp - 8]               ; lpNumberOfBytesRead
48 83 64 24 20 00              ; 3010: and qword [rsp + 0x20], 0       ; lpOverlapped = NULL
ff 15 fc 8f 01 00              ; 3016: call [rip + 0x18ffc]            -> IAT[3] ReadFile (0x1C018)
85 c0                          ; 301c: test eax, eax
74 05                          ; 301e: jz +5                           -> 0x3025 (.err)
8b 45 f8                       ; 3020: mov eax, [rbp - 8]
eb 15                          ; 3023: jmp +21                         -> 0x303a (.ret)
; .err (0x3025):
ff 15 fd 8f 01 00              ; 3025: call [rip + 0x18ffd]            -> IAT[5] GetLastError (0x1C028)
83 f8 6d                       ; 302b: cmp eax, 109                    ; ERROR_BROKEN_PIPE -> 0
75 04                          ; 302e: jne +4                          -> 0x3034
31 c0                          ; 3030: xor eax, eax
eb 06                          ; 3032: jmp +6                          -> 0x303a (.ret)
e8 87 e3 ff ff                 ; 3034: call -0x1c79                    -> 0x13c0 (xlate_win32_err)
90                             ; 3039: nop
; .ret (0x303a):
48 89 ec                       ; 303a: mov rsp, rbp
5d                             ; 303d: pop rbp
c3                             ; 303e: ret
`,
  },

  // === N2. call_writefile at 0x3040 (audited_os_thunk, 42 B) ===
  // Input: rcx=HANDLE, rdx=lpBuffer, r8d=len, rax=lpOverlapped_or_0.
  {
    name: "call_writefile",
    rva: 0x3040,
    slotIndex: -1,
    unwind: "frame-rbp-ehandler",
    hex: `
55                             ; 3040: push rbp
48 89 e5                       ; 3041: mov rbp, rsp
48 83 e4 f0                    ; 3044: and rsp, -16
48 83 ec 40                    ; 3048: sub rsp, 0x40
48 89 44 24 20                 ; 304c: mov [rsp + 0x20], rax           ; lpOverlapped
4c 8d 4d f8                    ; 3051: lea r9, [rbp - 8]               ; lpNumberOfBytesWritten
ff 15 c5 8f 01 00              ; 3055: call [rip + 0x18fc5]            -> IAT[4] WriteFile (0x1C020)
85 c0                          ; 305b: test eax, eax
74 05                          ; 305d: jz +5                           -> 0x3064 (.err)
8b 45 f8                       ; 305f: mov eax, [rbp - 8]
eb 05                          ; 3062: jmp +5                          -> 0x3069 (.ret)
; .err (0x3064):
e8 77 eb ff ff                 ; 3064: call -0x1489                    -> 0x1be0 (win32_err_ret)
; .ret (0x3069):
48 89 ec                       ; 3069: mov rsp, rbp
5d                             ; 306c: pop rbp
c3                             ; 306d: ret
`,
  },

  // === N3. call_close_handle at 0x3070 (audited_os_thunk, 28 B) ===
  {
    name: "call_close_handle",
    rva: 0x3070,
    slotIndex: -1,
    unwind: "frame-rbp-ehandler",
    hex: `
55                             ; 3070: push rbp
48 89 e5                       ; 3071: mov rbp, rsp
48 83 e4 f0                    ; 3074: and rsp, -16
48 83 ec 20                    ; 3078: sub rsp, 0x20
ff 15 de 8f 01 00              ; 307c: call [rip + 0x18fde]            -> IAT[12] CloseHandle (0x1C060)
e8 49 eb ff ff                 ; 3082: call -0x14b7                    -> 0x1bd0 (win32_bool_ret)
48 89 ec                       ; 3087: mov rsp, rbp
5d                             ; 308a: pop rbp
c3                             ; 308b: ret
`,
  },

  // === N4. call_find_close at 0x3090 (audited_os_thunk, 28 B) ===
  {
    name: "call_find_close",
    rva: 0x3090,
    slotIndex: -1,
    unwind: "frame-rbp-ehandler",
    hex: `
55                             ; 3090: push rbp
48 89 e5                       ; 3091: mov rbp, rsp
48 83 e4 f0                    ; 3094: and rsp, -16
48 83 ec 20                    ; 3098: sub rsp, 0x20
ff 15 2e 90 01 00              ; 309c: call [rip + 0x1902e]            -> IAT[26] FindClose (0x1C0D0)
e8 29 eb ff ff                 ; 30a2: call -0x14d7                    -> 0x1bd0 (win32_bool_ret)
48 89 ec                       ; 30a7: mov rsp, rbp
5d                             ; 30aa: pop rbp
c3                             ; 30ab: ret
`,
  },

  // === N5. wsa_err_ret at 0x30B0 (audited_os_thunk, 28 B) ===
  {
    name: "wsa_err_ret",
    rva: 0x30b0,
    slotIndex: -1,
    unwind: "frame-rbp",
    hex: `
55                             ; 30b0: push rbp
48 89 e5                       ; 30b1: mov rbp, rsp
48 83 e4 f0                    ; 30b4: and rsp, -16
48 83 ec 20                    ; 30b8: sub rsp, 0x20
ff 15 d6 90 01 00              ; 30bc: call [rip + 0x190d6]            -> WS2_32[1] WSAGetLastError (0x1C198)
e8 69 05 00 00                 ; 30c2: call +0x569                     -> 0x3630 (map_wsa_err)
48 89 ec                       ; 30c7: mov rsp, rbp
5d                             ; 30ca: pop rbp
c3                             ; 30cb: ret
`,
  },

  // === N6. wsa_ensure_open at 0x30D0 (audited_os_thunk, 120 B) ===
  // Input: edi = nonblock (0 or 1). Initializes WSAStartup(0x0202) lazily, opens TCP IPv4 socket,
  // optionally calls wsa_set_nonblock. Output: rax = SOCKET or -HOST_ERRNO.
  {
    name: "wsa_ensure_open",
    rva: 0x30d0,
    slotIndex: -1,
    unwind: "frame-rbp-ehandler",
    hex: `
55                             ; 30d0: push rbp
48 89 e5                       ; 30d1: mov rbp, rsp
48 83 e4 f0                    ; 30d4: and rsp, -16
48 83 ec 30                    ; 30d8: sub rsp, 0x30
89 7d fc                       ; 30dc: mov [rbp - 4], edi              ; nonblock
80 3d 6a 0f 02 00 00           ; 30df: cmp byte [rip + 0x20f6a], 0     -> 0x24050 (wsaInited)
75 1d                          ; 30e6: jne +29                         -> 0x3105 (.open)
b9 02 02 00 00                 ; 30e8: mov ecx, 0x0202
48 8d 15 0c 2c 02 00           ; 30ed: lea rdx, [rip + 0x22c0c]        -> 0x25D00 (WSADATA)
ff 15 96 90 01 00              ; 30f4: call [rip + 0x19096]            -> WS2_32[0] WSAStartup (0x1C190)
85 c0                          ; 30fa: test eax, eax
75 42                          ; 30fc: jnz +66                         -> 0x3140 (.eio)
c6 05 4b 0f 02 00 01           ; 30fe: mov byte [rip + 0x20f4b], 1     -> 0x24050
; .open (0x3105):
b9 02 00 00 00                 ; 3105: mov ecx, 2                      ; AF_INET
ba 01 00 00 00                 ; 310a: mov edx, 1                      ; SOCK_STREAM
41 b8 06 00 00 00              ; 310f: mov r8d, 6                      ; IPPROTO_TCP
ff 15 85 90 01 00              ; 3115: call [rip + 0x19085]            -> WS2_32[2] socket (0x1C1A0)
48 83 f8 ff                    ; 311b: cmp rax, -1
74 18                          ; 311f: je +24                          -> 0x3139 (.err)
83 7d fc 00                    ; 3121: cmp dword [rbp - 4], 0
74 1e                          ; 3125: je +30                          -> 0x3145 (.ret)
48 89 45 f0                    ; 3127: mov [rbp - 16], rax
48 89 c1                       ; 312b: mov rcx, rax
e8 1d 00 00 00                 ; 312e: call +0x1d                      -> 0x3150 (wsa_set_nonblock)
48 8b 45 f0                    ; 3133: mov rax, [rbp - 16]
eb 0c                          ; 3137: jmp +12                         -> 0x3145 (.ret)
; .err (0x3139):
e8 72 ff ff ff                 ; 3139: call -0x8e                      -> 0x30b0 (wsa_err_ret)
eb 05                          ; 313e: jmp +5                          -> 0x3145 (.ret)
; .eio (0x3140):
6a fb                          ; 3140: push -5
58                             ; 3142: pop rax
90 90                          ; 3143: nop pad
; .ret (0x3145):
48 89 ec                       ; 3145: mov rsp, rbp
5d                             ; 3148: pop rbp
c3                             ; 3149: ret
`,
  },

  // === N7. wsa_set_nonblock at 0x3150 (audited_os_thunk, 42 B) ===
  // Input: rcx = SOCKET. Sets FIONBIO (0x8004667E) = 1 at 0x25F10.
  {
    name: "wsa_set_nonblock",
    rva: 0x3150,
    slotIndex: -1,
    unwind: "frame-rbp-ehandler",
    hex: `
55                             ; 3150: push rbp
48 89 e5                       ; 3151: mov rbp, rsp
48 83 e4 f0                    ; 3154: and rsp, -16
48 83 ec 20                    ; 3158: sub rsp, 0x20
c7 05 aa 2d 02 00 01 00 00 00  ; 315c: mov dword [rip + 0x22daa], 1    -> 0x25F10 (one)
ba 7e 66 04 80                 ; 3166: mov edx, 0x8004667e             ; FIONBIO
4c 8d 05 9e 2d 02 00           ; 316b: lea r8, [rip + 0x22d9e]         -> 0x25F10
ff 15 38 90 01 00              ; 3172: call [rip + 0x19038]            -> WS2_32[4] ioctlsocket (0x1C1B0)
48 89 ec                       ; 3178: mov rsp, rbp
5d                             ; 317b: pop rbp
c3                             ; 317c: ret
`,
  },

  // === N8. wsa_bind_listen at 0x3180 (audited_os_thunk, 58 B) ===
  // Input: rdi = SOCKET, esi = backlog. Uses sockaddr_in at 0x25F00. Returns 0 or -HOST_ERRNO.
  {
    name: "wsa_bind_listen",
    rva: 0x3180,
    slotIndex: -1,
    unwind: "frame-rbp-ehandler",
    hex: `
55                             ; 3180: push rbp
48 89 e5                       ; 3181: mov rbp, rsp
48 83 e4 f0                    ; 3184: and rsp, -16
48 83 ec 30                    ; 3188: sub rsp, 0x30
48 89 7d f8                    ; 318c: mov [rbp - 8], rdi              ; sock
89 75 f4                       ; 3190: mov [rbp - 12], esi             ; backlog
48 89 f9                       ; 3193: mov rcx, rdi
48 8d 15 63 2d 02 00           ; 3196: lea rdx, [rip + 0x22d63]        -> 0x25F00 (sockaddr_in)
41 b8 10 00 00 00              ; 319d: mov r8d, 16
ff 15 0f 90 01 00              ; 31a3: call [rip + 0x1900f]            -> WS2_32[5] bind (0x1C1B8)
85 c0                          ; 31a9: test eax, eax
75 13                          ; 31ab: jnz +19                         -> 0x31c0 (.err)
48 8b 4d f8                    ; 31ad: mov rcx, [rbp - 8]
8b 55 f4                       ; 31b1: mov edx, [rbp - 12]
ff 15 06 90 01 00              ; 31b4: call [rip + 0x19006]            -> WS2_32[6] listen (0x1C1C0)
85 c0                          ; 31ba: test eax, eax
75 02                          ; 31bc: jnz +2                          -> 0x31c0 (.err)
eb 05                          ; 31be: jmp +5                          -> 0x31c5 (.ret)
; .err (0x31c0):
e8 eb fe ff ff                 ; 31c0: call -0x115                     -> 0x30b0 (wsa_err_ret)
; .ret (0x31c5):
48 89 ec                       ; 31c5: mov rsp, rbp
5d                             ; 31c8: pop rbp
c3                             ; 31c9: ret
`,
  },

  // === N9. wsa_closesocket at 0x3200 (audited_os_thunk, 30 B) ===
  // Input: rcx = SOCKET. Returns 0 or -HOST_ERRNO.
  {
    name: "wsa_closesocket",
    rva: 0x3200,
    slotIndex: -1,
    unwind: "frame-rbp-ehandler",
    hex: `
55                             ; 3200: push rbp
48 89 e5                       ; 3201: mov rbp, rsp
48 83 e4 f0                    ; 3204: and rsp, -16
48 83 ec 20                    ; 3208: sub rsp, 0x20
ff 15 ce 8f 01 00              ; 320c: call [rip + 0x18fce]            -> WS2_32[10] closesocket (0x1C1E0)
85 c0                          ; 3212: test eax, eax
74 05                          ; 3214: jz +5                           -> 0x321b (.ret)
e8 95 fe ff ff                 ; 3216: call -0x16b                     -> 0x30b0 (wsa_err_ret)
; .ret (0x321b):
48 89 ec                       ; 321b: mov rsp, rbp
5d                             ; 321e: pop rbp
c3                             ; 321f: ret
`,
  },

  // === N10. wsa_recv at 0x3220 (audited_os_thunk, 36 B) ===
  // Input: rcx=SOCKET, rdx=buf, r8d=len. Returns bytes_read (>=0) or -HOST_ERRNO.
  {
    name: "wsa_recv",
    rva: 0x3220,
    slotIndex: -1,
    unwind: "frame-rbp-ehandler",
    hex: `
55                             ; 3220: push rbp
48 89 e5                       ; 3221: mov rbp, rsp
48 83 e4 f0                    ; 3224: and rsp, -16
48 83 ec 20                    ; 3228: sub rsp, 0x20
45 31 c9                       ; 322c: xor r9d, r9d                    ; flags = 0
ff 15 b3 8f 01 00              ; 322f: call [rip + 0x18fb3]            -> WS2_32[11] recv (0x1C1E8)
48 63 c0                       ; 3235: movsxd rax, eax
48 85 c0                       ; 3238: test rax, rax
79 05                          ; 323b: jns +5                          -> 0x3242 (.ret)
e8 6e fe ff ff                 ; 323d: call -0x192                     -> 0x30b0 (wsa_err_ret)
; .ret (0x3242):
48 89 ec                       ; 3242: mov rsp, rbp
5d                             ; 3245: pop rbp
c3                             ; 3246: ret
`,
  },

  // === N11. wsa_send at 0x3250 (audited_os_thunk, 36 B) ===
  // Input: rcx=SOCKET, rdx=buf, r8d=len. Returns bytes_written (>=0) or -HOST_ERRNO.
  {
    name: "wsa_send",
    rva: 0x3250,
    slotIndex: -1,
    unwind: "frame-rbp-ehandler",
    hex: `
55                             ; 3250: push rbp
48 89 e5                       ; 3251: mov rbp, rsp
48 83 e4 f0                    ; 3254: and rsp, -16
48 83 ec 20                    ; 3258: sub rsp, 0x20
45 31 c9                       ; 325c: xor r9d, r9d                    ; flags = 0
ff 15 8b 8f 01 00              ; 325f: call [rip + 0x18f8b]            -> WS2_32[12] send (0x1C1F0)
48 63 c0                       ; 3265: movsxd rax, eax
48 85 c0                       ; 3268: test rax, rax
79 05                          ; 326b: jns +5                          -> 0x3272 (.ret)
e8 3e fe ff ff                 ; 326d: call -0x1c2                     -> 0x30b0 (wsa_err_ret)
; .ret (0x3272):
48 89 ec                       ; 3272: mov rsp, rbp
5d                             ; 3275: pop rbp
c3                             ; 3276: ret
`,
  },

  // === N12. wsa_poll at 0x3280 (audited_os_thunk, 58 B) ===
  // Input: edx = nfds, r8d = timeout_ms. If nfds==0 calls Sleep(timeout_ms) (if >0) and returns 0;
  // else calls WSAPoll(0x2B000, nfds, timeout_ms). Returns count (>=0) or -HOST_ERRNO.
  {
    name: "wsa_poll",
    rva: 0x3280,
    slotIndex: -1,
    unwind: "frame-rbp-ehandler",
    hex: `
55                             ; 3280: push rbp
48 89 e5                       ; 3281: mov rbp, rsp
48 83 e4 f0                    ; 3284: and rsp, -16
48 83 ec 20                    ; 3288: sub rsp, 0x20
85 d2                          ; 328c: test edx, edx
74 20                          ; 328e: jz +32                          -> 0x32b0 (.empty)
48 8d 0d 69 85 02 00           ; 3290: lea rcx, [rip + 0x28569]        -> 0x2B800 (wsaPollFds)
ff 15 5b 8f 01 00              ; 3297: call [rip + 0x18f5b]            -> WS2_32[13] WSAPoll (0x1C1F8)
48 63 c0                       ; 329d: movsxd rax, eax
48 85 c0                       ; 32a0: test rax, rax
79 1c                          ; 32a3: jns +28                         -> 0x32c1 (.ret)
e8 06 fe ff ff                 ; 32a5: call -0x1fa                     -> 0x30b0 (wsa_err_ret)
eb 15                          ; 32aa: jmp +21                         -> 0x32c1 (.ret)
90 90 90 90                    ; 32ac: nop pad
; .empty (0x32b0):
45 85 c0                       ; 32b0: test r8d, r8d
7e 0a                          ; 32b3: jle +10                         -> 0x32bf (.zero)
44 89 c1                       ; 32b5: mov ecx, r8d
ff 15 d2 8d 01 00              ; 32b8: call [rip + 0x18dd2]            -> IAT[18] Sleep (0x1C090)
90                             ; 32be: nop
; .zero (0x32bf):
31 c0                          ; 32bf: xor eax, eax
; .ret (0x32c1):
48 89 ec                       ; 32c1: mov rsp, rbp
5d                             ; 32c4: pop rbp
c3                             ; 32c5: ret
`,
  },

  // === N14. call_get_file_info at 0x32D0 (audited_os_thunk, 23 B) ===
  // Input: rcx = hFile, rdx = lpFileInformation. Calls GetFileInformationByHandle.
  {
    name: "call_get_file_info",
    rva: 0x32d0,
    slotIndex: -1,
    unwind: "frame-rbp-ehandler",
    hex: `
55                             ; 32d0: push rbp
48 89 e5                       ; 32d1: mov rbp, rsp
48 83 e4 f0                    ; 32d4: and rsp, -16
48 83 ec 20                    ; 32d8: sub rsp, 0x20
ff 15 ce 8d 01 00              ; 32dc: call [rip + 0x18dce]            -> IAT[22] GetFileInformationByHandle (0x1C0B0)
48 89 ec                       ; 32e2: mov rsp, rbp
5d                             ; 32e5: pop rbp
c3                             ; 32e6: ret
`,
  },

  // === N15. wsa_connect at 0x32F0 (audited_os_thunk, 42 B) ===
  // Input: rdi = SOCKET. Uses sockaddr_in at 0x25F00. Returns 0 or -HOST_ERRNO.
  {
    name: "wsa_connect",
    rva: 0x32f0,
    slotIndex: -1,
    unwind: "frame-rbp-ehandler",
    hex: `
55                             ; 32f0: push rbp
48 89 e5                       ; 32f1: mov rbp, rsp
48 83 e4 f0                    ; 32f4: and rsp, -16
48 83 ec 20                    ; 32f8: sub rsp, 0x20
48 89 f9                       ; 32fc: mov rcx, rdi
48 8d 15 fa 2b 02 00           ; 32ff: lea rdx, [rip + 0x22bfa]        -> 0x25F00 (sockaddr_in)
41 b8 10 00 00 00              ; 3306: mov r8d, 16
ff 15 be 8e 01 00              ; 330c: call [rip + 0x18ebe]            -> WS2_32[8] connect (0x1C1D0)
85 c0                          ; 3312: test eax, eax
74 05                          ; 3314: jz +5                           -> 0x331b (.ret)
e8 95 fd ff ff                 ; 3316: call -0x26b                     -> 0x30b0 (wsa_err_ret)
; .ret (0x331b):
48 89 ec                       ; 331b: mov rsp, rbp
5d                             ; 331e: pop rbp
c3                             ; 331f: ret
`,
  },

  // === N16. wsa_shutdown at 0x3320 (audited_os_thunk, 35 B) ===
  // Input: rdi = SOCKET, esi = how (0..2). Returns 0 or -HOST_ERRNO.
  {
    name: "wsa_shutdown",
    rva: 0x3320,
    slotIndex: -1,
    unwind: "frame-rbp-ehandler",
    hex: `
55                             ; 3320: push rbp
48 89 e5                       ; 3321: mov rbp, rsp
48 83 e4 f0                    ; 3324: and rsp, -16
48 83 ec 20                    ; 3328: sub rsp, 0x20
48 89 f9                       ; 332c: mov rcx, rdi
89 f2                          ; 332f: mov edx, esi
ff 15 a1 8e 01 00              ; 3331: call [rip + 0x18ea1]            -> WS2_32[9] shutdown (0x1C1D8)
85 c0                          ; 3337: test eax, eax
74 05                          ; 3339: jz +5                           -> 0x3340 (.ret)
e8 70 fd ff ff                 ; 333b: call -0x290                     -> 0x30b0 (wsa_err_ret)
; .ret (0x3340):
48 89 ec                       ; 3340: mov rsp, rbp
5d                             ; 3343: pop rbp
c3                             ; 3344: ret
`,
  },

  // === N17. wsa_accept_nb at 0x3350 (audited_os_thunk, 58 B) ===
  // Input: rdi = listen SOCKET. Calls accept + wsa_set_nonblock. Returns client SOCKET or -HOST_ERRNO.
  {
    name: "wsa_accept_nb",
    rva: 0x3350,
    slotIndex: -1,
    unwind: "frame-rbp-ehandler",
    hex: `
55                             ; 3350: push rbp
48 89 e5                       ; 3351: mov rbp, rsp
48 83 e4 f0                    ; 3354: and rsp, -16
48 83 ec 30                    ; 3358: sub rsp, 0x30
48 89 f9                       ; 335c: mov rcx, rdi
31 d2                          ; 335f: xor edx, edx
45 31 c0                       ; 3361: xor r8d, r8d
ff 15 5e 8e 01 00              ; 3364: call [rip + 0x18e5e]            -> WS2_32[7] accept (0x1C1C8)
48 83 f8 ff                    ; 336a: cmp rax, -1
74 12                          ; 336e: je +18                          -> 0x3382 (.err)
48 89 45 f8                    ; 3370: mov [rbp - 8], rax
48 89 c1                       ; 3374: mov rcx, rax
e8 d4 fd ff ff                 ; 3377: call -0x22c                     -> 0x3150 (wsa_set_nonblock)
48 8b 45 f8                    ; 337c: mov rax, [rbp - 8]
eb 05                          ; 3380: jmp +5                          -> 0x3387 (.ret)
; .err (0x3382):
e8 29 fd ff ff                 ; 3382: call -0x2d7                     -> 0x30b0 (wsa_err_ret)
; .ret (0x3387):
48 89 ec                       ; 3387: mov rsp, rbp
5d                             ; 338a: pop rbp
c3                             ; 338b: ret
`,
  },

  // === S21. slot_26_tcp_listen at 0x3390 (self_verified, 92 B <= 128 B) ===
  // host_tcp_listen(rdi=addr_ptr, esi=port, edx=backlog) -> listen_h or -HOST_ERRNO
  {
    name: "slot_26_tcp_listen",
    rva: 0x3390,
    slotIndex: 26,
    unwind: "frame-rbp-ehandler",
    kind: "self_verified",
    hex: `
55                             ; 3390: push rbp
48 89 e5                       ; 3391: mov rbp, rsp
48 83 e4 f0                    ; 3394: and rsp, -16
48 83 ec 30                    ; 3398: sub rsp, 0x30
89 55 fc                       ; 339c: mov [rbp - 4], edx              ; backlog
e8 0c 03 00 00                 ; 339f: call +0x30c                     -> 0x36b0 (fill_sockaddr_in)
bf 01 00 00 00                 ; 33a4: mov edi, 1                      ; nonblock = 1
e8 22 fd ff ff                 ; 33a9: call -0x2de                     -> 0x30d0 (wsa_ensure_open)
48 85 c0                       ; 33ae: test rax, rax
78 34                          ; 33b1: js +52                          -> 0x33e7 (.ret)
48 89 45 f0                    ; 33b3: mov [rbp - 16], rax             ; sock
48 89 c7                       ; 33b7: mov rdi, rax
8b 75 fc                       ; 33ba: mov esi, [rbp - 4]              ; backlog
e8 be fd ff ff                 ; 33bd: call -0x242                     -> 0x3180 (wsa_bind_listen)
48 85 c0                       ; 33c2: test rax, rax
78 0c                          ; 33c5: js +12                          -> 0x33d3 (.close_err)
48 8b 7d f0                    ; 33c7: mov rdi, [rbp - 16]
e8 d0 01 00 00                 ; 33cb: call +0x1d0                     -> 0x35a0 (alloc_or_close_sock)
eb 15                          ; 33d0: jmp +21                         -> 0x33e7 (.ret)
90                             ; 33d2: nop
; .close_err (0x33d3):
48 89 45 e8                    ; 33d3: mov [rbp - 24], rax             ; save -errno
48 8b 4d f0                    ; 33d7: mov rcx, [rbp - 16]             ; sock
e8 20 fe ff ff                 ; 33db: call -0x1e0                     -> 0x3200 (wsa_closesocket)
48 8b 45 e8                    ; 33e0: mov rax, [rbp - 24]
eb 01                          ; 33e4: jmp +1 -> 33e7
90                             ; 33e6: nop
; .ret (0x33e7):
48 89 ec                       ; 33e7: mov rsp, rbp
5d                             ; 33ea: pop rbp
c3                             ; 33eb: ret
`,
  },

  // === S22. slot_27_tcp_accept at 0x33F0 (self_verified, 52 B <= 128 B) ===
  // host_tcp_accept(rdi=listen_h) -> client_h or -HOST_ERRNO
  {
    name: "slot_27_tcp_accept",
    rva: 0x33f0,
    slotIndex: 27,
    unwind: "frame-rbp-ehandler",
    kind: "self_verified",
    hex: `
55                             ; 33f0: push rbp
48 89 e5                       ; 33f1: mov rbp, rsp
48 83 e4 f0                    ; 33f4: and rsp, -16
48 83 ec 20                    ; 33f8: sub rsp, 0x20
41 ba 04 00 00 00              ; 33fc: mov r10d, 4                     ; mode = 4 (socket)
e8 b9 f4 ff ff                 ; 3402: call -0xb47                     -> 0x28c0 (handle_resolve_rw)
48 85 c9                       ; 3407: test rcx, rcx
74 17                          ; 340a: jz +23                          -> 0x3423 (.ebadf)
48 89 cf                       ; 340c: mov rdi, rcx
e8 3c ff ff ff                 ; 340f: call -0xc4                      -> 0x3350 (wsa_accept_nb)
48 85 c0                       ; 3414: test rax, rax
78 0f                          ; 3417: js +15                          -> 0x3428 (.ret)
48 89 c7                       ; 3419: mov rdi, rax
e8 7f 01 00 00                 ; 341c: call +0x17f                     -> 0x35a0 (alloc_or_close_sock)
eb 05                          ; 3421: jmp +5                          -> 0x3428 (.ret)
; .ebadf (0x3423):
6a f7                          ; 3423: push -9
58                             ; 3425: pop rax
90 90                          ; 3426: nop pad
; .ret (0x3428):
48 89 ec                       ; 3428: mov rsp, rbp
5d                             ; 342b: pop rbp
c3                             ; 342c: ret
`,
  },

  // === S23. slot_28_tcp_connect at 0x3430 (self_verified, 84 B <= 128 B) ===
  // host_tcp_connect(rdi=addr_ptr, esi=port) -> client_h or -HOST_ERRNO (blocking connect)
  {
    name: "slot_28_tcp_connect",
    rva: 0x3430,
    slotIndex: 28,
    unwind: "frame-rbp-ehandler",
    kind: "self_verified",
    hex: `
55                             ; 3430: push rbp
48 89 e5                       ; 3431: mov rbp, rsp
48 83 e4 f0                    ; 3434: and rsp, -16
48 83 ec 30                    ; 3438: sub rsp, 0x30
e8 6f 02 00 00                 ; 343c: call +0x26f                     -> 0x36b0 (fill_sockaddr_in)
31 ff                          ; 3441: xor edi, edi                    ; nonblock = 0 (blocking connect)
e8 88 fc ff ff                 ; 3443: call -0x378                     -> 0x30d0 (wsa_ensure_open)
48 85 c0                       ; 3448: test rax, rax
78 30                          ; 344b: js +48                          -> 0x347d (.ret)
48 89 45 f0                    ; 344d: mov [rbp - 16], rax             ; sock
48 89 c7                       ; 3451: mov rdi, rax
e8 97 fe ff ff                 ; 3454: call -0x169                     -> 0x32f0 (wsa_connect)
48 85 c0                       ; 3459: test rax, rax
78 0c                          ; 345c: js +12                          -> 0x346a (.close_err)
48 8b 7d f0                    ; 345e: mov rdi, [rbp - 16]
e8 39 01 00 00                 ; 3462: call +0x139                     -> 0x35a0 (alloc_or_close_sock)
eb 14                          ; 3467: jmp +20                         -> 0x347d (.ret)
90                             ; 3469: nop
; .close_err (0x346a):
48 89 45 e8                    ; 346a: mov [rbp - 24], rax
48 8b 4d f0                    ; 346e: mov rcx, [rbp - 16]
e8 89 fd ff ff                 ; 3472: call -0x277                     -> 0x3200 (wsa_closesocket)
48 8b 45 e8                    ; 3477: mov rax, [rbp - 24]
90 90                          ; 347b: nop pad
; .ret (0x347d):
48 89 ec                       ; 347d: mov rsp, rbp
5d                             ; 3480: pop rbp
c3                             ; 3481: ret
`,
  },

  // === S24. slot_29_tcp_shutdown at 0x3490 (self_verified, 58 B <= 128 B) ===
  // host_tcp_shutdown(rdi=sock_h, esi=how) -> 0 or -HOST_ERRNO
  {
    name: "slot_29_tcp_shutdown",
    rva: 0x3490,
    slotIndex: 29,
    unwind: "frame-rbp-ehandler",
    kind: "self_verified",
    hex: `
55                             ; 3490: push rbp
48 89 e5                       ; 3491: mov rbp, rsp
48 83 e4 f0                    ; 3494: and rsp, -16
48 83 ec 20                    ; 3498: sub rsp, 0x20
83 fe 02                       ; 349c: cmp esi, 2
77 1a                          ; 349f: ja +26                          -> 0x34bb (.einval)
41 ba 04 00 00 00              ; 34a1: mov r10d, 4                     ; mode = 4 (socket)
e8 14 f4 ff ff                 ; 34a7: call -0xbec                     -> 0x28c0 (handle_resolve_rw)
48 85 c9                       ; 34ac: test rcx, rcx
74 10                          ; 34af: jz +16                          -> 0x34c1 (.ebadf)
48 89 cf                       ; 34b1: mov rdi, rcx
e8 67 fe ff ff                 ; 34b4: call -0x199                     -> 0x3320 (wsa_shutdown)
eb 09                          ; 34b9: jmp +9                          -> 0x34c4 (.ret)
; .einval (0x34bb):
6a ea                          ; 34bb: push -22
58                             ; 34bd: pop rax
eb 04                          ; 34be: jmp +4                          -> 0x34c4 (.ret)
90                             ; 34c0: nop
; .ebadf (0x34c1):
6a f7                          ; 34c1: push -9
58                             ; 34c3: pop rax
; .ret (0x34c4):
48 89 ec                       ; 34c4: mov rsp, rbp
5d                             ; 34c7: pop rbp
c3                             ; 34c8: ret
`,
  },

  // === S25. slot_30_poll_create at 0x34D0 (self_verified, 64 B <= 128 B) ===
  // host_poll_create() -> poll_h or -EMFILE
  {
    name: "slot_30_poll_create",
    rva: 0x34d0,
    slotIndex: 30,
    unwind: "frame-rbp-ehandler",
    kind: "self_verified",
    hex: `
55                             ; 34d0: push rbp
48 89 e5                       ; 34d1: mov rbp, rsp
48 83 e4 f0                    ; 34d4: and rsp, -16
48 83 ec 20                    ; 34d8: sub rsp, 0x20
e8 ff 01 00 00                 ; 34dc: call +0x1ff                     -> 0x36e0 (poll_set_alloc -> rax=pollIdx or -24)
48 85 c0                       ; 34e1: test rax, rax
78 24                          ; 34e4: js +36                          -> 0x350a (.ret)
89 45 fc                       ; 34e6: mov [rbp - 4], eax              ; save pollIdx
89 c2                          ; 34e9: mov edx, eax                    ; aux = pollIdx
bf 01 00 00 00                 ; 34eb: mov edi, 1                      ; non-zero handle val
be 05 00 00 00                 ; 34f0: mov esi, 5                      ; kind = 5 (poll)
e8 66 f4 ff ff                 ; 34f5: call -0xb9a                     -> 0x2960 (handle_alloc)
48 85 c0                       ; 34fa: test rax, rax
79 0b                          ; 34fd: jns +11                         -> 0x350a (.ret)
8b 7d fc                       ; 34ff: mov edi, [rbp - 4]
e8 29 02 00 00                 ; 3502: call +0x229                     -> 0x3730 (poll_set_free)
6a e8                          ; 3507: push -24
58                             ; 3509: pop rax                         ; -EMFILE
; .ret (0x350a):
48 89 ec                       ; 350a: mov rsp, rbp
5d                             ; 350d: pop rbp
c3                             ; 350e: ret
`,
  },

  // === S26. slot_31_poll_ctl at 0x3520 (self_verified, 95 B <= 128 B) ===
  // host_poll_ctl(rdi=ph, esi=op, edx=target_h, ecx=events, r8d=tag) -> 0 or -HOST_ERRNO
  {
    name: "slot_31_poll_ctl",
    rva: 0x3520,
    slotIndex: 31,
    unwind: "frame-rbp-ehandler",
    kind: "self_verified",
    hex: `
55                             ; 3520: push rbp
48 89 e5                       ; 3521: mov rbp, rsp
48 83 e4 f0                    ; 3524: and rsp, -16
48 83 ec 30                    ; 3528: sub rsp, 0x30
89 75 fc                       ; 352c: mov [rbp - 4], esi              ; op
89 55 f8                       ; 352f: mov [rbp - 8], edx              ; target_h
89 4d f4                       ; 3532: mov [rbp - 12], ecx             ; events
44 89 45 f0                    ; 3535: mov [rbp - 16], r8d             ; tag
41 ba 05 00 00 00              ; 3539: mov r10d, 5                     ; mode = 5 (poll)
e8 7c f3 ff ff                 ; 353f: call -0xc84                     -> 0x28c0 (handle_resolve_rw -> rcx=1, r11d=pollIdx)
48 85 c9                       ; 3544: test rcx, rcx
74 2e                          ; 3547: jz +46                          -> 0x3577 (.ebadf)
44 89 5d ec                    ; 3549: mov [rbp - 20], r11d            ; pollIdx
8b 7d f8                       ; 354d: mov edi, [rbp - 8]              ; target_h
41 ba 04 00 00 00              ; 3550: mov r10d, 4                     ; mode = 4 (socket)
e8 65 f3 ff ff                 ; 3556: call -0xc9b                     -> 0x28c0 (handle_resolve_rw)
48 85 c9                       ; 355b: test rcx, rcx
74 17                          ; 355e: jz +23                          -> 0x3577 (.ebadf)
8b 7d ec                       ; 3560: mov edi, [rbp - 20]             ; pollIdx
8b 75 fc                       ; 3563: mov esi, [rbp - 4]              ; op
8b 55 f8                       ; 3566: mov edx, [rbp - 8]              ; target_h
8b 4d f4                       ; 3569: mov ecx, [rbp - 12]             ; events
44 8b 45 f0                    ; 356c: mov r8d, [rbp - 16]             ; tag
e8 db 01 00 00                 ; 3570: call +0x1db                     -> 0x3750 (poll_ctl_exec)
eb 03                          ; 3575: jmp +3                          -> 0x357a (.ret)
; .ebadf (0x3577):
6a f7                          ; 3577: push -9
58                             ; 3579: pop rax
; .ret (0x357a):
48 89 ec                       ; 357a: mov rsp, rbp
5d                             ; 357d: pop rbp
c3                             ; 357e: ret
`,
  },

  // === S27. alloc_or_close_sock at 0x35A0 (self_verified, 49 B) ===
  // Input: rdi = SOCKET. Allocates handleTable kind=4; on EMFILE closes socket and returns -24.
  {
    name: "alloc_or_close_sock",
    rva: 0x35a0,
    slotIndex: -1,
    unwind: "frame-rbp-ehandler",
    kind: "self_verified",
    hex: `
55                             ; 35a0: push rbp
48 89 e5                       ; 35a1: mov rbp, rsp
48 83 e4 f0                    ; 35a4: and rsp, -16
48 83 ec 20                    ; 35a8: sub rsp, 0x20
48 89 7d f8                    ; 35ac: mov [rbp - 8], rdi              ; sock
be 06 00 00 00                 ; 35b0: mov esi, 6                      ; kind = 6 (socket, distinct from dir_eof=4)
31 d2                          ; 35b5: xor edx, edx
e8 a4 f3 ff ff                 ; 35b7: call -0xc5c                     -> 0x2960 (handle_alloc)
48 85 c0                       ; 35bc: test rax, rax
79 0c                          ; 35bf: jns +12                         -> 0x35cd (.ret)
48 8b 4d f8                    ; 35c1: mov rcx, [rbp - 8]
e8 36 fc ff ff                 ; 35c5: call -0x3ca                     -> 0x3200 (wsa_closesocket)
6a e8                          ; 35ca: push -24
58                             ; 35cc: pop rax                         ; -EMFILE
; .ret (0x35cd):
48 89 ec                       ; 35cd: mov rsp, rbp
5d                             ; 35d0: pop rbp
c3                             ; 35d1: ret
`,
  },

  // === N18. call_find_next_w at 0x35E0 (audited_os_thunk, 23 B) ===
  {
    name: "call_find_next_w",
    rva: 0x35e0,
    slotIndex: -1,
    unwind: "frame-rbp-ehandler",
    hex: `
55                             ; 35e0: push rbp
48 89 e5                       ; 35e1: mov rbp, rsp
48 83 e4 f0                    ; 35e4: and rsp, -16
48 83 ec 20                    ; 35e8: sub rsp, 0x20
ff 15 d6 8a 01 00              ; 35ec: call [rip + 0x18ad6]            -> IAT[25] FindNextFileW (0x1C0C8)
48 89 ec                       ; 35f2: mov rsp, rbp
5d                             ; 35f5: pop rbp
c3                             ; 35f6: ret
`,
  },

  // === N19. call_get_cwd_w at 0x3600 (audited_os_thunk, 23 B) ===
  {
    name: "call_get_cwd_w",
    rva: 0x3600,
    slotIndex: -1,
    unwind: "frame-rbp-ehandler",
    hex: `
55                             ; 3600: push rbp
48 89 e5                       ; 3601: mov rbp, rsp
48 83 e4 f0                    ; 3604: and rsp, -16
48 83 ec 20                    ; 3608: sub rsp, 0x20
ff 15 fe 8a 01 00              ; 360c: call [rip + 0x18afe]            -> IAT[34] GetCurrentDirectoryW (0x1C110)
48 89 ec                       ; 3612: mov rsp, rbp
5d                             ; 3615: pop rbp
c3                             ; 3616: ret
`,
  },

  // === S28. map_wsa_err at 0x3630 (self_verified, leaf, 5 B tail jump -> 0x3B10) ===
  {
    name: "map_wsa_err",
    rva: 0x3630,
    slotIndex: -1,
    unwind: "leaf",
    kind: "self_verified",
    hex: `
e9 db 04 00 00                 ; 3630: jmp +0x4db                      -> 0x3b10 (map_wsa_err_impl)
`,
  },

  // === S29. fill_sockaddr_in at 0x36B0 (self_verified, leaf, 38 B) ===
  // Input: rdi = addr_ptr (4 B IPv4 network order), esi = port (host order).
  // Writes 16-byte sockaddr_in at 0x25F00.
  {
    name: "fill_sockaddr_in",
    rva: 0x36b0,
    slotIndex: -1,
    unwind: "leaf",
    kind: "self_verified",
    hex: `
48 8d 0d 49 28 02 00           ; 36b0: lea rcx, [rip + 0x22849]        -> 0x25F00 (sockaddr_in)
66 c7 01 02 00                 ; 36b7: mov word [rcx], 2               ; AF_INET
89 f0                          ; 36bc: mov eax, esi
86 c4                          ; 36be: xchg al, ah                     ; htons(port)
66 89 41 02                    ; 36c0: mov [rcx + 2], ax
8b 07                          ; 36c4: mov eax, [rdi]                  ; IPv4 network order
89 41 04                       ; 36c6: mov [rcx + 4], eax
48 c7 41 08 00 00 00 00        ; 36c9: mov qword [rcx + 8], 0
c3                             ; 36d1: ret
`,
  },

  // === S30. poll_set_alloc at 0x36E0 (self_verified, leaf, 72 B) ===
  // Finds free poll set i in 0..1 at 0x24058, zeroes pollSets[i] (0x2A000 + i*2048), returns i or -24.
  {
    name: "poll_set_alloc",
    rva: 0x36e0,
    slotIndex: -1,
    unwind: "leaf",
    kind: "self_verified",
    hex: `
48 8d 0d 71 09 02 00           ; 36e0: lea rcx, [rip + 0x20971]        -> 0x24058 (pollSetUsed[2])
31 c0                          ; 36e7: xor eax, eax
83 39 00                       ; 36e9: cmp dword [rcx], 0
74 13                          ; 36ec: je +19                          -> 0x3701 (.use)
b8 01 00 00 00                 ; 36ee: mov eax, 1
83 79 04 00                    ; 36f3: cmp dword [rcx + 4], 0
74 08                          ; 36f7: je +8                           -> 0x3701 (.use)
48 c7 c0 e8 ff ff ff           ; 36f9: mov rax, -24                    ; -EMFILE
c3                             ; 3700: ret
; .use (0x3701):
c7 04 81 01 00 00 00           ; 3701: mov dword [rcx + rax*4], 1
48 8d 15 f1 78 02 00           ; 3708: lea rdx, [rip + 0x278f1]        -> 0x2B000 (pollSets, disjoint from dirFindData)
89 c1                          ; 370f: mov ecx, eax
c1 e1 0a                       ; 3711: shl ecx, 10                     ; * 1024 (64 entries x 16 B)
48 01 ca                       ; 3714: add rdx, rcx
31 c9                          ; 3717: xor ecx, ecx
; .zloop (0x3719):
c7 44 0a 0c 00 00 00 00        ; 3719: mov dword [rdx + rcx + 12], 0   ; active = 0
48 83 c1 10                    ; 3721: add rcx, 16
48 81 f9 00 04 00 00           ; 3725: cmp rcx, 1024
72 eb                          ; 372c: jb -21                          -> 0x3719 (.zloop)
c3                             ; 372e: ret
`,
  },

  // === S31. poll_set_free at 0x3730 (self_verified, leaf, 24 B) ===
  // Input: edi = pollIdx (0..1). Clears pollSetUsed[edi] = 0, returns 0.
  {
    name: "poll_set_free",
    rva: 0x3730,
    slotIndex: -1,
    unwind: "leaf",
    kind: "self_verified",
    hex: `
83 ff 02                       ; 3730: cmp edi, 2
73 0e                          ; 3733: jae +14                         -> 0x3743 (.done)
48 8d 0d 1c 09 02 00           ; 3735: lea rcx, [rip + 0x2091c]        -> 0x24058
c7 04 b9 00 00 00 00           ; 373c: mov dword [rcx + rdi*4], 0
; .done (0x3743):
31 c0                          ; 3743: xor eax, eax
c3                             ; 3745: ret
`,
  },

  // === S32. poll_ctl_exec at 0x3750 (self_verified, leaf, 198 B) ===
  // Input: edi=pollIdx (0..1), esi=op (1=ADD, 2=DEL, 3=MOD), edx=target_h, ecx=events, r8d=tag.
  // Entry layout in pollSets[pollIdx][0..127] (16 B each): +0: target_h, +4: events, +8: tag, +12: active (0/1).
  {
    name: "poll_ctl_exec",
    rva: 0x3750,
    slotIndex: -1,
    unwind: "leaf",
    kind: "self_verified",
    hex: `
4c 8d 0d a9 78 02 00           ; 3750: lea r9, [rip + 0x278a9]         -> 0x2B000 (pollSets)
c1 e7 0a                       ; 3757: shl edi, 10                     ; pollIdx * 1024
49 01 f9                       ; 375a: add r9, rdi                     ; r9 = &pollSets[pollIdx][0]
48 c7 c0 ff ff ff ff           ; 375d: mov rax, -1                     ; free_off = -1
49 c7 c2 ff ff ff ff           ; 3764: mov r10, -1                     ; found_off = -1
45 31 db                       ; 376b: xor r11d, r11d                  ; off = 0
; .scan (0x376e):
43 83 7c 19 0c 00              ; 376e: cmp dword [r9 + r11 + 12], 0    ; active == 0?
75 0b                          ; 3774: jne +11                         -> 0x3781 (.chk_match)
48 83 f8 ff                    ; 3776: cmp rax, -1
75 0f                          ; 377a: jne +15                         -> 0x378b (.next)
4c 89 d8                       ; 377c: mov rax, r11                    ; first free slot
eb 0a                          ; 377f: jmp +10                         -> 0x378b (.next)
; .chk_match (0x3781):
43 39 14 19                    ; 3781: cmp [r9 + r11], edx             ; target_h == edx?
75 04                          ; 3785: jne +4                          -> 0x378b (.next)
4d 89 da                       ; 3787: mov r10, r11                    ; found_off = off
90                             ; 378a: nop
; .next (0x378b):
49 83 c3 10                    ; 378b: add r11, 16
49 81 fb 00 04 00 00           ; 378f: cmp r11, 1024
72 d6                          ; 3796: jb -42                          -> 0x376e (.scan)
; Dispatch on op (esi): 1=ADD, 2=DEL, 3=MOD
83 fe 01                       ; 3798: cmp esi, 1
74 12                          ; 379b: je +18                          -> 0x37af (.add)
83 fe 02                       ; 379d: cmp esi, 2
74 43                          ; 37a0: je +67                          -> 0x37e5 (.del)
83 fe 03                       ; 37a2: cmp esi, 3
74 58                          ; 37a5: je +88                          -> 0x37ff (.mod)
48 c7 c0 ea ff ff ff           ; 37a7: mov rax, -22                    ; -EINVAL
c3                             ; 37ae: ret
; .add (0x37af):
49 83 fa ff                    ; 37af: cmp r10, -1
74 08                          ; 37b3: je +8                           -> 0x37bd
48 c7 c0 ef ff ff ff           ; 37b5: mov rax, -17                    ; -EEXIST
c3                             ; 37bc: ret
48 83 f8 ff                    ; 37bd: cmp rax, -1
75 08                          ; 37c1: jne +8                          -> 0x37cb
48 c7 c0 f4 ff ff ff           ; 37c3: mov rax, -12                    ; -ENOMEM
c3                             ; 37ca: ret
41 89 14 01                    ; 37cb: mov [r9 + rax], edx
41 89 4c 01 04                 ; 37cf: mov [r9 + rax + 4], ecx
45 89 44 01 08                 ; 37d4: mov [r9 + rax + 8], r8d
41 c7 44 01 0c 01 00 00 00     ; 37d9: mov dword [r9 + rax + 12], 1
31 c0                          ; 37e2: xor eax, eax
c3                             ; 37e4: ret
; .del (0x37e5):
49 83 fa ff                    ; 37e5: cmp r10, -1
75 08                          ; 37e9: jne +8                          -> 0x37f3
48 c7 c0 fe ff ff ff           ; 37eb: mov rax, -2                     ; -ENOENT
c3                             ; 37f2: ret
43 c7 44 11 0c 00 00 00 00     ; 37f3: mov dword [r9 + r10 + 12], 0
31 c0                          ; 37fc: xor eax, eax
c3                             ; 37fe: ret
; .mod (0x37ff):
49 83 fa ff                    ; 37ff: cmp r10, -1
75 08                          ; 3803: jne +8                          -> 0x380d
48 c7 c0 fe ff ff ff           ; 3805: mov rax, -2                     ; -ENOENT
c3                             ; 380c: ret
43 89 4c 11 04                 ; 380d: mov [r9 + r10 + 4], ecx
47 89 44 11 08                 ; 3812: mov [r9 + r10 + 8], r8d
31 c0                          ; 3817: xor eax, eax
c3                             ; 3819: ret
`,
  },

  // === S33. poll_wait_prep at 0x3820 (self_verified, leaf, 180 B) ===
  // Input: edi = pollIdx (0..1). Walks pollSets[pollIdx][0..127], resolves each active handle via handleTable (0x26000),
  // populates wsaPollFds (0x2B000, 16 B each) and wsaPollTags (0x2B800, 4 B each). Output: rax = nfds (0..128).
  {
    name: "poll_wait_prep",
    rva: 0x3820,
    slotIndex: -1,
    unwind: "leaf",
    kind: "self_verified",
    hex: `
4c 8d 0d d9 77 02 00           ; 3820: lea r9, [rip + 0x277d9]         -> 0x2B000 (pollSets)
c1 e7 0a                       ; 3827: shl edi, 10
49 01 f9                       ; 382a: add r9, rdi                     ; r9 = &pollSets[pollIdx][0]
4c 8d 15 cc 7f 02 00           ; 382d: lea r10, [rip + 0x27fcc]        -> 0x2B800 (wsaPollFds)
4c 8d 1d c5 83 02 00           ; 3834: lea r11, [rip + 0x283c5]        -> 0x2BC00 (wsaPollTags)
48 8d 35 be 27 02 00           ; 383b: lea rsi, [rip + 0x227be]        -> 0x26000 (handleTable)
31 c0                          ; 3842: xor eax, eax                    ; nfds = 0
31 c9                          ; 3844: xor ecx, ecx                    ; off = 0
; .loop (0x3846):
41 83 7c 09 0c 00              ; 3846: cmp dword [r9 + rcx + 12], 0    ; active == 0?
74 71                          ; 384c: je +113                         -> 0x38bf (.next)
41 8b 14 09                    ; 384e: mov edx, [r9 + rcx]             ; target_h
0f b7 fa                       ; 3852: movzx edi, dx                   ; idx
83 ff 03                       ; 3855: cmp edi, 3
72 65                          ; 3858: jb +101                         -> 0x38bf (.next)
81 ff 00 04 00 00              ; 385a: cmp edi, 1024
73 5d                          ; 3860: jae +93                         -> 0x38bf (.next)
c1 e7 04                       ; 3862: shl edi, 4
c1 ea 10                       ; 3865: shr edx, 16                     ; gen
66 39 54 3e 08                 ; 3868: cmp word [rsi + rdi + 8], dx
75 50                          ; 386d: jne +80                         -> 0x38bf (.next)
80 7c 3e 0a 06                 ; 386f: cmp byte [rsi + rdi + 10], 6    ; kind == 6 (socket)?
75 49                          ; 3874: jne +73                         -> 0x38bf (.next)
; Valid socket: write WSAPOLLFD at [r10 + rax*16] and tag at [r11 + rax*4]
48 8b 14 3e                    ; 3876: mov rdx, [rsi + rdi]            ; SOCKET
48 89 c7                       ; 387a: mov rdi, rax
48 c1 e7 04                    ; 387d: shl rdi, 4                      ; nfds * 16
49 89 14 3a                    ; 3881: mov [r10 + rdi], rdx            ; fd = SOCKET
41 8b 54 09 04                 ; 3885: mov edx, [r9 + rcx + 4]         ; host events
45 31 c0                       ; 388a: xor r8d, r8d                    ; wsa events
f6 c2 01                       ; 388d: test dl, 1                      ; HOST_POLL_EVENTS.IN?
74 07                          ; 3890: je +7                           -> 0x3899
41 81 c8 00 01 00 00           ; 3892: or r8d, 0x0100                  ; POLLRDNORM
f6 c2 04                       ; 3899: test dl, 4                      ; HOST_POLL_EVENTS.OUT?
74 04                          ; 389c: je +4                           -> 0x38a2
41 83 c8 10                    ; 389e: or r8d, 0x0010                  ; POLLWRNORM
66 45 89 44 3a 08              ; 38a2: mov [r10 + rdi + 8], r8w        ; events
66 41 c7 44 3a 0a 00 00        ; 38a8: mov word [r10 + rdi + 10], 0    ; revents = 0
41 8b 54 09 08                 ; 38b0: mov edx, [r9 + rcx + 8]         ; tag
41 89 14 83                    ; 38b5: mov [r11 + rax*4], edx          ; wsaPollTags[nfds] = tag
48 ff c0                       ; 38b9: inc rax                         ; nfds++
90 90 90                       ; 38bc: nop pad
; .next (0x38bf):
48 83 c1 10                    ; 38bf: add rcx, 16
48 81 f9 00 04 00 00           ; 38c3: cmp rcx, 1024
0f 82 76 ff ff ff              ; 38ca: jb -0x8a                        -> 0x3846 (.loop)
c3                             ; 38d0: ret
`,
  },

  // === S34. poll_wait_unpack at 0x38E0 (self_verified, leaf, 132 B) ===
  // Input: edi = nfds, rsi = guest out, edx = max (<= 128).
  // Scans wsaPollFds (0x2B000) & wsaPollTags (0x2B800) for revents != 0; writes HostPollEvent[i] (16 B).
  // Sets HUP (0x10) on POLLHUP only when POLLRDNORM is NOT set (so peer half-close with unread data drains cleanly).
  {
    name: "poll_wait_unpack",
    rva: 0x38e0,
    slotIndex: -1,
    unwind: "leaf",
    kind: "self_verified",
    hex: `
4c 8d 15 19 7f 02 00           ; 38e0: lea r10, [rip + 0x27f19]        -> 0x2B800 (wsaPollFds)
4c 8d 1d 12 83 02 00           ; 38e7: lea r11, [rip + 0x28312]        -> 0x2BC00 (wsaPollTags)
31 c0                          ; 38ee: xor eax, eax                    ; outCount = 0
31 c9                          ; 38f0: xor ecx, ecx                    ; i = 0
; .loop (0x38f2):
39 f9                          ; 38f2: cmp ecx, edi                    ; i < nfds?
73 6d                          ; 38f4: jae +109                        -> 0x3963 (.done)
39 d0                          ; 38f6: cmp eax, edx                    ; outCount < max?
73 69                          ; 38f8: jae +105                        -> 0x3963 (.done)
49 89 c8                       ; 38fa: mov r8, rcx
49 c1 e0 04                    ; 38fd: shl r8, 4                       ; i * 16
47 0f b7 4c 02 0a              ; 3901: movzx r9d, word [r10 + r8 + 10] ; revents
45 85 c9                       ; 3907: test r9d, r9d
74 52                          ; 390a: jz +82                          -> 0x395e (.next)
45 31 c0                       ; 390c: xor r8d, r8d                    ; host_ev = 0
41 f7 c1 00 03 00 00           ; 390f: test r9d, 0x0300                ; POLLRDNORM|POLLRDBAND
74 04                          ; 3916: jz +4                           -> 0x391c
41 83 c8 01                    ; 3918: or r8d, 1                       ; HOST_POLL_EVENTS.IN
41 f6 c1 10                    ; 391c: test r9b, 0x10                  ; POLLWRNORM
74 04                          ; 3920: jz +4                           -> 0x3926
41 83 c8 04                    ; 3922: or r8d, 4                       ; HOST_POLL_EVENTS.OUT
41 f6 c1 05                    ; 3926: test r9b, 0x05                  ; POLLERR|POLLNVAL
74 04                          ; 392a: jz +4                           -> 0x3930
41 83 c8 08                    ; 392c: or r8d, 8                       ; HOST_POLL_EVENTS.ERR
41 f6 c1 02                    ; 3930: test r9b, 0x02                  ; POLLHUP
74 0a                          ; 3934: jz +10                          -> 0x3940
41 f6 c0 01                    ; 3936: test r8b, 1                     ; skip HUP while IN has unread data
75 04                          ; 393a: jnz +4                          -> 0x3940
41 83 c8 10                    ; 393c: or r8d, 0x10                    ; HOST_POLL_EVENTS.HUP
; Write HostPollEvent at [rsi] (u32 tag, u32 events, u64 0)
45 85 c0                       ; 3940: test r8d, r8d
74 19                          ; 3943: jz +25                          -> 0x395e (.next)
45 8b 0c 8b                    ; 3945: mov r9d, [r11 + rcx*4]          ; tag
44 89 0e                       ; 3949: mov [rsi], r9d
44 89 46 04                    ; 394c: mov [rsi + 4], r8d
48 c7 46 08 00 00 00 00        ; 3950: mov qword [rsi + 8], 0
48 83 c6 10                    ; 3958: add rsi, 16
ff c0                          ; 395c: inc eax
; .next (0x395e):
ff c1                          ; 395e: inc ecx
eb 90                          ; 3960: jmp -112                        -> 0x38f2 (.loop)
90                             ; 3962: nop
; .done (0x3963):
c3                             ; 3963: ret
`,
  },

  // === S35. slot_32_poll_wait at 0x3970 (self_verified, 126 B <= 128 B) ===
  // host_poll_wait(rdi=ph, rsi=out, edx=max, ecx=timeout_ms) -> count (>=0) or -HOST_ERRNO
  {
    name: "slot_32_poll_wait",
    rva: 0x3970,
    slotIndex: 32,
    unwind: "frame-rbp-ehandler",
    kind: "self_verified",
    hex: `
55                             ; 3970: push rbp
48 89 e5                       ; 3971: mov rbp, rsp
48 83 e4 f0                    ; 3974: and rsp, -16
48 83 ec 30                    ; 3978: sub rsp, 0x30
48 89 75 f8                    ; 397c: mov [rbp - 8], rsi              ; out
89 4d f4                       ; 3980: mov [rbp - 12], ecx             ; timeout_ms
81 fa 80 00 00 00              ; 3983: cmp edx, 128
76 05                          ; 3989: jbe +5
ba 80 00 00 00                 ; 398b: mov edx, 128                    ; clamp max to 128
89 55 f0                       ; 3990: mov [rbp - 16], edx             ; max
41 ba 05 00 00 00              ; 3993: mov r10d, 5                     ; mode = 5 (poll)
e8 22 ef ff ff                 ; 3999: call -0x10de                    -> 0x28c0 (handle_resolve_rw)
48 85 c9                       ; 399e: test rcx, rcx
74 41                          ; 39a1: jz +65                          -> 0x39e4 (.ebadf)
44 89 5d ec                    ; 39a3: mov [rbp - 20], r11d            ; pollIdx
8b 55 f0                       ; 39a7: mov edx, [rbp - 16]             ; max
48 c1 e2 04                    ; 39aa: shl rdx, 4                      ; max * 16 bytes
e8 8d dd ff ff                 ; 39ae: call -0x2273                    -> 0x1740 (check_out_buf)
48 85 c0                       ; 39b3: test rax, rax
75 2f                          ; 39b6: jnz +47                         -> 0x39e7 (.ret)
8b 7d ec                       ; 39b8: mov edi, [rbp - 20]             ; pollIdx
e8 60 fe ff ff                 ; 39bb: call -0x1a0                     -> 0x3820 (poll_wait_prep -> rax=nfds)
89 45 e8                       ; 39c0: mov [rbp - 24], eax             ; nfds
89 c2                          ; 39c3: mov edx, eax                    ; nfds
44 8b 45 f4                    ; 39c5: mov r8d, [rbp - 12]             ; timeout_ms
e8 b2 f8 ff ff                 ; 39c9: call -0x74e                     -> 0x3280 (wsa_poll)
48 85 c0                       ; 39ce: test rax, rax
7e 14                          ; 39d1: jle +20                         -> 0x39e7 (.ret)
8b 7d e8                       ; 39d3: mov edi, [rbp - 24]             ; nfds
48 8b 75 f8                    ; 39d6: mov rsi, [rbp - 8]              ; out
8b 55 f0                       ; 39da: mov edx, [rbp - 16]             ; max
e8 fe fe ff ff                 ; 39dd: call -0x102                     -> 0x38e0 (poll_wait_unpack)
eb 03                          ; 39e2: jmp +3                          -> 0x39e7 (.ret)
; .ebadf (0x39e4):
6a f7                          ; 39e4: push -9
58                             ; 39e6: pop rax
; .ret (0x39e7):
48 89 ec                       ; 39e7: mov rsp, rbp
5d                             ; 39ea: pop rbp
c3                             ; 39eb: ret
`,
  },

  // === S36. handle_resolve_rw_impl at 0x3A20 (self_verified, leaf, 210 B) ===
  // Input: rdi = host handle, r10d = mode (0=read, 1=write, 2=any file, 3=dir, 4=socket, 5=poll).
  // Output: rcx = OS handle/SOCKET/1 (or 0 on EBADF), r11d = flags/aux (bit7=0x80 for socket in modes 0/1; pollIdx in mode 5).
  {
    name: "handle_resolve_rw_impl",
    rva: 0x3a20,
    slotIndex: -1,
    unwind: "leaf",
    kind: "self_verified",
    hex: `
31 c9                          ; 3a20: xor ecx, ecx
45 31 db                       ; 3a22: xor r11d, r11d
48 83 ff 02                    ; 3a25: cmp rdi, 2
77 37                          ; 3a29: ja +55                          -> 0x3a62 (.tbl)
41 83 fa 00                    ; 3a2b: cmp r10d, 0
75 0e                          ; 3a2f: jne +14                         -> 0x3a3f
48 85 ff                       ; 3a31: test rdi, rdi
75 2b                          ; 3a34: jnz +43                         -> 0x3a61 (.ret0)
48 8b 0d c3 05 02 00           ; 3a36: mov rcx, [rip + 0x205c3]        -> 0x24000 (hStdin)
eb 16                          ; 3a3d: jmp +22                         -> 0x3a55 (.chk_std)
41 83 fa 01                    ; 3a3f: cmp r10d, 1
75 1c                          ; 3a43: jne +28                         -> 0x3a61 (.ret0)
48 85 ff                       ; 3a45: test rdi, rdi
74 17                          ; 3a48: jz +23                          -> 0x3a61 (.ret0)
48 8d 05 af 05 02 00           ; 3a4a: lea rax, [rip + 0x205af]        -> 0x24000
48 8b 0c f8                    ; 3a51: mov rcx, [rax + rdi*8]
; .chk_std (0x3a55):
48 8d 41 01                    ; 3a55: lea rax, [rcx + 1]
48 83 f8 01                    ; 3a59: cmp rax, 1
77 02                          ; 3a5d: ja +2                           -> 0x3a61
; .bad (0x3a5f):
31 c9                          ; 3a5f: xor ecx, ecx
; .ret0 (0x3a61):
c3                             ; 3a61: ret
; .tbl (0x3a62):
48 89 f8                       ; 3a62: mov rax, rdi
48 c1 e8 20                    ; 3a65: shr rax, 32
85 c0                          ; 3a69: test eax, eax
75 f2                          ; 3a6b: jnz -14                         -> 0x3a5f (.bad)
0f b7 c7                       ; 3a6d: movzx eax, di
83 f8 03                       ; 3a70: cmp eax, 3
72 ea                          ; 3a73: jb -22                          -> 0x3a5f (.bad)
3d 00 04 00 00                 ; 3a75: cmp eax, 1024
73 e3                          ; 3a7a: jae -29                         -> 0x3a5f (.bad)
c1 e0 04                       ; 3a7c: shl eax, 4
4c 8d 05 7a 25 02 00           ; 3a7f: lea r8, [rip + 0x2257a]         -> 0x26000 (handleTable)
49 01 c0                       ; 3a86: add r8, rax
89 f8                          ; 3a89: mov eax, edi
c1 e8 10                       ; 3a8b: shr eax, 16
66 41 39 40 08                 ; 3a8e: cmp word [r8 + 8], ax
75 ca                          ; 3a93: jne -54                         -> 0x3a5f (.bad)
41 0f b6 40 0a                 ; 3a95: movzx eax, byte [r8 + 10]       ; kind
41 83 fa 03                    ; 3a9a: cmp r10d, 3
74 2f                          ; 3a9e: je +47                          -> 0x3acf (.dir)
41 83 fa 04                    ; 3aa0: cmp r10d, 4
74 41                          ; 3aa4: je +65                          -> 0x3ae7 (.sock_only)
41 83 fa 05                    ; 3aa6: cmp r10d, 5
74 45                          ; 3aaa: je +69                          -> 0x3af1 (.poll_only)
; modes 0 (read), 1 (write), 2 (file-only: fstat/seek)
83 f8 01                       ; 3aac: cmp eax, 1
75 09                          ; 3aaf: jne +9                          -> 0x3aba (.maybe_sock_rw)
45 0f b6 58 0b                 ; 3ab1: movzx r11d, byte [r8 + 11]
49 8b 08                       ; 3ab6: mov rcx, [r8]
c3                             ; 3ab9: ret
; .maybe_sock_rw (0x3aba): allow kind==6 in modes 0 and 1 ONLY
41 83 fa 02                    ; 3aba: cmp r10d, 2
73 9f                          ; 3abe: jae -97                         -> 0x3a5f (.bad)
83 f8 06                       ; 3ac0: cmp eax, 6
75 9a                          ; 3ac3: jne -102                        -> 0x3a5f (.bad)
41 bb 80 00 00 00              ; 3ac5: mov r11d, 0x80                  ; bit7 = is_socket
49 8b 08                       ; 3acb: mov rcx, [r8]
c3                             ; 3ace: ret
; .dir (0x3acf): kind == 2, 3, or 4 (pending, active, or EOF) ONLY
83 f8 02                       ; 3acf: cmp eax, 2
72 8b                          ; 3ad2: jb -117                         -> 0x3a5f (.bad)
83 f8 04                       ; 3ad4: cmp eax, 4
77 86                          ; 3ad7: ja -122                         -> 0x3a5f (.bad)
45 8b 58 0c                    ; 3ad9: mov r11d, [r8 + 12]
49 8b 08                       ; 3add: mov rcx, [r8]
c3                             ; 3ae0: ret
90 90 90 90 90 90              ; 3ae1: nop pad
; .sock_only (0x3ae7): kind == 6
83 f8 06                       ; 3ae7: cmp eax, 6
75 13                          ; 3aea: jne +19                         -> 0x3aff (.bad2)
49 8b 08                       ; 3aec: mov rcx, [r8]
c3                             ; 3aef: ret
90                             ; 3af0: nop
; .poll_only (0x3af1): kind == 5
83 f8 05                       ; 3af1: cmp eax, 5
75 09                          ; 3af4: jne +9                          -> 0x3aff (.bad2)
45 8b 58 0c                    ; 3af6: mov r11d, [r8 + 12]             ; pollIdx
49 8b 08                       ; 3afa: mov rcx, [r8]                   ; 1
c3                             ; 3afd: ret
90                             ; 3afe: nop
; .bad2 (0x3aff): -> wait: 3aff+2=3b01! Move map_wsa_err_impl to 0x3b10!
31 c9                          ; 3aff: xor ecx, ecx
c3                             ; 3b01: ret
`,
  },

  // === S37. map_wsa_err_impl at 0x3B10 (self_verified, leaf, 180 B) ===
  // Input: eax = WSAGetLastError(). Output: rax = -HOST_ERRNO.
  {
    name: "map_wsa_err_impl",
    rva: 0x3b10,
    slotIndex: -1,
    unwind: "leaf",
    kind: "self_verified",
    hex: `
3d 14 27 00 00                 ; 3b10: cmp eax, 10004                  ; WSAEINTR -> -4
75 08                          ; 3b15: jne +8
48 c7 c0 fc ff ff ff c3        ; 3b17: mov rax, -4; ret
3d 19 27 00 00                 ; 3b1f: cmp eax, 10009                  ; WSAEBADF -> -9
74 07                          ; 3b24: je +7
3d 36 27 00 00                 ; 3b26: cmp eax, 10038                  ; WSAENOTSOCK -> -9
75 08                          ; 3b2b: jne +8
48 c7 c0 f7 ff ff ff c3        ; 3b2d: mov rax, -9; ret
3d 1d 27 00 00                 ; 3b35: cmp eax, 10013                  ; WSAEACCES -> -13
75 08                          ; 3b3a: jne +8
48 c7 c0 f3 ff ff ff c3        ; 3b3c: mov rax, -13; ret
3d 1e 27 00 00                 ; 3b44: cmp eax, 10014                  ; WSAEFAULT -> -14
75 08                          ; 3b49: jne +8
48 c7 c0 f2 ff ff ff c3        ; 3b4b: mov rax, -14; ret
3d 26 27 00 00                 ; 3b53: cmp eax, 10022                  ; WSAEINVAL -> -22
75 08                          ; 3b58: jne +8
48 c7 c0 ea ff ff ff c3        ; 3b5a: mov rax, -22; ret
3d 28 27 00 00                 ; 3b62: cmp eax, 10024                  ; WSAEMFILE -> -24
75 08                          ; 3b67: jne +8
48 c7 c0 e8 ff ff ff c3        ; 3b69: mov rax, -24; ret
3d 33 27 00 00                 ; 3b71: cmp eax, 10035                  ; WSAEWOULDBLOCK -> -11
74 07                          ; 3b76: je +7
3d 34 27 00 00                 ; 3b78: cmp eax, 10036                  ; WSAEINPROGRESS -> -11
75 08                          ; 3b7d: jne +8
48 c7 c0 f5 ff ff ff c3        ; 3b7f: mov rax, -11; ret
3d 40 27 00 00                 ; 3b87: cmp eax, 10048                  ; WSAEADDRINUSE -> -98
75 08                          ; 3b8c: jne +8
48 c7 c0 9e ff ff ff c3        ; 3b8e: mov rax, -98; ret
3d 41 27 00 00                 ; 3b96: cmp eax, 10049                  ; WSAEADDRNOTAVAIL -> -99
75 08                          ; 3b9b: jne +8
48 c7 c0 9d ff ff ff c3        ; 3b9d: mov rax, -99; ret
3d 45 27 00 00                 ; 3ba5: cmp eax, 10053                  ; WSAECONNABORTED -> -104
74 07                          ; 3baa: je +7
3d 46 27 00 00                 ; 3bac: cmp eax, 10054                  ; WSAECONNRESET -> -104
75 08                          ; 3bb1: jne +8
48 c7 c0 98 ff ff ff c3        ; 3bb3: mov rax, -104; ret
3d 49 27 00 00                 ; 3bbb: cmp eax, 10057                  ; WSAENOTCONN -> -107
75 08                          ; 3bc0: jne +8
48 c7 c0 95 ff ff ff c3        ; 3bc2: mov rax, -107; ret
3d 4c 27 00 00                 ; 3bca: cmp eax, 10060                  ; WSAETIMEDOUT -> -110
75 08                          ; 3bcf: jne +8
48 c7 c0 92 ff ff ff c3        ; 3bd1: mov rax, -110; ret
3d 4d 27 00 00                 ; 3bd9: cmp eax, 10061                  ; WSAECONNREFUSED -> -111
75 08                          ; 3bde: jne +8
48 c7 c0 91 ff ff ff c3        ; 3be0: mov rax, -111; ret
48 c7 c0 fb ff ff ff c3        ; 3be8: mov rax, -5; ret                ; default -EIO
`,
  },
];

export function buildWin32X64Trampolines(
  enabledSlotIndices: ReadonlySet<number>,
  trampolineTopRva: number = WIN32_X64_LAYOUT.trampolineTopRva,
  trampolineBaseRva: number = WIN32_X64_LAYOUT.trampolineBaseRva,
): Uint8Array {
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
    const entryRva = trampolineTopRva - slot * 16;
    const off = entryRva - trampolineBaseRva;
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

/** Parses the pinned verbatim Win32 x86-64 CPU gate for `x86-64-v2/v3/v4` (null for `x86-64-v1`). */
export function parseWin32X64CpuGateBytes(cpuLevel: string): number[] | null {
  if (cpuLevel !== "x86-64-v2" && cpuLevel !== "x86-64-v3" && cpuLevel !== "x86-64-v4") {
    return null;
  }
  const parsed = parseHexInput(WIN32_X64_CPU_GATE_HEX[cpuLevel]);
  if (!parsed.ok) {
    throw new Error(`Invalid hex in win32-x86_64 cpu gate ${cpuLevel}: ${parsed.error.message}`);
  }
  return parsed.bytes;
}

/** Parses a verbatim hex snippet for Win32 x86-64 large-layout helpers. */
export function parseWin32X64FixedHex(label: string, hex: string): number[] {
  const parsed = parseHexInput(hex);
  if (!parsed.ok) {
    throw new Error(`Invalid hex in win32-x86_64 ${label}: ${parsed.error.message}`);
  }
  return parsed.bytes;
}
