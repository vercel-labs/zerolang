/**
 * Hand-authored verbatim Linux x86-64 112 KiB PIE ELF64 container template and audited
 * pass-through host shim for `host-abi-v1-draft` (all 33 active slots `0..32`).
 *
 * Every machine-code byte in this file is authored directly in hex; nothing assembles,
 * synthesizes, or rewrites instructions. `packLinuxPortableElf` stamps verbatim header,
 * shim, enabled/trap trampoline entries, core, and rodata bytes into fixed offsets.
 *
 * Fixed virtual & file layout (`xplat-112k-v1`, file size = `0x1C000` = 114,688 B):
 *   0x0000..0x011F  ELF64 header (64 B) + 4 program headers (224 B)
 *   0x1000..0x10FF  `_start` entry shim (HostContext init, SIGPIPE ignore, RO mprotect, handle table init)
 *   0x1100..0x113F  `resolve_handle` (edi -> fd or -EBADF)
 *   0x1140..0x118F  `alloc_handle`   (edi=fd -> tagged handle or -EMFILE)
 *   0x1190..0x11D7  `copy_path_nul`  (rdi=src, rsi=plen, rdx=dst -> 0 or -EINVAL/-ENAMETOOLONG)
 *   0x11D8..0x123F  `pack_host_stat` (rdi=&linux_stat, rsi=&host_stat -> 0)
 *   0x1240..0x127F  `open_flags_xlate` (edi=portable flags -> linux O_*|O_CLOEXEC or -EINVAL)
 *   0x1280..0x22FF  33 audited slot thunks at `0x1280 + slot * 0x80` (each <= 128 B)
 *   0x3C00..0x3FFF  64-slot direct trampoline table (`slot i` at `0x3FF0 - 16*i`)
 *   0x4000..0x17FFF `core_main` (80 KiB RX, padded with 0xCC)
 *   0x18000..0x1BFFF `core_rodata` (16 KiB R, padded with 0x00)
 *   VM 0x20000..0x23FFF `HostContext` (16 KiB, RW -> PROT_READ after init)
 *   VM 0x24000..0x2BFFF `shim_state`  (32 KiB RW: 1024x8 B handle table at 0x24000)
 *   VM 0x2C000..0x3BFFF `scratch`     (64 KiB RW core scratch)
 */
import { parseHexInput } from "../verify/parse-hex.ts";

/** Plan v3 §5 hard audited byte ceilings. */
export const MAX_AUDITED_THUNK_BYTES = 128;
export const MAX_TOTAL_AUDITED_SHIM_BYTES = 3072;

export const LINUX_X64_FILE_BYTES = 0x1c000;
export const LINUX_X64_CORE_VA = 0x4000;
export const LINUX_X64_CORE_MAX_BYTES = 0x14000;
export const LINUX_X64_RODATA_VA = 0x18000;
export const LINUX_X64_RODATA_MAX_BYTES = 0x4000;
export const LINUX_X64_TRAMPOLINE_BASE = 0x3c00;
export const LINUX_X64_THUNK_BASE = 0x1280;
export const LINUX_X64_THUNK_STRIDE = 0x80;

/** Opt-in `xplat-large-v1` Linux x86-64 container constants (256 KiB code + 1 MiB rodata). */
export const LINUX_X64_LARGE_FILE_BYTES = 0x144000;
export const LINUX_X64_LARGE_CORE_MAX_BYTES = 0x40000;
export const LINUX_X64_LARGE_RODATA_VA = 0x44000;
export const LINUX_X64_LARGE_RODATA_MAX_BYTES = 0x100000;
export const LINUX_X64_LARGE_BSS_VA = 0x148000;

/** Fixed VA inside RX shim region where pinned startup CPUID/XGETBV gates live (`cpuLevel > x86-64-v1`). */
export const LINUX_X64_CPU_GATE_VA = 0x3800;

/**
 * Hand-authored verbatim Linux x86-64 startup CPUID/XGETBV gates at `0x3800`.
 * Exits `126` via `exit_group(126)` if required CPU features are absent; jumps to `_start` (`0x1000`) on pass.
 */
export const LINUX_X64_CPU_GATE_HEX: Readonly<Record<"x86-64-v2" | "x86-64-v3" | "x86-64-v4", string>> = {
  "x86-64-v2": `
    31 c0 0f a2 83 f8 01 72 21
    b8 01 00 00 00 0f a2 81 e1 01 22 98 00 81 f9 01 22 98 00 75 0c
    b8 01 00 00 80 0f a2 f6 c1 01 75 0c
    bf 7e 00 00 00 b8 e7 00 00 00 0f 05
    e9 c5 d7 ff ff
  `,
  "x86-64-v3": `
    31 c0 0f a2 83 f8 07 72 48
    b8 01 00 00 00 0f a2 81 e1 01 32 d8 38 81 f9 01 32 d8 38 75 33
    31 c9 0f 01 d0 83 e0 06 83 f8 06 75 26
    b8 07 00 00 00 31 c9 0f a2 81 e3 28 01 00 00 81 fb 28 01 00 00 75 0f
    b8 01 00 00 80 0f a2 80 e1 21 80 f9 21 74 0c
    bf 7e 00 00 00 b8 e7 00 00 00 0f 05
    e9 9e d7 ff ff
  `,
  "x86-64-v4": `
    31 c0 0f a2 83 f8 07 72 46
    b8 01 00 00 00 0f a2 81 e1 01 32 d8 38 81 f9 01 32 d8 38 75 31
    31 c9 0f 01 d0 24 e6 3c e6 75 26
    b8 07 00 00 00 31 c9 0f a2 81 e3 28 01 03 d0 81 fb 28 01 03 d0 75 0f
    b8 01 00 00 80 0f a2 80 e1 21 80 f9 21 74 0c
    bf 7e 00 00 00 b8 e7 00 00 00 0f 05
    e9 a0 d7 ff ff
  `,
};

export type ShimChunk = {
  readonly name: string;
  readonly va: number;
  readonly slotIndex: number; // -1 for startup/helper, 0..32 for slot thunks
  readonly hex: string;
};

/** Verbatim ELF64 PIE header + 4 program headers (288 B at offset 0x0000). */
export const LINUX_X64_ELF_HEADER_HEX = `
; === ELF64 Header (64 B, 0x0000..0x003F) ===
7f 45 4c 46 02 01 01 00  00 00 00 00 00 00 00 00  ; e_ident: ELF64 LSB v1
03 00 3e 00 01 00 00 00                           ; e_type=ET_DYN, e_machine=EM_X86_64, e_version=1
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

/**
 * Verbatim hand-authored `_start` entry shim + 5 shared helpers + all 33 slot thunks (`0..32`).
 * Every VA is fixed so every `lea [rip + disp32]` and `call rel32` is exact and static.
 */
export const LINUX_X64_SHIM_CHUNKS: readonly ShimChunk[] = [
  // === _start at 0x1000 (173 B) ===
  {
    name: "_start",
    va: 0x1000,
    slotIndex: -1,
    hex: `
; 1000: Populate HostContext at 0x20000
48 8d 1d f9 ef 01 00           ; 1000: lea rbx, [rip + 0x1eff9]  -> 0x20000 (HostContext)
c7 03 01 00 00 00              ; 1007: mov dword [rbx], 1        ; abi_version = 1
48 8b 04 24                    ; 100d: mov rax, [rsp]            ; argc
48 89 43 08                    ; 1011: mov [rbx + 8], rax        ; ctx.argc
48 8d 54 24 08                 ; 1015: lea rdx, [rsp + 8]        ; argv
48 89 53 10                    ; 101a: mov [rbx + 16], rdx       ; ctx.argv_ptr
48 8d 74 c2 08                 ; 101e: lea rsi, [rdx + rax*8 + 8]; envp
48 89 73 20                    ; 1023: mov [rbx + 32], rsi       ; ctx.envp_ptr
31 c9                          ; 1027: xor ecx, ecx              ; envc = 0
48 83 3c ce 00                 ; 1029: cmp qword [rsi + rcx*8], 0
74 05                          ; 102e: je +5 -> 1035
48 ff c1                       ; 1030: inc rcx
eb f4                          ; 1033: jmp -12 -> 1029
48 89 4b 18                    ; 1035: mov [rbx + 24], rcx       ; ctx.envc
48 8d 05 c0 af 02 00           ; 1039: lea rax, [rip + 0x2afc0]  -> 0x2c000 (scratch)
48 89 43 28                    ; 1040: mov [rbx + 40], rax       ; ctx.scratch_ptr
48 c7 43 30 00 00 01 00        ; 1044: mov qword [rbx + 48], 0x10000 ; ctx.scratch_len

; 104c: Ignore SIGPIPE: rt_sigaction(13, {SIG_IGN=1, 0, 0, 0}, NULL, 8)
48 83 ec 20                    ; 104c: sub rsp, 32
48 c7 04 24 01 00 00 00        ; 1050: mov qword [rsp], 1        ; sa_handler = SIG_IGN
31 c0                          ; 1058: xor eax, eax
48 89 44 24 08                 ; 105a: mov [rsp + 8], rax        ; sa_flags = 0
48 89 44 24 10                 ; 105f: mov [rsp + 16], rax       ; sa_restorer = 0
48 89 44 24 18                 ; 1064: mov [rsp + 24], rax       ; sa_mask = 0
bf 0d 00 00 00                 ; 1069: mov edi, 13               ; SIGPIPE
48 89 e6                       ; 106e: mov rsi, rsp
31 d2                          ; 1071: xor edx, edx
41 ba 08 00 00 00              ; 1073: mov r10d, 8
b8 0d 00 00 00                 ; 1079: mov eax, 13               ; SYS_rt_sigaction
0f 05                          ; 107e: syscall
48 83 c4 20                    ; 1080: add rsp, 32

; 1084: Make HostContext page (0x20000..0x23FFF) read-only via mprotect
48 89 df                       ; 1084: mov rdi, rbx              ; 0x20000
be 00 40 00 00                 ; 1087: mov esi, 0x4000
ba 01 00 00 00                 ; 108c: mov edx, 1                ; PROT_READ
b8 0a 00 00 00                 ; 1091: mov eax, 10               ; SYS_mprotect
0f 05                          ; 1096: syscall

; 1098: Init 1024-entry tagged handle table at 0x24000 (entries 0..2 stdio active; 3..1023 free gen=1)
48 8d 35 61 2f 02 00           ; 1098: lea rsi, [rip + 0x22f61]  -> 0x24000
31 c9                          ; 109f: xor ecx, ecx
89 0c ce                       ; 10a1: mov [rsi + rcx*8], ecx    ; fd = ecx (0, 1, 2)
66 c7 44 ce 04 00 00           ; 10a4: mov word [rsi + rcx*8 + 4], 0 ; gen = 0
66 c7 44 ce 06 01 00           ; 10ab: mov word [rsi + rcx*8 + 6], 1 ; active = 1
48 ff c1                       ; 10b2: inc rcx
48 83 f9 03                    ; 10b5: cmp rcx, 3
72 e6                          ; 10b9: jb -26 -> 10a1
c7 04 ce ff ff ff ff           ; 10bb: mov dword [rsi + rcx*8], -1   ; fd = -1
66 c7 44 ce 04 01 00           ; 10c2: mov word [rsi + rcx*8 + 4], 1 ; gen = 1
66 c7 44 ce 06 00 00           ; 10c9: mov word [rsi + rcx*8 + 6], 0 ; active = 0
48 ff c1                       ; 10d0: inc rcx
48 81 f9 00 04 00 00           ; 10d3: cmp rcx, 1024
72 df                          ; 10da: jb -33 -> 10bb

; 10dc: Align RSP to 16 B, call core_main(HostContext*) at 0x4000, exit_group(eax & 0xff)
48 83 e4 f0                    ; 10dc: and rsp, -16
48 89 df                       ; 10e0: mov rdi, rbx
31 db                          ; 10e3: xor ebx, ebx
e8 16 2f 00 00                 ; 10e5: call 0x4000 (next=10ea, rel=0x2f16)
89 c7                          ; 10ea: mov edi, eax
81 e7 ff 00 00 00              ; 10ec: and edi, 0xff
b8 e7 00 00 00                 ; 10f2: mov eax, 231              ; SYS_exit_group
0f 05                          ; 10f7: syscall
`,
  },

  // === Helper 1: resolve_handle at 0x1100 (61 B) ===
  // Input: edi = handle. Output: eax = raw fd (>=0) or -9 (-EBADF). Clobbers: rax, r10, r11.
  {
    name: "resolve_handle",
    va: 0x1100,
    slotIndex: -1,
    hex: `
41 89 fa                       ; 1100: mov r10d, edi
41 81 e2 ff ff 00 00           ; 1103: and r10d, 0xffff          ; idx
41 81 fa 00 04 00 00           ; 110a: cmp r10d, 1024
73 22                          ; 1111: jae +34 -> 1135 (-EBADF)
4c 8d 1d e6 2e 02 00           ; 1113: lea r11, [rip + 0x22ee6]  -> 0x24000
66 43 83 7c d3 06 00           ; 111a: cmp word [r11 + r10*8 + 6], 0 ; active?
74 12                          ; 1121: je +18 -> 1135 (-EBADF)
89 f8                          ; 1123: mov eax, edi
c1 e8 10                       ; 1125: shr eax, 16               ; gen
66 43 39 44 d3 04              ; 1128: cmp word [r11 + r10*8 + 4], ax
75 05                          ; 112e: jne +5 -> 1135 (-EBADF)
43 8b 04 d3                    ; 1130: mov eax, [r11 + r10*8]    ; fd
c3                             ; 1134: ret
48 c7 c0 f7 ff ff ff           ; 1135: mov rax, -9               ; -EBADF
c3                             ; 113c: ret
`,
  },

  // === Helper 2: alloc_handle at 0x1140 (66 B) ===
  // Input: edi = raw fd (>=0). Output: rax = (gen<<16)|idx, or closes fd & returns -24 (-EMFILE).
  {
    name: "alloc_handle",
    va: 0x1140,
    slotIndex: -1,
    hex: `
4c 8d 1d b9 2e 02 00           ; 1140: lea r11, [rip + 0x22eb9]  -> 0x24000
b9 03 00 00 00                 ; 1147: mov ecx, 3
66 41 83 7c cb 06 00           ; 114c: cmp word [r11 + rcx*8 + 6], 0
74 0e                          ; 1153: je +14 -> 1163
48 ff c1                       ; 1155: inc rcx
48 81 f9 00 04 00 00           ; 1158: cmp rcx, 1024
72 eb                          ; 115f: jb -21 -> 114c
eb 18                          ; 1161: jmp +24 -> 117b (table full -> close fd & return -EMFILE)
41 89 3c cb                    ; 1163: mov [r11 + rcx*8], edi    ; fd = edi
66 41 c7 44 cb 06 01 00        ; 1167: mov word [r11 + rcx*8 + 6], 1 ; active = 1
41 0f b7 44 cb 04              ; 116f: movzx eax, word [r11 + rcx*8 + 4] ; gen
c1 e0 10                       ; 1175: shl eax, 16
09 c8                          ; 1178: or eax, ecx               ; handle
c3                             ; 117a: ret
b8 03 00 00 00                 ; 117b: mov eax, 3                ; SYS_close(edi)
0f 05                          ; 1180: syscall
48 c7 c0 e8 ff ff ff           ; 1182: mov rax, -24              ; -EMFILE
c3                             ; 1189: ret
`,
  },

  // === Helper 3: copy_path_nul at 0x1190 (52 B) ===
  // Input: rdi = src, rsi = plen, rdx = dst_buf (256 B). Output: rax = 0 or -EINVAL(-22)/-ENAMETOOLONG(-36).
  {
    name: "copy_path_nul",
    va: 0x1190,
    slotIndex: -1,
    hex: `
48 85 f6                       ; 1190: test rsi, rsi
74 28                          ; 1193: jz +40 -> 11bd (-EINVAL)
48 81 fe f0 00 00 00           ; 1195: cmp rsi, 240
77 28                          ; 119c: ja +40 -> 11c6 (-ENAMETOOLONG)
31 c9                          ; 119e: xor ecx, ecx
8a 04 0f                       ; 11a0: mov al, [rdi + rcx]
84 c0                          ; 11a3: test al, al
74 16                          ; 11a5: jz +22 -> 11bd (-EINVAL: embedded NUL)
88 04 0a                       ; 11a7: mov [rdx + rcx], al
48 ff c1                       ; 11aa: inc rcx
48 39 f1                       ; 11ad: cmp rcx, rsi
72 ee                          ; 11b0: jb -18 -> 11a0
c6 04 0a 00                    ; 11b2: mov byte [rdx + rcx], 0
31 c0                          ; 11b6: xor eax, eax
c3                             ; 11b8: ret
90 90 90 90                    ; 11b9: nop padding
48 c7 c0 ea ff ff ff           ; 11bd: mov rax, -22              ; -EINVAL
c3                             ; 11c4: ret
90                             ; 11c5: nop
48 c7 c0 dc ff ff ff           ; 11c6: mov rax, -36              ; -ENAMETOOLONG
c3                             ; 11cd: ret
`,
  },

  // === Helper 4: pack_host_stat at 0x11D8 (65 B) ===
  // Input: rdi = &linux_stat (144 B), rsi = &host_stat (48 B). Output: rax = 0.
  {
    name: "pack_host_stat",
    va: 0x11d8,
    slotIndex: -1,
    hex: `
48 8b 47 30                    ; 11d8: mov rax, [rdi + 48]       ; st_size
48 89 06                       ; 11dc: mov [rsi], rax            ; HostStat.size
8b 47 18                       ; 11df: mov eax, [rdi + 24]       ; st_mode
89 c1                          ; 11e2: mov ecx, eax
81 e1 ff 0f 00 00              ; 11e4: and ecx, 0xfff            ; perms
89 4e 08                       ; 11ea: mov [rsi + 8], ecx        ; HostStat.mode
c1 e8 0c                       ; 11ed: shr eax, 12               ; file type nibble
89 46 0c                       ; 11f0: mov [rsi + 12], eax       ; HostStat.file_type
48 8b 47 58                    ; 11f3: mov rax, [rdi + 88]       ; mtime_sec
48 89 46 10                    ; 11f7: mov [rsi + 16], rax
48 8b 47 60                    ; 11fb: mov rax, [rdi + 96]       ; mtime_nsec
48 89 46 18                    ; 11ff: mov [rsi + 24], rax
48 8b 47 48                    ; 1203: mov rax, [rdi + 72]       ; atime_sec
48 89 46 20                    ; 1207: mov [rsi + 32], rax
48 8b 47 50                    ; 120b: mov rax, [rdi + 80]       ; atime_nsec
48 89 46 28                    ; 120f: mov [rsi + 40], rax
31 c0                          ; 1213: xor eax, eax
c3                             ; 1215: ret
`,
  },

  // === Helper 5: open_flags_xlate at 0x1220 (89 B) ===
  // Input: edi = portable HOST_OPEN_FLAGS. Output: eax = Linux O_* | O_CLOEXEC or -22 (-EINVAL).
  {
    name: "open_flags_xlate",
    va: 0x1220,
    slotIndex: -1,
    hex: `
f7 c7 0c fe ff ff              ; 1220: test edi, ~0x1f3          ; unknown flag bits?
75 49                          ; 1226: jnz +73 -> 1271 (-EINVAL)
89 f8                          ; 1228: mov eax, edi
83 e0 03                       ; 122a: and eax, 3                ; access mode (1=R,2=W,3=RW)
85 c0                          ; 122d: test eax, eax
74 40                          ; 122f: jz +64 -> 1271 (-EINVAL)
ff c8                          ; 1231: dec eax                   ; 0=RDONLY, 1=WRONLY, 2=RDWR
0d 00 00 08 00                 ; 1233: or eax, 0x80000           ; O_CLOEXEC
40 f6 c7 10                    ; 1238: test dil, 0x10            ; CREAT
74 03                          ; 123c: jz +3
83 c8 40                       ; 123e: or eax, 0x40              ; O_CREAT
40 f6 c7 20                    ; 1241: test dil, 0x20            ; TRUNC
74 05                          ; 1245: jz +5
0d 00 02 00 00                 ; 1247: or eax, 0x200             ; O_TRUNC
40 f6 c7 40                    ; 124c: test dil, 0x40            ; APPEND
74 05                          ; 1250: jz +5
0d 00 04 00 00                 ; 1252: or eax, 0x400             ; O_APPEND
40 f6 c7 80                    ; 1257: test dil, 0x80            ; EXCL
74 05                          ; 125b: jz +5
0d 80 00 00 00                 ; 125d: or eax, 0x80              ; O_EXCL
f7 c7 00 01 00 00              ; 1262: test edi, 0x100           ; NOFOLLOW
74 05                          ; 1268: jz +5
0d 00 00 02 00                 ; 126a: or eax, 0x20000           ; O_NOFOLLOW (x86-64)
c3                             ; 126f: ret
90                             ; 1270: nop pad
48 c7 c0 ea ff ff ff           ; 1271: mov rax, -22              ; -EINVAL
c3                             ; 1278: ret
`,
  },

  // =========================================================================
  // 33 ACTIVE SLOT THUNKS AT 0x1280 + slot * 0x80 (each strictly <= 128 B)
  // =========================================================================

  // Slot 0 (0x1280): host_exit(code: u32) -> noreturn
  {
    name: "host_exit",
    va: 0x1280,
    slotIndex: 0,
    hex: `
81 e7 ff 00 00 00              ; 1280: and edi, 0xff
b8 e7 00 00 00                 ; 1286: mov eax, 231              ; SYS_exit_group
0f 05                          ; 128b: syscall
`,
  },

  // Slot 1 (0x1300): host_read(h: u32, buf: ptr_w, len: u64) -> i64
  {
    name: "host_read",
    va: 0x1300,
    slotIndex: 1,
    hex: `
e8 fb fd ff ff                 ; 1300: call 0x1100 (resolve_handle)
48 85 c0                       ; 1305: test rax, rax
78 08                          ; 1308: js +8 -> 1312
89 c7                          ; 130a: mov edi, eax
31 c0                          ; 130c: xor eax, eax              ; SYS_read
0f 05                          ; 130e: syscall
c3                             ; 1310: ret
90                             ; 1311: nop
c3                             ; 1312: ret
`,
  },

  // Slot 2 (0x1380): host_write(h: u32, buf: ptr_r, len: u64) -> i64
  {
    name: "host_write",
    va: 0x1380,
    slotIndex: 2,
    hex: `
e8 7b fd ff ff                 ; 1380: call 0x1100 (resolve_handle)
48 85 c0                       ; 1385: test rax, rax
78 0b                          ; 1388: js +11 -> 1395
89 c7                          ; 138a: mov edi, eax
b8 01 00 00 00                 ; 138c: mov eax, 1                ; SYS_write
0f 05                          ; 1391: syscall
c3                             ; 1393: ret
90                             ; 1394: nop
c3                             ; 1395: ret
`,
  },

  // Slot 3 (0x1400): host_close(h: u32) -> i64
  // Refuses stdio (idx < 3), bumps generation (skipping 0 -> 1), marks free, closes raw fd.
  {
    name: "host_close",
    va: 0x1400,
    slotIndex: 3,
    hex: `
89 f9                          ; 1400: mov ecx, edi
81 e1 ff ff 00 00              ; 1402: and ecx, 0xffff           ; idx
83 f9 03                       ; 1408: cmp ecx, 3
72 48                          ; 140b: jb +72 -> 1455 (-EBADF)
81 f9 00 04 00 00              ; 140d: cmp ecx, 1024
73 40                          ; 1413: jae +64 -> 1455 (-EBADF)
4c 8d 1d e4 2b 02 00           ; 1415: lea r11, [rip + 0x22be4]  -> 0x24000
66 41 83 7c cb 06 00           ; 141c: cmp word [r11 + rcx*8 + 6], 0
74 30                          ; 1423: je +48 -> 1455 (-EBADF)
89 f8                          ; 1425: mov eax, edi
c1 e8 10                       ; 1427: shr eax, 16               ; gen
66 41 39 44 cb 04              ; 142a: cmp word [r11 + rcx*8 + 4], ax
75 23                          ; 1430: jne +35 -> 1455 (-EBADF)
41 8b 3c cb                    ; 1432: mov edi, [r11 + rcx*8]    ; raw fd
66 41 c7 44 cb 06 00 00        ; 1436: mov word [r11 + rcx*8 + 6], 0 ; free
ff c0                          ; 143e: inc eax                   ; bump gen
66 85 c0                       ; 1440: test ax, ax
75 02                          ; 1443: jnz +2
ff c0                          ; 1445: inc eax                   ; skip gen 0
66 41 89 44 cb 04              ; 1447: mov [r11 + rcx*8 + 4], ax
b8 03 00 00 00                 ; 144d: mov eax, 3                ; SYS_close
0f 05                          ; 1452: syscall
c3                             ; 1454: ret
48 c7 c0 f7 ff ff ff           ; 1455: mov rax, -9               ; -EBADF
c3                             ; 145c: ret
`,
  },

  // Slot 4 (0x1480): host_mem_alloc(len: u64) -> ptr|-errno (page-aligned RW anon, capped at 64 MiB)
  {
    name: "host_mem_alloc",
    va: 0x1480,
    slotIndex: 4,
    hex: `
48 85 ff                       ; 1480: test rdi, rdi
74 39                          ; 1483: jz +57 -> 14be (-EINVAL)
48 81 ff 00 00 00 04           ; 1485: cmp rdi, 0x4000000        ; 64 MiB cap
77 38                          ; 148c: ja +56 -> 14c6 (-ENOMEM)
48 81 c7 ff 0f 00 00           ; 148e: add rdi, 0xfff
48 81 e7 00 f0 ff ff           ; 1495: and rdi, ~0xfff
48 89 fe                       ; 149c: mov rsi, rdi              ; len
31 ff                          ; 149f: xor edi, edi              ; addr = NULL
ba 03 00 00 00                 ; 14a1: mov edx, 3                ; PROT_READ|PROT_WRITE
41 ba 22 00 00 00              ; 14a6: mov r10d, 0x22            ; MAP_PRIVATE|MAP_ANONYMOUS
49 c7 c0 ff ff ff ff           ; 14ac: mov r8, -1
45 31 c9                       ; 14b3: xor r9d, r9d
b8 09 00 00 00                 ; 14b6: mov eax, 9                ; SYS_mmap
0f 05                          ; 14bb: syscall
c3                             ; 14bd: ret
48 c7 c0 ea ff ff ff           ; 14be: mov rax, -22              ; -EINVAL
c3                             ; 14c5: ret
48 c7 c0 f4 ff ff ff           ; 14c6: mov rax, -12              ; -ENOMEM
c3                             ; 14cd: ret
`,
  },

  // Slot 5 (0x1500): host_mem_free(ptr: ptr_alloc, len: u64) -> i64
  {
    name: "host_mem_free",
    va: 0x1500,
    slotIndex: 5,
    hex: `
48 85 f6                       ; 1500: test rsi, rsi
74 16                          ; 1503: jz +22 -> 151b (-EINVAL)
48 81 c6 ff 0f 00 00           ; 1505: add rsi, 0xfff
48 81 e6 00 f0 ff ff           ; 150c: and rsi, ~0xfff
b8 0b 00 00 00                 ; 1513: mov eax, 11               ; SYS_munmap
0f 05                          ; 1518: syscall
c3                             ; 151a: ret
48 c7 c0 ea ff ff ff           ; 151b: mov rax, -22
c3                             ; 1522: ret
`,
  },

  // Slot 6 (0x1580): host_clock_mono_ns() -> u64
  {
    name: "host_clock_mono_ns",
    va: 0x1580,
    slotIndex: 6,
    hex: `
48 83 ec 18                    ; 1580: sub rsp, 24
bf 01 00 00 00                 ; 1584: mov edi, 1                ; CLOCK_MONOTONIC
48 89 e6                       ; 1589: mov rsi, rsp
b8 e4 00 00 00                 ; 158c: mov eax, 228              ; SYS_clock_gettime
0f 05                          ; 1591: syscall
48 8b 04 24                    ; 1593: mov rax, [rsp]
48 69 c0 00 ca 9a 3b           ; 1597: imul rax, rax, 1000000000
48 03 44 24 08                 ; 159e: add rax, [rsp + 8]
48 83 c4 18                    ; 15a3: add rsp, 24
c3                             ; 15a7: ret
`,
  },

  // Slot 7 (0x1600): host_clock_wall_ns() -> u64
  {
    name: "host_clock_wall_ns",
    va: 0x1600,
    slotIndex: 7,
    hex: `
48 83 ec 18                    ; 1600: sub rsp, 24
31 ff                          ; 1604: xor edi, edi              ; CLOCK_REALTIME
48 89 e6                       ; 1606: mov rsi, rsp
b8 e4 00 00 00                 ; 1609: mov eax, 228              ; SYS_clock_gettime
0f 05                          ; 160e: syscall
48 8b 04 24                    ; 1610: mov rax, [rsp]
48 69 c0 00 ca 9a 3b           ; 1614: imul rax, rax, 1000000000
48 03 44 24 08                 ; 161b: add rax, [rsp + 8]
48 83 c4 18                    ; 1620: add rsp, 24
c3                             ; 1624: ret
`,
  },

  // Slot 8 (0x1680): host_sleep_ns(ns: u64) -> i64
  {
    name: "host_sleep_ns",
    va: 0x1680,
    slotIndex: 8,
    hex: `
48 83 ec 18                    ; 1680: sub rsp, 24
48 89 f8                       ; 1684: mov rax, rdi
31 d2                          ; 1687: xor edx, edx
b9 00 ca 9a 3b                 ; 1689: mov ecx, 1000000000
48 f7 f1                       ; 168e: div rcx                   ; rax=sec, rdx=nsec
48 89 04 24                    ; 1691: mov [rsp], rax
48 89 54 24 08                 ; 1695: mov [rsp + 8], rdx
48 89 e7                       ; 169a: mov rdi, rsp
31 f6                          ; 169d: xor esi, esi
b8 23 00 00 00                 ; 169f: mov eax, 35               ; SYS_nanosleep
0f 05                          ; 16a4: syscall
48 83 c4 18                    ; 16a6: add rsp, 24
c3                             ; 16aa: ret
`,
  },

  // Slot 9 (0x1700): host_get_random(buf: ptr_w, len: u64) -> i64
  {
    name: "host_get_random",
    va: 0x1700,
    slotIndex: 9,
    hex: `
31 d2                          ; 1700: xor edx, edx              ; flags = 0
b8 3e 01 00 00                 ; 1702: mov eax, 318              ; SYS_getrandom
0f 05                          ; 1707: syscall
c3                             ; 1709: ret
`,
  },

  // Slot 10 (0x1780): host_sys_info(out: ptr_w, len: u64) -> i64 ("linux x86_64")
  {
    name: "host_sys_info",
    va: 0x1780,
    slotIndex: 10,
    hex: `
48 83 fe 0c                    ; 1780: cmp rsi, 12
72 1a                          ; 1784: jb +26 -> 17a0 (-ERANGE)
48 b8 6c 69 6e 75 78 20 78 38  ; 1786: mov rax, "linux x8"
48 89 07                       ; 1790: mov [rdi], rax
c7 47 08 36 5f 36 34           ; 1793: mov dword [rdi + 8], "6_64"
b8 0c 00 00 00                 ; 179a: mov eax, 12
c3                             ; 179f: ret
48 c7 c0 de ff ff ff           ; 17a0: mov rax, -34              ; -ERANGE
c3                             ; 17a7: ret
`,
  },

  // Slot 11 (0x1800): host_user_name(out: ptr_w, len: u64) -> i64 ("user")
  {
    name: "host_user_name",
    va: 0x1800,
    slotIndex: 11,
    hex: `
48 83 fe 04                    ; 1800: cmp rsi, 4
72 0d                          ; 1804: jb +13 -> 1813 (-ERANGE)
c7 07 75 73 65 72              ; 1806: mov dword [rdi], "user"
b8 04 00 00 00                 ; 180c: mov eax, 4
c3                             ; 1811: ret
90                             ; 1812: nop
48 c7 c0 de ff ff ff           ; 1813: mov rax, -34              ; -ERANGE
c3                             ; 181a: ret
`,
  },

  // Slot 12 (0x1880): host_open(path: ptr_r, plen: u64, flags: u32, mode: u32) -> handle|-errno
  {
    name: "host_open",
    va: 0x1880,
    slotIndex: 12,
    hex: `
53                             ; 1880: push rbx
41 54                          ; 1881: push r12
48 81 ec 08 01 00 00           ; 1883: sub rsp, 264
89 d3                          ; 188a: mov ebx, edx              ; portable flags
41 89 cc                       ; 188c: mov r12d, ecx             ; mode
48 89 e2                       ; 188f: mov rdx, rsp              ; dst_buf
e8 f9 f8 ff ff                 ; 1892: call 0x1190 (copy_path_nul; next=1897, rel=-0x707)
48 85 c0                       ; 1897: test rax, rax
78 2e                          ; 189a: js +46 -> 18ca
89 df                          ; 189c: mov edi, ebx
e8 7d f9 ff ff                 ; 189e: call 0x1220 (open_flags_xlate)
48 85 c0                       ; 18a3: test rax, rax
78 22                          ; 18a6: js +34 -> 18ca
48 c7 c7 9c ff ff ff           ; 18a8: mov rdi, -100             ; AT_FDCWD
48 89 e6                       ; 18af: mov rsi, rsp              ; path
89 c2                          ; 18b2: mov edx, eax              ; linux O_*
45 89 e2                       ; 18b4: mov r10d, r12d            ; mode
b8 01 01 00 00                 ; 18b7: mov eax, 257              ; SYS_openat
0f 05                          ; 18bc: syscall
48 85 c0                       ; 18be: test rax, rax
78 07                          ; 18c1: js +7 -> 18ca
89 c7                          ; 18c3: mov edi, eax
e8 76 f8 ff ff                 ; 18c5: call 0x1140 (alloc_handle)
48 81 c4 08 01 00 00           ; 18ca: add rsp, 264
41 5c                          ; 18d1: pop r12
5b                             ; 18d3: pop rbx
c3                             ; 18d4: ret
`,
  },

  // Slot 13 (0x1900): host_stat(path: ptr_r, plen: u64, out: ptr_w, follow: u32) -> i64
  {
    name: "host_stat",
    va: 0x1900,
    slotIndex: 13,
    hex: `
53                             ; 1900: push rbx
41 54                          ; 1901: push r12
48 81 ec 98 01 00 00           ; 1903: sub rsp, 408              ; [rsp..rsp+255]=path, [rsp+256..rsp+399]=stat
48 89 d3                       ; 190a: mov rbx, rdx              ; out
41 89 cc                       ; 190d: mov r12d, ecx             ; follow
48 89 e2                       ; 1910: mov rdx, rsp
e8 78 f8 ff ff                 ; 1913: call 0x1190 (copy_path_nul; next=1918, rel=-0x788)
48 85 c0                       ; 1918: test rax, rax
78 3c                          ; 191b: js +60 -> 1959
48 c7 c7 9c ff ff ff           ; 191d: mov rdi, -100             ; AT_FDCWD
48 89 e6                       ; 1924: mov rsi, rsp
48 8d 94 24 00 01 00 00        ; 1927: lea rdx, [rsp + 256]
45 31 d2                       ; 192f: xor r10d, r10d
45 85 e4                       ; 1932: test r12d, r12d
75 06                          ; 1935: jnz +6
41 ba 00 01 00 00              ; 1937: mov r10d, 0x100           ; AT_SYMLINK_NOFOLLOW
b8 06 01 00 00                 ; 193d: mov eax, 262              ; SYS_newfstatat
0f 05                          ; 1942: syscall
48 85 c0                       ; 1944: test rax, rax
78 10                          ; 1947: js +16 -> 1959
48 8d bc 24 00 01 00 00        ; 1949: lea rdi, [rsp + 256]
48 89 de                       ; 1951: mov rsi, rbx
e8 7f f8 ff ff                 ; 1954: call 0x11d8 (pack_host_stat; next=1959, rel=-0x781)
48 81 c4 98 01 00 00           ; 1959: add rsp, 408
41 5c                          ; 1960: pop r12
5b                             ; 1962: pop rbx
c3                             ; 1963: ret
`,
  },

  // Slot 14 (0x1980): host_fstat(h: u32, out: ptr_w) -> i64
  {
    name: "host_fstat",
    va: 0x1980,
    slotIndex: 14,
    hex: `
53                             ; 1980: push rbx
48 81 ec 90 00 00 00           ; 1981: sub rsp, 144
48 89 f3                       ; 1988: mov rbx, rsi              ; out
e8 70 f7 ff ff                 ; 198b: call 0x1100 (resolve_handle)
48 85 c0                       ; 1990: test rax, rax
78 1c                          ; 1993: js +28 -> 19b1
89 c7                          ; 1995: mov edi, eax
48 89 e6                       ; 1997: mov rsi, rsp
b8 05 00 00 00                 ; 199a: mov eax, 5                ; SYS_fstat
0f 05                          ; 199f: syscall
48 85 c0                       ; 19a1: test rax, rax
78 0b                          ; 19a4: js +11 -> 19b1
48 89 e7                       ; 19a6: mov rdi, rsp
48 89 de                       ; 19a9: mov rsi, rbx
e8 27 f8 ff ff                 ; 19ac: call 0x11d8 (pack_host_stat)
48 81 c4 90 00 00 00           ; 19b1: add rsp, 144
5b                             ; 19b8: pop rbx
c3                             ; 19b9: ret
`,
  },

  // Slot 15 (0x1A00): host_dir_open(path: ptr_r, plen: u64) -> dir_h|-errno
  {
    name: "host_dir_open",
    va: 0x1a00,
    slotIndex: 15,
    hex: `
48 81 ec 08 01 00 00           ; 1a00: sub rsp, 264
48 89 e2                       ; 1a07: mov rdx, rsp
e8 81 f7 ff ff                 ; 1a0a: call 0x1190 (copy_path_nul)
48 85 c0                       ; 1a0f: test rax, rax
78 25                          ; 1a12: js +37 -> 1a39
48 c7 c7 9c ff ff ff           ; 1a14: mov rdi, -100             ; AT_FDCWD
48 89 e6                       ; 1a1b: mov rsi, rsp
ba 00 00 09 00                 ; 1a1e: mov edx, 0x90000          ; O_RDONLY|O_DIRECTORY|O_CLOEXEC
45 31 d2                       ; 1a23: xor r10d, r10d
b8 01 01 00 00                 ; 1a26: mov eax, 257              ; SYS_openat
0f 05                          ; 1a2b: syscall
48 85 c0                       ; 1a2d: test rax, rax
78 07                          ; 1a30: js +7 -> 1a39
89 c7                          ; 1a32: mov edi, eax
e8 07 f7 ff ff                 ; 1a34: call 0x1140 (alloc_handle)
48 81 c4 08 01 00 00           ; 1a39: add rsp, 264
c3                             ; 1a40: ret
`,
  },

  // Slot 16 (0x1A80): host_dir_read(dh: u32, out: ptr_w, len: u64) -> i64 (raw getdents64 bytes)
  {
    name: "host_dir_read",
    va: 0x1a80,
    slotIndex: 16,
    hex: `
e8 7b f6 ff ff                 ; 1a80: call 0x1100 (resolve_handle)
48 85 c0                       ; 1a85: test rax, rax
78 09                          ; 1a88: js +9 -> 1a93
89 c7                          ; 1a8a: mov edi, eax
b8 d9 00 00 00                 ; 1a8c: mov eax, 217              ; SYS_getdents64
0f 05                          ; 1a91: syscall
c3                             ; 1a93: ret
`,
  },

  // Slot 17 (0x1B00): host_dir_close(dh: u32) -> i64 (tail jump to host_close at 0x1400)
  {
    name: "host_dir_close",
    va: 0x1b00,
    slotIndex: 17,
    hex: `
e9 fb f8 ff ff                 ; 1b00: jmp 0x1400 (host_close)
`,
  },

  // Slot 18 (0x1B80): host_mkdir(path: ptr_r, plen: u64, mode: u32) -> i64
  {
    name: "host_mkdir",
    va: 0x1b80,
    slotIndex: 18,
    hex: `
53                             ; 1b80: push rbx
48 81 ec 00 01 00 00           ; 1b81: sub rsp, 256
89 d3                          ; 1b88: mov ebx, edx              ; mode
48 89 e2                       ; 1b8a: mov rdx, rsp
e8 fe f5 ff ff                 ; 1b8d: call 0x1190 (copy_path_nul)
48 85 c0                       ; 1b92: test rax, rax
78 0c                          ; 1b95: js +12 -> 1ba3
48 89 e7                       ; 1b97: mov rdi, rsp
89 de                          ; 1b9a: mov esi, ebx
b8 53 00 00 00                 ; 1b9c: mov eax, 83               ; SYS_mkdir
0f 05                          ; 1ba1: syscall
48 81 c4 00 01 00 00           ; 1ba3: add rsp, 256
5b                             ; 1baa: pop rbx
c3                             ; 1bab: ret
`,
  },

  // Slot 19 (0x1C00): host_unlink(path: ptr_r, plen: u64, flags: u32) -> i64 (flags=1 -> AT_REMOVEDIR)
  {
    name: "host_unlink",
    va: 0x1c00,
    slotIndex: 19,
    hex: `
53                             ; 1c00: push rbx
48 81 ec 00 01 00 00           ; 1c01: sub rsp, 256
89 d3                          ; 1c08: mov ebx, edx              ; flags
48 89 e2                       ; 1c0a: mov rdx, rsp
e8 7e f5 ff ff                 ; 1c0d: call 0x1190 (copy_path_nul)
48 85 c0                       ; 1c12: test rax, rax
78 1d                          ; 1c15: js +29 -> 1c34
48 c7 c7 9c ff ff ff           ; 1c17: mov rdi, -100             ; AT_FDCWD
48 89 e6                       ; 1c1e: mov rsi, rsp
31 d2                          ; 1c21: xor edx, edx
83 fb 01                       ; 1c23: cmp ebx, 1
75 05                          ; 1c26: jne +5
ba 00 02 00 00                 ; 1c28: mov edx, 0x200            ; AT_REMOVEDIR
b8 07 01 00 00                 ; 1c2d: mov eax, 263              ; SYS_unlinkat
0f 05                          ; 1c32: syscall
48 81 c4 00 01 00 00           ; 1c34: add rsp, 256
5b                             ; 1c3b: pop rbx
c3                             ; 1c3c: ret
`,
  },

  // Slot 20 (0x1C80): host_rename(old: ptr_r, ol: u64, nw: ptr_r, nl: u64) -> i64
  {
    name: "host_rename",
    va: 0x1c80,
    slotIndex: 20,
    hex: `
53                             ; 1c80: push rbx
41 54                          ; 1c81: push r12
48 81 ec 08 02 00 00           ; 1c83: sub rsp, 520              ; [rsp]=old, [rsp+256]=new
48 89 d3                       ; 1c8a: mov rbx, rdx              ; nw
49 89 cc                       ; 1c8d: mov r12, rcx              ; nl
48 89 e2                       ; 1c90: mov rdx, rsp
e8 f8 f4 ff ff                 ; 1c93: call 0x1190 (copy_path_nul)
48 85 c0                       ; 1c98: test rax, rax
78 2a                          ; 1c9b: js +42 -> 1cc7
48 89 df                       ; 1c9d: mov rdi, rbx
4c 89 e6                       ; 1ca0: mov rsi, r12
48 8d 94 24 00 01 00 00        ; 1ca3: lea rdx, [rsp + 256]
e8 e0 f4 ff ff                 ; 1cab: call 0x1190 (copy_path_nul)
48 85 c0                       ; 1cb0: test rax, rax
78 12                          ; 1cb3: js +18 -> 1cc7
48 89 e7                       ; 1cb5: mov rdi, rsp
48 8d b4 24 00 01 00 00        ; 1cb8: lea rsi, [rsp + 256]
b8 52 00 00 00                 ; 1cc0: mov eax, 82               ; SYS_rename
0f 05                          ; 1cc5: syscall
48 81 c4 08 02 00 00           ; 1cc7: add rsp, 520
41 5c                          ; 1cce: pop r12
5b                             ; 1cd0: pop rbx
c3                             ; 1cd1: ret
`,
  },

  // Slot 21 (0x1D00): host_link(old: ptr_r, ol: u64, nw: ptr_r, nl: u64, sym: u32) -> i64
  {
    name: "host_link",
    va: 0x1d00,
    slotIndex: 21,
    hex: `
53                             ; 1d00: push rbx
41 54                          ; 1d01: push r12
41 55                          ; 1d03: push r13
48 81 ec 00 02 00 00           ; 1d05: sub rsp, 512
48 89 d3                       ; 1d0c: mov rbx, rdx
49 89 cc                       ; 1d0f: mov r12, rcx
45 89 c5                       ; 1d12: mov r13d, r8d             ; sym
48 89 e2                       ; 1d15: mov rdx, rsp
e8 73 f4 ff ff                 ; 1d18: call 0x1190 (copy_path_nul)
48 85 c0                       ; 1d1d: test rax, rax
78 34                          ; 1d20: js +52 -> 1d56
48 89 df                       ; 1d22: mov rdi, rbx
4c 89 e6                       ; 1d25: mov rsi, r12
48 8d 94 24 00 01 00 00        ; 1d28: lea rdx, [rsp + 256]
e8 5b f4 ff ff                 ; 1d30: call 0x1190 (copy_path_nul)
48 85 c0                       ; 1d35: test rax, rax
78 1c                          ; 1d38: js +28 -> 1d56
48 89 e7                       ; 1d3a: mov rdi, rsp
48 8d b4 24 00 01 00 00        ; 1d3d: lea rsi, [rsp + 256]
b8 56 00 00 00                 ; 1d45: mov eax, 86               ; SYS_link
45 85 ed                       ; 1d4a: test r13d, r13d
74 05                          ; 1d4d: jz +5
b8 58 00 00 00                 ; 1d4f: mov eax, 88               ; SYS_symlink
0f 05                          ; 1d54: syscall
48 81 c4 00 02 00 00           ; 1d56: add rsp, 512
41 5d                          ; 1d5d: pop r13
41 5c                          ; 1d5f: pop r12
5b                             ; 1d61: pop rbx
c3                             ; 1d62: ret
`,
  },

  // Slot 22 (0x1D80): host_utimes(path: ptr_r, plen: u64, atime_sec: i64, mtime_sec: i64) -> i64
  {
    name: "host_utimes",
    va: 0x1d80,
    slotIndex: 22,
    hex: `
53                             ; 1d80: push rbx
41 54                          ; 1d81: push r12
48 81 ec 28 01 00 00           ; 1d83: sub rsp, 296              ; [rsp]=path, [rsp+256]=timespec[2]
48 89 d3                       ; 1d8a: mov rbx, rdx              ; atime
49 89 cc                       ; 1d8d: mov r12, rcx              ; mtime
48 89 e2                       ; 1d90: mov rdx, rsp
e8 f8 f3 ff ff                 ; 1d93: call 0x1190 (copy_path_nul)
48 85 c0                       ; 1d98: test rax, rax
78 44                          ; 1d9b: js +68 -> 1de1
48 89 9c 24 00 01 00 00        ; 1d9d: mov [rsp + 256], rbx
48 c7 84 24 08 01 00 00 00 00 00 00 ; 1da5: mov qword [rsp + 264], 0
4c 89 a4 24 10 01 00 00        ; 1db1: mov [rsp + 272], r12
48 c7 84 24 18 01 00 00 00 00 00 00 ; 1db9: mov qword [rsp + 280], 0
48 c7 c7 9c ff ff ff           ; 1dc5: mov rdi, -100             ; AT_FDCWD
48 89 e6                       ; 1dcc: mov rsi, rsp
48 8d 94 24 00 01 00 00        ; 1dcf: lea rdx, [rsp + 256]
45 31 d2                       ; 1dd7: xor r10d, r10d
b8 18 01 00 00                 ; 1dda: mov eax, 280              ; SYS_utimensat
0f 05                          ; 1ddf: syscall
48 81 c4 28 01 00 00           ; 1de1: add rsp, 296
41 5c                          ; 1de8: pop r12
5b                             ; 1dea: pop rbx
c3                             ; 1deb: ret
`,
  },

  // Slot 23 (0x1E00): host_getcwd(out: ptr_w, len: u64) -> i64 (returns strlen without NUL, or -errno)
  {
    name: "host_getcwd",
    va: 0x1e00,
    slotIndex: 23,
    hex: `
b8 4f 00 00 00                 ; 1e00: mov eax, 79               ; SYS_getcwd
0f 05                          ; 1e05: syscall
48 85 c0                       ; 1e07: test rax, rax
7e 03                          ; 1e0a: jle +3 -> 1e0f
48 ff c8                       ; 1e0c: dec rax                   ; exclude trailing NUL
c3                             ; 1e0f: ret
`,
  },

  // Slot 24 (0x1E80): host_chmod(path: ptr_r, plen: u64, mode: u32) -> i64
  {
    name: "host_chmod",
    va: 0x1e80,
    slotIndex: 24,
    hex: `
53                             ; 1e80: push rbx
48 81 ec 00 01 00 00           ; 1e81: sub rsp, 256
89 d3                          ; 1e88: mov ebx, edx              ; mode
48 89 e2                       ; 1e8a: mov rdx, rsp
e8 fe f2 ff ff                 ; 1e8d: call 0x1190 (copy_path_nul)
48 85 c0                       ; 1e92: test rax, rax
78 0c                          ; 1e95: js +12 -> 1ea3
48 89 e7                       ; 1e97: mov rdi, rsp
89 de                          ; 1e9a: mov esi, ebx
b8 5a 00 00 00                 ; 1e9c: mov eax, 90               ; SYS_chmod
0f 05                          ; 1ea1: syscall
48 81 c4 00 01 00 00           ; 1ea3: add rsp, 256
5b                             ; 1eaa: pop rbx
c3                             ; 1eab: ret
`,
  },

  // Slot 25 (0x1F00): host_seek(h: u32, off: i64, whence: u32) -> i64
  {
    name: "host_seek",
    va: 0x1f00,
    slotIndex: 25,
    hex: `
e8 fb f1 ff ff                 ; 1f00: call 0x1100 (resolve_handle)
48 85 c0                       ; 1f05: test rax, rax
78 09                          ; 1f08: js +9 -> 1f13
89 c7                          ; 1f0a: mov edi, eax
b8 08 00 00 00                 ; 1f0c: mov eax, 8                ; SYS_lseek
0f 05                          ; 1f11: syscall
c3                             ; 1f13: ret
`,
  },

  // Slot 26 (0x1F80): host_tcp_listen(addr_ipv4_ptr: ptr_r, port: u32, backlog: u32) -> sock_h|-errno (39 B)
  {
    name: "host_tcp_listen",
    va: 0x1f80,
    slotIndex: 26,
    hex: `
44 8b 0f                       ; 1f80: mov r9d, [rdi]            ; ipv4 be32
41 89 f0                       ; 1f83: mov r8d, esi              ; port
89 d1                          ; 1f86: mov ecx, edx              ; backlog
6a 02 5f                       ; 1f88: push 2; pop rdi           ; AF_INET
be 01 08 08 00                 ; 1f8b: mov esi, 0x80801          ; SOCK_STREAM|SOCK_NONBLOCK|SOCK_CLOEXEC
31 d2                          ; 1f90: xor edx, edx
6a 29 58                       ; 1f92: push 41; pop rax          ; SYS_socket
0f 05                          ; 1f95: syscall
48 85 c0                       ; 1f97: test rax, rax
78 0e                          ; 1f9a: js +14 -> 1faa
89 c7                          ; 1f9c: mov edi, eax              ; fd
44 89 ce                       ; 1f9e: mov esi, r9d              ; ipv4
44 89 c2                       ; 1fa1: mov edx, r8d              ; port
e9 57 03 00 00                 ; 1fa4: jmp 0x2300 (tcp_listen_finish; next=1fa9, rel=0x357)
90                             ; 1fa9: nop
c3                             ; 1faa: ret
`,
  },

  // Slot 27 (0x2000): host_tcp_accept(listen_h: u32) -> sock_h|-errno (non-blocking)
  {
    name: "host_tcp_accept",
    va: 0x2000,
    slotIndex: 27,
    hex: `
e8 fb f0 ff ff                 ; 2000: call 0x1100 (resolve_handle)
48 85 c0                       ; 2005: test rax, rax
78 1f                          ; 2008: js +31 -> 2029
89 c7                          ; 200a: mov edi, eax
31 f6                          ; 200c: xor esi, esi
31 d2                          ; 200e: xor edx, edx
41 ba 00 08 08 00              ; 2010: mov r10d, 0x80800         ; SOCK_NONBLOCK|SOCK_CLOEXEC
b8 20 01 00 00                 ; 2016: mov eax, 288              ; SYS_accept4
0f 05                          ; 201b: syscall
48 85 c0                       ; 201d: test rax, rax
78 07                          ; 2020: js +7 -> 2029
89 c7                          ; 2022: mov edi, eax
e8 17 f1 ff ff                 ; 2024: call 0x1140 (alloc_handle)
c3                             ; 2029: ret
`,
  },

  // Slot 28 (0x2080): host_tcp_connect(addr_ipv4_ptr: ptr_r, port: u32) -> sock_h|-errno (blocking connect)
  {
    name: "host_tcp_connect",
    va: 0x2080,
    slotIndex: 28,
    hex: `
53                             ; 2080: push rbx
41 54                          ; 2081: push r12
48 83 ec 18                    ; 2083: sub rsp, 24               ; [rsp]=sockaddr_in(16)
8b 1f                          ; 2087: mov ebx, [rdi]            ; ipv4 be32
41 89 f4                       ; 2089: mov r12d, esi             ; port
bf 02 00 00 00                 ; 208c: mov edi, 2                ; AF_INET
be 01 00 08 00                 ; 2091: mov esi, 0x80001          ; SOCK_STREAM|SOCK_CLOEXEC
31 d2                          ; 2096: xor edx, edx
b8 29 00 00 00                 ; 2098: mov eax, 41               ; SYS_socket
0f 05                          ; 209d: syscall
48 85 c0                       ; 209f: test rax, rax
78 48                          ; 20a2: js +72 -> 20ec
48 89 c7                       ; 20a4: mov rdi, rax              ; fd
66 c7 04 24 02 00              ; 20a7: mov word [rsp], 2         ; AF_INET
44 89 e0                       ; 20ad: mov eax, r12d
86 e0                          ; 20b0: xchg al, ah               ; htons(port)
66 89 44 24 02                 ; 20b2: mov [rsp + 2], ax
89 5c 24 04                    ; 20b7: mov [rsp + 4], ebx
48 c7 44 24 08 00 00 00 00     ; 20bb: mov qword [rsp + 8], 0
48 89 e6                       ; 20c4: mov rsi, rsp
ba 10 00 00 00                 ; 20c7: mov edx, 16
b8 2a 00 00 00                 ; 20cc: mov eax, 42               ; SYS_connect
0f 05                          ; 20d1: syscall
48 85 c0                       ; 20d3: test rax, rax
78 07                          ; 20d6: js +7 -> 20df
e8 63 f0 ff ff                 ; 20d8: call 0x1140 (alloc_handle; edi already fd)
eb 0d                          ; 20dd: jmp +13 -> 20ec
48 89 c3                       ; 20df: mov rbx, rax              ; save errno
b8 03 00 00 00                 ; 20e2: mov eax, 3                ; SYS_close(edi)
0f 05                          ; 20e7: syscall
48 89 d8                       ; 20e9: mov rax, rbx
48 83 c4 18                    ; 20ec: add rsp, 24
41 5c                          ; 20f0: pop r12
5b                             ; 20f2: pop rbx
c3                             ; 20f3: ret
`,
  },

  // Slot 29 (0x2100): host_tcp_shutdown(sock_h: u32, how: u32) -> i64
  {
    name: "host_tcp_shutdown",
    va: 0x2100,
    slotIndex: 29,
    hex: `
e8 fb ef ff ff                 ; 2100: call 0x1100 (resolve_handle)
48 85 c0                       ; 2105: test rax, rax
78 09                          ; 2108: js +9 -> 2113
89 c7                          ; 210a: mov edi, eax
b8 30 00 00 00                 ; 210c: mov eax, 48               ; SYS_shutdown
0f 05                          ; 2111: syscall
c3                             ; 2113: ret
`,
  },

  // Slot 30 (0x2180): host_poll_create() -> poll_h|-errno
  {
    name: "host_poll_create",
    va: 0x2180,
    slotIndex: 30,
    hex: `
bf 00 00 08 00                 ; 2180: mov edi, 0x80000          ; EPOLL_CLOEXEC
b8 23 01 00 00                 ; 2185: mov eax, 291              ; SYS_epoll_create1
0f 05                          ; 218a: syscall
48 85 c0                       ; 218c: test rax, rax
78 07                          ; 218f: js +7 -> 2198
89 c7                          ; 2191: mov edi, eax
e8 a8 ef ff ff                 ; 2193: call 0x1140 (alloc_handle)
c3                             ; 2198: ret
`,
  },

  // Slot 31 (0x2200): host_poll_ctl(ph: u32, op: u32, h: u32, events: u32, tag: u32) -> i64
  {
    name: "host_poll_ctl",
    va: 0x2200,
    slotIndex: 31,
    hex: `
53                             ; 2200: push rbx
48 83 ec 10                    ; 2201: sub rsp, 16               ; [rsp]=epoll_event(12 B)
89 4c 24 00                    ; 2205: mov [rsp], ecx            ; events
44 89 44 24 04                 ; 2209: mov [rsp + 4], r8d        ; data.u32 = tag
c7 44 24 08 00 00 00 00        ; 220e: mov dword [rsp + 8], 0
e8 e5 ee ff ff                 ; 2216: call 0x1100 (resolve ph)
48 85 c0                       ; 221b: test rax, rax
78 1c                          ; 221e: js +28 -> 223c
89 c3                          ; 2220: mov ebx, eax              ; epfd
89 d7                          ; 2222: mov edi, edx              ; h
e8 d7 ee ff ff                 ; 2224: call 0x1100 (resolve h)
48 85 c0                       ; 2229: test rax, rax
78 0e                          ; 222c: js +14 -> 223c
89 df                          ; 222e: mov edi, ebx              ; epfd
89 c2                          ; 2230: mov edx, eax              ; target fd
49 89 e2                       ; 2232: mov r10, rsp              ; &epoll_event
b8 e9 00 00 00                 ; 2235: mov eax, 233              ; SYS_epoll_ctl
0f 05                          ; 223a: syscall
48 83 c4 10                    ; 223c: add rsp, 16
5b                             ; 2240: pop rbx
c3                             ; 2241: ret
`,
  },

  // Slot 32 (0x2280): host_poll_wait(ph: u32, out: ptr_w, max: u32, timeout_ms: i32) -> i64
  {
    name: "host_poll_wait",
    va: 0x2280,
    slotIndex: 32,
    hex: `
53                             ; 2280: push rbx
48 81 ec 80 01 00 00           ; 2281: sub rsp, 384              ; 32 * 12 B epoll_events
48 89 f3                       ; 2288: mov rbx, rsi              ; out
83 fa 20                       ; 228b: cmp edx, 32
76 05                          ; 228e: jbe +5
ba 20 00 00 00                 ; 2290: mov edx, 32               ; clamp max to 32
e8 66 ee ff ff                 ; 2295: call 0x1100 (resolve ph)
48 85 c0                       ; 229a: test rax, rax
78 3b                          ; 229d: js +59 -> 22da
89 c7                          ; 229f: mov edi, eax              ; epfd
48 89 e6                       ; 22a1: mov rsi, rsp              ; events buf
41 89 ca                       ; 22a4: mov r10d, ecx             ; timeout_ms
b8 e8 00 00 00                 ; 22a7: mov eax, 232              ; SYS_epoll_wait
0f 05                          ; 22ac: syscall
48 85 c0                       ; 22ae: test rax, rax
7e 27                          ; 22b1: jle +39 -> 22da
31 c9                          ; 22b3: xor ecx, ecx
48 89 e6                       ; 22b5: mov rsi, rsp
8b 56 04                       ; 22b8: mov edx, [rsi + 4]        ; tag
89 13                          ; 22bb: mov [rbx], edx
8b 16                          ; 22bd: mov edx, [rsi]            ; events
89 53 04                       ; 22bf: mov [rbx + 4], edx
48 c7 43 08 00 00 00 00        ; 22c2: mov qword [rbx + 8], 0
48 83 c6 0c                    ; 22ca: add rsi, 12
48 83 c3 10                    ; 22ce: add rbx, 16
48 ff c1                       ; 22d2: inc rcx
48 39 c1                       ; 22d5: cmp rcx, rax
72 de                          ; 22d8: jb -34 -> 22b8
48 81 c4 80 01 00 00           ; 22da: add rsp, 384
5b                             ; 22e1: pop rbx
c3                             ; 22e2: ret
`,
  },

  // === Helper 6: sockaddr_in_fill_and_bind at 0x2300 (55 B) ===
  // Input: edi = fd, esi = ipv4_be32, edx = port_host, ecx = backlog (or -1 for connect).
  // Sets SO_REUSEADDR=1, fills sockaddr_in on stack, binds, listens, calls alloc_handle (or closes fd on error).
  {
    name: "tcp_listen_finish",
    va: 0x2300,
    slotIndex: -1,
    hex: `
53                             ; 2300: push rbx
41 54                          ; 2301: push r12
48 83 ec 28                    ; 2303: sub rsp, 40               ; [rsp]=sockaddr_in(16), [rsp+16]=1
89 f3                          ; 2307: mov ebx, esi              ; ipv4
41 89 cc                       ; 2309: mov r12d, ecx             ; backlog
66 c7 04 24 02 00              ; 230c: mov word [rsp], 2         ; AF_INET
89 d0                          ; 2312: mov eax, edx
86 e0                          ; 2314: xchg al, ah               ; htons(port)
66 89 44 24 02                 ; 2316: mov [rsp + 2], ax
89 5c 24 04                    ; 231b: mov [rsp + 4], ebx
48 c7 44 24 08 00 00 00 00     ; 231f: mov qword [rsp + 8], 0
c7 44 24 10 01 00 00 00        ; 2328: mov dword [rsp + 16], 1   ; SO_REUSEADDR=1
6a 01 5e                       ; 2330: push 1; pop rsi           ; SOL_SOCKET
6a 02 5a                       ; 2333: push 2; pop rdx           ; SO_REUSEADDR
4c 8d 54 24 10                 ; 2336: lea r10, [rsp + 16]
6a 04 41 58                    ; 233b: push 4; pop r8
6a 36 58                       ; 233f: push 54; pop rax          ; SYS_setsockopt
0f 05                          ; 2342: syscall
48 89 e6                       ; 2344: mov rsi, rsp
6a 10 5a                       ; 2347: push 16; pop rdx
6a 31 58                       ; 234a: push 49; pop rax          ; SYS_bind
0f 05                          ; 234d: syscall
48 85 c0                       ; 234f: test rax, rax
78 14                          ; 2352: js +20 -> 2368 (.err_close)
44 89 e6                       ; 2354: mov esi, r12d             ; backlog
6a 32 58                       ; 2357: push 50; pop rax          ; SYS_listen
0f 05                          ; 235a: syscall
48 85 c0                       ; 235c: test rax, rax
78 07                          ; 235f: js +7 -> 2368 (.err_close)
e8 da ed ff ff                 ; 2361: call 0x1140 (alloc_handle; next=2366, rel=-0x1226)
eb 0b                          ; 2366: jmp +11 -> 2373 (.done)
48 89 c3                       ; 2368: mov rbx, rax              ; save errno
6a 03 58                       ; 236b: push 3; pop rax           ; SYS_close(edi)
0f 05                          ; 236e: syscall
48 89 d8                       ; 2370: mov rax, rbx
48 83 c4 28                    ; 2373: add rsp, 40
41 5c                          ; 2377: pop r12
5b                             ; 2379: pop rbx
c3                             ; 237a: ret
`,
  },
];

/** Parses a shim chunk's verbatim hex bytes. */
export function parseShimChunkBytes(chunk: ShimChunk): number[] {
  const res = parseHexInput(chunk.hex);
  if (!res.ok) {
    throw new Error(`invalid shim hex in '${chunk.name}': ${res.error.message}`);
  }
  return res.bytes;
}

export type AuditedShimStats = {
  readonly totalAuditedBytes: number;
  readonly maxThunkBytes: number;
  readonly maxThunkName: string;
  readonly withinBudget: boolean;
  readonly perChunkBytes: ReadonlyArray<{ readonly name: string; readonly va: number; readonly bytes: number }>;
};

/** Computes exact audited byte counts across all Linux x86-64 shim chunks. */
export function measureLinuxX64ShimStats(): AuditedShimStats {
  let total = 0;
  let maxThunk = 0;
  let maxName = "";
  const perChunk: Array<{ readonly name: string; readonly va: number; readonly bytes: number }> = [];
  for (let i = 0; i < LINUX_X64_SHIM_CHUNKS.length; i++) {
    const c = LINUX_X64_SHIM_CHUNKS[i]!;
    const len = parseShimChunkBytes(c).length;
    total += len;
    if (c.slotIndex >= 0 && len > maxThunk) {
      maxThunk = len;
      maxName = c.name;
    }
    perChunk.push({ name: c.name, va: c.va, bytes: len });
  }
  return {
    totalAuditedBytes: total,
    maxThunkBytes: maxThunk,
    maxThunkName: maxName,
    withinBudget: total <= MAX_TOTAL_AUDITED_SHIM_BYTES && maxThunk <= MAX_AUDITED_THUNK_BYTES,
    perChunkBytes: perChunk,
  };
}

/** Verbatim 16-byte disabled trap trampoline slot (16 x 0xCC). */
export const LINUX_X64_DISABLED_TRAMPOLINE_HEX = "cc cc cc cc cc cc cc cc cc cc cc cc cc cc cc cc";

/**
 * Verbatim 16-byte enabled trampoline entries for active slots `0..32`.
 * Slot `i` sits at `0x3FF0 - 0x10 * i` and jumps directly to thunk `0x1280 + 0x80 * i`
 * (`rel32 = -0x2D75 + 0x90 * i`), followed by 11 bytes of `0xCC` trap padding.
 */
export const LINUX_X64_ENABLED_TRAMPOLINES_HEX: readonly string[] = [
  "e9 8b d2 ff ff cc cc cc cc cc cc cc cc cc cc cc", // slot  0 (0x3ff0 -> 0x1280 host_exit)
  "e9 1b d3 ff ff cc cc cc cc cc cc cc cc cc cc cc", // slot  1 (0x3fe0 -> 0x1300 host_read)
  "e9 ab d3 ff ff cc cc cc cc cc cc cc cc cc cc cc", // slot  2 (0x3fd0 -> 0x1380 host_write)
  "e9 3b d4 ff ff cc cc cc cc cc cc cc cc cc cc cc", // slot  3 (0x3fc0 -> 0x1400 host_close)
  "e9 cb d4 ff ff cc cc cc cc cc cc cc cc cc cc cc", // slot  4 (0x3fb0 -> 0x1480 host_mem_alloc)
  "e9 5b d5 ff ff cc cc cc cc cc cc cc cc cc cc cc", // slot  5 (0x3fa0 -> 0x1500 host_mem_free)
  "e9 eb d5 ff ff cc cc cc cc cc cc cc cc cc cc cc", // slot  6 (0x3f90 -> 0x1580 host_clock_mono_ns)
  "e9 7b d6 ff ff cc cc cc cc cc cc cc cc cc cc cc", // slot  7 (0x3f80 -> 0x1600 host_clock_wall_ns)
  "e9 0b d7 ff ff cc cc cc cc cc cc cc cc cc cc cc", // slot  8 (0x3f70 -> 0x1680 host_sleep_ns)
  "e9 9b d7 ff ff cc cc cc cc cc cc cc cc cc cc cc", // slot  9 (0x3f60 -> 0x1700 host_get_random)
  "e9 2b d8 ff ff cc cc cc cc cc cc cc cc cc cc cc", // slot 10 (0x3f50 -> 0x1780 host_sys_info)
  "e9 bb d8 ff ff cc cc cc cc cc cc cc cc cc cc cc", // slot 11 (0x3f40 -> 0x1800 host_user_name)
  "e9 4b d9 ff ff cc cc cc cc cc cc cc cc cc cc cc", // slot 12 (0x3f30 -> 0x1880 host_open)
  "e9 db d9 ff ff cc cc cc cc cc cc cc cc cc cc cc", // slot 13 (0x3f20 -> 0x1900 host_stat)
  "e9 6b da ff ff cc cc cc cc cc cc cc cc cc cc cc", // slot 14 (0x3f10 -> 0x1980 host_fstat)
  "e9 fb da ff ff cc cc cc cc cc cc cc cc cc cc cc", // slot 15 (0x3f00 -> 0x1a00 host_dir_open)
  "e9 8b db ff ff cc cc cc cc cc cc cc cc cc cc cc", // slot 16 (0x3ef0 -> 0x1a80 host_dir_read)
  "e9 1b dc ff ff cc cc cc cc cc cc cc cc cc cc cc", // slot 17 (0x3ee0 -> 0x1b00 host_dir_close)
  "e9 ab dc ff ff cc cc cc cc cc cc cc cc cc cc cc", // slot 18 (0x3ed0 -> 0x1b80 host_mkdir)
  "e9 3b dd ff ff cc cc cc cc cc cc cc cc cc cc cc", // slot 19 (0x3ec0 -> 0x1c00 host_unlink)
  "e9 cb dd ff ff cc cc cc cc cc cc cc cc cc cc cc", // slot 20 (0x3eb0 -> 0x1c80 host_rename)
  "e9 5b de ff ff cc cc cc cc cc cc cc cc cc cc cc", // slot 21 (0x3ea0 -> 0x1d00 host_link)
  "e9 eb de ff ff cc cc cc cc cc cc cc cc cc cc cc", // slot 22 (0x3e90 -> 0x1d80 host_utimes)
  "e9 7b df ff ff cc cc cc cc cc cc cc cc cc cc cc", // slot 23 (0x3e80 -> 0x1e00 host_getcwd)
  "e9 0b e0 ff ff cc cc cc cc cc cc cc cc cc cc cc", // slot 24 (0x3e70 -> 0x1e80 host_chmod)
  "e9 9b e0 ff ff cc cc cc cc cc cc cc cc cc cc cc", // slot 25 (0x3e60 -> 0x1f00 host_seek)
  "e9 2b e1 ff ff cc cc cc cc cc cc cc cc cc cc cc", // slot 26 (0x3e50 -> 0x1f80 host_tcp_listen)
  "e9 bb e1 ff ff cc cc cc cc cc cc cc cc cc cc cc", // slot 27 (0x3e40 -> 0x2000 host_tcp_accept)
  "e9 4b e2 ff ff cc cc cc cc cc cc cc cc cc cc cc", // slot 28 (0x3e30 -> 0x2080 host_tcp_connect)
  "e9 db e2 ff ff cc cc cc cc cc cc cc cc cc cc cc", // slot 29 (0x3e20 -> 0x2100 host_tcp_shutdown)
  "e9 6b e3 ff ff cc cc cc cc cc cc cc cc cc cc cc", // slot 30 (0x3e10 -> 0x2180 host_poll_create)
  "e9 fb e3 ff ff cc cc cc cc cc cc cc cc cc cc cc", // slot 31 (0x3e00 -> 0x2200 host_poll_ctl)
  "e9 8b e4 ff ff cc cc cc cc cc cc cc cc cc cc cc", // slot 32 (0x3df0 -> 0x2280 host_poll_wait)
];

/**
 * Hand-authored verbatim `xplat-large-v1` overrides for the 4 Linux x86-64 shim chunks
 * that reference `HostContext` (`0x148000`), `shim_state` (`0x14C000`), or `scratch`
 * (`0x154000`) via RIP-relative `disp32` (`+0x128000` relative to `xplat-112k-v1`).
 */
export const LINUX_X64_LARGE_SHIM_OVERRIDES: Readonly<Record<string, string>> = {
  _start: `
48 8d 1d f9 6f 14 00           ; 1000: lea rbx, [rip + 0x146ff9] -> 0x148000 (HostContext)
c7 03 01 00 00 00              ; 1007: mov dword [rbx], 1
48 8b 04 24                    ; 100d: mov rax, [rsp]
48 89 43 08                    ; 1011: mov [rbx + 8], rax
48 8d 54 24 08                 ; 1015: lea rdx, [rsp + 8]
48 89 53 10                    ; 101a: mov [rbx + 16], rdx
48 8d 74 c2 08                 ; 101e: lea rsi, [rdx + rax*8 + 8]
48 89 73 20                    ; 1023: mov [rbx + 32], rsi
31 c9                          ; 1027: xor ecx, ecx
48 83 3c ce 00                 ; 1029: cmp qword [rsi + rcx*8], 0
74 05                          ; 102e: je +5 -> 1035
48 ff c1                       ; 1030: inc rcx
eb f4                          ; 1033: jmp -12 -> 1029
48 89 4b 18                    ; 1035: mov [rbx + 24], rcx
48 8d 05 c0 2f 15 00           ; 1039: lea rax, [rip + 0x152fc0] -> 0x154000 (scratch)
48 89 43 28                    ; 1040: mov [rbx + 40], rax
48 c7 43 30 00 00 01 00        ; 1044: mov qword [rbx + 48], 0x10000
48 83 ec 20                    ; 104c: sub rsp, 32
48 c7 04 24 01 00 00 00        ; 1050: mov qword [rsp], 1
31 c0                          ; 1058: xor eax, eax
48 89 44 24 08                 ; 105a: mov [rsp + 8], rax
48 89 44 24 10                 ; 105f: mov [rsp + 16], rax
48 89 44 24 18                 ; 1064: mov [rsp + 24], rax
bf 0d 00 00 00                 ; 1069: mov edi, 13
48 89 e6                       ; 106e: mov rsi, rsp
31 d2                          ; 1071: xor edx, edx
41 ba 08 00 00 00              ; 1073: mov r10d, 8
b8 0d 00 00 00                 ; 1079: mov eax, 13
0f 05                          ; 107e: syscall
48 83 c4 20                    ; 1080: add rsp, 32
48 89 df                       ; 1084: mov rdi, rbx
be 00 40 00 00                 ; 1087: mov esi, 0x4000
ba 01 00 00 00                 ; 108c: mov edx, 1
b8 0a 00 00 00                 ; 1091: mov eax, 10
0f 05                          ; 1096: syscall
48 8d 35 61 af 14 00           ; 1098: lea rsi, [rip + 0x14af61] -> 0x14c000 (shim_state)
31 c9                          ; 109f: xor ecx, ecx
89 0c ce                       ; 10a1: mov [rsi + rcx*8], ecx
66 c7 44 ce 04 00 00           ; 10a4: mov word [rsi + rcx*8 + 4], 0
66 c7 44 ce 06 01 00           ; 10ab: mov word [rsi + rcx*8 + 6], 1
48 ff c1                       ; 10b2: inc rcx
48 83 f9 03                    ; 10b5: cmp rcx, 3
72 e6                          ; 10b9: jb -26 -> 10a1
c7 04 ce ff ff ff ff           ; 10bb: mov dword [rsi + rcx*8], -1
66 c7 44 ce 04 01 00           ; 10c2: mov word [rsi + rcx*8 + 4], 1
66 c7 44 ce 06 00 00           ; 10c9: mov word [rsi + rcx*8 + 6], 0
48 ff c1                       ; 10d0: inc rcx
48 81 f9 00 04 00 00           ; 10d3: cmp rcx, 1024
72 df                          ; 10da: jb -33 -> 10bb
48 83 e4 f0                    ; 10dc: and rsp, -16
48 89 df                       ; 10e0: mov rdi, rbx
31 db                          ; 10e3: xor ebx, ebx
e8 16 2f 00 00                 ; 10e5: call 0x4000
89 c7                          ; 10ea: mov edi, eax
81 e7 ff 00 00 00              ; 10ec: and edi, 0xff
b8 e7 00 00 00                 ; 10f2: mov eax, 231
0f 05                          ; 10f7: syscall
`,
  resolve_handle: `
41 89 fa                       ; 1100: mov r10d, edi
41 81 e2 ff ff 00 00           ; 1103: and r10d, 0xffff
41 81 fa 00 04 00 00           ; 110a: cmp r10d, 1024
73 22                          ; 1111: jae +34 -> 1135
4c 8d 1d e6 ae 14 00           ; 1113: lea r11, [rip + 0x14aee6] -> 0x14c000
66 43 83 7c d3 06 00           ; 111a: cmp word [r11 + r10*8 + 6], 0
74 12                          ; 1121: je +18 -> 1135
89 f8                          ; 1123: mov eax, edi
c1 e8 10                       ; 1125: shr eax, 16
66 43 39 44 d3 04              ; 1128: cmp word [r11 + r10*8 + 4], ax
75 05                          ; 112e: jne +5 -> 1135
43 8b 04 d3                    ; 1130: mov eax, [r11 + r10*8]
c3                             ; 1134: ret
48 c7 c0 f7 ff ff ff           ; 1135: mov rax, -9
c3                             ; 113c: ret
`,
  alloc_handle: `
4c 8d 1d b9 ae 14 00           ; 1140: lea r11, [rip + 0x14aeb9] -> 0x14c000
b9 03 00 00 00                 ; 1147: mov ecx, 3
66 41 83 7c cb 06 00           ; 114c: cmp word [r11 + rcx*8 + 6], 0
74 0e                          ; 1153: je +14 -> 1163
48 ff c1                       ; 1155: inc rcx
48 81 f9 00 04 00 00           ; 1158: cmp rcx, 1024
72 eb                          ; 115f: jb -21 -> 114c
eb 18                          ; 1161: jmp +24 -> 117b
41 89 3c cb                    ; 1163: mov [r11 + rcx*8], edi
66 41 c7 44 cb 06 01 00        ; 1167: mov word [r11 + rcx*8 + 6], 1
41 0f b7 44 cb 04              ; 116f: movzx eax, word [r11 + rcx*8 + 4]
c1 e0 10                       ; 1175: shl eax, 16
09 c8                          ; 1178: or eax, ecx
c3                             ; 117a: ret
b8 03 00 00 00                 ; 117b: mov eax, 3
0f 05                          ; 1180: syscall
48 c7 c0 e8 ff ff ff           ; 1182: mov rax, -24
c3                             ; 1189: ret
`,
  host_close: `
89 f9                          ; 1400: mov ecx, edi
81 e1 ff ff 00 00              ; 1402: and ecx, 0xffff
83 f9 03                       ; 1408: cmp ecx, 3
72 48                          ; 140b: jb +72 -> 1455
81 f9 00 04 00 00              ; 140d: cmp ecx, 1024
73 40                          ; 1413: jae +64 -> 1455
4c 8d 1d e4 ab 14 00           ; 1415: lea r11, [rip + 0x14abe4] -> 0x14c000
66 41 83 7c cb 06 00           ; 141c: cmp word [r11 + rcx*8 + 6], 0
74 30                          ; 1423: je +48 -> 1455
89 f8                          ; 1425: mov eax, edi
c1 e8 10                       ; 1427: shr eax, 16
66 41 39 44 cb 04              ; 142a: cmp word [r11 + rcx*8 + 4], ax
75 23                          ; 1430: jne +35 -> 1455
41 8b 3c cb                    ; 1432: mov edi, [r11 + rcx*8]
66 41 c7 44 cb 06 00 00        ; 1436: mov word [r11 + rcx*8 + 6], 0
ff c0                          ; 143e: inc eax
66 85 c0                       ; 1440: test ax, ax
75 02                          ; 1443: jnz +2
ff c0                          ; 1445: inc eax
66 41 89 44 cb 04              ; 1447: mov [r11 + rcx*8 + 4], ax
b8 03 00 00 00                 ; 144d: mov eax, 3
0f 05                          ; 1452: syscall
c3                             ; 1454: ret
48 c7 c0 f7 ff ff ff           ; 1455: mov rax, -9
c3                             ; 145c: ret
`,
};

/** Returns the audited Linux x86-64 shim chunk list for `xplat-112k-v1` or `xplat-large-v1`. */
export function linuxX64ShimChunksForLayout(large: boolean): readonly ShimChunk[] {
  if (!large) return LINUX_X64_SHIM_CHUNKS;
  const out: ShimChunk[] = [];
  for (let i = 0; i < LINUX_X64_SHIM_CHUNKS.length; i++) {
    const c = LINUX_X64_SHIM_CHUNKS[i]!;
    const override = LINUX_X64_LARGE_SHIM_OVERRIDES[c.name];
    out.push(override !== undefined ? { ...c, hex: override } : c);
  }
  return out;
}

/** Parses the pinned verbatim Linux x86-64 CPU gate for `x86-64-v2/v3/v4` (null for `x86-64-v1`). */
export function parseLinuxX64CpuGateBytes(cpuLevel: string): number[] | null {
  if (cpuLevel !== "x86-64-v2" && cpuLevel !== "x86-64-v3" && cpuLevel !== "x86-64-v4") {
    return null;
  }
  const res = parseHexInput(LINUX_X64_CPU_GATE_HEX[cpuLevel]);
  if (!res.ok) {
    throw new Error(`invalid linux-x86_64 cpu gate hex for ${cpuLevel}: ${res.error.message}`);
  }
  return res.bytes;
}
