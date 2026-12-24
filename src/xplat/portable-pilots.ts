/**
 * Verbatim hand-authored OS-free portable `arch-x86_64` pilot cores (`cat`, `echo`, `wc`).
 *
 * Every byte is authored directly in hex with ZERO OS bytes, ZERO ELF/Mach-O/PE headers,
 * and ZERO raw syscalls. Each core passes both Phase 2 `verifyCore` and Phase 3
 * `verifyWriteSafety` (`write_safety: "proved-in-bounds"`) and uses only Core slots
 * `host_exit` (`-0x10`), `host_read` (`-0x20`), and `host_write` (`-0x30`).
 */
import { parseHexInput } from "../verify/parse-hex.ts";

export type PortablePilotSpec = {
  readonly name: string;
  readonly allowedHostSlots: readonly string[];
  readonly hex: string;
};

/**
 * `portable_cat`: copies stdin (handle 0) to stdout (handle 1) in 4,096-byte chunks
 * using `HostContext.scratch_ptr` and exits 0 via `host_exit`.
 */
export const PORTABLE_CAT_X64: PortablePilotSpec = {
  name: "cat",
  allowedHostSlots: ["host_exit", "host_read", "host_write"],
  hex: `
4c 8b 67 28                    ; 00: mov r12, [rdi + 40]         ; scratch_ptr
; .read_loop (0x04):
31 ff                          ; 04: xor edi, edi                ; STDIN (0)
4c 89 e6                       ; 06: mov rsi, r12                ; buf = scratch
ba 00 10 00 00                 ; 09: mov edx, 4096               ; len = 4096
e8 cd ff ff ff                 ; 0e: call -0x20 (host_read; next=0x13, rel=-0x33)
48 85 c0                       ; 13: test rax, rax
7e 1a                          ; 16: jle +26 -> 0x32 (.done)
48 89 c2                       ; 18: mov rdx, rax                ; bytes_read
bf 01 00 00 00                 ; 1b: mov edi, 1                  ; STDOUT (1)
4c 89 e6                       ; 20: mov rsi, r12
e8 a8 ff ff ff                 ; 23: call -0x30 (host_write; next=0x28, rel=-0x58)
48 85 c0                       ; 28: test rax, rax
78 05                          ; 2b: js +5 -> 0x32 (.done)
eb d5                          ; 2d: jmp -43 -> 0x04 (.read_loop)
; .done (0x2f? wait: 0x2d+2=0x2f! Pad 3 nops so .done is 0x32)
90 90 90                       ; 2f: nop pad
31 ff                          ; 32: xor edi, edi                ; exit code 0
e8 b7 ff ff ff                 ; 34: call -0x10 (host_exit; next=0x39, rel=-0x49)
`,
};

/**
 * `portable_echo`: writes `argv[1..argc-1]` separated by single spaces followed by `\n`
 * to stdout (handle 1) and exits 0 via `host_exit`.
 */
export const PORTABLE_ECHO_X64: PortablePilotSpec = {
  name: "echo",
  allowedHostSlots: ["host_exit", "host_write"],
  hex: `
4c 8b 67 28                    ; 00: mov r12, [rdi + 40]         ; scratch_ptr
4c 8b 6f 08                    ; 04: mov r13, [rdi + 8]          ; argc
4c 8b 77 10                    ; 08: mov r14, [rdi + 16]         ; argv_ptr
41 c6 04 24 20                 ; 0c: mov byte [r12], ' '
41 c6 44 24 01 0a              ; 11: mov byte [r12 + 1], '\\n'
bb 01 00 00 00                 ; 17: mov ebx, 1                  ; i = 1
; .arg_loop (0x1c):
4c 39 eb                       ; 1c: cmp rbx, r13
73 3d                          ; 1f: jae +61 -> 0x5e (.newline)
48 83 fb 01                    ; 21: cmp rbx, 1
76 12                          ; 25: jbe +18 -> 0x39 (.write_arg)
bf 01 00 00 00                 ; 27: mov edi, 1
4c 89 e6                       ; 2c: mov rsi, r12                ; " "
ba 01 00 00 00                 ; 2f: mov edx, 1
e8 97 ff ff ff                 ; 34: call -0x30 (host_write; next=0x39, rel=-0x69)
; .write_arg (0x39):
4d 8b 3c de                    ; 39: mov r15, [r14 + rbx*8]      ; argv[i]
31 d2                          ; 3d: xor edx, edx                ; len = 0
; .strlen_loop (0x3f):
41 80 3c 17 00                 ; 3f: cmp byte [r15 + rdx], 0
74 05                          ; 44: je +5 -> 0x4b
48 ff c2                       ; 46: inc rdx
eb f4                          ; 49: jmp -12 -> 0x3f
; .do_write (0x4b):
bf 01 00 00 00                 ; 4b: mov edi, 1
4c 89 fe                       ; 50: mov rsi, r15
e8 78 ff ff ff                 ; 53: call -0x30 (host_write; next=0x58, rel=-0x88)
48 ff c3                       ; 58: inc rbx
eb bf                          ; 5b: jmp -65 -> 0x1c (.arg_loop)
90                             ; 5d: nop
; .newline (0x5e):
bf 01 00 00 00                 ; 5e: mov edi, 1
49 8d 74 24 01                 ; 63: lea rsi, [r12 + 1]          ; "\\n"
ba 01 00 00 00                 ; 68: mov edx, 1
e8 5e ff ff ff                 ; 6d: call -0x30 (host_write; next=0x72, rel=-0xa2)
31 ff                          ; 72: xor edi, edi
e8 77 ff ff ff                 ; 74: call -0x10 (host_exit; next=0x79, rel=-0x89)
`,
};

/**
 * `portable_wc`: counts lines, words, and bytes on stdin (handle 0), formats
 * `"<lines> <words> <bytes>\n"` into `scratch[4096..4159]`, writes to stdout (handle 1),
 * and exits 0 via `host_exit`.
 */
export const PORTABLE_WC_X64: PortablePilotSpec = {
  name: "wc",
  allowedHostSlots: ["host_exit", "host_read", "host_write"],
  hex: `
4c 8b 67 28                    ; 00: mov r12, [rdi + 40]         ; scratch_ptr
48 83 ec 28                    ; 04: sub rsp, 40                 ; [rsp]=lines, [rsp+8]=words, [rsp+16]=bytes, [rsp+24]=in_word
31 c0                          ; 08: xor eax, eax
48 89 04 24                    ; 0a: mov [rsp], rax              ; lines = 0
48 89 44 24 08                 ; 0e: mov [rsp + 8], rax          ; words = 0
48 89 44 24 10                 ; 13: mov [rsp + 16], rax         ; bytes = 0
48 89 44 24 18                 ; 18: mov [rsp + 24], rax         ; in_word = 0

; .read_loop (0x1d):
31 ff                          ; 1d: xor edi, edi
4c 89 e6                       ; 1f: mov rsi, r12
ba 00 10 00 00                 ; 22: mov edx, 4096
e8 b4 ff ff ff                 ; 27: call -0x20 (host_read; next=0x2c, rel=-0x4c)
48 85 c0                       ; 2c: test rax, rax
7e 52                          ; 2f: jle +82 -> 0x83 (.format)
48 01 44 24 10                 ; 31: add [rsp + 16], rax         ; bytes += n
48 89 c3                       ; 36: mov rbx, rax                ; n
31 c9                          ; 39: xor ecx, ecx                ; i = 0

; .scan_loop (0x3b):
48 39 d9                       ; 3b: cmp rcx, rbx
73 dd                          ; 3e: jae -35 -> 0x1d (.read_loop)
41 0f b6 04 0c                 ; 40: movzx eax, byte [r12 + rcx]
3c 0a                          ; 45: cmp al, 10                  ; '\\n'
75 04                          ; 47: jne +4 -> 0x4d
48 ff 04 24                    ; 49: inc qword [rsp]             ; lines++
; .check_ws (0x4d):
3c 20                          ; 4d: cmp al, 32                  ; ' '
74 24                          ; 4f: je +36 -> 0x75 (.is_ws)
3c 0a                          ; 51: cmp al, 10                  ; '\\n'
74 20                          ; 53: je +32 -> 0x75 (.is_ws)
3c 09                          ; 55: cmp al, 9                   ; '\\t'
74 1c                          ; 57: je +28 -> 0x75 (.is_ws)
3c 0d                          ; 59: cmp al, 13                  ; '\\r'
74 18                          ; 5b: je +24 -> 0x75 (.is_ws)
; non-ws (0x5d):
48 83 7c 24 18 00              ; 5d: cmp qword [rsp + 24], 0
75 19                          ; 63: jne +25 -> 0x7e (.next_char)
48 c7 44 24 18 01 00 00 00     ; 65: mov qword [rsp + 24], 1
48 ff 44 24 08                 ; 6e: inc qword [rsp + 8]         ; words++
eb 09                          ; 73: jmp +9 -> 0x7e (.next_char)
; .is_ws (0x75):
48 c7 44 24 18 00 00 00 00     ; 75: mov qword [rsp + 24], 0
; .next_char (0x7e):
48 ff c1                       ; 7e: inc rcx
eb b8                          ; 81: jmp -72 -> 0x3b (.scan_loop)

; .format (0x83): format 3 counters ([rsp+16], [rsp+8], [rsp+0]) backward into scratch[4096..4159]
41 bf 3f 00 00 00              ; 83: mov r15d, 63                ; pos = 63
43 c6 84 3c 00 10 00 00 0a     ; 89: mov byte [r12 + r15 + 4096], '\\n'
49 ff cf                       ; 92: dec r15
bb 02 00 00 00                 ; 95: mov ebx, 2                  ; field = 2 (bytes), 1 (words), 0 (lines)

; .field_loop (0x9a):
48 8b 04 dc                    ; 9a: mov rax, [rsp + rbx*8]
b9 0a 00 00 00                 ; 9e: mov ecx, 10
; .digit_loop (0xa3):
31 d2                          ; a3: xor edx, edx
48 f7 f1                       ; a5: div rcx                     ; rax=q, rdx=rem (0..9)
80 c2 30                       ; a8: add dl, '0'
49 83 e7 3f                    ; ab: and r15, 63                 ; prove r15 in [0, 63]!
43 88 94 3c 00 10 00 00        ; af: mov [r12 + r15 + 4096], dl
49 ff cf                       ; b7: dec r15
48 85 c0                       ; ba: test rax, rax
75 e4                          ; bd: jnz -28 -> 0xa3 (.digit_loop)

; if field > 0, emit ' '
48 85 db                       ; bf: test rbx, rbx
74 15                          ; c2: jz +21 -> 0xd9 (.emit)
49 83 e7 3f                    ; c4: and r15, 63
43 c6 84 3c 00 10 00 00 20     ; c8: mov byte [r12 + r15 + 4096], ' '
49 ff cf                       ; d1: dec r15
48 ff cb                       ; d4: dec rbx
eb c1                          ; d7: jmp -63 -> 0x9a (.field_loop)

; .emit (0xd9):
49 ff c7                       ; d9: inc r15
49 83 e7 3f                    ; dc: and r15, 63
4b 8d b4 3c 00 10 00 00        ; e0: lea rsi, [r12 + r15 + 4096]
ba 40 00 00 00                 ; e8: mov edx, 64
4c 29 fa                       ; ed: sub rdx, r15
bf 01 00 00 00                 ; f0: mov edi, 1
e8 d6 fe ff ff                 ; f5: call -0x30 (host_write; next=0xfa, rel=-0x12a)
48 83 c4 28                    ; fa: add rsp, 40
31 ff                          ; fe: xor edi, edi
e8 eb fe ff ff                 ; 100: call -0x10 (host_exit; next=0x105, rel=-0x115)
`,
};

/** Parses a pilot's verbatim hex into raw core bytes. */
export function parsePilotBytes(pilot: PortablePilotSpec): number[] {
  const res = parseHexInput(pilot.hex);
  if (!res.ok) {
    throw new Error(`invalid pilot hex in '${pilot.name}': ${res.error.message}`);
  }
  return res.bytes;
}
