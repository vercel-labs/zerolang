/**
 * Verbatim hand-authored OS-free portable `arch-x86_64` `pingpong` HTTP/1.1 server core
 * and its 61-byte read-only response data (`PR 4/15` early write-safety feasibility gate).
 *
 * Contains ZERO OS bytes, ZERO ELF/Mach-O/PE headers, and ZERO raw syscalls.
 * Passes both Phase 2 `verifyCore` and Phase 3 `verifyWriteSafety`
 * (`write_safety: "proved-in-bounds"`), demonstrating that a real non-terminating
 * multiplexed TCP/HTTP server with 64 concurrent client slots, partial I/O, `\r\n\r\n`
 * header-framing DFA, 8 KiB header cap, `shutdown(SHUT_WR)` + drain, oldest-slot
 * eviction, and 3,000 ms total-connection deadline sweeps verifies statically BEFORE any
 * macOS or Windows PR begins (`R1`).
 *
 * Listens on `127.0.0.1:3000` by default, or on the decimal port passed in `argv[1]`.
 *
 * Scratch layout (`r12 = HostContext.scratch_ptr`, 64 KiB `[0..65535]`):
 *   r12 +    0..3     : 127.0.0.1 (`7f 00 00 01`)
 *   r12 +    8        : u64 evict_cursor (`0..63`)
 *   r12 +   16        : u64 cur_event_idx
 *   r12 +   24        : u64 num_events
 *   r12 +   32        : u64 cur_slot (`0..63`)
 *   r12 +   40        : u64 cur_handle
 *   r12 +   48        : u64 accept_budget
 *   r12 +   64..575   : HostPollEvent[32] (`32 * 16 B = 512 B`)
 *   r12 + 1024..2047  : u8 iobuf[1024]
 *   r12 + 4096..4607  : u64 handle[64]      (`0` = free)
 *   r12 + 4608..5119  : u64 dfa_state[64]   (`0..4`)
 *   r12 + 5120..5631  : u64 wpos[64]        (`0..61`)
 *   r12 + 5632..6143  : u64 rbytes[64]      (`0..8192`)
 *   r12 + 6144..6655  : u64 deadline_ns[64] (`accept_ns + 3_000_000_000`)
 *
 * Fixed `core_rodata` (`0x18000`, `core_va = 0x4000`, delta = `+0x14000`):
 *   0x18000..0x1803C (61 B): `"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\npong"`
 */
import { parseHexInput } from "../verify/parse-hex.ts";

export const PINGPONG_EXPECTED_RESPONSE =
  "HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\npong";

export const PORTABLE_PINGPONG_ALLOWED_SLOTS: readonly string[] = [
  "host_exit",
  "host_read",
  "host_write",
  "host_close",
  "host_clock_mono_ns",
  "host_tcp_listen",
  "host_tcp_accept",
  "host_tcp_shutdown",
  "host_poll_create",
  "host_poll_ctl",
  "host_poll_wait",
];

/** Exact 61-byte read-only HTTP/1.1 response placed at `core_rodata` (`0x18000`). */
export const PORTABLE_PINGPONG_RODATA_BYTES: readonly number[] = Array.from(
  Buffer.from(PINGPONG_EXPECTED_RESPONSE, "utf8"),
);

/**
 * Verbatim hand-authored OS-free `arch-x86_64` portable `pingpong` server core (1,200 B).
 * Every branch offset and host-table call offset is relative to `core_va = 0x4000`;
 * `core_rodata` sits at `+0x14000` (`0x18000`).
 */
export const PORTABLE_PINGPONG_X64_HEX = `
; === 0x0000: Startup, optional argv[1] port parse, listen, poll_create, poll_ctl(ADD listener) ===
4c 8b 67 28                    ; 0000: mov r12, [rdi + 40]         ; scratch_ptr
bd b8 0b 00 00                 ; 0004: mov ebp, 3000               ; default port = 3000
48 83 7f 08 02                 ; 0009: cmp qword [rdi + 8], 2      ; argc >= 2?
72 28                          ; 000e: jb +40 -> 0x0038 (.bind_listen)
48 8b 47 10                    ; 0010: mov rax, [rdi + 16]         ; argv_ptr
48 8b 70 08                    ; 0014: mov rsi, [rax + 8]          ; argv[1]
31 c0                          ; 0018: xor eax, eax                ; acc = 0
; .parse_port (0x001a):
0f b6 0e                       ; 001a: movzx ecx, byte [rsi]
83 e9 30                       ; 001d: sub ecx, '0'
83 f9 09                       ; 0020: cmp ecx, 9
77 0d                          ; 0023: ja +13 -> 0x0032
6b c0 0a                       ; 0025: imul eax, eax, 10
01 c8                          ; 0028: add eax, ecx
48 ff c6                       ; 002a: inc rsi
eb eb                          ; 002d: jmp -21 -> 0x001a
90 90 90                       ; 002f: nop pad
; .port_done (0x0032):
85 c0                          ; 0032: test eax, eax
74 02                          ; 0034: jz +2 -> 0x0038
89 c5                          ; 0036: mov ebp, eax

; .bind_listen (0x0038):
41 c7 04 24 7f 00 00 01        ; 0038: mov dword [r12], 0x0100007f ; 127.0.0.1
49 c7 44 24 08 00 00 00 00     ; 0040: mov qword [r12 + 8], 0      ; evict_cursor = 0
4c 89 e7                       ; 0049: mov rdi, r12
89 ee                          ; 004c: mov esi, ebp                ; port
ba 40 00 00 00                 ; 004e: mov edx, 64                 ; backlog
e8 f8 fd ff ff                 ; 0053: call -0x1b0 (host_tcp_listen)
48 85 c0                       ; 0058: test rax, rax
0f 88 45 04 00 00              ; 005b: js .fatal1 (0x04a6)
49 89 c5                       ; 0061: mov r13, rax                ; r13 = listen_h

; host_poll_create()
e8 a7 fd ff ff                 ; 0064: call -0x1f0 (host_poll_create)
48 85 c0                       ; 0069: test rax, rax
0f 88 34 04 00 00              ; 006c: js .fatal1 (0x04a6)
49 89 c6                       ; 0072: mov r14, rax                ; r14 = ph

; host_poll_ctl(ph, ADD=1, listen_h, IN=1, tag=0xFFFF)
44 89 f7                       ; 0075: mov edi, r14d
be 01 00 00 00                 ; 0078: mov esi, 1                  ; ADD
44 89 ea                       ; 007d: mov edx, r13d               ; listen_h
b9 01 00 00 00                 ; 0080: mov ecx, 1                  ; IN
41 b8 ff ff 00 00              ; 0085: mov r8d, 0xffff             ; listener tag
e8 70 fd ff ff                 ; 008b: call -0x200 (host_poll_ctl)
48 85 c0                       ; 0090: test rax, rax
0f 88 0d 04 00 00              ; 0093: js .fatal1 (0x04a6)

; === 0x0099: Main infinite poll_loop ===
; .poll_loop (0x0099):
44 89 f7                       ; 0099: mov edi, r14d
49 8d 74 24 40                 ; 009c: lea rsi, [r12 + 64]         ; HostPollEvent[32]
ba 20 00 00 00                 ; 00a1: mov edx, 32                 ; max = 32
b9 fa 00 00 00                 ; 00a6: mov ecx, 250                ; timeout_ms = 250
e8 40 fd ff ff                 ; 00ab: call -0x210 (host_poll_wait)
48 85 c0                       ; 00b0: test rax, rax
0f 8e 7d 03 00 00              ; 00b3: jle .sweep (0x0436)
49 89 44 24 18                 ; 00b9: mov [r12 + 24], rax         ; num_events
49 c7 44 24 10 00 00 00 00     ; 00be: mov qword [r12 + 16], 0     ; cur_event_idx = 0

; .event_loop (0x00c7):
49 8b 4c 24 10                 ; 00c7: mov rcx, [r12 + 16]
49 3b 4c 24 18                 ; 00cc: cmp rcx, [r12 + 24]
0f 83 5f 03 00 00              ; 00d1: jae .sweep (0x0436)
48 83 f9 20                    ; 00d7: cmp rcx, 32
0f 83 55 03 00 00              ; 00db: jae .sweep (0x0436)
49 ff 44 24 10                 ; 00e1: inc qword [r12 + 16]
48 83 e1 1f                    ; 00e6: and rcx, 31                 ; i in [0, 31]
48 8d 14 09                    ; 00ea: lea rdx, [rcx + rcx]        ; 2*i in [0, 62]
41 8b 44 d4 40                 ; 00ee: mov eax, [r12 + rdx*8 + 64] ; event.tag
41 8b 5c d4 44                 ; 00f3: mov ebx, [r12 + rdx*8 + 68] ; event.events
3d ff ff 00 00                 ; 00f8: cmp eax, 0xffff             ; listener?
0f 84 f4 01 00 00              ; 00fd: je .accept_start (0x02f7)

; === Client event: slot = tag & 63 ===
41 89 c7                       ; 0103: mov r15d, eax
49 83 e7 3f                    ; 0106: and r15, 63                 ; r15 in [0, 63]
4b 8b 84 fc 00 10 00 00        ; 010a: mov rax, [r12 + r15*8 + 4096] ; handle[slot]
48 85 c0                       ; 0112: test rax, rax
74 b0                          ; 0115: jz -80 -> 0x00c7 (.event_loop; stale event drop!)
4d 89 7c 24 20                 ; 0117: mov [r12 + 32], r15         ; cur_slot
49 89 44 24 28                 ; 011c: mov [r12 + 40], rax         ; cur_handle

; If dfa_state == 4, resume write immediately
4b 83 bc fc 00 12 00 00 04     ; 0121: cmp qword [r12 + r15*8 + 4608], 4
0f 84 d9 00 00 00              ; 012a: je .try_write (0x0209)

; If ERR|HUP (0x18) while still reading, close client
f7 c3 18 00 00 00              ; 0130: test ebx, 0x18
0f 85 80 01 00 00              ; 0136: jnz .close_client (0x02bc)

; .do_read (0x013c): host_read(cur_handle, r12 + 1024, 1024)
41 8b 7c 24 28                 ; 013c: mov edi, [r12 + 40]
49 8d b4 24 00 04 00 00        ; 0141: lea rsi, [r12 + 1024]
ba 00 04 00 00                 ; 0149: mov edx, 1024
e8 8d fe ff ff                 ; 014e: call -0x20 (host_read)
48 83 f8 fc                    ; 0153: cmp rax, -4                 ; -EINTR
74 e3                          ; 0157: je -29 -> 0x013c (.do_read)
48 83 f8 f5                    ; 0159: cmp rax, -11                ; -EAGAIN
0f 84 64 ff ff ff              ; 015d: je .event_loop (0x00c7)
48 85 c0                       ; 0163: test rax, rax
0f 8e 50 01 00 00              ; 0166: jle .close_client (0x02bc)

; Update rbytes[slot] += nr; if > 8192 close_client
4d 8b 7c 24 20                 ; 016c: mov r15, [r12 + 32]
49 83 e7 3f                    ; 0171: and r15, 63
4b 01 84 fc 00 16 00 00        ; 0175: add [r12 + r15*8 + 5632], rax
4b 81 bc fc 00 16 00 00 00 20 00 00 ; 017d: cmp qword [r12 + r15*8 + 5632], 8192
0f 87 2d 01 00 00              ; 0189: ja .close_client (0x02bc)

; Scan nr bytes at r12+1024 through 4-state \\r\\n\\r\\n DFA
48 89 c3                       ; 018f: mov rbx, rax                ; nr
48 81 fb 00 04 00 00           ; 0192: cmp rbx, 1024
76 05                          ; 0199: jbe +5
bb 00 04 00 00                 ; 019b: mov ebx, 1024
4b 8b 94 fc 00 12 00 00        ; 01a0: mov rdx, [r12 + r15*8 + 4608] ; dfa_state
31 c9                          ; 01a8: xor ecx, ecx                ; i = 0

; .dfa_loop (0x01aa):
48 39 d9                       ; 01aa: cmp rcx, rbx
73 48                          ; 01ad: jae +72 -> 0x01f7 (.dfa_done)
41 0f b6 84 0c 00 04 00 00     ; 01af: movzx eax, byte [r12 + rcx + 1024]
3c 0d                          ; 01b8: cmp al, 13                  ; '\\r'
75 14                          ; 01ba: jne +20 -> 0x01d0 (.not_cr)
; al == '\\r': state 2 -> 3, else -> 1
48 83 fa 02                    ; 01bc: cmp rdx, 2
75 07                          ; 01c0: jne +7 -> 0x01c9
ba 03 00 00 00                 ; 01c2: mov edx, 3
eb 29                          ; 01c7: jmp +41 -> 0x01f2 (.dfa_next)
ba 01 00 00 00                 ; 01c9: mov edx, 1
eb 22                          ; 01ce: jmp +34 -> 0x01f2 (.dfa_next)
; .not_cr (0x01d0):
3c 0a                          ; 01d0: cmp al, 10                  ; '\\n'
75 0c                          ; 01d2: jne +12 -> 0x01e0 (.dfa_reset)
; al == '\\n': state 1 -> 2, state 3 -> 4 (break!), else -> 0
48 83 fa 01                    ; 01d4: cmp rdx, 1
74 0a                          ; 01d8: je +10 -> 0x01e4 (.to_2)
48 83 fa 03                    ; 01da: cmp rdx, 3
74 0b                          ; 01de: je +11 -> 0x01eb (.to_4)
; .dfa_reset (0x01e0):
31 d2                          ; 01e0: xor edx, edx
eb 0e                          ; 01e2: jmp +14 -> 0x01f2 (.dfa_next)
; .to_2 (0x01e4):
ba 02 00 00 00                 ; 01e4: mov edx, 2
eb 07                          ; 01e9: jmp +7 -> 0x01f2 (.dfa_next)
; .to_4 (0x01eb):
ba 04 00 00 00                 ; 01eb: mov edx, 4
eb 05                          ; 01f0: jmp +5 -> 0x01f7 (.dfa_done)
; .dfa_next (0x01f2):
48 ff c1                       ; 01f2: inc rcx
eb b3                          ; 01f5: jmp -77 -> 0x01aa (.dfa_loop)

; .dfa_done (0x01f7):
4b 89 94 fc 00 12 00 00        ; 01f7: mov [r12 + r15*8 + 4608], rdx
48 83 fa 04                    ; 01ff: cmp rdx, 4
0f 82 be fe ff ff              ; 0203: jb .event_loop (0x00c7)

; === .try_write (0x0209): write remaining bytes of 61-byte rodata response (at core_va + 0x14000) ===
4d 8b 7c 24 20                 ; 0209: mov r15, [r12 + 32]
49 83 e7 3f                    ; 020e: and r15, 63
4b 8b 8c fc 00 14 00 00        ; 0212: mov rcx, [r12 + r15*8 + 5120] ; wpos
48 83 f9 3d                    ; 021a: cmp rcx, 61
0f 83 72 00 00 00              ; 021e: jae .finish_write (0x0296)
48 8d 35 d5 3d 01 00           ; 0224: lea rsi, [rip + 0x13dd5]    ; 0x14000 (rodata_resp)
48 01 ce                       ; 022b: add rsi, rcx                ; rodata_resp + wpos
ba 3d 00 00 00                 ; 022e: mov edx, 61
48 29 ca                       ; 0233: sub rdx, rcx                ; 61 - wpos
41 8b 7c 24 28                 ; 0236: mov edi, [r12 + 40]         ; cur_handle
e8 90 fd ff ff                 ; 023b: call -0x30 (host_write)
48 83 f8 fc                    ; 0240: cmp rax, -4                 ; -EINTR
74 c3                          ; 0244: je -61 -> 0x0209 (.try_write)
48 83 f8 f5                    ; 0246: cmp rax, -11                ; -EAGAIN -> arm EPOLLOUT
75 21                          ; 024a: jne +33 -> 0x026d (.check_write_res)
44 89 f7                       ; 024c: mov edi, r14d               ; ph
be 03 00 00 00                 ; 024f: mov esi, 3                  ; MOD
41 8b 54 24 28                 ; 0254: mov edx, [r12 + 40]         ; cur_handle
b9 04 00 00 00                 ; 0259: mov ecx, 4                  ; OUT
45 8b 44 24 20                 ; 025e: mov r8d, [r12 + 32]         ; tag = cur_slot
e8 98 fb ff ff                 ; 0263: call -0x200 (host_poll_ctl)
e9 5a fe ff ff                 ; 0268: jmp .event_loop (0x00c7)
; .check_write_res (0x026d):
48 85 c0                       ; 026d: test rax, rax
0f 8e 46 00 00 00              ; 0270: jle .close_client (0x02bc)
4d 8b 7c 24 20                 ; 0276: mov r15, [r12 + 32]
49 83 e7 3f                    ; 027b: and r15, 63
4b 01 84 fc 00 14 00 00        ; 027f: add [r12 + r15*8 + 5120], rax ; wpos += nw
4b 83 bc fc 00 14 00 00 3d     ; 0287: cmp qword [r12 + r15*8 + 5120], 61
0f 82 73 ff ff ff              ; 0290: jb .try_write (0x0209)

; === .finish_write (0x0296): shutdown(SHUT_WR=1) + non-blocking drain ===
41 8b 7c 24 28                 ; 0296: mov edi, [r12 + 40]
be 01 00 00 00                 ; 029b: mov esi, 1                  ; SHUT_WR
e8 7b fb ff ff                 ; 02a0: call -0x1e0 (host_tcp_shutdown)
41 8b 7c 24 28                 ; 02a5: mov edi, [r12 + 40]
49 8d b4 24 00 04 00 00        ; 02aa: lea rsi, [r12 + 1024]
ba 00 04 00 00                 ; 02b2: mov edx, 1024
e8 24 fd ff ff                 ; 02b7: call -0x20 (host_read; drain unread bytes)

; === .close_client (0x02bc): clear handle[slot], poll_ctl(DEL), host_close ===
4d 8b 7c 24 20                 ; 02bc: mov r15, [r12 + 32]
49 83 e7 3f                    ; 02c1: and r15, 63
4b c7 84 fc 00 10 00 00 00 00 00 00 ; 02c5: mov qword [r12 + r15*8 + 4096], 0
44 89 f7                       ; 02d1: mov edi, r14d               ; ph
be 02 00 00 00                 ; 02d4: mov esi, 2                  ; DEL
41 8b 54 24 28                 ; 02d9: mov edx, [r12 + 40]         ; cur_handle
31 c9                          ; 02de: xor ecx, ecx
45 31 c0                       ; 02e0: xor r8d, r8d
e8 18 fb ff ff                 ; 02e3: call -0x200 (host_poll_ctl)
41 8b 7c 24 28                 ; 02e8: mov edi, [r12 + 40]
e8 ce fc ff ff                 ; 02ed: call -0x40 (host_close)
e9 d0 fd ff ff                 ; 02f2: jmp .event_loop (0x00c7)

; === .accept_start (0x02f7): budgeted accept loop (up to 16 per wakeup) ===
49 c7 44 24 30 10 00 00 00     ; 02f7: mov qword [r12 + 48], 16    ; accept_budget = 16
; .accept_loop (0x0300):
49 83 7c 24 30 00              ; 0300: cmp qword [r12 + 48], 0
0f 84 bb fd ff ff              ; 0306: je .event_loop (0x00c7)
49 ff 4c 24 30                 ; 030c: dec qword [r12 + 48]
; .accept_call (0x0311):
44 89 ef                       ; 0311: mov edi, r13d               ; listen_h
e8 27 fb ff ff                 ; 0314: call -0x1c0 (host_tcp_accept)
48 83 f8 fc                    ; 0319: cmp rax, -4                 ; -EINTR
74 f2                          ; 031d: je -14 -> 0x0311 (.accept_call)
48 85 c0                       ; 031f: test rax, rax
0f 88 9f fd ff ff              ; 0322: js .event_loop (0x00c7)
49 89 44 24 28                 ; 0328: mov [r12 + 40], rax         ; new client_h

; Find free slot 0..63
31 c9                          ; 032d: xor ecx, ecx
; .find_slot (0x032f):
49 83 bc cc 00 10 00 00 00     ; 032f: cmp qword [r12 + rcx*8 + 4096], 0
74 58                          ; 0338: je +88 -> 0x0392 (.got_slot)
48 ff c1                       ; 033a: inc rcx
48 83 f9 40                    ; 033d: cmp rcx, 64
72 ec                          ; 0341: jb -20 -> 0x032f (.find_slot)

; All 64 slots full -> evict evict_cursor & 63
49 8b 4c 24 08                 ; 0343: mov rcx, [r12 + 8]
48 83 e1 3f                    ; 0348: and rcx, 63
48 8d 41 01                    ; 034c: lea rax, [rcx + 1]
48 83 e0 3f                    ; 0350: and rax, 63
49 89 44 24 08                 ; 0354: mov [r12 + 8], rax
49 89 4c 24 20                 ; 0359: mov [r12 + 32], rcx         ; cur_slot = evicted
49 8b 9c cc 00 10 00 00        ; 035e: mov rbx, [r12 + rcx*8 + 4096] ; old handle
49 c7 84 cc 00 10 00 00 00 00 00 00 ; 0366: mov qword [r12 + rcx*8 + 4096], 0
44 89 f7                       ; 0372: mov edi, r14d
be 02 00 00 00                 ; 0375: mov esi, 2                  ; DEL
89 da                          ; 037a: mov edx, ebx
31 c9                          ; 037c: xor ecx, ecx
45 31 c0                       ; 037e: xor r8d, r8d
e8 7a fa ff ff                 ; 0381: call -0x200 (host_poll_ctl)
89 df                          ; 0386: mov edi, ebx
e8 33 fc ff ff                 ; 0388: call -0x40 (host_close)
49 8b 4c 24 20                 ; 038d: mov rcx, [r12 + 32]

; .got_slot (0x0392): rcx = chosen slot (0..63)
48 83 e1 3f                    ; 0392: and rcx, 63
49 89 4c 24 20                 ; 0396: mov [r12 + 32], rcx
e8 f0 fb ff ff                 ; 039b: call -0x70 (host_clock_mono_ns)
48 b9 00 5e d0 b2 00 00 00 00  ; 03a0: mov rcx, 3000000000         ; 3,000 ms in ns
48 01 c8                       ; 03aa: add rax, rcx                ; deadline_ns
4d 8b 7c 24 20                 ; 03ad: mov r15, [r12 + 32]
49 83 e7 3f                    ; 03b2: and r15, 63
4b 89 84 fc 00 18 00 00        ; 03b6: mov [r12 + r15*8 + 6144], rax ; deadline_ns[slot]
49 8b 44 24 28                 ; 03be: mov rax, [r12 + 40]         ; client_h
4b 89 84 fc 00 10 00 00        ; 03c3: mov [r12 + r15*8 + 4096], rax ; handle[slot]
4b c7 84 fc 00 12 00 00 00 00 00 00 ; 03cb: dfa_state[slot] = 0
4b c7 84 fc 00 14 00 00 00 00 00 00 ; 03d7: wpos[slot] = 0
4b c7 84 fc 00 16 00 00 00 00 00 00 ; 03e3: rbytes[slot] = 0

; host_poll_ctl(ph, ADD=1, client_h, IN=1, tag=r15)
44 89 f7                       ; 03ef: mov edi, r14d
be 01 00 00 00                 ; 03f2: mov esi, 1                  ; ADD
41 8b 54 24 28                 ; 03f7: mov edx, [r12 + 40]
b9 01 00 00 00                 ; 03fc: mov ecx, 1                  ; IN
45 89 f8                       ; 0401: mov r8d, r15d
e8 f7 f9 ff ff                 ; 0404: call -0x200 (host_poll_ctl)
48 85 c0                       ; 0409: test rax, rax
0f 89 ee fe ff ff              ; 040c: jns .accept_loop (0x0300)
; poll_ctl(ADD) failed -> clear slot & close client_h
4d 8b 7c 24 20                 ; 0412: mov r15, [r12 + 32]
49 83 e7 3f                    ; 0417: and r15, 63
4b c7 84 fc 00 10 00 00 00 00 00 00 ; 041b: handle[slot] = 0
41 8b 7c 24 28                 ; 0427: mov edi, [r12 + 40]
e8 8f fb ff ff                 ; 042c: call -0x40 (host_close)
e9 ca fe ff ff                 ; 0431: jmp .accept_loop (0x0300)

; === .sweep (0x0436): 3,000 ms deadline sweep across all 64 slots ===
e8 55 fb ff ff                 ; 0436: call -0x70 (host_clock_mono_ns)
48 89 c3                       ; 043b: mov rbx, rax                ; now_ns
45 31 ff                       ; 043e: xor r15d, r15d              ; slot = 0
; .sweep_loop (0x0441):
49 83 e7 3f                    ; 0441: and r15, 63
4b 8b 84 fc 00 10 00 00        ; 0445: mov rax, [r12 + r15*8 + 4096]
48 85 c0                       ; 044d: test rax, rax
74 46                          ; 0450: jz +70 -> 0x0498 (.sweep_next)
4b 3b 9c fc 00 18 00 00        ; 0452: cmp rbx, [r12 + r15*8 + 6144] ; now >= deadline?
72 3c                          ; 045a: jb +60 -> 0x0498 (.sweep_next)
; Expired! Clear slot, DEL from poll, close handle
4d 89 7c 24 20                 ; 045c: mov [r12 + 32], r15
49 89 44 24 28                 ; 0461: mov [r12 + 40], rax
4b c7 84 fc 00 10 00 00 00 00 00 00 ; 0466: handle[slot] = 0
44 89 f7                       ; 0472: mov edi, r14d
be 02 00 00 00                 ; 0475: mov esi, 2                  ; DEL
41 8b 54 24 28                 ; 047a: mov edx, [r12 + 40]
31 c9                          ; 047f: xor ecx, ecx
45 31 c0                       ; 0481: xor r8d, r8d
e8 77 f9 ff ff                 ; 0484: call -0x200 (host_poll_ctl)
41 8b 7c 24 28                 ; 0489: mov edi, [r12 + 40]
e8 2d fb ff ff                 ; 048e: call -0x40 (host_close)
4d 8b 7c 24 20                 ; 0493: mov r15, [r12 + 32]
; .sweep_next (0x0498):
49 ff c7                       ; 0498: inc r15
49 83 ff 40                    ; 049b: cmp r15, 64
72 a0                          ; 049f: jb -96 -> 0x0441 (.sweep_loop)
e9 f3 fb ff ff                 ; 04a1: jmp .poll_loop (0x0099)

; === .fatal1 (0x04a6): exit(1) ===
bf 01 00 00 00                 ; 04a6: mov edi, 1
e8 40 fb ff ff                 ; 04ab: call -0x10 (host_exit)
`;

/** Parses the verbatim portable `pingpong` core bytes. */
export function parsePortablePingpongBytes(): number[] {
  const res = parseHexInput(PORTABLE_PINGPONG_X64_HEX);
  if (!res.ok) {
    throw new Error(`invalid portable pingpong hex: ${res.error.message}`);
  }
  return res.bytes;
}
