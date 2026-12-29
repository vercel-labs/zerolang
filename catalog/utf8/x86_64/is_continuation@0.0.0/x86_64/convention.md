# utf8/is_continuation x86-64 convention

- `rdi`: unsigned 8-bit byte value (`0..255`).
- Returns `1` if `0x80 <= byte <= 0xbf`, else `0`, in `rax`.
- Clobbers: rax, flags. Preserves: rbx, rbp, rsp, r12, r13, r14, r15, rcx, rdx, rdi, rsi, r8, r9, r10, r11.
