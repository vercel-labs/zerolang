# json/escape_byte x86-64 convention

- `rdi`: non-null writable pointer (`regions: [scratch, arena, framebuf, stack]`, `span_bytes >= 6`, `align >= 1`).
- `rsi`: unsigned 8-bit byte (`0..255`).
- Returns exact byte count written (`1`, `2`, or `6`) in `rax`.
- Clobbers: rax, rcx, flags. Preserves: rbx, rbp, rsp, r12, r13, r14, r15, rdx, rsi, rdi, r8, r9, r10, r11.
