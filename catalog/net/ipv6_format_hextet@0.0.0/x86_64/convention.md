# net/ipv6_format_hextet x86-64 convention

- `rdi`: non-null writable pointer (`regions: [scratch, arena, framebuf, stack]`, `span_bytes >= 4`, `align >= 1`).
- `rsi`: unsigned 16-bit IPv6 group (`0..65535`).
- Returns exact byte count written (`1..4`, contract bound `0..4`) in `rax`.
- Clobbers: rax, rcx, rdx, r8, flags. Preserves: rbx, rbp, rsp, r12, r13, r14, r15, rsi, rdi, r9, r10, r11.
