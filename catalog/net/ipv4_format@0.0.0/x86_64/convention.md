# net/ipv4_format x86-64 convention

- `rdi`: non-null writable pointer (`regions: [scratch, arena, framebuf, stack]`, `span_bytes >= 15`, `align >= 1`).
- `rsi`: unsigned 32-bit packed big-endian IPv4 address (`0..4294967295`).
- Returns exact byte count written (`7..15`, contract bound `0..15`) in `rax`.
- Clobbers: rax, rcx, rdx, r8, r9, r10, r11, flags. Preserves: rbx, rbp, rsp, r12, r13, r14, r15, rsi, rdi.
