# codec/hex_encode_upper x86-64 convention

- `rdi`: non-null writable pointer (`regions: [scratch, arena, framebuf, stack]`, `span_bytes >= 2 * rdx`, disjoint from `rsi`).
- `rsi`: non-null readable pointer (`span_bytes >= rdx`, disjoint from `rdi`).
- `rdx`: unsigned 64-bit input byte length (`0..2048`).
- Returns exact written byte count (`2 * len`, `0..4096`) in `rax`.
- Clobbers: rax, rcx, r8, flags. Preserves: rbx, rbp, rsp, r12, r13, r14, r15, rdx, rsi, rdi, r9, r10, r11.
