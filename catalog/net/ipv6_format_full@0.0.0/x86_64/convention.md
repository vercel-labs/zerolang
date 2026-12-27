# net/ipv6_format_full x86-64 convention

- `rdi`: non-null writable pointer (`regions: [scratch, arena, framebuf, stack]`, `span_bytes >= 39`, disjoint from `rsi`).
- `rsi`: non-null readable pointer (`span_bytes >= 16`, disjoint from `rdi`).
- Returns `39` (contract bound `0..39`) in `rax`.
- Clobbers: rax, rcx, rdx, r8, flags. Preserves: rbx, rbp, rsp, r12, r13, r14, r15, rsi, rdi, r9, r10, r11.
