# net/ipv6_parse_full x86-64 convention

- `rdi`: non-null writable pointer (`regions: [scratch, arena, framebuf, stack]`, `span_bytes >= 16`, disjoint from `rsi`).
- `rsi`: non-null readable pointer (`span_bytes >= rdx`, disjoint from `rdi`).
- `rdx`: unsigned 64-bit input byte length (`0..profile.max_input_bytes`).
- Returns `16` in `rax` on valid 39-byte uncompressed IPv6 input, or `-1` on invalid syntax.
- Clobbers: rax, rcx, r8, r9, flags. Preserves: rbx, rbp, rsp, r12, r13, r14, r15, rdx, rsi, rdi, r10, r11.
