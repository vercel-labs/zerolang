# url/percent_decode x86-64 convention

- `rdi`: non-null writable pointer (`regions: [scratch, arena, framebuf, stack]`, `span_bytes >= rdx`, disjoint from `rsi`).
- `rsi`: non-null readable pointer (`span_bytes >= rdx`, disjoint from `rdi`).
- `rdx`: unsigned 64-bit input byte length (`0..profile.max_input_bytes`).
- Returns signed 64-bit decoded length (`0..len`) in `rax`, or `-1` on malformed `%XX`.
- Clobbers: rax, rcx, r8, r9, flags. Preserves: rbx, rbp, rsp, r12, r13, r14, r15, rdx, rsi, rdi, r10, r11.
