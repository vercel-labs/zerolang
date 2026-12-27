# compress/zlib_stored_encode x86-64 convention

- `rdi`: non-null writable destination pointer (`span_bytes = rdx + 11`, `align >= 1`), disjoint from `rsi`.
- `rsi`: non-null readable source pointer (`span_bytes = rdx`, `align >= 1`), disjoint from `rdi`.
- `rdx`: unsigned 64-bit source length (`0 <= src_len <= 4085`).
- Returns total zlib stream bytes written (`src_len + 11`, in `[11, 4096]`) in `rax`.
- Clobbers: rax, rcx, r8, r9, r10, flags. Preserves: rbx, rbp, rsp, r12, r13, r14, r15, rdx, rsi, rdi, r11.
