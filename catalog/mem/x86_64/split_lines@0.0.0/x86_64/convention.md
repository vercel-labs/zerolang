# mem/split_lines x86-64 convention

- `rdi`: non-null readable pointer (`span_bytes = rsi`, `align >= 1`), disjoint from `rdx`.
- `rsi`: unsigned 64-bit byte length (`0 <= len <= profile.max_copy_bytes`).
- `rdx`: non-null writable pointer (`span_bytes = rsi * 8`, `align >= 8`), disjoint from `rdi`.
- Returns number of packed `{u32 start, u32 len}` line spans written in `rax` (`0 <= line_count <= profile.max_copy_bytes`).
- Clobbers: rax, rcx, r8, r9, r10, flags. Preserves: rbx, rbp, rsp, r12, r13, r14, r15, rdx, rsi, rdi, r11.
