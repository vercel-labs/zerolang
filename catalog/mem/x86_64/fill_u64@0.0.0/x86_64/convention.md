# mem/fill_u64 x86-64 convention

- `rdi`: non-null writable pointer (`span_bytes = rsi * 8`, `align >= 8`).
- `rsi`: unsigned 64-bit element count (`0 <= count <= profile.max_copy_bytes`).
- `rdx`: unsigned 64-bit fill value.
- Returns `count` (elements written) in `rax`.
- Clobbers: rax, rcx, flags. Preserves: rbx, rbp, rsp, r12, r13, r14, r15, rdx, rsi, rdi, r8, r9, r10, r11.
