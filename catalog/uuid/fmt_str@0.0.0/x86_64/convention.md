# uuid/fmt_str x86-64 convention

- `rdi`: non-null readable pointer (`span_bytes >= 16`, `align >= 1`).
- `rsi`: non-null writable pointer (`span_bytes >= 36`, `align >= 1`, disjoint from `rdi`).
- Writes 36 lowercase ASCII bytes (`8-4-4-4-12`) to `dst[0..36)` and returns `36` in `rax`.
- Clobbers: rax, rcx, rdx, r8, flags. Preserves: rbx, rbp, rsp, r12, r13, r14, r15, rdi, rsi, r9, r10, r11.
