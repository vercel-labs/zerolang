# uuid/parse x86-64 convention

- `rdi`: non-null readable pointer (`span_bytes >= 36`, `align >= 1`).
- `rsi`: non-null writable pointer (`span_bytes >= 16`, `align >= 1`, disjoint from `rdi`).
- Returns `0` in `rax` on valid RFC 9562 UUID string (writing 16 bytes to `dst`), else `1`.
- Clobbers: rax, rcx, rdx, r8, r9, flags. Preserves: rbx, rbp, rsp, r12, r13, r14, r15, rdi, rsi, r10, r11.
