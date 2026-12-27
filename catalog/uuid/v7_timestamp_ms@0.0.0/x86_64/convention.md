# uuid/v7_timestamp_ms x86-64 convention

- `rdi`: non-null readable pointer (`span_bytes >= 16`, `align >= 1`).
- Returns the 48-bit big-endian millisecond timestamp from `buf[0..6)` zero-extended in `rax`.
- Clobbers: rax, rdx, flags. Preserves: rbx, rbp, rsp, r12, r13, r14, r15, rcx, rsi, rdi, r8, r9, r10, r11.
