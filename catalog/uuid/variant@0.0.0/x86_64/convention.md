# uuid/variant x86-64 convention

- `rdi`: non-null readable pointer (`span_bytes >= 16`, `align >= 1`).
- Returns variant code (`0` NCS, `1` RFC 9562, `2` Microsoft, `3` reserved) zero-extended in `rax`.
- Clobbers: rax, flags. Preserves: rbx, rbp, rsp, r12, r13, r14, r15, rcx, rdx, rsi, rdi, r8, r9, r10, r11.
