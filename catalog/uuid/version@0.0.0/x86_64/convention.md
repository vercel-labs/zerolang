# uuid/version x86-64 convention

- `rdi`: non-null readable pointer (`span_bytes >= 16`, `align >= 1`).
- Returns `(buf[6] >> 4) & 0x0f` (`0..15`) zero-extended in `rax`.
- Clobbers: rax, flags. Preserves: rbx, rbp, rsp, r12, r13, r14, r15, rcx, rdx, rsi, rdi, r8, r9, r10, r11.
