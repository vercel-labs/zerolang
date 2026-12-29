# uuid/is_max x86-64 convention

- `rdi`: non-null readable pointer (`span_bytes >= 16`, `align >= 1`).
- Returns `1` if all 16 bytes in `buf[0..16)` equal `0xff`, else `0`, zero-extended in `rax`.
- Clobbers: rax, rdx, flags. Preserves: rbx, rbp, rsp, r12, r13, r14, r15, rcx, rsi, rdi, r8, r9, r10, r11.
