# ulid/timestamp_ms x86-64 convention

- `rdi`: buf (ptr).
- Returns `ts_ms` in `rax`.
- Clobbers: rax, rcx, flags. Preserves: rdx, rbx, rsp, rbp, rsi, rdi, r8, r9, r10, r11, r12, r13, r14, r15.
