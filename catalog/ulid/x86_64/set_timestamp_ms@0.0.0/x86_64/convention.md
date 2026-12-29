# ulid/set_timestamp_ms x86-64 convention

- `rdi`: buf (ptr).
- `rsi`: ts_ms (int).
- Returns `status` in `rax`.
- Clobbers: rax, flags. Preserves: rcx, rdx, rbx, rsp, rbp, rsi, rdi, r8, r9, r10, r11, r12, r13, r14, r15.
