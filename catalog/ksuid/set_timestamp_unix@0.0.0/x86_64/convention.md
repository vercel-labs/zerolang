# ksuid/set_timestamp_unix x86-64 convention

- `rdi`: buf (ptr).
- `rsi`: unix_sec (int).
- Returns `status` in `rax`.
- Clobbers: rax, rcx, rdx, flags. Preserves: rbx, rsp, rbp, rsi, rdi, r8, r9, r10, r11, r12, r13, r14, r15.
