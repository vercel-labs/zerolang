# snowflake/pack x86-64 convention

- `rdi`: ts_ms (int).
- `rsi`: node_id (int).
- `rdx`: seq (int).
- Returns `id` in `rax`.
- Clobbers: rax, rcx, flags. Preserves: rdx, rbx, rsp, rbp, rsi, rdi, r8, r9, r10, r11, r12, r13, r14, r15.
