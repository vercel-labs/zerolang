# path/is_abs x86-64 convention

- `rdi`: non-null readable pointer (`span_bytes = rsi`, `align >= 1`).
- `rsi`: unsigned byte length (`0..profile.max_input_bytes`).
- Returns `rax`: `1` if `len >= 1` and `path[0] == '/'`, else `0`.
- Clobbers: rax, rcx, flags. Preserves: rdx, rsi, rdi, r8, r9, r10, r11, rbx, rbp, rsp, r12, r13, r14, r15.
