# path/is_safe_rel x86-64 convention

- `rdi`: non-null readable pointer (`span_bytes = rsi`, `align >= 1`).
- `rsi`: unsigned byte length (`0..profile.max_input_bytes`).
- Returns `rax`: `1` if safe relative path without `'..'` or NUL, else `0`.
- Clobbers: rax, rcx, rdx, r8, flags. Preserves: rsi, rdi, r9, r10, r11, rbx, rbp, rsp, r12, r13, r14, r15.
