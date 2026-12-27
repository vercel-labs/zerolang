# cli/flag_name_valid x86-64 convention

- `rdi`: non-null readable pointer (`span_bytes = rsi`, `align >= 1`).
- `rsi`: unsigned byte length (`0..profile.max_input_bytes`).
- Returns `rax`: `1` if valid CLI flag name, else `0`.
- Clobbers: rax, rcx, rdx, flags. Preserves: rsi, rdi, r8, r9, r10, r11, rbx, rbp, rsp, r12, r13, r14, r15.
