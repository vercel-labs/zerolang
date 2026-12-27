# codec/b32_is_valid x86-64 convention

- `rdi`: non-null readable pointer (`span_bytes >= rsi`, `align >= 1`).
- `rsi`: unsigned 64-bit byte length (`0..profile.max_input_bytes`).
- Returns `1` in `rax` if `[buf, buf + len)` is valid strict RFC 4648 §6 Base32, `0` otherwise.
- Clobbers: rax, rcx, rdx, r8, r9, flags. Preserves: rbx, rbp, rsp, r12, r13, r14, r15, rsi, rdi, r10, r11.
