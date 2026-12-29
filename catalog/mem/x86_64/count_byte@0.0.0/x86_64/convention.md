# mem/count_byte x86-64 convention

- `rdi`: non-null readable pointer (`span_bytes = rsi`, `align >= 1`).
- `rsi`: unsigned 64-bit byte length (`0 <= len <= profile.max_input_bytes`).
- `rdx`: unsigned 8-bit needle byte (`0..255`).
- Returns total number of matching bytes in `rax`.
- Clobbers: rax, rcx, rdx, r8, flags. Preserves: rbx, rbp, rsp, r12, r13, r14, r15, rsi, rdi, r9, r10, r11.
