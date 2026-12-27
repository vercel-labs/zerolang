# mem/line_len x86-64 convention

- `rdi`: non-null readable pointer (`span_bytes = rsi`, `align >= 1`).
- `rsi`: unsigned 64-bit byte length (`0 <= len <= profile.max_input_bytes`).
- Returns index of first `0x0a` byte, or `len` if absent, in `rax` (`0 <= line_len <= profile.max_input_bytes`).
- Clobbers: rax, rcx, flags. Preserves: rbx, rbp, rsp, r12, r13, r14, r15, rdx, rsi, rdi, r8, r9, r10, r11.
