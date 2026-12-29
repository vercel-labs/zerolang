# time/iso8601_parse_time x86-64 convention

- `rdi`: non-null readable pointer (`span_bytes == rsi`, `align >= 1`).
- `rsi`: unsigned 64-bit buffer length (`0..profile.max_input_bytes`).
- Returns seconds since midnight (`0..86400`) or `-1` on invalid input in `rax`.
- Clobbers: rax, rcx, rdx, flags. Preserves: rbx, rbp, rsp, r12, r13, r14, r15, rdi, rsi, r8, r9, r10, r11.
