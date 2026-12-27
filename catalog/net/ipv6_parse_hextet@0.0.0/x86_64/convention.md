# net/ipv6_parse_hextet x86-64 convention

- `rdi`: non-null readable pointer (`span_bytes >= rsi`, `align >= 1`).
- `rsi`: unsigned 64-bit byte length (`0..profile.max_input_bytes`).
- Returns signed 64-bit `(digits << 16) | value` (`65536..327679`) in `rax`, or `-1` if invalid.
- Clobbers: rax, rcx, rdx, r8, flags. Preserves: rbx, rbp, rsp, r12, r13, r14, r15, rsi, rdi, r9, r10, r11.
