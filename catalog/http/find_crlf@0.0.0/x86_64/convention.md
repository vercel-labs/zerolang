# http/find_crlf x86-64 convention

- `rdi`: non-null readable pointer (`span_bytes >= rsi`, `align >= 1`).
- `rsi`: unsigned 64-bit byte length (`0..profile.max_input_bytes`).
- Returns signed 64-bit 0-based offset of the first `0x0D 0x0A` pair in `rax`, or `-1` if not found.
- Clobbers: rax, rcx, rdx, flags. Preserves: rbx, rbp, rsp, r12, r13, r14, r15, rsi, rdi, r8, r9, r10, r11.
