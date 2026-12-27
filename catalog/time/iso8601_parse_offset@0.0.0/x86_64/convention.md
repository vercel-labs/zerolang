# time/iso8601_parse_offset x86-64 convention

- `rdi`: non-null readable pointer (`span_bytes == rsi`, `align >= 1`).
- `rsi`: unsigned 64-bit buffer length (`0..profile.max_input_bytes`).
- Returns signed offset seconds (`-86340..86340`) or `-86400` on invalid input in `rax`.
- Clobbers: rax, rcx, rdx, r8, flags. Preserves: rbx, rbp, rsp, r12, r13, r14, r15, rdi, rsi, r9, r10, r11.
