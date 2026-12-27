# time/rfc3339_time_valid x86-64 convention

- `rdi`: non-null readable pointer (`span_bytes == rsi`, `align >= 1`).
- `rsi`: unsigned 64-bit buffer length in bytes (`0..profile.max_input_bytes`).
- Returns `1` if `len == 8` and `buf[0..8)` is valid RFC 3339 `HH:MM:SS`, else `0`, zero-extended in `rax`.
- Clobbers: rax, rcx, flags. Preserves: rbx, rbp, rsp, r12, r13, r14, r15, rdi, rsi, rdx, r8, r9, r10, r11.
