# time/iso8601_format_time x86-64 convention

- `rdi`: non-null writable pointer (`span_bytes >= 8`, `align >= 1`).
- `rsi`: unsigned 32-bit hour (`0..23`).
- `rdx`: unsigned 32-bit minute (`0..59`).
- `rcx`: unsigned 32-bit second (`0..60`).
- Writes `HH:MM:SS` to `dst[0..8)` and returns `8` in `rax`.
- Clobbers: rax, rcx, rdx, rsi, r8, flags. Preserves: rbx, rbp, rsp, r12, r13, r14, r15, rdi, r9, r10, r11.
