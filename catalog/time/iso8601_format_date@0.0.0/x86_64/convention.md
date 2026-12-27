# time/iso8601_format_date x86-64 convention

- `rdi`: non-null writable pointer (`span_bytes >= 10`, `align >= 1`).
- `rsi`: unsigned 32-bit year (`0..9999`).
- `rdx`: unsigned 32-bit month (`1..12`).
- `rcx`: unsigned 32-bit day (`1..31`).
- Writes `YYYY-MM-DD` to `dst[0..10)` and returns `10` in `rax`.
- Clobbers: rax, rcx, rdx, rsi, r8, r9, flags. Preserves: rbx, rbp, rsp, r12, r13, r14, r15, rdi, r10, r11.
