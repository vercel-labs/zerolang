# endian/write_u16_be x86-64 convention

- `rdi`: non-null writable pointer (`span_bytes >= 2`, `align >= 1`).
- `rsi`: unsigned 16-bit integer value.
- Returns `2` (bytes written) in `rax`.
- Clobbers: rax, flags. Preserves all callee-saved and remaining caller-saved GPRs.
