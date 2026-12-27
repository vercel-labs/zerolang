# endian/write_u32_be x86-64 convention

- `rdi`: non-null writable pointer (`span_bytes >= 4`, `align >= 1`).
- `rsi`: unsigned 32-bit integer value.
- Returns `4` (bytes written) in `rax`.
- Clobbers: rax. Preserves all callee-saved and remaining caller-saved GPRs.
