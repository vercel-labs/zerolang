# endian/write_u64_be x86-64 convention

- `rdi`: non-null writable pointer (`span_bytes >= 8`, `align >= 1`).
- `rsi`: unsigned 64-bit integer value.
- Returns `8` (bytes written) in `rax`.
- Clobbers: rax. Preserves all callee-saved and remaining caller-saved GPRs.
