# http/header_colon x86-64 convention

- `rdi`: non-null readable pointer (`span_bytes >= rsi`, `align >= 1`).
- `rsi`: unsigned 64-bit byte length (`0..profile.max_input_bytes`).
- Returns signed 64-bit offset of `':'` (`1..len-1`) after valid `1*tchar` field-name in `rax`, or `-1` if invalid.
- Clobbers: rax, rcx, rdx, r8, r9, flags. Preserves: rbx, rbp, rsp, r12, r13, r14, r15, rsi, rdi, r10, r11.
