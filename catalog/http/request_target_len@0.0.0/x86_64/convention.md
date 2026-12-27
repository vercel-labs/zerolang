# http/request_target_len x86-64 convention

- `rdi`: non-null readable pointer (`span_bytes >= rsi`, `align >= 1`).
- `rsi`: unsigned 64-bit byte length (`0..profile.max_input_bytes`).
- Returns signed 64-bit target length (`1..len-1`) before ASCII space (`0x20`) in `rax`, or `-1` if invalid.
- Clobbers: rax, rcx, flags. Preserves: rbx, rbp, rsp, r12, r13, r14, r15, rdx, rsi, rdi, r8, r9, r10, r11.
