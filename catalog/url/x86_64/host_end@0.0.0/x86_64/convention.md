# url/host_end x86-64 convention

- `rdi`: non-null readable pointer (`span_bytes >= rsi`, `align >= 1`).
- `rsi`: unsigned 64-bit byte length (`0..profile.max_input_bytes`).
- Returns signed 64-bit host end offset (`0..len`) in `rax`, or `-1` on invalid host syntax.
- Clobbers: rax, rcx, rdx, flags. Preserves: rbx, rbp, rsp, r12, r13, r14, r15, rsi, rdi, r8, r9, r10, r11.
