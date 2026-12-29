# url/query_pair_len x86-64 convention

- `rdi`: non-null readable pointer (`span_bytes >= rsi`, `align >= 1`).
- `rsi`: unsigned 64-bit byte length (`0..profile.max_input_bytes`).
- Returns unsigned 64-bit pair byte length (`0..len`) in `rax`.
- Clobbers: rax, rcx, flags. Preserves: rbx, rbp, rsp, r12, r13, r14, r15, rdx, rsi, rdi, r8, r9, r10, r11.
