# mem/trim_crlf_len x86-64 convention

- `rdi`: non-null readable pointer (`span_bytes = rsi`, `align >= 1`).
- `rsi`: unsigned 64-bit byte length (`0 <= len <= profile.max_input_bytes`).
- Returns trimmed length without trailing `0x0d`/`0x0a` bytes in `rax` (`0 <= trimmed_len <= profile.max_input_bytes`).
- Clobbers: rax, rcx, rdx, flags. Preserves: rbx, rbp, rsp, r12, r13, r14, r15, rsi, rdi, r8, r9, r10, r11.
