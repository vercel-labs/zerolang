# cli/parse_u64_dec x86-64 convention

- `rdi`: non-null readable pointer (`span_bytes = rsi`, `align >= 1`).
- `rsi`: unsigned byte length (`0..profile.max_input_bytes`).
- Returns `rax` = parsed `u64` (`0` on error), `rdx` = status (`0` OK, `1` empty, `2` invalid digit, `3` overflow).
- Clobbers: rax, rcx, rdx, r8, r9, flags. Preserves: rsi, rdi, r10, r11, rbx, rbp, rsp, r12, r13, r14, r15.
