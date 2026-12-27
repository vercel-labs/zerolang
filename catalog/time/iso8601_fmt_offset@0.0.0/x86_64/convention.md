# time/iso8601_fmt_offset x86-64 convention

- `rdi`: dst (ptr).
- `rsi`: offset_sec (int).
- Returns `written` in `rax`.
- Clobbers: rax, rcx, rdx, rsi, flags. Preserves: rbx, rsp, rbp, rdi, r8, r9, r10, r11, r12, r13, r14, r15.
